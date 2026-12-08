import json
import os
import time
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, update
from sqlalchemy.engine import make_url
from sqlalchemy.schema import CreateSchema, DropSchema

from app.core.config import Settings
from app.main import create_app
from app.models.db import Base, Review

PASSWORD = "correct horse battery staple"
CLIENT = {"X-Review-Client": "1"}


@pytest.fixture
def client(tmp_path):
    postgres_url = os.getenv("TEST_DATABASE_URL")
    schema = f"test_{uuid4().hex}"
    admin = create_engine(postgres_url, hide_parameters=True) if postgres_url else None
    if admin:
        with admin.begin() as db:
            db.execute(CreateSchema(schema))
        url = make_url(postgres_url).update_query_dict({"options": f"-csearch_path={schema}"})
        url = url.render_as_string(hide_password=False)
    else:
        url = f"sqlite:///{(tmp_path / 'test.db').as_posix()}"
    engine = create_engine(url)
    try:
        Base.metadata.create_all(engine)
        settings = Settings(_env_file=None, database_url=url, jwt_secret_key="t" * 40,
                            cookie_secure=False, max_upload_bytes=1024, llm_provider="disabled",
                            analyzer_url="")
        with TestClient(create_app(settings)) as browser:
            yield browser
    finally:
        engine.dispose()
        if admin:
            with admin.begin() as db:
                db.execute(DropSchema(schema, cascade=True))
            admin.dispose()


def register(client, email):
    response = client.post("/api/auth/register", headers=CLIENT,
                           json={"email": email, "password": PASSWORD})
    assert response.status_code == 201, response.text
    assert "httponly" in response.headers["set-cookie"].lower()
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def wait_for_review(client, identifier, auth):
    for _ in range(80):
        response = client.get(f"/api/reviews/{identifier}", headers=auth)
        assert response.status_code == 200
        detail = response.json()
        if detail["status"] not in {"queued", "running"}:
            return detail
        time.sleep(0.025)
    pytest.fail("review timed out")


def test_session_rotation_and_origin(client):
    assert client.get("/health").status_code == 200
    assert client.get("/ready").status_code == 200
    auth = register(client, "owner@example.com")
    assert client.get("/api/auth/me", headers=auth).json()["email"] == "owner@example.com"
    assert client.post("/api/auth/refresh", headers={**CLIENT, "Origin": "https://elsewhere.test"}).status_code == 403
    old = client.cookies.get("review_refresh")
    assert client.post("/api/auth/refresh", headers=CLIENT).status_code == 200
    assert client.cookies.get("review_refresh") != old
    replay = client.post("/api/auth/refresh", headers={**CLIENT, "Cookie": f"review_refresh={old}"})
    assert replay.status_code == 401
    assert client.post("/api/auth/logout", headers=CLIENT).status_code == 204
    assert client.post("/api/auth/refresh", headers=CLIENT).status_code == 401
    assert client.post("/api/auth/login", headers=CLIENT,
                       json={"email": "owner@example.com", "password": PASSWORD}).status_code == 200


def test_review_history_reports_and_owner_isolation(client):
    owner = register(client, "owner@example.com")
    other = register(client, "other@example.com")
    response = client.post("/api/reviews", headers=owner,
                           json={"code": "x = 42\n", "language": "python", "title": "Sample"})
    assert response.status_code == 202, response.text
    assert response.json()["status"] == "queued"
    identifier = response.json()["id"]
    detail = wait_for_review(client, identifier, owner)
    assert detail["status"] == "completed"
    assert detail["result"]["ai_coverage"] == "disabled"
    assert detail["score"] is None
    assert detail["result"]["analyzers"] == [
        {"tool": "ruff", "status": "unavailable"}, {"tool": "bandit", "status": "unavailable"},
        {"tool": "python-flow", "status": "unavailable"},
    ]
    assert client.get("/api/reviews?q=SAM&language=python", headers=owner).json()["items"][0]["id"] == identifier
    assert client.get("/api/reviews", headers=other).json()["items"] == []
    assert client.get("/api/dashboard", headers=owner).json()["languages"] == {"python": 1}
    assert client.get(f"/api/reviews/{identifier}", headers=other).status_code == 404
    assert client.delete(f"/api/reviews/{identifier}", headers=other).status_code == 404
    assert client.get(f"/api/reviews/{identifier}/reports/json", headers=other).status_code == 404
    for extension, signature in (("json", b"{"), ("md", b"# Code review"), ("pdf", b"%PDF")):
        report = client.get(f"/api/reviews/{identifier}/reports/{extension}", headers=owner)
        assert report.status_code == 200, report.text
        assert report.content.startswith(signature)
        assert "attachment" in report.headers["content-disposition"]
        if extension == "json":
            assert "code" not in report.json()
            assert report.json()["result"]["scoring"]["version"] == 3
    assert client.delete(f"/api/reviews/{identifier}", headers=owner).status_code == 204
    assert client.get(f"/api/reviews/{identifier}", headers=owner).status_code == 404


def test_metadata_queries_and_owner_scoped_dashboard_aggregation(client):
    owner = register(client, "owner@example.com")
    other = register(client, "other@example.com")
    ids = []
    for headers in (owner, other):
        response = client.post("/api/reviews", headers=headers,
                               json={"code": "value = " + "1" * 930, "language": "python"})
        assert response.status_code == 202
        identifier = response.json()["id"]
        assert wait_for_review(client, identifier, headers)["status"] == "completed"
        ids.append(identifier)
    sessions = client.app.state.sessions
    with sessions.begin() as session:
        for identifier, score, counts in (
            (ids[0], 92, {"high": 2, "low": 5}), (ids[1], 44, {"critical": 7}),
        ):
            session.execute(update(Review).where(Review.id == identifier).values(
                score=score, severity_counts=counts,
            ))
    statements = []

    def collect_sql(connection, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(sessions.kw["bind"], "before_cursor_execute", collect_sql)
    try:
        status = client.get(f"/api/reviews/{ids[0]}/status", headers=owner)
        history = client.get("/api/reviews", headers=owner)
        dashboard = client.get("/api/dashboard", headers=owner).json()
    finally:
        event.remove(sessions.kw["bind"], "before_cursor_execute", collect_sql)
    assert client.get(f"/api/reviews/{ids[0]}/status", headers=other).status_code == 404
    assert status.status_code == 200 and status.json()["score"] == 92
    assert "code" not in status.json() and "result" not in status.json()
    assert history.json()["items"] == [status.json()]
    assert dashboard["severity"] == {"high": 2, "low": 5}
    assert dashboard["average_score"] == 92 and dashboard["trend"][0]["score"] == 92
    assert all("reviews.code" not in statement and "reviews.result" not in statement
               for statement in statements)
    detail = client.get(f"/api/reviews/{ids[0]}", headers=owner)
    assert len(status.content) < len(detail.content) / 2


@pytest.mark.parametrize("filename, data, language, status", [
    ("subdir/Code.JS", b"export const x = 1", "javascript", 202),
    ("example.py", b"\x00invalid", "python", 422),
    ("example.py", b"\xff", "python", 422),
    ("example.cpp", b"source", "java", 422),
    ("example.c", b"int main(void) { return 0; }", "cpp", 202),
    ("example.mjs", b"export const answer = 42", None, 202),
    ("example.jsx", b"export const tag = <div/>", "javascript", 202),
    ("example.py", b"x" * 1025, "python", 413),
])
def test_upload_validation(client, filename, data, language, status):
    auth = register(client, "submitter@example.com")
    response = client.post("/api/reviews/upload", headers=auth, data={"language": language} if language else {},
                           files={"file": (filename, data, "text/plain")})
    assert response.status_code == status
    if status == 202:
        assert response.json()["filename"] == filename.split("/")[-1].replace(".JS", ".js")
        assert response.json()["language"] == ("c" if filename.endswith(".c") else "javascript")
        assert wait_for_review(client, response.json()["id"], auth)["status"] == "completed"


def test_header_context_and_ambiguous_upload(client):
    auth = register(client, "header-owner@example.com")
    files = {"file": ("shared.h", "int count(void);", "text/plain")}
    path = "/api/reviews/upload"
    assert client.post(path, headers=auth, files=files).status_code == 422
    for marker, language in [("project(sample LANGUAGES C)", "c"), ("project(sample LANGUAGES CXX)", "cpp")]:
        response = client.post(path, headers=auth, files=files,
                               data={"project_context": json.dumps({"CMakeLists.txt": marker})})
        assert response.status_code == 202 and response.json()["language"] == language


@pytest.mark.parametrize(("source", "metadata", "suffix"), [
    ("module.exports = {};", {"package.json": '{"type":"commonjs"}'}, ".cjs"),
    ("export const value = 1;", {"package.json": '{"type":"module"}'}, ".mjs"),
    ("export const view = <div/>;", {"tsconfig.json": '{"compilerOptions":{"allowJs":true,"jsx":"react-jsx"}}'}, ".jsx"),
])
def test_metadata_sets_javascript_parser_without_renaming_file(client, source, metadata, suffix):
    auth = register(client, "project-file-owner@example.com")
    response = client.post("/api/reviews/upload", headers=auth,
                           data={"project_context": json.dumps(metadata)},
                           files={"file": ("component.js", source, "text/plain")})
    assert response.status_code == 202
    reviewed = wait_for_review(client, response.json()["id"], auth)
    assert reviewed["filename"] == "component.js" and reviewed["language"] == "javascript"
    assert reviewed["result"]["scan_configuration"]["javascript_parser_suffix"] == suffix


def test_metadata_routes_extensionless_java(client):
    auth = register(client, "build-owner@example.com")
    response = client.post("/api/reviews/upload", headers=auth,
                           data={"project_context": json.dumps({"build.gradle.kts": "plugins { java }"})},
                           files={"file": ("Sample", "class Sample {}", "text/plain")})
    assert response.status_code == 202
    assert response.json()["language"] == "java" and response.json()["filename"] == "Sample.java"

