import json
import re
import unicodedata
from datetime import date, datetime, time, timedelta, timezone
from pathlib import PurePosixPath
from typing import Annotated, Literal
from uuid import UUID

from fastapi import (
    APIRouter,
    BackgroundTasks,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
)
from fastapi.responses import Response
from sqlalchemy import delete, func, select

from app.api.dependencies import CurrentUser, Db, client_ip
from app.models.db import Review, utc_now
from app.reports import export
from app.schemas.review import SUFFIXES, Language, ReviewInput, ReviewSummary, Severity

router = APIRouter(tags=["reviews"])
SUMMARY_COLUMNS = tuple(getattr(Review, key) for key in ReviewSummary.model_fields)
SEVERITIES = ("critical", "high", "medium", "low", "info")


def sanitize_filename(name: str, language: str, can_infer_suffix: bool = False) -> str:
    base = PurePosixPath(name.replace(chr(92), "/")).name
    suffix = PurePosixPath(base).suffix.lower()
    if not suffix and can_infer_suffix:
        stem = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
        return f"{stem[:100] or 'source'}{SUFFIXES[language][0]}"
    if suffix not in SUFFIXES[language]:
        raise HTTPException(422, "File extension does not match the selected language")
    stem = re.sub(r"[^A-Za-z0-9._-]", "_", base[:-len(suffix)]).strip("._")
    return f"{stem[:100] or 'source'}{suffix}"


def project_files(context: str) -> dict[str, str]:
    try:
        metadata = json.loads(context) if context else {}
    except ValueError:
        metadata = None
    if not isinstance(metadata, dict) or any(not isinstance(value, str) for value in metadata.values()):
        raise HTTPException(422, "Project context must be a JSON object of build file text")
    return metadata


def json_metadata(metadata: dict[str, str], key: str) -> dict:
    if key not in metadata:
        return {}
    try:
        result = json.loads(metadata[key])
    except ValueError:
        raise HTTPException(422, f"Invalid JSON metadata in {key}") from None
    if not isinstance(result, dict):
        raise HTTPException(422, f"Expected a JSON object in {key}")
    return result


def upload_language(name: str, selected: Language | None, metadata: dict[str, str]) -> Language:
    suffix = PurePosixPath(name.replace(chr(92), "/")).suffix.lower()
    # Preserve older clients uploading .c under the old C/C++ key.
    if suffix == ".c" and selected == "cpp":
        return "c"
    if selected is not None:
        return selected
    languages = [language for language, extensions in SUFFIXES.items() if suffix in extensions]
    if len(languages) == 1:
        return languages[0]
    if suffix == ".h" and metadata:
        build = "\n".join(metadata.get(key, "") for key in ("CMakeLists.txt", "Makefile", "makefile"))
        markers = set(re.findall(r"\.(c|cpp|cc|cxx)(?![\w.])", build))
        if re.search(r"\bLANGUAGES\s+(?:[^)\n]*\s)?CXX\b|^\s*CXX\s*[:?+]?=", build, re.M):
            markers.add("cpp")
        if re.search(r"\bLANGUAGES\s+(?:[^)\n]*\s)?C\b|^\s*CC\s*[:?+]?=", build, re.M):
            markers.add("c")
        modes = {"c" if marker == "c" else "cpp" for marker in markers}
        if len(modes) == 1:
            return modes.pop()
    if not suffix and metadata:
        java = ("<project" in metadata.get("pom.xml", "") or any(
            re.search(r"\bjava(?:-library)?\b", metadata.get(key, "")) for key in ("build.gradle", "build.gradle.kts")
        ))
        javascript = bool(json_metadata(metadata, "package.json"))
        if java != javascript:
            return "java" if java else "javascript"
    raise HTTPException(422, "Select a language for this file extension")


def detail(row):
    data = ReviewSummary.model_validate(row).model_dump(mode="json")
    return {**data, "code": row.code, "result": row.result, "error": row.error}


def owned(identifier, user, db):
    row = db.scalar(select(Review).where(Review.id == str(identifier), Review.user_id == user.id))
    if row is None:
        raise HTTPException(404, "Review not found")
    return row


def enqueue(body, filename, request, background_tasks, user, db, analyzer_suffix=None):
    settings = request.app.state.settings
    code = body.code.replace("\r\n", "\n").replace("\r", "\n")
    if not code.strip() or any(unicodedata.category(char) in {"Cc", "Cs"}
                               and char not in "\n\t" for char in code):
        raise HTTPException(422, "Supply non-empty UTF-8 source without binary control characters")
    if len(code.encode("utf-8")) > settings.max_upload_bytes:
        raise HTTPException(413, "Source exceeds the configured upload limit")
    limiter = request.app.state.limiter
    limiter.check("review-ip", client_ip(request), 12)
    limiter.check("review-user", user.id, 5)
    jobs = request.app.state.jobs
    if not jobs.capacity.acquire(blocking=False):
        raise HTTPException(503, "The review queue is full. Try again shortly.", {"Retry-After": "30"})
    try:
        title = " ".join(body.title.split()) or filename
        row = Review(user_id=user.id, title=title, language=body.language, filename=filename, code=code,
                     analyzer_suffix=analyzer_suffix)
        db.add(row)
        db.flush()
        summary = ReviewSummary.model_validate(row)
        db.commit()
        background_tasks.add_task(jobs.submit, row.id)
        return summary
    except Exception:
        jobs.capacity.release()
        raise


@router.post("/reviews", response_model=ReviewSummary, status_code=202)
def create(body: ReviewInput, request: Request, background_tasks: BackgroundTasks,
           user: CurrentUser, db: Db):
    return enqueue(body, f"source{SUFFIXES[body.language][0]}", request, background_tasks, user, db)


@router.post("/reviews/upload", response_model=ReviewSummary, status_code=202)
def upload(
    request: Request, background_tasks: BackgroundTasks, user: CurrentUser, db: Db,
    file: Annotated[UploadFile, File()],
    language: Annotated[Language | None, Form()] = None,
    title: Annotated[str, Form(max_length=120)] = "",
    project_context: Annotated[str, Form(max_length=12_000)] = "",
):
    metadata = project_files(project_context)
    language = upload_language(file.filename or "", language, metadata)
    filename = sanitize_filename(file.filename or "", language, bool(metadata))
    analyzer_suffix = None
    if language == "javascript" and filename.endswith(".js"):
        module_type = json_metadata(metadata, "package.json").get("type")
        options = json_metadata(metadata, "tsconfig.json").get("compilerOptions")
        if isinstance(options, dict) and options.get("allowJs") is True and options.get("jsx") in (
            "preserve", "react", "react-jsx", "react-jsxdev", "react-native",
        ):
            analyzer_suffix = ".jsx"
        elif module_type in ("module", "commonjs"):
            analyzer_suffix = ".mjs" if module_type == "module" else ".cjs"
    limit = request.app.state.settings.max_upload_bytes
    data = file.file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, "Source exceeds the configured upload limit")
    try:
        code = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(422, "Source files must be UTF-8 text") from None
    return enqueue(ReviewInput(code=code, language=language, title=title), filename,
                   request, background_tasks, user, db, analyzer_suffix=analyzer_suffix)


@router.get("/reviews")
def list_reviews(
    user: CurrentUser, db: Db, language: Language | None = None, severity: Severity | None = None,
    start: date | None = None, end: date | None = None, q: Annotated[str, Query(max_length=100)] = "",
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
):
    if start and end and start > end:
        raise HTTPException(422, "Start date must be on or before end date")
    filters = [Review.user_id == user.id]
    if language:
        filters.append(Review.language == language)
    if severity:
        filters.append(Review.highest_severity == severity)
    if start:
        filters.append(Review.created_at >= datetime.combine(start, time.min, timezone.utc))
    if end:
        filters.append(Review.created_at <= datetime.combine(end, time.max, timezone.utc))
    if q.strip():
        filters.append(func.lower(Review.title).contains(q.strip().lower(), autoescape=True) |
                       func.lower(Review.filename).contains(q.strip().lower(), autoescape=True))
    rows = db.execute(select(*SUMMARY_COLUMNS).where(*filters).order_by(
        Review.created_at.desc(), Review.id.desc()).offset(offset).limit(limit + 1)).mappings().all()
    return {"items": [ReviewSummary.model_validate(row) for row in rows[:limit]],
            "has_more": len(rows) > limit}


@router.get("/reviews/{identifier}")
def get(identifier: UUID, user: CurrentUser, db: Db):
    return detail(owned(identifier, user, db))


@router.get("/reviews/{identifier}/status", response_model=ReviewSummary)
def review_status(identifier: UUID, user: CurrentUser, db: Db):
    row = db.execute(select(*SUMMARY_COLUMNS).where(
        Review.id == str(identifier), Review.user_id == user.id
    )).mappings().one_or_none()
    if row is None:
        raise HTTPException(404, "Review not found")
    return ReviewSummary.model_validate(row)


@router.delete("/reviews/{identifier}", status_code=204)
def remove(identifier: UUID, user: CurrentUser, db: Db):
    deleted = db.execute(delete(Review).where(
        Review.id == str(identifier), Review.user_id == user.id
    ))
    if deleted.rowcount != 1:
        raise HTTPException(404, "Review not found")
    db.commit()
    return Response(status_code=204)


@router.get("/reviews/{identifier}/reports/{kind}")
def report(identifier: UUID, kind: Literal["json", "md", "pdf"], user: CurrentUser, db: Db):
    row = owned(identifier, user, db)
    if row.status != "completed":
        raise HTTPException(409, "Reports are available once the review completes")
    data = export.report_snapshot(detail(row))
    if kind == "json":
        media, content = "application/json", json.dumps(data, ensure_ascii=False, indent=2).encode()
    elif kind == "md":
        media, content = "text/markdown", export.markdown(data)
    else:
        media, content = "application/pdf", export.pdf(data)
    return Response(content, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="review-{identifier}.{kind}"'})


@router.get("/dashboard")
def dashboard(user: CurrentUser, db: Db):
    owner = Review.user_id == user.id
    counts = [func.coalesce(func.sum(Review.severity_counts[key].as_integer()), 0)
              for key in SEVERITIES]
    total, avg, *severity_counts = db.execute(select(
        func.count(Review.id), func.avg(Review.score), *counts
    ).where(owner)).one()
    languages = db.execute(select(Review.language, func.count()).where(owner).group_by(Review.language))
    utc_timestamp = (func.timezone("UTC", Review.created_at)
                     if db.get_bind().dialect.name == "postgresql" else Review.created_at)
    day = func.date(utc_timestamp)
    first_day = datetime.combine(utc_now().date() - timedelta(days=29), time.min, timezone.utc)
    trend = db.execute(select(day, func.avg(Review.score)).where(
        owner, Review.score.is_not(None), Review.created_at >= first_day
    ).group_by(day).order_by(day))
    return {"total": total, "average_score": round(float(avg), 1) if avg is not None else None,
            "languages": dict(languages.all()),
            "severity": {key: count for key, count in zip(SEVERITIES, severity_counts) if count},
            "trend": [{"date": str(key), "score": round(float(score), 1)} for key, score in trend]}
