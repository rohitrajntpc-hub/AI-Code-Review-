import json

from app.core.config import get_settings
from app.services.reviews import review_source

SETTINGS = get_settings()
assert SETTINGS.llm_provider == "disabled"


def run(language, filename, source, required=(), *, clean=False, incomplete=False, parser_suffix=None):
    result = review_source(SETTINGS, language, filename, source, parser_suffix)
    tools = {tool["tool"]: tool["status"] for tool in result["analyzers"]}
    coverage = result["security_coverage"]["status"]
    findings = {item["rule_id"]: item for item in result["findings"]}
    all_ids = set(findings)
    for item in findings.values():
        all_ids.update(identifier.split(":", 1)[-1] for identifier in item["corroborating_rules"])
        assert item["filename"] == filename, filename
        assert 1 <= item["line_start"] <= len(source.splitlines()), filename
    if incomplete:
        assert coverage == "incomplete", (filename, coverage)
    else:
        assert coverage in {"complete_with_findings", "complete_no_findings"}, (filename, coverage)
        assert all(state == "completed" for state in tools.values()), (filename, tools)
        assert set(required) <= all_ids, (filename, "missing", sorted(set(required) - all_ids), sorted(all_ids))
        if clean:
            assert not [item["rule_id"] for item in findings.values() if item["category"] == "security"
                        and item["severity"] in {"critical", "high"}], (filename, sorted(all_ids))
    assert result["analysis_language"] == language
    print(json.dumps({"filename": filename, "language": language, "coverage": coverage,
                      "engines": tools, "rule_ids": sorted(all_ids)}), flush=True)
    return result, findings


PYTHON = '''import os
import pickle
import random
import re
import requests
import sqlite3
import subprocess

API_KEY = "synthetic-benchmark-credential"

def login(username, password):
    conn = sqlite3.connect("app.db")
    query = f"SELECT name FROM users WHERE name='{username}' AND password='{password}'"
    return conn.execute(query).fetchall()

def review(value):
    subprocess.run(value, shell=True)
    pickle.loads(value)
    requests.get(value, timeout=5)
    open("/app/data/" + value)
    path = "/tmp/" + str(os.getpid()) + ".txt"
    open(path, "w")
    pattern = re.compile(r"(a+)+$")
    return pattern.match(value)

def reset_password():
    return str(random.randint(100000, 999999))

def audit(password):
    print("Attempt", password)
'''
run("python", "supplied-patterns.py", PYTHON, (
    "flow-sql", "flow-shell", "flow-deserialize", "flow-ssrf", "flow-path", "flow-temp",
    "flow-regex-repeat", "flow-random", "flow-logging", "flow-credential",
))
run("python", "clean.py", """import json
import secrets
import sqlite3

def lookup(name):
    db = sqlite3.connect("app.db")
    return db.execute("SELECT name FROM users WHERE name=?", (name,)).fetchall()

def reset(value):
    return json.loads(value), secrets.token_urlsafe(32)
""", clean=True)
_, python_allowlist = run("python", "allowlisted-url.py", """from urllib.parse import urlparse
import requests

ALLOWED_HOSTS = {"example.invalid", "api.example.invalid"}

def fetch_url(url):
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("URL not allowed")
    return requests.get(url, timeout=5)
""", ("flow-ssrf",))
assert python_allowlist["flow-ssrf"]["security"]["status"] == "potential"
run("c", "memory.c", """#include <stdlib.h>
#include <stdio.h>

void release_again(void) {
    int *record = malloc(sizeof(int));
    free(record);
    free(record);
}

void use_after_release(void) {
    int *record = malloc(sizeof(int));
    free(record);
    printf("%d", *record);
}

void read_text(void) {
    char buffer[10];
    scanf("%s", buffer);
    printf(buffer);
}
""", ("C-UNSAFE-INPUT", "C-FORMAT", "C-USE-AFTER-FREE", "doubleFree"))
run("c", "clean.h", "#include <stdio.h>\nstatic void print(const char *s) { printf(\"%s\", s); }\n", clean=True)
_, cpp = run("cpp", "input.cpp", """#include <iostream>
#include <cstdio>
#include <cstring>

void copy_input(const char *input) {
    char buffer[10];
    strcpy(buffer, input);
    printf(buffer);
}

int main() {
    char input[100];
    std::cin >> input;
    copy_input(input);
    return 0;
}
""", ("CPP-UNSAFE-COPY", "CPP-FORMAT", "CPP-UNSAFE-INPUT"))
assert cpp["CPP-UNSAFE-COPY"]["security"]["reachability"] == "from_main"
_, cpp_clean = run("cpp", "clean.cpp", """#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>

int main() {
    std::string input;
    if (!(std::cin >> input)) { return 1; }
    auto record = std::make_unique<int>(100);
    int divisor = 2;
    if (divisor == 0) { throw std::runtime_error("Invalid divisor"); }
    std::cout << (*record / divisor) << std::endl;
    return 0;
}
""", clean=True)
assert "CPP-DIVIDE" not in cpp_clean
run("java", "Risk.java", """import java.net.URL;
import java.io.ObjectInputStream;
import java.sql.Statement;

class Risk {
    void checkAccess(String token, String role, String location, ObjectInputStream input,
                     Statement statement, String query) throws Exception {
        if (token != null) { System.out.println("present"); }
        if (role.equals("admin")) { System.out.println("matched"); }
        URL service = new URL(location);
        service.openConnection();
        input.readObject();
        statement.executeQuery(query);
    }
}
""", ("JAVA-SSRF", "JAVA-TOKEN-PRESENCE", "JAVA-AUTHORIZATION", "JAVA-DESERIALIZE", "JAVA-SQL"))
run("java", "Clean.java", """import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;

class Clean {
    void lookup(Connection db, String username) throws Exception {
        try (PreparedStatement query = db.prepareStatement("SELECT name FROM users WHERE name=?")) {
            query.setString(1, username);
            query.executeQuery();
        }
    }
    byte[] resetToken() {
        byte[] value = new byte[32];
        new SecureRandom().nextBytes(value);
        return value;
    }
}
""", clean=True)
_, java_containment = run("java", "LexicalPath.java", """import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

class LexicalPath {
    private static final Path BASE_DIR = Paths.get("/app/data").toAbsolutePath().normalize();
    String readFile(String filename) throws Exception {
        Path target = BASE_DIR.resolve(filename).normalize();
        if (!target.startsWith(BASE_DIR)) {
            throw new SecurityException("Invalid file path");
        }
        return Files.readString(target);
    }
}
""", ("JAVA-FILE-PATH",), clean=True)
assert java_containment["JAVA-FILE-PATH"]["security"]["status"] == "potential"
_, javascript = run("javascript", "review.mjs", """import { exec as run } from 'node:child_process';
function submit(req, res, db) {
    db.query(req.query.name);
    run(req.body.command);
    fetch(req.query.url);
    res.send(req.body.preview);
}
const value = new URLSearchParams(location.search).get('name');
document.body.innerHTML = value;
""", ("JS-SQL", "JS-COMMAND", "JS-SSRF", "JS-REFLECTED-XSS", "JS-DOM-XSS"))
assert javascript["JS-DOM-XSS"]["security"]["status"] == "traced"
assert javascript["JS-DOM-XSS"]["line_start"] == 9
run("javascript", "clean.js", """const { execFile } = require('node:child_process');
module.exports = function inspect(req, res, db) {
    db.query("SELECT name FROM users WHERE name=$1", [req.query.name]);
    if (req.query.command === "status") execFile("app-tool", ["status"]);
    res.json({ value: req.query.name });
};
""", clean=True, parser_suffix=".cjs")
run("javascript", "component.jsx", "export const element = <div>Sample</div>;\n", clean=True)
_, browser_only = run("javascript", "browser.js", "fetch(location.href);\n", clean=True)
assert "JS-SSRF" not in browser_only
run("javascript", "incomplete.js", "export const element = {", incomplete=True)
print("Verified all five full analyzer pipelines, line anchors and matched controls.", flush=True)
