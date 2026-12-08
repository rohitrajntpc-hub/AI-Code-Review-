"""Ground truth for Round 5. This module has no analyzer dependencies."""

import ast
import hashlib
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Scenario:
    key: str
    category: str
    cwe: int
    severity: str
    risk: str
    control: str
    split: str = "development"
    ambiguous: bool = False


def scenario(key, category, cwe, severity, risk, control, split="development", *, ambiguous=False):
    return Scenario(key, category, cwe, severity, risk, control, split, ambiguous)


def native_scenarios(language):
    cpp = language == "cpp"
    allocation = "int* destination = new int(12);" if cpp else "int* destination = malloc(sizeof *destination);"
    release = "delete destination;" if cpp else "free(destination);"
    return (
        scenario("format", "Format string", 134, "high", "printf(value);", 'printf("%s", value);'),
        scenario("copy", "Buffer overflow", 120, "high", "char destination[8];\nstrcpy(destination, value);",
                 'char destination[8];\nsnprintf(destination, sizeof destination, "%s", value);'),
        scenario("shell", "Command injection", 78, "high", "system(value);", "puts(value);"),
        scenario("bounds", "Array out of bounds", 129, "high", "int slots[2] = {0, 1};\nslots[3] = 1;",
                 "int slots[2] = {0, 1};\nslots[1] = 1;"),
        scenario("credential", "Hardcoded credentials", 798, "high", 'const char* api_key = "synthetic-fixture";',
                 'const char* api_key = getenv("BENCHMARK_API_KEY");'),
        scenario("unbounded", "Unbounded input", 242, "high", 'char destination[8];\nscanf("%s", destination);',
                 'char destination[8];\nscanf("%7s", destination);'),
        scenario("reused_pointer", "Use after free", 416, "high",
                 f"{allocation}\n{release}\nprintf(\"%d\", *destination);",
                 f"{allocation}\n{release}\nputs(\"released\");", "validation"),
        scenario("zero_divisor", "Division by zero", 369, "high", "int temp = mode0 / 0;",
                 "int temp = mode0 / 2;", "validation"),
        scenario("released_twice", "Double free", 415, "high", f"{allocation}\n{release}\n{release}",
                 f"{allocation}\n{release}\ndestination = {'nullptr' if cpp else 'NULL'};", "evaluation"),
        scenario("null_dereference", "Null pointer dereference", 476, "high",
                 f"int* pointer = {'nullptr' if cpp else 'NULL'};\nprintf(\"%d\", *pointer);",
                 "int item = mode0;\nint* pointer = &item;\nprintf(\"%d\", *pointer);", "evaluation"),
        scenario("signed_limit", "Integer overflow", 190, "high", "int largest = INT_MAX;\nint overflow = largest + 1;",
                 "int largest = INT_MAX;\nint result = largest - 1;", "evaluation"),
        scenario("heap_boundary", "Heap overflow", 122, "high",
                 ("int* cells = new int[2];\ncells[2] = 1;\ndelete[] cells;" if cpp else
                  "int* cells = malloc(2 * sizeof *cells);\nif (!cells) return;\ncells[2] = 1;\nfree(cells);"),
                 ("int* cells = new int[2];\ncells[1] = 1;\ndelete[] cells;" if cpp else
                  "int* cells = malloc(2 * sizeof *cells);\nif (!cells) return;\ncells[1] = 1;\nfree(cells);"),
                 "evaluation"),
        scenario("shared_guard", "Improper input validation", 20, "medium",
                 "int allowed = policy_validate(value);\nif (allowed) { puts(value); }",
                 'puts("policy result withheld");', "evaluation", ambiguous=True),
    )


def hardening_scenarios(language):
    if language not in {"c", "cpp"}:
        return SCENARIOS[language]
    cpp = language == "cpp"
    initialize = "int* cells = new int[2];" if cpp else "int* cells = malloc(2 * sizeof *cells);\nif (!cells) return;"
    release = "delete[] cells;" if cpp else "free(cells);"
    return (*SCENARIOS[language],
            scenario("heap_read", "Out-of-bounds read", 125, "high",
                     f'{initialize}\nprintf("%d", cells[2]); {release}',
                     f'{initialize}\ncells[1] = 1; printf("%d", cells[1]); {release}', "evaluation"),
            scenario("secret_stdout", "Sensitive output", 532, "medium",
                     "const char* api_secret = value;\nputs(api_secret);", 'puts("review finished");', "evaluation"))

SCENARIOS = {
    "c": native_scenarios("c"),
    "cpp": native_scenarios("cpp"),
    "python": (
        scenario("query", "SQL injection", 89, "high", "cursor.execute('SELECT name FROM sample WHERE name=' + value)",
                 "cursor.execute('SELECT name FROM sample WHERE name=?', (value,))"),
        scenario("shell", "Command injection", 78, "high", "subprocess.run(value, shell=True)",
                 "subprocess.run(['/usr/bin/printf', '%s', value], shell=False, timeout=2)"),
        scenario("parse", "Unsafe deserialization", 502, "high", "pickle.loads(value)",
                 "json.loads(value)"),
        scenario("path", "Path traversal", 22, "medium", "path = pathlib.Path('/srv/example') / value\npath.read_text()",
                 "pathlib.Path('/srv/example/readme.txt').read_text()"),
        scenario("credential", "Hardcoded credentials", 798, "high", "api_key = 'synthetic-benchmark-key'",
                 "api_key = os.environ.get('BENCHMARK_API_KEY')"),
        scenario("logging", "Sensitive output", 532, "medium", "logging.warning('Review credential %s', password)",
                 "logging.warning('Review completed')"),
        scenario("reset_gate", "Improper authentication", 640, "high", "if token:\n    return True",
                 "return verifier.verify(token)", "validation"),
        scenario("repeat", "Resource exhaustion", 1333, "medium", "re.fullmatch(r'(a+)+', value)",
                 "re.fullmatch(r'a{1,16}', value)", "validation"),
        scenario("network", "SSRF", 918, "high", "requests.get(value, timeout=2)",
                 "requests.get('https://example.invalid/status', timeout=2)", "evaluation"),
        scenario("temp", "Insecure temporary files", 377, "medium",
                 "target = '/tmp/' + str(os.getpid()) + '.txt'\nopen(target, 'w')",
                 "tempfile.NamedTemporaryFile(mode='w')", "evaluation"),
        scenario("random", "Weak random tokens", 338, "medium", "return str(random.randint(100000, 999999))",
                 "return secrets.token_urlsafe(32)", "evaluation"),
        scenario("cross_module", "Insecure file handling", 22, "medium", "return service.read_checked(value)",
                 "return pathlib.Path('/srv/assets/logo.txt').read_text()", "evaluation", ambiguous=True),
    ),
    "java": (
        scenario("query", "SQL injection", 89, "high", 'statement.executeQuery("SELECT name FROM sample WHERE name=" + value);',
                 'statement.executeQuery("SELECT name FROM sample");'),
        scenario("object_input", "Unsafe deserialization", 502, "high", "input.readObject();", "input.read();"),
        scenario("shell", "Command injection", 78, "high", "Runtime.getRuntime().exec(value);",
                 'System.out.println("completed");'),
        scenario("path", "Path traversal", 22, "medium", 'Files.readString(Path.of("/srv/assets/" + value));',
                 'Files.readString(Path.of("/srv/assets/logo.txt"));'),
        scenario("credential", "Hardcoded credentials", 798, "high", 'String api_key = "synthetic-fixture";',
                 'String api_key = System.getenv("BENCHMARK_API_KEY");'),
        scenario("logging", "Sensitive output", 532, "medium", "System.out.println(password);",
                 'System.out.println("completed");'),
        scenario("hash", "Insecure cryptography", 328, "medium", 'MessageDigest.getInstance("MD5");',
                 'MessageDigest.getInstance("SHA-256");', "validation"),
        scenario("random", "Weak random tokens", 338, "medium", "Random random = new Random(); int token = random.nextInt();",
                 "SecureRandom random = new SecureRandom(); int token = random.nextInt();", "validation"),
        scenario("tls", "Insecure TLS configuration", 295, "medium", "parameters.setEndpointIdentificationAlgorithm(null);",
                 'parameters.setEndpointIdentificationAlgorithm("HTTPS");', "evaluation"),
        scenario("role", "Improper authorization", 862, "medium", 'if (role.equals("admin")) { return; }',
                 'if (identity.hasTrustedRole("admin")) { return; }', "evaluation"),
        scenario("network", "SSRF", 918, "high", "URL destination = new URL(value);\ndestination.openConnection();",
                 'URL destination = new URL("https://example.invalid/");\ndestination.openConnection();', "evaluation"),
        scenario("cross_service", "Improper authentication", 287, "medium", "service.checkToken(value);",
                 'System.out.println("no token material");', "evaluation", ambiguous=True),
    ),
    "javascript": (
        scenario("dom", "Cross-site scripting", 79, "high", "document.body.innerHTML = value;",
                 "document.body.textContent = value;"),
        scenario("shell", "Command injection", 78, "high", "exec(value);",
                 'execFile("app-tool", ["status"], {shell: false});'),
        scenario("query", "SQL injection", 89, "high", 'db.query("SELECT id FROM sample WHERE name=" + value);',
                 'db.query("SELECT id FROM sample WHERE name=$1", [value]);'),
        scenario("evaluator", "Unsafe eval", 95, "high", "eval(value);", "JSON.parse(value);"),
        scenario("key_write", "Prototype pollution", 1321, "high", "target[value] = 1;",
                 "const table = Object.create(null); table[value] = 1;"),
        scenario("credential", "Hardcoded credentials", 798, "high", 'const apiKey = "synthetic-fixture";',
                 "const apiKey = process.env.BENCHMARK_API_KEY;"),
        scenario("random", "Weak random tokens", 338, "medium", "return Math.random();",
                 "return crypto.randomUUID();", "validation"),
        scenario("logging", "Sensitive output", 532, "medium", "console.info(password);",
                 'console.info("review completed");', "validation"),
        scenario("path", "Path traversal", 22, "medium", "fs.readFileSync(value);",
                 'fs.readFileSync("assets/logo.txt");', "evaluation"),
        scenario("network", "SSRF", 918, "medium", "fetch(value);",
                 'fetch("https://example.invalid/status", { redirect: "error" });', "evaluation"),
        scenario("token", "Improper authentication", 347, "high", "return jwt.decode(value);",
                 'return jwt.verify(value, trustedKey, { algorithms: ["RS256"] });', "evaluation"),
        scenario("middleware", "Insecure file handling", 434, "medium", "return service.upload(req);",
                 'res.json({ status: "ready" });', "evaluation", ambiguous=True),
    ),
}

EXTENSIONS = {"python": "py", "javascript": "mjs", "java": "java", "c": "c", "cpp": "cpp"}
SPLITS = {"development": 60, "validation": 20, "evaluation": 20}
TOKEN = re.compile(r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(?://[^\n]*|/\*[\s\S]*?\*/)|\w+|[^\s]""")


def indent(block, width):
    return "\n".join(" " * width + line if line else line for line in block.splitlines())


def header(language, key):
    if language == "python":
        name = "reset_password" if key in {"reset_gate", "random"} else "review"
        return ("import os, json, re, logging, pathlib, pickle, tempfile, random, secrets, subprocess, requests\n"
                f"def {name}(input_value, cursor, password, token, verifier, service, mode0, mode1, mode2, mode3):")
    if language == "javascript":
        return ('import fs from "node:fs";\nimport {exec, execFile} from "node:child_process";\n'
                'export function resetToken(req, res, db, jwt, trustedKey, target, service, password, mode0, mode1, mode2, mode3) {')
    if language == "java":
        name = "checkAccess" if key == "role" else "resetToken" if key == "random" else "review"
        return ("import java.io.*;\nimport java.net.*;\nimport java.nio.file.*;\nimport java.sql.*;\n"
                "import java.security.*;\nimport java.util.*;\nimport javax.net.ssl.SSLParameters;\n"
                f"class Review {{ Object {name}(String inputValue, Statement statement, ObjectInputStream input, "
                "String password, String role, Identity identity, Service service, SSLParameters parameters, "
                "int mode0, int mode1, int mode2, int mode3) throws Exception {")
    includes = ("#include <climits>\n#include <cstdlib>\n#include <cstdio>\n#include <cstring>\n"
                if language == "cpp" else "#include <limits.h>\n#include <stdlib.h>\n#include <stdio.h>\n#include <string.h>\n")
    return (includes + "extern int policy_validate(const char*);\n"
            "void review(const char* input_value, int mode0, int mode1, int mode2, int mode3) {")


def guards(seed, base=0):
    operations = ("<", ">", "<=", ">=", "==", "!=")
    items = []
    for index in range(4):
        digit, seed = seed % 32, seed // 32
        items.append(f"mode{index} {operations[digit % 6]} {base + digit - 16}")
    return items


def build_source(language, item, risky, ordinal, guard_base=0):
    # A permutation distributes a family across meaningful input conditions,
    # data transformations and control structures without changing identifiers.
    encoded = (104729 * ordinal + 94919) % (32 ** 4 * 32)
    limits = guards(encoded, guard_base)
    data_mode = (encoded // 32 ** 4) % 4
    style = (encoded // (32 ** 4 * 4)) % 8
    raw = {
        "python": ["input_value", "input_value.strip()", "str(input_value)", "input_value[:64]"],
        "javascript": ["req.query.value", "String(req.body.value)", "req.query.value.trim()", "req.headers.value"],
        "java": ["inputValue", "inputValue.trim()", "String.valueOf(inputValue)", "inputValue + \"\""],
        "c": ["input_value", "input_value + 0", "input_value[0] ? input_value + 1 : input_value",
              "input_value[0] && input_value[1] ? input_value + 2 : input_value"],
        "cpp": ["input_value", "input_value + 0", "input_value[0] ? input_value + 1 : input_value",
                "input_value[0] && input_value[1] ? input_value + 2 : input_value"],
    }[language][data_mode]
    declaration = {"python": "", "javascript": "const ", "java": "String ", "c": "const char* ", "cpp": "const auto* "}[language]
    semicolon = "" if language == "python" else ";"
    code = item.risk if risky else item.control
    if language == "cpp":
        code = re.sub(r"\b(printf|puts|snprintf|strcpy|system|scanf|getenv)\(", r"std::\1(", code)
    lines = code.splitlines()
    anchor_index = len(lines) - 1
    if lines[0].startswith(("if token:", "if (role.")):
        anchor_index = 0
    lines[anchor_index] += "  # R5_SITE" if language == "python" else " // R5_SITE"
    if language == "java":
        lines = [line.replace("{ return; }", "{ return null; }") for line in lines]
    body = f"{declaration}value = {raw}{semicolon}\n" + "\n".join(lines)
    python = language == "python"
    if style == 6:
        iterations = 1 + encoded % 4
        loop = f"for repeat_index in range({iterations}):" if python else f"for (int repeat_index = 0; repeat_index < {iterations}; repeat_index++) {{"
        if language == "javascript":
            loop = loop.replace("int repeat_index", "let repeat_index")
        body = loop + "\n" + indent(body, 4) + ("" if python else "\n}")
    elif style == 7:
        if python:
            body = "try:\n" + indent(body, 4) + "\nfinally:\n    pass"
        elif language in {"java", "javascript"}:
            body = "try {\n" + indent(body, 4) + "\n} finally {}"
        else:
            body = "do {\n" + indent(body, 4) + "\n} while (0);"
    joiner = " and " if python else " && "
    if style % 4 == 0:
        blocks = [limits]
    elif style % 4 == 1:
        blocks = [[limits[0]], limits[1:]]
    elif style % 4 == 2:
        blocks = [limits[:2], limits[2:]]
    else:
        blocks = [[guard] for guard in limits]
    if style >= 4:
        first = blocks.pop(0)
        if python:
            prefix = f"if not ({joiner.join(first)}):\n    return\n"
        else:
            prefix = f"if (!({joiner.join(first)})) {{ return{' null' if language == 'java' else ''}; }}\n"
    else:
        prefix = ""
    for group in reversed(blocks):
        condition = joiner.join(group)
        body = (f"if {condition}:\n{indent(body, 4)}" if python
                else f"if ({condition}) {{\n{indent(body, 4)}\n}}")
    suffix = {"python": "", "java": "\n    return null;\n}}\n"
              "interface Identity { boolean hasTrustedRole(String role); }\n"
              "interface Service { void checkToken(String value); }",
              "javascript": "\n}", "c": "\n}", "cpp": "\n}"}[language]
    provisional = header(language, item.key) + "\n" + indent(prefix + body, 4) + suffix + "\n"
    site = next(number for number, line in enumerate(provisional.splitlines(), 1) if "R5_SITE" in line)
    source = provisional.replace("  # R5_SITE", "").replace(" // R5_SITE", "")
    if python:
        parsed = ast.parse(source)
        representation = ast.dump(parsed, annotate_fields=False)
    else:
        representation = " ".join(token for token in TOKEN.findall(source) if not token.startswith(("//", "/*")))
    return source, site, hashlib.sha256((language + "\0" + representation).encode()).hexdigest(), {
        "flow_variant": data_mode, "control_variant": style, "method": "guarded-data-flow-grammar",
    }
