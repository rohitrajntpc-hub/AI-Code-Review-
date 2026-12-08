"""Reproducible, static-only corpus with matched risky and clean source shapes."""

import hashlib
import json
from collections import Counter
from dataclasses import dataclass
from time import perf_counter

from app.analyzers.native_security import scan as scan_native
from app.analyzers.python_security import scan as scan_python


@dataclass(frozen=True)
class Family:
    language: str
    rule: str
    severity: str
    risky: str
    clean: str


FAMILIES = (
    Family("python", "flow-credential", "high",
           "    api_key = 'synthetic-example-value'  # EXPECT",
           "    api_key = config.get('api_key')"),
    Family("python", "flow-path", "medium",
           "    return open(value)  # EXPECT",
           "    return open('bundled-readonly.txt')"),
    Family("python", "flow-sql", "high",
           "    return cursor.execute(value)  # EXPECT",
           "    return cursor.execute('SELECT name FROM sample WHERE id = ?', (value,))"),
    Family("python", "flow-archive", "medium",
           "    with tarfile.open(value) as archive:\n        archive.extractall()  # EXPECT",
           "    with tarfile.open(value) as archive:\n        archive.extractall(filter='data')"),
    Family("python", "flow-amount", "medium",
           "    if balance >= amount:\n        balance -= amount  # EXPECT",
           "    if amount < 0:\n        raise ValueError('invalid amount')\n"
           "    if balance >= amount:\n        balance -= amount"),
    Family("python", "flow-logging", "medium",
           "    print(api_key)  # EXPECT",
           "    print('review completed')"),
    Family("python", "flow-logging", "medium",
           '    logging.warning(f"Credential: {api_key}")  # EXPECT',
           '    logging.warning("Action recorded")'),
    Family("python", "flow-regex-repeat", "medium",
           '    return re.match(r"(a+)+$", value)  # EXPECT',
           '    return re.match(r"a+$", value)'),
    Family("python", "flow-token-presence", "high",
           "    if token:  # EXPECT\n        return True\n    return False",
           "    return verifier.verify(token)"),
    Family("python", "flow-amount", "medium",
           "    if balance >= amount:\n        return balance - amount  # EXPECT\n    return balance",
           "    if amount < 0:\n        raise ValueError('invalid amount')\n"
           "    if balance >= amount:\n        return balance - amount\n    return balance"),
    Family("cpp", "CPP-UNSAFE-COPY", "high",
           "char output[8]; strcpy(output, value); /* EXPECT */",
           'char output[8]; strcpy(output, "fixed");'),
    Family("cpp", "CPP-FORMAT", "high",
           "printf(value); /* EXPECT */", 'printf("%s", value);'),
    Family("cpp", "CPP-SHELL", "high",
           "system(value); /* EXPECT */", 'printf("%s", value);'),
    Family("cpp", "CPP-BOUNDS", "high",
           "int output[2] = {0, 1}; output[4] = 0; /* EXPECT */",
           "int output[2] = {0, 1}; output[1] = 0;"),
    Family("cpp", "CPP-DIVIDE", "high",
           "int n = 10 / 0; /* EXPECT */", "int n = 10 / 2;"),
    Family("cpp", "CPP-CREDENTIAL", "high",
           'const char* api_key = "synthetic-example-value"; /* EXPECT */',
           'const char* api_key = getenv("REVIEW_EXAMPLE");'),
    Family("java", "JAVA-SQL", "high",
           "statement.executeQuery(value); /* EXPECT */",
           'statement.executeQuery("SELECT name FROM sample");'),
    Family("java", "JAVA-SHELL", "high",
           "Runtime.getRuntime().exec(value); /* EXPECT */", "System.out.println(value);"),
    Family("java", "JAVA-DESERIALIZE", "high",
           "input.readObject(); /* EXPECT */", "System.out.println(value);"),
    Family("java", "JAVA-HASH", "medium",
           'MessageDigest.getInstance("MD5"); /* EXPECT */',
           'MessageDigest.getInstance("SHA-256");'),
    Family("java", "JAVA-EXECUTION", "high",
           "engine.eval(value); /* EXPECT */", "System.out.println(value);"),
    Family("java", "JAVA-FILE-PATH", "medium",
           'new File("archive/" + value); /* EXPECT */',
           'new File("bundled-readonly.txt");'),
    Family("java", "JAVA-RANDOM", "medium",
           "Random r = new Random(); int token = r.nextInt(); /* EXPECT */",
           "SecureRandom r = new SecureRandom(); int token = r.nextInt();"),
    Family("java", "JAVA-SSRF", "high",
           "URL destination = new URL(value); destination.openConnection(); /* EXPECT */",
           'URL destination = new URL("https://example.invalid/"); destination.openConnection();'),
    Family("java", "JAVA-TOKEN-PRESENCE", "high",
           "if (token != null) { service.reset(); } /* EXPECT */",
           "if (verifier.verify(token)) { service.reset(); }"),
    Family("java", "JAVA-AUTHORIZATION", "medium",
           'if (role.equals("admin")) { service.reset(); } /* EXPECT */',
           'if (identity.hasTrustedRole("admin")) { service.reset(); }'),
)


def make_source(family, body, case):
    ordinal, layout = divmod(case, 4)
    if family.language == "python":
        base = "import logging\nimport re\nimport tarfile\n"
        name = "reset_password" if family.rule == "flow-token-presence" else "review"
        header = f"def {name}_{ordinal}(value, cursor, config, balance, amount, api_key, token, verifier):\n"
        cases = {
            0: body,
            1: "    ignored = 'print(api_key) and archive.extractall()'\n" + body,
            2: "    if value is not None:\n" + "\n".join("    " + line for line in body.splitlines()),
            3: "    # cursor.execute(value) and open(value)\n\n" + body.replace("    ", "\t").expandtabs(8),
        }
        return base + header + cases[layout] + "\n"
    if family.language in {"c", "cpp"}:
        base = "#include <cstdio>\n#include <cstring>\n#include <cstdlib>\n"
        header = f"void review_{ordinal}(const char* value) {{\n"
        if family.language == "c":
            base = "#include <stdio.h>\n#include <string.h>\n#include <stdlib.h>\n"
            header = f"void review_c_{ordinal}(const char* value) {{\n"
    else:
        base = ("import java.io.*;\nimport java.sql.*;\nimport java.security.*;\nimport java.util.*;\n"
                "import java.net.URL;\nimport javax.script.*;\n")
        name = "checkAccess" if family.rule in {"JAVA-TOKEN-PRESENCE", "JAVA-AUTHORIZATION"} else "check"
        header = (f"class Review{ordinal} {{ void {name}(String value, Statement statement, "
                  "ObjectInputStream input, ScriptEngine engine, String token, String role) throws Exception {\n")
    wrap = {
        0: body,
        1: '// Runtime.getRuntime().exec(value); printf(value);\n' + body,
        2: "if (value != " + {"cpp": "nullptr", "c": "NULL", "java": "null"}[family.language] + ") {\n" + body + "\n}",
        3: '/* ignored sensitive-shaped token: api_key */\n  ' + body + "\n",
    }
    return base + header + wrap[layout] + ("\n}\n" if family.language in {"c", "cpp"} else "\n} }\n")


def check(family, source, risky):
    if family.language == "python":
        syntax_ok, findings = scan_python(source)
        assert syntax_ok, f"Invalid synthetic fixture for {family.rule}"
    else:
        findings = scan_native(f"{family.language}-security", source)
    matching = [item for item in findings if item.rule_id == family.rule]
    if risky:
        line = next(number for number, text in enumerate(source.splitlines(), 1) if "EXPECT" in text)
        assert any(item.line_start == line and item.severity == family.severity
                   and item.security and item.security.impact and item.security.remediation
                   for item in matching), (family.language, family.rule, line, [(i.rule_id, i.line_start) for i in findings])
    else:
        assert not findings, (family.language, family.rule, [item.rule_id for item in findings])
    return tuple(sorted((item.rule_id, item.severity, item.line_start) for item in findings))


def run_corpus(variants=1200, repetitions=256):
    started = perf_counter()
    unique = set()
    counts = Counter()
    distributions = Counter()
    for family in FAMILIES:
        for case in range(variants):
            for risky, template in ((True, family.risky), (False, family.clean)):
                body = template.replace("synthetic-example-value", f"synthetic-credential-{case}")
                source = make_source(family, body, case)
                check(family, source, risky)
                unique.add(hashlib.sha256(source.encode()).hexdigest())
                counts[family.language] += 1
                distributions["risky" if risky else "clean"] += 1
    for case in range(repetitions):
        family = FAMILIES[case % len(FAMILIES)]
        source = make_source(family, family.risky.replace("synthetic-example-value", "synthetic-credential-0"), 0)
        assert check(family, source, True) == check(family, source, True)
    return {
        "variant_cases": sum(counts.values()), "unique_source_texts": len(unique),
        "repeat_cases": repetitions, "by_language": dict(counts), "by_expected_label": dict(distributions),
        "rule_families": len(FAMILIES), "seconds": round(perf_counter() - started, 3),
    }


if __name__ == "__main__":
    print(json.dumps(run_corpus(), indent=2))
