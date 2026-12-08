"""Bounded, intraprocedural evidence from the Python AST. Source is never executed."""

import ast
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from app.analyzers.credentials import PLACEHOLDER, sensitive
from app.analyzers.native_security import CUSTOM
from app.analyzers.security_rules import RULES, Rule
from app.schemas.review import EvidenceStep, Finding

REQUEST_FIELDS = ("args", "form", "values", "query_params", "path_params", "GET", "POST", "body")
REQUEST_METHODS = ("get_json", "json", "body")
HTTP_CLIENTS = ("requests", "httpx", "urllib.request")
HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "urlopen"}
PROCESS_CALLS = {"subprocess.run", "subprocess.Popen", "subprocess.call",
                 "subprocess.check_output", "subprocess.check_call"}
BUILTIN_SINKS_AND_SOURCES = {"input", "int", "str", "bytes", "open", "eval", "exec"}
ARCHIVE_RULE = Rule("Bulk archive extraction requires destination and member checks", "CWE-22", "A01",
                    "Untrusted archive members can affect unintended files or consume extraction resources.",
                    "The archive must be attacker-controlled and its members or destination insufficiently restricted.",
                    "Use an isolated destination, validate member paths and links, and enforce extraction limits.")


@dataclass(frozen=True)
class Flow:
    steps: tuple[EvidenceStep, ...]
    numeric: bool = False
    proven: bool = True


def step(node, kind, label):
    return EvidenceStep(line=node.lineno, kind=kind, label=label)


def nested_repetition(pattern: str) -> bool:
    """Recognize nested unbounded repetition without compiling or matching the pattern."""
    groups, escaped, character_class = [], False, False
    for index, character in enumerate(pattern[:1024]):
        if escaped:
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == "[":
            character_class = True
        elif character_class:
            if character == "]":
                character_class = False
        elif character == "(":
            groups.append(False)
        elif character in "*+" and groups:
            groups[-1] = True
        elif character == ")" and groups:
            repeated = groups.pop()
            outer_repeat = pattern[index + 1:index + 2] in ("*", "+")
            if repeated and outer_repeat:
                return True
            if repeated and groups:
                groups[-1] = True
    return False


class Scanner(ast.NodeVisitor):
    def __init__(self):
        self.aliases: dict[str, str] = {}
        self.values: dict[str, Flow] = {}
        self.findings: list[Finding] = []
        self.nonnegative: set[str] = set()
        self.secrets: set[str] = set()
        self.output_streams: set[str] = set()
        self.method = ""
        self.checks: set[str] = set()

    def secret_value(self, node):
        if isinstance(node, ast.Name):
            return node.id in self.secrets or sensitive(node.id)
        if isinstance(node, ast.Attribute):
            return sensitive(node.attr)
        if isinstance(node, (ast.JoinedStr, ast.FormattedValue, ast.BinOp, ast.Tuple, ast.List,
                             ast.Dict, ast.keyword, ast.Subscript)):
            return any(self.secret_value(child) for child in ast.iter_child_nodes(node))
        return False

    def name(self, node):
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.name(node.value)
            return f"{base}.{node.attr}" if base else ""
        return ""

    def origin(self, node):
        if isinstance(node, ast.Attribute):
            name = self.name(node)
            if any(name == f"{root}.{field}" for root in ("request", "flask.request")
                   for field in REQUEST_FIELDS):
                return Flow((step(node, "source", "HTTP request input"),))
        if isinstance(node, ast.Call):
            name = self.name(node.func)
            if name == "input":
                return Flow((step(node, "source", "Interactive input"),))
            if any(name == f"{root}.{method}" for root in ("request", "flask.request")
                   for method in REQUEST_METHODS):
                return Flow((step(node, "source", "HTTP request body"),))
        return None

    def flow(self, node):
        if isinstance(node, ast.Name):
            return self.values.get(node.id)
        if origin := self.origin(node):
            return origin
        if isinstance(node, ast.Call):
            name = self.name(node.func)
            if isinstance(node.func, ast.Attribute) and node.func.attr in {
                "get", "strip", "format", "lower", "upper", "decode", "encode", "replace",
                "format_map", "resolve",
            }:
                children = [node.func.value, *node.args]
            elif name in {"str", "int", "bytes", "pathlib.Path", "os.path.join", "sqlalchemy.text", "<local>"}:
                children = node.args
            else:
                return None
            inherited = self.combine(children)
            return Flow(inherited.steps, name == "int", inherited.proven) if inherited else None
        if isinstance(node, (ast.BinOp, ast.JoinedStr, ast.FormattedValue, ast.Subscript,
                             ast.List, ast.Tuple, ast.Dict, ast.IfExp, ast.UnaryOp)):
            return self.combine(ast.iter_child_nodes(node))
        return None

    def combine(self, nodes):
        flows = [flow for node in nodes if (flow := self.flow(node))]
        if not flows:
            return None
        first = next((flow for flow in flows if flow.proven), flows[0])
        return Flow(first.steps, all(value.numeric for value in flows), first.proven)

    def visit_Import(self, node):
        for alias in node.names:
            key = alias.asname or alias.name.split(".")[0]
            self.aliases[key] = alias.name if alias.asname else key
            self.values.pop(key, None)

    def visit_ImportFrom(self, node):
        if node.level == 0 and node.module:
            for alias in node.names:
                key = alias.asname or alias.name
                self.aliases[key] = f"{node.module}.{alias.name}"
                self.values.pop(key, None)

    def assign(self, target, flow):
        if isinstance(target, ast.Name):
            self.nonnegative.discard(target.id)
            self.aliases.pop(target.id, None)
            for alias, value in tuple(self.aliases.items()):
                if value in {f"@canonical-path:{target.id}", f"@contained:{target.id}"}:
                    self.aliases.pop(alias)
            if target.id in BUILTIN_SINKS_AND_SOURCES:
                self.aliases[target.id] = "<local>"
            self.values.pop(target.id, None)
            if flow:
                self.values[target.id] = Flow(
                    (*flow.steps[:7], step(target, "propagation", "Assigned intermediate value")),
                    flow.numeric,
                    flow.proven,
                )
        elif isinstance(target, (ast.Tuple, ast.List)):
            for member in target.elts:
                self.assign(member, flow)

    def visit_Assign(self, node):
        self.visit(node.value)
        flow = self.flow(node.value)
        for target in node.targets:
            self.assign_value(target, node.value, flow)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self.visit(node.value)
            self.assign_value(node.target, node.value, self.flow(node.value))

    def assign_value(self, target, node, flow):
        self.assign(target, flow)
        if not isinstance(target, ast.Name):
            return
        self.checks.add("PY-CREDENTIAL-ASSIGNMENT")
        known_secret = self.secret_value(node)
        self.secrets.discard(target.id)
        if known_secret:
            self.secrets.add(target.id)
        is_stream = (
            isinstance(node, ast.Call) and self.name(node.func) in {"open", "builtins.open", "io.open"}
            or self.name(node) in {"sys.stdout", "sys.stderr"}
            or isinstance(node, ast.Name) and node.id in self.output_streams
        )
        self.output_streams.discard(target.id)
        if is_stream:
            self.output_streams.add(target.id)
        if isinstance(node, ast.Call):
            alias = {"zipfile.ZipFile": "@zip", "tarfile.open": "@tar", "tarfile.TarFile": "@tar"}.get(self.name(node.func))
            if (self.name(node.func) == "re.compile" and node.args and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str) and nested_repetition(node.args[0].value)):
                alias = "@regex-repeat"
            if alias:
                self.aliases[target.id] = alias
            if isinstance(node.func, ast.Attribute) and node.func.attr == "resolve":
                origin = node.func.value
                if (isinstance(origin, ast.Call) and self.name(origin.func) == "pathlib.Path"
                        and len(origin.args) == 1 and isinstance(origin.args[0], ast.Constant)):
                    self.aliases[target.id] = "@canonical-root"
                elif isinstance(origin, ast.BinOp) and isinstance(origin.op, ast.Div) and isinstance(origin.left, ast.Name):
                    base = origin.left.id
                    if self.aliases.get(base) == "@canonical-root":
                        self.aliases[target.id] = f"@canonical-path:{base}"
        if self.predictable_temp(node):
            self.aliases[target.id] = "@predictable-temp"
        if (sensitive(target.id) and isinstance(node, ast.Constant) and isinstance(node.value, str)
                and node.value.strip().casefold() not in PLACEHOLDER):
            self.secrets.add(target.id)
            self.emit(node, "credential", RULES["credential"], "high", pattern=True)

    def visit_With(self, node):
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars:
                self.assign_value(item.optional_vars, item.context_expr, self.flow(item.context_expr))
        for statement in node.body:
            self.visit(statement)

    visit_AsyncWith = visit_With

    def predictable_temp(self, node):
        if node is None or not isinstance(node, (ast.BinOp, ast.JoinedStr, ast.Call)):
            return False
        pieces = list(ast.walk(node))
        return (any(isinstance(part, ast.Constant) and isinstance(part.value, str)
                    and part.value.startswith(("/tmp/", "/var/tmp/")) for part in pieces)
                and any(isinstance(part, ast.Call) and self.name(part.func) == "os.getpid" for part in pieces))

    def visit_AugAssign(self, node):
        self.visit(node.value)
        self.assign(node.target, self.combine([node.target, node.value]))

    def visit_FunctionDef(self, node):
        values, aliases, nonnegative = self.values, self.aliases, self.nonnegative
        method, secrets, streams = self.method, self.secrets, self.output_streams
        self.values, self.aliases = {}, dict(aliases)
        self.nonnegative = set()
        self.secrets = set(secrets)
        self.output_streams = set(streams)
        self.method = node.name.casefold()
        arguments = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs,
                     node.args.vararg, node.args.kwarg]
        for argument in arguments:
            if argument:
                self.aliases.pop(argument.arg, None)
                self.secrets.discard(argument.arg)
                self.output_streams.discard(argument.arg)
                if argument.arg in BUILTIN_SINKS_AND_SOURCES:
                    self.aliases[argument.arg] = "<local>"
                self.values[argument.arg] = Flow(
                    (step(argument, "source", "Function parameter with unknown caller trust"),), proven=False
                )
        for statement in node.body:
            self.visit(statement)
        self.values, self.aliases, self.nonnegative = values, aliases, nonnegative
        self.method, self.secrets, self.output_streams = method, secrets, streams
        self.assign(ast.Name(id=node.name), None)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_If(self, node):
        self.visit(node.test)
        test = node.test
        self.checks.update({"PY-PAYMENT-BOUND", "PY-RESET-TOKEN-GATE"})
        if ("reset" in self.method and ("password" in self.method or "token" in self.method)
                and isinstance(test, ast.Name) and "token" in test.id.casefold()
                and any(isinstance(statement, ast.Return) for statement in node.body)):
            self.emit(test, "token-presence", RULES["token-presence"], "high")
        if (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name)
                and test.left.id == "balance" and len(test.ops) == 1 and isinstance(test.ops[0], ast.GtE)
                and isinstance(test.comparators[0], ast.Name) and test.comparators[0].id == "amount"
                and "amount" not in self.nonnegative):
            for statement in node.body:
                subtraction = statement.value if isinstance(statement, ast.Return) else statement
                if (
                    isinstance(subtraction, ast.BinOp) and isinstance(subtraction.op, ast.Sub)
                    and self.name(subtraction.left) == "balance" and self.name(subtraction.right) == "amount"
                ) or (
                    isinstance(statement, ast.AugAssign) and isinstance(statement.op, ast.Sub)
                    and self.name(statement.target) == "balance" and self.name(statement.value) == "amount"
                ):
                    self.emit(statement, "amount", CUSTOM["amount"], "medium")
        original_values, original_aliases = dict(self.values), dict(self.aliases)
        original_guards = self.nonnegative.copy()
        original_secrets, original_streams = self.secrets.copy(), self.output_streams.copy()
        for statement in node.body:
            self.visit(statement)
        left_values, left_aliases, left_guards = self.values, self.aliases, self.nonnegative
        left_secrets, left_streams = self.secrets, self.output_streams
        self.values, self.aliases = original_values, original_aliases
        self.nonnegative = original_guards
        self.secrets, self.output_streams = original_secrets, original_streams
        for statement in node.orelse:
            self.visit(statement)
        # A flow can reach a sink along either branch. Branch conditions are unproven.
        right_values = self.values
        self.values = {**left_values, **right_values}
        for name in left_values.keys() & right_values.keys():
            left, right = left_values[name], right_values[name]
            first = left if left.proven else right
            self.values[name] = Flow(first.steps, left.numeric and right.numeric, first.proven)
        right_aliases = self.aliases
        self.aliases = {key: value for key, value in left_aliases.items()
                        if right_aliases.get(key) == value}
        for key in BUILTIN_SINKS_AND_SOURCES:
            if left_aliases.get(key) != right_aliases.get(key):
                self.aliases[key] = "<local>"
        self.nonnegative &= left_guards
        self.secrets |= left_secrets
        self.output_streams |= left_streams
        if (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and len(test.ops) == 1
                and isinstance(test.ops[0], (ast.Lt, ast.LtE)) and isinstance(test.comparators[0], ast.Constant)
                and type(test.comparators[0].value) is int and test.comparators[0].value == 0
                and node.body and isinstance(node.body[-1], (ast.Raise, ast.Return))):
            self.nonnegative.add(test.left.id)
        if not node.orelse and len(node.body) == 1 and isinstance(node.body[0], (ast.Raise, ast.Return)):
            self.record_path_guard(test)

    def record_path_guard(self, test):
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and isinstance(test.operand, ast.Call):
            call = test.operand
            if (isinstance(call.func, ast.Attribute) and call.func.attr == "is_relative_to"
                    and isinstance(call.func.value, ast.Name) and len(call.args) == 1 and isinstance(call.args[0], ast.Name)):
                target, base = call.func.value.id, call.args[0].id
            else:
                return
        elif isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) and len(test.values) == 2:
            equal, membership = test.values
            if not (isinstance(equal, ast.Compare) and isinstance(membership, ast.Compare)
                    and len(equal.ops) == len(membership.ops) == 1 and isinstance(equal.ops[0], ast.NotEq)
                    and isinstance(membership.ops[0], ast.NotIn) and isinstance(equal.left, ast.Name)
                    and isinstance(equal.comparators[0], ast.Name) and isinstance(membership.left, ast.Name)
                    and isinstance(membership.comparators[0], ast.Attribute)
                    and membership.comparators[0].attr == "parents"
                    and isinstance(membership.comparators[0].value, ast.Name)):
                return
            target, base = equal.left.id, equal.comparators[0].id
            if membership.left.id != base or membership.comparators[0].value.id != target:
                return
        else:
            return
        if self.aliases.get(target) == f"@canonical-path:{base}" and self.aliases.get(base) == "@canonical-root":
            self.aliases[target] = f"@contained:{base}"

    def sink(self, node):
        name = self.name(node.func)
        kwargs = {kw.arg: kw.value for kw in node.keywords}
        first = node.args[0] if node.args else None
        root, _, member = name.rpartition(".")
        if member in {"execute", "executemany", "executescript"} and root.split(".")[-1] in {
            "cursor", "conn", "connection", "db", "session"
        }:
            return "sql", first or kwargs.get("statement"), "Database query API"
        if name == "os.system" or (name in PROCESS_CALLS and
                                   isinstance(kwargs.get("shell"), ast.Constant) and
                                   kwargs["shell"].value is True):
            return "shell", first or kwargs.get("args"), "Shell execution API"
        if name in {"open", "io.open", "builtins.open", "os.open", "flask.send_file", "werkzeug.utils.send_file"}:
            return "path", first or kwargs.get("file"), "File opening API"
        if (isinstance(node.func, ast.Attribute)
                and node.func.attr in {"read_text", "read_bytes", "write_text", "write_bytes", "open"}
                and (node.func.attr != "open" or isinstance(node.func.value, ast.Call)
                     or self.name(node.func.value).startswith(("@canonical-path:", "@contained:")))):
            return "path", node.func.value, "Filesystem path API"
        if member in HTTP_METHODS and root in HTTP_CLIENTS:
            return "ssrf", first or kwargs.get("url"), "Outbound HTTP client"
        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            return "execution", first or kwargs.get("source"), "Dynamic evaluator"
        if name in {"pickle.load", "pickle.loads", "yaml.unsafe_load", "yaml.load"}:
            loader = kwargs.get("Loader", node.args[1] if len(node.args) > 1 else None)
            if name != "yaml.load" or self.name(loader) not in {"yaml.SafeLoader", "yaml.CSafeLoader"}:
                return "deserialize", first or kwargs.get("stream"), "Deserialization API"
        if root == "re" and member in {"compile", "search", "match", "fullmatch", "findall", "sub"}:
            return "regex", first or kwargs.get("pattern"), "Regular expression API"
        if name in {"jinja2.Template", "flask.render_template_string"}:
            return "template", first or kwargs.get("source"), "Template compiler"
        if root in {"ldap_conn", "ldap_connection"} and member in {"search", "search_s", "search_ext_s"}:
            index = 1 if member == "search" else 2
            filter_value = node.args[index] if len(node.args) > index else kwargs.get("search_filter")
            return "ldap", filter_value or kwargs.get("filterstr"), "Possible LDAP filter API"
        if name == "lxml.etree.XPath":
            return "xpath", first or kwargs.get("path"), "XPath compiler"
        return None

    def visit_Call(self, node):
        name = self.name(node.func)
        self.checks.update({"PY-LOCAL-SINK-DISPATCH", "PY-ARCHIVE-FILTER", "PY-SENSITIVE-OUTPUT",
                            "PY-REGEX-NESTED-REPEAT", "PY-PREDICTABLE-TEMP", "PY-SECURITY-RANDOMNESS"})
        if name in {"@zip.extractall", "@tar.extractall"} and not (
            name == "@tar.extractall" and any(
                arg.arg == "filter" and isinstance(arg.value, ast.Constant) and arg.value.value == "data"
                for arg in node.keywords
            )
        ):
            self.emit(node, "archive", ARCHIVE_RULE, "medium")
        root, _, member = name.rpartition(".")
        if (name in {"print", "builtins.print", "sys.stdout.write", "sys.stderr.write", "sys.stdout.writelines",
                     "sys.stderr.writelines", "warnings.warn", "os.write", "flask.Response",
                     "fastapi.responses.Response", "starlette.responses.Response",
                     "flask.jsonify", "fastapi.responses.JSONResponse", "starlette.responses.JSONResponse",
                     "fastapi.responses.PlainTextResponse", "starlette.responses.PlainTextResponse"}
                or (root in self.output_streams and member in {"write", "writelines"})
                or (root in {"log", "logger", "logging"}
                    and member in {"debug", "info", "warning", "error", "critical", "exception", "log"})):
            if any(self.secret_value(arg) for arg in [*node.args, *(item.value for item in node.keywords)]):
                self.emit(node, "logging", CUSTOM["logging"], "medium")
        if root == "re" and member in {"search", "match", "fullmatch", "findall", "finditer"} and len(node.args) >= 2:
            pattern, subject = node.args[:2]
            if (isinstance(pattern, ast.Constant) and isinstance(pattern.value, str)
                    and (flow := self.flow(subject)) and nested_repetition(pattern.value)):
                self.emit(node, "regex-repeat", RULES["regex-repeat"], "medium",
                          steps=(*flow.steps, step(node, "sink", "Regular expression match")))
        if (root == "@regex-repeat" and member in {"search", "match", "fullmatch", "findall", "finditer"}
                and node.args and (flow := self.flow(node.args[0]))):
            self.emit(node, "regex-repeat", RULES["regex-repeat"], "medium",
                      steps=(*flow.steps, step(node, "sink", "Compiled regular expression match")))
        if root == "random" and member in {"randint", "randrange", "random", "choice", "choices", "getrandbits"} and (
            any(label in self.method for label in ("reset", "token", "nonce", "session", "password"))
        ):
            self.emit(node, "random", RULES["random"], "medium", pattern=True)
        if name in {"open", "io.open", "builtins.open"}:
            path = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "file"), None)
            if self.name(path) == "@predictable-temp" or self.predictable_temp(path):
                self.emit(node, "temp", RULES["temp"], "medium")
        if len(self.findings) < 150 and (sink := self.sink(node)):
            rule_key, argument, label = sink
            flow = self.flow(argument)
            if flow and not (rule_key == "sql" and flow.numeric) and not (
                rule_key == "path" and self.name(argument).startswith("@contained:")
            ):
                rule = RULES[rule_key]
                self.emit(node, rule_key, rule, "medium" if rule_key in {"path", "regex"} else "high",
                          traced=flow.proven and rule_key not in {"regex", "ldap"},
                          steps=(*flow.steps, step(node, "sink", label)))
        self.generic_visit(node)

    def emit(self, node, rule_key, rule, severity, *, traced=False, pattern=False, steps=()):
        if len(self.findings) < 150:
            self.findings.append(Finding(
                id=uuid4().hex, source="static_analysis", tool="python-flow",
                rule_id=f"flow-{rule_key}", category="security", severity=severity,
                confidence=.85 if traced else .55 if pattern else .65, title=rule.title, description=rule.impact,
                line_start=node.lineno, line_end=node.lineno, column=node.col_offset + 1,
                security=rule.evidence("traced" if traced else "pattern" if pattern else "potential", steps),
            ))


def inspect(source):
    try:
        tree = ast.parse(source)
        compile(tree, "<submitted source>", "exec", dont_inherit=True)
    except (SyntaxError, ValueError, OverflowError):
        return False, [], []
    if sum(1 for _ in ast.walk(tree)) > 50_000:
        raise ValueError("Python analysis node budget exceeded")
    scanner = Scanner()
    scanner.visit(tree)
    return True, scanner.findings, sorted(scanner.checks)


def scan(source):
    syntax, findings, _ = inspect(source)
    return syntax, findings


if __name__ == "__main__":
    syntax, findings, checks = inspect(Path(sys.argv[1]).read_text(encoding="utf-8"))
    print(json.dumps({"syntax_valid": syntax, "findings": [item.model_dump() for item in findings],
                      "checks_run": checks}))
