"""Bounded C/C++ and Java token-level checks. Submitted source is only read as text."""

import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from app.analyzers.credentials import PLACEHOLDER, sensitive
from app.analyzers.security_rules import RULES, Rule
from app.schemas.review import EvidenceStep, Finding

LEXER = re.compile(
    r'(?P<space>\s+)|(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)|'
    r'(?P<string>(?:u8|u|U|L)?R"(?P<raw>[^\s()\\]{0,16})\([\s\S]*?\)(?P=raw)"'
    r'|"""[\s\S]*?"""|"(?:\\[\s\S]|[^"\\\n])*")|'
    r"(?P<char>'(?:\\[\s\S]|[^'\\\n])*')|(?P<name>[^\W\d]\w*)|"
    r"(?P<number>\d[\w.]*)|(?P<symbol>::|->|>=|<=|!=|==|&&|\|\||-=|\+=|/(?![/*])|/\*|[^\s])"
)
NATIVE_ENGINES = {"c-security", "cpp-security"}
CXX_TYPES = {"char", "int", "short", "long", "float", "double", "unsigned", "signed", "wchar_t"}

CUSTOM = {
    "xxe-configuration": Rule("XML parser explicitly permits document type declarations", "CWE-611", "A05",
                              "Untrusted XML may resolve external entities.", "Input and resolver settings affect exposure.",
                              "Disable DTD processing and external entities for untrusted XML."),
    "tls-verification": Rule("Endpoint identification is disabled", "CWE-295", "A02",
                             "The connection may accept a certificate for a different host.",
                             "The parameters must be applied to a TLS connection.",
                             "Keep hostname verification enabled and use a trusted certificate chain."),
    "unsafe-copy": Rule("Unbounded C string copy or concatenation", "CWE-120", "A04",
                        "The destination buffer can be overwritten.",
                        "The input must exceed the available destination capacity.",
                        "Use a size-aware operation and account for the terminator and existing contents."),
    "unsafe-input": Rule("Input read into a buffer without a length limit", "CWE-242", "A04",
                         "An input line can overflow the destination buffer.",
                         "The call reads into an undersized destination.",
                         "Use a bounded read and handle truncation or end of input."),
    "format": Rule("Nonliteral format passed to a formatting function", "CWE-134", "A03",
                   "Input may be interpreted as format directives.",
                   "The format parameter must be externally influenced.",
                   "Keep the format string fixed and pass data as a separate argument."),
    "bounds": Rule("Array access needs a range check", "CWE-129", "A04",
                   "An invalid index can read or write outside the array.",
                   "The index must fall outside the declared bounds.",
                   "Check both array bounds before accessing the selected element."),
    "heap-overflow": Rule("Write exceeds a heap allocation", "CWE-122", "A04",
                          "A write outside the allocated buffer can corrupt memory.",
                          "The pointer still references the allocation at the reported write.",
                          "Check the write index against the number of allocated elements."),
    "over-read": Rule("Read exceeds a heap allocation", "CWE-125", "A04",
                      "A read outside the allocated buffer can expose memory or terminate the operation.",
                      "The pointer still references the allocation at the reported read.",
                      "Check the read index against the number of allocated elements."),
    "divide": Rule("Division or remainder requires a nonzero divisor", "CWE-369", "A04",
                   "A zero divisor can abort the operation or trigger undefined behavior.",
                   "The divisor can evaluate to zero.",
                   "Validate the divisor and define an explicit error or fallback result."),
    "logging": Rule("Sensitive value passed to output", "CWE-532", "A02",
                    "Credentials or tokens can leak through diagnostic output.",
                    "The referenced variable contains a real credential or token.",
                    "Remove the value from output. Use a non-sensitive event ID for diagnostics."),
    "amount": Rule("Balance debit has no lower-bound check in its visible balance guard", "CWE-20", "A04",
                   "A negative debit can increase the balance.",
                   "A caller can supply a negative amount and no earlier validation rejects it.",
                   "Enforce nonnegative amounts and validate balance changes in the transaction boundary."),
    "file-path": RULES["path"],
    "use-after-free": Rule("Memory accessed after deallocation", "CWE-416", "A04",
                           "Reading or writing released storage can corrupt memory or crash the program.",
                           "The reported pointer is used after its storage was released.",
                           "Give memory a single owner and end all references before releasing it."),
    "double-free": Rule("Allocation may be released more than once", "CWE-415", "A04",
                        "Repeated release can corrupt the allocator or abort the process.",
                        "Both release operations must refer to the same live allocation.",
                        "Use RAII or a single cleanup path and make ownership transfers explicit."),
    "null-pointer": Rule("Possible null pointer dereference", "CWE-476", "A04",
                          "A null pointer dereference can terminate the operation or process.",
                          "The value can be null at the reported dereference.",
                          "Handle null results before dereferencing and make pointer ownership clear."),
    "integer-overflow": Rule("Integer arithmetic can exceed its representable range", "CWE-190", "A04",
                              "A wrapped or undefined result can invalidate limits and allocation sizes.",
                              "Operands must exceed the arithmetic range for the selected type.",
                              "Validate ranges before arithmetic and use a checked operation for sizes."),
    "allocation": Rule("Allocation size may be invalid", "CWE-131", "A04",
                       "An invalid size can produce insufficient storage or an allocation failure.",
                       "The allocation size is invalid for the subsequent use.",
                       "Validate the element count and check multiplication before allocating memory."),
    "invalid-free": Rule("Allocation and deallocation may not match", "CWE-762", "A04",
                         "Using an incompatible deallocator can corrupt allocator state.",
                         "The incompatible release path must execute.",
                         "Release objects through the matching API or a type-safe owner."),
}


@dataclass(frozen=True)
class Token:
    text: str
    kind: str
    line: int
    column: int


def tokenize(source: str):
    tokens = []
    line, floor = 1, 0
    for match in LEXER.finditer(source):
        text = match.group()
        kind = match.lastgroup
        if kind not in {"space", "comment"}:
            if kind == "symbol" and text in {'"', "'", "/*", "/"} and (
                text != "/" or source[match.start():match.start() + 2] == "/*"
            ):
                raise ValueError("An input string or block comment is unterminated")
            tokens.append(Token(text, kind, line, match.start() - floor + 1))
        if "\n" in text:
            line += text.count("\n")
            floor = match.start() + text.rfind("\n") + 1
        if len(tokens) > 80_000:
            raise ValueError("Native security token budget exceeded")
    return tokens


def delimiters(tokens):
    pairs, stack = {}, []
    closing = {")": "(", "]": "[", "}": "{"}
    for index, token in enumerate(tokens):
        if token.text in closing.values():
            stack.append((token.text, index))
        elif token.text in closing:
            if not stack or stack[-1][0] != closing[token.text]:
                raise ValueError("Unbalanced source delimiters")
            _, first = stack.pop()
            pairs[first] = index
    if stack:
        raise ValueError("Unbalanced source delimiters")
    return pairs


def literal(tokens):
    return len(tokens) == 1 and tokens[0].kind == "string"


def words(tokens):
    return [token.text for token in tokens]


class NativeScanner:
    def __init__(self, code, engine):
        self.tokens = tokenize(code)
        self.pairs = delimiters(self.tokens)
        self.openings = {end: start for start, end in self.pairs.items()}
        self.engine = engine
        self.findings = []
        self.array_sizes = {}
        self.objects = {}
        self.names = {}
        self.integers = {}
        self.method_end = 0
        self.int_limits = bool(re.search(r"(?m)^\s*#\s*include\s*<(?:climits|limits\.h)>", code)) and not re.search(
            r"(?m)^\s*#\s*(?:define|undef)\s+INT_(?:MAX|MIN)\b", code
        )
        self.scope = []
        self.seen = set()
        self.checks = set()
        self.functions = self.function_ranges()
        self.method = ""

    def function_ranges(self):
        """Top-level C/C++ functions or methods at Java class depth."""
        functions, depth, cursor = [], 0, 0
        expected_depth = 0 if self.engine in NATIVE_ENGINES else 1
        while cursor < len(self.tokens):
            name, after = self.text(cursor), self.text(cursor + 1)
            if name == "{":
                depth += 1
            elif name == "}":
                depth -= 1
            elif (depth == expected_depth and after == "(" and self.tokens[cursor].kind == "name"
                  and self.text(cursor - 1) not in {".", "->", "=", "new", ",", "("}):
                end = self.pairs.get(cursor + 1, cursor + 1)
                opening = end + 1
                if self.text(opening) == "throws":
                    while opening < end + 20 and self.text(opening) not in {"", "{", ";"}:
                        opening += 1
                if self.text(opening) == "{":
                    closing = self.pairs[opening]
                    functions.append((name, opening, closing))
                    cursor = closing
            cursor += 1
        return functions

    def reachability(self):
        if self.engine not in NATIVE_ENGINES:
            return []
        self.checks.add(f"{self.engine.removesuffix('-security').upper()}-DIRECT-CALL-REACHABILITY")
        by_name = {}
        for name, start, stop in self.functions:
            by_name.setdefault(name, []).append((start, stop))
        if len(by_name.get("main", [])) != 1:
            return []
        reachable, pending = set(), ["main"]
        while pending:
            name = pending.pop()
            if name in reachable:
                continue
            reachable.add(name)
            begin, limit = by_name[name][0]
            for index in range(begin + 1, limit):
                target = self.text(index)
                if (target in by_name and len(by_name[target]) == 1 and self.text(index + 1) == "("
                        and self.text(index - 1) not in {".", "->"} and target not in reachable):
                    pending.append(target)
        return [{
            "start": self.tokens[start].line, "end": self.tokens[stop].line,
            "state": "from_main" if name in reachable else "not_seen_from_main",
        } for name, start, stop in self.functions]

    def text(self, index):
        return self.tokens[index].text if 0 <= index < len(self.tokens) else ""

    def args(self, index):
        end = self.pairs.get(index + 1, index + 1)
        if end - index > 1000:
            return []
        args, start, cursor = [], index + 2, index + 2
        while cursor < end:
            if self.text(cursor) == ",":
                args.append(self.tokens[start:cursor])
                start = cursor + 1
            cursor = self.pairs.get(cursor, cursor) + 1
        if start < end:
            args.append(self.tokens[start:end])
        return args

    def emit(self, index, rule_id, severity="medium", *, group="security", cwe_rule=None,
             evidence="potential", steps=()):
        token = self.tokens[index]
        if (index, rule_id) in self.seen or len(self.findings) >= 200:
            return
        self.seen.add((index, rule_id))
        mapped = CUSTOM.get(cwe_rule or rule_id) or RULES[cwe_rule or rule_id]
        self.findings.append(Finding(
            id=uuid4().hex, source="static_analysis", tool=self.engine,
            rule_id=f"{self.engine.removesuffix('-security').upper()}-{rule_id.upper()}",
            category=group, severity=severity,
            confidence=.85 if evidence == "traced" else .55 if evidence == "pattern" else .65,
            title=mapped.title, description=mapped.impact, line_start=token.line, line_end=token.line,
            column=token.column, security=mapped.evidence(evidence, steps) if group == "security" else None,
        ))

    def known_literal(self, arg):
        return literal(arg) or bool(len(arg) == 1 and self.names.get(arg[0].text) == "literal")

    def check_cpp(self, index, name):
        prefix = self.engine.removesuffix("-security").upper()
        self.checks.update({f"{prefix}-DECLARED-ARRAY-BOUNDS", f"{prefix}-CALL-DISPATCH"})
        if name in CXX_TYPES and self.text(index + 2) == "[" and self.text(index + 4) == "]":
            size = self.text(index + 3)
            if size.isdecimal():
                self.array_sizes[self.text(index + 1)] = (int(size), self.tokens[index].line)
        if (name in self.array_sizes and self.text(index + 1) == "["
                and self.text(index - 1) not in CXX_TYPES):
            close = self.pairs.get(index + 1, index + 1)
            subscript = "".join(words(self.tokens[index + 2:close]))
            size, declared = self.array_sizes[name]
            constant = int(subscript) if subscript.lstrip("-").isdecimal() else self.integers.get(subscript)
            if constant is not None:
                if not 0 <= constant < size:
                    self.emit(index, "bounds", "high", evidence="traced", steps=(
                        EvidenceStep(line=declared, kind="source", label=f"Declared array length {size}"),
                        EvidenceStep(line=self.tokens[index].line, kind="sink", label="Constant index outside array"),
                    ))
            elif not (close == index + 3 and self.guarded_index(subscript, size, index)
                      or self.checked_fgets_index(name, index, close)):
                self.emit(index, "bounds", steps=(
                    EvidenceStep(line=declared, kind="source", label=f"Declared array length {size}"),
                    EvidenceStep(line=self.tokens[index].line, kind="sink", label="Index range not established"),
                ))
        if self.text(index + 1) != "(":
            return
        args = self.args(index)
        if not args:
            return
        if self.text(index - 1) in CXX_TYPES | {"void", "extern"}:
            return
        if name in {"strcpy", "strcat", "sprintf", "vsprintf"}:
            if name == "strcpy" and len(args) > 1 and literal(args[1]) and len(args[0]) == 1:
                target_size = self.array_sizes.get(args[0][0].text)
                value = args[1][0].text
                if target_size is not None and "\\" not in value and len(value[1:-1].encode("utf-8")) < target_size[0]:
                    return
            self.emit(index, "unsafe-copy", "high")
        if name == "gets":
            self.emit(index, "unsafe-input", "high", evidence="pattern")
        formats = {"scanf": 0, "fscanf": 1, "sscanf": 1}
        if name in formats and len(args) > formats[name] and literal(args[formats[name]]):
            if re.search(r"(?<!%)%(?:s|\[)", args[formats[name]][0].text):
                self.emit(index, "unsafe-input", "high", evidence="pattern")
        format_index = {"printf": 0, "fprintf": 1, "sprintf": 1, "snprintf": 2}.get(name)
        if format_index is not None and len(args) > format_index and not self.known_literal(args[format_index]):
            self.emit(index, "format", "high")
        output_start = {"puts": 0, "fputs": 0, "printf": 0, "fprintf": 1}.get(name)
        if output_start is not None:
            output = args[:1] if name == "fputs" else args[output_start:]
            if any(token.kind == "name" and sensitive(token.text) for arg in output for token in arg):
                self.emit(index, "logging")
        if name in {"system", "popen"}:
            self.emit(index, "shell", "low" if self.known_literal(args[0]) else "high")
        if name in {"fopen", "open", "remove", "rename"} and not self.known_literal(args[0]):
            self.emit(index, "file-path")

    def checked_fgets_index(self, name, index, close):
        # Recognize an adjacent checked fgets and a strcspn index into that same
        # NUL-terminated array. Different buffers or unchecked reads stay open.
        call = words(self.tokens[index + 2:close])
        if call[:4] != ["strcspn", "(", name, ","] or len(call) != 6 or self.tokens[index + 6].kind != "string":
            return False
        prefix = [
            "if", "(", "fgets", "(", name, ",", "sizeof", "(", name, ")", ",", "stdin", ")", "==",
            "NULL", ")", "return", "1", ";",
        ]
        return words(self.tokens[max(0, index - len(prefix)):index]) == prefix

    def pointer_initializer(self, index, name):
        kind = self.text(index + 2)
        if kind in {"NULL", "nullptr", "0"} and self.text(index + 3) == ";":
            return "null", 0
        if kind == "std" and self.text(index + 3) == "::":
            index += 2
            kind = self.text(index + 2)
        if kind == "malloc" and self.text(index + 3) == "(":
            end = self.pairs[index + 3]
            size, *rest = words(self.tokens[index + 4:end]) or [""]
            if size.isdecimal() and rest == ["*", "sizeof", "*", name] and self.text(end + 1) == ";":
                return "heap", int(size)
        if (kind == "new" and self.text(index + 3) in CXX_TYPES and self.text(index + 4) == "["
                and self.text(index + 5).isdecimal() and self.text(index + 6) == "]" and self.text(index + 7) == ";"):
            return "heap", int(self.text(index + 5))
        return None

    def check_released_pointer(self, index, released, pointers):
        name = self.text(index)
        previous, following = self.text(index - 1), self.text(index + 1)
        if name in {"{", "}", "goto", "case", "else", "while", "switch"}:
            released.clear()
            pointers.clear()
        victim = ""
        boundary = self.text(index - 3) if previous == "::" else previous
        if name == "free" and following == "(" and boundary in {"{", ";", "}"}:
            arguments = self.args(index)
            if len(arguments) == 1 and len(arguments[0]) == 1 and arguments[0][0].kind == "name":
                victim = arguments[0][0].text
        elif name == "delete" and self.engine == "cpp-security" and previous in {"{", ";", "}"}:
            offset = 3 if following == "[" and self.text(index + 2) == "]" else 1
            if self.tokens[index + offset:index + offset + 1] and self.tokens[index + offset].kind == "name" and self.text(index + offset + 1) == ";":
                victim = self.text(index + offset)
        if victim:
            if victim in {"NULL", "nullptr"} or pointers.get(victim, ("", 0, 0))[0] == "null":
                return
            if victim in released:
                self.emit(index, "double-free", "high", steps=(
                    EvidenceStep(line=released[victim], kind="source", label="Earlier pointer deallocation"),
                    EvidenceStep(line=self.tokens[index].line, kind="sink", label="Repeated deallocation in the same block"),
                ))
            released[victim] = self.tokens[index].line
            pointers.pop(victim, None)
            return
        if self.tokens[index].kind != "name":
            return
        if (previous in {"(", ","} and following in {")", ","}
                and self.text(index - 2) not in {"free", "if", "while", "switch", "sizeof"}):
            pointers.pop(name, None)
            released.pop(name, None)
        declaration = previous == "*" and self.text(index - 2) in CXX_TYPES
        dereference = following in {"->", "["} or (
            previous == "*" and self.text(index - 2) in {"{", ";", "(", ",", "=", "return"}
        )
        if (declaration or not dereference) and (
            following in {"=", "+=", "-="} or previous == "&"
            or (following in {"+", "-"} and self.text(index + 2) == following)
        ):
            tracked = name in released or name in pointers
            released.pop(name, None)
            pointers.pop(name, None)
            if (declaration or (tracked and previous in {";", "{", "}"})) and following == "=" and (
                initializer := self.pointer_initializer(index, name)
            ):
                pointers[name] = (*initializer, self.tokens[index].line)
            return
        if not dereference:
            return
        line = self.tokens[index].line
        if name in released:
            self.emit(index, "use-after-free", "high", steps=(
                EvidenceStep(line=released[name], kind="source", label="Pointer passed to deallocation"),
                EvidenceStep(line=line, kind="sink", label="Pointer dereferenced in the same block"),
            ))
        if name not in pointers:
            return
        kind, size, declared = pointers[name]
        source = EvidenceStep(line=declared, kind="source", label="Local pointer initializer")
        if kind == "null":
            if not self.pointer_guarded(index, name):
                self.emit(index, "null-pointer", "high", evidence="traced", steps=(
                    source, EvidenceStep(line=line, kind="sink", label="Null pointer dereferenced"),
                ))
        elif following == "[":
            end = self.pairs[index + 1]
            offset = "".join(words(self.tokens[index + 2:end]))
            if offset.lstrip("-").isdecimal() and not 0 <= int(offset) < size:
                write = self.text(end + 1) in {"=", "+=", "-="}
                self.emit(index, "heap-overflow" if write else "over-read", "high", evidence="traced", steps=(
                    source, EvidenceStep(line=line, kind="sink", label="Index outside the allocation"),
                ))

    def pointer_guarded(self, index, name):
        # Leave short-circuit and unbraced conditional statements to Cppcheck.
        prefix = words(self.tokens[max(0, index - 20):index])
        boundary = max((pos for pos, token in enumerate(prefix) if token in {";", "{", "}"}), default=-1)
        return any(token in {"if", "&&", "||", "?", ":"} for token in prefix[boundary + 1:])

    def check_int_limit(self, index, bounds):
        name = self.text(index)
        operator = self.text(index + 1)
        if name in bounds and operator in {"+", "-"}:
            value = self.text(index + 2)
            if value.isdecimal() and 0 < int(value) <= 32767 and self.text(index + 3) in {";", ")", ","}:
                limit, source_line = bounds[name]
                if (operator, limit) in {("+", "INT_MAX"), ("-", "INT_MIN")}:
                    self.emit(index, "integer-overflow", "high", evidence="traced", steps=(
                        EvidenceStep(line=source_line, kind="source", label=f"Assigned signed int boundary {limit}"),
                        EvidenceStep(line=self.tokens[index].line, kind="sink", label="Arithmetic exceeds signed int boundary"),
                    ))
        if self.tokens[index].kind == "name":
            previous = self.text(index - 1)
            if (operator in {"=", "+=", "-="} or previous == "&"
                    or (operator in {"+", "-"} and self.text(index + 2) == operator)
                    or (previous in {"+", "-"} and self.text(index - 2) == previous)
                    or (previous in {"(", ","} and operator in {")", ","})):
                bounds.pop(name, None)
            if (previous == "int" and self.text(index - 2) not in {"unsigned", "long", "short"}
                    and operator == "=" and self.text(index + 2) in {"INT_MAX", "INT_MIN"} and self.text(index + 3) == ";"):
                bounds[name] = self.text(index + 2), self.tokens[index].line

    def guarded_index(self, subscript, size, index):
        for start in range(index - 1, max(index - 25, -1), -1):
            if self.text(start) in {";", "}"}:
                break
            if self.text(start) != "if" or self.text(start + 1) != "(":
                continue
            end = self.pairs[start + 1]
            if end >= index:
                continue
            first = end + 1
            if self.text(first) == "{" and not first < index < self.pairs[first]:
                continue
            condition = words(self.tokens[start + 2:end])
            lower = ([subscript, ">=", "0"], ["0", "<=", subscript])
            upper = ([subscript, "<", str(size)], [str(size), ">", subscript])
            return (len(condition) == 7 and condition[3] == "&&"
                    and ((condition[:3] in lower and condition[4:] in upper)
                         or (condition[:3] in upper and condition[4:] in lower))
                    and subscript not in words(self.tokens[first:index]))
        return False

    def check_java(self, index, name):
        if self.text(index + 1) != "(":
            return
        args = self.args(index)
        self.checks.update({"JAVA-CALL-DISPATCH", "JAVA-URL-FLOW", "JAVA-AUTH-GATE"})
        owner = self.text(index - 2) if self.text(index - 1) == "." else ""
        receiver_open = self.openings.get(index - 2) if owner == ")" else None
        receiver_call = self.text(receiver_open - 1) if receiver_open is not None else ""
        receiver_new = receiver_open is not None and self.text(receiver_open - 2) == "new"
        statement_receiver = self.objects.get(owner) in {"Statement", "PreparedStatement"} or (
            receiver_call == "createStatement" and self.text(receiver_open - 2) == "."
            and self.objects.get(self.text(receiver_open - 3)) == "Connection"
        )
        nearby = words(self.tokens[max(0, index - 9):index])
        if (args and ((name in {"execute", "executeQuery", "executeUpdate", "addBatch"}
                      and statement_receiver)
                     or (name == "prepareStatement" and owner))
                and not self.known_literal(args[0])):
            self.emit(index, "sql", "high")
        if name == "readObject" and (self.objects.get(owner) == "ObjectInputStream"
                                     or (receiver_new and receiver_call == "ObjectInputStream")):
            self.emit(index, "deserialize", "high")
        if name == "exec" and "Runtime" in nearby and "getRuntime" in nearby and args:
            self.emit(index, "shell", "low" if self.known_literal(args[0]) else "high")
        if name == "ProcessBuilder" and args:
            first = "".join(words(args[0])).strip('"')
            if not literal(args[0]) or first.rsplit("/", 1)[-1] in {"sh", "bash", "cmd", "cmd.exe"}:
                self.emit(index, "shell", "high")
        if name == "eval" and self.objects.get(owner) == "ScriptEngine" and args:
            self.emit(index, "execution", "low" if self.known_literal(args[0]) else "high")
        if name == "getInstance" and owner == "MessageDigest" and args and literal(args[0]):
            if args[0][0].text.strip('"').upper() in {"MD5", "SHA1", "SHA-1"}:
                self.emit(index, "hash", "high" if any("password" in word.lower() for word in
                                                     words(self.tokens[max(0, index - 22):index])) else "medium")
        if args and name in {"File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter"} and (
            not self.known_literal(args[0]) and (name != "File" or "+" in words(args[0]))
        ):
            self.emit(index, "file-path")
        if args and name in {"readString", "readAllBytes", "newInputStream", "newOutputStream", "write"} and owner == "Files":
            if not (literal(args[0]) or
                    (len(args[0]) == 6 and words(args[0])[:4] in (["Path", ".", "of", "("], ["Paths", ".", "get", "("])
                     and args[0][4].kind == "string")):
                self.emit(index, "file-path")
        if name in {"nextInt", "nextLong", "nextBytes", "nextDouble"} and (
            self.objects.get(owner) == "Random" or (receiver_new and receiver_call == "Random")
        ):
            context = words(self.tokens[max(0, index - 30):index])
            if any(fragment in word.casefold() for word in [self.method, *context]
                   for fragment in ("token", "nonce", "reset")):
                self.emit(index, "random")
        if args and name == "URL" and self.text(index - 1) == "new" and not self.known_literal(args[0]):
            if self.text(index - 2) != "=":
                self.emit(index, "ssrf")
        if name in {"openConnection", "openStream"} and self.objects.get(owner) == "dynamic-url":
            self.emit(index, "ssrf", "high")
        if (name in {"send", "sendAsync"} and args and "URI" in words(args[0])
                and "create" in words(args[0]) and "newBuilder" in words(args[0])):
            values = words(args[0])
            uri_index = values.index("create")
            if (values[uri_index + 1:uri_index + 2] == ["("]
                    and args[0][uri_index + 2:uri_index + 3]
                    and args[0][uri_index + 2].kind != "string"):
                self.emit(index, "ssrf", "high")
        if name == "if" and args and any(
            marker in self.method.lower() for marker in ("resetpassword", "authenticate", "authorize", "isadmin", "checkaccess")
        ):
            condition = words(args[0])
            if len(condition) == 3 and condition[0].lower().endswith("token") and condition[1:] == ["!=", "null"]:
                self.emit(index, "token-presence", "high")
            if (len(condition) == 6 and condition[0].lower().endswith("role")
                    and condition[1:4] == [".", "equals", "("] and args[0][4].kind == "string"
                    and not self.role_check_same_result(index)):
                self.emit(index, "authorization")
        if owner.casefold() in {"out", "err", "log", "logger"} and name in {
            "print", "println", "printf", "info", "warn", "warning", "error", "debug", "severe", "log"
        } and any(
            token.kind == "name" and sensitive(token.text) for arg in args for token in arg
        ):
            self.emit(index, "logging")
        if (name == "setFeature" and len(args) == 2 and literal(args[0])
                and args[0][0].text.endswith('/disallow-doctype-decl"') and words(args[1]) == ["false"]):
            self.emit(index, "xxe-configuration", evidence="pattern")
        if name == "setEndpointIdentificationAlgorithm" and len(args) == 1 and words(args[0]) in (["null"], ['""']):
            self.emit(index, "tls-verification", evidence="pattern")

    def run(self):
        starts = {start: (name, stop) for name, start, stop in self.functions}
        stops = {stop for _, _, stop in self.functions}
        released, pointers, bounds = {}, {}, {}
        if self.engine in NATIVE_ENGINES:
            self.checks.update({"NATIVE-LOCAL-RELEASE-AND-DEREFERENCE", "NATIVE-HEAP-AND-NULL",
                                "NATIVE-SIGNED-BOUNDARIES"})
        for index, token in enumerate(self.tokens):
            if index in starts:
                self.method, self.method_end = starts[index]
            if index in stops:
                self.method = ""
            name, following = token.text, self.text(index + 1)
            previous = self.text(index - 1)
            if name == "{":
                self.scope.append((self.array_sizes.copy(), self.objects.copy(), self.names.copy(), self.integers.copy()))
            elif name == "}" and self.scope:
                inner_names = self.names
                self.array_sizes, self.objects, outer_names, outer_integers = self.scope.pop()
                self.names = {key: value for key, value in outer_names.items() if key in inner_names}
                self.integers = {key: value for key, value in outer_integers.items() if self.integers.get(key) == value}
            if token.kind == "name" and (following in {"=", "+=", "-=", "*=", "/=", "%="}
                                         or previous in {"&", "+", "-"} or following in {"+", "-", "*", "/", "%"}):
                if following in {"=", "+=", "-=", "*=", "/=", "%="} or previous == "&" or (
                    following in {"+", "-", "*", "/", "%"} and self.text(index + 2) in {following, "="}
                ) or (previous in {"+", "-"} and self.text(index - 2) == previous):
                    self.integers.pop(name, None)
                if (self.method and previous == "int" and following == "="
                        and self.text(index + 3) == ";" and re.fullmatch(r"0|[1-9][0-9]{0,4}", self.text(index + 2))
                        and int(self.text(index + 2)) <= 32767):
                    self.integers[name] = int(self.text(index + 2))
            if token.kind == "name" and name in self.integers and previous in {"(", ","} and following in {")", ","}:
                self.integers.pop(name)
            if token.kind == "name" and following == "=" and self.text(index + 2):
                self.checks.add("NATIVE-CREDENTIAL-ASSIGNMENT")
                rhs = self.tokens[index + 2]
                is_literal = rhs.kind == "string" and self.text(index + 3) in {";", ",", "}"}
                if is_literal:
                    self.names[name] = "literal"
                else:
                    self.names.pop(name, None)
                if is_literal and sensitive(name) and rhs.text.strip('"').casefold() not in PLACEHOLDER:
                    self.emit(index, "credential", "high", evidence="pattern")
                if self.engine == "java-security" and rhs.text == "new" and self.text(index + 3) == "URL":
                    arguments = self.args(index + 3)
                    if arguments and not self.known_literal(arguments[0]):
                        self.objects[name] = "dynamic-url"
                    else:
                        self.objects.pop(name, None)
                elif self.objects.get(name) == "dynamic-url":
                    self.objects.pop(name, None)
            if previous == "define" and self.text(index - 2) == "#" and following.startswith('"') and sensitive(name):
                if following.strip('"').casefold() not in PLACEHOLDER:
                    self.emit(index, "credential", "high", evidence="pattern")
            if previous == "/" or previous == "%":
                self.checks.add("NATIVE-DIVISOR")
                if re.fullmatch(r"0+(?:[uUlL]+)?", name) or self.integers.get(name) == 0:
                    self.emit(index, "divide", "high", evidence="traced")
                elif token.kind == "name" and name not in self.integers and not self.nonzero_guard(name, index):
                    self.emit(index, "divide", "medium")
            if self.engine in NATIVE_ENGINES:
                self.check_released_pointer(index, released, pointers)
                if self.int_limits:
                    if name in {"{", "}", "goto", "case", "else", "while", "switch"}:
                        bounds.clear()
                    self.check_int_limit(index, bounds)
                if (self.engine == "cpp-security" and name == "cin" and following == ">"
                        and self.text(index + 2) == ">" and self.text(index + 3) in self.array_sizes):
                    self.checks.add("CPP-FIXED-ARRAY-STREAM-INPUT")
                    self.emit(index, "unsafe-input", "medium", evidence="potential")
                if self.engine == "cpp-security" and name == "ofstream" and following and self.text(index + 2) == "(":
                    args = self.args(index + 1)
                    if args and not self.known_literal(args[0]):
                        self.emit(index, "file-path")
                if self.engine == "cpp-security" and name in {"cout", "cerr", "clog"}:
                    self.checks.add("CPP-SENSITIVE-STREAM")
                    for item in self.tokens[index + 1:index + 12]:
                        if item.text == ";":
                            break
                        if item.kind == "name" and sensitive(item.text):
                            self.emit(index, "logging")
                            break
                self.check_cpp(index, name)
            else:
                if (name in {"Connection", "Statement", "PreparedStatement", "ScriptEngine", "ObjectInputStream", "Random"}
                        and self.tokens[index + 1:index + 2] and self.tokens[index + 1].kind == "name"):
                    self.objects[following] = name
                self.check_java(index, name)
                if name == "balance" and following == "-=" and self.text(index + 2) == "amount":
                    prefix = " ".join(words(self.tokens[max(0, index - 18):index]))
                    if "balance >= amount" in prefix and "amount >= 0" not in prefix:
                        self.emit(index, "amount")
        return self.findings

    def role_check_same_result(self, index):
        start = self.pairs[index + 1] + 1
        if self.text(start) != "{":
            return False
        end = self.pairs[start]
        if words(self.tokens[start + 1:end]) != ["return", "null", ";"]:
            return False
        # A single-file null-return branch is neutral only when the remaining
        # method contains no action beyond structural blocks and the same return.
        tail = [token.text for token in self.tokens[end + 1:self.method_end]
                if token.text not in {"{", "}", "finally"}]
        return tail == ["return", "null", ";"]

    def nonzero_guard(self, value, index):
        for start in range(index - 1, max(index - 65, -1), -1):
            if self.text(start) != "if" or self.text(start + 1) != "(":
                continue
            end = self.pairs[start + 1]
            first = end + 1
            if first >= index:
                continue
            condition = words(self.tokens[start + 2:end])
            same_as_zero = condition in ([value, "==", "0"], ["0", "==", value])
            different_from_zero = condition in ([value, "!=", "0"], ["0", "!=", value])
            if self.text(first) == "{":
                last = self.pairs[first]
                if (same_as_zero and last < index and self.text(first + 1) in {"throw", "return"}
                        and self.unchanged_divisor(value, last + 1, index)):
                    return True
                if different_from_zero and first < index < last and self.unchanged_divisor(value, first + 1, index):
                    return True
            elif different_from_zero and self.unchanged_divisor(value, first, index):
                return True
        return False

    def unchanged_divisor(self, value, start, index):
        between = words(self.tokens[start:index])
        if any(token in {";", "{", "}", "else", "if", "?", ":"} for token in between):
            return False
        # Limit this to the adjacent expression. An intervening use can assign,
        # increment or pass the divisor by reference, so leave that case open.
        return value not in between


def scan(engine, source):
    return inspect(engine, source)[0]


def inspect(engine, source):
    if engine not in {*NATIVE_ENGINES, "java-security"}:
        raise ValueError("Unsupported native analysis engine")
    scanner = NativeScanner(source, engine)
    findings = scanner.run()
    reachability = scanner.reachability()
    return findings, sorted(scanner.checks), reachability


if __name__ == "__main__":
    findings, checks, reachability = inspect(sys.argv[1], Path(sys.argv[2]).read_text(encoding="utf-8"))
    print(json.dumps({"findings": [item.model_dump() for item in findings],
                      "checks_run": checks, "reachability": reachability}))
