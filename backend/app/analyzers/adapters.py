"""Configured scanner groups, shared by the worker and coverage reporting."""

from dataclasses import dataclass


@dataclass(frozen=True)
class LanguageAdapter:
    language: str
    tools: tuple[str, ...]
    required_security: tuple[str, ...]


class PythonAnalyzer(LanguageAdapter):
    def __init__(self):
        super().__init__("python", ("ruff", "bandit", "python-flow"), ("bandit", "python-flow"))


class CppAnalyzer(LanguageAdapter):
    def __init__(self):
        super().__init__("cpp", ("cppcheck", "cpp-security"), ("cppcheck", "cpp-security"))


class JavaAnalyzer(LanguageAdapter):
    def __init__(self):
        super().__init__("java", ("pmd", "java-security"), ("pmd", "java-security"))


ADAPTERS = {item.language: item for item in (
    PythonAnalyzer(), CppAnalyzer(), JavaAnalyzer(),
    LanguageAdapter("c", ("cppcheck", "c-security"), ("cppcheck", "c-security")),
    LanguageAdapter("javascript", ("eslint", "js-security"), ("eslint", "js-security")),
)}

RULE_GROUPS = {
    "ruff": "E, F, B, SIM, PERF",
    "bandit": "Bandit Python security plugins",
    "python-flow": "Python local flow, credential literals, sensitive logging, archive extraction, balance validation",
    "cppcheck": "C/C++ warning, style, portability, performance, memory and resource diagnostics",
    "cpp-security": "C/C++ unsafe buffers, nonliteral formats, shell calls, array bounds, divisors, credentials and paths",
    "c-security": "C unsafe input, copying, format strings, shell calls, bounds, divisors and credentials",
    "pmd": "PMD configured Java security rules, duplicate literals, unused private declarations",
    "java-security": "Java SQL calls, deserialization, shell, scripting, weak digest, filesystem, random and secrets",
    "eslint": "ESLint correctness and configured security-plugin rules",
    "js-security": "JavaScript local flow, browser and Node.js sinks, and configuration patterns",
}
