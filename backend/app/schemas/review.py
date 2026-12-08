from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field

Language = Literal["python", "c", "cpp", "java", "javascript"]
Category = Literal["bug", "security", "performance", "style", "maintainability"]
Severity = Literal["critical", "high", "medium", "low", "info"]

SUFFIXES = {
    "python": (".py",),
    "java": (".java",),
    "javascript": (".js", ".jsx", ".mjs", ".cjs"),
    "c": (".c", ".h"),
    "cpp": (".cpp", ".cc", ".cxx", ".hpp", ".h"),
}
FRAMEWORKS = {"python": "pytest", "c": "CTest", "java": "JUnit 5", "javascript": "Jest", "cpp": "GoogleTest"}


class Credentials(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


class ReviewInput(BaseModel):
    language: Language
    title: str = Field(default="", max_length=120)
    code: str = Field(max_length=1_000_000)


class Fix(BaseModel):
    model_config = ConfigDict(extra="forbid")

    before: str = Field(max_length=6000)
    after: str = Field(max_length=6000)
    explanation: str = Field(max_length=1000)


class FixCheck(BaseModel):
    status: Literal["unverified", "resolved", "persists", "inconclusive", "rejected"]
    detail: str
    new_findings: int = 0
    syntax: Literal["valid", "invalid", "unavailable"] = "unavailable"
    executed_tests: bool = False


class EvidenceStep(BaseModel):
    line: int = Field(ge=1)
    kind: Literal["source", "propagation", "sink"]
    label: str = Field(max_length=160)


class SecurityEvidence(BaseModel):
    status: Literal["traced", "potential", "pattern"]
    cwe: str | None = None
    owasp: str | None = None
    impact: str = ""
    preconditions: str = ""
    remediation: str = ""
    safe_example: str | None = None
    steps: list[EvidenceStep] = Field(default_factory=list, max_length=10)
    reachability: Literal["from_main", "not_seen_from_main", "unknown"] | None = None
    confidence_basis: str | None = None


class Finding(BaseModel):
    id: str
    source: Literal["static_analysis", "ai"]
    tool: str
    rule_id: str
    category: Category
    severity: Severity
    confidence: float | None = Field(default=None, ge=0, le=1)
    title: str
    description: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    column: int | None = Field(default=None, ge=1)
    filename: str | None = None
    snippet: str | None = None
    security: SecurityEvidence | None = None
    corroborated_by: list[str] = Field(default_factory=list)
    corroborating_rules: list[str] = Field(default_factory=list)
    suggested_fix: Fix | None = None
    verification: FixCheck | None = None


class AiFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    rule_id: str = Field(min_length=1, max_length=80)
    category: Category
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    title: str = Field(min_length=1, max_length=160)
    description: str = Field(min_length=1, max_length=1200)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    suggested_fix: Fix | None
    cwe: str | None = Field(pattern=r"^CWE-[1-9][0-9]{0,4}$")
    impact: str | None = Field(max_length=700)
    preconditions: str | None = Field(max_length=700)
    remediation: str | None = Field(max_length=900)


class AiResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    explanation: str = Field(max_length=3500)
    performance: str = Field(max_length=3000)
    tests: str = Field(max_length=6500)
    findings: list[AiFinding] = Field(max_length=12)


class AnalyzerStatus(BaseModel):
    tool: str
    status: Literal["completed", "unavailable", "failed"]
    checks_run: list[str] | None = None
    diagnostic_rules: list[str] | None = None


class Analysis(BaseModel):
    findings: list[Finding]
    analyzers: list[AnalyzerStatus]
    syntax_valid: bool | None = None
    truncated_findings: int = Field(default=0, ge=0)
    engine_limits_hit: list[str] = Field(default_factory=list)


class ReviewSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    title: str
    filename: str
    language: Language
    status: Literal["queued", "running", "completed", "failed"]
    score: int | None
    highest_severity: Severity | None
    created_at: datetime
