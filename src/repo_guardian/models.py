"""Modelos de datos comunes a todos los escáneres y al informe."""

from __future__ import annotations

from enum import StrEnum
from hashlib import sha256

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return ["critical", "high", "medium", "low", "info"].index(self.value)

    @property
    def label(self) -> str:
        return {
            "critical": "Crítica",
            "high": "Alta",
            "medium": "Media",
            "low": "Baja",
            "info": "Informativa",
        }[self.value]


class Category(StrEnum):
    CODE = "code"
    SECRET = "secret"  # noqa: S105 - categoría, no una contraseña
    DEPENDENCY = "dependency"


class Triage(BaseModel):
    """Clasificación de un hallazgo hecha por Claude."""

    severity: Severity
    false_positive_likelihood: str = Field(pattern="^(baja|media|alta)$")
    explanation: str = Field(max_length=1200)
    fix: str = Field(max_length=2500)
    references: list[str] = Field(default_factory=list, max_length=5)


class Finding(BaseModel):
    """Hallazgo normalizado, independiente del escáner que lo encontró."""

    tool: str
    category: Category
    rule_id: str
    title: str
    file: str
    line: int | None = None
    severity: Severity
    snippet: str = ""
    cwe: list[str] = Field(default_factory=list)
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    triage: Triage | None = None

    @property
    def id(self) -> str:
        raw = f"{self.tool}|{self.rule_id}|{self.file}|{self.line}|{self.package}"
        return sha256(raw.encode()).hexdigest()[:10]

    @property
    def effective_severity(self) -> Severity:
        return self.triage.severity if self.triage else self.severity

    @property
    def location(self) -> str:
        return f"{self.file}:{self.line}" if self.line else self.file


class ScanResult(BaseModel):
    target: str
    findings: list[Finding] = Field(default_factory=list)
    tools_run: list[str] = Field(default_factory=list)
    tools_skipped: dict[str, str] = Field(default_factory=dict)
    ai_used: bool = False
    ai_model: str | None = None

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (f.effective_severity.rank, f.file, f.line or 0))

    def counts(self) -> dict[Severity, int]:
        counts = {s: 0 for s in Severity}
        for f in self.findings:
            counts[f.effective_severity] += 1
        return counts
