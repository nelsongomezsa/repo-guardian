"""Análisis estático de código con Semgrep."""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..models import Category, Finding, Severity
from .base import require, run

BUNDLED_RULES = Path(__file__).resolve().parents[1] / "rules"

SEVERITY_MAP = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}


def _read_lines(root: Path, rel: str, start: int | None, end: int | None) -> str:
    """Lee el fragmento directamente del fichero (Semgrep ya no lo incluye sin iniciar sesión)."""
    if not start:
        return ""
    try:
        lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    end = min(end or start, start + 4)
    return "\n".join(lines[start - 1 : end]).strip()


def _short_title(message: str) -> str:
    first = re.split(r"(?<=[.;])\s", message.strip(), maxsplit=1)[0]
    return first.rstrip(".;")[:160] or "Patrón inseguro"


def _snippet(extra: dict, root: Path, rel: str, r: dict) -> str:
    lines = (extra.get("lines") or "").strip()
    if lines and lines != "requires login":
        return lines
    return _read_lines(root, rel, r.get("start", {}).get("line"), r.get("end", {}).get("line"))


def parse(data: dict, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        cwe = meta.get("cwe", [])
        if isinstance(cwe, str):
            cwe = [cwe]
        path = Path(r.get("path", ""))
        try:
            rel = str(path.resolve().relative_to(root))
        except ValueError:
            rel = str(path)
        findings.append(
            Finding(
                tool="semgrep",
                category=Category.CODE,
                rule_id=r.get("check_id", "desconocida").split(".")[-1],
                title=_short_title(extra.get("message", "")),
                file=rel,
                line=r.get("start", {}).get("line"),
                severity=SEVERITY_MAP.get(extra.get("severity", "WARNING"), Severity.MEDIUM),
                snippet=_snippet(extra, root, rel, r)[:500],
                cwe=[str(c).split(":")[0] for c in cwe][:3],
            )
        )
    return findings


def scan(root: Path, config: str | None = None) -> list[Finding]:
    binary = require("semgrep")
    rules = config or str(BUNDLED_RULES)
    proc = run(
        [binary, "scan", "--config", rules, "--json", "--quiet", "--metrics", "off", "--disable-version-check", str(root)],
        cwd=root,
        ok_codes=(0, 1),
    )
    return parse(json.loads(proc.stdout or "{}"), root)
