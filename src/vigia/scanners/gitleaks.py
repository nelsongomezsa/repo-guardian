"""Búsqueda de secretos con Gitleaks (también en el historial de git)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from ..models import Category, Finding, Severity
from ..redact import redact_secret
from .base import require, run


def _relative(path: str, root: Path | None) -> str:
    if not root or not path:
        return path
    try:
        return str(Path(path).resolve().relative_to(root))
    except ValueError:
        return path


def parse(data: list[dict], root: Path | None = None) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple] = set()
    for leak in data or []:
        key = (leak.get("RuleID"), leak.get("File"), leak.get("StartLine"))
        if key in seen:  # el mismo secreto en varios commits cuenta una vez
            continue
        seen.add(key)
        secret = leak.get("Secret", "")
        match = leak.get("Match", "")
        # El valor real nunca se guarda: solo una versión tapada.
        safe_snippet = match.replace(secret, redact_secret(secret)) if secret else match
        commit = (leak.get("Commit") or "")[:8]
        title = f"Secreto expuesto ({leak.get('RuleID', 'secreto')})"
        if commit:
            title += f" (commit {commit})"
        findings.append(
            Finding(
                tool="gitleaks",
                category=Category.SECRET,
                rule_id=leak.get("RuleID", "secreto"),
                title=title,
                file=_relative(leak.get("File", ""), root),
                line=leak.get("StartLine"),
                severity=Severity.CRITICAL,
                snippet=safe_snippet[:300] if secret else "",
                cwe=["CWE-798"],
            )
        )
    return findings


def scan(root: Path, history: bool = True) -> list[Finding]:
    binary = require("gitleaks")
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gitleaks.json"
        args = [
            binary,
            "detect",
            "--source",
            str(root),
            "--report-format",
            "json",
            "--report-path",
            str(report),
            "--no-banner",
            "--redact=0",
        ]
        if not history or not (root / ".git").exists():
            args.append("--no-git")
        run(args, cwd=root, ok_codes=(0, 1))
        data = json.loads(report.read_text() or "[]") if report.exists() else []
    return parse(data, root)
