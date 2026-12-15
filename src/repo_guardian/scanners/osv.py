"""Dependencias con vulnerabilidades conocidas con osv-scanner."""

from __future__ import annotations

import json
from pathlib import Path

from ..models import Category, Finding, Severity
from .base import require, run


def _severity(vuln: dict, group_max: str | None) -> Severity:
    score = None
    if group_max:
        try:
            score = float(group_max)
        except ValueError:
            score = None
    if score is None:
        label = (vuln.get("database_specific") or {}).get("severity", "").upper()
        return {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MODERATE": Severity.MEDIUM, "LOW": Severity.LOW}.get(
            label, Severity.MEDIUM
        )
    if score >= 9:
        return Severity.CRITICAL
    if score >= 7:
        return Severity.HIGH
    if score >= 4:
        return Severity.MEDIUM
    return Severity.LOW


def _fixed_version(vuln: dict, name: str) -> str | None:
    for affected in vuln.get("affected", []):
        if affected.get("package", {}).get("name") != name:
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    return event["fixed"]
    return None


def parse(data: dict, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for result in data.get("results", []):
        source = result.get("source", {}).get("path", "")
        try:
            rel = str(Path(source).resolve().relative_to(root))
        except ValueError:
            rel = source
        for pkg in result.get("packages", []):
            info = pkg.get("package", {})
            name, version = info.get("name", "?"), info.get("version", "?")
            groups = {i: g for g in pkg.get("groups", []) for i in g.get("ids", [])}
            for vuln in pkg.get("vulnerabilities", []):
                vid = vuln.get("id", "")
                if any(vid in g.get("aliases", []) and vid != g["ids"][0] for g in pkg.get("groups", [])):
                    continue  # alias de otra vulnerabilidad ya contada
                group = groups.get(vid, {})
                cwe = (vuln.get("database_specific") or {}).get("cwe_ids", [])
                findings.append(
                    Finding(
                        tool="osv-scanner",
                        category=Category.DEPENDENCY,
                        rule_id=vid,
                        title=f"{name} {version}: {vuln.get('summary') or vid}"[:200],
                        file=rel,
                        severity=_severity(vuln, group.get("max_severity")),
                        cwe=cwe[:3],
                        package=name,
                        installed_version=version,
                        fixed_version=_fixed_version(vuln, name),
                    )
                )
    return findings


def scan(root: Path) -> list[Finding]:
    binary = require("osv-scanner")
    proc = run([binary, "--format", "json", "--recursive", str(root)], cwd=root, ok_codes=(0, 1, 128))
    if not proc.stdout.strip():
        return []
    return parse(json.loads(proc.stdout), root)
