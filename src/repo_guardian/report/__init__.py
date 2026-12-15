"""Generación de informes (Markdown, HTML y SARIF)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from .. import __version__
from ..models import ScanResult, Severity

TEMPLATES = Path(__file__).parent / "templates"
SEV_COLORS = {"critical": "#b42318", "high": "#d9480f", "medium": "#b08800", "low": "#1c7ed6", "info": "#6b7280"}


def _context(result: ScanResult) -> dict:
    counts = result.counts()
    return {
        "r": result,
        "findings": result.sorted_findings(),
        "counts": counts,
        "total": len(result.findings),
        "severities": list(Severity),
        "colors": SEV_COLORS,
        "max_count": max(counts.values()) or 1,
        "generated": datetime.now(UTC).strftime("%d/%m/%Y %H:%M UTC"),
        "version": __version__,
    }


def _env(autoescape: bool) -> Environment:
    return Environment(
        loader=FileSystemLoader(TEMPLATES),
        autoescape=autoescape,  # noqa: S701 - el HTML siempre escapa; Markdown no es HTML
        trim_blocks=True,
        lstrip_blocks=True,
    )


def to_markdown(result: ScanResult) -> str:
    return _env(False).get_template("report.md.j2").render(**_context(result))


def to_html(result: ScanResult) -> str:
    return _env(True).get_template("report.html.j2").render(**_context(result))


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(result: ScanResult) -> str:
    rules, results = {}, []
    for f in result.sorted_findings():
        rid = f"{f.tool}/{f.rule_id}"
        rules.setdefault(rid, {"id": rid, "shortDescription": {"text": f.title[:120]}})
        text = f.title
        if f.triage:
            text += f"\n\n{f.triage.explanation}\n\nCómo arreglarlo:\n{f.triage.fix}"
        loc = {"artifactLocation": {"uri": f.file}}
        if f.line:
            loc["region"] = {"startLine": f.line}
        results.append(
            {
                "ruleId": rid,
                "level": _SARIF_LEVEL[f.effective_severity.value],
                "message": {"text": text},
                "locations": [{"physicalLocation": loc}],
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "repo-guardian", "version": __version__, "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2)
