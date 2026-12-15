import json
import shutil
from pathlib import Path

import pytest

from repo_guardian.models import Category, Severity
from repo_guardian.scanners import gitleaks, osv, semgrep

from .conftest import DATA

needs_semgrep = pytest.mark.skipif(not shutil.which("semgrep"), reason="semgrep no instalado")
needs_gitleaks = pytest.mark.skipif(not shutil.which("gitleaks"), reason="gitleaks no instalado")


@needs_semgrep
def test_semgrep_finds_planted_bugs(vulnerable_repo: Path):
    findings = semgrep.scan(vulnerable_repo)
    rules = {f.rule_id for f in findings}
    assert {"py-sql-injection-format", "py-subprocess-shell-true", "js-sql-injection-template", "js-xss-innerhtml"} <= rules
    sqli = next(f for f in findings if f.rule_id == "py-sql-injection-format")
    assert sqli.file == "api/app.py" and sqli.line == 14
    assert "SELECT" in sqli.snippet
    assert "CWE-89" in sqli.cwe


@needs_gitleaks
def test_gitleaks_redacts_secret(vulnerable_repo: Path):
    findings = gitleaks.scan(vulnerable_repo, history=False)
    assert findings, "debería encontrar la clave de Stripe falsa"
    leak = findings[0]
    assert leak.category is Category.SECRET and leak.severity is Severity.CRITICAL
    assert leak.file == "config.env"
    real = (vulnerable_repo / "config.env").read_text().split("=", 1)[1].strip()
    assert real not in leak.snippet and real not in leak.model_dump_json()
    assert "[REDACTADO]" in leak.snippet


def test_gitleaks_dedupes_same_secret_across_commits():
    fake = "x" * 12  # valor sin entropía: no dispara Gitleaks en este propio repo
    leak = {"RuleID": "generic-api-key", "File": "a.py", "StartLine": 3, "Secret": fake, "Match": f"key={fake}"}
    findings = gitleaks.parse([dict(leak, Commit="111"), dict(leak, Commit="222")])
    assert len(findings) == 1
    assert fake not in findings[0].snippet


def test_osv_parse_dedupes_aliases_and_reads_fix():
    data = json.loads((DATA / "osv_sample.json").read_text())
    findings = osv.parse(data, Path("/repo"))
    assert len(findings) == 1
    f = findings[0]
    assert f.package == "requests" and f.installed_version == "2.19.0" and f.fixed_version == "2.20.0"
    assert f.severity is Severity.HIGH
    assert f.file == "requirements.txt"
