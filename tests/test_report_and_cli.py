import json
import shutil

import pytest
from typer.testing import CliRunner

from repo_guardian import report
from repo_guardian.cli import app
from repo_guardian.errors import GuardianError
from repo_guardian.models import Category, Finding, ScanResult, Severity, Triage
from repo_guardian.target import resolve


def sample_result() -> ScanResult:
    evil = Finding(
        tool="semgrep",
        category=Category.CODE,
        rule_id="js-xss",
        title="<script>alert(1)</script>",
        file="web/app.js",
        line=12,
        severity=Severity.MEDIUM,
        snippet="el.innerHTML = '<img src=x onerror=alert(1)>'",
    )
    evil.triage = Triage(severity=Severity.HIGH, false_positive_likelihood="baja", explanation="<b>x</b>", fix="usa textContent")
    return ScanResult(target="demo", findings=[evil], tools_run=["semgrep"], ai_used=True, ai_model="test")


def test_html_escapes_untrusted_content():
    html = report.to_html(sample_result())
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "<img src=x" not in html
    assert "Content-Security-Policy" in html


def test_markdown_and_sarif():
    result = sample_result()
    md = report.to_markdown(result)
    assert "[Alta]" in md and "web/app.js:12" in md
    sarif = json.loads(report.to_sarif(result))
    res = sarif["runs"][0]["results"][0]
    assert res["level"] == "error" and res["locations"][0]["physicalLocation"]["region"]["startLine"] == 12


def test_rejects_non_github_urls():
    with pytest.raises(GuardianError), resolve("https://evil.example.com/repo"):
        pass


def test_rejects_missing_folder(tmp_path):
    with pytest.raises(GuardianError), resolve(str(tmp_path / "no-existe")):
        pass


@pytest.mark.skipif(not shutil.which("semgrep"), reason="semgrep no instalado")
def test_cli_end_to_end_without_ai(vulnerable_repo, tmp_path):
    out = tmp_path / "informe"
    result = CliRunner().invoke(
        app, ["scan", str(vulnerable_repo), "--no-ai", "--no-history", "-o", str(out), "--fail-on", "high"]
    )
    assert result.exit_code == 1, result.output  # hay hallazgos altos → falla en CI
    assert out.with_suffix(".html").exists() and out.with_suffix(".md").exists() and out.with_suffix(".sarif").exists()
    assert "SELECT * FROM users" in out.with_suffix(".md").read_text()


@pytest.mark.skipif(not shutil.which("semgrep"), reason="semgrep no instalado")
def test_cli_exclude_paths(vulnerable_repo, tmp_path):
    out = tmp_path / "informe"
    args = ["scan", str(vulnerable_repo), "--no-ai", "--no-history", "-o", str(out), "-f", "md"]
    result = CliRunner().invoke(
        app, [*args, "-x", "api", "-x", "web", "-x", "config.env", "-x", "requirements.txt", "--fail-on", "low"]
    )
    assert result.exit_code == 0, result.output
    assert "Sin hallazgos" in result.output or "Total** | **0" in out.with_suffix(".md").read_text()
