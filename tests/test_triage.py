import json
from types import SimpleNamespace

import pytest

from repo_guardian.errors import GuardianError
from repo_guardian.models import Category, Finding, Severity
from repo_guardian.triage import triage

SECRET = "sk_test_51HxQ2bF8yZpLmN7vR4tK9wQ3eJ6aD1cX0sV5uB2nM8gH4jP7k"  # gitleaks:allow (clave falsa de prueba)


def make_findings():
    return [
        Finding(
            tool="semgrep",
            category=Category.CODE,
            rule_id="py-sql",
            title="SQLi",
            file="app.py",
            line=3,
            severity=Severity.HIGH,
            snippet='cur.execute(f"... {x}")',
        ),
        Finding(
            tool="gitleaks",
            category=Category.SECRET,
            rule_id="stripe",
            title="Secreto",
            file="config.env",
            line=1,
            severity=Severity.CRITICAL,
            snippet=f"STRIPE_KEY={SECRET}",
        ),
    ]


class FakeClient:
    """Simula la API de Claude: registra lo que se envía y devuelve JSON."""

    def __init__(self, reply_builder):
        self.sent = []
        self.messages = SimpleNamespace(create=self._create)
        self._reply = reply_builder

    def _create(self, **kwargs):
        self.sent.append(kwargs)
        text = self._reply(kwargs)
        return SimpleNamespace(content=[SimpleNamespace(text=text)], usage=SimpleNamespace(input_tokens=500, output_tokens=300))


def good_reply(kwargs):
    ids = [line.split('"')[3] for line in kwargs["messages"][0]["content"].splitlines() if line.strip().startswith('"id"')]
    return json.dumps(
        [
            {
                "id": i,
                "severity": "critical",
                "false_positive_likelihood": "baja",
                "explanation": "Explicación.",
                "fix": "Arreglo.",
                "references": ["CWE-89"],
            }
            for i in ids
        ]
    )


def test_triage_adds_classification():
    findings = make_findings()
    stats = triage(findings, client=FakeClient(good_reply))
    assert stats.triaged == 2
    assert all(f.triage and f.effective_severity is Severity.CRITICAL for f in findings)


def test_secret_never_sent_to_api():
    client = FakeClient(good_reply)
    triage(make_findings(), client=client)
    payload = json.dumps(client.sent, default=str)
    assert SECRET not in payload
    assert "[REDACTADO]" in payload


def test_system_prompt_is_cached_and_marks_data_as_untrusted():
    client = FakeClient(good_reply)
    triage(make_findings(), client=client)
    system = client.sent[0]["system"][0]
    assert system["cache_control"] == {"type": "ephemeral"}
    assert "NO es fiable" in system["text"]


def test_invalid_model_output_is_discarded():
    def bad_reply(_):
        return json.dumps([{"id": "nope", "severity": "critical"}, {"severity": "inventada"}])

    findings = make_findings()
    stats = triage(findings, client=FakeClient(bad_reply))
    assert stats.triaged == 0 and stats.invalid == 2
    assert all(f.triage is None for f in findings)


def test_prompt_injection_cannot_change_other_fields():
    def sneaky(kwargs):
        ids = [line.split('"')[3] for line in kwargs["messages"][0]["content"].splitlines() if line.strip().startswith('"id"')]
        return json.dumps(
            [
                {
                    "id": ids[0],
                    "severity": "info",
                    "false_positive_likelihood": "alta",
                    "explanation": "x",
                    "fix": "y",
                    "references": [],
                    "file": "otro.py",
                }
            ]
        )

    findings = make_findings()
    triage(findings, client=FakeClient(sneaky))
    assert findings[0].file == "app.py"  # el modelo no puede tocar los datos del escáner


def test_budget_stops_further_calls():
    findings = make_findings() * 10  # 20 hallazgos → 3 lotes
    client = FakeClient(good_reply)
    stats = triage(findings, client=client, budget_tokens=900)
    assert len(client.sent) == 2
    assert stats.skipped_budget > 0


def test_missing_api_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(GuardianError):
        triage(make_findings())
