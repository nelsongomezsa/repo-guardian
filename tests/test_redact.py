from repo_guardian.redact import redact_secret, redact_text


def test_redact_secret_keeps_only_prefix():
    out = redact_secret("sk_test_51HxQ2bF8yZpLmN7vR4tK9wQ")  # gitleaks:allow (clave falsa de prueba)
    assert out.startswith("sk_t") and out.endswith("[REDACTADO]")
    assert "51HxQ2" not in out


def test_redact_secret_short_values_hide_everything():
    assert redact_secret("abc") == "…[REDACTADO]"


def test_redact_text_patterns():
    text = 'API_KEY = "sk-ant-api03-ABCDEFGHIJKLMNOP"\npassword: hunter2hunter2\nAKIAIOSFODNN7EXAMPLE'
    out = redact_text(text)
    assert "ABCDEFGHIJKLMNOP" not in out
    assert "hunter2hunter2" not in out
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert out.count("[REDACTADO]") >= 3
