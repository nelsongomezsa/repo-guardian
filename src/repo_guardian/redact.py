"""Redacción de secretos: nada sensible sale del equipo ni llega al informe."""

from __future__ import annotations

import re

# Patrones genéricos por si un escáner de código muestra una línea con una clave.
_PATTERNS = [
    re.compile(r"(?i)(sk-ant-[a-z0-9_\-]{8,})"),
    re.compile(r"(?i)(sk_(?:live|test)_[a-z0-9]{8,})"),
    re.compile(r"(AKIA[0-9A-Z]{16})"),
    re.compile(r"(gh[pousr]_[A-Za-z0-9]{20,})"),
    re.compile(r"(xox[abpr]-[A-Za-z0-9\-]{10,})"),
    re.compile(r"(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,})"),
    re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)"),
    re.compile(r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|apikey|client[_-]?secret)\s*[:=]\s*['\"]?)([^'\"\s]{6,})"),
]


def redact_secret(value: str, keep: int = 4) -> str:
    """Deja visibles solo los primeros caracteres: 'sk-a…[REDACTADO]'."""
    if not value:
        return value
    keep = min(keep, max(len(value) // 4, 0))
    return f"{value[:keep]}…[REDACTADO]"


def redact_text(text: str) -> str:
    """Tapa cualquier cosa con pinta de secreto dentro de un texto libre."""
    if not text:
        return text
    for pattern in _PATTERNS:
        if pattern.groups == 2:
            text = pattern.sub(lambda m: m.group(1) + redact_secret(m.group(2)), text)
        else:
            text = pattern.sub(lambda m: redact_secret(m.group(1)), text)
    return text
