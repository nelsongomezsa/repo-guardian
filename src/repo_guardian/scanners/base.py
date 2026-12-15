"""Ejecución segura de herramientas externas."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from ..errors import GuardianError, ToolMissingError

INSTALL_HINTS = {
    "semgrep": "brew install semgrep  (o: pipx install semgrep)",
    "gitleaks": "brew install gitleaks",
    "osv-scanner": "brew install osv-scanner",
}


def require(binary: str) -> str:
    path = shutil.which(binary)
    if not path:
        raise ToolMissingError(f"{binary} no está instalado. Instálalo con: {INSTALL_HINTS.get(binary, binary)}")
    return path


def run(args: list[str], cwd: Path, ok_codes: tuple[int, ...] = (0,), timeout: int = 600) -> subprocess.CompletedProcess:
    """Ejecuta un comando sin shell (lista de argumentos) y devuelve el resultado."""
    try:
        proc = subprocess.run(
            args,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise GuardianError(f"{args[0]} tardó más de {timeout} s y se ha detenido.") from exc
    if proc.returncode not in ok_codes:
        detail = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or ["sin detalle"]
        raise GuardianError(f"{Path(args[0]).name} terminó con código {proc.returncode}: {detail[0]}")
    return proc
