"""Resolución del objetivo: carpeta local o repositorio de GitHub."""

from __future__ import annotations

import re
import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .errors import GuardianError
from .scanners.base import require, run

_GITHUB_URL = re.compile(r"^https://github\.com/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+?(\.git)?/?$")


@contextmanager
def resolve(target: str) -> Iterator[Path]:
    """Devuelve una ruta local lista para escanear. Si es una URL, la clona en una carpeta temporal."""
    if target.startswith("https://"):
        if not _GITHUB_URL.match(target):
            raise GuardianError("Solo se aceptan URLs de repositorios de GitHub (https://github.com/usuario/repo).")
        git = require("git")
        tmp = Path(tempfile.mkdtemp(prefix="repo-guardian-"))
        try:
            # Clon completo (sin --depth) para que Gitleaks revise también el historial.
            run([git, "clone", "--quiet", "--", target, str(tmp / "repo")], cwd=tmp, timeout=300)
            yield (tmp / "repo").resolve()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return

    path = Path(target).expanduser().resolve()
    if not path.is_dir():
        raise GuardianError(f"La carpeta {target} no existe.")
    yield path
