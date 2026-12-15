import shutil
from pathlib import Path

import pytest

FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable-app"
DATA = Path(__file__).parent / "data"


@pytest.fixture
def vulnerable_repo(tmp_path: Path) -> Path:
    """Copia la app vulnerable fuera de tests/ (Semgrep ignora las carpetas de tests por defecto)."""
    dest = tmp_path / "vulnerable-app"
    shutil.copytree(FIXTURE, dest)
    return dest.resolve()
