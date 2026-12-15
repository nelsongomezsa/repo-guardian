"""Interfaz de línea de comandos: repo-guardian scan <ruta o URL>."""

from __future__ import annotations

import sys
from enum import StrEnum
from pathlib import Path

import typer

from . import __version__, report
from .errors import GuardianError, ToolMissingError
from .models import ScanResult, Severity
from .scanners import gitleaks, osv, semgrep
from .target import resolve
from .triage import DEFAULT_MODEL, triage

app = typer.Typer(
    add_completion=False,
    help="Auditor de seguridad de repositorios con IA. Escanea solo repositorios propios o con permiso por escrito.",
)


class Fmt(StrEnum):
    md = "md"
    html = "html"
    sarif = "sarif"
    all = "all"


def _say(msg: str) -> None:
    typer.echo(msg, err=True)


@app.command()
def scan(
    target: str = typer.Argument(..., help="Carpeta local o URL https://github.com/usuario/repo"),
    out: Path = typer.Option(Path("informe"), "--out", "-o", help="Ruta base del informe (sin extensión)."),
    fmt: Fmt = typer.Option(Fmt.all, "--format", "-f", help="Formato del informe."),
    no_ai: bool = typer.Option(False, "--no-ai", help="No usar la API de Claude (gratis, solo escáneres)."),
    model: str = typer.Option(DEFAULT_MODEL, "--model", help="Modelo de Claude para clasificar."),
    max_findings: int = typer.Option(30, "--max-findings", min=1, help="Máximo de hallazgos que se envían a la IA."),
    budget: int = typer.Option(60_000, "--budget", min=1000, help="Límite aproximado de tokens de la API por escaneo."),
    semgrep_config: str = typer.Option(None, "--semgrep-config", help="Reglas de Semgrep (por defecto, las incluidas)."),
    exclude: list[str] = typer.Option(
        [], "--exclude", "-x", help="Ignora hallazgos en esta ruta (se puede repetir), p. ej. tests/fixtures."
    ),
    no_history: bool = typer.Option(False, "--no-history", help="Gitleaks solo en los ficheros actuales, sin historial."),
    fail_on: Severity = typer.Option(
        None, "--fail-on", help="Sale con código 1 si hay hallazgos de esta severidad o mayor (útil en CI)."
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Muestra el detalle técnico de los errores."),
) -> None:
    """Escanea un repositorio y genera el informe."""
    try:
        with resolve(target) as root:
            result = ScanResult(target=target)
            for name, fn in (
                ("semgrep", lambda: semgrep.scan(root, semgrep_config)),
                ("gitleaks", lambda: gitleaks.scan(root, history=not no_history)),
                ("osv-scanner", lambda: osv.scan(root)),
            ):
                _say(f"→ {name}…")
                try:
                    found = fn()
                except ToolMissingError as exc:
                    result.tools_skipped[name] = "no instalado"
                    _say(f"  ⚠ {exc}")
                    continue
                except GuardianError as exc:
                    result.tools_skipped[name] = "error"
                    _say(f"  ⚠ {name} falló: {exc}")
                    continue
                result.tools_run.append(name)
                found = [f for f in found if not _excluded(f.file, exclude)]
                result.findings.extend(found)
                _say(f"  {len(found)} hallazgos")

        if not no_ai and result.findings:
            selected = result.sorted_findings()[:max_findings]
            _say(f"→ Clasificando {len(selected)} hallazgos con {model}…")
            stats = triage(selected, model=model, budget_tokens=budget)
            result.ai_used, result.ai_model = stats.triaged > 0, model
            _say(f"  {stats.triaged} clasificados · {stats.input_tokens + stats.output_tokens} tokens")
            if stats.skipped_budget:
                _say(f"  ⚠ {stats.skipped_budget} sin clasificar por el límite de --budget")
            if stats.errors:
                _say(f"  ⚠ errores de la API: {', '.join(sorted(set(stats.errors)))}")

        written = _write(result, out, fmt)
        counts = result.counts()
        _say(
            "\nResumen: " + " · ".join(f"{s.label}: {counts[s]}" for s in Severity if counts[s])
            if result.findings
            else "\nSin hallazgos."
        )
        for path in written:
            _say(f"Informe: {path}")

        if fail_on and any(f.effective_severity.rank <= fail_on.rank for f in result.findings):
            raise typer.Exit(code=1)
    except GuardianError as exc:
        _say(f"Error: {exc}")
        raise typer.Exit(code=2) from (exc if verbose else None)
    except typer.Exit:
        raise
    except Exception as exc:  # sin stack trace salvo con --verbose
        if verbose:
            raise
        _say(f"Error inesperado ({type(exc).__name__}). Repite con --verbose para ver el detalle.")
        raise typer.Exit(code=2) from None


def _excluded(path: str, prefixes: list[str]) -> bool:
    clean = path.lstrip("./")
    return any(clean == p.strip("/") or clean.startswith(p.strip("/") + "/") for p in prefixes)


def _write(result: ScanResult, out: Path, fmt: Fmt) -> list[Path]:
    out.parent.mkdir(parents=True, exist_ok=True)
    targets = {
        Fmt.md: (".md", report.to_markdown),
        Fmt.html: (".html", report.to_html),
        Fmt.sarif: (".sarif", report.to_sarif),
    }
    chosen = list(targets) if fmt is Fmt.all else [fmt]
    written = []
    for key in chosen:
        ext, render = targets[key]
        path = out.with_suffix(ext)
        path.write_text(render(result), encoding="utf-8")
        written.append(path)
    return written


@app.command()
def version() -> None:
    """Muestra la versión."""
    typer.echo(f"repo-guardian {__version__}")


def main() -> None:  # punto de entrada del paquete
    app(prog_name="repo-guardian")


if __name__ == "__main__":
    sys.exit(main())
