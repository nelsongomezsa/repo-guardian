# repo-guardian

**Auditor de seguridad de repositorios con IA.** Combina tres escáneres de código abierto (Semgrep, Gitleaks y osv-scanner) y usa la API de Claude para explicar cada hallazgo en lenguaje claro, estimar su gravedad real y proponer cómo arreglarlo.

[![CI](https://github.com/nelsongomezsa/repo-guardian/actions/workflows/ci.yml/badge.svg)](https://github.com/nelsongomezsa/repo-guardian/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Licencia](https://img.shields.io/badge/licencia-MIT-green)

![Informe HTML de repo-guardian](docs/captura-informe.png)

> ⚠️ **Uso responsable:** escanea solo repositorios propios o con permiso por escrito del propietario.

## El problema

Los escáneres de seguridad encuentran muchos posibles fallos, pero su salida es técnica, está en inglés y mezcla problemas graves con falsos positivos. Un equipo pequeño no tiene tiempo de revisar cada aviso uno a uno.

repo-guardian ejecuta los escáneres, une sus resultados en un único informe y, opcionalmente, pide a Claude que actúe como analista de AppSec: qué es cada fallo, qué podría hacer un atacante, si parece un falso positivo y cómo se corrige.

## Qué detecta

| Escáner | Qué busca | Ejemplos |
|---|---|---|
| **Semgrep** (reglas propias incluidas) | Patrones de código inseguro en Python, JavaScript/TypeScript, Java y Dockerfile | Inyección SQL, inyección de comandos, XSS, `eval`, hashes débiles, CORS abierto, tokens en `localStorage`, secretos de JWT en el código |
| **Gitleaks** | Secretos en los ficheros **y en todo el historial de git** | Claves de API, tokens de Stripe, AWS, GitHub… |
| **osv-scanner** | Dependencias con vulnerabilidades conocidas (CVE) | `requests 2.19.0` → actualizar a `2.20.0` |

Las reglas de Semgrep están en [`src/repo_guardian/rules`](src/repo_guardian/rules), escritas en español y mapeadas a CWE y OWASP Top 10, para que funcione sin conexión con el registro de Semgrep.

## Cómo funciona

```mermaid
flowchart LR
    A[Repositorio<br/>local o GitHub] --> B[Semgrep]
    A --> C[Gitleaks]
    A --> D[osv-scanner]
    B & C & D --> E[Formato común<br/>de hallazgos]
    E --> F[Redacción de secretos]
    F --> G[Claude API<br/>clasificación]
    G --> H[Validación<br/>con Pydantic]
    E -. modo --no-ai .-> I
    H --> I[Informe<br/>HTML · Markdown · SARIF]
```

El detalle de cada paso y las decisiones de diseño están en [docs/COMO_FUNCIONA.md](docs/COMO_FUNCIONA.md).

## Seguridad del propio proyecto

Una herramienta de seguridad tiene que dar ejemplo:

- **Los secretos nunca salen del equipo.** Antes de enviar nada a la API, el valor de cada secreto se sustituye por `sk_t…[REDACTADO]`. Hay un test que lo comprueba.
- **El código analizado se trata como no fiable.** Un repositorio podría incluir texto para manipular a la IA (*prompt injection*). El prompt lo marca como datos, la respuesta se valida con Pydantic y el modelo no puede modificar los datos del escáner (fichero, línea, herramienta).
- **Sin XSS en el informe.** Todo se escapa con Jinja2 y el HTML lleva una Content-Security-Policy que bloquea scripts.
- **Sin inyección de comandos.** Los escáneres se ejecutan con una lista de argumentos, nunca con `shell=True`, y solo se aceptan URLs de GitHub.
- **API key solo por variable de entorno** (`ANTHROPIC_API_KEY`). `.env` está en `.gitignore`.
- **Coste controlado:** modelo Haiku por defecto, lotes de hallazgos, *prompt caching*, `--max-findings` y `--budget`. Con `--no-ai` es gratis.
- **Cadena de suministro:** dependencias fijadas, Dependabot, acciones de GitHub fijadas por commit y binarios descargados con verificación de checksum SHA-256.
- **Se audita a sí mismo** en cada push con su propia GitHub Action.

## Instalación (macOS)

```bash
brew install semgrep gitleaks osv-scanner
git clone https://github.com/nelsongomezsa/repo-guardian.git
cd repo-guardian
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -e .
```

## Uso

```bash
# Gratis, solo escáneres
repo-guardian scan ~/Proyectos/mi-app --no-ai

# Con clasificación de Claude
export ANTHROPIC_API_KEY=...        # nunca la escribas en el código
repo-guardian scan https://github.com/usuario/repo -o informes/mi-repo

# En CI: falla si hay algo alto o crítico, ignorando una carpeta
repo-guardian scan . --fail-on high --exclude tests/fixtures
```

| Opción | Para qué sirve |
|---|---|
| `--no-ai` | Informe solo con los escáneres, sin coste |
| `--format md\|html\|sarif\|all` | Formato del informe (por defecto, los tres) |
| `--max-findings 30` | Máximo de hallazgos que se envían a la IA |
| `--budget 60000` | Límite aproximado de tokens por escaneo |
| `--exclude RUTA` | Ignora hallazgos en una ruta (repetible) |
| `--no-history` | Gitleaks solo en los ficheros actuales |
| `--fail-on high` | Código de salida 1 si hay hallazgos de esa gravedad o mayor |

## GitHub Action

```yaml
# .github/workflows/seguridad.yml
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  repo-guardian:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - id: guardian
        uses: nelsongomezsa/repo-guardian@main
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}   # opcional
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: "${{ steps.guardian.outputs.sarif }}" }
```

El resumen aparece en la pestaña del job y los hallazgos en **Security → Code scanning**.

## Resultados en mis propios proyectos

Lo he pasado por mis repositorios (sin IA, solo Semgrep y Gitleaks):

| Repositorio | Hallazgos | Valoración |
|---|---|---|
| [gestionapro](https://github.com/nelsongomezsa/gestionapro) (Spring Boot + SwiftUI) | 2 | Ambos justificados: SHA-1 lo exige la API de *Have I Been Pwned* (k-anonimato, no se usa para guardar contraseñas) y CSRF está desactivado a propósito porque es una API sin cookies con JWT |
| [fifti](https://github.com/nelsongomezsa/fifti) (Next.js + Supabase) | 0 | — |
| [bitcoin-tracker](https://github.com/nelsongomezsa/bitcoin-tracker) (React + Firebase) | 0 | — |

El caso de GestionAp PRO muestra justo para qué sirve la clasificación con IA: un escáner por sí solo marca los dos avisos igual, y hace falta contexto para saber que no son fallos reales. Informes completos en [`examples/`](examples).

## Tests

```bash
pip install -e ".[dev]"
pytest -q        # 20 tests: escáneres, redacción de secretos, IA simulada, informes y CLI
```

Los tests de la IA usan un cliente simulado: no gastan créditos ni necesitan API key. La carpeta [`tests/fixtures/vulnerable-app`](tests/fixtures/vulnerable-app) contiene una app con fallos puestos a propósito (claves falsas) para comprobar que se detectan.

## Stack

Python 3.11+ · Typer · Pydantic · Jinja2 · SDK de Anthropic · Semgrep · Gitleaks · osv-scanner · pytest · Ruff · GitHub Actions

## Autor

**Nelson Gómez Sánchez** · Desarrollo de software y ciberseguridad · [Portfolio](https://nelsongomezsa.github.io) · [LinkedIn](https://www.linkedin.com/in/nelson-gómez-sánchez)

Licencia MIT.
