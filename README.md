# Auditor de Dockerfiles en español

> Estado: en construcción (v0.1.0.dev0). Lanzamiento previsto: jueves 14 de enero de 2027.

Revisa tu Dockerfile y tu proyecto con **hadolint**, **Trivy** y **pip-audit**, y te entrega **un solo reporte en español**, ordenado por lo que debes arreglar primero.

## Por qué

Cada herramienta habla su propio idioma y su propia escala de severidad. Este auditor las traduce a una escala única (Crítica, Alta, Media, Baja, Info), explica cada hallazgo en español y te dice qué hacer.

## Uso

```bash
# Con Python (las herramientas que no tengas instaladas se omiten con un aviso)
pipx install rafareyesarq-auditor
auditor revisar .

# Reporte en Markdown, listo para pegar en un issue o un PR
auditor revisar . --formato markdown --salida reporte.md

# En CI: falla solo si hay hallazgos críticos
auditor revisar . --falla-en critica

# Con Docker (trae hadolint y Trivy incluidos)
docker run --rm -v "$PWD":/proyecto rafareyesarq/auditor revisar /proyecto
```

| Opción | Qué hace |
| --- | --- |
| `--formato` | `consola` (por defecto), `markdown` o `json` |
| `--salida` | Guarda el reporte en un archivo |
| `--falla-en` | Severidad mínima que hace salir con código 1 (por defecto `alta`) |
| `--solo` | Herramientas a usar, p. ej. `hadolint,trivy` |

## Qué revisa

| Herramienta | Qué encuentra |
| --- | --- |
| hadolint | Malas prácticas en el Dockerfile (etiquetas `latest`, `ADD`, root, caché de pip…) |
| Trivy | Vulnerabilidades conocidas y configuraciones inseguras |
| pip-audit | Vulnerabilidades en `requirements*.txt` |

## Clínica de Dockerfiles

¿Quieres que revisemos tu Dockerfile en público? Abre un issue con la plantilla «Revisa mi Dockerfile». Solo con tu permiso y nunca con secretos.

## Desarrollo

```bash
uv sync
uv run pytest
uv run ruff check . && uv run mypy
```

Licencia MIT.
