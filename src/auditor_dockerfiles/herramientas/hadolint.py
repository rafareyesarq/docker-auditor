"""hadolint: buenas prácticas del Dockerfile."""

from __future__ import annotations

import json
from pathlib import Path

from auditor_dockerfiles.herramientas import buscar_dockerfiles, ejecutar_comando
from auditor_dockerfiles.modelo import Hallazgo, Severidad

NOMBRE = "hadolint"

_NIVELES = {
    "error": Severidad.ALTA,
    "warning": Severidad.MEDIA,
    "info": Severidad.BAJA,
    "style": Severidad.INFO,
}

# Explicación en español de las reglas más frecuentes. Las demás usan el mensaje original.
REGLAS: dict[str, tuple[str, str]] = {
    "DL3002": (
        "El contenedor termina corriendo como root.",
        "Crea un usuario sin privilegios y cámbiate a él con USER al final.",
    ),
    "DL3006": (
        "La imagen base no tiene versión.",
        "Fija una etiqueta explícita, por ejemplo python:3.13-slim.",
    ),
    "DL3007": (
        "Se usa la etiqueta latest.",
        "latest cambia sin aviso; fija una versión para que el build sea repetible.",
    ),
    "DL3008": (
        "apt-get install sin versiones fijas.",
        "Fija versiones (paquete=versión) para builds repetibles.",
    ),
    "DL3009": (
        "No se borran las listas de apt.",
        "Agrega 'rm -rf /var/lib/apt/lists/*' en el mismo RUN para aligerar la imagen.",
    ),
    "DL3013": (
        "pip install sin versiones fijas.",
        "Fija versiones o usa un requirements.txt con versiones exactas.",
    ),
    "DL3018": (
        "apk add sin versiones fijas.",
        "Fija versiones (paquete=versión) para builds repetibles.",
    ),
    "DL3020": (
        "Se usa ADD para copiar archivos.",
        "Usa COPY; ADD solo cuando necesites descomprimir un archivo local.",
    ),
    "DL3025": (
        "CMD o ENTRYPOINT no usan la forma JSON.",
        'Usa la forma JSON, por ejemplo CMD ["python", "app.py"], para que lleguen las señales.',
    ),
    "DL3042": (
        "pip guarda caché dentro de la imagen.",
        "Usa 'pip install --no-cache-dir'.",
    ),
    "DL3059": (
        "Varias instrucciones RUN seguidas.",
        "Únelas cuando tenga sentido para reducir capas.",
    ),
    "DL3066": (
        "USER usa un nombre en lugar de un número.",
        "Usa el UID numérico (p. ej. USER 10001) para que Kubernetes valide runAsNonRoot.",
    ),
    "DL4006": (
        "RUN con tubería sin 'pipefail'.",
        'Agrega SHELL ["/bin/bash", "-o", "pipefail", "-c"] antes de ese RUN.',
    ),
}


def parsear(texto: str) -> list[Hallazgo]:
    hallazgos = []
    for item in json.loads(texto or "[]"):
        codigo = str(item.get("code", ""))
        mensaje, recomendacion = REGLAS.get(codigo, (str(item.get("message", "")), ""))
        hallazgos.append(
            Hallazgo(
                herramienta=NOMBRE,
                regla=codigo,
                severidad=_NIVELES.get(str(item.get("level", "")), Severidad.BAJA),
                mensaje=mensaje,
                ubicacion=f"{item.get('file', '?')}:{item.get('line', '?')}",
                recomendacion=recomendacion,
                url=f"https://github.com/hadolint/hadolint/wiki/{codigo}" if codigo else "",
            )
        )
    return hallazgos


def ejecutar(raiz: Path) -> list[Hallazgo]:
    hallazgos: list[Hallazgo] = []
    for dockerfile in buscar_dockerfiles(raiz):
        hallazgos += parsear(ejecutar_comando("hadolint", ["--format", "json", str(dockerfile)]))
    return hallazgos
