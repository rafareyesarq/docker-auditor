"""pip-audit: vulnerabilidades en dependencias de Python (requirements*.txt)."""

from __future__ import annotations

import json
from pathlib import Path

from auditor_dockerfiles.herramientas import buscar_requirements, ejecutar_comando
from auditor_dockerfiles.modelo import Hallazgo, Severidad

NOMBRE = "pip-audit"


def parsear(texto: str, origen: str = "requirements.txt") -> list[Hallazgo]:
    datos = json.loads(texto or "{}")
    hallazgos = []
    for dependencia in datos.get("dependencies") or []:
        for vuln in dependencia.get("vulns") or []:
            correcciones = vuln.get("fix_versions") or []
            nombre = dependencia.get("name", "?")
            recomendacion = (
                f"Actualiza {nombre} a {', '.join(correcciones)} o superior."
                if correcciones
                else "Aún no hay versión corregida; evalúa reemplazar la dependencia."
            )
            identificador = str(vuln.get("id", ""))
            hallazgos.append(
                Hallazgo(
                    herramienta=NOMBRE,
                    regla=identificador,
                    # pip-audit no informa severidad: se marca Alta por ser una vulnerabilidad
                    # conocida con identificador público. Ajustable cuando se cruce con OSV.
                    severidad=Severidad.ALTA,
                    mensaje=f"Vulnerabilidad en {nombre} {dependencia.get('version', '')}".strip(),
                    ubicacion=origen,
                    recomendacion=recomendacion,
                    url=f"https://osv.dev/vulnerability/{identificador}" if identificador else "",
                )
            )
    return hallazgos


def ejecutar(raiz: Path) -> list[Hallazgo]:
    hallazgos: list[Hallazgo] = []
    for archivo in buscar_requirements(raiz):
        salida = ejecutar_comando(
            "pip-audit", ["-r", str(archivo), "-f", "json", "--progress-spinner", "off"]
        )
        hallazgos += parsear(salida, origen=str(archivo))
    return hallazgos
