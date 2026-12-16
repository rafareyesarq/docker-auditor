"""pip-audit: vulnerabilidades en dependencias de Python (requirements*.txt).

Se agrupa un hallazgo por paquete: una dependencia vieja puede acumular decenas de
avisos y taparía lo demás. La recomendación es la versión que corrige todos.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from auditor_dockerfiles.herramientas import buscar_requirements, ejecutar_comando
from auditor_dockerfiles.modelo import Hallazgo, Severidad

NOMBRE = "pip-audit"


def _clave_version(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", version))


def _hallazgo(dependencia: dict[str, Any], origen: str) -> Hallazgo | None:
    vulns: dict[str, list[str]] = {}
    for vuln in dependencia.get("vulns") or []:
        identificador = str(vuln.get("id", ""))
        vulns.setdefault(identificador, []).extend(vuln.get("fix_versions") or [])
    if not vulns:
        return None

    nombre = dependencia.get("name", "?")
    ids = sorted(vulns)
    sin_correccion = [i for i in ids if not vulns[i]]
    correcciones = [v for versiones in vulns.values() for v in versiones]
    if correcciones:
        objetivo = max(correcciones, key=_clave_version)
        recomendacion = f"Actualiza {nombre} a {objetivo} o superior."
        if sin_correccion:
            recomendacion += f" Sin corrección todavía: {', '.join(sin_correccion)}."
    else:
        recomendacion = "Aún no hay versión corregida; evalúa reemplazar la dependencia."

    cantidad = len(ids)
    avisos = (
        "1 vulnerabilidad conocida" if cantidad == 1 else f"{cantidad} vulnerabilidades conocidas"
    )
    return Hallazgo(
        herramienta=NOMBRE,
        regla=ids[0] if cantidad == 1 else f"{ids[0]} (+{cantidad - 1})",
        # pip-audit no informa severidad: se marca Alta por ser vulnerabilidad pública.
        severidad=Severidad.ALTA,
        mensaje=f"{avisos} en {nombre} {dependencia.get('version', '')}".strip(),
        ubicacion=origen,
        recomendacion=recomendacion,
        url=f"https://osv.dev/list?ecosystem=PyPI&q={nombre}",
    )


def parsear(texto: str, origen: str = "requirements.txt") -> list[Hallazgo]:
    datos = json.loads(texto or "{}")
    hallazgos = [_hallazgo(d, origen) for d in datos.get("dependencies") or []]
    return [h for h in hallazgos if h is not None]


def ejecutar(raiz: Path) -> list[Hallazgo]:
    hallazgos: list[Hallazgo] = []
    for archivo in buscar_requirements(raiz):
        salida = ejecutar_comando(
            "pip-audit", ["-r", str(archivo), "-f", "json", "--progress-spinner", "off"]
        )
        hallazgos += parsear(salida, origen=str(archivo))
    return hallazgos
