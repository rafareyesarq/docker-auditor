"""Trivy: vulnerabilidades conocidas y configuraciones inseguras."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from auditor_dockerfiles.herramientas import ejecutar_comando
from auditor_dockerfiles.modelo import Hallazgo, Severidad

NOMBRE = "trivy"

_NIVELES = {
    "CRITICAL": Severidad.CRITICA,
    "HIGH": Severidad.ALTA,
    "MEDIUM": Severidad.MEDIA,
    "LOW": Severidad.BAJA,
    "UNKNOWN": Severidad.INFO,
}


def _vulnerabilidad(objetivo: str, v: dict[str, Any]) -> Hallazgo:
    paquete = f"{v.get('PkgName', '?')} {v.get('InstalledVersion', '')}".strip()
    corregida = v.get("FixedVersion")
    recomendacion = (
        f"Actualiza {v.get('PkgName')} a {corregida}."
        if corregida
        else "Aún no hay versión corregida; evalúa cambiar la imagen base o el paquete."
    )
    return Hallazgo(
        herramienta=NOMBRE,
        regla=str(v.get("VulnerabilityID", "")),
        severidad=_NIVELES.get(str(v.get("Severity", "")), Severidad.INFO),
        mensaje=f"Vulnerabilidad en {paquete}: {v.get('Title', 'sin título')}",
        ubicacion=objetivo,
        recomendacion=recomendacion,
        url=str(v.get("PrimaryURL", "")),
    )


def _configuracion(objetivo: str, m: dict[str, Any]) -> Hallazgo:
    linea = (m.get("CauseMetadata") or {}).get("StartLine")
    return Hallazgo(
        herramienta=NOMBRE,
        regla=str(m.get("ID", "")),
        severidad=_NIVELES.get(str(m.get("Severity", "")), Severidad.INFO),
        mensaje=f"Configuración insegura: {m.get('Title', '')}",
        ubicacion=f"{objetivo}:{linea}" if linea else objetivo,
        recomendacion=str(m.get("Resolution", "")),
        url=str(m.get("PrimaryURL", "")),
    )


def parsear(texto: str) -> list[Hallazgo]:
    datos = json.loads(texto or "{}")
    hallazgos: list[Hallazgo] = []
    for resultado in datos.get("Results") or []:
        objetivo = str(resultado.get("Target", "?"))
        hallazgos += [_vulnerabilidad(objetivo, v) for v in resultado.get("Vulnerabilities") or []]
        hallazgos += [_configuracion(objetivo, m) for m in resultado.get("Misconfigurations") or []]
    return hallazgos


def ejecutar(raiz: Path) -> list[Hallazgo]:
    argumentos = ["fs", "--scanners", "vuln,misconfig", "--format", "json", "--quiet", str(raiz)]
    return parsear(ejecutar_comando("trivy", argumentos))
