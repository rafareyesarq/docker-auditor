"""Reportes en español: consola, Markdown (para issues y PR) y JSON (para máquinas)."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict

from auditor_dockerfiles.modelo import Hallazgo, Severidad, priorizar

TOP = 5


def _resumen(hallazgos: list[Hallazgo]) -> str:
    conteo = Counter(h.severidad for h in hallazgos)
    partes = [f"{s.etiqueta}: {conteo.get(s, 0)}" for s in sorted(Severidad, reverse=True)]
    return " · ".join(partes)


def markdown(hallazgos: list[Hallazgo], omitidas: list[str]) -> str:
    ordenados = priorizar(hallazgos)
    lineas = ["# Reporte del auditor", "", f"**Total:** {len(ordenados)} · {_resumen(ordenados)}"]
    if omitidas:
        lineas += ["", f"> No se ejecutaron (no instaladas): {', '.join(omitidas)}"]
    if not ordenados:
        cierre = (
            "Sin hallazgos en las herramientas que sí se ejecutaron."
            if omitidas
            else ("Sin hallazgos. Buen trabajo.")
        )
        lineas += ["", cierre]
        return "\n".join(lineas) + "\n"

    lineas += ["", "## Arregla primero", ""]
    for h in ordenados[:TOP]:
        lineas.append(f"1. **[{h.severidad.etiqueta}] {h.mensaje}** ({h.ubicacion})")
        if h.recomendacion:
            lineas.append(f"   - Qué hacer: {h.recomendacion}")

    lineas += [
        "",
        "## Todos los hallazgos",
        "",
        "| Severidad | Herramienta | Regla | Ubicación | Hallazgo |",
        "| --- | --- | --- | --- | --- |",
    ]
    for h in ordenados:
        regla = f"[{h.regla}]({h.url})" if h.url else h.regla
        mensaje = h.mensaje.replace("|", "\\|")
        lineas.append(
            f"| {h.severidad.etiqueta} | {h.herramienta} | {regla} | {h.ubicacion} | {mensaje} |"
        )
    return "\n".join(lineas) + "\n"


def consola(hallazgos: list[Hallazgo], omitidas: list[str]) -> str:
    ordenados = priorizar(hallazgos)
    lineas = [f"Total: {len(ordenados)} · {_resumen(ordenados)}"]
    if omitidas:
        lineas.append(f"Aviso: no se ejecutaron (no instaladas): {', '.join(omitidas)}")
    for h in ordenados:
        lineas.append(f"[{h.severidad.etiqueta:>7}] {h.herramienta} {h.regla} {h.ubicacion}")
        lineas.append(f"          {h.mensaje}")
        if h.recomendacion:
            lineas.append(f"          → {h.recomendacion}")
    return "\n".join(lineas) + "\n"


def como_json(hallazgos: list[Hallazgo], omitidas: list[str]) -> str:
    datos = {
        "total": len(hallazgos),
        "omitidas": omitidas,
        "hallazgos": [
            {**asdict(h), "severidad": h.severidad.name.lower()} for h in priorizar(hallazgos)
        ],
    }
    return json.dumps(datos, ensure_ascii=False, indent=2) + "\n"


FORMATOS = {"consola": consola, "markdown": markdown, "json": como_json}
