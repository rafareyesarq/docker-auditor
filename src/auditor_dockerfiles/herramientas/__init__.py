"""Adaptadores: cada uno ejecuta una herramienta externa y traduce su JSON a Hallazgo."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


class HerramientaNoDisponible(RuntimeError):
    """La herramienta no está instalada en el PATH."""


def ejecutar_comando(binario: str, argumentos: list[str]) -> str:
    """Corre la herramienta y devuelve su salida estándar.

    Estas herramientas salen con código distinto de 0 cuando encuentran problemas,
    así que no se trata como error: el resultado se juzga por el JSON.
    """
    ruta = shutil.which(binario)
    if ruta is None:
        raise HerramientaNoDisponible(binario)
    resultado = subprocess.run([ruta, *argumentos], capture_output=True, text=True, check=False)
    if not resultado.stdout.strip() and resultado.returncode != 0:
        ultima = (resultado.stderr.strip().splitlines() or ["sin detalle"])[-1]
        raise RuntimeError(f"{binario} falló: {ultima[:300]}")
    return resultado.stdout


def buscar_dockerfiles(raiz: Path) -> list[Path]:
    if raiz.is_file():
        return [raiz]
    patrones = ("Dockerfile", "Dockerfile.*", "*.Dockerfile", "*.dockerfile")
    encontrados = {p for patron in patrones for p in raiz.rglob(patron) if p.is_file()}
    return sorted(p for p in encontrados if ".git" not in p.parts)


def buscar_requirements(raiz: Path) -> list[Path]:
    if raiz.is_file():
        return []
    return sorted(p for p in raiz.rglob("requirements*.txt") if ".git" not in p.parts)
