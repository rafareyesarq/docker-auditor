"""Línea de comandos: `auditor revisar RUTA`."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from auditor_dockerfiles import __version__
from auditor_dockerfiles.herramientas import HerramientaNoDisponible, hadolint, pip_audit, trivy
from auditor_dockerfiles.modelo import Hallazgo, Severidad
from auditor_dockerfiles.reporte import FORMATOS

HERRAMIENTAS: dict[str, Callable[[Path], list[Hallazgo]]] = {
    hadolint.NOMBRE: hadolint.ejecutar,
    trivy.NOMBRE: trivy.ejecutar,
    pip_audit.NOMBRE: pip_audit.ejecutar,
}


def auditar(raiz: Path, nombres: Sequence[str]) -> tuple[list[Hallazgo], list[str]]:
    hallazgos: list[Hallazgo] = []
    omitidas: list[str] = []
    for nombre in nombres:
        try:
            hallazgos += HERRAMIENTAS[nombre](raiz)
        except HerramientaNoDisponible:
            omitidas.append(f"{nombre} (no instalada)")
        except RuntimeError as error:
            omitidas.append(f"{nombre} ({error})")
    return hallazgos, omitidas


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auditor", description="Auditor de Dockerfiles en español."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="comando", required=True)

    revisar = sub.add_parser("revisar", help="Revisa un Dockerfile o una carpeta.")
    revisar.add_argument("ruta", type=Path, help="Dockerfile o carpeta del proyecto.")
    revisar.add_argument("--formato", choices=sorted(FORMATOS), default="consola")
    revisar.add_argument("--salida", type=Path, help="Guarda el reporte en este archivo.")
    revisar.add_argument(
        "--falla-en",
        default="alta",
        help="Sale con código 1 si hay hallazgos de esta severidad o más (por defecto: alta).",
    )
    revisar.add_argument(
        "--solo",
        default=",".join(HERRAMIENTAS),
        help=f"Herramientas a usar, separadas por coma (por defecto: {','.join(HERRAMIENTAS)}).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        umbral = Severidad.desde_texto(args.falla_en)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    nombres = [n.strip() for n in args.solo.split(",") if n.strip()]
    desconocidas = [n for n in nombres if n not in HERRAMIENTAS]
    if desconocidas:
        print(f"Herramientas desconocidas: {', '.join(desconocidas)}", file=sys.stderr)
        return 2
    if not args.ruta.exists():
        print(f"No existe: {args.ruta}", file=sys.stderr)
        return 2

    hallazgos, omitidas = auditar(args.ruta, nombres)
    if omitidas and len(omitidas) == len(nombres):
        print(
            f"No se pudo ejecutar ninguna herramienta: {'; '.join(omitidas)}. "
            "Instálalas o usa la imagen Docker del auditor.",
            file=sys.stderr,
        )
        return 3
    texto = FORMATOS[args.formato](hallazgos, omitidas)
    if args.salida:
        args.salida.write_text(texto, encoding="utf-8")
    else:
        sys.stdout.write(texto)
    return 1 if any(h.severidad >= umbral for h in hallazgos) else 0


if __name__ == "__main__":
    raise SystemExit(main())
