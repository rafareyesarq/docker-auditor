"""Modelo común: todas las herramientas se traducen a una lista de Hallazgo."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class Severidad(IntEnum):
    """Escala única para comparar hallazgos de herramientas distintas."""

    INFO = 0
    BAJA = 1
    MEDIA = 2
    ALTA = 3
    CRITICA = 4

    @property
    def etiqueta(self) -> str:
        return {
            Severidad.INFO: "Info",
            Severidad.BAJA: "Baja",
            Severidad.MEDIA: "Media",
            Severidad.ALTA: "Alta",
            Severidad.CRITICA: "Crítica",
        }[self]

    @classmethod
    def desde_texto(cls, texto: str) -> Severidad:
        """Acepta 'alta', 'ALTA', 'critica' o 'crítica'."""
        normal = texto.strip().upper().replace("Í", "I")
        try:
            return cls[normal]
        except KeyError as error:
            opciones = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"Severidad desconocida: {texto!r}. Usa una de: {opciones}") from error


@dataclass(frozen=True)
class Hallazgo:
    herramienta: str
    regla: str
    severidad: Severidad
    mensaje: str
    ubicacion: str
    recomendacion: str = ""
    url: str = ""


def priorizar(hallazgos: list[Hallazgo]) -> list[Hallazgo]:
    """Ordena de más grave a menos grave y, dentro de cada nivel, por herramienta y ubicación."""
    return sorted(hallazgos, key=lambda h: (-h.severidad, h.herramienta, h.ubicacion, h.regla))
