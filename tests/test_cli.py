import json
from pathlib import Path

import pytest

from auditor_dockerfiles import cli
from auditor_dockerfiles.herramientas import HerramientaNoDisponible
from auditor_dockerfiles.modelo import Hallazgo, Severidad


def _falsa(severidad: Severidad):  # type: ignore[no-untyped-def]
    def ejecutar(_: Path) -> list[Hallazgo]:
        return [Hallazgo("falsa", "R1", severidad, "Algo pasa", "Dockerfile:1", "Arréglalo")]

    return ejecutar


def _no_instalada(_: Path) -> list[Hallazgo]:
    raise HerramientaNoDisponible("trivy")


@pytest.fixture
def proyecto(tmp_path: Path) -> Path:
    (tmp_path / "Dockerfile").write_text("FROM python:latest\n")
    return tmp_path


def test_falla_si_hay_hallazgos_sobre_el_umbral(monkeypatch, proyecto) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(cli, "HERRAMIENTAS", {"hadolint": _falsa(Severidad.ALTA)})
    assert cli.main(["revisar", str(proyecto), "--solo", "hadolint"]) == 1


def test_pasa_si_todo_esta_bajo_el_umbral(monkeypatch, proyecto) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(cli, "HERRAMIENTAS", {"hadolint": _falsa(Severidad.MEDIA)})
    assert cli.main(["revisar", str(proyecto), "--solo", "hadolint"]) == 0


def test_avisa_herramientas_no_instaladas(monkeypatch, proyecto, capsys) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(
        cli, "HERRAMIENTAS", {"hadolint": _falsa(Severidad.BAJA), "trivy": _no_instalada}
    )
    codigo = cli.main(["revisar", str(proyecto), "--formato", "json"])
    datos = json.loads(capsys.readouterr().out)
    assert codigo == 0
    assert datos["omitidas"] == ["trivy (no instalada)"]
    assert datos["hallazgos"][0]["severidad"] == "baja"


def test_reporte_markdown_en_archivo(monkeypatch, proyecto) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(cli, "HERRAMIENTAS", {"hadolint": _falsa(Severidad.CRITICA)})
    salida = proyecto / "reporte.md"
    cli.main(
        [
            "revisar",
            str(proyecto),
            "--solo",
            "hadolint",
            "--formato",
            "markdown",
            "--salida",
            str(salida),
        ]
    )
    texto = salida.read_text(encoding="utf-8")
    assert "## Arregla primero" in texto
    assert "[Crítica] Algo pasa" in texto


def test_umbral_invalido(proyecto) -> None:  # type: ignore[no-untyped-def]
    assert cli.main(["revisar", str(proyecto), "--falla-en", "terrible"]) == 2


def test_error_si_ninguna_herramienta_esta_instalada(monkeypatch, proyecto) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(cli, "HERRAMIENTAS", {"trivy": _no_instalada})
    assert cli.main(["revisar", str(proyecto)]) == 3


def test_herramienta_que_falla_se_reporta_y_no_se_calla(monkeypatch, proyecto, capsys) -> None:  # type: ignore[no-untyped-def]
    def falla(_: Path) -> list[Hallazgo]:
        raise RuntimeError("trivy falló: no pudo descargar la base de datos")

    monkeypatch.setattr(cli, "HERRAMIENTAS", {"hadolint": _falsa(Severidad.BAJA), "trivy": falla})
    cli.main(["revisar", str(proyecto)])
    assert "no pudo descargar la base de datos" in capsys.readouterr().out
