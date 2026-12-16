import json

from auditor_dockerfiles.herramientas import hadolint, pip_audit, trivy
from auditor_dockerfiles.modelo import Severidad

HADOLINT = json.dumps(
    [
        {
            "code": "DL3007",
            "column": 1,
            "file": "Dockerfile",
            "level": "warning",
            "line": 1,
            "message": "Using latest is prone to errors",
        },
        {
            "code": "DL9999",
            "column": 1,
            "file": "Dockerfile",
            "level": "error",
            "line": 4,
            "message": "Regla nueva",
        },
    ]
)

TRIVY = json.dumps(
    {
        "Results": [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-0001",
                        "PkgName": "flask",
                        "InstalledVersion": "2.0.0",
                        "FixedVersion": "2.3.2",
                        "Severity": "HIGH",
                        "Title": "Fuga de sesión",
                        "PrimaryURL": "https://avd.aquasec.com/x",
                    },
                ],
            },
            {
                "Target": "Dockerfile",
                "Misconfigurations": [
                    {
                        "ID": "DS002",
                        "Title": "Image user should not be 'root'",
                        "Severity": "HIGH",
                        "Resolution": "Add 'USER <non root user name>'",
                        "CauseMetadata": {"StartLine": 7},
                    },
                ],
            },
            {"Target": "vacío", "Vulnerabilities": None},
        ]
    }
)

PIP_AUDIT = json.dumps(
    {
        "dependencies": [
            {
                "name": "requests",
                "version": "2.19.0",
                "vulns": [{"id": "PYSEC-2018-28", "fix_versions": ["2.20.0"]}],
            },
            {"name": "idna", "version": "3.7", "vulns": []},
        ],
        "fixes": [],
    }
)


def test_hadolint_traduce_reglas_conocidas_y_conserva_las_demas() -> None:
    conocida, nueva = hadolint.parsear(HADOLINT)
    assert conocida.severidad is Severidad.MEDIA
    assert "latest" in conocida.mensaje and conocida.recomendacion
    assert conocida.ubicacion == "Dockerfile:1"
    assert nueva.severidad is Severidad.ALTA
    assert nueva.mensaje == "Regla nueva"


def test_trivy_lee_vulnerabilidades_y_configuraciones() -> None:
    vuln, config = trivy.parsear(TRIVY)
    assert vuln.regla == "CVE-2024-0001"
    assert "2.3.2" in vuln.recomendacion
    assert config.ubicacion == "Dockerfile:7"
    assert config.severidad is Severidad.ALTA


def test_pip_audit_solo_reporta_dependencias_vulnerables() -> None:
    (unico,) = pip_audit.parsear(PIP_AUDIT, origen="app/requirements.txt")
    assert unico.regla == "PYSEC-2018-28"
    assert "2.20.0" in unico.recomendacion
    assert unico.ubicacion == "app/requirements.txt"


def test_salidas_vacias_no_rompen() -> None:
    assert hadolint.parsear("") == []
    assert trivy.parsear("") == []
    assert pip_audit.parsear("") == []


def test_pip_audit_agrupa_por_paquete_sin_duplicados() -> None:
    texto = json.dumps(
        {
            "dependencies": [
                {
                    "name": "urllib3",
                    "version": "1.23",
                    "vulns": [
                        {"id": "PYSEC-B", "fix_versions": ["1.26.17", "2.0.6"]},
                        {"id": "PYSEC-B", "fix_versions": ["1.26.17", "2.0.6"]},
                        {"id": "PYSEC-A", "fix_versions": ["2.10.0"]},
                        {"id": "PYSEC-C", "fix_versions": []},
                    ],
                },
            ]
        }
    )
    (unico,) = pip_audit.parsear(texto)
    assert unico.mensaje == "3 vulnerabilidades conocidas en urllib3 1.23"
    assert unico.regla == "PYSEC-A (+2)"
    assert "2.10.0" in unico.recomendacion
    assert "PYSEC-C" in unico.recomendacion


def test_trivy_con_salida_real_de_misconfig() -> None:
    from pathlib import Path

    texto = (Path(__file__).parent / "datos" / "trivy_misconfig_real.json").read_text()
    reglas = {h.regla: h for h in trivy.parsear(texto)}
    assert set(reglas) == {"DS-0002", "DS-0005", "DS-0026"}
    assert reglas["DS-0002"].severidad is Severidad.ALTA
