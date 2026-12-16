# Imagen del auditor con hadolint y Trivy incluidos.
# Versiones verificadas el 16 dic 2026 (hadolint 2.16.1, Trivy 0.77.0, pip-audit 2.10.1).
ARG HADOLINT_VERSION=v2.16.1
ARG TRIVY_VERSION=0.77.0
ARG PIP_AUDIT_VERSION=2.10.1

FROM hadolint/hadolint:${HADOLINT_VERSION} AS hadolint
FROM aquasec/trivy:${TRIVY_VERSION} AS trivy

FROM python:3.13-slim AS construir
COPY --from=ghcr.io/astral-sh/uv:0.11.32 /uv /usr/local/bin/uv
WORKDIR /src
COPY . .
RUN uv build --wheel --out-dir /dist

FROM python:3.13-slim
ARG PIP_AUDIT_VERSION
COPY --from=hadolint /bin/hadolint /usr/local/bin/hadolint
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=construir /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl "pip-audit==${PIP_AUDIT_VERSION}" \
    && rm /tmp/*.whl \
    && useradd --create-home --uid 10001 auditor
USER 10001
WORKDIR /proyecto
ENTRYPOINT ["auditor"]
CMD ["revisar", "/proyecto"]
