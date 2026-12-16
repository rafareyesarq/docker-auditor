# Imagen del auditor con hadolint y Trivy incluidos.
# Verificar y fijar las últimas versiones estables antes del lanzamiento.
ARG HADOLINT_VERSION=v2.12.0
ARG TRIVY_VERSION=0.58.1
ARG PIP_AUDIT_VERSION=2.7.3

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
USER auditor
WORKDIR /proyecto
ENTRYPOINT ["auditor"]
CMD ["revisar", "/proyecto"]
