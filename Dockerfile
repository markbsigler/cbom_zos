# Multi-stage Dockerfile for cbom-zos
# Stage 1 (builder): installs uv + OpenJDK to compile the ANTLR4 HLASM grammar once.
# Stage 2 (runtime): slim Python image with ZERO Java runtime — fast and small in CI.

FROM python:3.13-slim AS builder

ARG ANTLR4_VERSION=4.13.2

RUN apt-get update && apt-get install -y --no-install-recommends \
        default-jre-headless \
        curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /uvx /usr/local/bin/

WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE Makefile ./
COPY src ./src
COPY packages ./packages

RUN uv sync --all-packages --no-dev --extra validate --frozen
# Download the ANTLR jar with retries and a mirror fallback (Maven Central rate-limits CI) and
# run it directly rather than through antlr4-tools' single-shot download.
RUN for base in https://repo1.maven.org/maven2 https://maven-central.storage-download.googleapis.com/maven2; do \
        curl -fsSL --retry 5 --retry-all-errors -o /tmp/antlr4-complete.jar \
            "$base/org/antlr/antlr4/${ANTLR4_VERSION}/antlr4-${ANTLR4_VERSION}-complete.jar" && break; \
    done \
    && java -jar /tmp/antlr4-complete.jar \
        -Dlanguage=Python3 -no-visitor \
        -o packages/cbom-hlasm/src/cbom_hlasm/generated \
        packages/cbom-hlasm/grammar/HLASMCrypto.g4 \
    && mv packages/cbom-hlasm/src/cbom_hlasm/generated/packages/cbom-hlasm/grammar/* \
        packages/cbom-hlasm/src/cbom_hlasm/generated/ \
    && rm -rf packages/cbom-hlasm/src/cbom_hlasm/generated/packages /tmp/antlr4-complete.jar

FROM python:3.13-slim AS runtime

LABEL org.opencontainers.image.title="cbom-zos" \
      org.opencontainers.image.description="IBM z/OS Multi-Language CycloneDX 1.6 CBOM Scanner" \
      org.opencontainers.image.source="https://github.com/markbsigler/cbom_zos" \
      org.opencontainers.image.licenses="MIT"

RUN useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin cbom \
    && mkdir /work && chown cbom:cbom /work

WORKDIR /app
COPY --from=builder /app/.venv /app/.venv
COPY --from=builder /app/src /app/src
COPY --from=builder /app/packages /app/packages
# Source files may carry restrictive host modes; the non-root user must read them.
RUN chmod -R a+rX /app

ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER cbom
WORKDIR /work

ENTRYPOINT ["cbom-zos"]
CMD ["--help"]
