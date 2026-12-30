# Gate CLI image: runs `devsecops-gate evaluate|report|check-pins` with locked
# dependencies plus the pinned OPA, Cosign and Syft binaries. Base/tool images
# are digest-pinned (see ci/tools.lock.yaml).
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv
FROM openpolicyagent/opa:1.23.3@sha256:012b67c82077e3cefb3e461a619d76f02edc1ecac8bb6c5eb1488946ecf92b74 AS opa
FROM ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d AS cosign
FROM anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03 AS syft

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH" \
    DEVSECOPS_GATE_OPA_BIN=/usr/local/bin/opa \
    DEVSECOPS_GATE_COSIGN_BIN=/usr/local/bin/cosign

WORKDIR /app

COPY --from=uv /uv /uvx /bin/
COPY --from=opa /opa /usr/local/bin/opa
COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign
COPY --from=syft /syft /usr/local/bin/syft
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
# Install locked runtime dependencies and the project into /app/.venv.
RUN uv sync --frozen --no-dev

RUN useradd --system --no-create-home --uid 10001 --shell /usr/sbin/nologin gate

USER 10001:10001

ENTRYPOINT ["devsecops-gate"]
CMD ["--help"]
