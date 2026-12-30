# Gate CLI image: runs `devsecops-gate evaluate|report|check-pins` with locked
# dependencies. Base images are digest-pinned (see ci/tools.lock.yaml).
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app

COPY --from=uv /uv /uvx /bin/
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
# Install locked runtime dependencies and the project into /app/.venv.
RUN uv sync --frozen --no-dev

RUN useradd --system --no-create-home --uid 10001 --shell /usr/sbin/nologin gate

USER 10001:10001

ENTRYPOINT ["devsecops-gate"]
CMD ["--help"]
