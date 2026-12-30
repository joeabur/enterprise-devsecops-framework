# Pin the base image to a digest; never use a mutable tag.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY app.py /app/app.py

RUN useradd --system --no-create-home --uid 10001 --shell /usr/sbin/nologin demo

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"]

EXPOSE 8080

CMD ["python", "/app/app.py"]
