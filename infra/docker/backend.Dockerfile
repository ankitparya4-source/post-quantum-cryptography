FROM python:3.15-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build
COPY backend/pyproject.toml /build/pyproject.toml
RUN python -m venv /opt/venv && \
    /opt/venv/bin/pip install --upgrade pip && \
    /opt/venv/bin/pip install \
        "cryptography==51.0.1" \
        "argon2-cffi==25.1.0" \
        "pyyaml>=6.0.2,<7" \
        "fastapi>=0.115.0,<1" \
        "pydantic>=2.10.0,<3" \
        "uvicorn[standard]>=0.34.0,<1" \
        "sqlalchemy[asyncio]>=2.0.36,<3" \
        "asyncpg>=0.30.0,<1" \
        "alembic>=1.14.0,<2" \
        "aiosqlite>=0.20.0,<1" \
        "redis>=5.2.0,<6" \
        "rq>=2.1.0,<3"
RUN /opt/venv/bin/pip install "httpx>=0.28.0,<1"

FROM python:3.15-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}" \
    PYTHONPATH=/workspace/backend:/workspace \
    VAULT_BLOB_DIR=/data/blobs

RUN groupadd --system --gid 10001 appgroup && \
    useradd --system --uid 10001 --gid appgroup --home /workspace --shell /usr/sbin/nologin appuser && \
    mkdir -p /data/blobs /workspace && \
    chown -R appuser:appgroup /data/blobs /workspace

COPY --from=builder /opt/venv /opt/venv
COPY --chown=appuser:appgroup policy /workspace/policy
COPY --chown=appuser:appgroup backend /workspace/backend
COPY --chown=appuser:appgroup worker /workspace/worker
COPY --chown=appuser:appgroup infra/docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

WORKDIR /workspace/backend
USER appuser

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3).read()" || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--h11-max-incomplete-event-size", "65536"]
