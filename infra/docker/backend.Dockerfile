FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /workspace

COPY backend/pyproject.toml /workspace/backend/pyproject.toml
RUN pip install --upgrade pip && \
    pip install \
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
        "pytest>=8.3.0,<9" \
        "pytest-asyncio>=0.24.0,<2" \
        "httpx>=0.28.0,<1"

COPY policy /workspace/policy
COPY backend /workspace/backend
COPY tests /workspace/tests

ENV PYTHONPATH=/workspace/backend
WORKDIR /workspace/backend
