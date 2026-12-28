#!/bin/sh
set -eu

# Derive DATABASE_URL from DB_PASSWORD_FILE secret when DATABASE_URL is not already set.
if [ -z "${DATABASE_URL:-}" ] && [ -n "${DB_PASSWORD_FILE:-}" ] && [ -f "${DB_PASSWORD_FILE}" ]; then
  DB_PW="$(tr -d '\r\n' < "${DB_PASSWORD_FILE}")"
  export DATABASE_URL="postgresql+asyncpg://${DB_USER:-pqc}:${DB_PW}@${DB_HOST:-postgres}:${DB_PORT:-5432}/${DB_NAME:-pqc}"
fi

if [ "${RUN_MIGRATIONS:-0}" = "1" ]; then
  alembic upgrade head
fi

exec "$@"
