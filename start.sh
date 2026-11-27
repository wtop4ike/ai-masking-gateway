#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
export DB_PATH="${DB_PATH:-gateway.sqlite}"
export MASTER_KEY_PATH="${MASTER_KEY_PATH:-master.key}"
export ADMIN_LOGIN="${ADMIN_LOGIN:-admin}"
if [[ -z "${ADMIN_PASSWORD_HASH:-}" ]]; then
    ADMIN_PASSWORD_HASH="$(.venv/bin/python -m src.hash_password)"
    export ADMIN_PASSWORD_HASH
fi
exec .venv/bin/python -m uvicorn src.web.main:app "$@"
