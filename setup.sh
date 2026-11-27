#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
key=${MASTER_KEY_PATH:-master.key}
if [[ ! -e "$key" ]]; then
    .venv/bin/python -c 'import secrets, sys; open(sys.argv[1], "xb").write(secrets.token_bytes(32))' "$key"
fi
