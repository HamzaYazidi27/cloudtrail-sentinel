#!/bin/bash
set -eu
umask 077
cd "$(dirname "$0")"
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$PATH"
export PYTHONDONTWRITEBYTECODE=1
if [ -n "${SENTINEL_PY:-}" ] && [ -x "${SENTINEL_PY:-}" ]; then
    exe="${SENTINEL_PY:-}"
else
    exe="$PWD/.venv/bin/python"
    if ! [ -x "$exe" ]; then
        if command -v uv >/dev/null; then
            uv venv --python 3.12 .venv
        elif command -v python3.12 >/dev/null; then
            python3.12 -m venv .venv
        else
            echo "Python 3.12 ou uv est nécessaire pour une première installation. Voir README.md."
            exit 1
        fi
    fi
    if ! cmp -s backend/requirements.txt .venv/sentinel-installed.txt; then
        echo "Installation des bibliothèques Python verrouillées…"
        if command -v uv >/dev/null; then
            uv pip install --python "$exe" -r backend/requirements.txt
        else
            "$exe" -m pip install -r backend/requirements.txt
        fi
        cp backend/requirements.txt .venv/sentinel-installed.txt
    fi
fi
exec "$exe" qa/local.py
