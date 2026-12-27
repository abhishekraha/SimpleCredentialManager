#!/bin/bash
set -euo pipefail

# Move to project root (two directories up from scripts/launchers)
cd "$(dirname "$0")/../.."

if command -v python3 &>/dev/null; then
    PYTHON_EXE="python3"
elif command -v python &>/dev/null; then
    PYTHON_EXE="python"
else
    echo "[ERROR] Python not found. Install Python 3.9+ first."
    exit 1
fi

echo "Using Python: $PYTHON_EXE"

SCM_HOST="${SCM_HOST:-127.0.0.1}"
SCM_PORT="${SCM_PORT:-8080}"
SCM_PREFIX="${SCM_PREFIX:-}"

if [[ ! -d ".venv" ]]; then
    echo "Creating virtual environment in .venv ..."
    "$PYTHON_EXE" -m venv .venv
fi

# shellcheck disable=SC1091
source .venv/bin/activate

if [[ -f "container/requirements-server.txt" ]]; then
    echo "Installing server dependencies into .venv ..."
    python -m pip install -r container/requirements-server.txt
elif [[ -f "requirements.txt" ]]; then
    echo "Installing dependencies into .venv ..."
    python -m pip install -r requirements.txt
fi

SERVER_ARGS=(--host "$SCM_HOST" --port "$SCM_PORT")
if [[ -n "$SCM_PREFIX" ]]; then
    SERVER_ARGS+=(--prefix "$SCM_PREFIX")
fi

echo
echo "Starting Simple Credential Manager Server on http://${SCM_HOST}:${SCM_PORT}${SCM_PREFIX} ..."
echo "(Override defaults with SCM_HOST, SCM_PORT, or SCM_PREFIX environment variables.)"
echo "Press Ctrl+C to stop the server."
echo

exec python SimpleCredentialManagerCli.py server start "${SERVER_ARGS[@]}" "$@"
