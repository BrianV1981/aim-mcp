#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR" || exit 1

AIM_CONNECT_DEFAULT="$(cd "$DIR/.." && pwd)/aim-connect"
ENV_CANDIDATES=()
if [ -n "${AIM_MCP_ENV_FILE:-}" ]; then
  ENV_CANDIDATES+=("$AIM_MCP_ENV_FILE")
fi
ENV_CANDIDATES+=("$DIR/.env" "${AIM_CONNECT_ROOT:-$AIM_CONNECT_DEFAULT}/.env")

for ENV_FILE in "${ENV_CANDIDATES[@]}"; do
  if [ -f "$ENV_FILE" ]; then
    set -a
    # shellcheck disable=SC1090
    source "$ENV_FILE"
    set +a
    break
  fi
done

PORT="${AIM_MCP_PORT:-8001}"
HOST="${AIM_MCP_HOST:-127.0.0.1}"

# Issue #801 (S16-11 / P1-22): Resolve & validate virtualenv (.venv first, then venv)
# BEFORE stopping any running server on $PORT so a missing venv never kills live :8001.
PY_BIN=""
UVICORN_BIN=""
if [ -x "$DIR/.venv/bin/uvicorn" ] && { [ -x "$DIR/.venv/bin/python3" ] || [ -x "$DIR/.venv/bin/python" ]; }; then
  UVICORN_BIN="$DIR/.venv/bin/uvicorn"
  PY_BIN=$([ -x "$DIR/.venv/bin/python3" ] && echo "$DIR/.venv/bin/python3" || echo "$DIR/.venv/bin/python")
elif [ -x "$DIR/venv/bin/uvicorn" ] && { [ -x "$DIR/venv/bin/python3" ] || [ -x "$DIR/venv/bin/python" ]; }; then
  UVICORN_BIN="$DIR/venv/bin/uvicorn"
  PY_BIN=$([ -x "$DIR/venv/bin/python3" ] && echo "$DIR/venv/bin/python3" || echo "$DIR/venv/bin/python")
fi

if [ -z "$PY_BIN" ] || [ -z "$UVICORN_BIN" ]; then
  echo "ERROR: No valid Python virtualenv (.venv or venv) with uvicorn found in $DIR; aborting without killing port $PORT." >&2
  exit 1
fi
VENV_DIR="$(dirname "$(dirname "$UVICORN_BIN")")"

PID=$(lsof -tiTCP:"$PORT" -sTCP:LISTEN || true)
if [ -n "$PID" ]; then
  echo "Stopping existing MCP server on PID $PID..."
  kill $PID 2>/dev/null || true
  for _ in 1 2 3 4 5; do
    if ! lsof -tiTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
      break
    fi
    sleep 0.2
  done
  STILL_PID=$(lsof -tiTCP:"$PORT" -sTCP:LISTEN || true)
  if [ -n "$STILL_PID" ]; then
    kill -9 $STILL_PID 2>/dev/null || true
  fi
fi

echo "Starting Multi-Tenant MCP Server on ${HOST}:${PORT} using ${VENV_DIR}..."
if [ "${1:-}" = "--daemon" ]; then
  nohup "$PY_BIN" "$UVICORN_BIN" server:starlette_app --host "$HOST" --port "$PORT" > "$DIR/mcp_server.log" 2>&1 &
  echo "MCP Server is running in the background on ${HOST}:${PORT}. Check mcp_server.log for output."
else
  # Run in foreground via exec so tmux-resurrect (~python3) restores it cleanly on reboot
  exec "$PY_BIN" "$UVICORN_BIN" server:starlette_app --host "$HOST" --port "$PORT"
fi
