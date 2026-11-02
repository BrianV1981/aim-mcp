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

echo "Starting Multi-Tenant MCP Server on port $PORT..."
if [ "${1:-}" = "--daemon" ]; then
  nohup "$DIR/venv/bin/python3" "$DIR/venv/bin/uvicorn" server:starlette_app --host 0.0.0.0 --port "$PORT" > "$DIR/mcp_server.log" 2>&1 &
  echo "MCP Server is running in the background on port $PORT. Check mcp_server.log for output."
else
  # Run in foreground via exec so tmux-resurrect (~python3) restores it cleanly on reboot
  exec "$DIR/venv/bin/python3" "$DIR/venv/bin/uvicorn" server:starlette_app --host 0.0.0.0 --port "$PORT"
fi
