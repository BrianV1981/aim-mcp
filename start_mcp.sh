#!/bin/bash

# Navigate to the MCP directory
cd /home/kingb/aim-mcp

# Kill any existing MCP server running on port 8001
PID=$(lsof -ti:8001)
if [ ! -z "$PID" ]; then
  echo "Killing existing MCP server on PID $PID..."
  kill -9 $PID
fi

echo "Starting Multi-Tenant MCP Server..."
# Activate virtual environment and start the server using nohup so it survives the terminal closing
source venv/bin/activate
nohup ./venv/bin/uvicorn server:starlette_app --host 0.0.0.0 --port 8001 > mcp_server.log 2>&1 &

echo "MCP Server is now running in the background on port 8001!"
echo "Check mcp_server.log for output."
