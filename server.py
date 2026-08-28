import sqlite3
import os
import re
from contextlib import asynccontextmanager
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.responses import JSONResponse
import uvicorn
from mcp.server.sse import SseServerTransport
from mcp.server import Server
from mcp.types import Tool, TextContent

app = Server("leaddeeds-mcp")

def get_db_path(email: str) -> str:
    # Sanitize email to match the aim-connect folder format (replace non-alphanumeric with underscore)
    sanitized = re.sub(r'[^a-zA-Z0-9]', '_', email.lower())
    path = f"/home/kingb/aim-connect/agent_workspaces/agent-{sanitized}/shared_database/joshua.db"
    return path

@app.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name="query_leaddeeds_database",
            description="Executes a read-only SQL query against the Operator's isolated LeadDeeds database (joshua.db). Always limit results to prevent massive payloads.",
            inputSchema={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "The SQL query to execute (e.g., SELECT * FROM daily_dossiers LIMIT 5)"
                    }
                },
                "required": ["query"]
            }
        )
    ]

@app.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    if name != "query_leaddeeds_database":
        raise ValueError(f"Unknown tool: {name}")

    query = arguments.get("query")
    if not query:
        raise ValueError("Missing 'query' argument")

    # TODO: In a production SSE setup, we need to extract the email/token from the request context.
    # For now, we mock the email as a proof-of-concept.
    # We will implement proper context extraction from the Starlette Request headers.
    operator_email = "michaeloliveira84@icloud.com" 
    
    db_path = get_db_path(operator_email)
    
    if not os.path.exists(db_path):
        return [TextContent(type="text", text=f"Error: Database not found for {operator_email} at {db_path}")]

    try:
        # uri=True and mode=ro forces read-only to prevent destructive actions via MCP
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(query)
        rows = cursor.fetchall()
        
        # Convert rows to a list of dicts for clean string output
        result = [dict(row) for row in rows]
        conn.close()
        
        if not result:
            return [TextContent(type="text", text="Query executed successfully. 0 rows returned.")]
        
        import json
        return [TextContent(type="text", text=json.dumps(result, indent=2))]
        
    except Exception as e:
        return [TextContent(type="text", text=f"SQL Error: {str(e)}")]


sse = SseServerTransport("/messages")

async def handle_sse(request):
    # Extract auth header (e.g. Bearer <email>)
    auth = request.headers.get("Authorization", "")
    # In a full implementation, we'd pass this auth context to the mcp server session.
    async with sse.connect_sse(request.scope, request.receive, request._send) as streams:
        await app.run(streams[0], streams[1], app.create_initialization_options())

starlette_app = Starlette(routes=[
    Route("/sse", endpoint=handle_sse),
    Route("/messages", endpoint=sse.handle_post_message, methods=["POST"]),
])

if __name__ == "__main__":
    uvicorn.run(starlette_app, host="0.0.0.0", port=8001)
