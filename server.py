import sqlite3
import os
import re
import json
import base64
import hmac
import hashlib
import time
from contextlib import asynccontextmanager
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.responses import JSONResponse
import uvicorn
from mcp.server.sse import SseServerTransport
from mcp.server import Server
from mcp.types import Tool, TextContent

app = Server("leaddeeds-mcp")

# Match the Vercel dashboard signing secret
SECRET = "CccWVy6URQiMYS-UO0uSmWmNZ_fyUoxkW-njr7G6-PJ_gWlT45thhGsWtKuC0A53"

def b64url_decode(s: str) -> bytes:
    padded = s.replace("-", "+").replace("_", "/")
    padded += "=" * ((4 - len(padded) % 4) % 4)
    return base64.b64decode(padded)

def verify_ai_token(token: str) -> str:
    """Verifies the HMAC-SHA256 token and returns the email if valid."""
    try:
        if not token or "." not in token:
            return None
        body_b64, sig_b64 = token.split(".", 1)
        
        # Verify Signature
        expected_sig = base64.urlsafe_b64encode(
            hmac.new(SECRET.encode(), body_b64.encode(), hashlib.sha256).digest()
        ).decode().rstrip("=")
        
        if not hmac.compare_digest(sig_b64, expected_sig):
            return None
            
        # Verify Payload
        payload = json.loads(b64url_decode(body_b64).decode("utf-8"))
        if payload.get("p") != "ai-database" or not payload.get("e") or not payload.get("exp"):
            return None
            
        # Verify Expiration
        if int(time.time()) > payload["exp"]:
            return None
            
        return payload["e"]
    except Exception as e:
        return None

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

# We need to store the authenticated email for the session
# Since mcp tools don't inherently get HTTP headers, we will inject it into a global session state keyed by task or we can just use a simple session object.
# In the official MCP Python SDK, we can use request context. For now, we will store it globally per connection.
# Note: In a production environment, request context variables (like contextvars) are preferred.
import contextvars
operator_email_var = contextvars.ContextVar('operator_email', default=None)

@app.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    if name != "query_leaddeeds_database":
        raise ValueError(f"Unknown tool: {name}")

    query = arguments.get("query")
    if not query:
        raise ValueError("Missing 'query' argument")

    operator_email = operator_email_var.get()
    
    if not operator_email:
         return [TextContent(type="text", text="Error: Unauthorized. Missing or invalid API Key in request headers.")]
    
    db_path = get_db_path(operator_email)
    
    if not os.path.exists(db_path):
        return [TextContent(type="text", text=f"Error: Database not found for {operator_email}")]

    try:
        # uri=True and mode=ro forces read-only to prevent destructive actions via MCP
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Security: Enforce a strict limit to prevent massive payload OOMs
        if not re.search(r'\blimit\b', query, re.IGNORECASE):
            query = f"{query} LIMIT 100"
            
        cursor.execute(query)
        # Add an additional safety clamp just in case
        rows = cursor.fetchmany(100)
        
        result = [dict(row) for row in rows]
        conn.close()
        
        if not result:
            return [TextContent(type="text", text="Query executed successfully. 0 rows returned.")]
        
        return [TextContent(type="text", text=json.dumps(result, indent=2))]
        
    except Exception as e:
        return [TextContent(type="text", text=f"SQL Error: {str(e)}")]


sse = SseServerTransport("/messages")

async def handle_sse(request):
    auth_header = request.headers.get("Authorization", "")
    token = auth_header.replace("Bearer ", "").strip() if auth_header.startswith("Bearer ") else auth_header
    email = verify_ai_token(token)
    
    if not email:
        return JSONResponse({"error": "Unauthorized. Invalid API Key."}, status_code=401)
        
    # Set the context var for this request
    operator_email_var.set(email)
    
    async with sse.connect_sse(request.scope, request.receive, request._send) as streams:
        await app.run(streams[0], streams[1], app.create_initialization_options())

starlette_app = Starlette(routes=[
    Route("/sse", endpoint=handle_sse),
    Route("/messages", endpoint=sse.handle_post_message, methods=["POST"]),
])

if __name__ == "__main__":
    uvicorn.run(starlette_app, host="0.0.0.0", port=8001)
