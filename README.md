# A.I.M. MCP (`aim-mcp`) — Multi-Tenant Territory Intelligence MCP Server

`aim-mcp` is a lightweight, security-hardened **Model Context Protocol (MCP)** server built on Starlette, Uvicorn, and `mcp` (`1.x`). It powers Bring-Your-Own-Agent (BYOA) access for authenticated subscribers across **Claude Code / Claude Desktop**, **Cursor**, **Google Antigravity 2.0**, and **ChatGPT / OpenAI MCP**, routing each request strictly to the caller's isolated `joshua.db` workspace and subscriber support queue.

---

## Key Capabilities

- **Dual Native MCP Transports (`/mcp` + `/sse`):**
  - **Streamable HTTP (`POST / GET / DELETE /mcp`):** Modern MCP `2025-03-26` transport (`StreamableHTTPSessionManager`) allowing desktop and cloud AI clients to connect directly by URL with zero local `mcp-remote` or stdio bridge shims and zero `307` redirect auth-stripping traps.
  - **Legacy SSE (`GET /sse` + `POST /messages`):** Full backwards-compatibility for SSE-only MCP clients and `mcp-remote` bridges.
  - **Health Probe (`GET /health`):** Unauthenticated JSON liveness check reporting active service and transport status.
- **16 Subscriber-Isolated Tools:** Schema discovery, parameterized keyword search, guarded read-only SQL, 6 white-labeled vertical/intent wrappers (including commercial & hospitality ownership/license transfers), executive dossier retrieval, and 6 per-email support ticket tools.
- **C-Level SQLite Black-Box Authorizer (`sqlite3.set_authorizer`):** Opens tenant databases strictly read-only (`?mode=ro` + `PRAGMA query_only = ON`), blocks `ATTACH`, `DETACH`, `PRAGMA`, `load_extension`, multi-statement queries, and `sqlite_*` schema introspection (`SQLITE_DENY`), and masks non-allowlisted physical columns to `NULL` (`SQLITE_IGNORE`).
- **Non-Blocking Event Loop & OOM / CPU Guards:** Offloads all SQLite work via `asyncio.to_thread`, enforces a `2.5s` `conn.set_progress_handler` CPU execution budget (`AIM_MCP_SQL_TIMEOUT_SEC`), and clamps query results to `100` rows (`LIMIT 100` + `cursor.fetchmany(100)`).
- **Strict Session-to-Tenant Binding:** Binds both Streamable HTTP `mcp-session-id` headers and SSE `session_id` query parameters to the authenticated subscriber email, rejecting cross-tenant session reuse with `HTTP 403` and unbound/invalid credentials with `HTTP 401`.

---

## Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `POST`, `GET`, `DELETE` | `/mcp` (and `/mcp/`) | `Authorization: Bearer <token>` | Primary **Streamable HTTP** MCP endpoint (`mcp-session-id` bound per tenant). |
| `GET` | `/sse` | `Authorization: Bearer <token>` | Legacy **SSE** stream bootstrap; emits `/messages?session_id=<hex>`. |
| `POST` | `/messages` | Session-bound (+ optional `Bearer`) | Legacy **SSE** JSON-RPC message ingress verified against the `/sse` tenant owner. |
| `GET`, `HEAD` | `/health` | None | Liveness probe returning `{"status": "ok", "service": "aim-mcp", ...}`. |

---

## Client Configuration

### 1. Streamable HTTP (`/mcp` — Recommended, Zero Local Shims)

Use with **Claude Code**, **Cursor**, **Antigravity 2.0**, or any MCP `2025-03-26` client:

```json
{
  "mcpServers": {
    "leaddeeds": {
      "type": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_AI_DATABASE_TOKEN>"
      }
    }
  }
}
```

### 2. Legacy SSE Fallback (`/sse` via `mcp-remote`)

For older stdio-only MCP hosts that do not yet support native HTTP/SSE URLs:

```json
{
  "mcpServers": {
    "leaddeeds": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://mcp.example.com/sse",
        "--header",
        "Authorization: Bearer <YOUR_AI_DATABASE_TOKEN>"
      ]
    }
  }
}
```

---

## Tool Catalog (16 Tools)

### Territory Data & Intelligence Tools (10)

| Tool | Description |
|------|-------------|
| `describe_territory_schema` | Returns subscriber-safe schema metadata (`master_leads` and `daily_dossiers` columns, active lead count, covered cities/counties/ZIPs, and latest dossier date). Call first before writing custom SQL. |
| `search_leads` | Case-insensitive parameterized keyword search across business name, owner/officer names, street address, city, ZIP, and summary intelligence, ranked conviction-first (`conviction_tier` then `conviction_score`, with `signal_modules` and `conviction_factors`). |
| `query_leaddeeds_database` | Executes a single read-only `SELECT` / `WITH` query against `master_leads` or `daily_dossiers` under C-level `set_authorizer` column scrubbing, `100`-row clamp, and `2.5s` CPU timeout. |
| `get_b2b_hot_leads` | Returns prioritized multi-signal commercial openings and territory signals ordered conviction-first (`conviction_tier` / `conviction_score` 1–99, with `signal_modules` and `conviction_factors`), then contact availability and date. |
| `get_startups` | Returns verified day-zero commercial startups and new operating entities in your territory. |
| `get_direct_contacts` | Returns territory leads with verified principal or decision-maker phone numbers or email addresses. |
| `get_available_properties` | Returns active commercial real estate inventory in your subscribed territory. |
| `get_water_utility_leads` | Returns municipal and industrial water/wastewater infrastructure intelligence ordered by lead score and discovery date. |
| `get_ownership_transfers` | Returns commercial and hospitality change-of-ownership, business acquisition, and beverage license-transfer signals with white-labeled `transfer_signal` classification. |
| `get_recent_dossiers` | Returns your most recent curated executive intelligence dossiers in Markdown format (`1`–`25`, default `5`). |

### Subscriber Support Ticket Tools (6)

All ticket operations enforce per-email subscriber isolation (`submitter_email` scoping), hourly rate limits (`10` new tickets/hr, `30` comments/hr), and automatic scrubbing of internal sync fields:

| Tool | Description |
|------|-------------|
| `create_ticket` | Opens a support or territory-request ticket (`bug`, `feature_request`, `enhancement`, `data_request`, `question`). |
| `list_tickets` | Lists your `OPEN`, `CLOSED`, or `ALL` tickets. |
| `get_ticket` | Returns a single ticket and its full comment thread by `ticket_number`. |
| `reply_ticket` | Appends a follow-up comment to one of your tickets. |
| `edit_ticket_comment` | Updates a comment previously posted by your account. |
| `close_ticket` | Closes an open ticket belonging to your account. |

---

## Setup & Operations

### 1. Install Dependencies

```bash
python3 -m venv venv
./venv/bin/pip install --upgrade pip
./venv/bin/pip install -r requirements.txt
```

### 2. Configure Environment

Copy `.env.example` to `.env` (or let `server.py` / `start_mcp.sh` inherit from a sibling `aim-connect/.env`):

```bash
cp .env.example .env
chmod 600 .env
```

| Variable | Default | Purpose |
|----------|---------|---------|
| `AIM_GATEWAY_SIGNING_SECRET` | *(required; falls back to `LEADDEED_DOWNLOAD_SIGNING_SECRET`)* | HMAC-SHA256 signing secret used to verify `p: "ai-database"` bearer tokens (fails closed when unset). |
| `AIM_MCP_PORT` | `8001` | TCP listen port for Uvicorn. |
| `AIM_MCP_SQL_TIMEOUT_SEC` | `2.5` | Per-query SQLite `set_progress_handler` CPU budget in seconds (`0.02`–`30.0`). |
| `AIM_CONNECT_ROOT` | `~/aim-connect` | Sibling `aim-connect` root for fallback `.env` and `agent_workspaces/` discovery. |
| `AGENT_WORKSPACES_DIR` | `$AIM_CONNECT_ROOT/agent_workspaces` | Root directory containing per-seat `agent-<id>/shared_database/joshua.db` files. |
| `AIM_LD_SCRIPTS` | `~/aim-ld/scripts` | Optional path to `core.identity` email-to-operator-UID resolver. |
| `SUPABASE_URL` / `SUPABASE_SERVICE_ROLE_KEY` | *(optional)* | Required only when using the 6 subscriber support ticket tools. |

### 3. Start or Recycle the Server

`start_mcp.sh` scopes `lsof` strictly to `-sTCP:LISTEN` so active reverse-proxy / `cloudflared` client sockets are never killed during restarts, and `exec`s Uvicorn in the foreground by default for `tmux-resurrect` compatibility:

```bash
# Foreground mode (recommended inside tmux window `aim-connect-workspace:mcp`)
./start_mcp.sh

# Background daemon mode (logs to mcp_server.log)
./start_mcp.sh --daemon

# Verify health
curl -s http://127.0.0.1:8001/health
```

---

## Testing & CI

Run the full unit, tenant-isolation, SQLite authorizer, OOM/CPU timeout, and Streamable HTTP transport suite locally:

```bash
./venv/bin/python3 -m unittest discover -s tests -v
```

GitHub Actions (`.github/workflows/test.yml`) runs both the **Secret & Artifact Guard** (blocking `.env`, `*.db`, `*.sqlite`, `*.token`, and `mcp_server.log`) and the full Python 3.12 `unittest` suite on every push and pull request.

---

<!-- AIM_COFFEE_START -->
## ☕ Built by One Person — Not a SaaS

> **Own your stack. Don’t rent a seat.**

I’m a solo developer — no corporate budget, no VC runway, no product team. I build and ship the **A.I.M. Ecosystem** in the open so more of us can own our stack instead of renting every layer until the terms change.

| Principle | What It Means Here |
| :--- | :--- |
| **Own your stack. Don’t rent a seat.** | Local, open-source infrastructure beats another meter, seat fee, or feature gate. |
| **Ask, don’t thrash.** | Agents should consult the Operator, their tools, and shared memory instead of blindly thrashing a repo until something sticks. |

**Why this stays open source:**

- **Paywall fatigue & rug-pulls are real.** Too many of us have built a daily workflow only to watch the good parts get metered, gated, or deprecated because someone else’s roadmap shifted. When a tool you rely on stops being *yours*, you rebuild — locally and portably.
- **“Just $X/seat/month” adds up fast.** Multiply that across every CLI, model host, browser, and dashboard, and independence dies by a thousand subscriptions.
- **Hope, not hype.** Share the wrenches. Keep the soul of the stack on your own machine.

**Apache-2.0** means you can self-host, audit, fork, and walk away with the code — with clear patent and brand boundaries (see [LICENSE](LICENSE) and [NOTICE](NOTICE)). If these tools save you time or seat fees, a coffee is optional gratitude — never required access:

<p align="center">
  <a href="https://buymeacoffee.com/brianv1981" target="_blank" rel="noopener noreferrer">
    <img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="44" />
  </a>
  &nbsp;&nbsp;
  <a href="https://github.com/BrianV1981/aim-connect" target="_blank" rel="noopener noreferrer">
    <img src="https://img.shields.io/badge/FLAGSHIP_COCKPIT-AIM--Connect-00FFA3?style=for-the-badge&logo=github&logoColor=050505&labelColor=050505" alt="AIM-Connect on GitHub" height="44" />
  </a>
</p>
<p align="center">
  <sub>Explore the flagship browser/mobile AI fleet cockpit: <a href="https://github.com/BrianV1981/aim-connect"><strong>AIM-Connect</strong></a> · <a href="https://brianv1981.github.io/aim-connect/"><strong>Live Interactive Demo</strong></a> · <a href="https://github.com/BrianV1981/aim-ecosystem"><strong>Full A.I.M. Ecosystem</strong></a></sub>
</p>
<!-- AIM_COFFEE_END -->
