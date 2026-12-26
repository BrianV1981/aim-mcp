import asyncio
import base64
import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

MCP_ROOT = Path(__file__).resolve().parents[1]
import sys

if str(MCP_ROOT) not in sys.path:
    sys.path.insert(0, str(MCP_ROOT))

import server


def _mint_token(secret: str, email: str, purpose: str = "ai-database", ttl: int = 3600) -> str:
    payload = {"p": purpose, "e": email, "exp": int(time.time()) + ttl}
    body = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8").rstrip("=")
    sig = (
        base64.urlsafe_b64encode(hmac.new(secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).digest())
        .decode("utf-8")
        .rstrip("=")
    )
    return f"{body}.{sig}"


class TestAimMcpSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.workspaces_dir = Path(self.tmp.name) / "agent_workspaces"
        self.workspaces_dir.mkdir(parents=True, exist_ok=True)
        self.secret = "test-mcp-hmac-secret-do-not-use-in-prod"
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "SUPABASE_URL": "",
                "NEXT_PUBLIC_SUPABASE_URL": "",
                "SUPABASE_SERVICE_ROLE_KEY": "",
                "SUPABASE_SECRET_KEY": "",
            },
            clear=False,
        )
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)
        server.billing_guard.set_default_row_fetcher_for_tests(
            lambda em: {"row": {"email": em, "billing_status": "ACTIVE"}, "tos_accepted": True}
        )
        self.addCleanup(lambda: server.billing_guard.set_default_row_fetcher_for_tests(None))
        server.billing_guard.clear_billing_cache()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _create_commercial_db(self, workspace_id: str) -> Path:
        db_dir = self.workspaces_dir / f"agent-{workspace_id}" / "shared_database"
        db_dir.mkdir(parents=True, exist_ok=True)
        db_path = db_dir / "joshua.db"
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            """
            CREATE TABLE master_leads (
                business_name TEXT,
                address TEXT,
                city TEXT,
                state TEXT,
                zip TEXT,
                county TEXT,
                owner_name TEXT,
                contact_phone TEXT,
                contact_email TEXT,
                website_url TEXT,
                priority_class TEXT,
                is_startup_opportunity TEXT,
                pf_target_acquired INTEGER,
                dbpr_seats TEXT,
                dbpr_license_number TEXT,
                fic_document_number TEXT,
                source_provenance TEXT,
                matched_pattern TEXT,
                muted TEXT,
                date_discovered TEXT,
                last_updated_date TEXT
            )
            """
        )
        conn.execute(
            """
            INSERT INTO master_leads VALUES (
                'BAYFRONT BISTRO', '400 CENTRAL AVE', 'ST PETERSBURG', 'FL', '33701', 'Pinellas',
                'Jane Founder', '727-555-0101', 'jane@bayfront.example', 'https://bayfront.example',
                'MULTI_HIT: DBPR+CORP', '1', 1, '120', 'SEA6212345', 'G26000012345',
                'dbpr_hr_plan_review+sunbiz_corp', '1034_PLAN_REVIEW', '0', '2026-10-30', '2026-10-30'
            )
            """
        )
        conn.execute(
            """
            INSERT INTO master_leads VALUES (
                'MUTED GHOST LLC', '999 HIDDEN RD', 'TAMPA', 'FL', '33602', 'Hillsborough',
                'Ghost User', '813-555-9999', 'ghost@example.com', '',
                'MULTI_HIT: DBPR+CORP', '1', 1, '40', 'SEA000000', 'G000000',
                'internal_secret', 'SECRET', '1', '2026-10-31', '2026-10-31'
            )
            """
        )
        conn.execute(
            "CREATE TABLE daily_dossiers (date TEXT, emailed INTEGER, markdown_content TEXT)"
        )
        conn.execute(
            "INSERT INTO daily_dossiers VALUES ('2026-10-30', 1, '# Morning Dossier\n- Bayfront Bistro')"
        )
        conn.commit()
        conn.close()
        return db_path

    def _create_minimal_16col_db(self, workspace_id: str) -> Path:
        db_dir = self.workspaces_dir / f"agent-{workspace_id}" / "shared_database"
        db_dir.mkdir(parents=True, exist_ok=True)
        db_path = db_dir / "joshua.db"
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            """
            CREATE TABLE master_leads (
                contract_name TEXT,
                entity_key TEXT,
                canonical_address TEXT,
                business_name TEXT,
                address TEXT,
                zip TEXT,
                city TEXT,
                county TEXT,
                priority_class TEXT,
                muted TEXT,
                source TEXT,
                date_discovered TEXT,
                last_updated_date TEXT,
                last_signal_increase_date TEXT,
                audit_flag TEXT,
                audit_reason TEXT
            )
            """
        )
        conn.execute(
            """
            INSERT INTO master_leads VALUES (
                'test_contract', 'ek_1', '100 MAIN ST', 'MINIMAL CAFE', '100 MAIN ST', '33701',
                'ST PETE', 'Pinellas', 'SINGLE_HIT: FIRST MOVER', '0', 'fic', '2026-10-29',
                '2026-10-29', '2026-10-29', '', ''
            )
            """
        )
        conn.commit()
        conn.close()
        return db_path

    def test_no_hardcoded_secrets_or_personal_paths(self) -> None:
        for fname in ("server.py", "billing_guard.py", "start_mcp.sh", "README.md", ".env.example"):
            text = (MCP_ROOT / fname).read_text(encoding="utf-8")
            self.assertNotIn("/home/kingb", text, f"Hardcoded /home/kingb found in {fname}")
            self.assertNotIn("CccWVy6URQiMYS", text, f"Hardcoded fallback secret found in {fname}")

    def test_verify_ai_token_fails_closed_when_secret_missing_or_wrong_purpose(self) -> None:
        tok = _mint_token(self.secret, "Alice@Example.com", purpose="ai-database")
        web_tok = _mint_token(self.secret, "Alice@Example.com", purpose="web-session")
        expired = _mint_token(self.secret, "Alice@Example.com", purpose="ai-database", ttl=-10)

        with mock.patch.dict(
            os.environ,
            {"LEADDEED_DOWNLOAD_SIGNING_SECRET": "", "AIM_GATEWAY_SIGNING_SECRET": ""},
            clear=False,
        ):
            self.assertIsNone(server.verify_ai_token(tok))

        with mock.patch.dict(
            os.environ,
            {"LEADDEED_DOWNLOAD_SIGNING_SECRET": self.secret, "AIM_GATEWAY_SIGNING_SECRET": ""},
            clear=False,
        ):
            self.assertEqual(server.verify_ai_token(tok), "alice@example.com")
            self.assertIsNone(server.verify_ai_token(web_tok))
            self.assertIsNone(server.verify_ai_token(expired))
            self.assertIsNone(server.verify_ai_token(tok + "tampered"))

    def test_sqlite_authorizer_blocks_attach_pragma_schema_and_secret_column_aliases(self) -> None:
        db_path = self._create_commercial_db("alice_example_com")
        other_db = self._create_commercial_db("victim_example_com")

        # 1. ATTACH DATABASE must be denied
        attach_res = server._execute_sql(
            str(db_path), f"ATTACH DATABASE '{other_db}' AS other", raw_user_query=True
        )[0].text
        self.assertTrue("Error" in attach_res or "only read-only SELECT" in attach_res, attach_res)

        # 2. PRAGMA must be denied
        pragma_res = server._execute_sql(
            str(db_path), "PRAGMA table_info(master_leads)", raw_user_query=True
        )[0].text
        self.assertTrue("Error" in pragma_res or "only read-only SELECT" in pragma_res, pragma_res)

        # 3. sqlite_master introspection must be denied
        schema_res = server._execute_sql(
            str(db_path), "SELECT sql FROM sqlite_master", raw_user_query=True
        )[0].text
        self.assertIn("Error", schema_res)

        # 4. Aliasing internal system/PeopleFinder columns must return NULL, while #586 public-record columns succeed
        alias_res = server._execute_sql(
            str(db_path),
            "SELECT business_name, dbpr_license_number, source_provenance, matched_pattern AS leaked_pat, pf_target_acquired AS leaked_pf FROM master_leads WHERE muted = '0'",
            raw_user_query=True,
        )[0].text
        rows = json.loads(alias_res)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["business_name"], "BAYFRONT BISTRO")
        self.assertEqual(rows[0]["dbpr_license_number"], "SEA6212345")
        self.assertEqual(rows[0]["source_provenance"], "dbpr_hr_plan_review+sunbiz_corp")
        self.assertIsNone(rows[0].get("leaked_pat"))
        self.assertIsNone(rows[0].get("leaked_pf"))
        self.assertNotIn("1034_PLAN_REVIEW", alias_res)

        # 5. Multi-statement SQL must be rejected
        multi_res = server._execute_sql(
            str(db_path),
            f"SELECT business_name FROM master_leads; ATTACH DATABASE '{other_db}' AS other",
            raw_user_query=True,
        )[0].text
        self.assertIn("Error", multi_res)

        # 6. SELECT * exposes #586 public-record columns while stripping internal system column keys
        star_res = server._execute_sql(
            str(db_path),
            "SELECT * FROM master_leads WHERE muted = '0'",
            raw_user_query=True,
        )[0].text
        star_rows = json.loads(star_res)
        self.assertEqual(star_rows[0]["business_name"], "BAYFRONT BISTRO")
        self.assertEqual(star_rows[0]["dbpr_license_number"], "SEA6212345")
        self.assertEqual(star_rows[0]["source_provenance"], "dbpr_hr_plan_review+sunbiz_corp")
        self.assertEqual(star_rows[0]["priority_class"], "MULTI_HIT: DBPR+CORP")
        self.assertNotIn("matched_pattern", star_rows[0])
        self.assertNotIn("pf_target_acquired", star_rows[0])
        self.assertNotIn("muted", star_rows[0])

        count_res = server._execute_sql(
            str(db_path),
            "SELECT COUNT(*) AS total FROM master_leads WHERE muted = '0'",
            raw_user_query=True,
        )[0].text
        self.assertEqual(json.loads(count_res)[0]["total"], 1)

    def test_tool_catalog_contains_all_7_tools_and_zero_recipe_leaks(self) -> None:
        tools = asyncio.run(server.list_tools())
        names = {t.name for t in tools}
        self.assertEqual(
            names,
            {
                "describe_territory_schema",
                "search_leads",
                "query_leaddeeds_database",
                "get_b2b_hot_leads",
                "get_startups",
                "get_direct_contacts",
                "get_available_properties",
                "get_water_utility_leads",
                "get_ownership_transfers",
                "get_recent_dossiers",
                "create_ticket",
                "list_tickets",
                "get_ticket",
                "reply_ticket",
                "edit_ticket_comment",
                "close_ticket",
            },
        )
        blob = " ".join(f"{t.name} {t.description}" for t in tools).lower()
        for secret_term in ("pf_target_acquired", "operator_email", "matched_pattern"):
            self.assertNotIn(secret_term, blob)
        self.assertFalse(hasattr(server, "_white_label_signal_tier"))

    def test_semantic_wrappers_expose_provenance_and_handle_16col_schema(self) -> None:
        self._create_commercial_db("alice_example_com")
        self._create_minimal_16col_db("min_example_com")

        async def _run() -> None:
            with mock.patch.dict(
                os.environ,
                {"AGENT_WORKSPACES_DIR": str(self.workspaces_dir)},
                clear=False,
            ):
                server.operator_email_var.set("alice@example.com")
                hot_text = (await server.call_tool("get_b2b_hot_leads", {"limit": 10}))[0].text
                rows = json.loads(hot_text)
                # Muted row must be excluded
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["business_name"], "BAYFRONT BISTRO")
                self.assertEqual(rows[0]["seating_capacity"], "120")
                self.assertEqual(rows[0]["dbpr_seats"], "120")
                self.assertEqual(rows[0]["priority_class"], "MULTI_HIT: DBPR+CORP")
                self.assertEqual(rows[0]["signal_tier"], "MULTI_HIT: DBPR+CORP")
                self.assertEqual(rows[0]["dbpr_license_number"], "SEA6212345")
                self.assertEqual(rows[0]["fic_document_number"], "G26000012345")
                self.assertEqual(rows[0]["source_provenance"], "dbpr_hr_plan_review+sunbiz_corp")
                # True internal system flags remain hidden
                for banned in (
                    "pf_target_acquired",
                    "matched_pattern",
                    "1034_PLAN_REVIEW",
                    "MUTED GHOST LLC",
                ):
                    self.assertNotIn(banned, hot_text)

                dossier_text = (await server.call_tool("get_recent_dossiers", {"limit": 5}))[0].text
                dossiers = json.loads(dossier_text)
                self.assertEqual(len(dossiers), 1)
                self.assertIn("Bayfront Bistro", dossiers[0]["markdown_content"])

                # Minimal 16-column schema must not crash on missing pf_target_acquired
                server.operator_email_var.set("min@example.com")
                min_text = (await server.call_tool("get_b2b_hot_leads", {"limit": 10}))[0].text
                min_rows = json.loads(min_text)
                self.assertEqual(len(min_rows), 1)
                self.assertEqual(min_rows[0]["business_name"], "MINIMAL CAFE")

        asyncio.run(_run())

    def test_concurrent_contextvar_tenant_isolation(self) -> None:
        self._create_commercial_db("alice_example_com")
        self._create_minimal_16col_db("min_example_com")

        async def _worker(email: str, expected_biz: str) -> None:
            server.operator_email_var.set(email)
            await asyncio.sleep(0.02)
            out = (await server.call_tool("get_b2b_hot_leads", {"limit": 5}))[0].text
            rows = json.loads(out)
            self.assertEqual(rows[0]["business_name"], expected_biz)

        async def _main() -> None:
            with mock.patch.dict(
                os.environ,
                {"AGENT_WORKSPACES_DIR": str(self.workspaces_dir)},
                clear=False,
            ):
                await asyncio.gather(
                    _worker("alice@example.com", "BAYFRONT BISTRO"),
                    _worker("min@example.com", "MINIMAL CAFE"),
                )

        asyncio.run(_main())

    def test_ticket_tools_enforce_per_email_isolation_and_strip_github_fields(self) -> None:
        async def _run() -> None:
            server.operator_email_var.set("alice@example.com")
            with mock.patch("tickets_client._rest_request") as m_rest:
                # 1. Rate-limit check returns 0 tickets, POST returns created row w/ internal fields
                m_rate = mock.MagicMock()
                m_rate.json.return_value = []
                m_post = mock.MagicMock()
                m_post.json.return_value = [
                    {
                        "id": "11111111-1111-1111-1111-111111111111",
                        "ticket_number": 42,
                        "submitter_email": "alice@example.com",
                        "operator_id": "op_alice",
                        "category": "data_request",
                        "module_context": "outreach-crm",
                        "source": "mcp_agent",
                        "title": "Add ZIP 33705",
                        "description": "Please check https://github.com/org/repo/issues/42",
                        "status": "OPEN",
                        "email_subscribed": False,
                        "github_issue_number": 999,
                        "sync_status": "PENDING_CREATE",
                    }
                ]
                m_rest.side_effect = [m_rate, m_post]
                out = (
                    await server.call_tool(
                        "create_ticket",
                        {
                            "category": "data_request",
                            "title": "Add ZIP 33705",
                            "description": "Please check https://github.com/org/repo/issues/42",
                            "module_context": "outreach-crm",
                        },
                    )
                )[0].text
                parsed = json.loads(out)
                self.assertTrue(parsed["ok"])
                self.assertEqual(parsed["ticket"]["ticket_number"], 42)
                self.assertNotIn("github_issue_number", parsed["ticket"])
                self.assertNotIn("sync_status", parsed["ticket"])
                self.assertNotIn("github.com", parsed["ticket"]["description"])

                # 2. list_tickets strictly queries exact eq.alice@example.com (#797 P0-03)
                m_list = mock.MagicMock()
                m_list.json.return_value = []
                m_rest.side_effect = [m_list]
                await server.call_tool("list_tickets", {"status": "OPEN"})
                call_kwargs = m_rest.call_args.kwargs
                self.assertEqual(call_kwargs["params"]["submitter_email"], "eq.alice@example.com")

        asyncio.run(_run())

    def test_issue_2_requirements_pins_mcp_1x_and_oom_row_clamp(self) -> None:
        repo_root = Path(server.__file__).resolve().parent
        reqs_file = repo_root / "requirements.txt"
        self.assertTrue(reqs_file.is_file(), "Missing tracked requirements.txt in aim-mcp")
        reqs_text = reqs_file.read_text(encoding="utf-8")
        self.assertIn("mcp>=1.29.0,<2.0.0", reqs_text)
        self.assertIn("uvicorn", reqs_text)
        self.assertIn("starlette", reqs_text)
        self.assertIn("httpx", reqs_text)

        start_sh = (repo_root / "start_mcp.sh").read_text(encoding="utf-8")
        self.assertIn("venv/bin/uvicorn", start_sh)
        self.assertIn("-sTCP:LISTEN", start_sh)

        # Insert 135 rows and verify unbounded SELECT clamps strictly to 100 rows (#2 OOM guard)
        bulk_ws = self.workspaces_dir / "agent-bulk_example_com"
        bulk_ws.mkdir(parents=True, exist_ok=True)
        bulk_db = bulk_ws / "joshua.db"
        conn = sqlite3.connect(str(bulk_db))
        conn.execute(
            "CREATE TABLE master_leads (id INTEGER PRIMARY KEY, business_name TEXT, city TEXT, zip TEXT)"
        )
        conn.executemany(
            "INSERT INTO master_leads (business_name, city, zip) VALUES (?, 'TAMPA', '33602')",
            [(f"LEAD_{idx:03d}",) for idx in range(135)],
        )
        conn.commit()
        conn.close()

        raw = server._execute_sql(
            str(bulk_db),
            "SELECT business_name, city, zip FROM master_leads",
            raw_user_query=True,
        )[0].text
        rows = json.loads(raw)
        self.assertEqual(len(rows), 100)

    def test_issue_5_gateway_signing_secret_and_messages_session_tenant_binding(self) -> None:
        alice_tok = _mint_token(self.secret, "alice@example.com")
        bob_tok = _mint_token(self.secret, "bob@example.com")

        # 1. AIM_GATEWAY_SIGNING_SECRET works even when LEADDEED_DOWNLOAD_SIGNING_SECRET is empty
        with mock.patch.dict(
            os.environ,
            {
                "AIM_GATEWAY_SIGNING_SECRET": self.secret,
                "LEADDEED_DOWNLOAD_SIGNING_SECRET": "",
            },
            clear=False,
        ):
            self.assertEqual(server.verify_ai_token(alice_tok), "alice@example.com")

            # Fail closed when both are unset
            with mock.patch.dict(os.environ, {"AIM_GATEWAY_SIGNING_SECRET": ""}, clear=False):
                self.assertIsNone(server.verify_ai_token(alice_tok))

            # 2. Test AsgiWrapper session-to-tenant binding
            captured_email: list[str | None] = []

            async def _dummy_inner(scope, receive, send):
                captured_email.append(server.operator_email_var.get())
                from starlette.responses import JSONResponse

                resp = JSONResponse({"accepted": True}, status_code=202)
                await resp(scope, receive, send)

            wrapped = server.AsgiWrapper(_dummy_inner)
            sid_hex = "0123456789abcdef0123456789abcdef"

            async def _call_asgi(query_str: str, auth_hdr: str | None = None) -> int:
                status_holder: list[int] = []
                hdrs = []
                if auth_hdr is not None:
                    hdrs.append((b"authorization", auth_hdr.encode("latin-1")))
                scope = {
                    "type": "http",
                    "method": "POST",
                    "path": "/messages/",
                    "query_string": query_str.encode("latin-1"),
                    "headers": hdrs,
                }

                async def _recv():
                    return {"type": "http.request", "body": b"{}", "more_body": False}

                async def _send(msg):
                    if msg["type"] == "http.response.start":
                        status_holder.append(msg["status"])

                await wrapped(scope, _recv, _send)
                return status_holder[0]

            # Unbound session_id without Authorization -> 401
            self.assertEqual(asyncio.run(_call_asgi(f"session_id={sid_hex}")), 401)

            # Bind session_id to alice@example.com
            server._SSE_SESSION_TENANTS[sid_hex] = "alice@example.com"
            try:
                # Cross-tenant Bob token against Alice's session_id -> 403 Forbidden
                self.assertEqual(
                    asyncio.run(_call_asgi(f"session_id={sid_hex}", f"Bearer {bob_tok}")),
                    403,
                )
                # Invalid token -> 401
                self.assertEqual(
                    asyncio.run(_call_asgi(f"session_id={sid_hex}", "Bearer bad.token")),
                    401,
                )
                # Matching Alice token -> 202
                self.assertEqual(
                    asyncio.run(_call_asgi(f"session_id={sid_hex}", f"Bearer {alice_tok}")),
                    202,
                )
                # Bound session_id without repeating Authorization header -> 202 with Alice ContextVar
                captured_email.clear()
                self.assertEqual(asyncio.run(_call_asgi(f"session_id={sid_hex}")), 202)
                self.assertEqual(captured_email[-1], "alice@example.com")
            finally:
                server._SSE_SESSION_TENANTS.pop(sid_hex, None)

    def test_issue_6_progress_handler_aborts_runaway_cross_join_non_blocking(self) -> None:
        heavy_ws = self.workspaces_dir / "agent-heavy_example_com" / "shared_database"
        heavy_ws.mkdir(parents=True, exist_ok=True)
        heavy_db = heavy_ws / "joshua.db"
        conn = sqlite3.connect(str(heavy_db))
        conn.execute("CREATE TABLE master_leads (business_name TEXT, city TEXT)")
        conn.executemany(
            "INSERT INTO master_leads VALUES (?, 'TAMPA')",
            [(f"BIZ_{i}",) for i in range(80)],
        )
        conn.commit()
        conn.close()

        async def _run() -> None:
            server.operator_email_var.set("heavy@example.com")
            with mock.patch.dict(
                os.environ,
                {
                    "AGENT_WORKSPACES_DIR": str(self.workspaces_dir),
                    "AIM_MCP_SQL_TIMEOUT_SEC": "0.05",
                },
                clear=False,
            ):
                # 5-way self-join (80^5 = 3.2 billion rows scanned before aggregation)
                # must abort within ~50ms while concurrent event-loop tasks keep ticking!
                ticks = 0

                async def _heartbeat() -> None:
                    nonlocal ticks
                    for _ in range(5):
                        await asyncio.sleep(0.01)
                        ticks += 1

                runaway_sql = (
                    "SELECT COUNT(*) AS c FROM master_leads a, master_leads b, "
                    "master_leads c, master_leads d, master_leads e "
                    "WHERE a.business_name != b.business_name"
                )
                t0 = time.monotonic()
                res, _ = await asyncio.gather(
                    server.call_tool("query_leaddeeds_database", {"query": runaway_sql}),
                    _heartbeat(),
                )
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 0.75)
                self.assertGreaterEqual(ticks, 3, "Event loop was blocked during SQLite query")
                self.assertIn("exceeded", res[0].text.lower())

        asyncio.run(_run())

    def test_issue_7_schema_search_and_ownership_transfers_white_labeled(self) -> None:
        xfer_ws = self.workspaces_dir / "agent-xfer_example_com" / "shared_database"
        xfer_ws.mkdir(parents=True, exist_ok=True)
        xfer_db = xfer_ws / "joshua.db"
        conn = sqlite3.connect(str(xfer_db))
        conn.execute(
            """
            CREATE TABLE master_leads (
                business_name TEXT,
                address TEXT,
                city TEXT,
                zip TEXT,
                county TEXT,
                owner_name TEXT,
                contact_phone TEXT,
                priority_class TEXT,
                pf_target_acquired INTEGER,
                dbpr_application_type TEXT,
                abt_action_description TEXT,
                dbpr_license_number TEXT,
                abt_license_number TEXT,
                muted TEXT,
                date_discovered TEXT
            )
            """
        )
        conn.executemany(
            "INSERT INTO master_leads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    "HARBOR GRILLE ACQUISITION LLC",
                    "500 BAYSHORE BLVD",
                    "TAMPA",
                    "33606",
                    "Hillsborough",
                    "Marco Buyer",
                    "813-555-2020",
                    "MULTI_HIT: DBPR+ABT",
                    1,
                    "Approve Change Owner Request",
                    "",
                    "SEA9999999",
                    "",
                    "0",
                    "2026-11-20",
                ),
                (
                    "SUNSET LOUNGE SPIRITS LLC",
                    "1200 GULF BLVD",
                    "CLEARWATER",
                    "33767",
                    "Pinellas",
                    "Elena Spirits",
                    "727-555-3030",
                    "SINGLE_HIT: ABT",
                    1,
                    "",
                    "TEMP Request 4COP License Transfer",
                    "",
                    "BEV6210000",
                    "0",
                    "2026-11-21",
                ),
                (
                    "NEW BUILD BAKERY",
                    "200 CENTRAL AVE",
                    "ST PETERSBURG",
                    "33701",
                    "Pinellas",
                    "Sam Baker",
                    "727-555-4040",
                    "SINGLE_HIT: DBPR",
                    0,
                    "1034/Plan Review and Initial (COMBO SEAT)",
                    "",
                    "SEA1111111",
                    "",
                    "0",
                    "2026-11-19",
                ),
                (
                    "MUTED TRANSFER CO",
                    "1 HIDDEN LN",
                    "TAMPA",
                    "33602",
                    "Hillsborough",
                    "Hidden",
                    "",
                    "SINGLE_HIT: ABT",
                    0,
                    "Approve Change Owner Request",
                    "TEMP Request 4COP License Transfer",
                    "SEA000",
                    "BEV000",
                    "1",
                    "2026-11-22",
                ),
            ],
        )
        conn.execute("CREATE TABLE daily_dossiers (date TEXT, emailed INTEGER, markdown_content TEXT)")
        conn.execute("INSERT INTO daily_dossiers VALUES ('2026-11-21', 1, '# Brief')")
        conn.commit()
        conn.close()

        async def _run() -> None:
            server.operator_email_var.set("xfer@example.com")
            with mock.patch.dict(
                os.environ,
                {"AGENT_WORKSPACES_DIR": str(self.workspaces_dir)},
                clear=False,
            ):
                # 1. describe_territory_schema exposes full SAFE_MASTER_COLUMNS (#586) while hiding internal flags
                schema_raw = (await server.call_tool("describe_territory_schema", {}))[0].text
                schema = json.loads(schema_raw)
                m_info = schema["tables"]["master_leads"]
                self.assertEqual(m_info["active_lead_count"], 3)
                for exposed_col in (
                    "business_name",
                    "priority_class",
                    "dbpr_application_type",
                    "abt_action_description",
                    "dbpr_license_number",
                    "abt_license_number",
                ):
                    self.assertIn(exposed_col, m_info["columns"])
                for secret_col in ("pf_target_acquired", "muted"):
                    self.assertNotIn(secret_col, m_info["columns"])
                self.assertEqual(schema["tables"]["daily_dossiers"]["latest_dossier_date"], "2026-11-21")

                # 2. search_leads matches principal/business name and excludes muted
                srch_raw = (await server.call_tool("search_leads", {"keyword": "Elena Spirits"}))[0].text
                srch_rows = json.loads(srch_raw)
                self.assertEqual(len(srch_rows), 1)
                self.assertEqual(srch_rows[0]["business_name"], "SUNSET LOUNGE SPIRITS LLC")

                # 3. get_ownership_transfers returns only the 2 unmuted transfer rows with full license & transfer details
                xf_raw = (await server.call_tool("get_ownership_transfers", {}))[0].text
                xf_rows = json.loads(xf_raw)
                self.assertEqual(len(xf_rows), 2)
                by_biz = {r["business_name"]: r for r in xf_rows}
                self.assertEqual(
                    by_biz["SUNSET LOUNGE SPIRITS LLC"]["transfer_signal"],
                    "Beverage / Liquor License Transfer",
                )
                self.assertEqual(
                    by_biz["SUNSET LOUNGE SPIRITS LLC"]["transfer_stage"],
                    "PRE_APPROVAL",
                )
                self.assertEqual(xf_rows[0]["business_name"], "SUNSET LOUNGE SPIRITS LLC")
                self.assertEqual(by_biz["SUNSET LOUNGE SPIRITS LLC"]["abt_license_number"], "BEV6210000")
                self.assertEqual(
                    by_biz["HARBOR GRILLE ACQUISITION LLC"]["transfer_signal"],
                    "Hospitality Ownership Change",
                )
                self.assertEqual(
                    by_biz["HARBOR GRILLE ACQUISITION LLC"]["transfer_stage"],
                    "POST_APPROVAL",
                )
                self.assertEqual(by_biz["HARBOR GRILLE ACQUISITION LLC"]["dbpr_license_number"], "SEA9999999")
                self.assertNotIn("MUTED TRANSFER CO", xf_raw)
                self.assertNotIn("pf_target_acquired", xf_raw)

                pre_only_raw = (
                    await server.call_tool("get_ownership_transfers", {"pre_approval_only": True})
                )[0].text
                pre_only_rows = json.loads(pre_only_raw)
                self.assertEqual(len(pre_only_rows), 1)
                self.assertEqual(pre_only_rows[0]["business_name"], "SUNSET LOUNGE SPIRITS LLC")

        asyncio.run(_run())

    def test_issue_8_streamable_http_mcp_endpoint_and_health_check(self) -> None:
        import httpx

        self._create_commercial_db("alice_example_com")
        self._create_minimal_16col_db("bob_example_com")
        alice_tok = _mint_token(self.secret, "alice@example.com")
        bob_tok = _mint_token(self.secret, "bob@example.com")

        async def _run() -> None:
            with mock.patch.dict(
                os.environ,
                {
                    "AIM_GATEWAY_SIGNING_SECRET": self.secret,
                    "AGENT_WORKSPACES_DIR": str(self.workspaces_dir),
                    "SUPABASE_URL": "",
                    "NEXT_PUBLIC_SUPABASE_URL": "",
                    "SUPABASE_SERVICE_ROLE_KEY": "",
                    "SUPABASE_SECRET_KEY": "",
                },
                clear=False,
            ):
                async with server._lifespan(server._base_starlette):
                    transport = httpx.ASGITransport(app=server.starlette_app)
                    async with httpx.AsyncClient(
                        transport=transport, base_url="https://mcp.example.org"
                    ) as client:
                        # 1. Unauthenticated /health succeeds
                        h_res = await client.get("/health")
                        self.assertEqual(h_res.status_code, 200)
                        h_json = h_res.json()
                        self.assertEqual(h_json["status"], "ok")
                        self.assertIn("streamable-http", h_json["transports"])

                        # 2. Unauthenticated POST /mcp rejects 401 without 307 redirect
                        unauth = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
                        self.assertEqual(unauth.status_code, 401)

                        # 3. Authenticated Streamable HTTP initialize + tools/call round-trip
                        mcp_headers = {
                            "Authorization": f"Bearer {alice_tok}",
                            "Accept": "application/json, text/event-stream",
                            "Content-Type": "application/json",
                        }
                        init_res = await client.post(
                            "/mcp",
                            headers=mcp_headers,
                            json={
                                "jsonrpc": "2.0",
                                "id": 1,
                                "method": "initialize",
                                "params": {
                                    "protocolVersion": "2025-03-26",
                                    "capabilities": {},
                                    "clientInfo": {"name": "test-client", "version": "1.0.0"},
                                },
                            },
                        )
                        self.assertEqual(init_res.status_code, 200, init_res.text)
                        mcp_sid = init_res.headers.get("mcp-session-id")
                        self.assertTrue(mcp_sid, "Expected mcp-session-id response header")

                        # 4. Cross-tenant Bob cannot hijack Alice's mcp-session-id -> 403
                        hijack_res = await client.post(
                            "/mcp",
                            headers={
                                "Authorization": f"Bearer {bob_tok}",
                                "Accept": "application/json, text/event-stream",
                                "Content-Type": "application/json",
                                "mcp-session-id": mcp_sid,
                            },
                            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                        )
                        self.assertEqual(hijack_res.status_code, 403)

                        # 5. Alice completes initialized notification + tools/call
                        sess_headers = {**mcp_headers, "mcp-session-id": mcp_sid}
                        notif_res = await client.post(
                            "/mcp",
                            headers=sess_headers,
                            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                        )
                        self.assertIn(notif_res.status_code, (200, 202, 204))

                        call_res = await client.post(
                            "/mcp",
                            headers=sess_headers,
                            json={
                                "jsonrpc": "2.0",
                                "id": 3,
                                "method": "tools/call",
                                "params": {"name": "get_b2b_hot_leads", "arguments": {"limit": 5}},
                            },
                        )
                        self.assertEqual(call_res.status_code, 200, call_res.text)
                        self.assertIn("BAYFRONT BISTRO", call_res.text)
                        self.assertNotIn("MINIMAL CAFE", call_res.text)

                        del_res = await client.delete("/mcp", headers=sess_headers)
                        self.assertIn(del_res.status_code, (200, 202, 204))

        asyncio.run(_run())

    def test_issue_9_github_actions_workflow_and_gitignore_hygiene(self) -> None:
        wf_path = MCP_ROOT / ".github" / "workflows" / "test.yml"
        self.assertTrue(wf_path.is_file(), "Missing .github/workflows/test.yml")
        wf_text = wf_path.read_text(encoding="utf-8")
        self.assertIn("pip install -r requirements.txt", wf_text)
        self.assertIn("python -m unittest discover -s tests -v", wf_text)
        self.assertIn('".env"', wf_text)

    def test_issue_10_readme_and_env_example_document_transports_and_all_16_tools(self) -> None:
        readme_path = MCP_ROOT / "README.md"
        env_ex_path = MCP_ROOT / ".env.example"
        self.assertTrue(readme_path.is_file(), "Missing README.md")
        self.assertTrue(env_ex_path.is_file(), "Missing .env.example")

        readme = readme_path.read_text(encoding="utf-8")
        env_ex = env_ex_path.read_text(encoding="utf-8")

        for endpoint in ("/mcp", "/sse", "/messages", "/health"):
            self.assertIn(endpoint, readme)

        tools = asyncio.run(server.list_tools())
        self.assertEqual(len(tools), 16)
        for tool in tools:
            self.assertIn(f"`{tool.name}`", readme, f"README.md missing tool `{tool.name}`")

        for env_key in (
            "AIM_GATEWAY_SIGNING_SECRET",
            "AIM_MCP_PORT",
            "AIM_MCP_SQL_TIMEOUT_SEC",
        ):
            self.assertIn(env_key, readme)
            self.assertIn(env_key, env_ex)

    def test_issue_11_evaluate_billing_row_parity_all_lifecycle_states(self) -> None:
        from datetime import datetime, timezone

        bg = server.billing_guard
        now = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)

        # Admin (via AIM_ADMIN_CLI_EMAILS env) & grandfathered null row
        with mock.patch.dict(os.environ, {"AIM_ADMIN_CLI_EMAILS": "ops-admin@example.com"}, clear=False):
            self.assertTrue(
                bg.evaluate_billing_row("ops-admin@example.com", {"billing_status": "PAUSED"}, now=now)[
                    "has_active_data_access"
                ]
            )
        self.assertEqual(bg.evaluate_billing_row("legacy@example.com", None, now=now)["status"], "LEGACY_ACTIVE")
        self.assertTrue(bg.evaluate_billing_row("legacy@example.com", None, now=now)["has_active_data_access"])

        # Comp override & admin extension window (blocked on SUSPENDED)
        self.assertTrue(bg.evaluate_billing_row("comp@example.com", {"billing_status": "PAUSED", "admin_comp_override": True}, now=now)["has_active_data_access"])
        self.assertTrue(
            bg.evaluate_billing_row(
                "ext@example.com",
                {"billing_status": "PAUSED", "admin_extension_until": "2026-12-20T00:00:00Z"},
                now=now,
            )["has_active_data_access"]
        )
        self.assertFalse(
            bg.evaluate_billing_row(
                "susp@example.com",
                {"billing_status": "SUSPENDED", "admin_extension_until": "2026-12-20T00:00:00Z"},
                now=now,
            )["has_active_data_access"]
        )

        # Pilot states: pending first login -> active -> expired
        self.assertTrue(
            bg.evaluate_billing_row(
                "pending@example.com",
                {"billing_status": "PILOT_FREE", "pilot_started_at": None, "pilot_expires_at": None},
                now=now,
            )["has_active_data_access"]
        )
        self.assertTrue(
            bg.evaluate_billing_row(
                "pilot@example.com",
                {"billing_status": "PILOT_FREE", "pilot_started_at": "2026-12-01T00:00:00Z", "pilot_expires_at": "2026-12-31T00:00:00Z"},
                now=now,
            )["has_active_data_access"]
        )
        exp_pilot = bg.evaluate_billing_row(
            "expired@example.com",
            {"billing_status": "PILOT_FREE", "pilot_started_at": "2026-10-01T00:00:00Z", "pilot_expires_at": "2026-11-01T00:00:00Z"},
            now=now,
        )
        self.assertFalse(exp_pilot["has_active_data_access"])
        self.assertEqual(exp_pilot["reason"], "pilot_expired")

        # CANCELED & PAST_DUE boundaries
        self.assertTrue(
            bg.evaluate_billing_row(
                "cancel_rem@example.com",
                {"billing_status": "CANCELED", "current_period_end": "2026-12-25T00:00:00Z"},
                now=now,
            )["has_active_data_access"]
        )
        self.assertFalse(
            bg.evaluate_billing_row(
                "canceled@example.com",
                {"billing_status": "CANCELED", "current_period_end": "2026-11-25T00:00:00Z"},
                now=now,
            )["has_active_data_access"]
        )
        self.assertTrue(
            bg.evaluate_billing_row(
                "grace@example.com",
                {"billing_status": "PAST_DUE", "grace_until": "2026-12-14T00:00:00Z"},
                now=now,
            )["has_active_data_access"]
        )
        self.assertFalse(
            bg.evaluate_billing_row(
                "pastdue@example.com",
                {"billing_status": "PAST_DUE", "grace_until": "2026-12-01T00:00:00Z"},
                now=now,
            )["has_active_data_access"]
        )
        self.assertFalse(bg.evaluate_billing_row("paused@example.com", {"billing_status": "PAUSED"}, now=now)["has_active_data_access"])

    def test_issue_11_layer2_billing_gate_blocks_365d_tokens_with_402_across_transports_and_tools(self) -> None:
        import httpx

        self._create_commercial_db("active_example_com")
        self._create_commercial_db("canceled_example_com")
        self._create_commercial_db("expired_example_com")

        # Mint valid 365-day ai-database HMAC tokens
        ttl_365d = 365 * 86400
        active_tok = _mint_token(self.secret, "active@example.com", ttl=ttl_365d)
        canceled_tok = _mint_token(self.secret, "canceled@example.com", ttl=ttl_365d)
        expired_tok = _mint_token(self.secret, "expired@example.com", ttl=ttl_365d)

        billing_rows = {
            "active@example.com": {"email": "active@example.com", "billing_status": "ACTIVE"},
            "canceled@example.com": {
                "email": "canceled@example.com",
                "billing_status": "CANCELED",
                "current_period_end": "2026-01-01T00:00:00Z",
            },
            "expired@example.com": {
                "email": "expired@example.com",
                "billing_status": "PILOT_FREE",
                "pilot_started_at": "2026-01-01T00:00:00Z",
                "pilot_expires_at": "2026-01-31T00:00:00Z",
            },
        }
        fetch_calls: list[str] = []

        async def _fake_fetch(clean_email: str):
            fetch_calls.append(clean_email)
            return billing_rows.get(clean_email)

        async def _run() -> None:
            server.billing_guard.clear_billing_cache()
            server.billing_guard.set_default_row_fetcher_for_tests(None)
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "AIM_GATEWAY_SIGNING_SECRET": self.secret,
                        "AGENT_WORKSPACES_DIR": str(self.workspaces_dir),
                        "SUPABASE_URL": "https://mock.supabase.co",
                        "SUPABASE_SERVICE_ROLE_KEY": "mock-service-role-key",
                    },
                    clear=False,
                ),
                mock.patch.object(server.billing_guard, "_fetch_billing_row_async", side_effect=_fake_fetch),
            ):
                async with server._lifespan(server._base_starlette):
                    transport = httpx.ASGITransport(app=server.starlette_app)
                    async with httpx.AsyncClient(
                        transport=transport, base_url="https://mcp.example.org"
                    ) as client:
                        # 1. CANCELED 365d token rejected with HTTP 402 on /mcp, /sse, and /messages
                        c_mcp = await client.post(
                            "/mcp",
                            headers={
                                "Authorization": f"Bearer {canceled_tok}",
                                "Accept": "application/json, text/event-stream",
                            },
                            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                        )
                        self.assertEqual(c_mcp.status_code, 402, c_mcp.text)
                        self.assertEqual(c_mcp.json()["billing_status"], "CANCELED")

                        c_sse = await client.get(
                            "/sse",
                            headers={"Authorization": f"Bearer {canceled_tok}"},
                        )
                        self.assertEqual(c_sse.status_code, 402, c_sse.text)

                        c_msg = await client.post(
                            "/messages/",
                            headers={"Authorization": f"Bearer {canceled_tok}"},
                            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                        )
                        self.assertEqual(c_msg.status_code, 402, c_msg.text)
                        # Verify 60s TTL cache prevented redundant Supabase hits across the 3 requests
                        self.assertEqual(fetch_calls.count("canceled@example.com"), 1)

                        # 2. Expired pilot 365d token rejected with HTTP 402
                        e_mcp = await client.post(
                            "/mcp",
                            headers={
                                "Authorization": f"Bearer {expired_tok}",
                                "Accept": "application/json, text/event-stream",
                            },
                            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                        )
                        self.assertEqual(e_mcp.status_code, 402, e_mcp.text)
                        self.assertEqual(e_mcp.json()["reason"], "pilot_expired")

                        # 3. ACTIVE 365d token succeeds on /mcp and call_tool, then blocks if mid-session canceled
                        ok_init = await client.post(
                            "/mcp",
                            headers={
                                "Authorization": f"Bearer {active_tok}",
                                "Accept": "application/json, text/event-stream",
                                "Content-Type": "application/json",
                            },
                            json={
                                "jsonrpc": "2.0",
                                "id": 1,
                                "method": "initialize",
                                "params": {
                                    "protocolVersion": "2025-03-26",
                                    "capabilities": {},
                                    "clientInfo": {"name": "test-client", "version": "1.0.0"},
                                },
                            },
                        )
                        self.assertEqual(ok_init.status_code, 200, ok_init.text)

                        # Simulate mid-session pause + cache expiry -> call_tool enforces 402 guard
                        billing_rows["active@example.com"] = {
                            "email": "active@example.com",
                            "billing_status": "PAUSED",
                        }
                        server.billing_guard.clear_billing_cache()
                        tok_ctx = server.operator_email_var.set("active@example.com")
                        try:
                            tool_out = await server.call_tool("get_b2b_hot_leads", {"limit": 5})
                            self.assertIn("HTTP 402", tool_out[0].text)
                        finally:
                            server.operator_email_var.reset(tok_ctx)

        asyncio.run(_run())


    def test_lead_score_conviction_decay_outranks_stale_pf_target_acquired(self) -> None:
        import sqlite3
        ws = self.workspaces_dir / "agent-decay_example_com" / "shared_database"
        ws.mkdir(parents=True, exist_ok=True)
        dbp = ws / "joshua.db"
        conn = sqlite3.connect(str(dbp))
        conn.execute(
            "CREATE TABLE master_leads ("
            "business_name TEXT, address TEXT, zip TEXT, priority_class TEXT, "
            "lead_score TEXT, pf_target_acquired INTEGER, date_discovered TEXT, muted TEXT)"
        )
        conn.executemany(
            "INSERT INTO master_leads VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
            [
                ("PIZZARDIS", "7820 49 ST N", "33781", "SINGLE_HIT: DBPR", "8539", 1, "2026-09-03"),
                ("BEN THANH RESTAURANT", "4200 62 AVE N STE C", "33781", "SINGLE_HIT: PRE_APPROVAL_DBPR_1034", "32548", 0, "2026-12-10"),
            ],
        )
        conn.commit()
        conn.close()

        async def _check() -> None:
            tok = server.operator_email_var.set("decay@example.com")
            try:
                with mock.patch.dict(
                    os.environ,
                    {"AGENT_WORKSPACES_DIR": str(self.workspaces_dir)},
                    clear=False,
                ):
                    out = await server.call_tool("get_b2b_hot_leads", {"zip_code": "33781", "limit": 5})
                    rows = json.loads(out[0].text)
                    self.assertEqual(rows[0]["business_name"], "BEN THANH RESTAURANT")
                    self.assertEqual(rows[1]["business_name"], "PIZZARDIS")
            finally:
                server.operator_email_var.reset(tok)

        asyncio.run(_check())


if __name__ == "__main__":
    unittest.main()
