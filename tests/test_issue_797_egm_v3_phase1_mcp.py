"""TDD regression suite for EGM Audit v3 Phase 1 (Issue #797 / LD-107) in aim-mcp."""
from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import httpx

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import billing_guard
import server
import tickets_client


def _mint_token(
    secret: str,
    email: str,
    *,
    purpose: str = "ai-database",
    ttl: int = 3600,
    read_only: bool = False,
) -> str:
    payload: dict[str, object] = {
        "p": purpose,
        "e": email,
        "exp": int(time.time()) + ttl,
    }
    if read_only:
        payload["ro"] = True
    body = (
        base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8"))
        .decode("utf-8")
        .rstrip("=")
    )
    sig = (
        base64.urlsafe_b64encode(
            hmac.new(secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).digest()
        )
        .decode("utf-8")
        .rstrip("=")
    )
    return f"{body}.{sig}"


class TestIssue797AimMcpPhase1(unittest.TestCase):
    def setUp(self) -> None:
        billing_guard.clear_billing_cache()
        self.secret = "test-issue-797-mcp-secret"

    def test_p0_02_billing_guard_lockstep_suspended_child_seat_legacy_and_fail_closed(self) -> None:
        now = dt.datetime(2026, 12, 26, 12, 0, 0, tzinfo=dt.timezone.utc)
        self.assertEqual(billing_guard.DEFAULT_ADMIN_EMAILS, frozenset())

        # 1. Hard SUSPENDED MUST override admin_comp_override
        susp_comp = billing_guard.evaluate_billing_row(
            "bad@example.com",
            {"billing_status": "SUSPENDED", "admin_comp_override": True},
            now=now,
        )
        self.assertFalse(susp_comp["has_active_data_access"])
        self.assertEqual(susp_comp["status"], "SUSPENDED")
        self.assertEqual(susp_comp["reason"], "account_suspended")

        # 2. Malformed non-empty pilot_expires_at MUST fail closed to PAUSED
        bad_pilot = billing_guard.evaluate_billing_row(
            "pilot@example.com",
            {
                "billing_status": "PILOT_FREE",
                "pilot_started_at": "2026-12-01T00:00:00Z",
                "pilot_expires_at": "not-a-timestamp",
            },
            now=now,
        )
        self.assertFalse(bad_pilot["has_active_data_access"])
        self.assertEqual(bad_pilot["reason"], "pilot_expired")

        # 3. seat_count scales joshua_monthly_quota (250 * seats + bonus)
        multi = billing_guard.evaluate_billing_row(
            "team@example.com",
            {"billing_status": "ACTIVE", "seat_count": 4, "joshua_bonus_queries": 50},
            now=now,
        )
        self.assertEqual(multi["joshua_monthly_quota"], 1050)

        # 4. Child seat without own billing row MUST inherit parent PAUSED lockout (never LEGACY_ACTIVE),
        #    and legacy_emails / inactive operators MUST fail closed.
        registry = {
            "operators": {
                "op_parent": {
                    "emails": ["owner@company.com"],
                    "legacy_emails": ["former_rep@company.com"],
                },
                "op_child": {
                    "emails": ["rep@company.com"],
                    "parent_operator_id": "op_parent",
                },
                "op_disabled": {
                    "emails": ["disabled@company.com"],
                    "status": "decommissioned",
                },
            }
        }
        billing_rows = {
            "owner@company.com": {"email": "owner@company.com", "billing_status": "PAUSED"},
        }
        child_ent = billing_guard.evaluate_billing_row(
            "rep@company.com",
            None,
            now=now,
            billing_rows=billing_rows,
            registry=registry,
        )
        self.assertFalse(child_ent["has_active_data_access"])
        self.assertEqual(child_ent["status"], "PAUSED")

        legacy_ent = billing_guard.evaluate_billing_row(
            "former_rep@company.com",
            None,
            now=now,
            billing_rows=billing_rows,
            registry=registry,
        )
        self.assertFalse(legacy_ent["has_active_data_access"])
        self.assertEqual(legacy_ent["reason"], "operator_inactive_or_legacy")

        disabled_ent = billing_guard.evaluate_billing_row(
            "disabled@company.com",
            {"billing_status": "ACTIVE"},
            now=now,
            billing_rows=billing_rows,
            registry=registry,
        )
        self.assertFalse(disabled_ent["has_active_data_access"])
        self.assertEqual(disabled_ent["reason"], "operator_inactive_or_legacy")

        # 5. Missing SUPABASE_URL / service key MUST fail closed (503), and transient errors
        #    must NOT fail open via STALE_ERROR_GRACE_SEC or AIM_MCP_FAIL_OPEN_ON_BILLING_ERROR.
        async def _check_fail_closed() -> None:
            billing_guard.clear_billing_cache()
            with mock.patch.dict(
                os.environ,
                {
                    "SUPABASE_URL": "",
                    "NEXT_PUBLIC_SUPABASE_URL": "",
                    "SUPABASE_SERVICE_ROLE_KEY": "",
                    "SUPABASE_SECRET_KEY": "",
                    "AIM_MCP_FAIL_OPEN_ON_BILLING_ERROR": "1",
                },
                clear=False,
            ):
                unconf = await billing_guard.acheck_subscriber_billing_access("active@example.com")
                self.assertFalse(unconf["has_active_data_access"])
                self.assertEqual(unconf.get("http_status"), 503)

            billing_guard.clear_billing_cache()

            async def _boom(_email: str):
                raise RuntimeError("supabase timeout")

            with mock.patch.dict(
                os.environ,
                {
                    "SUPABASE_URL": "https://mock.supabase.co",
                    "SUPABASE_SERVICE_ROLE_KEY": "mock-key",
                    "AIM_MCP_FAIL_OPEN_ON_BILLING_ERROR": "1",
                },
                clear=False,
            ):
                err_ent = await billing_guard.acheck_subscriber_billing_access(
                    "active@example.com",
                    row_fetcher=_boom,
                )
                self.assertFalse(err_ent["has_active_data_access"])
                self.assertEqual(err_ent.get("http_status"), 503)

                # Missing ToS acceptance returns 403 tos_acceptance_required unless read_only=True
                billing_guard.clear_billing_cache()
                no_tos = await billing_guard.acheck_subscriber_billing_access(
                    "newpilot@example.com",
                    row_fetcher=lambda _e: {
                        "row": {"email": "newpilot@example.com", "billing_status": "PILOT_FREE"},
                        "tos_accepted": False,
                    },
                )
                self.assertFalse(no_tos["has_active_data_access"])
                self.assertEqual(no_tos.get("http_status"), 403)
                self.assertEqual(no_tos.get("reason"), "tos_acceptance_required")

                ro_ok = await billing_guard.acheck_subscriber_billing_access(
                    "newpilot@example.com",
                    read_only=True,
                    row_fetcher=lambda _e: {
                        "row": {"email": "newpilot@example.com", "billing_status": "PAUSED"},
                        "tos_accepted": False,
                    },
                )
                self.assertTrue(ro_ok["has_active_data_access"])

        asyncio.run(_check_fail_closed())

    def test_p0_03_exact_postgrest_equality_and_uuid_validation(self) -> None:
        captured_params: list[tuple[str, dict[str, str]]] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            captured_params.append((request.url.path, dict(request.url.params)))
            if request.method == "GET" and request.url.path.endswith("/client_tickets"):
                return httpx.Response(200, json=[])
            return httpx.Response(200, json=[])

        client = httpx.Client(transport=httpx.MockTransport(_handler))
        with mock.patch.dict(
            os.environ,
            {"SUPABASE_URL": "https://mock.supabase.co", "SUPABASE_SERVICE_ROLE_KEY": "mock-key"},
            clear=False,
        ):
            tickets_client.list_tickets("a_smith%test@company.com", client=client)
            self.assertEqual(len(captured_params), 1)
            _, params = captured_params[0]
            # Must use exact eq., never ilike. wildcard
            self.assertEqual(params.get("submitter_email"), "eq.a_smith%test@company.com")

            # Non-UUID comment_id must fail before hitting PostgREST
            with self.assertRaises(ValueError):
                tickets_client.edit_ticket_comment(
                    "a_smith%test@company.com",
                    comment_id="123-not-a-uuid&author_email=eq.victim@company.com",
                    body="hi",
                    client=client,
                )
            self.assertEqual(len(captured_params), 1)

    def test_p0_04_sqlite_comment_lexer_and_temp_view_authorizer_block_all_bypasses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "joshua.db"
            conn = sqlite3.connect(str(db_path))
            conn.execute(
                """
                CREATE TABLE master_leads (
                    business_name TEXT,
                    zip TEXT,
                    muted TEXT,
                    in_contract_territory TEXT,
                    matched_pattern TEXT
                )
                """
            )
            conn.executemany(
                "INSERT INTO master_leads VALUES (?, ?, ?, ?, ?)",
                [
                    ("Allowed Cafe", "34695", "0", "1", "SECRET_PAT"),
                    ("Muted Residential", "34695", "1", "1", "SECRET_PAT"),
                    ("Neighboring Unpaid Zip", "33701", "0", "0", "SECRET_PAT"),
                ],
            )
            conn.execute("CREATE TABLE daily_dossiers (date TEXT, emailed INTEGER, markdown_content TEXT)")
            conn.execute("INSERT INTO daily_dossiers VALUES ('2026-12-26', 0, '# Brief')")
            conn.commit()
            conn.close()

            # 1. All SQLite comment-injected, single-quoted schema, and CTE shadow bypass vectors MUST fail closed (incl. Pass 65)
            bypass_queries = [
                "SELECT business_name FROM main/**/.master_leads",
                "SELECT business_name FROM main--comment\n.master_leads",
                'SELECT business_name FROM "main"/*x*/."master_leads"',
                "SELECT business_name FROM 'main'.master_leads",
                "SELECT business_name FROM 'temp'.master_leads",
                "SELECT business_name FROM [main]/**/.[master_leads]",
                "SELECT business_name FROM `main`--x\n.`master_leads`",
                "WITH sneaky AS (SELECT * FROM main/**/.master_leads) SELECT business_name FROM sneaky",
                "WITH master_leads AS (SELECT * FROM 'main'.master_leads) SELECT * FROM master_leads",
                "WITH master_leads AS (SELECT * FROM main.master_leads) SELECT * FROM master_leads",
                "SELECT business_name FROM master_leads /* unclosed comment",
            ]
            for q in bypass_queries:
                out = server._execute_sql(str(db_path), q, raw_user_query=True)[0].text
                self.assertIn("error", out.lower(), f"Bypass was not blocked: {q} -> {out}")
                self.assertNotIn("Muted Residential", out)
                self.assertNotIn("Neighboring Unpaid Zip", out)

            # Legitimate user CTEs over filtered master_leads MUST succeed with hidden rows excluded
            cte_out = server._execute_sql(
                str(db_path),
                "WITH top_leads AS (SELECT business_name FROM master_leads) SELECT business_name FROM top_leads",
                raw_user_query=True,
            )[0].text
            cte_rows = json.loads(cte_out)
            self.assertEqual([r["business_name"] for r in cte_rows], ["Allowed Cafe"])

            # 2. Aliasing internal columns (`in_contract_territory`, `matched_pattern`) must NOT leak hidden rows or values
            alias_out = server._execute_sql(
                str(db_path),
                "SELECT business_name, in_contract_territory AS t, matched_pattern AS p FROM master_leads",
                raw_user_query=True,
            )[0].text
            rows = json.loads(alias_out)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["business_name"], "Allowed Cafe")
            self.assertIsNone(rows[0].get("t"))
            self.assertIsNone(rows[0].get("p"))

            # 3. `-- master_leads` comment on a daily_dossiers query must NOT leak `emailed`
            dos_out = server._execute_sql(
                str(db_path),
                "SELECT date, emailed, markdown_content FROM daily_dossiers -- master_leads",
                raw_user_query=True,
                is_dossier=False,
            )[0].text
            dos_rows = json.loads(dos_out)
            self.assertEqual(len(dos_rows), 1)
            self.assertNotIn("emailed", dos_rows[0])

    def test_p1_22_ticket_tools_enforce_billing_and_readonly_mirror_block(self) -> None:
        async def _run() -> None:
            # 1. Canceled subscriber cannot create/list tickets via MCP
            billing_guard.clear_billing_cache()
            tok = server.operator_email_var.set("canceled@example.com")
            ro_tok = server.operator_readonly_var.set(False)
            try:
                with mock.patch.object(
                    billing_guard,
                    "acheck_subscriber_billing_access",
                    AsyncMockReturn({"status": "CANCELED", "has_active_data_access": False, "reason": "subscription_canceled"}),
                ):
                    res = await server.call_tool(
                        "create_ticket",
                        {"category": "question", "title": "Hi", "description": "Test"},
                    )
                    self.assertIn("HTTP 402", res[0].text)
            finally:
                server.operator_email_var.reset(tok)
                server.operator_readonly_var.reset(ro_tok)

            # 2. Read-Safe Admin Mirror (`ro=True`) blocks ticket mutations with 403
            tok2 = server.operator_email_var.set("pilot@example.com")
            ro_tok2 = server.operator_readonly_var.set(True)
            try:
                with mock.patch.object(
                    billing_guard,
                    "acheck_subscriber_billing_access",
                    AsyncMockReturn({"status": "MIRROR_RO", "has_active_data_access": True, "reason": "admin_mirror_readonly"}),
                ):
                    for mut_tool in ("create_ticket", "reply_ticket", "edit_ticket_comment", "close_ticket"):
                        res = await server.call_tool(
                            mut_tool,
                            {"ticket_number": 1, "comment_id": "00000000-0000-0000-0000-000000000001", "title": "T", "description": "D", "body": "B"},
                        )
                        self.assertIn("403", res[0].text)
            finally:
                server.operator_email_var.reset(tok2)
                server.operator_readonly_var.reset(ro_tok2)

        asyncio.run(_run())


class AsyncMockReturn:
    def __init__(self, value):
        self.value = value

    async def __call__(self, *args, **kwargs):
        return self.value


if __name__ == "__main__":
    unittest.main()
