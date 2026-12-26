import asyncio
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

MCP_ROOT = Path(__file__).resolve().parents[1]
if str(MCP_ROOT) not in sys.path:
    sys.path.insert(0, str(MCP_ROOT))

import server


class TestConvictionOrdering(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.workspaces_dir = Path(self.tmp.name) / "agent_workspaces"
        self.workspaces_dir.mkdir(parents=True, exist_ok=True)
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "SUPABASE_URL": "",
                "NEXT_PUBLIC_SUPABASE_URL": "",
                "SUPABASE_SERVICE_ROLE_KEY": "",
                "SUPABASE_SECRET_KEY": "",
                "AGENT_WORKSPACES_DIR": str(self.workspaces_dir),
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

    def _create_db(self, workspace_id: str) -> Path:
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
                priority_class TEXT,
                source_provenance TEXT,
                lead_score TEXT,
                conviction_score TEXT,
                conviction_tier TEXT,
                conviction_factors TEXT,
                signal_modules TEXT,
                pf_target_acquired INTEGER,
                muted TEXT,
                date_discovered TEXT
            )
            """
        )
        rows = [
            ("CHASE DIAMOND LLC", "7291 US HWY 19 N", "PINELLAS PARK", "FL", "33781", "Pinellas",
             "CHASE DIAMOND LLC", "", "", "SINGLE_HIT: UCC", "ucc:1", "39000", "20", "SKIP",
             "UCC Equipment / Growth Financing", "ucc", 1, "0", "2026-12-09"),
            ("MID TOWN CAFE", "100 MAIN ST", "PINELLAS PARK", "FL", "33781", "Pinellas",
             "Jane Owner", "727-555-0199", "", "SINGLE_HIT: DBPR", "dbpr:1", "15000", "48", "MEDIUM",
             "Active Restaurant or Liquor Operating License", "dbpr", 1, "0", "2026-12-10"),
            ("HELL'S DETAILING LLC", "4201 62ND AVE N UNIT 8", "PINELLAS PARK", "FL", "33781", "Pinellas",
             "JAKUB GRADZKI", "727-555-0101", "", "MULTI_HIT: LEASE_SIGNED (CORP)", "corp:1|loopnet:1",
             "25000", "62", "HIGH", "Commercial Lease Signed + Operating Filing Convergence",
             "corp,loopnet", 0, "0", "2026-12-15"),
            ("MUTED GHOST LLC", "999 HIDDEN RD", "PINELLAS PARK", "FL", "33781", "Pinellas",
             "Ghost", "", "", "MULTI_HIT: DBPR+CORP", "dbpr:1|corp:1", "30000", "80", "HIGH",
             "Multi-Agency", "dbpr,corp", 1, "1", "2026-12-15"),
        ]
        conn.executemany(
            "INSERT INTO master_leads VALUES (" + ",".join(["?"] * 19) + ")",
            rows,
        )
        conn.commit()
        conn.close()
        return db_path

    def test_safe_columns_include_conviction_fields(self) -> None:
        for col in ("conviction_score", "conviction_tier", "conviction_factors", "signal_modules"):
            self.assertIn(col, server.SAFE_MASTER_COLUMNS_SET)

    def test_hot_leads_and_search_order_conviction_first_and_expose_fields(self) -> None:
        db_path = self._create_db("alice_example_com")

        async def _run() -> None:
            server.operator_email_var.set("alice@example.com")
            hot_out = (await server.call_tool("get_b2b_hot_leads", {"limit": 10}))[0].text
            hot_rows = json.loads(hot_out)
            self.assertEqual([r["business_name"] for r in hot_rows], [
                "HELL'S DETAILING LLC",
                "MID TOWN CAFE",
            ])
            self.assertEqual(hot_rows[0]["conviction_tier"], "HIGH")
            self.assertEqual(hot_rows[0]["conviction_score"], "62")
            self.assertEqual(hot_rows[0]["signal_modules"], "corp,loopnet")
            self.assertIn("conviction_factors", hot_rows[0])

            # Issue #742: UCC-only SKIP rows are excluded by default; explicit include returns them.
            hot_all = json.loads(
                (
                    await server.call_tool(
                        "get_b2b_hot_leads",
                        {"limit": 10, "exclude_skip": False, "exclude_ucc_only": False},
                    )
                )[0].text
            )
            self.assertEqual([r["business_name"] for r in hot_all], [
                "HELL'S DETAILING LLC",
                "MID TOWN CAFE",
                "CHASE DIAMOND LLC",
            ])

            search_out = (
                await server.call_tool("search_leads", {"keyword": "PINELLAS", "limit": 10})
            )[0].text
            search_rows = json.loads(search_out)
            self.assertEqual(search_rows[0]["business_name"], "HELL'S DETAILING LLC")
            self.assertLess(
                [r["business_name"] for r in search_rows].index("HELL'S DETAILING LLC"),
                [r["business_name"] for r in search_rows].index("MID TOWN CAFE"),
            )
            self.assertNotIn("CHASE DIAMOND LLC", [r["business_name"] for r in search_rows])

            search_all = json.loads(
                (
                    await server.call_tool(
                        "search_leads",
                        {"keyword": "PINELLAS", "limit": 10, "exclude_skip": False, "exclude_ucc_only": False},
                    )
                )[0].text
            )
            self.assertIn("CHASE DIAMOND LLC", [r["business_name"] for r in search_all])

            raw_sql = server._execute_sql(
                str(db_path),
                "SELECT business_name, conviction_score, conviction_tier, signal_modules FROM master_leads WHERE business_name = 'HELL''S DETAILING LLC'",
                raw_user_query=True,
            )[0].text
            self.assertIn("conviction_tier", raw_sql)
            self.assertIn("\"HIGH\"", raw_sql)

        asyncio.run(_run())

    def test_tool_descriptions_mention_conviction(self) -> None:
        tools = asyncio.run(server.list_tools())
        by_name = {t.name: (t.description or "").lower() for t in tools}
        self.assertIn("conviction", by_name["get_b2b_hot_leads"])
        self.assertIn("conviction", by_name["search_leads"])


if __name__ == "__main__":
    unittest.main()
