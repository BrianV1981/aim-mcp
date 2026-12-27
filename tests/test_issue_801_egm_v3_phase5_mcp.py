"""Regression tests for EGM v3 Phase 5 (LD-111) in aim-mcp:
- P1-22 & S16-11: loopback 127.0.0.1 bind default, start_mcp.sh validates .venv before killing :8001,
  bounded session maps (TTL + cap), SQLITE_RECURSIVE denial, & SQLITE_LIMIT_LENGTH zeroblob DoS cap
- P1-23: emailed IN (0, 1) dossiers visible (deduped by date), water_crm_organizations/contacts (is_active),
  WaaS/MFDV/Hospitality/Water-permit SAFE_MASTER_COLUMNS, water-scoped conviction-sorted get_water_utility_leads,
  and CRE_ACTIVE_LISTING in get_available_properties
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import server


class TestIssue801EgmV3Phase5Mcp(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "joshua.db"
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute(
                """
                CREATE TABLE master_leads (
                    business_name TEXT,
                    contract_name TEXT,
                    source TEXT,
                    source_provenance TEXT,
                    priority_class TEXT,
                    conviction_tier TEXT,
                    conviction_score INTEGER,
                    signal_modules TEXT,
                    lead_score INTEGER,
                    date_discovered TEXT,
                    active_on_loopnet TEXT,
                    impacted_utility TEXT,
                    sales_angle TEXT,
                    capacity_mgd TEXT,
                    permit_id TEXT,
                    facility_id TEXT,
                    key_date TEXT,
                    waas_vertical TEXT,
                    has_website INTEGER,
                    mfdv_segment TEXT,
                    is_commissary_hub INTEGER,
                    hospitality_venue_type TEXT,
                    muted TEXT DEFAULT '0',
                    in_contract_territory TEXT DEFAULT '1'
                )
                """
            )
            conn.executemany(
                "INSERT INTO master_leads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    # Water HIGH conviction row
                    (
                        "Sample Water Plant A", "op_test_water_matrix", "WATER", "WATER_ERP",
                        "MULTI_HIT:WATER", "HIGH", 94, "erp,sso", 15000, "2026-12-25",
                        "0", "Sample City Water", "SSO remediation", "12.5", "ERP-101", "FAC-1", "2026-12-24",
                        "", 1, "", 0, "", "0", "1",
                    ),
                    # Water LOW conviction row
                    (
                        "Sample Water Plant B", "op_test_water_matrix", "WATER", "WATER_WUP",
                        "SINGLE_HIT:WATER", "LOW", 45, "wup", 25000, "2026-12-26",
                        "0", "Sample County Water", "WUP renewal", "2.1", "WUP-202", "FAC-2", "2026-12-25",
                        "", 1, "", 0, "", "0", "1",
                    ),
                    # Water SKIP row (should be excluded by default exclude_skip=True)
                    (
                        "Resolved Old Leak", "op_test_water_matrix", "WATER", "WATER_SSO",
                        "SINGLE_HIT:WATER", "SKIP", 10, "sso", 500, "2026-12-20",
                        "0", "Old Utility", "Resolved", "1.0", "SSO-9", "FAC-9", "2026-12-01",
                        "", 1, "", 0, "", "0", "1",
                    ),
                    # Commercial row in same dual-vertical DB (must NOT appear in get_water_utility_leads)
                    (
                        "Commercial Bistro", "op_test_matrix", "MATRIX", "DBPR",
                        "MULTI_HIT:DBPR+ABT", "HIGH", 99, "dbpr,abt", 30000, "2026-12-26",
                        "0", "", "", "", "", "", "",
                        "FOOD_BEV", 0, "TRUCK", 0, "FULL_SERVICE", "0", "1",
                    ),
                    # CRE active listing row
                    (
                        "Vacant Retail Plaza", "op_test_matrix", "CRE", "LOOPNET",
                        "CRE_ACTIVE_LISTING", "LOW", 35, "", 1000, "2026-12-25",
                        "1", "", "", "", "", "", "",
                        "", 0, "", 0, "", "0", "1",
                    ),
                ],
            )
            conn.execute(
                """
                CREATE TABLE daily_dossiers (
                    operator_id TEXT,
                    date TEXT,
                    markdown_content TEXT,
                    emailed INTEGER DEFAULT 0
                )
                """
            )
            conn.executemany(
                "INSERT INTO daily_dossiers VALUES (?, ?, ?, ?)",
                [
                    ("op_test", "2026-12-26", "# Unemailed Dossier Today", 0),
                    ("op_test", "2026-12-25", "# Emailed Dossier Yesterday", 1),
                    ("op_test", "2026-12-25", "# Duplicate Same-Date Updated", 0),
                ],
            )
            conn.execute(
                """
                CREATE TABLE water_crm_organizations (
                    org_id TEXT, org_name TEXT, county TEXT, active_permits_json TEXT
                )
                """
            )
            conn.execute(
                "INSERT INTO water_crm_organizations VALUES ('org_1', 'Sample Utility', 'ORANGE', '[\"ERP-101\"]')"
            )
            conn.execute(
                """
                CREATE TABLE water_crm_contacts (
                    org_id TEXT, full_name TEXT, contact_key TEXT, is_active INTEGER
                )
                """
            )
            conn.execute(
                "INSERT INTO water_crm_contacts VALUES ('org_1', 'Taylor Morgan', 'ck_1', 1)"
            )
            conn.execute(
                "INSERT INTO water_crm_contacts VALUES ('org_1', 'Former Director', 'ck_0', 0)"
            )
            conn.commit()
        finally:
            conn.close()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _call(self, name: str, args: dict):
        tok_em = server.operator_email_var.set("pilot@example.com")
        tok_ro = server.operator_readonly_var.set(False)
        try:
            with (
                patch.object(
                    server.billing_guard,
                    "acheck_subscriber_billing_access",
                    new=AsyncMock(return_value={"has_active_data_access": True}),
                ),
                patch.object(server, "get_db_path", return_value=str(self.db_path)),
            ):
                return asyncio.run(server.call_tool(name, args))
        finally:
            server.operator_email_var.reset(tok_em)
            server.operator_readonly_var.reset(tok_ro)

    def test_p1_22_loopback_default_and_start_mcp_validates_venv_before_kill(self) -> None:
        src = (Path(server.__file__).resolve()).read_text(encoding="utf-8")
        self.assertIn('os.environ.get("AIM_MCP_HOST") or "127.0.0.1"', src)

        # Copy start_mcp.sh into an empty directory without .venv or venv -> must exit 1 without killing anything
        fake_dir = Path(self.tmp.name) / "empty_mcp"
        fake_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(Path(server.__file__).resolve().parent / "start_mcp.sh", fake_dir / "start_mcp.sh")
        res = subprocess.run(
            ["bash", str(fake_dir / "start_mcp.sh")],
            cwd=str(fake_dir),
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("aborting without killing port", res.stderr)

    def test_p1_22_bounded_session_tenants_ttl_and_cap(self) -> None:
        store: dict = {}
        with patch.dict(os.environ, {"AIM_MCP_SESSION_TTL_SEC": "30", "AIM_MCP_MAX_SESSIONS": "16"}):
            for i in range(25):
                server._bind_session_tenant(store, f"sid_{i}", f"u{i}@example.com", False)
            self.assertLessEqual(len(store), 16)
            # Inject an expired session and verify lookup prunes it
            store["expired_sid"] = ("old@example.com", False, time.monotonic() - 120.0)
            email, _ro = server._lookup_session_tenant(store, "expired_sid")
            self.assertIsNone(email)
            self.assertNotIn("expired_sid", store)

    def test_p1_22_recursive_cte_denied_and_zeroblob_capped(self) -> None:
        if hasattr(sqlite3, "SQLITE_RECURSIVE"):
            rec = self._call(
                "query_leaddeeds_database",
                {"query": "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt LIMIT 10) SELECT x FROM cnt"},
            )[0].text
            self.assertIn("SQL Error", rec)

        if hasattr(sqlite3, "SQLITE_LIMIT_LENGTH"):
            oom = self._call(
                "query_leaddeeds_database",
                {"query": "SELECT zeroblob(10000000) AS big FROM master_leads LIMIT 1"},
            )[0].text
            self.assertIn("SQL Error", oom)

    def test_p1_23_dossiers_include_unemailed_and_dedupe_by_date(self) -> None:
        schema = json.loads(self._call("describe_territory_schema", {})[0].text)
        self.assertEqual(schema["tables"]["daily_dossiers"]["dossier_count"], 2)
        self.assertEqual(schema["tables"]["daily_dossiers"]["latest_dossier_date"], "2026-12-26")
        self.assertIn("water_crm_organizations", schema["tables"])
        self.assertIn("water_crm_contacts", schema["tables"])
        self.assertEqual(schema["tables"]["water_crm_contacts"]["active_contact_count"], 1)

        dossiers = json.loads(self._call("get_recent_dossiers", {"limit": 5})[0].text)
        dates = [d["date"] for d in dossiers]
        self.assertEqual(dates, ["2026-12-26", "2026-12-25"])
        self.assertIn("Unemailed Dossier Today", dossiers[0]["markdown_content"])

    def test_p1_23_water_crm_tables_and_vertical_columns_exposed(self) -> None:
        rows = json.loads(
            self._call(
                "query_leaddeeds_database",
                {
                    "query": (
                        "SELECT business_name, waas_vertical, has_website, mfdv_segment, "
                        "is_commissary_hub, hospitality_venue_type, permit_id, facility_id, key_date "
                        "FROM master_leads WHERE business_name = 'Commercial Bistro' LIMIT 5"
                    )
                },
            )[0].text
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["waas_vertical"], "FOOD_BEV")
        self.assertEqual(rows[0]["mfdv_segment"], "TRUCK")
        self.assertEqual(rows[0]["hospitality_venue_type"], "FULL_SERVICE")

        wc_rows = json.loads(
            self._call(
                "query_leaddeeds_database",
                {"query": "SELECT full_name, contact_key, is_active FROM water_crm_contacts WHERE is_active = 1 LIMIT 5"},
            )[0].text
        )
        self.assertEqual(len(wc_rows), 1)
        self.assertEqual(wc_rows[0]["full_name"], "Taylor Morgan")

        wo_rows = json.loads(
            self._call(
                "query_leaddeeds_database",
                {"query": "SELECT org_name, active_permits_json FROM water_crm_organizations LIMIT 5"},
            )[0].text
        )
        self.assertEqual(wo_rows[0]["org_name"], "Sample Utility")

    def test_p1_23_water_utility_leads_scoped_and_conviction_ordered(self) -> None:
        rows = json.loads(self._call("get_water_utility_leads", {"limit": 10})[0].text)
        names = [r["business_name"] for r in rows]
        self.assertEqual(names, ["Sample Water Plant A", "Sample Water Plant B"])
        # Commercial row and SKIP row excluded; HIGH conviction (94) ranked above LOW (45) despite lower lead_score
        self.assertNotIn("Commercial Bistro", names)
        self.assertNotIn("Resolved Old Leak", names)

        # exclude_skip=False brings back SKIP row
        rows_with_skip = json.loads(
            self._call("get_water_utility_leads", {"limit": 10, "exclude_skip": False})[0].text
        )
        self.assertIn("Resolved Old Leak", [r["business_name"] for r in rows_with_skip])

    def test_p1_23_available_properties_exposes_cre_active_listing(self) -> None:
        rows = json.loads(self._call("get_available_properties", {"limit": 10})[0].text)
        self.assertIn("Vacant Retail Plaza", [r["business_name"] for r in rows])

        opt_out = self._call(
            "get_available_properties",
            {"limit": 10, "include_cre_active_listings": False},
        )[0].text
        self.assertIn("0 rows returned", opt_out)


if __name__ == "__main__":
    unittest.main()
