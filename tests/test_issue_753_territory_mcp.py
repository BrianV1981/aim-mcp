"""Tests for Issue #753: Territory enforcement across MCP raw SQL & wrapper tools."""
from __future__ import annotations

from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import server as mcp_server


def _seed_db(tmp_dir: Path) -> str:
    db_path = tmp_dir / "joshua.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE master_leads (
            business_name TEXT,
            address TEXT,
            city TEXT,
            county TEXT,
            zip TEXT,
            priority_class TEXT,
            lead_score INTEGER,
            conviction_score INTEGER,
            conviction_tier TEXT,
            signal_modules TEXT,
            muted TEXT DEFAULT '0',
            in_contract_territory INTEGER DEFAULT 1
        )
        """
    )
    conn.executemany(
        "INSERT INTO master_leads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            ("Harbor Tacos", "400 Main St", "Safety Harbor", "Pinellas", "34695", "MULTI_HIT: DBPR+FIC", 25000, 82, "HIGH", "dbpr,fic", "0", 1),
            ("St Pete Diner", "100 Central Ave", "St Petersburg", "Pinellas", "33701", "MULTI_HIT: DBPR+FIC", 29000, 90, "HIGH", "dbpr,fic", "0", 0),
        ],
    )
    conn.commit()
    conn.close()
    return str(db_path)


class TestIssue753TerritoryMcp(unittest.TestCase):
    def test_mcp_raw_sql_cte_excludes_out_of_territory_and_blocks_main_bypass(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = _seed_db(Path(td))

            res = mcp_server._execute_sql(
                db_path,
                "SELECT business_name, zip FROM master_leads ORDER BY lead_score DESC LIMIT 10",
                raw_user_query=True,
            )
            text = res[0].text
            self.assertIn("Harbor Tacos", text)
            self.assertNotIn("St Pete Diner", text)
            self.assertNotIn("33701", text)

            # Direct main.master_leads bypass MUST be blocked
            bypass = mcp_server._execute_sql(
                db_path,
                "SELECT business_name FROM main.master_leads LIMIT 5",
                raw_user_query=True,
            )
            self.assertIn("not permitted", bypass[0].text.lower())

    def test_mcp_describe_and_standard_filters_exclude_out_of_territory(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = _seed_db(Path(td))

            desc = mcp_server._describe_territory_schema_sync(db_path)
            ml = desc["tables"]["master_leads"]
            self.assertEqual(ml["active_lead_count"], 1)
            self.assertEqual(ml["sample_zips"], ["34695"])
            self.assertNotIn("in_contract_territory", ml["columns"])

            where_clauses: list[str] = []
            params: list = []
            cols = mcp_server._get_table_columns(db_path, "master_leads")
            mcp_server._append_standard_filters(where_clauses, params, cols, {})
            self.assertTrue(any("in_contract_territory" in c for c in where_clauses))


if __name__ == "__main__":
    unittest.main()
