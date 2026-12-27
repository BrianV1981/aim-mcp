import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import server


class TestIssue802WaterSqlDenylist(unittest.TestCase):
    def _make_water_db(self) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        db_path = Path(td.name) / "joshua.db"
        conn = sqlite3.connect(db_path)
        try:
            conn.execute(
                """
                CREATE TABLE master_leads (
                    business_name TEXT,
                    city TEXT,
                    county TEXT,
                    conviction_tier TEXT,
                    conviction_score INTEGER,
                    muted TEXT DEFAULT '0',
                    in_contract_territory INTEGER DEFAULT 1
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE water_crm_organizations (
                    org_id TEXT PRIMARY KEY,
                    org_name TEXT,
                    entity_type TEXT,
                    county TEXT,
                    internal_secret_note TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE water_crm_contacts (
                    org_id TEXT,
                    full_name TEXT,
                    role_title TEXT,
                    email TEXT,
                    is_active INTEGER DEFAULT 1,
                    private_audit_token TEXT
                )
                """
            )
            conn.execute(
                "INSERT INTO water_crm_organizations VALUES ('org1', 'Pinellas Utilities', 'County Utility', 'Pinellas', 'TOP_SECRET_ORG')"
            )
            conn.execute(
                "INSERT INTO water_crm_contacts VALUES ('org1', 'Jane Doe', 'Utilities Director', 'jane@pinellas.gov', 1, 'TOP_SECRET_CONTACT')"
            )
            conn.commit()
        finally:
            conn.close()
        return db_path

    def test_raw_sql_aggregate_on_water_crm_organizations_preserves_alias(self):
        db_path = self._make_water_db()
        res = server._execute_sql(
            str(db_path),
            "SELECT COUNT(*) AS total FROM water_crm_organizations",
            raw_user_query=True,
        )
        rows = json.loads(res[0].text)
        self.assertEqual(rows, [{"total": 1}])

    def test_raw_sql_join_preserves_org_and_contact_columns_and_strips_disallowed(self):
        db_path = self._make_water_db()
        res = server._execute_sql(
            str(db_path),
            (
                "SELECT o.org_name, o.entity_type, c.full_name, c.role_title, c.email, "
                "o.internal_secret_note, c.private_audit_token "
                "FROM water_crm_organizations o "
                "JOIN water_crm_contacts c ON o.org_id = c.org_id"
            ),
            raw_user_query=True,
        )
        rows = json.loads(res[0].text)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["org_name"], "Pinellas Utilities")
        self.assertEqual(row["entity_type"], "County Utility")
        self.assertEqual(row["full_name"], "Jane Doe")
        self.assertEqual(row["role_title"], "Utilities Director")
        self.assertEqual(row["email"], "jane@pinellas.gov")
        self.assertNotIn("internal_secret_note", row)
        self.assertNotIn("private_audit_token", row)


if __name__ == "__main__":
    unittest.main()
