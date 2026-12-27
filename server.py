import asyncio
import base64
import contextlib
import contextvars
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

from mcp.server import Server
from mcp.server.sse import SseServerTransport
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import TextContent, Tool
from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route
import uvicorn

import billing_guard
import tickets_client


AIM_MCP_DIR = Path(os.environ.get("AIM_MCP_DIR") or Path(__file__).resolve().parent).resolve()
AIM_CONNECT_ROOT = Path(
    os.environ.get("AIM_CONNECT_ROOT") or (Path.home() / "aim-connect")
).resolve()


def _load_env_fallbacks() -> None:
    candidates: list[Path] = []
    explicit_env = os.environ.get("AIM_MCP_ENV_FILE", "").strip()
    if explicit_env:
        candidates.append(Path(explicit_env))
    candidates.append(AIM_MCP_DIR / ".env")
    candidates.append(AIM_CONNECT_ROOT / ".env")

    try:
        from dotenv import load_dotenv  # type: ignore
    except ImportError:
        load_dotenv = None

    for env_path in candidates:
        try:
            if not env_path.is_file():
                continue
            if load_dotenv is not None:
                load_dotenv(dotenv_path=str(env_path), override=False)
            else:
                for raw_line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    line = raw_line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    k = k.strip()
                    v = v.strip().strip('"').strip("'")
                    if k and k not in os.environ:
                        os.environ[k] = v
        except OSError:
            continue


_load_env_fallbacks()

AIM_LD_SCRIPTS = Path(
    os.environ.get("AIM_LD_SCRIPTS") or (Path.home() / "aim-ld" / "scripts")
)
if AIM_LD_SCRIPTS.is_dir() and str(AIM_LD_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(AIM_LD_SCRIPTS))

app = Server("leaddeeds-mcp")
operator_email_var: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "operator_email", default=None
)
operator_readonly_var: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "operator_readonly", default=False
)

# Positive subscriber column allowlist (#586: full public-record module, permit,
# license, corporate, UCC, LoopNet, and News transparency; internal system columns
# like muted, operator_email, pf_*, audit_*, and matched_pattern remain hidden).
SAFE_MASTER_COLUMNS: tuple[str, ...] = (
    # Identity & Geography
    "business_name",
    "entity_name",
    "address",
    "canonical_address",
    "mailing_address",
    "city",
    "state",
    "zip",
    "county",
    "entity_key",
    # Module & Provenance
    "contract_name",
    "source",
    "source_feed",
    "source_provenance",
    "priority_class",
    "total_signals",
    "signal_type",
    "status",
    "entity_source",
    "co_tenant_count",
    "is_shared_address",
    "last_signal_increase_date",
    # Principals, Contacts & Socials
    "owner_name",
    "owner_title",
    "contact_role",
    "corp_officer1_name",
    "corp_officer1_title",
    "officer1_name",
    "officer1_title",
    "officer2_name",
    "secondary_contacts",
    "candidate_contacts",
    "owner_profile",
    "bio_url",
    "contact_phone",
    "primary_phone",
    "secondary_phone",
    "phone",
    "contact_email",
    "email",
    "website_url",
    "website",
    "website_status",
    "linkedin_url",
    "facebook_url",
    "instagram_url",
    "yelp_url",
    "tiktok_url",
    "signal_date_owner_contact",
    # Permits
    "recent_permit",
    "permits_permit_number",
    "permits_type",
    "permits_description",
    "permits_est_cost",
    "permits_contractor",
    "signal_date_permits",
    "issue_date",
    "permit_number",
    "permit_type",
    "description",
    "estimated_cost",
    "contractor",
    "permit_status",
    "permit_segment",
    "permit_dedupe_key",
    # DBPR / ABT / FIC / CORP / UCC / LoopNet / News
    "dbpr_match",
    "dbpr_license_number",
    "dbpr_license_type",
    "dbpr_application_type",
    "dbpr_rank",
    "dbpr_primary_status",
    "dbpr_secondary_status",
    "dbpr_seats",
    "signal_date_dbpr",
    "license_number",
    "licensee_name",
    "application_number",
    "application_type",
    "approval_date",
    "abt_match",
    "abt_license_number",
    "abt_license_type",
    "abt_series",
    "abt_series_class",
    "abt_action_code",
    "abt_action_description",
    "signal_date_abt",
    "series",
    "series_class",
    "action_code",
    "action_description",
    "activity_date",
    "sunbiz_fic_match",
    "fic_document_number",
    "fic_event_type",
    "fic_status",
    "fic_dor_use_code",
    "fic_dor_description",
    "fic_structure_type",
    "signal_date_fic",
    "corp_match",
    "corp_doc_number",
    "corp_filing_type",
    "corp_status",
    "corp_ra_name",
    "signal_date_corp",
    "document_number",
    "filing_type",
    "file_date",
    "ra_name",
    "registered_agent_name",
    "ucc_match",
    "ucc_filing_number",
    "ucc_secured_party",
    "ucc_debtor_name",
    "ucc_collateral",
    "ucc_filing_status",
    "signal_date_ucc",
    "active_on_loopnet",
    "recently_removed",
    "loopnet_property_type",
    "loopnet_submarket",
    "loopnet_asking_rate",
    "loopnet_square_footage",
    "broker_name",
    "agent_name",
    "first_seen",
    "last_seen",
    "removed_date",
    "url",
    "signal_date_loopnet",
    "news_match",
    "news_source",
    "news_headline",
    "news_url",
    "news_address_quality",
    "signal_date_news",
    # Property, Water & Scoring Metadata
    "anticipated_opening",
    "feed_summary",
    "seats",
    "price",
    "property_type",
    "dor_use_code",
    "dor_description",
    "lnd_sqfoot",
    "sales_angle",
    "consultant_pitch",
    "capacity_mgd",
    "expiration_date",
    "impacted_utility",
    "lead_score",
    "conviction_score",
    "conviction_tier",
    "conviction_factors",
    "signal_modules",
    "date_discovered",
    "last_updated_date",
    # WaaS, MFDV, Hospitality & Water-Permit Metadata (P1-23 lockstep with aim-connect/joshua_sql.py)
    "waas_vertical",
    "vertical",
    "estimated_team_size",
    "footprint_type",
    "has_website",
    "has_gbp",
    "has_facebook",
    "has_instagram",
    "has_yelp",
    "has_linkedin",
    "is_startup_opportunity",
    "suggested_domain",
    "x_url",
    "bluesky_url",
    "youtube_url",
    "threads_url",
    "alignable_url",
    "nextdoor_url",
    "mfdv_segment",
    "mfdv_badge",
    "mfdv_angles",
    "is_commissary_hub",
    "commissary_address",
    "commissary_tenant_count",
    "hospitality_venue_type",
    "hospitality_angles",
    "venue_mode_badge",
    "primary_status_code",
    "secondary_status_code",
    "license_expiry_date",
    "last_inspection_date",
    "multi_unit_flag",
    "permit_id",
    "facility_id",
    "key_date",
    "latest_signal_date",
    "source_date",
    "source_url",
    "work_description",
    "contractor_name",
    "signal_date_cre",
    "signal_tier",
    "signal_delta_note",
)

SAFE_MASTER_COLUMNS_SET = frozenset(c.lower() for c in SAFE_MASTER_COLUMNS)
RAW_QUERY_ALLOWED_MASTER_COLUMNS = SAFE_MASTER_COLUMNS_SET | {"muted"}
SAFE_DOSSIER_COLUMNS_SET = frozenset({"date", "markdown_content"})
RAW_QUERY_ALLOWED_DOSSIER_COLUMNS = SAFE_DOSSIER_COLUMNS_SET
SAFE_WATER_ORG_COLUMNS_SET = frozenset(
    {
        "org_id",
        "org_name",
        "entity_type",
        "county",
        "city",
        "zip",
        "address",
        "official_website",
        "official_phone",
        "emergency_phone",
        "permit_count",
        "verification_status",
        "contact_count",
        "active_permits_json",
    }
)
SAFE_WATER_CONTACT_COLUMNS_SET = frozenset(
    {
        "org_id",
        "org_name",
        "county",
        "city",
        "contact_key",
        "contact_rank",
        "full_name",
        "role_title",
        "department",
        "email",
        "phone",
        "linkedin_url",
        "bio_summary",
        "source_url",
        "source_type",
        "is_active",
    }
)
ALLOWED_TABLES = frozenset(
    {"master_leads", "daily_dossiers", "water_crm_organizations", "water_crm_contacts"}
)

_ALLOWED_SQLITE_ACTIONS = {
    sqlite3.SQLITE_SELECT,
    sqlite3.SQLITE_READ,
    sqlite3.SQLITE_FUNCTION,
}
if hasattr(sqlite3, "SQLITE_RECURSIVE"):
    _ALLOWED_SQLITE_ACTIONS.add(sqlite3.SQLITE_RECURSIVE)


def _is_recursive_sql_allowed() -> bool:
    raw = (os.environ.get("AIM_MCP_ALLOW_RECURSIVE_SQL") or "").strip().lower()
    return raw in ("1", "true", "yes", "on")


def b64url_decode(s: str) -> bytes:
    padded = s.replace("-", "+").replace("_", "/")
    padded += "=" * ((4 - len(padded) % 4) % 4)
    return base64.b64decode(padded)


def _get_signing_secret() -> str:
    return (
        os.environ.get("AIM_GATEWAY_SIGNING_SECRET", "").strip()
        or os.environ.get("LEADDEED_DOWNLOAD_SIGNING_SECRET", "").strip()
    )


def verify_ai_token_claims(token: str) -> dict[str, Any] | None:
    """Verify HMAC-SHA256 ai-database token and return `{email, read_only}`; fails closed when secret is unset."""
    try:
        secret = _get_signing_secret()
        if not secret or not token or not isinstance(token, str) or "." not in token:
            return None
        parts = token.split(".")
        if len(parts) != 2:
            return None
        body_b64, sig_b64 = parts
        if not body_b64 or not sig_b64:
            return None

        expected_sig = (
            base64.urlsafe_b64encode(
                hmac.new(
                    secret.encode("utf-8"),
                    body_b64.encode("utf-8"),
                    hashlib.sha256,
                ).digest()
            )
            .decode("utf-8")
            .rstrip("=")
        )
        if not hmac.compare_digest(sig_b64, expected_sig):
            return None

        payload = json.loads(b64url_decode(body_b64).decode("utf-8"))
        if payload.get("p") != "ai-database":
            return None
        raw_email = payload.get("e")
        exp = payload.get("exp")
        if not isinstance(raw_email, str) or not raw_email.strip() or exp is None:
            return None
        if int(time.time()) > int(exp):
            return None
        return {
            "email": raw_email.strip().lower(),
            "read_only": bool(payload.get("ro") is True),
        }
    except Exception:
        return None


def verify_ai_token(token: str) -> str | None:
    """Verify HMAC-SHA256 ai-database token; fails closed when secret is unset."""
    claims = verify_ai_token_claims(token)
    return str(claims["email"]) if claims else None


def _get_workspaces_root() -> Path:
    env_dir = os.environ.get("AGENT_WORKSPACES_DIR", "").strip()
    if env_dir:
        return Path(env_dir).resolve()
    connect_root = Path(
        os.environ.get("AIM_CONNECT_ROOT") or (Path.home() / "aim-connect")
    ).resolve()
    return (connect_root / "agent_workspaces").resolve()


def _sanitize_workspace_id(ws_id: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]", "_", (ws_id or "").strip())
    if not cleaned or ".." in cleaned:
        raise ValueError("Invalid workspace identifier")
    return cleaned


def get_db_path(email: str) -> str:
    clean_email = (email or "").strip().lower()
    if not clean_email:
        raise ValueError("Missing operator email")

    _, is_inactive_or_legacy = billing_guard.resolve_operator_seat_context(clean_email)
    if is_inactive_or_legacy:
        raise ValueError("Inactive or decommissioned operator seat")

    workspaces_root = _get_workspaces_root()
    candidates: list[str] = []

    try:
        from core.identity import resolve_workspace_id_for_email  # type: ignore

        resolved = resolve_workspace_id_for_email(clean_email)
        if resolved:
            candidates.append(_sanitize_workspace_id(str(resolved)))
    except Exception:
        pass

    fallback_id = _sanitize_workspace_id(re.sub(r"[^a-zA-Z0-9]", "_", clean_email))
    if fallback_id not in candidates:
        candidates.append(fallback_id)

    verified_paths: list[Path] = []
    for ws_id in candidates:
        candidate = (
            workspaces_root / f"agent-{ws_id}" / "shared_database" / "joshua.db"
        ).resolve()
        if not candidate.is_relative_to(workspaces_root):
            raise ValueError("Workspace database path escaped root boundary")
        verified_paths.append(candidate)
        if candidate.is_file():
            return str(candidate)

    return str(verified_paths[0])


def _get_table_columns(db_path: str, table_name: str) -> set[str]:
    if table_name not in ALLOWED_TABLES or not os.path.exists(db_path):
        return set()
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
                (table_name,),
            ).fetchall()
        }
        if table_name not in tables:
            return set()
        return {
            str(row[1])
            for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        }
    finally:
        conn.close()


def _tokenize_and_strip_sqlite_comments(raw_sql: str) -> tuple[str, str, int]:
    """Strip SQLite `--` and `/*...*/` comments using a real lexer (#797 P0-04).

    Returns `(comment_stripped_sql, code_only_sql_without_string_literals, unquoted_semicolon_count)`.
    Raises `ValueError` on unterminated quotes, identifiers, or block comments.
    """
    out: list[str] = []
    code_only: list[str] = []
    semicolons = 0
    n = len(raw_sql)
    i = 0

    while i < n:
        ch = raw_sql[i]
        nxt = raw_sql[i + 1] if (i + 1) < n else ""

        if ch == "-" and nxt == "-":
            i += 2
            while i < n and raw_sql[i] != "\n":
                i += 1
            out.append("\n" if i < n else " ")
            code_only.append("\n" if i < n else " ")
            if i < n:
                i += 1
            continue

        if ch == "/" and nxt == "*":
            end_idx = raw_sql.find("*/", i + 2)
            if end_idx == -1:
                raise ValueError("Unterminated SQL block comment.")
            out.append(" ")
            code_only.append(" ")
            i = end_idx + 2
            continue

        if ch in ("'", '"', "`"):
            quote = ch
            start = i
            i += 1
            closed = False
            while i < n:
                if raw_sql[i] == quote:
                    if (i + 1) < n and raw_sql[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise ValueError("Unterminated SQL literal or quoted identifier.")
            tok = raw_sql[start:i]
            out.append(tok)
            if quote == "'":
                code_only.append(" '' ")
            else:
                code_only.append(tok)
            continue

        if ch == "[":
            end_idx = raw_sql.find("]", i + 1)
            if end_idx == -1:
                raise ValueError("Unterminated SQL bracket identifier.")
            tok = raw_sql[i : end_idx + 1]
            out.append(tok)
            code_only.append(tok)
            i = end_idx + 1
            continue

        if ch == ";":
            semicolons += 1
        out.append(ch)
        code_only.append(ch)
        i += 1

    return "".join(out), "".join(code_only), semicolons


def _quote_sqlite_ident(name: str) -> str:
    return '"' + str(name).replace('"', '""') + '"'


def _build_master_temp_views_sql(
    secret_view: str, physical_cols: list[str], cte_preds: list[str]
) -> tuple[str, str]:
    proj_parts: list[str] = []
    for col in physical_cols:
        cl = col.lower()
        qcol = _quote_sqlite_ident(col)
        if cl == "muted":
            proj_parts.append(f"'0' AS {qcol}")
        elif cl == "in_contract_territory":
            proj_parts.append(f"NULL AS {qcol}")
        else:
            proj_parts.append(qcol)
    select_list = ", ".join(proj_parts) if proj_parts else "*"
    where_sql = f" WHERE {' AND '.join(cte_preds)}" if cte_preds else ""
    qsec = _quote_sqlite_ident(secret_view)
    inner = f"CREATE TEMP VIEW {qsec} AS SELECT {select_list} FROM main.master_leads{where_sql} LIMIT -1"
    outer = f"CREATE TEMP VIEW master_leads AS SELECT * FROM temp.{qsec} LIMIT -1"
    return inner, outer


def _make_sqlite_authorizer(raw_user_query: bool, *, secret_master_view: str | None = None):
    allow_recursive = (not raw_user_query) or _is_recursive_sql_allowed()
    recursive_action = getattr(sqlite3, "SQLITE_RECURSIVE", None)
    sec_lower = (secret_master_view or "").lower()
    allowed_tables = ALLOWED_TABLES | ({sec_lower} if sec_lower else set())

    def _authorizer(
        action: int,
        arg1: str | None,
        arg2: str | None,
        dbname: str | None,
        source: str | None,
    ) -> int:
        if recursive_action is not None and action == recursive_action and not allow_recursive:
            return sqlite3.SQLITE_DENY
        if action not in _ALLOWED_SQLITE_ACTIONS:
            return sqlite3.SQLITE_DENY

        if action == sqlite3.SQLITE_FUNCTION:
            fn = (arg2 or "").lower()
            if fn in {"load_extension", "fts3_tokenizer"}:
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        if action == sqlite3.SQLITE_READ:
            tbl = (arg1 or "").lower()
            col = (arg2 or "").lower()
            db = (dbname or "").lower()
            src = (source or "").lower()
            if tbl.startswith("sqlite_") or tbl not in allowed_tables:
                return sqlite3.SQLITE_DENY
            if raw_user_query:
                # #797 P0-04 (Pass 65): Cryptographic two-view capability authorizer blocks all direct,
                # single-quoted, or CTE-shadowed (`WITH master_leads AS (...)`) reads on main.master_leads.
                if sec_lower:
                    if tbl == "master_leads" and db == "main" and src != sec_lower:
                        return sqlite3.SQLITE_DENY
                    if tbl == sec_lower and src != "master_leads":
                        return sqlite3.SQLITE_DENY
                if col:
                    if tbl == "master_leads":
                        if sec_lower and db == "main" and src == sec_lower:
                            if col not in (SAFE_MASTER_COLUMNS_SET | {"muted", "in_contract_territory"}):
                                return sqlite3.SQLITE_IGNORE
                        elif col not in RAW_QUERY_ALLOWED_MASTER_COLUMNS:
                            return sqlite3.SQLITE_IGNORE
                    elif sec_lower and tbl == sec_lower:
                        if col not in (RAW_QUERY_ALLOWED_MASTER_COLUMNS | {"in_contract_territory"}):
                            return sqlite3.SQLITE_IGNORE
                    if tbl == "daily_dossiers" and col not in RAW_QUERY_ALLOWED_DOSSIER_COLUMNS:
                        return sqlite3.SQLITE_IGNORE
                    if tbl == "water_crm_organizations" and col not in SAFE_WATER_ORG_COLUMNS_SET:
                        return sqlite3.SQLITE_IGNORE
                    if tbl == "water_crm_contacts" and col not in SAFE_WATER_CONTACT_COLUMNS_SET:
                        return sqlite3.SQLITE_IGNORE
        return sqlite3.SQLITE_OK

    return _authorizer


_PRE_APPROVAL_XFER_RE = re.compile(
    r"(?:\btemp(?:orary)?\s+request\b[^|;\n]*\btransfer\b|"
    r"\brequest\b[^|;\n]*\b(?:license\s+)?transfer\b|"
    r"\bverify\s+transfer\s+request\b)",
    re.IGNORECASE,
)
_POST_APPROVAL_XFER_RE = re.compile(
    r"\b(?:approve\s+(?:transfer|change\s+owner)|application\s+approval|issue\s+permanent\s+license)\b",
    re.IGNORECASE,
)


def _is_pre_approval_transfer_signal(*raw_vals: Any) -> bool:
    joined = " | ".join(str(v or "").strip() for v in raw_vals if v not in (None, ""))
    if not joined or _POST_APPROVAL_XFER_RE.search(joined):
        return False
    return bool(_PRE_APPROVAL_XFER_RE.search(joined))


def _classify_transfer_signal(*raw_vals: Any) -> str:
    joined = " | ".join(str(v or "").strip() for v in raw_vals if v not in (None, "")).upper()
    if not joined:
        return ""
    if "4COP" in joined or "2COP" in joined or "2APS" in joined or "LIQUOR" in joined or "QUOTA" in joined:
        if "TRANSFER" in joined:
            return "Beverage / Liquor License Transfer"
    if "CHANGE OWNER" in joined:
        return "Hospitality Ownership Change"
    if "TRANSFER" in joined:
        return "Commercial / Beverage License Transfer"
    if "MEMBERSHIP CHANGE" in joined or "NAME CHANGE" in joined:
        return "Entity / Ownership Restructuring"
    return ""


def _scrub_row(
    raw_row: dict[str, Any],
    *,
    raw_user_query: bool,
    is_dossier: bool,
    disallowed_physical_cols: set[str],
    table_hint: str = "master_leads",
) -> dict[str, Any]:
    if is_dossier or table_hint == "daily_dossiers":
        return {
            k: v
            for k, v in raw_row.items()
            if k.lower() in SAFE_DOSSIER_COLUMNS_SET
        }
    if not raw_user_query:
        if table_hint == "water_crm_organizations":
            return {
                k: v
                for k, v in raw_row.items()
                if k.lower() in SAFE_WATER_ORG_COLUMNS_SET
            }
        if table_hint == "water_crm_contacts":
            return {
                k: v
                for k, v in raw_row.items()
                if k.lower() in SAFE_WATER_CONTACT_COLUMNS_SET
            }

    if raw_user_query:
        out: dict[str, Any] = {}
        for k, v in raw_row.items():
            kl = k.lower()
            if kl in disallowed_physical_cols or kl in {"muted", "in_contract_territory"}:
                continue
            out[k] = v
        return out

    # Semantic wrapper output (#586): preserve full raw SAFE_MASTER_COLUMNS fields
    # (including priority_class, dbpr_*, abt_*, permits_*, source_provenance) directly.
    cleaned: dict[str, Any] = {}
    for k, v in raw_row.items():
        if k.lower() not in SAFE_MASTER_COLUMNS_SET:
            continue
        if v is None or v == "":
            continue
        cleaned[k] = v

    raw_seats = raw_row.get("seats")
    raw_dbpr_seats = raw_row.get("dbpr_seats")
    seating = (
        str(raw_seats).strip()
        if raw_seats not in (None, "")
        else (str(raw_dbpr_seats).strip() if raw_dbpr_seats not in (None, "") else "")
    )
    if seating:
        cleaned["seating_capacity"] = seating

    raw_priority = raw_row.get("priority_class")
    if raw_priority not in (None, ""):
        cleaned["signal_tier"] = str(raw_priority).strip()

    transfer_sig = _classify_transfer_signal(
        raw_row.get("abt_action_description"),
        raw_row.get("action_description"),
        raw_row.get("dbpr_application_type"),
        raw_row.get("application_type"),
    )
    if transfer_sig:
        cleaned["transfer_signal"] = transfer_sig
        cleaned["transfer_stage"] = (
            "PRE_APPROVAL"
            if _is_pre_approval_transfer_signal(
                raw_row.get("abt_action_description"),
                raw_row.get("action_description"),
                raw_row.get("dbpr_application_type"),
                raw_row.get("application_type"),
            )
            else "POST_APPROVAL"
        )

    return cleaned


def _get_sql_timeout_sec() -> float:
    raw = os.environ.get("AIM_MCP_SQL_TIMEOUT_SEC", "2.5").strip()
    try:
        val = float(raw)
        return max(0.02, min(val, 30.0))
    except ValueError:
        return 2.5


def _execute_sql(
    db_path: str,
    query: str,
    raw_user_query: bool = False,
    params: tuple[Any, ...] = (),
    is_dossier: bool = False,
) -> list[TextContent]:
    timeout_sec = _get_sql_timeout_sec()
    table_hint = "daily_dossiers" if is_dossier else "master_leads"
    try:
        if raw_user_query:
            clean_sql, code_only_sql, _ = _tokenize_and_strip_sqlite_comments(query or "")
            stripped = clean_sql.strip()
            code_stripped = code_only_sql.strip()
            if stripped.endswith(";"):
                stripped = stripped[:-1].strip()
            if code_stripped.endswith(";"):
                code_stripped = code_stripped[:-1].strip()
            if (
                not stripped
                or ";" in code_stripped
                or not re.match(r"^\s*(SELECT|WITH)\b", code_stripped, re.IGNORECASE)
            ):
                return [
                    TextContent(
                        type="text",
                        text="SQL Error: Only single-statement read-only SELECT queries are permitted.",
                    )
                ]
            # #753 / #797 P0-04: Block schema-qualified references (main., "main"., 'main'., temp.*)
            # AFTER stripping `--` and `/*...*/` comments so `main/**/.master_leads` & `'main'.master_leads` fail closed.
            schema_qual_re = r"""(?:\bmain\b|"main"|'main'|`main`|\[main\]|\btemp\b|"temp"|'temp'|`temp`|\[temp\])\s*\."""
            if re.search(schema_qual_re, stripped, re.IGNORECASE) or re.search(
                schema_qual_re, code_stripped, re.IGNORECASE
            ):
                return [
                    TextContent(
                        type="text",
                        text="SQL Error: Schema-qualified table references (main./temp.) are not permitted.",
                    )
                ]
            if not re.search(r"\blimit\b", code_stripped, re.IGNORECASE):
                stripped = f"{stripped} LIMIT 100"
            query = stripped
            if bool(re.search(r"\bdaily_dossiers\b", code_stripped, re.IGNORECASE)) and not bool(
                re.search(r"\bmaster_leads\b", code_stripped, re.IGNORECASE)
            ):
                is_dossier = True
                table_hint = "daily_dossiers"
            elif bool(re.search(r"\bwater_crm_contacts\b", code_stripped, re.IGNORECASE)) and not bool(
                re.search(r"\bmaster_leads\b", code_stripped, re.IGNORECASE)
            ):
                table_hint = "water_crm_contacts"
            elif bool(re.search(r"\bwater_crm_organizations\b", code_stripped, re.IGNORECASE)) and not bool(
                re.search(r"\bmaster_leads\b", code_stripped, re.IGNORECASE)
            ):
                table_hint = "water_crm_organizations"

        ordered_master_cols = (
            list(_get_table_columns(db_path, "master_leads"))
            if os.path.exists(db_path)
            else []
        )
        master_cols = {c.lower() for c in ordered_master_cols}
        water_org_cols = (
            {c.lower() for c in _get_table_columns(db_path, "water_crm_organizations")}
            if os.path.exists(db_path)
            else set()
        )
        water_contact_cols = (
            {c.lower() for c in _get_table_columns(db_path, "water_crm_contacts")}
            if os.path.exists(db_path)
            else set()
        )
        water_safe_union = SAFE_WATER_ORG_COLUMNS_SET | SAFE_WATER_CONTACT_COLUMNS_SET
        water_disallowed = (
            (water_org_cols - SAFE_WATER_ORG_COLUMNS_SET)
            | (water_contact_cols - SAFE_WATER_CONTACT_COLUMNS_SET)
        ) - water_safe_union
        if table_hint in ("water_crm_organizations", "water_crm_contacts"):
            disallowed_physical_cols = water_disallowed
        else:
            disallowed_physical_cols = (master_cols - SAFE_MASTER_COLUMNS_SET) | (
                water_disallowed - SAFE_MASTER_COLUMNS_SET
            )

        cte_preds: list[str] = []
        if "muted" in master_cols:
            cte_preds.append("COALESCE(CAST(muted AS TEXT), '0') NOT IN ('1', 'true', 'TRUE')")
        if "in_contract_territory" in master_cols:
            cte_preds.append("COALESCE(CAST(in_contract_territory AS TEXT), '1') NOT IN ('0', 'false', 'FALSE')")

        deadline = time.monotonic() + timeout_sec

        def _progress_guard() -> int:
            return 1 if time.monotonic() > deadline else 0

        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=timeout_sec)
        try:
            if hasattr(conn, "enable_load_extension"):
                try:
                    conn.enable_load_extension(False)
                except Exception:
                    pass
            if raw_user_query and hasattr(conn, "setlimit") and hasattr(sqlite3, "SQLITE_LIMIT_LENGTH"):
                try:
                    conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2_000_000)
                except Exception:
                    pass
            secret_view: str | None = None
            if raw_user_query and ordered_master_cols:
                secret_view = f"_aim_sec_{secrets.token_hex(12)}"
                inner_v, outer_v = _build_master_temp_views_sql(secret_view, ordered_master_cols, cte_preds)
                conn.execute("PRAGMA temp_store = MEMORY")
                conn.execute(inner_v)
                conn.execute(outer_v)
            conn.execute("PRAGMA query_only = ON")
            conn.row_factory = sqlite3.Row
            conn.set_progress_handler(_progress_guard, 2000)
            conn.set_authorizer(
                _make_sqlite_authorizer(
                    raw_user_query=raw_user_query,
                    secret_master_view=secret_view,
                )
            )

            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchmany(100)
            result = [
                _scrub_row(
                    dict(row),
                    raw_user_query=raw_user_query,
                    is_dossier=is_dossier,
                    disallowed_physical_cols=disallowed_physical_cols,
                    table_hint=table_hint,
                )
                for row in rows
            ]
        finally:
            conn.close()

        if not result:
            return [
                TextContent(
                    type="text", text="Query executed successfully. 0 rows returned."
                )
            ]
        return [TextContent(type="text", text=json.dumps(result, indent=2))]
    except sqlite3.OperationalError as e:
        if "interrupted" in str(e).lower():
            return [
                TextContent(
                    type="text",
                    text=(
                        f"SQL Error: Query exceeded {timeout_sec:.2f}s execution budget. "
                        "Add stricter WHERE filters or avoid cross-joins."
                    ),
                )
            ]
        return [TextContent(type="text", text=f"SQL Error: {str(e)}")]
    except Exception as e:
        return [TextContent(type="text", text=f"SQL Error: {str(e)}")]


def _wrapper_filter_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "limit": {
                "type": "integer",
                "description": "Maximum number of records to return (1-100, default 25).",
            },
            "city": {
                "type": "string",
                "description": "Optional city filter (case-insensitive exact match).",
            },
            "county": {
                "type": "string",
                "description": "Optional county filter (case-insensitive exact match).",
            },
            "zip": {
                "type": "string",
                "description": "Optional 5-digit ZIP code filter.",
            },
            "exclude_skip": {
                "type": "boolean",
                "description": "Defaults to true: omit conviction_tier=SKIP rows from normal lead lists. Set false only for an explicit excluded/watch review.",
            },
            "exclude_ucc_only": {
                "type": "boolean",
                "description": "Defaults to true: omit UCC-only equipment-financing rows from lead lists. Set false only for an explicit Financing-only / not-a-lead review.",
            },
        },
    }


@app.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name="describe_territory_schema",
            description=(
                "Returns subscriber-safe schema metadata for your isolated territory database: "
                "allowlisted columns on master_leads and daily_dossiers, active lead count, "
                "covered cities/counties/ZIPs, and latest dossier date. Call this before writing custom SQL."
            ),
            inputSchema={"type": "object", "properties": {}},
        ),
        Tool(
            name="search_leads",
            description=(
                "Searches your territory leads by keyword across business name, owner/officer names, "
                "street address, city, ZIP code, and summary intelligence, ranked conviction-first "
                "(conviction_tier HIGH > MEDIUM > LOW > SKIP, then conviction_score 1-99). "
                "SKIP rows and UCC-only equipment-financing rows are excluded by default "
                "(pass exclude_skip=false / exclude_ucc_only=false only for an explicit review)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "keyword": {
                        "type": "string",
                        "description": "Case-insensitive search term (e.g., business name, owner name, street, or keyword).",
                    },
                    **_wrapper_filter_schema()["properties"],
                },
                "required": ["keyword"],
            },
        ),
        Tool(
            name="query_leaddeeds_database",
            description=(
                "Executes a read-only SELECT query against your isolated subscriber territory "
                "database (tables: master_leads, daily_dossiers, water_crm_organizations, water_crm_contacts). Always apply a LIMIT."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Read-only SQL SELECT query (e.g., SELECT business_name, address, city, zip FROM master_leads LIMIT 25).",
                    }
                },
                "required": ["query"],
            },
        ),
        Tool(
            name="get_b2b_hot_leads",
            description=(
                "Returns prioritized B2B commercial openings and high-conviction territory "
                "signals ordered conviction-first (conviction_tier then conviction_score 1-99, "
                "including signal_modules and conviction_factors), then contact availability and date. "
                "SKIP rows and UCC-only equipment-financing rows are excluded by default "
                "(pass exclude_skip=false / exclude_ucc_only=false only for an explicit review)."
            ),
            inputSchema=_wrapper_filter_schema(),
        ),
        Tool(
            name="get_startups",
            description=(
                "Returns verified day-zero commercial startups and new operating entities "
                "within your subscribed territory, excluding passive holding companies."
            ),
            inputSchema=_wrapper_filter_schema(),
        ),
        Tool(
            name="get_direct_contacts",
            description=(
                "Returns territory leads that include verified principal or decision-maker "
                "phone numbers or email addresses."
            ),
            inputSchema=_wrapper_filter_schema(),
        ),
        Tool(
            name="get_available_properties",
            description=(
                "Returns currently available commercial real estate inventory (including opt-in CRE_ACTIVE_LISTING rows) in your territory. "
                "Use for commercial real estate brokerage or site-selection workflows."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    **_wrapper_filter_schema()["properties"],
                    "include_cre_active_listings": {
                        "type": "boolean",
                        "description": "Defaults to true: include CRE_ACTIVE_LISTING rows alongside AVAILABLE_PROPERTY / WATCH_LOOPNET_ONLY.",
                    },
                },
            },
        ),
        Tool(
            name="get_water_utility_leads",
            description=(
                "Returns municipal and industrial water/wastewater infrastructure intelligence "
                "for water-sector subscribers, strictly scoped to water rows and ordered conviction-first "
                "(conviction_tier then conviction_score 1-99), then lead score and discovery date."
            ),
            inputSchema=_wrapper_filter_schema(),
        ),
        Tool(
            name="get_ownership_transfers",
            description=(
                "Returns commercial and hospitality change-of-ownership, business acquisition, "
                "and beverage license-transfer signals within your subscribed territory "
                "(pre-approval TEMP / Verify transfers ranked ahead of post-approval completions)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    **_wrapper_filter_schema()["properties"],
                    "pre_approval_only": {
                        "type": "boolean",
                        "description": "Optional: set true to return only pending pre-approval transfers (TEMP Request / Verify Transfer) prior to final state approval.",
                    },
                },
            },
        ),
        Tool(
            name="get_recent_dossiers",
            description=(
                "Returns your most recent curated executive intelligence dossiers in Markdown format."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "description": "Number of recent dossiers to return (1-25, default 5).",
                    }
                },
            },
        ),
        Tool(
            name="create_ticket",
            description=(
                "Opens a new support or territory-request ticket strictly under your authenticated "
                "subscriber account (visible immediately in your dashboard Tickets tab)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "enum": ["bug", "feature_request", "enhancement", "data_request", "question"],
                        "description": "Ticket category.",
                    },
                    "title": {"type": "string", "description": "Short summary title."},
                    "description": {"type": "string", "description": "Detailed request or issue context."},
                    "module_context": {
                        "type": "string",
                        "description": "Optional module or contract context (e.g., general, outreach-crm, water-crm).",
                    },
                },
                "required": ["category", "title", "description"],
            },
        ),
        Tool(
            name="list_tickets",
            description="Lists support tickets opened under your authenticated subscriber email.",
            inputSchema={
                "type": "object",
                "properties": {
                    "status": {
                        "type": "string",
                        "enum": ["OPEN", "CLOSED", "ALL"],
                        "description": "Filter by ticket status (default OPEN).",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of tickets to return (1-50, default 25).",
                    },
                },
            },
        ),
        Tool(
            name="get_ticket",
            description="Returns a single ticket and its full comment thread for your authenticated email.",
            inputSchema={
                "type": "object",
                "properties": {
                    "ticket_number": {"type": "integer", "description": "Numeric ticket ID (e.g., 12)."}
                },
                "required": ["ticket_number"],
            },
        ),
        Tool(
            name="reply_ticket",
            description="Appends a follow-up comment to one of your support tickets.",
            inputSchema={
                "type": "object",
                "properties": {
                    "ticket_number": {"type": "integer", "description": "Numeric ticket ID."},
                    "body": {"type": "string", "description": "Comment body."},
                },
                "required": ["ticket_number", "body"],
            },
        ),
        Tool(
            name="edit_ticket_comment",
            description="Edits an existing comment that you posted on one of your support tickets.",
            inputSchema={
                "type": "object",
                "properties": {
                    "comment_id": {"type": "string", "description": "UUID of the comment to edit."},
                    "body": {"type": "string", "description": "Updated comment body."},
                },
                "required": ["comment_id", "body"],
            },
        ),
        Tool(
            name="close_ticket",
            description="Closes an open support ticket belonging to your authenticated account.",
            inputSchema={
                "type": "object",
                "properties": {
                    "ticket_number": {"type": "integer", "description": "Numeric ticket ID to close."}
                },
                "required": ["ticket_number"],
            },
        ),
    ]


def _build_master_select_projection(
    existing_cols: set[str], extra_internal: tuple[str, ...] = ()
) -> str:
    cols: list[str] = [c for c in SAFE_MASTER_COLUMNS if c in existing_cols]
    for internal_helper in ("dbpr_seats", "priority_class", *extra_internal):
        if internal_helper in existing_cols and internal_helper not in cols:
            cols.append(internal_helper)
    if not cols:
        return "business_name"
    return ", ".join(cols)


def _describe_territory_schema_sync(db_path: str) -> dict[str, Any]:
    existing_master = _get_table_columns(db_path, "master_leads")
    existing_dossier = _get_table_columns(db_path, "daily_dossiers")
    existing_water_orgs = _get_table_columns(db_path, "water_crm_organizations")
    existing_water_contacts = _get_table_columns(db_path, "water_crm_contacts")
    safe_master = [c for c in SAFE_MASTER_COLUMNS if c in existing_master]
    safe_dossier = [c for c in ("date", "markdown_content") if c in existing_dossier]
    safe_water_orgs = sorted(c for c in existing_water_orgs if c.lower() in SAFE_WATER_ORG_COLUMNS_SET)
    safe_water_contacts = sorted(c for c in existing_water_contacts if c.lower() in SAFE_WATER_CONTACT_COLUMNS_SET)

    lead_count = 0
    cities: list[str] = []
    counties: list[str] = []
    zips: list[str] = []
    dossier_count = 0
    latest_dossier_date = None
    water_org_count = 0
    water_contact_count = 0

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=_get_sql_timeout_sec())
    try:
        conn.execute("PRAGMA query_only = ON")
        if existing_master:
            where_parts: list[str] = []
            if "muted" in existing_master:
                where_parts.append("COALESCE(CAST(muted AS TEXT), '0') NOT IN ('1', 'true', 'TRUE')")
            if "in_contract_territory" in existing_master:
                where_parts.append("COALESCE(CAST(in_contract_territory AS TEXT), '1') NOT IN ('0', 'false', 'FALSE')")
            if "priority_class" in existing_master:
                where_parts.append("COALESCE(priority_class, '') NOT LIKE 'MUTED%'")
                where_parts.append("COALESCE(priority_class, '') NOT LIKE 'ARCHIVED_STALE_%'")
            w_sql = f" WHERE {' AND '.join(where_parts)}" if where_parts else ""
            row = conn.execute(f"SELECT COUNT(*) FROM master_leads{w_sql}").fetchone()
            lead_count = int(row[0] or 0) if row else 0

            for geo_col, bucket in (("city", cities), ("county", counties), ("zip", zips)):
                if geo_col in existing_master:
                    extra_cond = f"{' AND ' if w_sql else ' WHERE '}COALESCE(TRIM({geo_col}), '') != ''"
                    q = (
                        f"SELECT DISTINCT TRIM({geo_col}) FROM master_leads"
                        f"{w_sql}{extra_cond} ORDER BY 1 ASC LIMIT 25"
                    )
                    bucket.extend(str(r[0]) for r in conn.execute(q).fetchall() if r[0])

        if existing_dossier and "date" in existing_dossier:
            # P1-23 (#801): Include both emailed=0 and emailed=1 dossiers; dedupe count by date.
            d_row = conn.execute(
                "SELECT COUNT(DISTINCT date), MAX(date) FROM daily_dossiers"
            ).fetchone()
            if d_row:
                dossier_count = int(d_row[0] or 0)
                latest_dossier_date = d_row[1]

        if existing_water_orgs:
            wo_row = conn.execute("SELECT COUNT(*) FROM water_crm_organizations").fetchone()
            water_org_count = int(wo_row[0] or 0) if wo_row else 0
        if existing_water_contacts:
            wc_where = " WHERE COALESCE(is_active, 1) = 1" if "is_active" in existing_water_contacts else ""
            wc_row = conn.execute(f"SELECT COUNT(*) FROM water_crm_contacts{wc_where}").fetchone()
            water_contact_count = int(wc_row[0] or 0) if wc_row else 0
    finally:
        conn.close()

    tables_out: dict[str, Any] = {
        "master_leads": {
            "columns": safe_master,
            "active_lead_count": lead_count,
            "sample_cities": cities,
            "sample_counties": counties,
            "sample_zips": zips,
        },
        "daily_dossiers": {
            "columns": safe_dossier,
            "dossier_count": dossier_count,
            "latest_dossier_date": latest_dossier_date,
        },
    }
    if existing_water_orgs:
        tables_out["water_crm_organizations"] = {
            "columns": safe_water_orgs,
            "organization_count": water_org_count,
        }
    if existing_water_contacts:
        tables_out["water_crm_contacts"] = {
            "columns": safe_water_contacts,
            "active_contact_count": water_contact_count,
        }

    return {"tables": tables_out}


def _append_standard_filters(
    where_clauses: list[str],
    params: list[Any],
    existing_cols: set[str],
    arguments: dict[str, Any],
) -> None:
    if "muted" in existing_cols:
        where_clauses.append("COALESCE(CAST(muted AS TEXT), '0') NOT IN ('1', 'true', 'TRUE')")
    if "in_contract_territory" in existing_cols:
        where_clauses.append("COALESCE(CAST(in_contract_territory AS TEXT), '1') NOT IN ('0', 'false', 'FALSE')")
    if "priority_class" in existing_cols:
        where_clauses.append("COALESCE(priority_class, '') NOT LIKE 'MUTED%'")
        where_clauses.append("COALESCE(priority_class, '') NOT LIKE 'ARCHIVED_STALE_%'")

    for geo_col in ("city", "county"):
        val = (arguments.get(geo_col) or "").strip() if isinstance(arguments.get(geo_col), str) else ""
        if val and geo_col in existing_cols:
            where_clauses.append(f"UPPER({geo_col}) = UPPER(?)")
            params.append(val)

    zip_val = (arguments.get("zip") or "").strip() if isinstance(arguments.get("zip"), str) else ""
    if zip_val and "zip" in existing_cols:
        where_clauses.append("zip = ?")
        params.append(zip_val)


def _query_bool_arg(arguments: dict[str, Any], key: str, default: bool = True) -> bool:
    raw = arguments.get(key)
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    return str(raw).strip().lower() not in ("0", "false", "no", "off")


def _append_suppression_filters(
    where_clauses: list[str],
    existing_cols: set[str],
    arguments: dict[str, Any],
) -> None:
    """Default-exclude SKIP and UCC-only financing rows from top-lead wrappers (Issue #742)."""
    if _query_bool_arg(arguments, "exclude_skip", True) and "conviction_tier" in existing_cols:
        where_clauses.append("UPPER(COALESCE(conviction_tier, '')) != 'SKIP'")
    if _query_bool_arg(arguments, "exclude_ucc_only", True):
        preds: list[str] = []
        if "signal_modules" in existing_cols:
            preds.append("LOWER(TRIM(COALESCE(signal_modules, ''))) = 'ucc'")
        if "priority_class" in existing_cols:
            sm_empty = "COALESCE(TRIM(signal_modules), '') = ''" if "signal_modules" in existing_cols else "1 = 1"
            preds.append(
                f"({sm_empty} AND UPPER(COALESCE(priority_class, '')) LIKE '%UCC%' "
                "AND UPPER(COALESCE(priority_class, '')) NOT LIKE '%DBPR%' "
                "AND UPPER(COALESCE(priority_class, '')) NOT LIKE '%ABT%' "
                "AND UPPER(COALESCE(priority_class, '')) NOT LIKE '%PERMIT%' "
                "AND UPPER(COALESCE(priority_class, '')) NOT LIKE '%CORP%' "
                "AND UPPER(COALESCE(priority_class, '')) NOT LIKE '%FIC%' "
                "AND UPPER(COALESCE(priority_class, '')) NOT LIKE '%NEWS%' "
                "AND UPPER(COALESCE(priority_class, '')) NOT LIKE '%LEASE_SIGNED%')"
            )
        if preds:
            where_clauses.append("NOT (" + " OR ".join(preds) + ")")


_NUMERIC_ORDER_COLS = frozenset(
    {"conviction_score", "lead_score", "pf_target_acquired", "total_signals"}
)


def _conviction_order_prefix(existing_cols: set[str]) -> str:
    parts: list[str] = []
    if "conviction_tier" in existing_cols:
        parts.append(
            "CASE UPPER(COALESCE(conviction_tier, '')) "
            "WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 2 WHEN 'SKIP' THEN 1 ELSE 0 END DESC"
        )
    if "conviction_score" in existing_cols:
        parts.append(
            "CAST(COALESCE(NULLIF(TRIM(CAST(conviction_score AS TEXT)), ''), '0') AS REAL) DESC"
        )
    return ", ".join(parts)


def _build_order_by(existing_cols: set[str], preferred: tuple[str, ...], *, extra_prefix: str = "") -> str:
    clauses: list[str] = [extra_prefix] if extra_prefix else []
    for col in preferred:
        if col in existing_cols:
            if col in _NUMERIC_ORDER_COLS:
                clauses.append(
                    f"CAST(COALESCE(NULLIF(TRIM(CAST({col} AS TEXT)), ''), '0') AS REAL) DESC"
                )
            else:
                clauses.append(f"{col} DESC")
    return f" ORDER BY {', '.join(clauses)}" if clauses else ""


def _resolve_active_operator_email() -> str | None:
    email = operator_email_var.get()
    if email:
        return email
    try:
        req_ctx = app.request_context
        req = getattr(req_ctx, "request", None)
        if req is not None and hasattr(req, "scope"):
            scoped_email = req.scope.get("aim_operator_email")
            if isinstance(scoped_email, str) and scoped_email:
                return scoped_email
    except LookupError:
        pass
    return None


def _resolve_active_operator_readonly() -> bool:
    if operator_readonly_var.get():
        return True
    try:
        req_ctx = app.request_context
        req = getattr(req_ctx, "request", None)
        if req is not None and hasattr(req, "scope"):
            return bool(req.scope.get("aim_operator_readonly"))
    except LookupError:
        pass
    return False


@app.call_tool()
async def call_tool(name: str, arguments: dict | None) -> list[TextContent]:
    args = arguments or {}
    operator_email = _resolve_active_operator_email()
    if not operator_email:
        return [
            TextContent(
                type="text",
                text="Error: Unauthorized. Missing or invalid API Key in request headers.",
            )
        ]

    is_read_only = _resolve_active_operator_readonly()
    billing_ent = await billing_guard.acheck_subscriber_billing_access(
        operator_email,
        read_only=is_read_only,
    )
    if not billing_ent.get("has_active_data_access"):
        payload, code = billing_guard.build_billing_denied_payload(billing_ent)
        return [
            TextContent(
                type="text",
                text=(
                    f"Error: HTTP {code} — {payload['error']} "
                    f"(status={payload['billing_status']}, reason={payload['reason']}). "
                    f"Reactivate at {payload['reactivate_url']}"
                ),
            )
        ]

    if name in {
        "create_ticket",
        "list_tickets",
        "get_ticket",
        "reply_ticket",
        "edit_ticket_comment",
        "close_ticket",
    }:
        if is_read_only and name in {
            "create_ticket",
            "reply_ticket",
            "edit_ticket_comment",
            "close_ticket",
        }:
            return [
                TextContent(
                    type="text",
                    text="Error: HTTP 403 — Read-Safe Admin Mirror is strictly read-only; support ticket mutations are disabled.",
                )
            ]
        op_id = _sanitize_workspace_id(re.sub(r"[^a-zA-Z0-9]", "_", operator_email))
        try:
            from core.identity import resolve_workspace_id_for_email  # type: ignore

            resolved_id = resolve_workspace_id_for_email(operator_email)
            if resolved_id:
                op_id = _sanitize_workspace_id(str(resolved_id))
        except Exception:
            pass
        try:
            if name == "create_ticket":
                res = await asyncio.to_thread(
                    tickets_client.create_ticket,
                    operator_email,
                    operator_id=op_id,
                    category=str(args.get("category") or "question"),
                    title=str(args.get("title") or ""),
                    description=str(args.get("description") or ""),
                    module_context=str(args.get("module_context") or "general"),
                    source="mcp_agent",
                )
                return [TextContent(type="text", text=json.dumps({"ok": True, "ticket": res}, indent=2))]
            if name == "list_tickets":
                res = await asyncio.to_thread(
                    tickets_client.list_tickets,
                    operator_email,
                    status=str(args.get("status") or "OPEN"),
                    limit=int(args.get("limit") or 25),
                )
                return [TextContent(type="text", text=json.dumps({"ok": True, "tickets": res}, indent=2))]
            if name == "get_ticket":
                res = await asyncio.to_thread(
                    tickets_client.get_ticket_thread,
                    operator_email,
                    int(args.get("ticket_number")),
                )
                if not res:
                    return [TextContent(type="text", text="Error: Ticket not found for your account.")]
                return [TextContent(type="text", text=json.dumps({"ok": True, **res}, indent=2))]
            if name == "reply_ticket":
                res = await asyncio.to_thread(
                    tickets_client.reply_ticket,
                    operator_email,
                    ticket_number=int(args.get("ticket_number")),
                    body=str(args.get("body") or ""),
                    source="mcp_agent",
                )
                return [TextContent(type="text", text=json.dumps({"ok": True, "comment": res}, indent=2))]
            if name == "edit_ticket_comment":
                res = await asyncio.to_thread(
                    tickets_client.edit_ticket_comment,
                    operator_email,
                    comment_id=str(args.get("comment_id") or ""),
                    body=str(args.get("body") or ""),
                )
                return [TextContent(type="text", text=json.dumps({"ok": True, "comment": res}, indent=2))]
            if name == "close_ticket":
                res = await asyncio.to_thread(
                    tickets_client.close_ticket,
                    operator_email,
                    ticket_number=int(args.get("ticket_number")),
                )
                return [TextContent(type="text", text=json.dumps({"ok": True, "ticket": res}, indent=2))]
        except Exception as exc:
            return [TextContent(type="text", text=json.dumps({"ok": False, "error": str(exc)}))]

    try:
        db_path = get_db_path(operator_email)
    except ValueError:
        return [TextContent(type="text", text="Error: Invalid workspace configuration.")]

    if not os.path.exists(db_path):
        return [
            TextContent(type="text", text=f"Error: Database not found for {operator_email}")
        ]

    try:
        raw_limit = int(args.get("limit", 25))
    except (TypeError, ValueError):
        raw_limit = 25
    limit = max(1, min(raw_limit, 100))

    if name == "describe_territory_schema":
        schema_info = await asyncio.to_thread(_describe_territory_schema_sync, db_path)
        return [TextContent(type="text", text=json.dumps(schema_info, indent=2))]

    if name == "query_leaddeeds_database":
        query = args.get("query")
        if not query or not isinstance(query, str):
            raise ValueError("Missing 'query' argument")
        is_dossier = bool(re.search(r"\bdaily_dossiers\b", query, re.IGNORECASE)) and not bool(
            re.search(r"\bmaster_leads\b", query, re.IGNORECASE)
        )
        return await asyncio.to_thread(
            _execute_sql, db_path, query, True, (), is_dossier
        )

    if name == "get_recent_dossiers":
        dossier_cols = await asyncio.to_thread(_get_table_columns, db_path, "daily_dossiers")
        if not {"date", "markdown_content"}.issubset(dossier_cols):
            return [
                TextContent(
                    type="text", text="Query executed successfully. 0 rows returned."
                )
            ]
        dossier_limit = max(1, min(int(args.get("limit", 5)), 25))
        # P1-23 (#801): Return all published customer dossiers regardless of emailed flag (0 or 1),
        # deduplicated by latest row per date so multi-contract seats never see duplicate dates.
        q = (
            "SELECT date, markdown_content FROM daily_dossiers "
            "WHERE rowid IN (SELECT MAX(rowid) FROM daily_dossiers GROUP BY date) "
            "ORDER BY date DESC LIMIT ?"
        )
        return await asyncio.to_thread(
            _execute_sql, db_path, q, False, (dossier_limit,), True
        )

    existing_cols = await asyncio.to_thread(_get_table_columns, db_path, "master_leads")
    if not existing_cols:
        return [
            TextContent(type="text", text="Query executed successfully. 0 rows returned.")
        ]

    transfer_helper_cols = (
        "dbpr_application_type",
        "application_type",
        "abt_action_description",
        "action_description",
    )
    extra_proj = transfer_helper_cols if name == "get_ownership_transfers" else ()
    projection = _build_master_select_projection(existing_cols, extra_internal=extra_proj)
    where_clauses: list[str] = []
    params: list[Any] = []
    _append_standard_filters(where_clauses, params, existing_cols, args)
    if name in {
        "search_leads",
        "get_b2b_hot_leads",
        "get_startups",
        "get_direct_contacts",
        "get_water_utility_leads",
        "get_ownership_transfers",
    }:
        _append_suppression_filters(where_clauses, existing_cols, args)

    if name == "search_leads":
        kw = str(args.get("keyword") or "").strip()
        if not kw:
            return [TextContent(type="text", text="Error: Non-empty 'keyword' is required.")]
        searchable_cols = [
            c
            for c in (
                "business_name",
                "owner_name",
                "corp_officer1_name",
                "officer1_name",
                "officer2_name",
                "address",
                "city",
                "zip",
                "feed_summary",
                "news_headline",
                "sales_angle",
                "impacted_utility",
                "priority_class",
                "source_provenance",
                "permits_description",
                "permits_type",
                "permits_contractor",
                "permits_permit_number",
                "description",
                "dbpr_application_type",
                "abt_action_description",
                "ucc_collateral",
                "ucc_secured_party",
            )
            if c in existing_cols
        ]
        if not searchable_cols:
            return [TextContent(type="text", text="Query executed successfully. 0 rows returned.")]
        like_pat = f"%{kw}%"
        where_clauses.append(
            "(" + " OR ".join(f"UPPER(COALESCE({c}, '')) LIKE UPPER(?)" for c in searchable_cols) + ")"
        )
        params.extend([like_pat] * len(searchable_cols))
        order_sql = _build_order_by(
            existing_cols,
            ("lead_score", "pf_target_acquired", "date_discovered"),
            extra_prefix=_conviction_order_prefix(existing_cols),
        )

    elif name == "get_b2b_hot_leads":
        hot_preds: list[str] = []
        if "priority_class" in existing_cols:
            hot_preds.extend(
                [
                    "priority_class LIKE 'MULTI_HIT:%'",
                    "priority_class LIKE 'SINGLE_HIT:%'",
                    "priority_class LIKE 'SUPER_HOT_%'",
                    "priority_class LIKE 'HOT_%'",
                    "priority_class LIKE 'EXPANSION:%'",
                    "priority_class LIKE 'PRE_APPROVAL%'",
                ]
            )
        for abt_c in ("abt_action_description", "action_description"):
            if abt_c in existing_cols:
                hot_preds.append(
                    f"(UPPER(COALESCE({abt_c}, '')) LIKE '%REQUEST%TRANSFER%' "
                    f"AND UPPER(COALESCE({abt_c}, '')) NOT LIKE '%APPROVE TRANSFER%')"
                )
                hot_preds.append(f"UPPER(COALESCE({abt_c}, '')) LIKE '%VERIFY TRANSFER%'")
        if hot_preds:
            where_clauses.append(f"({' OR '.join(hot_preds)})")
        order_sql = _build_order_by(
            existing_cols,
            ("lead_score", "pf_target_acquired", "date_discovered"),
            extra_prefix=_conviction_order_prefix(existing_cols),
        )

    elif name == "get_startups":
        if "is_startup_opportunity" in existing_cols:
            where_clauses.append(
                "CAST(is_startup_opportunity AS TEXT) IN ('1', 'true', 'TRUE')"
            )
        elif "priority_class" in existing_cols:
            where_clauses.append(
                "(priority_class LIKE 'SINGLE_HIT:%' OR priority_class LIKE 'MULTI_HIT:%')"
            )
        order_sql = _build_order_by(
            existing_cols,
            ("pf_target_acquired", "date_discovered"),
            extra_prefix=_conviction_order_prefix(existing_cols),
        )

    elif name == "get_direct_contacts":
        contact_checks: list[str] = []
        if "pf_target_acquired" in existing_cols:
            contact_checks.append(
                "CAST(pf_target_acquired AS TEXT) IN ('1', 'true', 'TRUE')"
            )
        for c_col in ("contact_phone", "primary_phone", "phone", "contact_email", "email"):
            if c_col in existing_cols:
                contact_checks.append(f"COALESCE(TRIM({c_col}), '') != ''")
        if not contact_checks:
            return [
                TextContent(
                    type="text", text="Query executed successfully. 0 rows returned."
                )
            ]
        where_clauses.append(f"({' OR '.join(contact_checks)})")
        order_sql = _build_order_by(
            existing_cols,
            ("date_discovered",),
            extra_prefix=_conviction_order_prefix(existing_cols),
        )

    elif name == "get_available_properties":
        if "priority_class" not in existing_cols:
            return [
                TextContent(
                    type="text", text="Query executed successfully. 0 rows returned."
                )
            ]
        include_cre = _query_bool_arg(args, "include_cre_active_listings", True)
        if include_cre:
            cre_preds = [
                "priority_class IN ('AVAILABLE_PROPERTY', 'WATCH_LOOPNET_ONLY', 'CRE_ACTIVE_LISTING')"
            ]
            if "active_on_loopnet" in existing_cols:
                cre_preds.append(
                    "UPPER(COALESCE(CAST(active_on_loopnet AS TEXT), '')) IN ('1', 'TRUE', 'YES')"
                )
            where_clauses.append(f"({' OR '.join(cre_preds)})")
        else:
            where_clauses.append(
                "priority_class IN ('AVAILABLE_PROPERTY', 'WATCH_LOOPNET_ONLY')"
            )
        order_sql = _build_order_by(existing_cols, ("date_discovered",))

    elif name == "get_water_utility_leads":
        water_cols = {"sales_angle", "consultant_pitch", "capacity_mgd", "impacted_utility"}
        if not (water_cols & existing_cols):
            return [
                TextContent(
                    type="text", text="Query executed successfully. 0 rows returned."
                )
            ]
        water_row_preds: list[str] = []
        for wc in ("impacted_utility", "sales_angle", "consultant_pitch"):
            if wc in existing_cols:
                water_row_preds.append(f"COALESCE(TRIM({wc}), '') != ''")
        if "capacity_mgd" in existing_cols:
            water_row_preds.append("COALESCE(TRIM(CAST(capacity_mgd AS TEXT)), '') != ''")
        if "contract_name" in existing_cols:
            water_row_preds.append("LOWER(COALESCE(contract_name, '')) LIKE '%water%'")
        if "source_provenance" in existing_cols:
            water_row_preds.append("UPPER(COALESCE(source_provenance, '')) LIKE '%WATER%'")
        if "source" in existing_cols:
            water_row_preds.append(
                "(UPPER(COALESCE(source, '')) LIKE '%WATER%' "
                "OR UPPER(COALESCE(source, '')) IN ('WAFR', 'WUP', 'ERP', 'SRF', 'PWS', 'SSO', 'BMAP', 'FLWMI', 'ECHO'))"
            )
        if water_row_preds:
            where_clauses.append(f"({' OR '.join(water_row_preds)})")
        order_sql = _build_order_by(
            existing_cols,
            ("lead_score", "date_discovered"),
            extra_prefix=_conviction_order_prefix(existing_cols),
        )

    elif name == "get_ownership_transfers":
        present_transfer_cols = [c for c in transfer_helper_cols if c in existing_cols]
        pre_only = bool(args.get("pre_approval_only"))
        transfer_preds: list[str] = []
        pre_rank_exprs: list[str] = []
        for col in present_transfer_cols:
            pre_pred = (
                f"((UPPER(COALESCE({col}, '')) LIKE '%REQUEST%TRANSFER%' "
                f"OR UPPER(COALESCE({col}, '')) LIKE '%VERIFY TRANSFER%') "
                f"AND UPPER(COALESCE({col}, '')) NOT LIKE '%APPROVE TRANSFER%' "
                f"AND UPPER(COALESCE({col}, '')) NOT LIKE '%APPROVE CHANGE OWNER%' "
                f"AND UPPER(COALESCE({col}, '')) NOT LIKE '%ISSUE PERMANENT%')"
            )
            pre_rank_exprs.append(pre_pred)
            if pre_only:
                transfer_preds.append(pre_pred)
            else:
                transfer_preds.append(f"UPPER(COALESCE({col}, '')) LIKE '%CHANGE OWNER%'")
                transfer_preds.append(f"UPPER(COALESCE({col}, '')) LIKE '%TRANSFER%'")
                transfer_preds.append(f"UPPER(COALESCE({col}, '')) LIKE '%MEMBERSHIP CHANGE%'")
        if not transfer_preds and "feed_summary" in existing_cols and not pre_only:
            transfer_preds.append("UPPER(COALESCE(feed_summary, '')) LIKE '%CHANGE OWNER%'")
            transfer_preds.append("UPPER(COALESCE(feed_summary, '')) LIKE '%LICENSE TRANSFER%'")
        if not transfer_preds:
            return [
                TextContent(
                    type="text", text="Query executed successfully. 0 rows returned."
                )
            ]
        where_clauses.append(f"({' OR '.join(transfer_preds)})")
        pre_case = (
            f"CASE WHEN ({' OR '.join(pre_rank_exprs)}) THEN 1 ELSE 0 END DESC"
            if pre_rank_exprs
            else ""
        )
        order_sql = _build_order_by(
            existing_cols,
            ("lead_score", "pf_target_acquired", "date_discovered"),
            extra_prefix=pre_case,
        )

    else:
        raise ValueError(f"Unknown tool: {name}")

    where_sql = f" WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
    params.append(limit)
    q = f"SELECT {projection} FROM master_leads{where_sql}{order_sql} LIMIT ?"
    return await asyncio.to_thread(_execute_sql, db_path, q, False, tuple(params))


_TRANSPORT_SECURITY = TransportSecuritySettings(enable_dns_rebinding_protection=False)
sse = SseServerTransport("/messages", security_settings=_TRANSPORT_SECURITY)
_SSE_SESSION_TENANTS: dict[str, tuple[str, bool, float]] = {}
_SESSION_ID_RE = re.compile(r"session_id=([0-9a-fA-F-]+)")


def _session_ttl_sec() -> float:
    try:
        return max(30.0, float(os.environ.get("AIM_MCP_SESSION_TTL_SEC", "3600")))
    except ValueError:
        return 3600.0


def _max_tracked_sessions() -> int:
    try:
        return max(16, int(os.environ.get("AIM_MCP_MAX_SESSIONS", "1000")))
    except ValueError:
        return 1000


def _prune_session_map(store: dict[str, Any], *, now: float | None = None) -> None:
    ts_now = time.monotonic() if now is None else now
    ttl = _session_ttl_sec()
    expired = [
        sid
        for sid, entry in store.items()
        if isinstance(entry, tuple) and len(entry) >= 3 and (ts_now - float(entry[2])) > ttl
    ]
    for sid in expired:
        store.pop(sid, None)
    cap = _max_tracked_sessions()
    if len(store) > cap:
        # Evict oldest sessions first
        ordered = sorted(
            store.items(),
            key=lambda kv: float(kv[1][2]) if isinstance(kv[1], tuple) and len(kv[1]) >= 3 else 0.0,
        )
        for sid, _ in ordered[: len(store) - cap]:
            store.pop(sid, None)


def _bind_session_tenant(store: dict[str, Any], sid: str, email: str, is_ro: bool) -> None:
    if not sid:
        return
    now = time.monotonic()
    store[sid] = (email, is_ro, now)
    _prune_session_map(store, now=now)


def _lookup_session_tenant(store: dict[str, Any], sid: str) -> tuple[str | None, bool]:
    if not sid:
        return None, False
    now = time.monotonic()
    _prune_session_map(store, now=now)
    entry = store.get(sid)
    if entry is None:
        return None, False
    if isinstance(entry, tuple):
        email = entry[0]
        is_ro = bool(entry[1]) if len(entry) >= 2 else False
        store[sid] = (email, is_ro, now)
        return email, is_ro
    return str(entry), False


def _normalize_session_hex(raw_sid: str | None) -> str:
    if not raw_sid:
        return ""
    cleaned = raw_sid.strip().replace("-", "").lower()
    if len(cleaned) == 32 and all(c in "0123456789abcdef" for c in cleaned):
        return cleaned
    return ""


def _extract_bearer_token(auth_header: str) -> str:
    raw = (auth_header or "").strip()
    if raw.lower().startswith("bearer "):
        return raw[7:].strip()
    return raw


async def handle_sse(request):
    token = _extract_bearer_token(request.headers.get("Authorization", ""))
    claims = verify_ai_token_claims(token)
    if not claims:
        return JSONResponse({"error": "Unauthorized. Invalid API Key."}, status_code=401)
    email = str(claims["email"])
    is_ro = bool(claims["read_only"])

    billing_ent = await billing_guard.acheck_subscriber_billing_access(email, read_only=is_ro)
    if not billing_ent.get("has_active_data_access"):
        payload, code = billing_guard.build_billing_denied_payload(billing_ent)
        return JSONResponse(payload, status_code=code)

    tok_em = operator_email_var.set(email)
    tok_ro = operator_readonly_var.set(is_ro)
    bound_sid_holder: list[str] = []

    async def _capturing_send(message):
        if not bound_sid_holder and message.get("type") == "http.response.body":
            body_bytes = message.get("body") or b""
            if b"session_id=" in body_bytes:
                text = body_bytes.decode("utf-8", errors="ignore")
                m = _SESSION_ID_RE.search(text)
                if m:
                    norm_sid = _normalize_session_hex(m.group(1))
                    if norm_sid:
                        bound_sid_holder.append(norm_sid)
                        _bind_session_tenant(_SSE_SESSION_TENANTS, norm_sid, email, is_ro)
        await request._send(message)

    try:
        async with sse.connect_sse(request.scope, request.receive, _capturing_send) as streams:
            await app.run(streams[0], streams[1], app.create_initialization_options())
    finally:
        operator_email_var.reset(tok_em)
        operator_readonly_var.reset(tok_ro)
        for sid in bound_sid_holder:
            _SSE_SESSION_TENANTS.pop(sid, None)
    return Response()


class AsgiWrapper:
    def __init__(self, wrapped_app):
        self.app = wrapped_app

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in scope.get("headers", [])
            }
            from urllib.parse import parse_qs

            qs = parse_qs((scope.get("query_string") or b"").decode("latin-1"))
            raw_sid = (qs.get("session_id") or [""])[0]
            norm_sid = _normalize_session_hex(raw_sid)
            bound_email, bound_ro = _lookup_session_tenant(_SSE_SESSION_TENANTS, norm_sid)

            if "authorization" in headers:
                token = _extract_bearer_token(headers["authorization"])
                claims = verify_ai_token_claims(token)
                if not claims:
                    resp = JSONResponse(
                        {"error": "Unauthorized. Invalid API Key."}, status_code=401
                    )
                    await resp(scope, receive, send)
                    return
                token_email = str(claims["email"])
                token_ro = bool(claims["read_only"])
                if bound_email and token_email != bound_email:
                    resp = JSONResponse(
                        {"error": "Forbidden. Session belongs to a different tenant."},
                        status_code=403,
                    )
                    await resp(scope, receive, send)
                    return
                billing_ent = await billing_guard.acheck_subscriber_billing_access(
                    token_email, read_only=token_ro or bound_ro
                )
                if not billing_ent.get("has_active_data_access"):
                    payload, code = billing_guard.build_billing_denied_payload(billing_ent)
                    resp = JSONResponse(payload, status_code=code)
                    await resp(scope, receive, send)
                    return
                operator_email_var.set(token_email)
                operator_readonly_var.set(token_ro or bound_ro)
            elif norm_sid:
                if not bound_email:
                    resp = JSONResponse(
                        {"error": "Unauthorized. Unknown or expired SSE session."},
                        status_code=401,
                    )
                    await resp(scope, receive, send)
                    return
                billing_ent = await billing_guard.acheck_subscriber_billing_access(
                    bound_email, read_only=bound_ro
                )
                if not billing_ent.get("has_active_data_access"):
                    payload, code = billing_guard.build_billing_denied_payload(billing_ent)
                    resp = JSONResponse(payload, status_code=code)
                    await resp(scope, receive, send)
                    return
                operator_email_var.set(bound_email)
                operator_readonly_var.set(bound_ro)
        await self.app(scope, receive, send)


_MCP_HTTP_SESSION_TENANTS: dict[str, tuple[str, bool, float]] = {}
_ACTIVE_STREAMABLE_MANAGER: list[StreamableHTTPSessionManager] = []


async def handle_health(request):
    return JSONResponse(
        {
            "status": "ok",
            "service": "aim-mcp",
            "transports": ["streamable-http", "sse"],
            "endpoints": {"streamable_http": "/mcp", "sse": "/sse", "messages": "/messages"},
        }
    )


class StreamableHttpAuthDispatcher:
    """Wraps Starlette so `/mcp` and `/mcp/` dispatch directly without 307 redirects."""

    def __init__(self, inner_app: Starlette):
        self.inner_app = inner_app

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            path = scope.get("path") or ""
            if path in ("/mcp", "/mcp/"):
                headers = {
                    k.decode("latin-1").lower(): v.decode("latin-1")
                    for k, v in scope.get("headers", [])
                }
                token = _extract_bearer_token(headers.get("authorization", ""))
                claims = verify_ai_token_claims(token)
                if not claims:
                    resp = JSONResponse(
                        {"error": "Unauthorized. Invalid API Key."}, status_code=401
                    )
                    await resp(scope, receive, send)
                    return
                email = str(claims["email"])
                is_ro = bool(claims["read_only"])

                billing_ent = await billing_guard.acheck_subscriber_billing_access(
                    email, read_only=is_ro
                )
                if not billing_ent.get("has_active_data_access"):
                    payload, code = billing_guard.build_billing_denied_payload(billing_ent)
                    resp = JSONResponse(payload, status_code=code)
                    await resp(scope, receive, send)
                    return

                mcp_sid = (headers.get("mcp-session-id") or "").strip()
                if mcp_sid:
                    bound, _bound_ro = _lookup_session_tenant(_MCP_HTTP_SESSION_TENANTS, mcp_sid)
                    if bound and bound != email:
                        resp = JSONResponse(
                            {"error": "Forbidden. MCP session belongs to a different tenant."},
                            status_code=403,
                        )
                        await resp(scope, receive, send)
                        return

                if not _ACTIVE_STREAMABLE_MANAGER:
                    resp = JSONResponse(
                        {"error": "Streamable HTTP session manager not initialized."},
                        status_code=503,
                    )
                    await resp(scope, receive, send)
                    return

                scope["aim_operator_email"] = email
                scope["aim_operator_readonly"] = is_ro
                tok_reset = operator_email_var.set(email)
                ro_reset = operator_readonly_var.set(is_ro)
                method = (scope.get("method") or "POST").upper()

                async def _capturing_mcp_send(message):
                    if message.get("type") == "http.response.start":
                        for hk, hv in message.get("headers") or []:
                            if hk.decode("latin-1").lower() == "mcp-session-id":
                                new_sid = hv.decode("latin-1").strip()
                                if new_sid:
                                    if method == "DELETE":
                                        _MCP_HTTP_SESSION_TENANTS.pop(new_sid, None)
                                    else:
                                        _bind_session_tenant(_MCP_HTTP_SESSION_TENANTS, new_sid, email, is_ro)
                    await send(message)

                try:
                    await _ACTIVE_STREAMABLE_MANAGER[-1].handle_request(
                        scope, receive, _capturing_mcp_send
                    )
                    if method == "DELETE" and mcp_sid:
                        _MCP_HTTP_SESSION_TENANTS.pop(mcp_sid, None)
                finally:
                    operator_email_var.reset(tok_reset)
                    operator_readonly_var.reset(ro_reset)
                return

        await self.inner_app(scope, receive, send)


@contextlib.asynccontextmanager
async def _lifespan(_starlette: Starlette):
    manager = StreamableHTTPSessionManager(
        app=app,
        json_response=False,
        stateless=False,
        security_settings=_TRANSPORT_SECURITY,
    )
    async with manager.run():
        _ACTIVE_STREAMABLE_MANAGER.append(manager)
        try:
            yield
        finally:
            _ACTIVE_STREAMABLE_MANAGER.pop()
            _MCP_HTTP_SESSION_TENANTS.clear()


_base_starlette = Starlette(
    routes=[
        Route("/health", endpoint=handle_health, methods=["GET", "HEAD"]),
        Route("/sse", endpoint=handle_sse),
        Mount("/messages", app=AsgiWrapper(sse.handle_post_message)),
    ],
    lifespan=_lifespan,
)

starlette_app = StreamableHttpAuthDispatcher(_base_starlette)

if __name__ == "__main__":
    host = (os.environ.get("AIM_MCP_HOST") or "127.0.0.1").strip() or "127.0.0.1"
    port = int(os.environ.get("AIM_MCP_PORT", "8001"))
    uvicorn.run(starlette_app, host=host, port=port)
