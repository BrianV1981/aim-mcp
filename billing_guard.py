"""Layer-2 Subscriber Billing Entitlement Guard for LeadDeeds MCP (Issue #11 / LD-045).

Ensures 365-day `ai-database` HMAC bearer tokens cannot query `/sse`, `/messages`, `/mcp`,
or database tools once a subscriber's `public.subscriber_billing` record transitions to
expired `PILOT_FREE`, `CANCELED` (past `current_period_end`), `PAST_DUE` (past `grace_until`),
`PAUSED`, or `SUSPENDED`.
"""
from __future__ import annotations

import math
import os
import time
from datetime import datetime, timezone
from typing import Any, Callable

import httpx

DEFAULT_ADMIN_EMAILS = frozenset({"brianv1981@gmail.com", "bvasquez@skorbane.com"})
JOSHUA_STANDARD_MONTHLY_QUOTA = 250
JOSHUA_POWER_PACK_MONTHLY_QUOTA = 2000
DEFAULT_CACHE_TTL_SEC = 60.0
STALE_ERROR_GRACE_SEC = 300.0

_BILLING_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}


def clear_billing_cache() -> None:
    _BILLING_CACHE.clear()


def _admin_email_set() -> set[str]:
    admins = set(DEFAULT_ADMIN_EMAILS)
    for env_key in ("LEADDEED_ADMIN_EMAILS", "AIM_ADMIN_CLI_EMAILS"):
        raw = os.environ.get(env_key) or ""
        for part in raw.split(","):
            cleaned = part.strip().lower()
            if cleaned:
                admins.add(cleaned)
    return admins


def compute_joshua_monthly_quota(
    *,
    power_pack_active: bool = False,
    bonus_queries: int = 0,
) -> int:
    base = JOSHUA_POWER_PACK_MONTHLY_QUOTA if power_pack_active else JOSHUA_STANDARD_MONTHLY_QUOTA
    return base + max(0, int(bonus_queries or 0))


def compute_extension_bonus_queries(days: int, *, power_pack_active: bool = False) -> int:
    clean_days = max(0, int(days or 0))
    if clean_days == 0:
        return 0
    base = JOSHUA_POWER_PACK_MONTHLY_QUOTA if power_pack_active else JOSHUA_STANDARD_MONTHLY_QUOTA
    return clean_days * math.ceil(base / 30)


def _parse_iso_utc(raw: Any) -> datetime | None:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    s = str(raw).strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def evaluate_billing_row(
    email: str,
    row: dict[str, Any] | None,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Pure two-layer billing evaluator matching `aim-ld/scripts/core/billing_entitlement.py` 1:1."""
    clean_email = (email or "").strip().lower()
    ts_now = now or datetime.now(timezone.utc)

    power_pack = bool((row or {}).get("joshua_power_pack_active"))
    bonus_queries = max(0, int((row or {}).get("joshua_bonus_queries") or 0))
    quota_limit = compute_joshua_monthly_quota(
        power_pack_active=power_pack,
        bonus_queries=bonus_queries,
    )
    quota_fields = {
        "joshua_power_pack_active": power_pack,
        "joshua_bonus_queries": bonus_queries,
        "joshua_monthly_quota": quota_limit,
    }

    if clean_email in _admin_email_set():
        return {
            "email": clean_email,
            "status": "ADMIN",
            "has_active_data_access": True,
            "can_access_billing": True,
            "is_pilot_pending_first_login": False,
            "reason": "admin_account",
            **quota_fields,
        }

    if not row:
        return {
            "email": clean_email,
            "status": "LEGACY_ACTIVE",
            "has_active_data_access": True,
            "can_access_billing": True,
            "is_pilot_pending_first_login": False,
            "reason": "grandfathered_no_billing_row",
            **quota_fields,
        }

    status = str(row.get("billing_status") or "PAUSED").strip().upper()

    if bool(row.get("admin_comp_override")) or status == "ADMIN_COMP":
        return {
            "email": clean_email,
            "status": "ADMIN_COMP" if status == "ADMIN_COMP" else status,
            "has_active_data_access": True,
            "can_access_billing": True,
            "is_pilot_pending_first_login": False,
            "reason": "admin_comp_override",
            **quota_fields,
        }

    pilot_started = _parse_iso_utc(row.get("pilot_started_at"))
    pilot_exp = _parse_iso_utc(row.get("pilot_expires_at"))
    pilot_duration_days = row.get("pilot_duration_days")
    period_end = _parse_iso_utc(row.get("current_period_end"))
    grace_until = _parse_iso_utc(row.get("grace_until"))
    admin_ext_until = _parse_iso_utc(row.get("admin_extension_until"))
    is_pilot_pending = status == "PILOT_FREE" and pilot_started is None and pilot_exp is None

    if status != "SUSPENDED" and admin_ext_until is not None and admin_ext_until > ts_now:
        return {
            "email": clean_email,
            "status": status,
            "has_active_data_access": True,
            "can_access_billing": True,
            "is_pilot_pending_first_login": is_pilot_pending,
            "admin_extension_until": admin_ext_until.isoformat(),
            "reason": "admin_extension_active",
            **quota_fields,
        }

    if status == "ACTIVE":
        return {
            "email": clean_email,
            "status": "ACTIVE",
            "has_active_data_access": True,
            "can_access_billing": True,
            "is_pilot_pending_first_login": False,
            "reason": "subscription_active",
            **quota_fields,
        }

    if status == "PILOT_FREE":
        if is_pilot_pending:
            return {
                "email": clean_email,
                "status": "PILOT_FREE",
                "has_active_data_access": True,
                "can_access_billing": True,
                "is_pilot_pending_first_login": True,
                "pilot_duration_days": int(pilot_duration_days) if pilot_duration_days else 30,
                "reason": "pilot_pending_first_login",
                **quota_fields,
            }
        if pilot_exp is None or pilot_exp > ts_now:
            return {
                "email": clean_email,
                "status": "PILOT_FREE",
                "has_active_data_access": True,
                "can_access_billing": True,
                "is_pilot_pending_first_login": False,
                "reason": "pilot_active",
                **quota_fields,
            }
        return {
            "email": clean_email,
            "status": "PAUSED",
            "has_active_data_access": False,
            "can_access_billing": True,
            "is_pilot_pending_first_login": False,
            "reason": "pilot_expired",
            **quota_fields,
        }

    if status == "CANCELED":
        if period_end is not None and period_end > ts_now:
            return {
                "email": clean_email,
                "status": "CANCELED",
                "has_active_data_access": True,
                "can_access_billing": True,
                "is_pilot_pending_first_login": False,
                "reason": "canceled_active_through_period_end",
                **quota_fields,
            }
        return {
            "email": clean_email,
            "status": "CANCELED",
            "has_active_data_access": False,
            "can_access_billing": True,
            "is_pilot_pending_first_login": False,
            "reason": "subscription_canceled",
            **quota_fields,
        }

    if status == "PAST_DUE":
        if grace_until is not None and grace_until > ts_now:
            return {
                "email": clean_email,
                "status": "PAST_DUE",
                "has_active_data_access": True,
                "can_access_billing": True,
                "is_pilot_pending_first_login": False,
                "reason": "past_due_within_grace",
                **quota_fields,
            }
        return {
            "email": clean_email,
            "status": "PAST_DUE",
            "has_active_data_access": False,
            "can_access_billing": True,
            "is_pilot_pending_first_login": False,
            "reason": "payment_past_due",
            **quota_fields,
        }

    return {
        "email": clean_email,
        "status": status if status in ("PAUSED", "SUSPENDED") else "PAUSED",
        "has_active_data_access": False,
        "can_access_billing": True,
        "is_pilot_pending_first_login": False,
        "reason": "account_suspended" if status == "SUSPENDED" else "account_paused",
        **quota_fields,
    }


def _supabase_credentials() -> tuple[str, str]:
    url = (
        os.environ.get("SUPABASE_URL")
        or os.environ.get("NEXT_PUBLIC_SUPABASE_URL")
        or ""
    ).strip().rstrip("/")
    key = (
        os.environ.get("SUPABASE_SERVICE_ROLE_KEY")
        or os.environ.get("SUPABASE_SECRET_KEY")
        or ""
    ).strip()
    return url, key


async def _fetch_billing_row_async(clean_email: str) -> dict[str, Any] | None:
    base_url, key = _supabase_credentials()
    if not base_url or not key:
        return None
    endpoint = f"{base_url}/rest/v1/subscriber_billing"
    headers = {
        "apikey": key,
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
    }
    params = {
        "select": (
            "email,billing_status,pilot_duration_days,pilot_started_at,pilot_expires_at,"
            "current_period_end,cancel_at_period_end,grace_until,admin_comp_override,"
            "admin_extension_until,joshua_power_pack_active,joshua_bonus_queries"
        ),
        "email": f"ilike.{clean_email}",
        "limit": "1",
    }
    async with httpx.AsyncClient(timeout=8.0) as client:
        resp = await client.get(endpoint, params=params, headers=headers)
        resp.raise_for_status()
        rows = resp.json()
        if isinstance(rows, list) and rows:
            return rows[0]
        return None


async def acheck_subscriber_billing_access(
    email: str,
    *,
    cache_ttl_sec: float | None = None,
    row_fetcher: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Return cached Layer-2 billing entitlement for `email`."""
    clean_email = (email or "").strip().lower()
    if not clean_email:
        return evaluate_billing_row("", {"billing_status": "PAUSED"})

    if clean_email in _admin_email_set():
        return evaluate_billing_row(clean_email, None)

    ttl = (
        float(os.environ.get("AIM_MCP_BILLING_CACHE_TTL_SEC") or DEFAULT_CACHE_TTL_SEC)
        if cache_ttl_sec is None
        else float(cache_ttl_sec)
    )
    now_mono = time.monotonic()
    cached = _BILLING_CACHE.get(clean_email)
    if cached is not None and (now_mono - cached[0]) < ttl:
        return cached[1]

    fetcher = row_fetcher or _fetch_billing_row_async
    base_url, key = _supabase_credentials()
    if row_fetcher is None and (not base_url or not key):
        return evaluate_billing_row(clean_email, None)

    try:
        maybe_coro = fetcher(clean_email)
        row = await maybe_coro if hasattr(maybe_coro, "__await__") else maybe_coro
        ent = evaluate_billing_row(clean_email, row)
        _BILLING_CACHE[clean_email] = (now_mono, ent)
        return ent
    except Exception:
        if cached is not None and (now_mono - cached[0]) < STALE_ERROR_GRACE_SEC:
            return cached[1]
        if os.environ.get("AIM_MCP_FAIL_OPEN_ON_BILLING_ERROR") == "1":
            return evaluate_billing_row(clean_email, None)
        return {
            "email": clean_email,
            "status": "BILLING_UNAVAILABLE",
            "has_active_data_access": False,
            "can_access_billing": True,
            "reason": "billing_backend_unavailable",
            "http_status": 503,
        }


def build_billing_denied_payload(ent: dict[str, Any]) -> tuple[dict[str, Any], int]:
    status_code = int(ent.get("http_status") or 402)
    payload = {
        "error": (
            "Service temporarily unavailable while verifying subscription entitlement."
            if status_code == 503
            else "Payment Required. Active LeadDeeds subscription or pilot required for MCP database access."
        ),
        "billing_status": ent.get("status") or "PAUSED",
        "reason": ent.get("reason") or "account_paused",
        "reactivate_url": "https://www.leaddeeds.com/dashboard/account#billing",
    }
    return payload, status_code
