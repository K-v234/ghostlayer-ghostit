"""Small input guards for API routes that take free-form JSON."""

import logging
import re

MAX_WEBHOOK_BYTES = 256 * 1024
MAX_ALERTS = 200


def to_int(v, default=0, lo=0, hi=10**9):
    """Integer from untrusted input; anything unusable gives the default, the result is clamped to [lo, hi]."""
    try:
        n = int(v)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(lo, min(hi, n))


def str_list(v, limit=64):
    """Only the string items of a list (empty for anything that is not a list)."""
    if not isinstance(v, list):
        return []
    return [x for x in v if isinstance(x, str)][:limit]


def dict_list(v, limit):
    """Only the object items of a list (empty for anything that is not a list), at most `limit`."""
    if not isinstance(v, list):
        return []
    return [x for x in v if isinstance(x, dict)][:limit]


_SQL_ID = re.compile(r"[A-Za-z0-9._:@-]{1,128}")


def sql_literal(v):
    """A quoted ClickHouse string for a plain identifier; anything else is refused (None), never escaped."""
    if not isinstance(v, str) or not _SQL_ID.fullmatch(v):
        return None
    return "'" + v + "'"


def tenant_alert_filter(tenant, machine_ids, cap=500):
    """SQL fragment limiting alerts to one tenant: its own customer_id, or (no customer_id) one of its enrolled endpoints."""
    t = sql_literal(tenant)
    if t is None:
        return None
    all_ids = sorted(machine_ids)
    ids = [q for q in (sql_literal(m) for m in all_ids[:cap]) if q]
    if len(all_ids) > cap or len(ids) < len(all_ids[:cap]):
        logging.getLogger("safe_input").warning("tenant_alert_filter: %d endpoint ids, %d usable (cap %d); untagged alerts of the rest are not shown",
                                                len(all_ids), len(ids), cap)
    if ids:
        return " AND (customer_id = %s OR (customer_id = '' AND machine_id IN (%s)))" % (t, ", ".join(ids))
    return " AND customer_id = %s" % t
