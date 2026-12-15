"""Small input guards for API routes that take free-form JSON."""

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
