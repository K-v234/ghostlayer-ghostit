"""Short-lived cache for the dashboard's ClickHouse reads: one retry on failure, then a recent value instead of an error."""
import time

STALE_OK_S = 120.0


def cached(cache, lock, key, ttl, fn, retry_delay=0.3, now=time.monotonic, sleep=time.sleep):
    t = now()
    with lock:
        hit = cache.get(key)
        if hit and t - hit[0] < ttl:
            return hit[1]
    try:
        value = fn()
    except Exception:
        sleep(retry_delay)
        try:
            value = fn()
        except Exception:
            if hit and t - hit[0] < STALE_OK_S:
                return hit[1]
            raise
    with lock:
        if len(cache) > 128:
            cache.clear()
        cache[key] = (t, value)
    return value
