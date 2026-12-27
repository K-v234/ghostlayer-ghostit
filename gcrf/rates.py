"""WI-DE-03: every rate shown to a person carries its counts and an interval; with no cases there is no percentage.
Wilson score interval, 95%. Use `fmt(k, n)` for any 'x of y' statistic (verdict agreement, label coverage, false-positive share).
A rate over few cases is wide on purpose: 4 of 5 is 80% with a 95% interval of 38-96%, and the text says so."""
import math

Z95 = 1.959963984540054


def wilson(k, n, z=Z95):
    """(low, high) as fractions, or None when n == 0."""
    if n <= 0:
        return None
    if k < 0 or k > n:
        raise ValueError("k must be between 0 and n")
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, centre - half), min(1.0, centre + half)


def rate(k, n):
    iv = wilson(k, n)
    return {"k": k, "n": n, "rate": (k / n) if n else None, "low": iv[0] if iv else None, "high": iv[1] if iv else None}


def fmt(k, n, what="cases"):
    """'3 of 40 cases (8%, 95% interval 3-20%)'; 'no cases yet' when n is 0. Never a bare percentage."""
    if n <= 0:
        return "no %s yet" % what
    r = rate(k, n)
    d = "%.1f" if 100 * r["high"] < 10 else "%.0f"          # a small share must not print as "0-0%"
    return ("%d of %d %s (" + d + "%%, 95%% interval " + d + "-" + d + "%%)") % (k, n, what, 100 * r["rate"], 100 * r["low"], 100 * r["high"])
