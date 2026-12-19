"""Size-based rotation for the Grafana webhook alert log (one JSON line per alert).
A line is appended; if it would push the file over MAX_BYTES the file is first renamed to <path>.1 (older ones shift up to <path>.KEEP,
the oldest is dropped). A failed rotation never loses the new line: the file simply keeps growing until the next attempt works."""
import os
import threading

_LOCK = threading.Lock()
MAX_BYTES = int(os.environ.get("GHOST_ALERT_LOG_MAX_BYTES", str(5 * 1024 * 1024)))
KEEP = int(os.environ.get("GHOST_ALERT_LOG_KEEP", "5"))


def _rotate(path, keep):
    for i in range(keep - 1, 0, -1):
        src = "%s.%d" % (path, i)
        if os.path.exists(src):
            os.replace(src, "%s.%d" % (path, i + 1))
    os.replace(path, path + ".1")


def append(path, line, max_bytes=None, keep=None):
    limit = MAX_BYTES if max_bytes is None else max_bytes
    kept = max(1, KEEP if keep is None else keep)
    data = line if line.endswith("\n") else line + "\n"
    with _LOCK:
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        if limit > 0 and size > 0 and size + len(data.encode("utf-8")) > limit:
            try:
                _rotate(path, kept)
            except OSError:
                pass
        with open(path, "a") as f:
            f.write(data)
