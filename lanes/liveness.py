"""WI-PL-04: a heartbeat file a container healthcheck can read. beat() is called from every lane's main loop; the file's age tells
whether the loop is still turning (a lane stuck inside a call stops beating and the container turns unhealthy).
Healthcheck:  python3 /app/lanes/liveness.py check   (exit 0 when the last beat is younger than GHOST_ALIVE_MAX_AGE seconds, default 120)."""
import os, sys, time

PATH = os.environ.get("GHOST_ALIVE_FILE", "/tmp/ghost_lane.alive")
_last = 0.0


def beat(now=None):
    """Touch the heartbeat file, at most once per second. Never raises: liveness must not be able to stop a lane."""
    global _last
    t = time.monotonic() if now is None else now
    if t - _last < 1.0:
        return
    _last = t
    try:
        with open(PATH, "w") as fh:
            fh.write(str(time.time()))
    except OSError:
        pass


def age(path=None):
    try:
        return time.time() - os.path.getmtime(path or PATH)
    except OSError:
        return float("inf")


def check(max_age=None, path=None):
    return age(path) <= float(max_age or os.environ.get("GHOST_ALIVE_MAX_AGE", "120"))


if __name__ == "__main__":
    sys.exit(0 if (len(sys.argv) > 1 and sys.argv[1] == "check" and check()) else 1)
