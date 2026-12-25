"""WI-GC-05: global, per-tenant and per-resource kill switches. A switch forces observation only (simulation): GCRF still observes,
diagnoses and records what it would have done, and sends nothing.

Switches are files in GCRF_KILL_DIR (default /run/gcrf/kill):
    all                 every tenant, every resource
    tenant.<tenant_id>  one tenant
    resource.<name>     one resource, name as in the engine ('endpoint:T/E' with / and : replaced by _)
Creating a file turns the switch ON immediately (no restart); deleting it turns it off. Contents are ignored.
Fail closed: if the directory exists but cannot be read, or a switch cannot be checked, the answer is "blocked".
A directory that does not exist is the normal state (nothing killed). The autonomy kill switch (gcrf/autonomy.py) is separate and unchanged."""
import errno, os, re


def _dir():
    return os.environ.get("GCRF_KILL_DIR", "/run/gcrf/kill")


def _safe(s):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", str(s))[:100]


def blocked(tenant, resource):
    """(True, reason) when real actions must not run for this tenant/resource; (False, "") otherwise. Never raises."""
    try:
        d = _dir()
        try:
            names = set(os.listdir(d))
        except FileNotFoundError:
            return False, ""
        except NotADirectoryError:
            return True, "kill switch path %s is not a directory: refusing to act" % d
        for n, why in (("all", "global kill switch is on"),
                       ("tenant." + _safe(tenant), "kill switch is on for tenant %s" % tenant),
                       ("resource." + _safe(resource), "kill switch is on for %s" % resource)):
            if n in names:
                return True, why
        return False, ""
    except OSError as e:
        return True, "kill switch directory unreadable (%s): refusing to act" % (errno.errorcode.get(e.errno, e.errno))
    except Exception as e:           # noqa: BLE001 - anything unexpected must refuse, never act
        return True, "kill switch check failed (%s): refusing to act" % type(e).__name__
