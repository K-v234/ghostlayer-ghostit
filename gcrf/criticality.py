"""WI-GC-06: operator-configured criticality and ownership. Nothing here is guessed from a process name or a hostname.

Catalog file (GCRF_CRITICALITY_FILE, default /etc/ghostit/gcrf-criticality.json), one entry per resource key as the engine names it
('endpoint:<tenant>/<endpoint>', 'consumer:<group>:<topic>'):
  {"endpoint:acme/pc-7": {"owner": "it-ops@acme.example", "criticality_score": 30, "blast_radius": 1, "dependencies_known": true}}
A resource is KNOWN only when the entry has a non-empty owner, an integer criticality_score 0-100, an integer blast_radius >= 1 and
dependencies_known is true. Anything else - no file, unreadable file, bad JSON, no entry, missing field - is UNKNOWN: criticality 100 and
unknown_dependencies true, which makes the engine require a human for the repair (it never repairs on its own with unknown dependencies).
Reads a file only; never raises."""
import json, os


def _path():
    return os.environ.get("GCRF_CRITICALITY_FILE", "/etc/ghostit/gcrf-criticality.json")


def _unknown(why):
    return {"criticality_score": 100, "blast_radius_count": 1, "unknown_dependencies": True, "owner": "", "catalog": why}


def lookup(resource):
    try:
        with open(_path()) as f:
            cat = json.load(f)
    except FileNotFoundError:
        return _unknown("no catalog file")
    except Exception as e:      # noqa: BLE001 - unreadable or malformed means unknown, never a guess
        return _unknown("catalog unreadable: %s" % type(e).__name__)
    e = cat.get(resource) if isinstance(cat, dict) else None
    if not isinstance(e, dict):
        return _unknown("resource not in catalog")
    score, blast, owner = e.get("criticality_score"), e.get("blast_radius"), e.get("owner")
    ok = (isinstance(owner, str) and owner.strip() and isinstance(score, int) and not isinstance(score, bool) and 0 <= score <= 100
          and isinstance(blast, int) and not isinstance(blast, bool) and blast >= 1 and e.get("dependencies_known") is True)
    if not ok:
        return _unknown("catalog entry incomplete")
    return {"criticality_score": score, "blast_radius_count": blast, "unknown_dependencies": False, "owner": owner.strip(), "catalog": "operator"}
