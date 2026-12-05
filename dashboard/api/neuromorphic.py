"""Neuromorphic Intelligence read API (blueprint 04 workspace). It shows the MEASURED evidence for the SNN and the decision taken
(not promoted), nothing more: the SNN runs only in shadow evaluation, is not wired into any service and raises no alerts. The
evidence file is generated from the evaluation report by snn/export_evidence.py. Nothing here writes."""
import json
import os

EVIDENCE_PATH = os.environ.get("SNN_EVIDENCE_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "neuromorphic_evidence.json"))
RUNTIME = {"wired": False, "raises_alerts": False,
           "note": "The SNN runs only in shadow evaluation: it is not wired into any service and raises no alerts."}


def load_evidence(path=None):
    """The evidence as a dict, or None when it cannot be read."""
    try:
        with open(path or EVIDENCE_PATH) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def overview(evidence):
    """Pure function: what the workspace shows."""
    if not isinstance(evidence, dict):
        return {"available": False, "note": "the evaluation evidence cannot be read right now", "runtime": dict(RUNTIME)}
    return dict(evidence, available=True, runtime=dict(RUNTIME))


def register(r, verify_session):
    from fastapi import Depends
    import authz

    @r.get("/neuromorphic/overview")
    def neuromorphic_overview(s=Depends(verify_session)):
        authz.require_tenant(s, "neuromorphic:read")
        return overview(load_evidence())
