"""WI-GC-07: dry-run preview and operator explanation of one recorded recovery. Read-only: it reads rows (the recovery, its capsule) and the
action registry and writes nothing, sends nothing, probes nothing, so it is safe at any time and in any mode.
It answers what an operator needs before approving or after a simulation: the evidence, the impact, the risk envelope, what each action would
do and whether it is really executable, how it would be undone, and how success would be proven.
Everything comes from what was recorded when the recovery ran; what is missing is listed under `gaps`, never filled in."""
from . import store
from .registry import REGISTRY


class PreviewError(Exception):
    pass


def _capsule(c, capsule_id, version):
    return c.execute("SELECT manifest FROM gcrf_capsules WHERE capsule_id = %s AND version = %s", (capsule_id, version)).fetchone()


def preview(c, recovery_id):
    r = c.execute("SELECT * FROM gcrf_recoveries WHERE recovery_id = %s", (recovery_id,)).fetchone()
    if r is None:
        raise PreviewError("no such recovery")
    fp = r["fingerprint"] or {}
    obs, dg, imp = fp.get("observation") or {}, fp.get("diagnosis") or {}, fp.get("impact") or {}
    gaps = []
    out = {"recovery_id": str(r["recovery_id"]), "tenant": r["tenant_id"], "resource": r["resource"], "state": r["state"],
           "simulated": bool(r["simulated"]), "reason": r["reason"] or "",
           "evidence": {"observation": obs, "diagnosis": dg},
           "impact": imp, "owner": imp.get("owner") or "", "actions": [], "verification": [], "gaps": gaps}
    if not obs:
        gaps.append("no observation was recorded")
    if not imp.get("owner"):
        gaps.append("no owner on record for this resource (operator criticality catalog)")
    if imp.get("unknown_dependencies"):
        gaps.append("dependencies are not known: a human must decide")
    if not r["capsule_id"]:
        out["plan"] = "no repair plan: no signed capsule was selected" if r["state"] != "isolated" else "isolation only"
        return out
    cap = _capsule(c, r["capsule_id"], r["capsule_version"])
    if cap is None:
        gaps.append("capsule %s %s is no longer in the store" % (r["capsule_id"], r["capsule_version"]))
        return out
    m = cap["manifest"]
    comp = m.get("scope", {}).get("component", "")
    out["capsule"] = {"id": m["capsule_id"], "version": m["version"], "signer": m.get("signer"), "approval_tier": m.get("approval_tier")}
    out["risk_envelope"] = m.get("risk_envelope", {})
    out["recovery_budget"] = m.get("recovery_budget", {})
    for a in m.get("actions", []):
        spec = REGISTRY.spec(comp, a["type"])
        out["actions"].append({"type": a["type"], "timeout_seconds": a.get("timeout_seconds"), "idempotent": a.get("idempotent"),
                               "executable": spec is not None,
                               "rollback": spec.rollback if spec else "", "needs_preconditions": sorted(spec.required_preconditions) if spec else []})
        if spec is None:
            gaps.append("action %s has no registered executor: it cannot run" % a["type"])
    out["verification"] = list(m.get("verification", []))
    out["rollback"] = m.get("rollback", "")
    out["min_independent_witnesses"] = m.get("min_independent_witnesses")
    needs = []
    for s in r["stages"] or []:
        if s.get("name") == "counterfactual_impact":
            needs = (s.get("detail") or {}).get("approval_needed", [])
    out["approval_needed"] = needs
    return out


def render(p):
    t = ["Recovery %s on %s (%s%s)" % (p["recovery_id"], p["resource"], p["state"], ", simulation" if p["simulated"] else "")]
    if p["reason"]:
        t.append("Why it is in this state: " + p["reason"])
    d = p["evidence"]["diagnosis"]
    if d:
        t.append("Evidence: classified %s (confidence %s); signals: %s." % (d.get("classification"), d.get("confidence"), ", ".join(d.get("signals") or []) or "none"))
    i = p["impact"]
    if i:
        t.append("Impact: criticality %s/100, reaches %s resource(s), owner %s." % (i.get("criticality_score"), i.get("blast_radius_count"), p["owner"] or "NOT SET"))
    if p.get("capsule"):
        t.append("Signed capsule %s %s (signer %s)." % (p["capsule"]["id"], p["capsule"]["version"], p["capsule"]["signer"]))
        env = p.get("risk_envelope") or {}
        t.append("Risk envelope: up to %s resource(s), autonomy tier %s." % (env.get("max_blast_radius"), env.get("autonomy_tier")))
        for a in p["actions"]:
            t.append("  Action %s (timeout %ss): %s. Undo: %s" % (a["type"], a["timeout_seconds"], "can run" if a["executable"] else "CANNOT RUN (no executor)", a["rollback"] or "n/a"))
        t.append("Success is proven by: %s (needs %s independent witnesses)." % (", ".join(p["verification"]), p["min_independent_witnesses"]))
        t.append("If the repair fails: " + (p["rollback"] or "not stated"))
    elif p.get("plan"):
        t.append(p["plan"])
    if p.get("approval_needed"):
        t.append("A human must approve because: " + "; ".join(p["approval_needed"]) + ".")
    if p["gaps"]:
        t += ["Not known / not available:"] + ["  - " + g for g in p["gaps"]]
    return "\n".join(t)
