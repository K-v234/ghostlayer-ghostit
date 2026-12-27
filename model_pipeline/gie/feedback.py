"""GIE-08: incident memory and controlled retraining triggers.

Verdicts come from reviewed incidents (db table incident_verdicts, or any list of dicts shaped like it). Only reviewed verdicts become labels:
  true_positive -> malicious, false_positive and benign_admin_activity -> benign (provenance analyst_reviewed, reviewer + evidence required)
  uncertain / needs_more_evidence / duplicate / unknown -> NOT used (kept out of every training set)
A candidate dataset is built per tenant (never mixed across tenants), de-duplicated, capped per host and per verdict source (poisoning guard), and a source
whose verdicts disagree with a majority of independent reviewers or flip too often is quarantined. Nothing here trains, signs or activates: a trigger only says
"build a candidate", and the lifecycle (lifecycle.py) decides everything after that."""
from __future__ import annotations

import hashlib
import time

LABEL_OF = {"true_positive": "malicious", "false_positive": "benign", "benign_admin_activity": "benign"}
IGNORED = ("uncertain", "needs_more_evidence", "duplicate", "unknown")
VERDICTS = tuple(LABEL_OF) + IGNORED


class FeedbackError(ValueError):
    pass


BENIGN_KINDS = ("false_positive", "benign_admin_activity")


def reviewed_labels(verdicts, tenant_id, *, max_per_host=200, max_per_reviewer_share=0.6, min_reviewers=2, require_benign_confirmation=True):
    """verdicts: dicts {incident_id, tenant_id, host, verdict, verdict_by, verdict_at, evidence, window_keys?}. Returns (accepted, report)."""
    if not tenant_id:
        raise FeedbackError("tenant_id is required")
    rep = {"seen": 0, "other_tenant": 0, "ignored": 0, "no_reviewer_or_evidence": 0, "duplicate": 0, "host_capped": 0, "quarantined_reviewers": [], "unconfirmed_benign": 0, "accepted": 0}
    seen, per_host, out = set(), {}, []
    cand = []
    for v in verdicts:
        rep["seen"] += 1
        if v.get("tenant_id") != tenant_id:
            rep["other_tenant"] += 1; continue                                      # tenant isolation: another tenant's verdict never enters
        vd = v.get("verdict")
        if vd not in VERDICTS:
            raise FeedbackError("unknown verdict %r" % (vd,))
        if vd in IGNORED:
            rep["ignored"] += 1; continue
        if not v.get("verdict_by") or not v.get("evidence"):
            rep["no_reviewer_or_evidence"] += 1; continue                           # an unreviewed or unexplained verdict is not a label
        cand.append(v)
    # quarantine: one reviewer supplying too large a share of all labels, or contradicting itself on the same incident, cannot steer the set alone
    by_rev = {}
    for v in cand:
        by_rev.setdefault(v["verdict_by"], []).append(v)
    quarantined = set()
    if len(cand) >= 10:
        if len(by_rev) < min_reviewers:
            quarantined = set(by_rev)                                               # a single reviewer is not enough to train on
        else:
            for r, vs in by_rev.items():
                if len(vs) / len(cand) > max_per_reviewer_share:
                    quarantined.add(r)
    seen_incident = {}
    for v in cand:
        k = v["incident_id"]
        if k in seen_incident and seen_incident[k] != v["verdict"]:
            quarantined.add(v["verdict_by"])
        seen_incident[k] = v["verdict"]
    rep["quarantined_reviewers"] = sorted(quarantined)
    for v in sorted(cand, key=lambda x: (x.get("verdict_at") or "", x["incident_id"])):
        if v["verdict_by"] in quarantined:
            continue
        if require_benign_confirmation and v["verdict"] in BENIGN_KINDS and not [x for x in (v.get("confirmed_by") or []) if x and x != v["verdict_by"]]:
            rep["unconfirmed_benign"] += 1; continue                                 # turning an alert into "benign" needs a SECOND person (reviewer_drill.py)
        key = (v["incident_id"], v["verdict"])
        if key in seen:
            rep["duplicate"] += 1; continue
        seen.add(key)
        h = v.get("host", "")
        if per_host.get(h, 0) >= max_per_host:
            rep["host_capped"] += 1; continue
        per_host[h] = per_host.get(h, 0) + 1
        out.append(dict(v, label=LABEL_OF[v["verdict"]]))
    rep["accepted"] = len(out)
    return out, rep


def to_dataset_rows(accepted, records_by_incident, dataset_mod):
    """records_by_incident: incident_id -> list of FeatureRecord captured for that incident. An incident with no stored windows contributes nothing:
    we never invent feature values for a verdict."""
    rows = []
    for v in accepted:
        for rec in records_by_incident.get(v["incident_id"], []):
            if rec.tenant_id and rec.tenant_id != v["tenant_id"]:
                continue
            prov = {"kind": "analyst_reviewed", "reviewer": v["verdict_by"], "evidence": v["evidence"], "ts": v.get("verdict_at") or "", "confidence": 1.0}
            rows.append(dataset_mod.parse_row(dict(rec.to_json(), label=v["label"], label_provenance=prov, host_id=v.get("host", ""),
                                                   scenario_id="incident:" + v["incident_id"], family=v.get("technique_id") or "incident", technique=v.get("technique_id", ""))))
    return rows


def retrain_trigger(state, now=None, *, schedule_days=None, min_new_reviewed=None, drift_flag=False, last_candidate_at=None, min_gap_days=None):
    """Decides only whether to BUILD A CANDIDATE. All numbers come from the owner's policy: a missing one means no trigger (blocked), never a default."""
    now = now or time.time()
    why = []
    if min_gap_days is None:
        return {"build_candidate": False, "blocked": True, "reasons": ["retrain policy has no min_gap_days"]}
    if last_candidate_at is not None and now - last_candidate_at < min_gap_days * 86400:
        return {"build_candidate": False, "blocked": False, "reasons": ["inside the minimum gap since the last candidate"]}
    if schedule_days is not None and (last_candidate_at is None or now - last_candidate_at >= schedule_days * 86400):
        why.append("scheduled")
    if min_new_reviewed is not None and state.get("new_reviewed_labels", 0) >= min_new_reviewed:
        why.append("enough new reviewed labels")
    if drift_flag:
        why.append("drift flagged")
    return {"build_candidate": bool(why), "blocked": False, "reasons": why or ["no trigger"], "authority": "candidate only; lifecycle approval is separate"}
