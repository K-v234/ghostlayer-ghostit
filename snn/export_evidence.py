"""python3 snn/export_evidence.py REPORT.json OUT.json
Compact, honest summary of the SNN shadow evaluation for the Neuromorphic workspace. Every number of the evaluation is copied from the
report, never retyped; the text blocks state their source. Standalone (no package imports)."""
import json
import sys

NAMES = {"snn": "Spiking reservoir (SNN)", "rate_zscore": "Event-rate z-score", "mahalanobis": "Mahalanobis distance",
         "ewma_mahalanobis": "EWMA Mahalanobis"}
RULE = ("Set before the run: promote the SNN only if it beats the best baseline by at least 0.03 AUROC on both comparisons, "
        "with no worse false-positive rate.")
CAVEATS = [
    "Few runs, one machine: the result says 'no evidence of benefit', not 'the SNN is worse in general'.",
    "Labels come from our own synthetic workloads (ransomware, reconnaissance, scanning) and benign controls (cpu, find, network, tar).",
    "At the calibrated threshold (99.5th percentile of normal behaviour) no method detected the ransomware or reconnaissance runs.",
    "Features are host-wide counts per 10 seconds, not per process; the model learned the benign behaviour of one machine (23-25 Nov 2026).",
]
OTHER_MODELS = {
    "source": "labelled replay of 4 Dec 2026 (14 runs: 6 adversarial, 8 benign controls)",
    "rows": [
        {"name": "Isolation Forest (live, trained online)", "auroc_vs_benign_controls": 0.408, "auroc_vs_ordinary": 0.483, "runs_detected": 0},
        {"name": "Isolation Forest v2 (signed, trained offline)", "auroc_vs_benign_controls": 0.416, "auroc_vs_ordinary": 0.522, "runs_detected": 0},
    ],
    "note": "0.5 is chance: neither Isolation Forest separates these workloads. Live scoring still uses the first one.",
}
WHAT_DETECTS = {
    "source": "same labelled runs, 4 Dec 2026",
    "items": [
        "Scan runs: the deception layer raised 15 and 20 canary-hit alerts (of 17 and 23 alerts in those runs).",
        "Ransomware runs: the event-based ransomware lane raised exactly one C15_EVT_RANSOMWARE alert per run; the benign controls raised none.",
    ],
}


def build(r):
    per = r["methods"]["snn"]["per_run"]
    methods = []
    for key, name in NAMES.items():
        m = r["methods"][key]
        methods.append({"key": key, "name": name, "auroc_vs_benign_controls": round(m["auroc_vs_benign_controls"], 3),
                        "auroc_vs_ordinary": round(m["auroc_vs_ordinary"], 3), "fpr_benign_controls": m["fpr_benign_controls"],
                        "fpr_ordinary": m["fpr_ordinary"], "runs_detected": m["adversarial_runs_detected"],
                        "ms_per_bucket": round(m["ms_per_bucket"], 4)})
    art = r["model_artifact"]
    return {
        "source": "SNN shadow evaluation of 26 Nov 2026 (held out from 26 Nov 00:00 UTC)",
        "model": {"version": art["version"], "sha256": art["sha256"], "reservoir_neurons": art["n"], "input_features": art["n_in"],
                  "promoted": bool(r["decision"]["promote"])},
        "dataset": {k: r[k] for k in ("train_buckets", "fit_buckets", "calibration_buckets", "heldout_buckets", "adversarial_buckets",
                                      "benign_control_buckets", "ordinary_buckets")},
        "runs": {"adversarial": sum(1 for k in per if k.startswith("adv_")), "benign_controls": sum(1 for k in per if k.startswith("ben_"))},
        "methods": methods,
        "cost": {"ms_per_bucket": round(r["methods"]["snn"]["ms_per_bucket"], 4), "peak_rss_mb": round(r["peak_rss_mb"], 1),
                 "firing_rate": round(r["methods"]["snn"]["firing_rate"], 3)},
        "decision": {"promote": bool(r["decision"]["promote"]), "rule": RULE, "reasons": list(r["decision"]["reasons"])},
        "caveats": CAVEATS, "other_models": OTHER_MODELS, "what_detects": WHAT_DETECTS,
    }


if __name__ == "__main__":
    with open(sys.argv[1]) as f:
        rep = json.load(f)
    with open(sys.argv[2], "w") as f:
        json.dump(build(rep), f, indent=1, sort_keys=True)
        f.write("\n")
    print("wrote", sys.argv[2])
