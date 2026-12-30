# Detection research programme: PR 1 (window-feature cache, runner, E0)

Offline and read-only. No live detector, threshold, model, Windows agent, SNN or GCRF change. Dev-split lab captures only; the one-time test capture is never read
(`research_cache.build` refuses any capture that declares a test-split scenario, before opening the events file).

## Files
- `model_pipeline/gie/research_cache.py`: builds one cache file per capture (JSON lines). One header (schema `ghost.wincache.v1`, source file sizes and sha256, code sha256
  of the feature modules, git sha, feature names) and one line per labelled 15 s window with the exact v1 17-feature vector per entity (the live extractor, loaded unchanged)
  and the v5 vectors family_eval uses. Sources are never modified; an existing output is never overwritten.
- `model_pipeline/gie/research_eval.py`: candidate protocol, one shared evaluation (same baseline split, budgets, incidents as family_eval) and E0.
- E0 = the shipped `data/models/isolation_forest.onnx` scored through the real `inference/runtime.py`, alone (not the 0.7/0.3 live blend), with a hash-only check
  against its signed manifest. The signature is not cryptographically verified by this tool, and the report says so.

## Run
    python3 -m model_pipeline.gie.research_cache --role baseline --host win-test-01 --platform windows --events ~/ghostlab_day/events.jsonl --capture ~/ghostlab_day/capture.jsonl --out ~/ghostlab_cache/day.cache.jsonl
    python3 -m model_pipeline.gie.research_cache --role eval --host win-test-01 --platform windows --events ~/ghostlab_dev/events.jsonl --capture ~/ghostlab_dev/capture.jsonl --out ~/ghostlab_cache/dev.cache.jsonl
    python3 -m model_pipeline.gie.research_eval e0 --base-cache ~/ghostlab_cache/day.cache.jsonl --eval-cache ~/ghostlab_cache/dev.cache.jsonl --json ~/ghostlab_cache/e0.json

Platforms are never pooled: a Linux pair is run separately.

## PR 2 (budget-table warnings) and PR 3 (E1, E2, E0b)
- `research_eval.py` now prints tie counts and warns when budgets share one threshold; adds run-level bootstrap intervals for AUROC and PR-AUC and an optional fixed-threshold row.
  No score, threshold rule or earlier E0 number changes (same score digest).
- `candidates.py`: E1 (Mahalanobis, robust covariance, EWMA-Mahalanobis on v5), E2 (Isolation Forest trained on this machine's fit windows, v5 and v1, five seeds),
  E0b (the live blend replayed with the real EntityBaseline: EWMA 60 % + population 40 %, learn only below 0.65, 0.7/0.3 with the shipped forest). Every constant is fixed in the
  module header before the first run. Nothing is saved or deployed; the live baseline class is loaded without importing the live engine, and its disk save/load are switched off.

    python3 -m model_pipeline.gie.candidates e1  --base-cache day.cache.jsonl --eval-cache dev.cache.jsonl --json e1.json
    python3 -m model_pipeline.gie.candidates e2  ...
    python3 -m model_pipeline.gie.candidates e0b ...

Not replayed in E0b: CADE drift, invariants, the other checkers, and the runtime-trained pickle the live engine loads (the shipped ONNX file is used instead).

## PR 4 (E3: SNN temporal-memory controls and seed sweep)
`snn_controls.py` runs the unchanged reservoir (snn/model.py) on the cached windows: ten fixed seeds (7, 11, 13, 17, 19, 23, 29, 31, 37, 41), variants snn / zero_rec /
reset_each / shuffled, and plain and EWMA Mahalanobis on the same preprocessed input. The temporal-memory rule and the "beats the strongest baseline" rule are written in
the module header before any run; promotion is never reported as possible from one machine.

    python3 -m model_pipeline.gie.snn_controls --base-cache day.cache.jsonl --eval-cache dev.cache.jsonl --json e3.json

## PR 6 (experiment C: event-level beacon detection)
`beacon_sequences.py` builds an episode cache from the raw events (one episode = one program and destination inside one declared period, connection times from the agent
clock, runner process tree used only to say afterwards which episodes are the attack) and compares, on identical episodes, baseline split and prefix lengths (4, 6, 8, 12, 16
connections): novel pair, gap Mahalanobis, cv and band-share periodicity statistics, EWMA gap Mahalanobis, and the E3 reservoir with its controls (ten seeds). The rule for
"temporal information shown" is written in the module header before any run. Same Tree, labels and test-split refusal as the window caches; the build never overwrites.

    python3 -m model_pipeline.gie.beacon_sequences build --role baseline --host H --events E --capture C --platform P --out base.flowseq.jsonl
    python3 -m model_pipeline.gie.beacon_sequences build --role eval --host H --events E --capture C --platform P --out eval.flowseq.jsonl
    python3 -m model_pipeline.gie.beacon_sequences run --base base.flowseq.jsonl --eval eval.flowseq.jsonl --json c.json
## PR 5 (E7/E8: failure analysis)
`failure_analysis.py` explains why each attack behaviour is missed, per behaviour, from the caches only (no new capture, no live code). Fixed rules, written in the module
header before any run, assign the primary cause in this order: TELEMETRY (signature features dark), REPRESENTATION (best held-out single feature under 0.70 and a supervised
ceiling under 0.75), BASELINE (separable from all benign but not from its look-alikes, or 25 % or more of the look-alike windows beyond the baseline's 99th percentile),
MODEL (ceiling at least 0.75 but 0.15 above the unsupervised scorer), else UNRESOLVED. The best feature is picked on one half of the runs and judged on the other; the
supervised ceiling is leave-one-run-out and is a diagnostic only. Labels describe windows afterwards and never feed a candidate's score. The beacon table lists timer
candidates (at least 8 connections in 600 s) and how many are new compared with the baseline.

    python3 -m model_pipeline.gie.failure_analysis --base-cache day.cache.jsonl --eval-cache dev.cache.jsonl --json fa.json

## M4.0 live-layer replay (read-only)

`model_pipeline/gie/live_replay.py` replays the real live classes (rules R001-R018 incl. sequence rules, C14 chain and command-line patterns, anchors and the per-entity `BehavioralAIEngine` with its real baseline and self-training forest) over existing lab captures. It imports the live code unchanged, writes nothing outside a temporary directory (baseline dir, model path and model key are redirected), uses an event-time clock, refuses any capture that declares a test-split scenario, and lists what is NOT replayed and the replay limits in every report. Platforms are run separately. Run: `python3 -m model_pipeline.gie.live_replay --host H --platform P --base-events .. --base-capture .. --eval-events .. --eval-capture .. --json OUT --text OUT`.

### M4.0a: score recording and omitted-detector replay

`model_pipeline/gie/live_replay_a.py` extends the M4.0 replay without changing it: it records, per scored window, the entity, population, forest and final scores, feature warm-up and forest readiness (observation only; the M4.0 digest is reproduced as `m40_digest` and a test compares every window score with and without the recorder), and replays the live detectors M4.0 left out (MITRE T1027/T1070/T1059/T1055/T1547/T1003/T1490/T1110/T1105, C9, C20, C21, C15 event and EMA, DoH, DNS) unchanged. Detectors whose telemetry is absent from the export are reported NO TELEMETRY / UNSCORABLE, and ones that cannot run offline without changing live code (C15 entropy monitor) are reported BLOCKED. Only hits inside the runner's process tree count as attack detections; the rest are listed as coincidental background.
