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
