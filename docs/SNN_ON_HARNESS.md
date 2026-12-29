# SNN on the common harness (directive layer 3)

Status: BUILT, offline. Not run on real captures yet.

`python3 -m model_pipeline.gie.snn_eval --host HOST --base-events E --base-capture C --eval-events E2 --eval-capture C2 [--platform windows] [--budgets 5,25]`

The spiking-reservoir model is fitted on the same baseline fit half and calibrated on the same calibration half as host and flow in `family_eval`, scored on the same 15 s windows, and its threshold is set for the same alert budgets (a test checks the threshold equals the one computed from benign calibration scores only). The report shows, per budget, runs detected, missed scenarios and benign incidents per day for host, flow and SNN side by side. Nothing is saved: no model file, no live change.

Limits (also printed): one machine; the SNN reads the v5 feature vector, not the raw type counts the shadow scorer uses; fixed seed; no interval; false alarms per day extrapolated from benign eval windows. The earlier SNN claim (AUROC 0.960 versus 0.988 for Mahalanobis) was offline and preliminary; this is the like-for-like comparison, and a negative result is a result.

Lab step (after the dev capture): run it with the 8 h baseline as `--base-*` and the dev capture as `--eval-*`, `--platform windows`, and record the table in the tracker whatever it shows. It is not wired into `win_eval` yet.
