# Ghost IT detection acceptance criteria

Status: DRAFT. Thresholds marked (provisional) were proposed and not yet finally approved by the owner (D-C).

## 1. Universal rules
A detector change is accepted only with: a named baseline it beat; results per platform; a recorded negative result if it did not; no regression on frozen rules; independent validation. Zero alerts is never evidence of quality. Visibility is not detection. Do not suppress alerts because a workload resembles a benign one. Test independence of signals before combining; never combine weak detectors to raise coverage.

## 2. Measurable criteria
| Criterion | Threshold | Status |
|---|---|---|
| False incidents (page-grade) | at most 0.2 per endpoint-day | (provisional) |
| Review queue | at most 2 per endpoint-day | (provisional) |
| Per-rule false incidents | reported separately, no pooling | required |
| Promotion of a model | AUROC at least +0.03 over strongest baseline, recall equal or better at the agreed FP budget, no unacceptable regression | fixed rule |
| Independent validation | unseen variants on at least three machines, including Windows | fixed rule |
| Windows parity | only after test on an independent Windows machine; one physical machine running both OSes is not independent | fixed rule |
| Evidence modes | report both `http` and `topic` modes as bounding configurations | fixed rule |
| SNN | shadow-only, no promotion without meeting the promotion rule | fixed rule |

## 3. Priority detections (measure before changing)
R014 false positives; T1547 persistence; shadow-copy deletion; Windows LOLBin; beaconing; bulk file changes; auth abuse; privilege misuse. Each needs: root cause of current failure, a baseline, a benign-volume query with a stated window, and an attack set the author did not tune on.

## 4. Verdict states
PASS only when every criterion is measured and met. FAIL when measured and not met. BLOCKED when an owner resource is missing (name it). UNKNOWN blocks a GO; the shadow GO/NO-GO defaults to NO-GO.

## 5. Current standing
M4.1c and M4.1d: FAIL against the pre-registered gate (negative results preserved). M4.1e.2: tool built, replay pending. No detector is accepted.
