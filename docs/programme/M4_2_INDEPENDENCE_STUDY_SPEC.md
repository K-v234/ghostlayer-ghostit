# M4.2 independence and combination study: specification and offline experiment design

Status: SPECIFICATION ONLY. No code, no PR, no replay. Design approved in principle 1 Jan 2027 with decisions D-1 to D-5 recorded in section 13; implementation not yet authorised (D-3 closed; a separate start instruction is needed).
Evidence base: main `4c5b209`; M4.3 Capture5 replay (PR #286 at `c2a8f89`, run 1 Jan 2027); research results recorded in the project tracker (E0, E0b, E1, E2, E3, Phase 3, M4.1d). Labels: CODE-DERIVED, MEASURED, UNVERIFIED, PROPOSED.
Scope: Windows and Linux are analysed separately and never pooled. Offline only, on existing caches. No new capture, no attack simulation, no live change.
What this is not: a detection improvement, a promotion, a fusion rollout, or a claim that any scorer works. An answer of "no independent pair" or "no eligible pair" is an acceptable and expected-possible result and is recorded as a finding.

## 1. Question and motivation
Programme principle 18: never combine weak detectors simply to increase apparent coverage. Before any corroboration rule exists we must know, per platform, (a) which scorers carry real signal on their own, (b) whether any two of them are statistically independent or just the same signal twice, and (c) whether combining an independent, individually useful pair adds measurable value over the strongest single scorer.

Known background (MEASURED, recorded in the tracker): no scorer meets its alert budget; Windows ranking is near chance for most scorers (E1 Mahalanobis 0.559, EWMA-Mahalanobis 0.518 in the earlier table and 0.575 in E3, E0b entity score 0.572, SNN 0.411); Linux SNN 0.752, Mahalanobis 0.702, EWMA-Mahalanobis 0.633; the live blend reaches 0/60 (Windows) and 0/20 (Linux) at live thresholds. Several features are identical copies of each other (M4.1d.1; M4.3 confirmed Linux `file_write_rate` carries no file information). High recall in E1 came from heavy benign workloads alerting too.

## 2. Inputs (existing files, read-only)
- Windows: `~/ghostlab_cache/day.cache.jsonl` (8 h baseline, 1,920 windows) and `~/ghostlab_cache/dev.cache.jsonl` (427 windows: 229 benign, 198 attack, 60 runs). Schema `ghost.wincache.v1`.
- Linux (paths confirmed by the owner's read-only VM listing, 1 Jan 2027 11:09 IST): `~/ghostlab_cache/linux_base.cache.jsonl` (13,337,166 bytes, 30 Dec 13:38) and `~/ghostlab_cache/linux_eval.cache.jsonl` (9,114,890 bytes, 30 Dec 13:43). Capture5 evaluation: 330 windows, 20 attack runs. Windows caches confirmed in the same listing: `day.cache.jsonl` (9,353,215 bytes) and `dev.cache.jsonl` (2,120,725 bytes). Sha256 values are recorded by the run itself, not assumed here.
- Loader: existing `research_cache.load(strict=True)`; header hashes are re-verified. A cache declaring any test-split scenario is refused (held-out Windows test scenarios are never read).
- Scorer scores come from re-running the existing scorer classes on the cached windows (no scorer code edited), or from saved score vectors if the implementation PR shows they exist in the E0/E1/E2/E0b/E3 outputs with matching digests. Preference: re-run, then assert the published score digests are reproduced (E0 `19691d58ce0fc474` on Windows, and the E3 and E0b digests on record).

## 3. Scorers in scope (per platform, separately)
Mahalanobis v5, robust-covariance v5, EWMA-Mahalanobis v5, isolation forest v1 and v5 (seeds as in the earlier runs), live-blend replay (E0b), SNN baseline and SNN control (10 seeds as in E3), live entity score alone. Flow and novelty scorers are in scope only where per-window scores already exist in `family_eval` output; otherwise they are listed as NOT INCLUDED with the reason.
Linux additionally: a "file-aware" feature set built from the M4.3 candidates is evaluated only as an input to the feature-level study (section 5B), never as a new scorer.

## 4. Statistical design (pre-registered; every constant fixed before the first run)
Unit of independence: windows of one entity and of one run are correlated, so all intervals resample whole RUNS (attack) and whole entity-blocks (benign), 1,000 resamples, fixed seed. Point estimates without these intervals are not reported as findings.

A. Eligibility (guards against combining weak detectors). A scorer enters a pair only if its own run-bootstrap AUROC lower bound is above 0.5 on that platform's evaluation windows AND it is not a duplicate of another member by the exact-relation test. Scorers failing eligibility are reported, with their AUROC and interval, and excluded.

B. Scorer-pair independence, on BENIGN windows only (so attack structure cannot create apparent dependence), per platform:
1. Spearman rank correlation with block-bootstrap interval.
2. Co-alert rate at each of the four budgets (20, 50, 100, 200 per day) versus the rate expected if independent (product of marginals), as a ratio with interval. Calibration windows are never the scored windows (blocks split as in E1).
3. Conditional check: the same statistics within each benign workload family, so dependence driven only by workload type is visible.
Pre-registered labels per pair (owner-approved constants 1 Jan 2027):
- DEPENDENT if the lower interval bound of |rho| is at least 0.70, or the co-alert ratio is DEFINED and its lower bound is at least 2.
- INDEPENDENT only if ALL hold: the upper bound of the |rho| interval is below 0.30; the co-alert ratio is DEFINED; its interval contains 1; AND its upper bound is below 2. A very wide ratio interval such as [0.5, 3.0] therefore cannot pass.
- Otherwise INCONCLUSIVE. Small n usually gives INCONCLUSIVE; that is recorded, not forced to a verdict.

Co-alert ratio when the expected rate is zero or near zero (pre-registered; no finite ratio is manufactured):
- The expected co-alert count is (alerts of A) x (alerts of B) / (scored benign windows), using whole-block counts. If the expected count is below 5 windows at a budget, the ratio at that budget is UNDEFINED (too few to estimate); the observed and expected counts are reported as raw numbers and no division is performed.
- If the expected count is exactly 0 (either scorer never alerts at that budget), the ratio is UNDEFINED and is never set to 0, infinity or 1.
- In a bootstrap resample where the expected count falls below 5 the ratio is excluded; if more than 5 percent of resamples are excluded, the interval is UNDEFINED.
- An UNDEFINED ratio cannot support INDEPENDENT and cannot trigger DEPENDENT; the pair label then rests on |rho| alone, and can be at most INCONCLUSIVE unless |rho| alone meets the DEPENDENT rule. The same rule applies to an undefined |rho| (a constant scorer): the pair is INCONCLUSIVE.
- The label is evaluated at each of the four budgets; INDEPENDENT overall requires INDEPENDENT at every budget where the ratio is defined and at least one budget where it is defined. Any budget labelled DEPENDENT makes the pair DEPENDENT.

C. Attack-side agreement (descriptive, never used to select): per pair and family, overlap of detected runs at each budget (Jaccard with Wilson-style interval on run counts), and which runs each scorer alone detects. Used to state complementarity (for example: Windows SNN caught beacons that host missed) without treating it as evidence of benefit.

D. Combination test (only for pairs that are eligible AND INDEPENDENT on benign windows):
1. Corroboration rule fixed in advance: an incident when both scorers alert for the same entity within the same 15 s window or adjacent windows; no score summing (matches the `Finding` corroboration design, M1).
2. Comparison against the strongest single eligible scorer on the same windows, same budgets.
3. Gain criterion (programme promotion rule, applied here as a gate to further study, not a promotion): AUROC gain of at least +0.03 with a paired run-bootstrap interval entirely above 0, AND run-level recall equal or better at the same false-incident budget, AND benign incidents per endpoint-day within the owner budget D-C (page-grade at most 0.2 per endpoint-day; review queue at most 2), AND no family regresses unacceptably, AND each platform reported separately.
4. If any criterion fails or no pair qualifies, the recorded outcome is "no combination supported". There is no fallback that relaxes a criterion.

## 5. Feature-level independence (E9 style)
A. Existing 17-feature vectors, both platforms: pairwise rank correlation and exact-multiple relations (reusing the documented duplicate findings), computed on benign and on attack windows separately, with entity-block intervals, for the non-constant features only (features constant in every window are listed as UNAVAILABLE, not correlated).
B. Linux, Capture5 only: the seven M4.3 candidates against the live features and against each other (descriptive; M4.3 already found no Spearman pair at or above 0.95). This needs per-window candidate values; see decision D-2.

## 6. Reproducibility and provenance
Every run result records: input cache sha256 for both caches, result digest, code SHA, clean working tree (read-only git check), mapping or feature schema versions, host, seeds, resample count, and the pre-registered constants. A compare step requires same inputs, digest, code SHA, schema, clean trees and same host, as in M4.3 (`compare()` rule), and the owner runs each platform twice.

## 7. Regression tests and frozen-hash verification
- Synthetic fixtures labelled SYNTHETIC: two perfectly dependent scorers, two independent scorers, a scorer equal to labels (leak check), a constant scorer, heavy ties, run-correlated windows that would fake significance without block resampling.
- Unit tests for Spearman (ties, constants), block bootstrap (seeded determinism), co-alert ratio, eligibility gate, corroboration window logic, gain gate, and each refusal path.
- Reproduction tests: re-running the scorers on the real caches reproduces the published digests (or the run stops with exit code "digest mismatch").
- Frozen-hash table: the same 22 files as M4.3 plus the scorer modules, `research_eval.py`, `candidates.py`, `snn_controls.py`, `research_cache.py`, `family_eval.py`; any change stops the run.
- Mutation check over every predicate and threshold (eligibility, labels, gain gate), target all mutants killed, equivalent mutants documented.
- Isolation test: nothing outside the package mentions it; it imports no `m41*`, `m43` or other candidate package (stdlib, numpy if already used by the scorers, and the frozen research modules read-only).

## 8. Security and data-integrity risks
- Selection on dev: thresholds and labels are fixed before the run; no tuning on the evaluation windows; test split refused.
- Optimism: window-level AUROC is inflated by run correlation; only run-level intervals are headline numbers.
- Leakage: labels used only after scoring; the fixture with a label-equal scorer must be flagged by a test.
- Multiple comparisons: the number of pairs tested is stated; no "best pair" is picked without reporting all pairs.
- Small n: 20 Linux runs, 60 Windows runs, one machine per platform; INCONCLUSIVE is a valid and likely label.
- Overwrite: outputs are written to new files and refuse to overwrite; inputs are read-only.
- Misreading independence: statistical independence of two scorers does not make either detect attacks; that is why eligibility is required first.

## 9. Files a future implementation PR may modify
New files only, under the M4.2 package directory in `model_pipeline/gie/` (name in the merged PR #287): `__init__.py`, `vocab.py` (constants, labels), `load.py`, `scorers.py` (thin read-only wrappers), `stats.py` (Spearman, block bootstrap, AUROC, co-alert), `pairs.py`, `fusion.py`, `frozen.py`, `run_` script (named in the merged package), `fixtures.py`, `test_stats.py`, `test_pairs.py`, `test_run.py`, `mutation_check.py`. One PR.

## 10. Prohibited files and operations
- Any existing file, including `detection/*`, `features.py`, `baseline.py`, `engine.py`, `research_eval.py`, `candidates.py`, `snn_controls.py`, `research_cache.py`, `family_eval.py`, `live_replay*.py`, `capture.py`, models, thresholds, baselines, agents, storage, GCRF.
- Any new capture, attack simulation, VM change, service restart, or touching live services, databases or caches (caches read only).
- Reading any test-split scenario or a cache that declares one.
- Tuning a threshold or scorer on the evaluation windows; relaxing a criterion after seeing results.
- Pooling Linux and Windows; using a benign look-alike resemblance to drop alerts.
- Any promotion, enablement or claim of detection accuracy; merging the PR; running VM replays inside the implementation turn (owner runs them).

## 11. Acceptance criteria and explicit failure conditions
Acceptance (implementation PR):
1. All fixtures and unit tests pass; mutation check all killed or documented.
2. Scorer scores on real caches reproduce the published digests before any study result is computed.
3. Frozen hashes unchanged; no prohibited file changed; isolation test passes.
4. Reports per platform: eligibility table with intervals, all pair labels with intervals, attack-side agreement table, combination result or "no combination supported", feature-level table.
5. Two owner runs per platform are reproducible under the compare rule.
Failure / stop conditions: digest mismatch with a published run; any frozen file changed; a test-split scenario detected; a scorer needing an edit to existing code; a gain claimed without a paired interval above 0; a pair promoted on point estimates alone; pooled platforms. Any of these stops the work and is reported.

## 12. Expected outcomes (no prediction of success)
Given the recorded results, it is plausible that few or no scorer passes eligibility on Windows and that only some Linux scorers do. That would be recorded as the finding and would direct effort to telemetry and detector work (M4.3 follow-ups, Windows fixes after the test capture) rather than fusion.

## 13. Owner decisions (recorded 1 Jan 2027, 11:06 IST)
- D-1 APPROVED: dependent |rho| 0.70; independent |rho| 0.30; dependent co-alert ratio 2; minimum AUROC gain +0.03; 1,000 resamples; budgets 20, 50, 100, 200 per day; D-C budgets page-grade at most 0.2 and review queue at most 2 incidents per endpoint-day. Required correction applied in section 4B (independent label tightened; zero or near-zero expected co-alert rates handled without a manufactured ratio).
- D-2 APPROVED WITH CONDITION: option (a), a separate small follow-up PR adding a per-window dump to M4.3, only after PR #286 is decided. M4.3 is not modified as part of M4.2. Until then the Linux feature-level study 5B is deferred.
- D-3 CLOSED 1 Jan 2027: cache paths taken only from the owner's actual listing output (section 2). The listing also shows earlier result files (`e0`, `linux_e0`, `linux_e0b`, `linux_e1`, `linux_e2`, `linux_e3`, `linux_e7`, `linux_c` and `*.flowseq.jsonl`); whether any holds per-window score vectors with matching provenance and digests is UNVERIFIED and is checked by the implementation under D-4; nothing is assumed or reconstructed.
- D-4 APPROVED: flow and novelty scorers are excluded unless existing per-window score vectors can be verified with matching provenance and digests; scores are never reconstructed or invented.
- D-5 APPROVED: one implementation PR based on main, not on PRs #283 to #286.
- Implementation is NOT yet authorised: the study design is approved in principle; implementation waits for a separate start instruction.

Labels used: CODE-DERIVED and MEASURED facts come from the tracker and reports named above; the constants and rules in this document are PROPOSED.
