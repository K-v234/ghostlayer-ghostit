# M4.3 Linux event-name mapping: specification and offline experiment design

Status: SPECIFICATION ONLY. No code, no PR, no replay. Awaiting owner approval before any implementation.
Evidence base: main `4c5b209`; M4.1e.2 replay (PR #285 at `909b2db`) run by the owner on the lab VM on 1 Jan 2027; coverage matrix at commit `e69a758`. Labels: CODE-DERIVED (read in source), MEASURED (replay or capture count), UNVERIFIED, PROPOSED.
Correction applied 1 Jan 2027 (owner approval of implementation): `m43_unique_ext_writes` is the raw distinct count per entity per 15 s window, not multiplied by 240. State logic: the implementation carries its own small copy and imports no M4.x package. Implementation PR: #286 (`feat/m43-linux-event-mapping`).
Scope: Linux only. Windows is a separate, later specification and is not pooled here.
What this is not: a detection improvement, a change to the locked 17-feature vector, or a live change. Visibility is not detection.

## 1. Verified root cause per affected feature
Measured Linux replay: capture5 export, 10,249,383 events fed, digest `732be78c9c4316ef`, reproducible, 17 frozen files unchanged.

| Feature | State now | Root cause | Evidence |
|---|---|---|---|
| file_write_rate | UNAVAILABLE | (a) The extractor accepts writes only as type `file_write` (`features.py:114`, `WRITE_TYPES`). The Linux agent emits `write` (`ghost_agent.bpf.c` `handle_write`, EVENT_WRITE). The sender's canonical mapping (`mapper.rs`) keeps the wire type unchanged, so the extractor sees `write`. (b) The fallback counts `open` events with `flags & 3`, but flags are 0 in the store/export (c). (c) The only non-zero part is the LOLBin exec component, so the value equals `lolbin_access_ct` / 60 exactly. | CODE-DERIVED; MEASURED (write 351,088 ignored; 2,756,099 opens, flags 0 on all; exact multiple x0.0166667 over 1,572 windows) |
| file_entropy_delta | UNAVAILABLE | Same as above: its inputs are the same list. The name is misleading: it is distinct sensitive extensions divided by write-like events, not entropy (`FEATURE_CONTRACT.md`). | CODE-DERIVED; MEASURED |
| unique_file_ext_writes | UNAVAILABLE | Counts extensions only from `open`-with-flags and `file_write` events; neither arrives as expected. `rename` carries the new name only. | CODE-DERIVED; MEASURED (rename 21,062; write 351,088 ignored) |
| entropy_read_rate | UNAVAILABLE | The extractor looks for `open` events on `/dev/urandom` or `/dev/random`. The `open` probe returns early for every path under `/dev/` except `/dev/mem*` (`is_noisy_path`, `handle_openat`), so that branch can never fire on Linux. A separate probe emits the type `entropy_read`, which the extractor ignores. | CODE-DERIVED; MEASURED (entropy_read 19,125; no counted open events on those paths) |
| auth_failure_rate | UNAVAILABLE | No `auth_failure` events in the capture; sshd is inactive on the lab VM and `/var/log/auth.log` has no failed-password lines. This is a lab-realism gap, not an extractor bug. | MEASURED (U8). Out of scope for M4.3. |
| network_dst_diversity | PARTIAL | `daddr` present on 73.1% of connects. A telemetry gap, not a name mismatch. | MEASURED. Out of scope. |
| shadow_delete_ct | AVAILABLE_ZERO | Correct on Linux (no vssadmin). Not relevant to this platform. | MEASURED. Out of scope. |

Where the flags go: the agent sets open flags (`e->flags = args[2]`) and serialises them; the storage and archive conversion `to_pipeline_event` (`lanes/ghost_events.py`) drops `flags` by allow-list and the store writes 0 (DE2 trace, CODE-DERIVED). Whether the live topic carries them is UNVERIFIED (U5). `openat2` never sets flags and `lsm_open` flags are never populated (CODE-DERIVED).

## 2. Exact native-to-candidate mappings (PROPOSED, frozen before any replay)
All candidates are new, named `m43_*`, computed beside the live vector. The live extractor is loaded from its file unchanged and fed the same events; it is never edited.

| Candidate | Exact definition (per 15 s window, per entity `comm:uid`) | Unit |
|---|---|---|
| m43_write_rate | count of `write` events whose path is non-empty | per minute (count / 0.25) |
| m43_write_unresolved_rate | count of `write` events whose path is empty (non-file fd, or path not cached) | per minute; diagnostic only, never merged into m43_write_rate |
| m43_rename_rate | count of `rename` events | per minute |
| m43_unlink_rate | count of `unlink` events | per minute |
| m43_unique_ext_writes | distinct members of the live `SENSITIVE_EXTENSIONS` among extensions of `write` (path non-empty) and `rename` (new name) paths | distinct sensitive extensions per entity per 15 s window: the raw count, NOT multiplied by 240 (owner correction, 1 Jan 2027) |
| m43_ext_ratio | m43_unique_ext_writes count / (count of write-with-path + rename events), floor 1 | ratio 0..1; a proxy, NOT entropy |
| m43_entropy_open_rate | count of `entropy_read` events whose path is exactly `/dev/urandom` or `/dev/random` | per hour (x 240) |

Rules:
1. Components are never summed into one number. The live feature's mixture of writes, LOLBin launches and entropy opens is decomposed, not recreated.
2. `open` and `lsm_open` are not used for write intent in M4.3 (flags unknown; section 4).
3. The extension is taken from the last path segment with the same rule the live extractor uses, read from `features.py`; paths at the 55-byte agent limit are counted and flagged TRUNCATED, not repaired.
4. A window with none of a component's events gets 0.0 only if that component is not UNAVAILABLE for the run (section 3). Otherwise the value is masked (None), never 0.0.
5. Every candidate carries its native event names and counts, so any value can be traced to raw events.

## 3. Field semantics and availability handling
Event semantics are established from the source, not from the name alone (names are necessary, not sufficient):

| Native event | What the source says it is | Limits |
|---|---|---|
| `write` | One event per `write()` syscall with fd > 2; path looked up from a cache filled at `openat` exit; `flags` holds the **fd**, not open flags (`events.rs` comment; `handle_write`) | Not `pwrite64`, `writev`, `sendfile` or mmap writes (no probe seen). Path empty when the open was not seen (opened before the agent, `openat2`, `/dev/*`, `/proc`, `/sys`). No close-time cache invalidation seen in the read code: a reused fd could map to a stale path (UNVERIFIED). Path width 64 staged, 55 bytes after conversion. It counts syscalls, not distinct files. |
| `rename` | `rename`, `renameat`, `renameat2` probes; path is the **destination** name only (args[1] or args[3]) | The old name and so an extension change cannot be seen from one event. |
| `unlink` | `unlink` probe, path from args[0] | No `unlinkat` probe found; tools that delete through `unlinkat` would be missed (UNVERIFIED which tools in the capture). Undercount is likely. |
| `entropy_read` | second `openat` probe; the filter tests only the first letters after `/dev/` (`u` or `r`), so other `/dev/u*` or `/dev/r*` opens can match | Hence the exact-path filter in section 2. The count of non-exact paths is reported. |

Per-run candidate state uses the five M4.1e classes (AVAILABLE_ZERO, AVAILABLE_NONZERO, UNAVAILABLE, PARTIALLY_OBSERVED, DERIVED_OR_DUPLICATED), each with evidence and reason. PARTIAL when more than 1% of accepted events lack the needed field or sit at the width limit. A component with no accepted-type events in the whole run is UNAVAILABLE, not zero. AVAILABLE_ZERO needs proof that the check could run.

## 4. Treatment of missing, zero and unknown flags
1. Flags on store or export data are UNKNOWN. A zero is the store default for a missing value and is never read as read-only, write-only or anything else.
2. `write` events' `flags` is an fd. It is never interpreted as open flags.
3. M4.3 never derives write intent from `open` flags. If a later change makes real flags available (separate change request, U5), that is a new experiment with its own specification.
4. A test asserts that an `open` event with flags 0 produces no read/write claim, and that a `write` event's flags value is not used as open flags.

## 5. Original extractor versus proposed mapping
For each run the report lists, side by side for the same windows: the live v1 value, its state, and the candidate value, state and source counts. Required comparison columns: events used, share of window set non-zero, windows where candidate is non-zero and v1 is zero, windows where v1 is non-zero and candidate is zero, fraction of the v1 feature's non-zero windows that come only from the LOLBin component (expected 100% for file_write_rate on capture5). No column is a detection metric.

## 6. Offline replay methodology
1. Inputs: the existing events files, read-only: `~/ghostlab_capture5/events.jsonl` (eval, 20 attack runs) and `~/ghostlab_baseline` events (benign Linux). Hashes recorded before and after. Caches in `~/ghostlab_cache/` are never read for this or modified. No new capture.
2. Windowing and entity as in the M4.1e view for comparability: 15 s aligned to the first event, entity `comm:uid`, out-of-order skipped, own-engine `detection:` events skipped.
3. The mapping table, windowing and thresholds are frozen and hashed in the implementation PR before any replay. Changing a mapping after seeing results creates a new version; earlier results stay in the record.
4. The VM run is done by the owner from exact commands supplied in the PR. Two runs per input; reproducibility compare as in M4.1e.
5. Scenario labels and attack windows are not used to shape any mapping. Capture5 already informed this specification (its event names were counted), so any result on it is exploratory on seen data, not independent validation. Independent validation needs an unseen Linux host or capture (blocker B6).

## 7. Feature-level before/after metrics (reported, not judged)
Per candidate and per matching v1 feature: accepted events; usable events and share; state; non-zero windows of total; p50/p90/p99/max of non-zero values; entities with any non-zero window; components with counts; distinct-value count. Cross-check: each candidate's raw component count must equal an independent raw tally of the native event under the same definition (for example write-with-path + write-without-path = 351,088 on capture5). No AUROC, recall, precision or alert counts.

## 8. Duplicate-feature and correlation checks
1. Exact-multiple test with the M4.1e rule (relative tolerance 1e-9, at least 20 windows, same non-zero windows) across all candidates, all v1 features, and between candidates and v1. Any hit is labelled DERIVED_OR_DUPLICATED and kept in the report.
2. Spearman rank correlation on windows where either value is non-zero, pairwise across candidates and against v1; pairs at |rho| of 0.95 or more are flagged DUPLICATE_CANDIDATE. Windows are autocorrelated within an entity, so these are descriptive only and never cited as independence (that is M4.2).
3. Report the population of windows where two or more file components are non-zero together (co-occurrence), to show whether rename/unlink/write add separate information.

## 9. Regression tests and frozen-hash verification
- Frozen hash table (the 17 files of M4.1e plus the m41e package files and the files the new package reads) checked before and after every run, in tests and in the runner; non-zero exit on change.
- v1 equivalence: on a synthetic Linux stream the live extractor, fed through the new runner, returns vectors identical to direct use.
- Fixture tests per mapping row, per limits row and per flags rule in sections 3 and 4 (including path-empty writes, destination-only rename, fd-as-flags, non-exact `/dev/` paths, 55-byte paths).
- Mutation checks over the mapping, state and duplicate logic; every mutant must be killed.
- Isolation tests: nothing outside the new package mentions it; the new package does not import or name the m41b, m41c, m41d or m41e packages (its own small state logic, or a decision below).
- Determinism test: same input gives the same digest.
- CI 21/21 on the PR; Bandit gate; the existing isolation tests still pass.

## 10. Security and data-integrity risks
1. Reading large events files: read-only, hashed before and after; refuse to overwrite outputs.
2. Captures contain real paths and command lines from the lab; reports carry counts and event names, not raw paths or arguments; no customer data.
3. Risk of reading the mapping as a fix: mitigated by the statement that visibility is not detection and the no-metrics rule.
4. Risk of fitting the mapping to attack windows: mitigated by pre-registration and the seen-data label.
5. Stale fd-path attribution could put a wrong extension in a window; reported as a limit and tested on fixtures, not corrected.
6. Nothing here touches agents, lanes, storage, models, thresholds or GCRF.

## 11. Acceptance criteria and explicit failure conditions
Acceptance (all required):
A1 frozen hashes identical before and after. A2 v1 equivalence test passes. A3 two VM runs per input reproduce (same input hash, digest, states). A4 every candidate has a state with evidence and a reason. A5 each candidate's component counts equal the independent raw tally. A6 duplicate and correlation report produced for all pairs. A7 all fixtures, mutation and isolation tests pass and CI is 21/21. A8 the report contains no detection claim.
Failure conditions (any one fails the experiment, and the result is recorded, not hidden):
F1 any frozen file changes. F2 v1 output differs from direct use of the live extractor. F3 non-reproducible runs. F4 a candidate count disagrees with its raw tally. F5 any code path derives read/write intent from flags on store or export data. F6 a candidate is a duplicate of another feature and is presented as independent. F7 a mapping is altered after results without a new version. F8 caches, labels or attack windows used to tune. F9 any output claims detection, coverage or accuracy. F10 a component reported as 0.0 while its state is UNAVAILABLE.
Outcome vocabulary: MAPPING USABLE (state AVAILABLE_NONZERO or PARTIAL with reasons), MAPPING NOT USABLE (UNAVAILABLE, reason recorded), DUPLICATE (recorded). "Does not help" is a valid recorded result.

## 12. Files a future implementation PR may modify (all new; no existing file edited)
`model_pipeline/gie/m43/__init__.py`, `vocab.py` (mapping table, thresholds), `extract.py` (candidate extractor), `compare.py` (v1 versus candidate), `dupcheck.py`, `states.py`, `frozen.py`, `run_m43.py`, `mutation_check.py`, `fixtures.py` (SYNTHETIC), `test_mapping.py`, `test_compare.py`, `test_run.py`; plus the report under `docs/programme/`.
Decision for the owner: whether the new package may import the M4.1e state logic (simpler, but breaks the no-cross-mention isolation convention) or carry its own small copy (proposed default).

## 13. Explicitly prohibited
Files: `detection/behavioral/features.py`, `baseline.py`, `engine.py`, `detection/rules.py`, `detection/behavioral/anchors.py`, `detectors/*`, `model_pipeline/gie/live_replay*.py`, `family_eval.py`, `capture.py`, `candidates.py`, `research_eval.py`, `research_cache.py`, `snn_controls.py`, the m41b to m41e packages, `lanes/ghost_events.py` (including `PIPELINE_KEYS`), `pipeline/server_v2.py`, `db/event_shipper.py`, everything under `agent/`, `windows-agent/`, `gcrf/`, model files, thresholds, baselines, PR #283, #284 and #285 branches.
Operations: any live or topic access; any change to the flags allow-list or store default (separate change request with a prior explanation); any write to caches or captures; any new capture; any deployment or VM change by Claude; training; threshold or baseline change; merging; use of Windows data; pooling Linux and Windows.

## 14. Open items that do not block approval
U5 (flags on the live topic) stays open and does not affect M4.3. Whether `unlinkat` deletions matter for the lab tools is UNVERIFIED and would need a separate probe review. Windows equivalent (`file_delete`, `file_rename`, `.exe` spellings) needs its own specification after the test capture.
