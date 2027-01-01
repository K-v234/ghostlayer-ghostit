# Provenance of historical score digests (M4.2 review item 3)

Rule: an expected digest is copied from a RECORDED report. It is never derived from a current run, never estimated, never filled in from memory.
Where a value is recorded only in a file on the lab VM that this package cannot read, the scorer is UNVERIFIED until the owner runs `expected_digests` on that file.

What the project records (tracker `Ghost_IT_Build_Prove_Tracker_29_Dec_2026`, Phase 2 comparison and addendum, Phase 3 doc, M4.1d report), as read on 1 Jan 2027:

| Recorded value | Where recorded | Scorer it belongs to | Usable by m42? |
|---|---|---|---|
| E0 `19691d58ce0fc474`, Windows, files `e0.json`/`e0.txt` | tracker, E0 reference row | the SHIPPED isolation forest alone (`LiveIsolationForest`) | No. m42 does not run that scorer. Recorded here only so it is not mistaken for an E1/E2/E0b/E3 value. |
| M4.1d `c2cf95dee9442b42` (Windows), `b4aac670d5378a13` (Linux) | tracker, M4.1d report | the M4.1d RUN digest (whole experiment) | No. It is not a per-scorer score digest. |
| M4.0 `508478f695795fe0` (Linux), `5238c87731a10344` (Windows); M4.0a `digest_a`; M4.1b digests | tracker | live-layer replay digests | No. Different quantity. |
| E1, E2, E0b, E3 per-scorer `score digest` lines, both platforms | Phase 2 addendum says the `score digest` lines of re-runs were IDENTICAL to the earlier reports (E1 3 lines, E2 10, E0b 2, per platform); the VALUES are printed only in the report files on the VM (`~/ghostlab_cache`, e.g. `win_e1b`, `win_e2b`, `win_e0bb`, `linux_e1b`, `linux_e2b`, `linux_e0bb`, `linux_e3`, plus the earlier originals) | E1 three scorers, E2 ten (5 seeds x v5/v1), E0b two, E3 snn per seed and two baselines | The values are NOT in the project documents, so they are UNVERIFIED here. |

Scorer by scorer (labels are the scorers' own recorded names):

| m42 scorer | Recorded in | Status |
|---|---|---|
| `e1_mahalanobis_v5`, `e1_robust_covariance_v5`, `e1_ewma_mahalanobis_v5` | E1 report (VM) | UNVERIFIED until extracted |
| `e2_isolation_forest_v5_seed{42,1,2,3,4}`, `e2_isolation_forest_v1_seed{42,1,2,3,4}` | E2 report (VM) | UNVERIFIED until extracted |
| `e0b_live_replay_blend`, `e0b_live_replay_ewma` | E0b report (VM) | UNVERIFIED until extracted |
| `e3_snn_seed{7,11,13,17,19,23,29,31,37,41}`, `e3_mahalanobis`, `e3_ewma_mahalanobis` | E3 report (VM) | UNVERIFIED until extracted |
| seed ensembles `*_mean_of_N_seeds` | none: new in M4.2 | cannot be verified against history by construction; their members can |

Extraction (read-only on the reports, writes one new file; run on the VM once the owner has confirmed the file names):

    python3 -m model_pipeline.gie.m42.expected_digests --out ~/m42_expected_windows.json --e1 <E1.json> --e2 <E2.json> --e0b <E0b.json> --e3 <E3.json>

Each digest is stored with source file, source file sha256, JSON path, experiment, host, platform and baseline split. A report whose baseline split is not `blocks` is listed under
`not_comparable` and not used. `run_m42 --expect` then reports per scorer VERIFIED or NOT VERIFIED, refuses an expected file for another host or platform, and exits 5 on any mismatch.
