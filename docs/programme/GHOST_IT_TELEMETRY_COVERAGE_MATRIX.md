# Ghost IT telemetry coverage matrix

Status: DRAFT, filled from the PR #285 replay run by the owner on the lab VM on 1 Jan 2027 (MEASURED). Each platform was run twice; both runs reproduced (same input, digest and states). All 17 frozen files unchanged. Linux and Windows are separate; nothing is pooled. States describe INPUT only, not detection accuracy.

| Run | Input | Events fed | Digest |
|---|---|---|---|
| Windows | ~/ghostlab_dev/events.jsonl (sha256 230e38615a830193), host win-test-01 | 1,821,840 (2,081 own-engine skipped) | 7573dc562bfdde45 |
| Linux | ~/ghostlab_capture5/events.jsonl (sha256 fec7cdf282937933), host vm-test | 10,249,383 (4,222 own-engine skipped) | 732be78c9c4316ef |

## Observability state per v1 feature
| Feature | Contract | Linux state | Windows state |
|---|---|---|---|
| proc_spawn_rate | measured | AVAILABLE_NONZERO | AVAILABLE_NONZERO |
| proc_spawn_diversity | measured | AVAILABLE_NONZERO | AVAILABLE_NONZERO |
| network_conn_rate | measured | AVAILABLE_NONZERO | AVAILABLE_NONZERO |
| network_dst_diversity | measured | PARTIALLY_OBSERVED (daddr on 73.1% of connects) | AVAILABLE_NONZERO in dev (store had 0% daddr before 29 Dec) |
| network_bytes_out | estimated | DERIVED (exactly 1500 x network_conn_rate) | DERIVED (same) |
| file_write_rate | proxy | UNAVAILABLE: extractor ignores write (351,088), rename, unlink; all 2,756,099 opens have flags 0; value comes only from LOLBin launches | PARTIALLY_OBSERVED: file_delete 512,404 and file_rename 367,063 ignored |
| file_entropy_delta | proxy | UNAVAILABLE (same cause) | PARTIALLY_OBSERVED (4.0% paths at 55-byte limit; rename/delete ignored) |
| auth_failure_rate | measured (Linux) | UNAVAILABLE: zero events | UNAVAILABLE (platform unsupported) |
| privilege_escalation_ct | measured | AVAILABLE_NONZERO (166,622 events) | UNAVAILABLE: no token_elevate events |
| lolbin_access_ct | measured | AVAILABLE_NONZERO | PARTIALLY_OBSERVED: usable on 37.0% of launches (14,428 of 38,979) |
| mmap_exec_rate | measured (Linux) | AVAILABLE_NONZERO (672,185 events) | UNAVAILABLE: no memory_exec events |
| mprotect_exec_rate | proxy | AVAILABLE_NONZERO (7,328) | UNAVAILABLE |
| active_hours_deviation | unavailable | UNAVAILABLE (constant 0.0) | UNAVAILABLE (constant 0.0) |
| session_duration_z | unavailable | UNAVAILABLE (constant 0.0) | UNAVAILABLE (constant 0.0) |
| entropy_read_rate | measured (Linux) | UNAVAILABLE: extractor ignores entropy_read (19,125) | UNAVAILABLE (platform unsupported) |
| unique_file_ext_writes | measured | UNAVAILABLE (same cause as file_write_rate) | PARTIALLY_OBSERVED |
| shadow_delete_ct | proxy | AVAILABLE_ZERO: could count, found nothing (not meaningful on Linux) | UNAVAILABLE: 61,560 events use spellings such as vssadmin.exe; none match exactly |

## Totals
Linux: 7 UNAVAILABLE, 1 DERIVED, 1 PARTIAL, 7 AVAILABLE_NONZERO, 1 AVAILABLE_ZERO. Windows: 8 UNAVAILABLE, 1 DERIVED, 4 PARTIAL, 4 AVAILABLE_NONZERO, 0 AVAILABLE_ZERO.

## Findings
1. Linux file features are blind to file activity, not merely quiet. Write, rename, unlink and entropy_read events exist in volume but use names the extractor ignores, and open flags are zero on every open event.
2. Linux `file_write_rate` is an exact multiple of `lolbin_access_ct` (x1/60): it carries no file information.
3. Windows `shadow_delete_ct` cannot fire as built because the extractor requires the bare name.
4. Windows delete and rename events (879,467) are ignored by the file features.
5. `AVAILABLE_ZERO` means the check could run, not that the behaviour is relevant to the platform.
6. Caveat: the Linux input is a capture export, not the store; whether the live topic carries `flags` is still UNVERIFIED (U5).

## Fill-in history
Replaces the earlier version that listed "replay pending" cells and marked Linux file_write as present; that entry was wrong for the extractor (events exist, extractor ignores them).
