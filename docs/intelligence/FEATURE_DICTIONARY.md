# Feature dictionary (GIE-02)

Generated from `FEATURE_CONTRACT` in `detection/behavioral/features.py` (v1) plus the definitions below (v2, `features_v2.py`). v1 is the locked live schema; v2 is built and tested but NOT wired into the live engine (label: Built-not-wired).

## v1 `ghost.behaviour.v1` (live, locked, 17 features)

| # | feature | status | platform | source | unit | missing value | caveat |
|---|---|---|---|---|---|---|---|
| 1 | `proc_spawn_rate` | measured | linux,windows | events exec, process_exec | events per minute | 0.0 |  |
| 2 | `proc_spawn_diversity` | measured | linux,windows | events exec, process_exec with pid and ppid both non-zero | distinct (ppid,pid) pairs per hour (extrapolated) | 0.0 | a pid is not a process instance: a reused pid looks like the same process (see entity key work, WI-CA-01) |
| 3 | `network_conn_rate` | measured | linux,windows | events connect, net_connect; a coalesced summary counts as its coalesced value (max 10000) | connections per minute | 0.0 |  |
| 4 | `network_dst_diversity` | measured | linux,windows | daddr of connect events (falls back to path) | distinct destinations per hour (extrapolated) | 0.0 | destination text as sent, no normalisation |
| 5 | `network_bytes_out` | estimated | linux,windows | number of connect events x 1500 bytes; no agent sends byte counters | bytes per minute (not measured) | 0.0 | a connection count in disguise; carries no information about data volume |
| 6 | `file_write_rate` | proxy | linux,windows | open events with write flags, file_write events, plus LOLBin exec events and /dev/urandom,/dev/random opens (all go in one list) | events per minute | 0.0 | over-counts: LOLBin launches and entropy reads are included, so it is not purely file writes |
| 7 | `file_entropy_delta` | proxy | linux,windows | distinct sensitive extensions written / number of write-like events | ratio 0..1 | 0.0 | NOT an entropy measure despite the name; real file entropy is computed in the ransomware lane |
| 8 | `auth_failure_rate` | measured | linux | event auth_failure (Linux auth-log tail in the agent) | failures per hour (extrapolated) | 0.0 | Windows sends no such event type today, so it is always 0.0 there (not 'no failures') |
| 9 | `privilege_escalation_ct` | measured | linux | events setuid, setgid, capset, ptrace | events per hour (extrapolated) | 0.0 | ptrace counts as escalation; Windows has no source |
| 10 | `lolbin_access_ct` | measured | linux,windows | exec events whose path is a listed LOLBin (full Linux path, or Windows file name) | launches per hour (extrapolated) | 0.0 | shells and interpreters are on the list, so common admin work counts |
| 11 | `mmap_exec_rate` | measured | linux | event mmap_exec (eBPF; known JIT processes are filtered out in the agent) | events per hour (extrapolated) | 0.0 | Windows has no source |
| 12 | `mprotect_exec_rate` | proxy | linux | event mprotect (any mprotect the agent reports, not only to executable) | events per hour (extrapolated) | 0.0 | the name says 'to exec'; the event does not prove that |
| 13 | `active_hours_deviation` | unavailable | none | none: needs per-entity session history | sigma | 0.0 | constant 0.0; must not be used as evidence |
| 14 | `session_duration_z` | unavailable | none | none: needs per-entity session history | z-score | 0.0 | constant 0.0; must not be used as evidence |
| 15 | `entropy_read_rate` | measured | linux | open events on /dev/urandom or /dev/random | reads per hour (extrapolated) | 0.0 | Windows has no source |
| 16 | `unique_file_ext_writes` | measured | linux,windows | distinct extensions from the SENSITIVE_EXTENSIONS list among writes | distinct extensions per hour (extrapolated) | 0.0 | only listed extensions count, not all extensions |
| 17 | `shadow_delete_ct` | proxy | linux,windows | any event whose comm is exactly vssadmin, wmic or bcdedit | events in the window (a count, not a rate) | 0.0 | matches the process name only, no arguments; Windows comm carries '.exe' so it never matches there today (finding, not fixed here); any wmic use would count once it matches |

Status words: measured = counts what its name says; proxy = stand-in; estimated = derived from other counts; unavailable = constant 0.0. In v1 'missing value 0.0' means an absent input and a real zero look identical. That is the defect v2 and the observed mask remove.

## v2 `ghost.behaviour.v2` (16 features, each with an observed bit)

Window 15 s. Per-minute = count / 0.25; per-hour = count x 240 (an extrapolation, as in v1). Unobserved value is stored as 0.0 with observed = false.

| feature | formula | event source (canonical) | observed when | change from v1 |
|---|---|---|---|---|
| `proc_spawn_rate` | exec events / min | exec (Linux `exec`, Windows `process_exec`) | platform known, no telemetry loss | same |
| `proc_spawn_diversity` | distinct (ppid,pid) pairs with both non-zero, per hour | exec | as above | same (pid reuse caveat remains: see entity key) |
| `network_conn_rate` | connect events (coalesced counted by weight, cap 10000) / min | connect (`connect`, `net_connect`) | as above | same |
| `network_dst_diversity` | distinct destinations per hour | connect | as above | same |
| `network_bytes_out` | sum of `bytes_out`/`bytes_sent` / min | connect events that carry a byte counter | at least one connect event has a non-negative number | v1 was connects x 1500; no agent sends bytes today, so this is unobserved until one does |
| `file_write_rate` | writes / min | Linux `open` with O_WRONLY/O_RDWR, `file_write` | Linux and Windows sources present | no longer counts LOLBin launches or /dev/urandom reads |
| `write_ext_diversity` | distinct sensitive extensions written / writes | writes | as file_write_rate | what v1 `file_entropy_delta` really measured, renamed |
| `file_entropy_mean` | mean of per-write `entropy` (0..8) | writes carrying `entropy` | at least one write has it | new: real entropy only; no agent sends it today, so unobserved |
| `auth_failure_rate` | auth_failure events per hour | `auth_failure` (Linux auth-log tail) | Linux only | Windows is unobserved, not zero |
| `privilege_escalation_ct` | setuid/setgid/capset/ptrace per hour | those events | Linux only | Windows unobserved |
| `lolbin_access_ct` | exec of a listed LOLBin per hour | exec path | as proc_spawn_rate | same list |
| `mmap_exec_rate` | mmap_exec events per hour | `mmap_exec` | Linux only | Windows unobserved |
| `mprotect_exec_rate` | mprotect events whose prot has PROT_EXEC per hour | `mprotect` with `prot` | Linux, and every mprotect event states prot | v1 counted any mprotect |
| `entropy_read_rate` | opens of /dev/urandom,/dev/random per hour | Linux `open` | Linux only | Windows unobserved |
| `unique_file_ext_writes` | distinct sensitive extensions written per hour | writes | as file_write_rate | same |
| `shadow_delete_ct` | exec of vssadmin delete shadows / wmic shadowcopy delete / bcdedit recoveryenabled no / wbadmin delete, count in window | exec comm + args | as proc_spawn_rate | v1 matched the bare name `vssadmin`, never matched on Windows (.exe) and ignored arguments |

Dropped in v2: `active_hours_deviation`, `session_duration_z` (constant 0.0 in v1: they need per-entity session history that does not exist).

## v3 `ghost.behaviour.v3` (offline only: v2 plus `net_gap_cv`, 17 features)

`net_gap_cv` = standard deviation / mean of the gaps between connection times inside one 15 s window (capped at 10). A timer-driven beacon is regular (low); a person browsing is bursty (high). Observed only when connection events carry the agent's own time (`ts_agent` in the dataset builder), at least 5 distinct connection times exist and the window lost no events; otherwise unobserved (not 0). Lab capture 3 result: NO measurable benefit. Per 15 s window the beacon (median 0.37) overlaps ordinary benign workloads (medians 0.62 to 0.91); only browse-style traffic (1.24) is clearly higher. Kept as an experimental offline feature. NOT wired to live scoring; datasets opt in with `capture --schema v3`. The Linux `ts` is a boot-relative clock: only differences are used, so it works there too.

## Event mapping and quality

`EVENT_MAP` in `features_v2.py` is the one table. Linux: exec, open, connect, auth_failure, setuid, setgid, capset, ptrace, mmap_exec, mprotect, telemetry_loss. Windows: process_exec, file_open, file_write, file_delete, file_rename, net_connect. Names not in the table are counted as `unmapped`, never guessed (Windows `file_open` has no flags so it cannot show a write; Windows `file_delete`/`file_rename` are not features yet).

Quality flags: `telemetry_loss` (a `telemetry_loss` event arrived in the window: counts become unobserved), `late_events` / `clock_skew` (event time more than 30 s outside the window), `unknown_platform`. `usable_for_training()` is false for loss, skew and unknown platform: a degraded window is quarantined from training, and is never read as a quiet window.

## Evidence and limits
Fixtures in `test_features_v2.py` are written from the event contract and the agents' serializers, not captured from a running agent. A live capture on the lab VM and ORIONX is BLOCKED (needs the owner to run a capture). v2 is not wired into the engine: scoring still uses v1. Moving the live scorer to v2 needs a v2 model, a shadow period and approval (GIE-05/07).
