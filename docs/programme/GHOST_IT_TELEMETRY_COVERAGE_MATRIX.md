# Ghost IT telemetry coverage matrix

Status: DRAFT. States from the contract and M4.1e.1 measurements. The per-feature observability state from the M4.1e.2 replay is PENDING (owner has not run it); those cells say "replay pending". Linux and Windows are separate columns; nothing is pooled.

| Feature (v1, locked) | Contract status | Linux | Windows | Evidence |
|---|---|---|---|---|
| proc_spawn_rate | measured | exec present (136,856 events) | process_exec present (38,979) | MEASURED |
| proc_spawn_diversity | measured | present if pid and ppid non-zero; replay pending | same; replay pending | CODE-DERIVED |
| network_conn_rate | measured | connect 117,921 | net_connect 6,909 in dev | MEASURED |
| network_dst_diversity | measured | daddr on 73% of connects | 100% in dev, but 0% in store before 29 Dec | MEASURED |
| network_bytes_out | estimated | DERIVED (connects x 1500) | DERIVED | CODE-DERIVED |
| file_write_rate | proxy | write 351,088; 99% with path | file_write 164,604; 4.0% at 55-byte limit | MEASURED |
| file_entropy_delta | proxy | not entropy; extension ratio; 41% of writes have an extension | 98.3% extension; rename/delete ignored | MEASURED |
| auth_failure_rate | measured (Linux only) | zero events; sshd inactive | UNSUPPORTED | MEASURED |
| privilege_escalation_ct | measured | setuid 77,678, setgid 77,641, capset 11,303; ptrace 0 | token_elevate 0 events: NOT_COLLECTED in capture | MEASURED |
| lolbin_access_ct | measured | exec path | tests command-line text, not image name | MEASURED |
| mmap_exec_rate | measured (Linux only) | mmap_exec 672,185 | memory_exec 0 | MEASURED |
| mprotect_exec_rate | proxy | mprotect 7,328, not only to exec | UNSUPPORTED | MEASURED |
| active_hours_deviation | unavailable | constant 0.0 | constant 0.0 | CODE-DERIVED |
| session_duration_z | unavailable | constant 0.0 | constant 0.0 | CODE-DERIVED |
| entropy_read_rate | measured (Linux only) | entropy_read 19,125 | UNSUPPORTED | MEASURED |
| unique_file_ext_writes | measured | from writes | from writes | replay pending |
| shadow_delete_ct | proxy | comm exactly vssadmin/wmic/bcdedit | same; near-miss spellings (e.g. vssadmin.exe) not matched | CODE-DERIVED |

Known Windows events never seen in the dev capture: memory_exec, thread_inject, token_elevate, service_install, scheduled_task. Sensor health: `telemetry_loss` appears 4 times in the Windows dev capture. Linux eval capture shows no sensor-loss counters in the summary read; UNVERIFIED.

Fill-in rule: after the owner runs the PR #285 replay, replace "replay pending" with the reported state and attach the run digest. No cell may be filled from memory.
