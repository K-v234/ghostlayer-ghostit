# Telemetry coverage (generated, do not edit)

Contract ghost.event.contract.v1-draft1. Regenerate with `python -m telemetry.coverage_table > telemetry/COVERAGE.md`; a test fails if this file is stale.

Evidence class: CODE-DERIVED (registry, adapters, static reading of the live extractor). Says what the code can do, not what any capture contained.

## A. Event types: 72 registered, 13 consumed by the live extractor, 59 not

| native type | platforms | canonical | sender maps it | live extractor |
|---|---|---|---|---|
| exec | linux | process_exec | yes | exec |
| execve | unverified | process_exec | yes | NOT CONSUMED |
| process_exec | windows | process_exec | yes | exec |
| exit | linux | process_exit | yes | NOT CONSUMED |
| process_exit | windows | process_exit | yes | NOT CONSUMED |
| connect | linux | net_connect | yes | connect |
| tcp_connect | linux | net_connect | yes | NOT CONSUMED |
| net_connect | windows | net_connect | yes | connect |
| open | linux | file_open | yes | open (only when flags has a write bit (0x1 or 0x2); otherwise ignored) |
| file_open | windows | file_open | yes | NOT CONSUMED |
| write | linux | file_write | yes | NOT CONSUMED |
| file_write | windows | file_write | yes | write |
| rename | linux | file_rename | yes | NOT CONSUMED |
| file_rename | windows | file_rename | yes | NOT CONSUMED |
| unlink | linux | file_delete | yes | NOT CONSUMED |
| file_delete | windows | file_delete | yes | NOT CONSUMED |
| entropy_read | linux | - | no | NOT CONSUMED |
| memory_exec | windows | - | no | NOT CONSUMED |
| thread_inject | windows | - | no | NOT CONSUMED |
| mmap_exec | linux | - | no | mmap |
| mprotect | linux | - | no | mprotect |
| setuid | linux | - | no | privilege |
| setgid | linux | - | no | privilege |
| capset | linux | - | no | privilege |
| ptrace | linux | - | no | privilege |
| setns | linux | - | no | NOT CONSUMED |
| cap_check | linux | - | no | NOT CONSUMED |
| auth_failure | linux | - | no | auth |
| clone | linux | - | no | NOT CONSUMED |
| bind | linux | - | no | NOT CONSUMED |
| listen | linux | - | no | NOT CONSUMED |
| accept | linux | - | no | NOT CONSUMED |
| sendto | linux | - | no | NOT CONSUMED |
| openat2 | linux | - | no | NOT CONSUMED |
| chmod | linux | - | no | NOT CONSUMED |
| chown | linux | - | no | NOT CONSUMED |
| prctl | linux | - | no | NOT CONSUMED |
| fork | linux | - | no | NOT CONSUMED |
| vfork | linux | - | no | NOT CONSUMED |
| read | linux | - | no | NOT CONSUMED |
| sendmsg | linux | - | no | NOT CONSUMED |
| recvfrom | linux | - | no | NOT CONSUMED |
| recvmsg | linux | - | no | NOT CONSUMED |
| setreuid | linux | - | no | NOT CONSUMED |
| setregid | linux | - | no | NOT CONSUMED |
| lsm_open | linux | - | no | NOT CONSUMED |
| socket | linux | - | no | NOT CONSUMED |
| accept4 | linux | - | no | NOT CONSUMED |
| dup2 | linux | - | no | NOT CONSUMED |
| dup3 | linux | - | no | NOT CONSUMED |
| kill | linux | - | no | NOT CONSUMED |
| tgkill | linux | - | no | NOT CONSUMED |
| tcp_accept | linux | - | no | NOT CONSUMED |
| tcp_close | linux | - | no | NOT CONSUMED |
| udp_send | linux | - | no | NOT CONSUMED |
| udp_recv | linux | - | no | NOT CONSUMED |
| inode_perm | linux | - | no | NOT CONSUMED |
| perf_open | linux | - | no | NOT CONSUMED |
| dns_query | linux | - | no | NOT CONSUMED |
| net_listen | windows | - | no | NOT CONSUMED |
| thread_create | windows | - | no | NOT CONSUMED |
| module_load | windows | - | no | NOT CONSUMED |
| canary_hit | windows | - | no | NOT CONSUMED |
| layer_diverge | windows | - | no | NOT CONSUMED |
| token_elevate | windows | - | no | NOT CONSUMED |
| service_install | windows | - | no | NOT CONSUMED |
| scheduled_task | windows | - | no | NOT CONSUMED |
| coverage_report | windows | - | no | NOT CONSUMED |
| heartbeat | windows | - | no | NOT CONSUMED |
| rate_limited | linux | - | no | NOT CONSUMED |
| tls_client_hello | linux | - | no | NOT CONSUMED |
| telemetry_loss | linux/windows | - | no | NOT CONSUMED |

## B. Field availability from the real adapters, per scenario (L = Linux, W = Windows)

Legend: obs observed, obs0 observed zero, MISS missing, UNSUP unsupported, NOTCOL not collected, trunc truncated.

| field | process start | process end | file open | file write | file rename | file delete | network connect |
|---|---|---|---|---|---|---|---|
| event_id | MISS | MISS | MISS | MISS | MISS | MISS | MISS |
| boot_id | MISS | MISS | MISS | MISS | MISS | MISS | MISS |
| monotonic_sequence | MISS | MISS | MISS | MISS | MISS | MISS | MISS |
| event_time_ns | L NOTCOL / W obs | L NOTCOL / W obs | L NOTCOL / W obs | L NOTCOL / W obs | L NOTCOL / W obs | L NOTCOL / W obs | L NOTCOL / W obs |
| monotonic_time_ns | L obs / W UNSUP | L obs / W UNSUP | L obs / W UNSUP | L obs / W UNSUP | L obs / W UNSUP | L obs / W UNSUP | L obs / W UNSUP |
| source_platform | obs | obs | obs | obs | obs | obs | obs |
| native_event_type | obs | obs | obs | obs | obs | obs | obs |
| canonical_type | MISS | MISS | MISS | MISS | MISS | MISS | MISS |
| pid | obs | obs | obs | obs | obs | obs | obs |
| process_start_time_ns | L obs / W UNSUP | L MISS / W UNSUP | L MISS / W UNSUP | L MISS / W UNSUP | L MISS / W UNSUP | L MISS / W UNSUP | L MISS / W UNSUP |
| ppid | obs | obs | MISS | MISS | MISS | MISS | MISS |
| parent_start_time_ns | L obs / W UNSUP | L MISS / W UNSUP | L MISS / W UNSUP | L MISS / W UNSUP | L MISS / W UNSUP | L MISS / W UNSUP | L MISS / W UNSUP |
| comm | obs | obs | obs | obs | obs | obs | obs |
| exe_path | L NOTCOL / W UNSUP | L NOTCOL / W UNSUP | L NOTCOL / W UNSUP | L NOTCOL / W UNSUP | L NOTCOL / W UNSUP | L NOTCOL / W UNSUP | L NOTCOL / W UNSUP |
| cmdline | obs | UNSUP | UNSUP | UNSUP | UNSUP | UNSUP | UNSUP |
| path | MISS | MISS | obs | obs | obs | obs | obs |
| dst_addr | UNSUP | UNSUP | UNSUP | UNSUP | UNSUP | UNSUP | obs |
| dst_port | UNSUP | UNSUP | UNSUP | UNSUP | UNSUP | UNSUP | obs |
| uid | obs | obs | obs | obs | obs | obs | obs |
| user | L UNSUP / W MISS | L UNSUP / W MISS | L UNSUP / W MISS | L UNSUP / W MISS | L UNSUP / W MISS | L UNSUP / W MISS | L UNSUP / W MISS |
| attributes | MISS | MISS | MISS | MISS | MISS | MISS | MISS |

