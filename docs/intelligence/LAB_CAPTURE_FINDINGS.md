# Lab capture 1 (2026-12-26): what it showed

Dataset `gie-lab-v1` (observed_lab): vm-test (Linux) + win-test-01 (Windows), 3 rounds, 436 labelled windows (155 benign, 105 malicious, 176 uncertain). Local, not committed. First measurement (isolation forest, trained on benign only, held-out family c2, 39 test windows): ~53% recall at ~64% precision on unseen runs; 71% on the held-out beacon family; false alarms from admin scripts. Tiny sample: direction, not accuracy.

## Telemetry gaps the capture exposed (these matter more than the model)
| id | finding | evidence | status |
|---|---|---|---|
| LC-01 | The Windows agent reports file writes only in user-data folders (Documents, Desktop, Downloads, Pictures, Videos, Music, OneDrive). The first Windows file simulations wrote to %TEMP%, so 0 events reached the platform and those windows carry a malicious label with no visible signal. | `windows-agent/src/etw_provider.cpp` "Tier 1" filter; 0 events matching the simulation folder | Runner fixed (writes in Documents). Windows bulk-file data from capture 1 is excluded (`--exclude`). Design note: malware staging in %TEMP% or ProgramData is invisible to the file-write features. |
| LC-02 | Short-lived Windows processes produce no process_exec event: whoami.exe, ipconfig.exe and a renamed whoami copy (30 launches) have 0 process_exec rows, while their file_open events arrive (41) and only 2 of 30 exits. Long-lived powershell/cmd are reported. `vssadmin delete shadows` is the case that matters (shadow_delete_ct can never fire if the start is not seen). | ClickHouse query on the probe run; code read: parsing, queue and divergence detector do not drop it | OPEN, cause not located. Next: on ORIONX read the collector log counters (raw_process vs parsed vs forwarded) while launching the probe. Owner: needs the PC. |
| LC-03 | The Linux agent sends nothing in quiet windows (116 of 284 empty), so the Linux set under-represents idle behaviour; we drop silent windows rather than call them benign. | window coverage count | Documented. Needs an agent heartbeat (or a gateway liveness signal) to tell quiet from down. |
| LC-04 | Admin scripts score like attacks. | all benign false positives in the test split came from the admin workload | Needs more and more varied admin data before any threshold is trusted. |

Do not call the detector validated on Windows ransomware or shadow-copy deletion until LC-01/LC-02 are closed and the capture is repeated.
