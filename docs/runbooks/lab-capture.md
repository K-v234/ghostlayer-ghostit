# Lab capture runbook (GIE: real, labelled data from your own machines)

**Purpose.** Produce the first dataset whose labels are *true*: the operator started each scenario, so the label is ground truth. Synthetic data cannot do this (see `docs/intelligence/DATASET_PLAYBOOK.md`).

**Safety.** Harmless simulations only. Everything stays in a temp folder (`/tmp/ghostlab`, `%TEMP%\ghostlab`), connects only to the machine itself, deletes nothing outside that folder. The "shadow copy" simulation runs a *copy of whoami.exe renamed vssadmin.exe*; it cannot delete a shadow copy. Do not run it on a customer machine. Keep this data separate from customer data. The agents keep running normally; detection and GCRF stay as they are (`GCRF_ACTIONS_ENABLED=false`).

**Why this is higher quality**
- Benign work includes the loud kinds (builds, backups, admin scripts, patching) so the model learns "busy is not malicious".
- 3 rounds x every scenario, 90 s each, two operating systems, so a result is not one lucky run.
- Labels come only from periods you declared. Time between periods is dropped, the 30 s after every run is `uncertain`, a window where the agent sent nothing is dropped (silence is not benign), windows with telemetry loss or clock skew are dropped, replayed events are de-duplicated.
- Splits are by scenario run, and whole families can be held out (`splits.py`), so you can measure on an attack kind the model never saw.

## 1. Linux (VM) - about 55 minutes
Do not use the VM for other work while it runs. In a **second** VM window (the first stays free):
```
cd ~/ghostlayer-ghostit && git pull -q --ff-only origin main
bash scripts/lab/capture_linux.sh vm-test --rounds 3
```
`vm-test` must equal the machine id in `ghost_events.machine_id`. Check first: `docker exec ghostlayer-ghostit-clickhouse-1 clickhouse-client --query "SELECT DISTINCT machine_id FROM ghostit.ghost_events WHERE received_dt > now() - INTERVAL 1 HOUR"`.

## 2. Windows (ORIONX) - about 45 minutes
Normal (not elevated) PowerShell, nothing else running. Copy `scripts\lab\capture_windows.ps1` the same way as the other scripts (VM file server -> `curl.exe`), then:
```
.\capture_windows.ps1 -HostId win-test-01 -Rounds 3
```
Run Linux and Windows one after the other. NEVER together: the VM and ORIONX are one physical machine, and each capture disturbs the other.

### 2b. Windows quiet baseline and the evaluation (28 Dec 2026)
The 3-minute baseline inside `capture_windows.ps1` is only enough to label the run. To learn what normal looks like, record a long quiet baseline first, with the PC left alone and the VM idle:
```
.\baseline_windows.ps1 -HostId win-test-01 -Minutes 150
.\capture_windows.ps1 -HostId win-test-01 -Rounds 4 -SkipBaseline
```
Windows has five attack simulations (bulk file modify, beacon, slow beacon, shadow-copy delete, built-in-tool chain). Failed-logon and privilege scenarios have no Windows counterpart because the Windows agent sends no such events; do not read their absence as "detected nothing".
Evaluate with the same tool as Linux, naming the platform (export the baseline and the capture as in step 3, one log file for each):
```
python3 -m model_pipeline.gie.family_eval --host win-test-01 --platform windows --train-events BASE_EVENTS --train-capture BASE_LOG --eval-events EVAL_EVENTS --eval-capture EVAL_LOG
```
The numbers are for this one PC. Windows needs at least three machines before any result is more than a first look.

### 2c. Windows evaluation with interpreter and workload diversity (29 Dec 2026)
Why: with five PowerShell attacks and a baseline that never ran PowerShell, "PowerShell is rare here" alone looked like detection. This set runs the same five behaviours (bulk file modify, beacon, slow beacon, built-in-tool chain, shadow-copy delete) from cmd, Windows Script Host (VBScript) and an installed Python, keeps PowerShell as the comparison, and adds legitimate work that uses the same tools (a monitoring agent's fixed-interval health check to a LAN address, which is what a slow beacon looks like at flow level, admin diagnostics, tar, robocopy and xcopy, an updater, a sync client, batch and python builds, curl and python network calls, a WSH inventory script). All of it is harmless: lab folder only, loopback or this PC's own address, a copy of whoami.exe in place of any real tool.
Every scenario has an interpreter and a split (`model_pipeline/gie/scenarios_windows_v2.json`). **dev** scenarios are for developing and tuning. **test** scenarios differ in size, timing, names and tools and are run ONCE against a frozen scorer version: if anyone looks at test results and then changes a scorer, feature or threshold, those variants are no longer independent and new ones must be written.

1. On the VM: `cd ~/ghostlayer-ghostit/scripts/lab && python3 -m http.server 8099 --bind 192.168.154.130`. On the PC: download `fetch_lab_scripts.ps1` from that server, then `powershell -ExecutionPolicy Bypass -File .\fetch_lab_scripts.ps1 -Server http://192.168.154.130:8099`. It checks every file against `WINDOWS_MANIFEST.sha256` and refuses on any mismatch. Stop the server afterwards (Ctrl+C).
2. Self-test, no log written: `.\capture_windows.ps1 -HostId win-test-01 -SelfTest`. Every workload runs once and is reported ok / FAIL / BLOCKED (for example no Python, no curl.exe, a proxy that stops the loopback connection). Fix or accept what is BLOCKED before spending hours: a blocked scenario is skipped and listed in `skipped.txt`, never faked.
3. Working-day baseline (the PC is used normally for 8 hours; run nothing lab-related): `.\baseline_windows.ps1 -HostId win-test-01 -Minutes 480 -Mode workday -Out $env:USERPROFILE\ghostlab_baseline_day`.
4. Development capture, then (later, after the scorers are frozen) the test capture, each with its own `-Out` so the logs never mix: `.\capture_windows.ps1 -HostId win-test-01 -Suite dev -Rounds 3 -Secs 60 -SkipBaseline -Out $env:USERPROFILE\ghostlab_dev` (about 4 hours, 44 scenarios) and `... -Suite test ... -Out $env:USERPROFILE\ghostlab_test` (about 2.5 hours). Windows and Linux captures never run together; the lab folder must be named `ghostlab` and, for these workloads, contain no space (use `-Work C:\Users\Public\Documents\ghostlab` if the user name has one).
5. Move the logs and export by EVENT time (3b), one command each. On the VM: `python3 scripts/lab/receive_logs.py --dest ~/ghostlab_dev --bind 192.168.154.130` (it exits when `capture.jsonl` and `resources.jsonl` have arrived, or after 15 minutes). On the PC: `.\send_logs.ps1 -Server http://192.168.154.130:8098 -From $env:USERPROFILE\ghostlab_dev`. Then on the VM: `~/gievenv/bin/python -m model_pipeline.gie.win_export --host win-test-01 --capture ~/ghostlab_dev/capture.jsonl --out ~/ghostlab_dev/events.jsonl` (it warns about half-hours with almost no events, events outside the period and an empty export). Same three commands for the working-day baseline: PC folder `ghostlab_baseline_day` (its log is also `capture.jsonl`), VM folder `~/ghostlab_day`.
5b. Look before evaluating: `~/gievenv/bin/python -m model_pipeline.gie.capture_check --host win-test-01 --events ~/ghostlab_dev/events.jsonl --capture ~/ghostlab_dev/capture.jsonl`. A scenario marked SILENT left no events: fix that workload first. Not an evaluation.
6. Evaluate, with the independence rule enforced: development `~/gievenv/bin/python -m model_pipeline.gie.win_eval dev --base ~/ghostlab_day --run ~/ghostlab_dev` (writes `dev.json`). Final, once per frozen scorer version: `... win_eval test --base ~/ghostlab_day --run ~/ghostlab_test --dev-json ~/ghostlab_dev/dev.json`. The runner puts `family_eval` flags together for you (blocks baseline split, `--splits`, resources, `--compare`), refuses missing files, and records the scorer code hash in `test_runs.jsonl` after the report printed; a second test run with the same code is refused unless you give `--allow-rerun-reason` (logged). The tool still refuses when the training and evaluation periods overlap (inside a 30 s guard) or are one file.
7. Read the report as: false alarms per day per scorer (budget and leave-one-workload-out views), recall per attack family and per interpreter, window precision and recall, detection latency (15 s resolution, measured from the declared run start), thresholds and calibration, incident counts, agent CPU and memory on the PC, scoring cost, and the comparison block (REGRESSION / NOT AN IMPROVEMENT / MORE FALSE ALARMS). Window precision depends on how many attack windows the lab declared and does not transfer to a real day: use it to compare scorers, not as a promise.

What this still cannot show: one PC, one user, one baseline day; a scenario that is BLOCKED here says nothing; the PowerShell scenarios run inside the runner's own process while cmd, WSH and Python start child processes, so process-start features see them differently (a real difference between those interpreters, but a difference that is not only the interpreter's behaviour).

## 3. Export the events (VM, after both finish)
Take the first and last `t` from the capture logs (`head -1` / `tail -1` of each `capture.jsonl`, minus/plus 60 s), then:
```
docker exec ghostlayer-ghostit-clickhouse-1 clickhouse-client --query "SELECT toUnixTimestamp(received_dt) AS wall,ts,type,comm,args,file,daddr,dport,pid,ppid,uid,machine_id,agent,customer_id,event_uuid,boot_id,monotonic_sequence,proc_start_ns,parent_start_ns,coalesced FROM ghostit.ghost_events WHERE machine_id IN ('vm-test','win-test-01') AND received_dt BETWEEN toDateTime(START) AND toDateTime(END) ORDER BY received_dt FORMAT JSONEachRow" > ~/ghostlab_capture/events.jsonl
cat ~/ghostlab_capture/capture.jsonl  # the Windows log: copy it over with the file server, append to this file
```
Keep `coalesced` in the export: the agent merges repeated identical events into one row that stands for n occurrences, and the live detector counts n. Without it a lab window counts rows and the live window counts occurrences (28 Dec: live network_conn_rate was 15-25x the lab value for the same traffic, LC-22). Replace START/END with epoch seconds. `wall` (the time the platform received the event) places each event in a window: the Linux agent's own `ts` is a boot-relative clock, not an epoch time. Both machines' `capture.jsonl` go into one file.

### 3b. Windows export: use the event time, and mind old sessions
The query above places events by RECEIVE time, which is right for the Linux VM and wrong for Windows. The Windows agent keeps events on disk while the platform is off or unreachable and delivers them all when it returns (29 Dec 2026: 2.5 hours of events arrived in one burst, with no gaps). Placed by receive time they pile into one window and the baseline is wrong. Windows `ts` is an epoch time in nanoseconds, so place by that, selecting the same columns and filtering by event time:
```
docker exec ghostlayer-ghostit-clickhouse-1 clickhouse-client --query "SELECT intDiv(ts,1000000000) AS wall,ts,type,comm,args,file,daddr,dport,pid,ppid,uid,machine_id,agent,customer_id,event_uuid,boot_id,monotonic_sequence,proc_start_ns,parent_start_ns,coalesced FROM ghostit.ghost_events WHERE machine_id='win-test-01' AND intDiv(ts,1000000000) BETWEEN START AND END ORDER BY wall FORMAT JSONEachRow" > ~/ghostlab_win/eval_events.jsonl
```
Run it once for the baseline period and once for the evaluation period. Check the result before using it: events per 30 minutes should be roughly even across the period, and the first and last `wall` must lie inside START and END.

`capture_windows.ps1` APPENDS to an existing `capture.jsonl`, so a log can hold an older session. Before evaluating, keep only the lines whose `t` falls inside this session (the first `baseline_start` of the session to the last `run_end`) in a new file; do not edit the original.

## 4. Build the dataset (sandbox or VM, no network needed)
```
python3 -m model_pipeline.gie.capture --events ~/ghostlab_capture/events.jsonl --capture ~/ghostlab_capture/capture.jsonl --out ~/ghostlab_capture/dataset --id gie-lab-v1
```
Export identity columns (`boot_id`, `monotonic_sequence`, `proc_start_ns`, `parent_start_ns`, `uid`, `dport`, `agent`, `customer_id`) and `coalesced` with every row: a stored 0 or empty value means UNKNOWN, and without these columns a process instance and stream gaps cannot be checked from the export. The capture loader reads named keys only, so the extra keys change nothing in a dataset built from the export. `telemetry/stored_adapter.py` reads these rows into the event contract; `scripts/programme/capture_audit.py` reports how often each is missing.

It prints what it kept and why it dropped the rest. Check `dropped`: large `no_events_from_host` or `degraded_window` means the capture itself had a gap; rerun that round instead of using it. The manifest says `source_kind: observed_lab`, `claims_allowed: true`, and lists its limits.

## 5. What you may and may not conclude
- You may measure detection per scenario family on **held-out runs** and **held-out families** (the bench harness, `EVALUATION_PROTOCOL.md`).
- You may not call the result production accuracy: two machines, harmless simulations, one operator. It is the first honest number, not the final one.
- Nothing is promoted automatically. A candidate model trained from this goes through shadow mode and a signed human approval (`MODEL_GOVERNANCE.md`), and the release policy with numeric thresholds is yours to set.
- Event fields the agents do not send today (byte counters, per-write entropy, exec flags) are *unobserved*, not zero, so those features stay out of the numbers. That limit is recorded in the dataset, not hidden.
