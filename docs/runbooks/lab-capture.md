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

## 3. Export the events (VM, after both finish)
Take the first and last `t` from the capture logs (`head -1` / `tail -1` of each `capture.jsonl`, minus/plus 60 s), then:
```
docker exec ghostlayer-ghostit-clickhouse-1 clickhouse-client --query "SELECT toUnixTimestamp(received_dt) AS wall,ts,type,comm,args,file,daddr,pid,ppid,machine_id,event_uuid,coalesced FROM ghostit.ghost_events WHERE machine_id IN ('vm-test','win-test-01') AND received_dt BETWEEN toDateTime(START) AND toDateTime(END) ORDER BY received_dt FORMAT JSONEachRow" > ~/ghostlab_capture/events.jsonl
cat ~/ghostlab_capture/capture.jsonl  # the Windows log: copy it over with the file server, append to this file
```
Keep `coalesced` in the export: the agent merges repeated identical events into one row that stands for n occurrences, and the live detector counts n. Without it a lab window counts rows and the live window counts occurrences (28 Dec: live network_conn_rate was 15-25x the lab value for the same traffic, LC-22). Replace START/END with epoch seconds. `wall` (the time the platform received the event) places each event in a window: the Linux agent's own `ts` is a boot-relative clock, not an epoch time. Both machines' `capture.jsonl` go into one file.

### 3b. Windows export: use the event time, and mind old sessions
The query above places events by RECEIVE time, which is right for the Linux VM and wrong for Windows. The Windows agent keeps events on disk while the platform is off or unreachable and delivers them all when it returns (29 Dec 2026: 2.5 hours of events arrived in one burst, with no gaps). Placed by receive time they pile into one window and the baseline is wrong. Windows `ts` is an epoch time in nanoseconds, so place by that, selecting the same columns and filtering by event time:
```
docker exec ghostlayer-ghostit-clickhouse-1 clickhouse-client --query "SELECT intDiv(ts,1000000000) AS wall,ts,type,comm,args,file,daddr,pid,ppid,machine_id,event_uuid,coalesced FROM ghostit.ghost_events WHERE machine_id='win-test-01' AND intDiv(ts,1000000000) BETWEEN START AND END ORDER BY wall FORMAT JSONEachRow" > ~/ghostlab_win/eval_events.jsonl
```
Run it once for the baseline period and once for the evaluation period. Check the result before using it: events per 30 minutes should be roughly even across the period, and the first and last `wall` must lie inside START and END.

`capture_windows.ps1` APPENDS to an existing `capture.jsonl`, so a log can hold an older session. Before evaluating, keep only the lines whose `t` falls inside this session (the first `baseline_start` of the session to the last `run_end`) in a new file; do not edit the original.

## 4. Build the dataset (sandbox or VM, no network needed)
```
python3 -m model_pipeline.gie.capture --events ~/ghostlab_capture/events.jsonl --capture ~/ghostlab_capture/capture.jsonl --out ~/ghostlab_capture/dataset --id gie-lab-v1
```
It prints what it kept and why it dropped the rest. Check `dropped`: large `no_events_from_host` or `degraded_window` means the capture itself had a gap; rerun that round instead of using it. The manifest says `source_kind: observed_lab`, `claims_allowed: true`, and lists its limits.

## 5. What you may and may not conclude
- You may measure detection per scenario family on **held-out runs** and **held-out families** (the bench harness, `EVALUATION_PROTOCOL.md`).
- You may not call the result production accuracy: two machines, harmless simulations, one operator. It is the first honest number, not the final one.
- Nothing is promoted automatically. A candidate model trained from this goes through shadow mode and a signed human approval (`MODEL_GOVERNANCE.md`), and the release policy with numeric thresholds is yours to set.
- Event fields the agents do not send today (byte counters, per-write entropy, exec flags) are *unobserved*, not zero, so those features stay out of the numbers. That limit is recorded in the dataset, not hidden.
