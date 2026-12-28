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
Run Linux and Windows one after the other, or together if you leave both alone.

## 3. Export the events (VM, after both finish)
Take the first and last `t` from the capture logs (`head -1` / `tail -1` of each `capture.jsonl`, minus/plus 60 s), then:
```
docker exec ghostlayer-ghostit-clickhouse-1 clickhouse-client --query "SELECT toUnixTimestamp(received_dt) AS wall,ts,type,comm,args,file,daddr,pid,ppid,machine_id,event_uuid,coalesced FROM ghostit.ghost_events WHERE machine_id IN ('vm-test','win-test-01') AND received_dt BETWEEN toDateTime(START) AND toDateTime(END) ORDER BY received_dt FORMAT JSONEachRow" > ~/ghostlab_capture/events.jsonl
cat ~/ghostlab_capture/capture.jsonl  # the Windows log: copy it over with the file server, append to this file
```
Keep `coalesced` in the export: the agent merges repeated identical events into one row that stands for n occurrences, and the live detector counts n. Without it a lab window counts rows and the live window counts occurrences (28 Dec: live network_conn_rate was 15-25x the lab value for the same traffic, LC-22). Replace START/END with epoch seconds. `wall` (the time the platform received the event) places each event in a window: the Linux agent's own `ts` is a boot-relative clock, not an epoch time. Both machines' `capture.jsonl` go into one file.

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
