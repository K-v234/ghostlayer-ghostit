# Scoring on public data (offline; nothing here touches live scoring)

Why: our numbers so far come from our own harmless simulations. A public dataset is data we did not write, with attack periods documented by someone else.

## Datasets (checked 27 Dec 2026 from public pages; verify licence and format yourself before use)
- **ATLASv2**: two Windows 7 32-bit VMs, a benign period then an attack day with ten scenarios; logs include Sysmon, Windows Security audit, Carbon Black, DNS. The arXiv paper lists CC BY 4.0; read the dataset page's own licence before using. Sysmon is the source this adapter reads. NOTE: Windows 7 on 32-bit, not Windows 10; our Windows agent is not the collector here, so this tests the FEATURES and models on someone else's telemetry, not the agent.
- **DARPA OpTC**: about 1 TB of eCAR records from Windows 10 hosts, hosted on Google Drive, released as public domain by DARPA; labels need the red-team timeline and the corrected version from Inria. eCAR is NOT Sysmon: it needs its own adapter (not written).
- **RADAR**: ransomware dataset built from 413k Sysmon events, but published mostly as engineered features (48 Sysmon attributes plus 19 engineered), not the raw events our extractor needs. Not usable with this adapter until raw events are available.

## Steps
1. Download on a machine with access (the sandbox cannot reach these hosts). Keep customer data and public data separate.
2. Write `intervals.json` from the dataset's own documentation: benign periods and attack periods per host. Never guess an attack period.
3. `python3 -m model_pipeline.gie.public_adapter --sysmon FILE... --intervals intervals.json --out OUT` (Sysmon JSON lines, in time order per file).
4. `python3 -m model_pipeline.gie.capture --events OUT/events.jsonl --capture OUT/capture.jsonl --catalogue OUT/catalogue.json --source-kind public --license "<licence text>" --out DS --id <id>`
5. `python3 -m model_pipeline.gie.bench run --dataset DS --out BENCH`

## What you may conclude
Detection and false-alarm numbers on that dataset, per attack family, with the benchmark's intervals. Not production accuracy: different OS, different telemetry source, labels come from interval boundaries (background activity inside an attack window is labelled malicious). Features that the Sysmon mapping cannot supply (byte counts, entropy, auth failures) stay unobserved, not zero.

## ATLASv2 (XML) shortcut
The ATLASv2 archive holds Sysmon as XML: `data/{benign,attack}/{h1,h2}/sysmon/*.xml`, one file per benign day and per attack scenario (s1-s4 on h1, m1-m6 on both hosts). Extract only the `sysmon` folders, then:
`python3 -m model_pipeline.gie.public_adapter --atlas <root holding data/> --out OUT` and continue from step 4 above (`--source-kind public --license "<licence text>"`).
Use `--attack-times docs/intelligence/public/atlasv2_attack_times.json` (the dataset's own Table 2). Without it each file is one whole-file run, which labels the boot footprint at the start of every attack log as malicious and gives falsely good detection. With it only the documented interval becomes malicious, benign days are merged, de-duplicated and cut at the first attack. Check the dataset's licence before use (not verified).

## ATLASv2 Security log (the useful one)
The Sysmon files hold only event 1 (process create) and 5 (process terminate): no network, no file events. The Security log (`msft-security`) has 4688 process create, 5156 network connections and the dataset's own per-event ground truth. The files are 200-540 MB, so filter them on the machine that has the archive (keep 4688 and 5156 only; fields: id, t, rec, host, pid, ppid, exe, cmd, dir, src, dst, dport, proto; copy the `groundtruth` files), read in chunks (a whole-file read runs out of memory), then:
`python3 -m model_pipeline.gie.public_adapter --atlas-security <folder with benign/ and attack/> --out OUT` and continue from step 4 above.
