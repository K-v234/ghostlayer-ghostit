# GIE shadow mode on the lab VM (candidate scores next to the live detector, log only)

What it is: the detector scores each machine's 15-second window a second way (candidate `feature_calibrated_z`, schema v4, fitted offline on lab/public
windows) and writes both scores to `/var/lib/ghostit/shadow/shadow_log.jsonl`. It cannot change an alert, a score, a baseline or an action
(`detection/behavioral/shadow_tap.py` imports nothing from gcrf, control or the alert path; a test checks that). It is NOT activation: nothing is signed
or promoted, and a candidate here is not a detector we trust.

Limits to read before looking at the numbers: the candidate was fitted on windows from our own simulations plus benign lab workloads; scope is the whole
machine (the Linux VM also runs the platform, so its baseline includes platform noise); live windows are the real traffic, so a "flag" without a human look is
only a disagreement with the live model, not a detection.

## Switch on (VM terminal, one block at a time)
1. Pull the code and redeploy detection (`~/redeploy.sh ghostit-detection`); the shadow directory is mounted but empty, so the tap stays off.
2. Fit a candidate per platform from a dataset built with `capture --schema v4 --scope host`:
   `PYTHONPATH=~/ghostlayer-ghostit ~/gievenv/bin/python -m model_pipeline.gie.shadow_train --dataset ~/ghostlab_capture5/ds4_host --platform linux --out /var/lib/ghostit/shadow/linux.json`
   (`ds4_host` is the Linux capture-5 host dataset. Windows needs its own host dataset built from the Windows capture with `--schema v4`; until that exists the Windows machine is logged as `unavailable`, never as 0).
3. `echo "vm-test=linux,win-test-01=windows" | sudo tee /var/lib/ghostit/shadow/platforms` then `sudo touch /var/lib/ghostit/shadow/ENABLED`. The tap notices within 5 s; no restart.
## Switch off
`sudo rm /var/lib/ghostit/shadow/ENABLED` (stops within 5 s). Delete the .json files to remove the candidate.
## Read it
`python3 -m model_pipeline.gie.shadow_report --log /var/lib/ghostit/shadow/shadow_log.jsonl` (how often candidate and live disagree, per machine, unavailable windows counted separately).


The detection container runs as uid 1000: the shadow folder must be owned by it (`sudo chown 1000:1000 /var/lib/ghostit/shadow`), or the tap cannot write its log and fails silently (found 28 Dec).
