# SNN shadow scorer (log-only)

A spiking-reservoir model scores each machine's 10-second buckets next to the live detector and writes its own log. It changes **nothing**: no
alert, score, threshold or model of the live detector. Not activation; the 26 Nov offline evaluation did NOT promote it (AUROC 0.960 against
0.988 for a plain Mahalanobis baseline on one machine). This run exists to get a fair, measured answer on current data.

Kill switch: `rm /var/lib/ghostit/shadow/ENABLED` (stops within 5 s; also stops the feature candidate). Remove only the SNN: `rm -r /var/lib/ghostit/shadow/snn`.

## Train (label-free, benign time only) — on the VM host, nothing else running
1. Extract 10-second counts for the quiet baseline period (counts an agent-merged event for the n it stands for):
   `PYTHONPATH=~/ghostlayer-ghostit ~/gievenv/bin/python -m snn.extract --since START --until END --machine vm-test --weighted --out ~/ghostlab_baseline/snn_features.tsv`
   (START/END are the `baseline_start` / `baseline_end` epochs in `~/ghostlab_baseline/capture.jsonl`). At least 500 buckets (about 83 minutes) are needed.
2. Fit: `... -m snn.train --features ~/ghostlab_baseline/snn_features.tsv --weighted --out /tmp/snnmodel`
   It prints the threshold (99.5th percentile of benign calibration scores) and writes `/tmp/snnmodel.json` + `.npz`.
   If lab attack runs are inside the data, add `--runs runs.jsonl`; buckets within 90 s of a run are dropped.
## Install
```
sudo mkdir -p /var/lib/ghostit/shadow/snn && sudo chown -R 1000:1000 /var/lib/ghostit/shadow
sudo cp /tmp/snnmodel.json /var/lib/ghostit/shadow/snn/model.json && sudo cp /tmp/snnmodel.npz /var/lib/ghostit/shadow/snn/model.npz
echo vm-test | sudo tee /var/lib/ghostit/shadow/snn/machines
sudo chown -R 1000:1000 /var/lib/ghostit/shadow/snn
touch /var/lib/ghostit/shadow/ENABLED
cd ~/ghostlayer-ghostit && git pull --ff-only && ~/redeploy.sh ghostit-detection      # first time only: the compose file now mounts the snn code
```
## Read
`python3 -m snn.shadow_report --log /var/lib/ghostit/shadow/snn/snn_shadow_log.jsonl`
With no attack running, every SNN flag is a false alarm, so the flag rate is the false-alarm rate. For detection, run a known lab attack and compare
flags inside the run window against flags outside it, and against what the live detector said (`live_alerts`).

## Limits
Fitted on one machine's benign time; applies only to machines named in `snn/machines`. Counts event rows or merged-event weights as recorded in the
model (`count_mode`); a model trained with `--weighted` must be fed the same way (the scorer follows the model's setting). Not validated against attacks until a labelled run is scored.
