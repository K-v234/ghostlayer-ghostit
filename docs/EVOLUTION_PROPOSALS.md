# Evolution proposals (directive section 11)

Status: generator built and tested; it has not been run on real lab signals yet.

`python3 -m model_pipeline.gie.evolution --signals signals.json --out proposals.md`

Input: a JSON file of measured weaknesses, each item naming its source: `misses` (scenario, recall, runs), `false_alarms` (scorer, per_day, budget), `telemetry_gaps` (sensor-health findings), `drift` (baseline-guard findings), `deception` (coverage report), `source_audit` (win_source_audit report).
Output: draft proposals in the directive's nine fields: problem, evidence, change, benefit, regressions, security, resources, evaluation, rollback.

Guarantees (each has a test):
- every proposal has all nine fields and at least one evidence item that names its source; validation refuses anything else;
- a proposal is always `draft` and `needs_human_decision`; the module imports only argparse, hashlib, json and dataclasses, so it cannot run a command, reach the network, merge, sign, deploy or train;
- "expected benefit" is a hypothesis with no number; nothing is invented, and bad input numbers give no proposal rather than a guess;
- deterministic (same signals, same ids and text), at most 20 per run; empty signals say that is not proof there are no weaknesses.

Not done: building the signals file automatically from the harness reports and the sensor, drift and deception findings (a small join script, best written once the first real dev-capture reports exist), and a person's review of the first batch of proposals.
