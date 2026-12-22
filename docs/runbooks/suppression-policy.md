# Tenant suppression policy

Marks alerts that are known to be harmless for one tenant. Nothing is dropped: a marked alert is still published and stored with
`suppressed=true`, `suppressed_by` and `suppressed_reason`; only the incident bridge skips it (no incident, no isolation proposal).

## Rules (enforced in `detection/suppression.py`)
- Two valid signatures from two different approvers are required. One approver cannot change it.
- Each entry has an exact tenant, one exact rule, an owner, a reason and an expiry of at most 90 days. No wildcards.
- Never suppressible: ransomware, C15, canary, honeypot, tamper, credential, exfiltration/C20, telemetry/shed rules.
- A lower serial than the highest accepted is refused. A broken edit keeps the previous policy. Expired entries stop on their own.

## Use (each approver, on their own machine)
    python -m detection.suppression keygen ~/sup_alice.key alice approver_trust.json   # once per approver; share only the trust file
    python -m detection.suppression sign policy.json ~/sup_alice.key alice             # each approver signs the same policy.json
    python -m detection.suppression verify policy.json approver_trust.json
Policy file: `{"policy": {"version":1,"serial":N,"entries":[{"id","tenant","rule","owner","reason","created","expires", optional "machine"/"file_contains"/"file_prefix"}]}}`
(times like `2026-12-22T00:00:00Z`). Raise `serial` for every change.

## Deploy
Put `policy.json` and the trust file where the detection container can read them, and set `GHOST_SUPPRESSION_FILE`,
`GHOST_SUPPRESSION_TRUST` (default /etc/ghostit/suppression_trust.json) and `GHOST_SUPPRESSION_STATE` (a writable file that remembers the highest serial).
Unset = feature off. Check the detection log for `suppression policy loaded`.
