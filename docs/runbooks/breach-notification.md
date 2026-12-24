# Breach notification to the data protection officer (CMP-04)

**State on 24 Dec 2026: built and unit-tested, NOT run live, and OFF by default.** Turn it on only after the notice wording and the two switches have been reviewed by whoever answers for the legal side. A notice to a regulator or a DPO cannot be taken back.

## What happens when it is on
1. A named person gives an incident of their own tenant the verdict **true positive** in the dashboard.
2. If the incident is **high or critical**, the tenant has an address in the DPO list, and the incident has no breach record yet, a pending record is created (`breach_records`, due in 72 hours). Nothing else registers a breach: not a detection, not a score, not a false-positive or unknown verdict.
3. A timer runs `compliance/breach_send.py` every 15 minutes. It emails each pending record to the DPO; a failed delivery stays pending and is retried, and a copy goes to the fallback file. If any record is still pending after a pass, the systemd unit shows as failed.

The verdict says "this was a real incident". It does not say personal data was affected. The record's summary says so, and the email text in `compliance/breach_notifier.py` (`_send_notification`) is the part to have reviewed.

## Switches (all off unless set)
| Setting | Meaning |
|---|---|
| `GHOST_BREACH_REGISTER=1` | a true-positive verdict can record a pending breach |
| `GHOST_BREACH_SEND=1` | the sender may email pending records (with it off, a pass only prints how many are waiting) |
| `/etc/ghostit/dpo.json` | `{"<tenant id>": "dpo@example.com"}`; a tenant without an entry registers nothing |

SMTP: `GHOST_SMTP_HOST`, `GHOST_SMTP_PORT`, `GHOST_SMTP_FROM`, `GHOST_SMTP_STARTTLS`, `GHOST_SMTP_USER`, `GHOST_SMTP_PASSWORD` (the password stays in `.env`, never in a chat or a ticket).

## Turn it on (when approved)
1. Create `/etc/ghostit/dpo.json` (owner root, mode 0644; it holds addresses only).
2. Add `-f docker-compose.breach.yml` to dashboard-api's compose file list (read the list from the container's labels; recreate only that service; never `--remove-orphans`), with `GHOST_BREACH_REGISTER=1` set. Register first, leave `GHOST_BREACH_SEND` at 0, and look at what accumulates: `select breach_id, incident_id, customer_id, severity, notified from breach_records order by detected_at desc`.
3. Install the timer: copy `scripts/systemd/ghostit-breach-send.{service,timer}` to `/etc/systemd/system/`, `scripts/breach_send.sh` to `/opt/ghostit/scripts/`, `systemctl daemon-reload`, `systemctl enable --now ghostit-breach-send.timer`.
4. Dry check: `sudo /opt/ghostit/scripts/breach_send.sh` prints `breach sending is OFF ... N pending, nothing sent`.
5. Only then set `GHOST_BREACH_SEND=1` and recreate dashboard-api. Test the first real send against a mailbox you own (a DPO list entry pointing to yourself).

## Turn it off
Set both switches to 0 and recreate dashboard-api; pending records stay in the table and nothing leaves the platform.
