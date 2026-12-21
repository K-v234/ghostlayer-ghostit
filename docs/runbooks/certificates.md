# Certificates

Inventory (as root or from the timer; a normal user cannot read the agent certificate): `sudo /opt/ghostit/scripts/cert_expiry_check.sh`. It prints each certificate under `/etc/ghostit` with days left, and writes the metrics the alerts use (`/etc/ghostit/metrics/certs.prom`).

Renewal is automatic for the certificates listed in `/etc/ghostit/cert-renew.list` (agents below 10 days, gateway below 21 days) by the daily timer `ghostit-cert-renew.timer` (03:30). Not automatic: the federated-learning server certificate, the Kafka broker certificate and the CAs.

## Certificate expires within 7 days (`ghostit-cert-expiry-7d`)
Automatic renewal failed or does not cover that certificate (label `name` says which).
1. `journalctl -u ghostit-cert-renew.service -n 60 --no-pager`
2. Agent certificate: `sudo /opt/ghostit/scripts/rotate_agent_cert.sh <tenant> <endpoint>` (use `DRY_RUN=1` first). Gateway: `sudo /opt/ghostit/scripts/rotate_gateway_cert.sh` (also DRY_RUN=1 first).
3. Both scripts roll back by themselves on failure and keep backups in `~/ghostit-cert-rollback` or `/root/ghostit-cert-rollback`.
4. Re-check with `cert_expiry_check.sh`; the alert resolves within a few minutes.

## Certificate that is not renewed automatically expires within 21 days (`ghostit-cert-expiry-21d-manual`)
The federated-learning server certificate (`secrets/fl/server.crt`) is renewed by `scripts/rotate_fl_cert.sh` (the daily renewal job calls it for the `fl` line); if that job failed, run it by hand (`DRY_RUN=1` first). The broker certificate has no timer: rotate it by hand with `scripts/kafka_tls_rotate.sh` (see docs/KAFKA_TLS_ROTATION.md).

## Certificate check has not run for 36 hours (`ghostit-cert-check-stale`)
`systemctl status ghostit-cert-renew.timer ghostit-cert-renew.service`; `systemctl --failed`. If the timer is active but the exporter does not show the metrics, check `ls -l /etc/ghostit/metrics/` and that `ghostit-exporter` is running. Run the job by hand: `sudo systemctl start ghostit-cert-renew.service`.

## Certificate renewal failed (`ghostit-cert-renewal-failed`)
The last run reported a failed or impossible renewal and rolled back. Read `journalctl -u ghostit-cert-renew.service -n 80 --no-pager`, fix the cause (events not flowing, a missing certificate file, a container restart that failed), then run the matching rotate script by hand as above.

Notes: server certificates cannot be revoked; replaced agent certificates are added to `/etc/ghostit/revoked/revoked.txt`. Old private keys stay in the rollback folders until pruned by hand.
