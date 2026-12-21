# Kafka broker certificate rotation

The Redpanda broker (kafka API, port 9094, SASL over TLS) serves `/etc/ghostit/kafka/tls/broker.crt`, signed by the Ghost IT Root CA
(`/etc/ghostit/secrets/pki/ca.crt`, valid to 2036). `scripts/pki.sh broker` issues a certificate valid for one year; `scripts/kafka_tls_rotate.sh` issues 730 days by default (`GHOST_BROKER_CERT_DAYS`). The one issued on 3 Dec 2026 ends on 3 Dec 2027.
Twelve containers trust the CA (`ca.crt`) and connect to `redpanda:9094`. Because the CA does not change, renewing the broker certificate needs no client restart.

## When
Renew at least 60 days before the end date (by early October 2027), or at once if the key may have leaked. Check the end date:

    sudo openssl x509 -in /etc/ghostit/kafka/tls/broker.crt -noout -enddate

## How (about two minutes, no downtime if Redpanda reloads by itself)
1. Dry run: issues and checks a new certificate in a temporary directory, installs nothing.

        bash scripts/kafka_tls_rotate.sh

2. Install:

        bash scripts/kafka_tls_rotate.sh --apply

   The script saves the old files in `/etc/ghostit/kafka/tls-backup-<time>` (mode 700), installs the new pair, and compares the fingerprint of the certificate the broker
   serves on `redpanda:9094` with the new one. If the broker did not reload by itself it stops and says so; then run `--apply --restart-if-needed`, which restarts the broker
   (clients reconnect; agents keep critical events in their local outbox) and rolls back by itself if the new certificate is not served afterwards.
3. Check the platform: `docker ps` shows 23 containers and none unhealthy; the container and pipeline alerts stay quiet.

## Undo

    bash scripts/kafka_tls_rotate.sh --rollback /etc/ghostit/kafka/tls-backup-<time>

## What this does not cover
- Replacing the CA itself (2036, or after a CA key leak): every container that mounts `ca.crt` (honeypot, canary, deception relay, gateway, gcrf, detection, archive writers, alert enricher, storage lane, ransomware lane) must be restarted after the new CA file is in place, and all broker, gateway, control and endpoint certificates must be reissued. Not rehearsed.
- The gateway and endpoint certificates are renewed by `ghostit-cert-renew`; this script is only for the broker.
- Old backup directories hold the previous private key: delete them after the new certificate has run for a day.
