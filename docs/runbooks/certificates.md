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

## Windows endpoint certificate (renewed by signing request, never automatic)
A Windows endpoint keeps its own private key, so the daily job above does not touch it: never put a Windows endpoint in `/etc/ghostit/cert-renew.list` (that list is for endpoints that run on the VM; the job would restart the VM's agent and revoke the Windows certificate). The expiry monitor still watches the copy of its certificate in `secrets/pki/agents/`, so the 21-day "manual" alert is the reminder to do this. Agent certificates last 30 days; start at 14 days left or earlier.

Needs `ghostit-pki.exe` in `C:\ProgramData\GhostIT\bin` (build it like `ghostit-controld`: `cargo build --release --target x86_64-pc-windows-gnu --bin ghostit-pki` in `agent/control`, and check the SHA256 on the PC against the build machine before first use). The certificate, key and CA paths below are the ones the sidecar and control client load (`GHOST_GW_CERT`, `GHOST_GW_KEY`, `GHOST_GW_CA` in their start scripts); read them there, do not guess.
1. On the PC, elevated PowerShell: `.\renew_cert.ps1 -Mode Status -CertPath <cert>` shows the days left. `.\renew_cert.ps1 -Mode Request` makes a new key (it stays in `C:\ProgramData\GhostIT\renewal`, readable by SYSTEM and Administrators only) and `new.csr`. The request holds no secret: copy it to the VM.
2. On the VM, as the CA owner: `scripts/sign_agent_csr.sh <tenant> <endpoint> new.csr 30 new.crt`. It takes only the public key from the request (a request that asks for another identity, a CA certificate or another name gets the correct identity anyway) and prints the new serial, its SHA256 and the serial of the certificate in use now. Copy `new.crt` to the PC.
3. On the PC: `.\renew_cert.ps1 -Mode Install -Tenant <tenant> -Endpoint <endpoint> -CertPath <cert> -KeyPath <key> -CaPath <ca> -NewCert <new.crt>`. It checks the certificate (chain, belongs to the new key, exactly the expected identity, client use only, at least 7 days), compares the start scripts with the paths given, backs up the old pair, swaps, restarts the sidecar and control client and requires both to stay up for 20 s; otherwise it puts the old pair back by itself. Compare the printed fingerprint with step 2 (the CA host writes it with colons, the PC with dashes).
4. On the VM: `scripts/revoke_agent_serial.sh <tenant> <endpoint> <old-serial> new.crt`. It refuses to run if the endpoint is silent, revokes the old serial and proves the endpoint is on the new certificate because its events keep arriving. If they stop it takes the revocation back at once: run `.\renew_cert.ps1 -Mode Rollback` on the PC and look at why. On success it records the new certificate for the expiry monitor (the old copy becomes `.crt.retired`, which the monitor ignores).
5. Delete the backup folder named at the end of step 3 on the PC once the renewal is confirmed (it holds the old private key).

While the services restart (about 30 to 60 s) the Windows agent's events wait or are dropped at the sidecar; plan it for a quiet moment. Tests: `agent/control` (`cargo test --lib pki`) covers the checks; the two shell scripts were run against a throwaway CA, including hostile requests and the undo path.
