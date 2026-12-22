# Off-host backup, rebuild readiness, and locking the doors

Two scripts close the gaps listed in `docs/backup-restore.md` ("off-host copy") and the audit ("rebuild from scratch"). Neither changes the running platform.

## 1. Is a rebuild possible tonight? (read-only)
```
cd ~/ghostlayer-ghostit
bash scripts/ops/rebuild_readiness.sh
```
Lists, with ages and names only: the newest database backup, the backup key file, the last verified off-host copy, the sealed command keys, `.env`, `/etc/ghostit`, the code version, the compose file list, disk space. Exit 1 if anything needed is MISSING. Run it after every change to the backup set and before any planned maintenance.

## 2. Copy the encrypted backups off this machine
Dry run first (prints what would go, changes nothing):
```
bash scripts/ops/offhost_copy.sh --target USER@OTHERHOST:/path/ghostit        # or a mounted disk: --target /mnt/usb/ghostit
```
Then `--apply`. It copies the newest 8 database dumps (already AES-256 encrypted) and an encrypted bundle of the files in the config list, then checks every file with SHA-256 on the far side and exits 1 if one differs. Only on success it writes `~/.ghostit-offhost-last`, which `rebuild_readiness.sh` reads.
- `--config-list FILE` names the extra files for the bundle (one path per line). The default is only the repo `.env`. Decide with the team which files in `/etc/ghostit` a rebuild needs and list them; the script prints the names before it packs anything.
- **The backup key file is never copied by this script.** Keep one copy of `~/.ghostit-backup.key` somewhere that is neither this machine nor the same place as the copies (a password manager). Without it the copies cannot be opened.
- The ssh/rsync path needs key-based login to the other host and `rsync` on both ends. The local-folder path is tested; the ssh path has not been run against a real second host yet. Test it once with `--target` pointing at a throwaway folder on the other host before relying on it.
- To run it every night: `0 2 * * * cd ~/ghostlayer-ghostit && bash scripts/ops/offhost_copy.sh --target ... --apply >> ~/tr/offhost.log 2>&1`.
- ClickHouse events are not backed up here: they can be rebuilt from the Parquet archive (`scripts/archive_replicate.sh` has its own off-host target settings).

## 3. Rebuild drill (do once on a spare VM, write the real times below)
1. Fresh Ubuntu VM, install Docker, clone the repo at the version `rebuild_readiness.sh` reported.
2. Copy the off-host files over; decrypt the config bundle with the backup key (`openssl enc -d -aes-256-cbc -pbkdf2 -pass file:KEY < ghostit-config-*.tar.enc | tar -xf - -C /`).
3. Start the platform with the compose file list recorded on the old containers (`docs/runbooks/containers.md`), never with `--remove-orphans`.
4. Restore PostgreSQL from the newest dump (`docs/backup-restore.md`, "Restore into the live system"), then start the services.
5. Unseal the command keys with the HSM token and PIN (`scripts/gcrf_unlock.sh`, you type the PIN).
6. Check: endpoints check in, an event from a test PC reaches ClickHouse, the dashboard shows the incidents.

| Step | Measured time |
|---|---|
| copy off-host files to the new VM | not measured yet |
| restore PostgreSQL | not measured yet (a restore into a throwaway database took 2.4 s on 14 Dec 2026) |
| platform healthy and endpoints checking in | not measured yet |
| total | not measured yet |

Do not quote a recovery time to a customer until this table is filled by a real drill.

## 4. Close the published ports to the endpoint network
Gateway 9443 and the control plane 9444 listen on all interfaces; mTLS is the only gate. `scripts/ops/firewall_published_ports.sh` (header documents every option) puts rules in the Docker-safe chain for traffic from outside. Procedure, always with the automatic rollback:
```
sudo bash scripts/ops/firewall_published_ports.sh --iface ens33 --gateway-cidrs <where endpoints are> --control-cidrs <operator network>          # dry run, read the rules
sudo bash scripts/ops/firewall_published_ports.sh --iface ens33 --gateway-cidrs ... --control-cidrs ... --apply --rollback-in 120
# prove an endpoint still checks in and the dashboard still loads, then within 120 s:
sudo bash scripts/ops/firewall_published_ports.sh --confirm
```
Use the real address ranges of your endpoints and of the operators; a wrong range cuts them off, which is why the rollback timer exists. Add `--install-unit` with the same options only after `--confirm` has worked once.

## 5. Retire the old AWS pipeline (checklist; the host is outside this repo)
1. Find what still talks to it: on the old host, list established connections to its ingest port for a week; on every endpoint check the agent settings for the old address. Move any that remain to the gateway.
2. Rotate or delete the old key it accepts (the key that leaked in the repository history is already revoked on this platform; the old host is a separate place).
3. Stop the services (not the host) and watch for complaints for one week.
4. Snapshot the disk, then delete the host and its credentials.
No step here is automated: each is a change on a machine this repository does not control.
