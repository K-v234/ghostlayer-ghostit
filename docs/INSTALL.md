# Ghost IT: installing the endpoint agent

State on 24 Dec 2026: this guide installs the agent on x86_64 Linux. A Windows 11 agent runs on one lab PC (enrolled by hand, with a signed release); it has no customer installer, no code-signing certificate and has not been installed on a clean Windows machine, so Windows is a lab capability, not a supported install. The Windows steps used in the lab are in `docs/runbooks/windows-account.md`, `windows-isolation.md` and `windows-watch-extra.md`. This guide covers the Linux endpoint. A server install on a clean machine has not been tested yet (see "Not yet proven").

## Before you start
- Linux x86_64 with systemd, run as root. The kernel should expose BTF (`/sys/kernel/btf/vmlinux`); the installer warns if not.
- An enrollment folder for this endpoint, made on the server host with `scripts/onboard_tenant.sh` (see ADMIN_GUIDE.md). It holds the CA certificate, the endpoint certificate and key, and the signed command-trust files. The key is secret: move the folder over a secure channel and delete the copy on the server.
- The release files: `ghostit-agent-linux-amd64`, `ghost_agent.bpf.o`, `SHA256SUMS`, `SHA256SUMS.cosign.bundle`. The installer checks the signature and hashes; see `customer-verification.md` to check them by hand.
- The address of the gateway (port 9443) and of the control service (port 9444) that the endpoint can reach.

## Install
Run on the endpoint, from the folder holding `install.sh`:

    sudo GHOST_RELEASE_DIR=/path/to/release GHOST_ENROLL_DIR=/path/to/enrollment \
         GHOST_CUSTOMER_ID=<tenant> GHOST_ENDPOINT_ID=<endpoint> \
         GHOST_GW_URL=https://<gateway>:9443 GHOST_CONTROL_URL=https://<control>:9444 \
         ./install.sh install

Optional settings: `GHOST_ISOLATION_ALLOW=ip[/prefix],...` keeps extra addresses reachable while the machine is network-isolated (for example the administrator's jump host); the control service and the gateway always stay reachable. `GHOST_ALLOW_UNSIGNED=1` skips signature checking and is for a lab only.

## Check that it works
- On the endpoint: `systemctl status ghostit-agent` and `journalctl -u ghostit-agent -n 50`.
- On the server: the endpoint appears in the dashboard endpoint list and in `control.cli endpoints` after its first connection, and its events show up in the dashboard.

## Remove
`sudo ./install.sh uninstall` removes the service and program files and keeps `/etc/ghostit/agent` (certificates and trust) and `/var/lib/ghostit` (the local outbox) so a reinstall resumes. Delete those two folders by hand for a full removal.

## Tuning (set with a systemd drop-in, then restart the agent)
- `GHOST_STD_CHANNEL`: slots for standard-priority events waiting to be sent (default 10000, range 1000 to 1000000). Critical events never use it and the agent does not drop them itself: when the critical channel is full the reader waits and counts the wait in the log (`critical channel full`). A reader that waits for long can let the kernel ring buffer overflow, and events can be lost there. This has not been load-tested yet, so it is not a guarantee. On the test VM it is 100000 (drop-in in `scripts/systemd/ghostit-agent.service.d/stdchannel.conf`, with the measurements in its header).
- `GHOST_RATE_LIMIT_PER_PID`: events per second per process before extra events are folded into counted summary events (default 1000 on the test VM).

## Not yet proven
- A supported Windows install: clean-machine install, code-signed binaries, installer and enrolment for customers.
- Installing a bundle made by `onboard_tenant.sh` on a second real machine.
- Installing the server side on a clean machine.
- Upgrading an installed agent in place.

## Container monitoring list

The container alerts (down, unhealthy, restarting) only watch the containers named in `/etc/ghostit/expected-containers.list`. A container that is not in that list raises no alert when it stops. The repo keeps the reference list in `scripts/expected-containers.list`.

    sudo install -m 644 scripts/expected-containers.list /etc/ghostit/expected-containers.list
    sudo systemctl start ghostit-container-state.service
    bash scripts/check_expected_containers.sh

The check prints every running container that is not listed and every listed container that is not running, and exits 1 if there is any difference. Run it after adding a service; add the new container name to `scripts/expected-containers.list` and install the file again.
