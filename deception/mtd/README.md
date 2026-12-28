# C3: Moving Target Deception
Owner: Keerthivahanan

# STATUS (corrected 28 Dec 2026): `decoy_identity.py` IS wired: the canary HTTP face takes its Server banner and hostname from it and rotates on an HMAC schedule (canary/server.py). `rotator.py`, `topology_decoys.py` and `wireguard_announce.py` are code with no service; the WireGuard announcer is tested offline only.
## Files:
- rotator.py — DeceptionAsset rotation scheduling (HMAC-jittered), confirmed working
- topology_decoys.py — TopologyDecoyManager (ARP/mDNS flooding), confirmed logic works, needs `subprocess`-level network testing
- wireguard_announce.py — MTDAnnouncement over WireGuard, needs WireGuard interface (wg-ghostit) set up before live testing

## Deployment note:
Added to docker/Dockerfile.canary build July 13, 2026 (was previously
never copied into the container despite files existing and being
code-complete).

## SSH honeypot banner rotation (28 Dec 2026 wiring, opt-in)
`deception/honeypots/ssh_honeypot.py` now rotates the banner it shows among five real OpenSSH version strings, one per period (default 24 h), chosen by an HMAC of the period number under `GHOST_MTD_SECRET` (hex, at least 16 bytes). No state is kept, so a restart shows the same banner. Off unless `GHOST_HONEYPOT_BANNER_ROTATE=1` AND the secret is set (owner action; the secret is not in any compose file). This is the only moving-target piece that runs in a service; IP/hostname rotation, topology decoys and the WireGuard announcer remain code without a service. Not proven against a real scanner.
