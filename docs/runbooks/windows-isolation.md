# Windows network isolation

What it does: the Windows control client (`ghostit-controld`) handles `isolate_network` and `release_isolation` with the same signed, two-person-approved, fenced commands as Linux. Implementation: `agent/control/src/fwrules.rs` and `isolation.rs`.

How it isolates: six Windows Firewall BLOCK rules (names start `GhostIT-Isolation-`: in and out, IPv4 any protocol, IPv6 TCP and UDP). Their remote address is everything EXCEPT the management addresses (control service and gateway from the client's own configuration, plus `GHOST_ISOLATION_ALLOW`), loopback, link-local, multicast and broadcast. Block rules win over any allow rule, so existing "allow" rules (file sharing, remote desktop, apps) cannot leak traffic. The host's own firewall policy and rules are never read or changed; release deletes only our six rules.

Safety rules (same as Linux): management addresses must resolve or isolation is refused; every isolation has a deadline (default 1 h, max 24 h) after which the client removes it itself; fencing token must not be lower than the highest accepted; state is in `isolation.json` in the client's state folder, and the watchdog (every 10 s) re-applies missing rules until the deadline.

Known limits, on purpose and stated:
- ICMPv6 is not blocked (neighbour discovery needs it).
- A DHCP lease renewal goes to the DHCP server by unicast and is blocked; add the server to `GHOST_ISOLATION_ALLOW` if isolations may outlast half a lease.
- If Windows Firewall is switched off (or a profile is off), the rules do nothing. The external probe (`GCRF_ISOLATION_PROBE`) is the independent proof; `report_status` shows whether our rules exist, not whether the firewall service enforces them.
- The state folder must be writable only by SYSTEM and Administrators, otherwise a local user could change the saved deadline or allow list. Check: `icacls C:\ProgramData\GhostIT` (read it first; do not paste file contents).
- Needs the client to run as SYSTEM (netsh needs administrator rights). Built and unit-tested on Linux with a stand-in `netsh`; the first run on a real Windows machine is the first real test.

First real test (lab PC `win-test-01` only, with someone at the PC and a way to remove the rules by hand):
1. Pull and build `ghostit-controld.exe` on the VM, check its SHA256 on the PC, replace it as in the update steps for the control client.
2. On the PC, with the console open: `netsh advfirewall firewall show rule name=all | findstr GhostIT-Isolation` must print nothing.
3. Send one isolate command with a 120 second deadline through the normal signed path (never from a script that bypasses the approval). Expect: six rules listed by `netsh advfirewall firewall show rule name=GhostIT-Isolation-out-v4`, a ping to the gateway still works, a ping or browse to the internet fails, events keep arriving in ClickHouse for `win-test-01`.
4. Wait for the deadline: the rules disappear by themselves and the internet works again. Then repeat with an explicit release.
5. If anything locks you out: on the PC run `netsh advfirewall firewall delete rule name=GhostIT-Isolation-out-v4` (and the five other names: `-in-v4`, `-in-v6tcp`, `-in-v6udp`, `-out-v6tcp`, `-out-v6udp`).
