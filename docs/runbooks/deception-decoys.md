# Passive decoys: SMB, RDP, MySQL, MSSQL

Extra listeners inside the existing `honeypot-ssh` container (same network, same spool, same broker login, same alert path as the SSH honeypot). They
accept a connection, read at most 256 bytes once, record who touched the port and what kind of probe it looks like, and close. They send **nothing**,
store **no payload** (only a 16-byte hex preview; for RDP the cookie username, sanitised), grant **nothing**. Any touch of these ports on a decoy host is a signal.
Alerts: `canary_hit:honeypot_smb|rdp|mysql|mssql`, method `decoy_probe`, at most 5 per source address per minute (the rest are counted, not sent).

## Turn on (VM, one block, only when the lab is idle)
```
cd ~/ghostlayer-ghostit && git pull --ff-only
ss -ltn | grep -E ':(445|3389|3306|1433) ' || echo "ports free"
export GHOST_DECOY_PORTS="smb=4450,rdp=3390,mysql=3307,mssql=1434"
# real ports on the LAN (optional, decide per port): export GHOST_DECOY_SMB_BIND=0.0.0.0:445   GHOST_DECOY_RDP_BIND=0.0.0.0:3389
~/redeploy.sh ghostit-honeypot-ssh
```
Default publish is loopback-only on high ports, so nothing is reachable from the LAN until you set a `*_BIND` variable.
## Turn off
`unset GHOST_DECOY_PORTS` then `~/redeploy.sh ghostit-honeypot-ssh` (the SSH honeypot keeps running).
## Check
`docker logs --tail 20 ghostit-honeypot-ssh` shows `decoy smb listening on 4450 (nothing is ever sent or granted)`. From another lab machine: `nc -vz VM_IP 445`, then look for the
canary alert in the dashboard / `ghost.alerts.deception.v1`.
## Limits
Low interaction: it will not fool a scanner that needs a real SMB or RDP handshake, and it learns nothing past the first bytes. Not measured against real scanners yet.
A host that really runs SMB/RDP/MySQL/MSSQL must not publish a decoy on that port. Avoid exposing decoys outside the isolated deception network.
