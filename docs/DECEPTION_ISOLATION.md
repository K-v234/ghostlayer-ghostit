# Deception alert isolation

The canary and the SSH honeypot are the most exposed services in the platform, so their broker account is kept small.

What is configured (scripts/kafka_provision.sh, docker-compose.deception-topic.canary.yml and docker-compose.deception-topic.honeypot-ssh.yml, docker-compose.deception-relay.yml):

- Broker account `svc-deception` (used by the canary and the honeypot) may write only to `ghost.alerts.deception.v1`.
  It has no right on `ghost.alerts.v1`, the shared topic every customer console reads from.
- Broker account `svc-deception-relay` reads `ghost.alerts.deception.v1` and is the only account that moves those alerts into `ghost.alerts.v1`.
- The relay (lanes/deception_relay.py) rewrites every alert so `customer_id` is the one tenant it is configured for
  (`GHOST_RELAY_TENANT`). If the alert claimed a different tenant, the claim is kept in `relay_claimed_customer_id`.
  It also replaces `alert_id` with a tenant-bound id (prefix `dcp-`), so a forged id cannot overwrite or suppress a genuine alert.
- Input that is not a JSON object, or is larger than 64 KiB, is dropped and counted. Offsets are committed only after the broker acknowledged the republish.
- The source topic keeps alerts for seven days, so a relay outage does not lose them.

What this protects: a compromised honeypot or canary can raise noise for its own tenant, nothing more. It cannot plant alerts in another tenant's console.

Operating rules:

- One relay per tenant. A second tenant with its own deception stack needs its own topic pair, account and relay.
- Health: the container has a healthcheck (alive file refreshed every poll). An unhealthy relay means deception alerts are queuing in the source topic.
- First rollout: run `GHOST_REVOKE_DECEPTION_ALERTS=0 scripts/kafka_provision.sh ...`, start the relay, switch the two services, then run the script again without the variable so the old right is removed.

What is not covered: a compromised canary can still send false alerts for its own tenant, and the relay trusts the fields it passes on (type, score, text).

Monitoring: the relay is listed in /etc/ghostit/expected-containers.list, so the generic container down and unhealthy alerts cover it. Proven live on 20 Dec 2026: stopping it fired "Container is not running" and starting it resolved the alert. A stopped relay only delays deception alerts; they wait in ghost.alerts.deception.v1 for seven days. The list is kept in the repo as scripts/expected-containers.list (it already includes the relay); a new install copies it to /etc/ghostit/.
