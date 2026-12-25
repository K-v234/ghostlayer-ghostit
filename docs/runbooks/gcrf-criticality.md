# GCRF criticality catalog: who owns a resource and how much it matters

GCRF repairs a resource on its own only when an operator has said who owns it, how critical it is, how far a repair can reach and that its dependencies are known. Anything else needs a human to approve the repair.

File on the platform host: `/etc/ghostit/gcrf-criticality.json` (mounted read-only into the gcrf container; it must exist as a FILE before `docker compose up`, create it with `{}` first).

    {
      "endpoint:customer-test-001/vm-test": {"owner": "keerthi@ghostlayer", "criticality_score": 20, "blast_radius": 1, "dependencies_known": true},
      "consumer:ghost-detection-v1-standard:ghost.events.v2": {"owner": "platform-team", "criticality_score": 40, "blast_radius": 1, "dependencies_known": true}
    }

Resource names are exactly what `gcrf` prints in its status (`endpoint:<tenant>/<endpoint>`, `consumer:<group>:<topic>`).
An entry counts only if all four fields are valid; a missing file, bad JSON, a missing entry or a half-filled entry means UNKNOWN (criticality 100, unknown dependencies).
Changes are read on every cycle; no restart needed. Today everything is in simulation, so UNKNOWN shows up as "awaiting_approval" with the reason "unknown dependencies" in `gcrf status`.
