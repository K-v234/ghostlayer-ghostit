# Threat Mesh: per-deployment credentials (TEN-06, TEN-07, AI-14)

`POST /threat-mesh/broadcast` counts a report as an independent confirmation only per distinct deployment name. With one shared internal secret any caller could use any name. Now each deployment has its own token.

1. Make a token per deployment (long and random) and give it to that deployment only.
2. Store its hash on the server: `python -m mesh_auth hash <token>` (run in `pipeline/`), and put `{"deployment-name": "<hash>"}` into a JSON file.
3. Set `GHOST_MESH_KEYS_FILE=<that file>`. The sender sends `X-Mesh-Key: <token>`. A wrong, missing or other deployment's token is refused (403); an unnamed deployment is refused (400); an unreadable key file answers 503 (fails closed).
4. Production: also set `GHOST_MESH_REQUIRE_KEYS=1` so a missing key file refuses everything instead of falling back to the old open mode (which only logs a warning).

Not covered: the check endpoint `/threat-mesh/check` stays open inside the pipeline network, and the mesh database is still a single-writer file.
