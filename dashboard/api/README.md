# C13: Management Dashboard API
Owner: Deepak Sanjay
# STATUS: 0% — folder created

## Files to create:
- server.py
- auth.py
- routes/alerts.py
- routes/incidents.py
- routes/endpoints.py
- routes/models.py
- websocket.py

## Hardening switches (overnight 25 Dec 2026)
- `GHOST_CORS_ORIGINS` (UI-06): unset now means **no cross-origin access** (the dashboard is served by the same host). Set a comma list for a separately hosted dashboard or the Vite dev server. `*` still works but logs a warning.
- `GHOST_LOGIN_MAX_FAIL` (default 10) and `GHOST_LOGIN_WINDOW_SEC` (default 300) (UI-03): failed logins per client address; then 429 with `Retry-After`. Behind a reverse proxy the address is the proxy's unless uvicorn runs with `--proxy-headers` and trusted forwarded IPs.
- `/api/alerts?before=<next_before>` (UI-04): keyset page; the response carries `next_before` when a full page was returned.
- Grafana webhook (UI-01): when the alert cannot be written the API answers 503 so Grafana retries and shows the contact point failing.
