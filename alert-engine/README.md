# C17: Alert Correlation Engine
Owner: Dakshin

## Status
Built and running in the platform, with tests. Not 0%: the earlier "folder created" note was stale.

- `correlator.py`: groups alerts into incidents. The incident key is host + MITRE tactic + tenant, so two tenants can never share an incident.
- `incidents.py`: stores incidents (PostgreSQL), tenant-scoped.
- `mitre_mapper.py`: maps alerts to MITRE tactics (behavioral mapping first, rule-id fallback).
- `weights.py`, `apt_window.py`: scoring weights and the long-window (APT) grouping.

Tests: `test_correlator_closed.py`, `test_correlator_tenant_key.py`, `test_incidents_pg.py`, `test_mitre_behavioral.py`, `test_mitre_fallback.py`, `test_tenant_pg.py` (the `_pg` tests need a PostgreSQL whose name ends in `_test`; CI runs them via `scripts/ci_python_tests.sh`).

Not proven: behaviour with many tenants at once on real customer traffic. The lab runs one tenant.
