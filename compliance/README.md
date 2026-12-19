# C12: DPDP compliance layer

Status, 19 Dec 2026 (what exists, what is not done; not a percentage):

Exists and running:
- Erasure through the dashboard API with two-person approval: `POST /api/compliance/erasure/{customer_id}`, approvals `approve`, `reject`, `cancel`, status and pending lists, audit `GET /api/compliance/audit/{customer_id}`.
- Authentication audit table (`auth_audit`), tenant and role separation (`db/identity.py`).
- Breach notification helper: `compliance/breach_notifier.py`.

Not done:
- Data inventory (what personal data is stored where) and retention periods as a written document.
- A tested retention job that removes data when its period ends.
- Customer-facing privacy notice and data processing terms.
- An external DPDP review.

Never run a real erasure on the test tenant customer-test-001.
