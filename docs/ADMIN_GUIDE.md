# Ghost IT: administrator guide

State on 19 Dec 2026, one test VM. Commands run on the server host as the normal user unless stated.

## Add a customer (tenant) and its first endpoint
    scripts/onboard_tenant.sh <tenant_id> "<display name>" <endpoint_id>            (dry run: checks and plan only)
    scripts/onboard_tenant.sh <tenant_id> "<display name>" <endpoint_id> --apply    (does it)

Options: `--days N` (certificate life, default 30), `--actions a,b,c` (default policy, default `ping,report_status,probe_collector`), `--out DIR` (default `~/ghostit-enroll`). It creates the tenant (audited), publishes the policy, issues the endpoint certificate, assembles the enrollment folder and prints the install line. Tenant ids are lowercase letters, digits, `_` and `-`. It refuses if the tenant, certificate or folder already exists. Tested on a throwaway tenant on 19 Dec 2026.

Note for scripts on this VM: it uses sudo-rs, where `sudo test -r file` is wrong even for root; read a byte instead.

## People and roles (dashboard users)
Run `db/identity.py` inside a service container that can reach PostgreSQL (the onboarding script shows how):
- `create-tenant <id> <name>`
- `add-operator <username>`: platform operator, no tenant
- `add-user <username> <tenant_id> <role>`
- `set-password <username>`: clears a lockout; passwords come from `GHOST_NEW_PASSWORD` or a prompt, never from the command line
- `bootstrap <username>`: the first platform admin
- `selftest`: exercises everything inside a transaction that is rolled back

Five wrong passwords lock an account for 15 minutes. Every change is written to `auth_audit`. The roles and their permissions are in the `roles` and `role_permissions` tables.

## Endpoints and commands
`control.cli` (see its help): `endpoints`, `policy <tenant> <actions>`, `enqueue`, `list`, `cancel`, `audit`, `revoke <tenant> <endpoint> <who> <reason>`, `reinstate`, `sync-revoked`. Commands are signed and tenant-bound; the response engine (GCRF) runs in simulation unless explicitly enabled.

## Erasure of a customer's data (DPDP)
Dashboard API: request `POST /api/compliance/erasure/{customer_id}`; a second operator approves or rejects (`/api/compliance/erasure/approvals/{id}/approve|reject|cancel`); status and audit under `/api/compliance/`. The scope of an erasure is listed in DATA_INVENTORY.md. A run that ends `failed` may be partly done (for example Parquet and PostgreSQL done, ClickHouse not): request it again and check the status until it says `complete`. Never run a real erasure for the test tenant.

## Certificates
Daily timer `ghostit-cert-renew` renews the gateway, agent and FL certificates before expiry; FL has `scripts/rotate_fl_cert.sh`, the gateway has `rotate_gateway_cert.sh`, agents have `rotate_agent_cert.sh`. The Kafka broker certificate (expires 3 Dec 2027) is rotated by hand with `scripts/kafka_tls_rotate.sh`; see KAFKA_TLS_ROTATION.md.

## Alerts and runbooks
40 alert rules, each with a row in `docs/runbooks/README.md` and a section in `docs/runbooks/`. `python3 scripts/check_runbooks.py` checks they match (also a CI step).

## Retention
PostgreSQL: `scripts/pg_retention.sh` (daily timer `ghostit-pg-retention`) deletes `alerts`, closed `incidents`, `commands`, `command_audit` and deleted `event_files` rows after 365 days, in batches; dry run by default, `--apply` deletes, `--selftest` proves the batching on a scratch table. `auth_audit` is never deleted by it. ClickHouse and the Parquet archive keep raw events 90 days and alerts 365 days. Details: DATA_INVENTORY.md.

## Backups
PostgreSQL is backed up every 6 hours by `scripts/backup_postgres.sh` (encrypted, restore-tested on every run); see `docs/backup-restore.md`. ClickHouse has no separate backup (rebuilt from the Parquet archive), and backups are on the same disk as the data; see `docs/DISASTER_RECOVERY.md`. Upgrading database images waits for a proven backup.

## Not yet proven
- Role list and what each role may do, written out for customers.
- Removing or deactivating a tenant on a customer system: `scripts/tenant_deactivate.sh` exists (see "Deactivating a tenant" below) but has not been proven end to end there.
- Operating the server on a second machine.

## User roles

Read from the roles table on 20 Dec 2026. Create a user with: python3 db/identity.py add-user <username> <tenant> <role> (platform operators with add-operator).

- analyst (tenant role): investigates alerts and incidents.
- approver (tenant role): decides approval requests, never his own.
- responder (tenant role): investigates and requests response actions.
- tenant_admin (tenant role): manages users, policies and responses of one tenant.
- viewer (tenant role): read-only.
- platform_admin (platform role): creates tenants and platform users; has no access to tenant data.

Isolating a device needs two different people: one who requests (responder or tenant_admin) and one who approves (approver); nobody approves his own request.

## Deactivating a tenant

A tenant that leaves or must be cut off is deactivated in one step. The script revokes every endpoint of the tenant that is not
already revoked, writes the gateway deny list (the same job that cron runs every 5 minutes), then suspends the tenant, which
disables its users. It is a dry run unless `--apply` is given.

    bash scripts/tenant_deactivate.sh customer-001                  # shows what it would do
    bash scripts/tenant_deactivate.sh customer-001 --apply          # suspend
    bash scripts/tenant_deactivate.sh customer-001 --offboard --apply   # offboard; cannot be undone

Suspending can be undone: reinstate the tenant with `python db/identity.py reinstate-tenant TENANT` (users stay disabled until
re-enabled one by one with `set-user-status`) and lift each endpoint revocation with `control.cli reinstate`.
