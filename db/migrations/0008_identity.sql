-- Identity, roles and approvals (blueprint section 02/06): tenants, real users with roles, two-person approvals and an
-- append-only audit trail. Replaces the hardcoded admin / "_all_" super-admin bypass of the JSON tenancy file.
-- Platform operators (tenant_id NULL) manage tenants and platform users only; they have NO implicit access to a tenant's data.

CREATE TABLE tenants (
    tenant_id   text PRIMARY KEY CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
    name        text NOT NULL,
    status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'offboarded')),
    attributes  jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- every tenant already referenced by stored data becomes a row (names default to the id)
INSERT INTO tenants (tenant_id, name)
SELECT t, t FROM (
    SELECT tenant_id AS t FROM alerts UNION SELECT tenant_id FROM incidents UNION SELECT tenant_id FROM endpoints
    UNION SELECT tenant_id FROM policies UNION SELECT tenant_id FROM commands
) s WHERE t ~ '^[a-z0-9][a-z0-9_-]{1,62}$'
ON CONFLICT DO NOTHING;

CREATE TABLE roles (
    role        text PRIMARY KEY,
    scope       text NOT NULL CHECK (scope IN ('platform', 'tenant')),
    description text NOT NULL DEFAULT ''
);
CREATE TABLE role_permissions (
    role        text NOT NULL REFERENCES roles(role) ON DELETE CASCADE,
    permission  text NOT NULL,
    PRIMARY KEY (role, permission)
);

INSERT INTO roles (role, scope, description) VALUES
    ('platform_admin', 'platform', 'Creates tenants and platform users. No access to tenant data.'),
    ('tenant_admin',   'tenant',   'Manages users, policies and responses of one tenant.'),
    ('responder',      'tenant',   'Investigates and requests response actions.'),
    ('analyst',        'tenant',   'Investigates alerts and incidents.'),
    ('approver',       'tenant',   'Decides approval requests (never his own).'),
    ('viewer',         'tenant',   'Read-only.');
INSERT INTO role_permissions (role, permission) VALUES
    ('platform_admin', 'tenants:manage'), ('platform_admin', 'platform_users:manage'), ('platform_admin', 'audit:read_platform'),
    ('tenant_admin', 'users:manage'), ('tenant_admin', 'policies:read'), ('tenant_admin', 'policies:write'),
    ('tenant_admin', 'alerts:read'), ('tenant_admin', 'incidents:read'), ('tenant_admin', 'incidents:update'),
    ('tenant_admin', 'endpoints:read'), ('tenant_admin', 'commands:request'), ('tenant_admin', 'approvals:decide'),
    ('tenant_admin', 'audit:read'),
    ('responder', 'alerts:read'), ('responder', 'incidents:read'), ('responder', 'incidents:update'),
    ('responder', 'endpoints:read'), ('responder', 'commands:request'), ('responder', 'policies:read'),
    ('analyst', 'alerts:read'), ('analyst', 'incidents:read'), ('analyst', 'incidents:update'),
    ('analyst', 'endpoints:read'), ('analyst', 'policies:read'),
    ('approver', 'alerts:read'), ('approver', 'incidents:read'), ('approver', 'approvals:decide'),
    ('viewer', 'alerts:read'), ('viewer', 'incidents:read'), ('viewer', 'endpoints:read');

CREATE TABLE users (
    user_id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username       text NOT NULL CHECK (username = lower(username) AND username ~ '^[a-z0-9][a-z0-9._@-]{2,63}$'),
    tenant_id      text REFERENCES tenants(tenant_id),          -- NULL = platform operator
    password_hash  text NOT NULL,
    display_name   text NOT NULL DEFAULT '',
    status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    failed_logins  integer NOT NULL DEFAULT 0,
    locked_until   timestamptz,
    must_change_password boolean NOT NULL DEFAULT false,
    created_by     text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_login_at  timestamptz
);
CREATE UNIQUE INDEX users_username_idx ON users (username);
CREATE INDEX users_tenant_idx ON users (tenant_id);

CREATE TABLE user_roles (
    user_id     uuid NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    role        text NOT NULL REFERENCES roles(role),
    granted_by  text NOT NULL DEFAULT '',
    granted_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role)
);

-- a platform role only for a platform user, a tenant role only for a tenant user
CREATE FUNCTION user_roles_scope_check() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE r_scope text; u_tenant text;
BEGIN
    SELECT scope INTO r_scope FROM roles WHERE role = NEW.role;
    SELECT tenant_id INTO u_tenant FROM users WHERE user_id = NEW.user_id;
    IF r_scope = 'platform' AND u_tenant IS NOT NULL THEN
        RAISE EXCEPTION 'platform role % cannot be given to a tenant user', NEW.role;
    ELSIF r_scope = 'tenant' AND u_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant role % cannot be given to a platform user', NEW.role;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER user_roles_scope BEFORE INSERT OR UPDATE ON user_roles FOR EACH ROW EXECUTE FUNCTION user_roles_scope_check();

-- two-person rule: whoever requests a sensitive action cannot approve it
CREATE TABLE approvals (
    approval_id   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     text NOT NULL REFERENCES tenants(tenant_id),
    action        text NOT NULL,                 -- e.g. command, policy_activate, role_grant
    subject_ref   text NOT NULL DEFAULT '',      -- command_id / policy_id the request is about
    payload       jsonb NOT NULL DEFAULT '{}'::jsonb,
    requested_by  uuid NOT NULL REFERENCES users(user_id),
    requested_at  timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'cancelled')),
    decided_by    uuid REFERENCES users(user_id),
    decided_at    timestamptz,
    decision_note text NOT NULL DEFAULT '',
    CONSTRAINT approvals_two_person CHECK (status NOT IN ('approved', 'rejected')
        OR (decided_by IS NOT NULL AND decided_by <> requested_by AND decided_at IS NOT NULL))
);
CREATE INDEX approvals_pending_idx ON approvals (tenant_id, expires_at) WHERE status = 'pending';

-- a decided approval never changes again
CREATE FUNCTION approvals_final() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status <> 'pending' THEN RAISE EXCEPTION 'approval % is already %', OLD.approval_id, OLD.status; END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER approvals_final_t BEFORE UPDATE ON approvals FOR EACH ROW EXECUTE FUNCTION approvals_final();

ALTER TABLE commands ADD COLUMN approval_id uuid REFERENCES approvals(approval_id);

-- append-only audit of identity and approval events
CREATE TABLE auth_audit (
    audit_id   bigserial PRIMARY KEY,
    at         timestamptz NOT NULL DEFAULT clock_timestamp(),
    tenant_id  text,
    actor      text NOT NULL DEFAULT '',
    event      text NOT NULL,
    subject    text NOT NULL DEFAULT '',
    detail     jsonb NOT NULL DEFAULT '{}'::jsonb,
    ip         text NOT NULL DEFAULT ''
);
CREATE INDEX auth_audit_at_idx ON auth_audit (at DESC);
CREATE INDEX auth_audit_tenant_idx ON auth_audit (tenant_id, at DESC);
CREATE FUNCTION auth_audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'auth_audit is append-only'; END $$;
CREATE TRIGGER auth_audit_no_change BEFORE UPDATE OR DELETE ON auth_audit FOR EACH ROW EXECUTE FUNCTION auth_audit_immutable();
CREATE TRIGGER auth_audit_no_truncate BEFORE TRUNCATE ON auth_audit FOR EACH STATEMENT EXECUTE FUNCTION auth_audit_immutable();
