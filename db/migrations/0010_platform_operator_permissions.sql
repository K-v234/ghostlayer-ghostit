-- Operator workspaces get explicit permissions instead of an all-tenants account (blueprint 02/06):
-- federated overview and repair decisions are platform operations; tenant data stays unreachable for platform users.
INSERT INTO role_permissions (role, permission) VALUES
    ('platform_admin', 'healing:operate'),
    ('platform_admin', 'federated:read')
ON CONFLICT DO NOTHING;
