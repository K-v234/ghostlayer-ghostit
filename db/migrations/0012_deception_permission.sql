-- Deception Operations workspace (blueprint 04): read access for tenant roles. Platform operators get none (no tenant data).
INSERT INTO role_permissions (role, permission) VALUES
    ('tenant_admin', 'deception:read'), ('responder', 'deception:read'), ('analyst', 'deception:read'), ('viewer', 'deception:read')
ON CONFLICT DO NOTHING;
