-- Neuromorphic Intelligence workspace (blueprint 04): read access for tenant roles. Platform operators get none (tenant workspace).
INSERT INTO role_permissions (role, permission) VALUES
    ('tenant_admin', 'neuromorphic:read'), ('responder', 'neuromorphic:read'), ('analyst', 'neuromorphic:read'), ('viewer', 'neuromorphic:read')
ON CONFLICT DO NOTHING;
