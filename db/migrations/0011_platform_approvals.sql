-- Two-person rule for GCRF repairs (blueprint 02/06): platform operators may be the second approver of a repair.
INSERT INTO role_permissions (role, permission) VALUES
    ('platform_admin', 'approvals:decide')
ON CONFLICT DO NOTHING;
