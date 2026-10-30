-- V2__seed_roles.sql
-- Seeds the RBAC reference roles on first startup.
-- Permissions are namespaced resource:action values.

INSERT INTO auth_schema.roles (name, permissions, description)
VALUES
    ('USER',
     ARRAY['urls:write', 'urls:read', 'analytics:read', 'apikeys:manage', 'profile:manage'],
     'Default role granted at registration; non-revocable'),
    ('ADMIN',
     ARRAY['users:manage', 'roles:manage', 'tiers:manage', 'urls:write', 'urls:read', 'analytics:read', 'apikeys:manage', 'profile:manage'],
     'Privileged role; grant/revoke requires an ADMIN actor')
ON CONFLICT (name) DO NOTHING;
