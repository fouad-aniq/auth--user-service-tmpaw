-- V5__update_role_permissions.sql
-- Aligns the seeded RBAC catalogue with the authorization model ticket.
-- USER: profile:read, urls:read, urls:write, analytics:read, apikeys:read, apikeys:write
-- ADMIN: strict superset plus users:read, users:manage, roles:assign, tiers:assign
-- Idempotent: re-running produces the same catalogue.

UPDATE auth_schema.roles
SET permissions = ARRAY['profile:read', 'urls:read', 'urls:write', 'analytics:read', 'apikeys:read', 'apikeys:write'],
    description = 'Default role granted at registration; non-revocable'
WHERE name = 'USER';

UPDATE auth_schema.roles
SET permissions = ARRAY['profile:read', 'urls:read', 'urls:write', 'analytics:read', 'apikeys:read', 'apikeys:write', 'users:read', 'users:manage', 'roles:assign', 'tiers:assign'],
    description = 'Privileged role; grant/revoke requires an ADMIN actor'
WHERE name = 'ADMIN';

-- Ensure both roles exist even if V2 was skipped in a fresh environment.
INSERT INTO auth_schema.roles (name, permissions, description)
VALUES
    ('USER',
     ARRAY['profile:read', 'urls:read', 'urls:write', 'analytics:read', 'apikeys:read', 'apikeys:write'],
     'Default role granted at registration; non-revocable'),
    ('ADMIN',
     ARRAY['profile:read', 'urls:read', 'urls:write', 'analytics:read', 'apikeys:read', 'apikeys:write', 'users:read', 'users:manage', 'roles:assign', 'tiers:assign'],
     'Privileged role; grant/revoke requires an ADMIN actor')
ON CONFLICT (name) DO NOTHING;
