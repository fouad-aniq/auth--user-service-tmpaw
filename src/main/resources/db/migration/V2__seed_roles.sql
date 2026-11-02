-- V2__seed_roles.sql
-- Seeds the RBAC reference roles on first startup.
-- Permissions are namespaced resource:action values.
-- USER: profile:read, urls:read, urls:write, analytics:read, apikeys:read, apikeys:write
-- ADMIN: strict superset plus users:read, users:manage, roles:assign, tiers:assign

INSERT INTO auth_schema.roles (name, permissions, description)
VALUES
    ('USER',
     ARRAY['profile:read', 'urls:read', 'urls:write', 'analytics:read', 'apikeys:read', 'apikeys:write'],
     'Default role granted at registration; non-revocable'),
    ('ADMIN',
     ARRAY['profile:read', 'urls:read', 'urls:write', 'analytics:read', 'apikeys:read', 'apikeys:write', 'users:read', 'users:manage', 'roles:assign', 'tiers:assign'],
     'Privileged role; grant/revoke requires an ADMIN actor')
ON CONFLICT (name) DO UPDATE
    SET permissions = EXCLUDED.permissions,
        description = EXCLUDED.description;
