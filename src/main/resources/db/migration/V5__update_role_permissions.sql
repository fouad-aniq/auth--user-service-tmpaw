-- =============================================================================
-- V5: update the seeded USER and ADMIN permission sets to the ticket
-- reference mapping. Idempotent UPDATEs so the migration applies cleanly on
-- fresh and existing databases.
--
-- USER: profile:read, urls:read, urls:write, analytics:read, apikeys:read,
--       apikeys:write
-- ADMIN: strict superset plus users:read, users:manage, roles:assign,
--        tiers:assign
-- =============================================================================

UPDATE auth_schema.roles
SET permissions = ARRAY[
        'profile:read',
        'urls:read',
        'urls:write',
        'analytics:read',
        'apikeys:read',
        'apikeys:write'
    ]
WHERE name = 'USER';

UPDATE auth_schema.roles
SET permissions = ARRAY[
        'profile:read',
        'urls:read',
        'urls:write',
        'analytics:read',
        'apikeys:read',
        'apikeys:write',
        'users:read',
        'users:manage',
        'roles:assign',
        'tiers:assign'
    ]
WHERE name = 'ADMIN';
