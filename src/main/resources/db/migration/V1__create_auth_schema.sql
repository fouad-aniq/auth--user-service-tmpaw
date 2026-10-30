-- V1__create_auth_schema.sql
-- Creates the auth_schema and all tables owned by the Auth & User Service.
-- Forward-only, expand-contract discipline. Never edited after release.

CREATE SCHEMA IF NOT EXISTS auth_schema;

-- ---------------------------------------------------------------------------
-- users
-- ---------------------------------------------------------------------------
CREATE TABLE auth_schema.users (
    id                     UUID           PRIMARY KEY,
    email                  VARCHAR(254)   NOT NULL,
    display_name           VARCHAR(100)   NOT NULL,
    status                 VARCHAR(32)    NOT NULL,
    tier                   VARCHAR(32)    NOT NULL,
    failed_login_attempts  INTEGER        NOT NULL DEFAULT 0,
    locked_until            TIMESTAMP WITH TIME ZONE,
    created_at             TIMESTAMP WITH TIME ZONE NOT NULL,
    last_login_at          TIMESTAMP WITH TIME ZONE,
    version                BIGINT         NOT NULL DEFAULT 0,
    CONSTRAINT ck_users_status CHECK (status IN (
        'PENDING_VERIFICATION', 'ACTIVE', 'LOCKED', 'SUSPENDED', 'PENDING_DELETION', 'DELETED')),
    CONSTRAINT ck_users_tier CHECK (tier IN ('FREE', 'PRO', 'ENTERPRISE')),
    CONSTRAINT ck_users_failed_attempts CHECK (failed_login_attempts >= 0)
);

-- Case-insensitive unique index on the normalized (lowercase) email.
-- Uniqueness is enforced by the database, never by a read-then-write check.
CREATE UNIQUE INDEX uq_users_email_normalized
    ON auth_schema.users (LOWER(email));

CREATE INDEX ix_users_status ON auth_schema.users (status);

-- ---------------------------------------------------------------------------
-- roles (reference data, natural identity)
-- ---------------------------------------------------------------------------
CREATE TABLE auth_schema.roles (
    name         VARCHAR(32)  PRIMARY KEY,
    permissions  TEXT[]       NOT NULL,
    description  VARCHAR(255) NOT NULL,
    CONSTRAINT ck_roles_name CHECK (name IN ('USER', 'ADMIN')),
    CONSTRAINT ck_roles_permissions_not_empty CHECK (array_length(permissions, 1) > 0)
);

-- ---------------------------------------------------------------------------
-- user_roles (join: users <-> roles, at least one role per user)
-- ---------------------------------------------------------------------------
CREATE TABLE auth_schema.user_roles (
    user_id    UUID         NOT NULL REFERENCES auth_schema.users (id) ON DELETE CASCADE,
    role_name  VARCHAR(32)  NOT NULL REFERENCES auth_schema.roles (name),
    PRIMARY KEY (user_id, role_name)
);

-- ---------------------------------------------------------------------------
-- credentials (exactly one per user, cascade-deleted with the user)
-- ---------------------------------------------------------------------------
CREATE TABLE auth_schema.credentials (
    id             UUID         PRIMARY KEY,
    user_id        UUID         NOT NULL UNIQUE REFERENCES auth_schema.users (id) ON DELETE CASCADE,
    password_hash  TEXT         NOT NULL,
    algorithm      VARCHAR(16)  NOT NULL,
    updated_at     TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT ck_credentials_algorithm CHECK (algorithm IN ('ARGON2ID', 'BCRYPT'))
);

CREATE INDEX ix_credentials_user_id ON auth_schema.credentials (user_id);

-- ---------------------------------------------------------------------------
-- api_keys (schema-only in this ticket; no API yet)
-- ---------------------------------------------------------------------------
CREATE TABLE auth_schema.api_keys (
    id          UUID         PRIMARY KEY,
    user_id     UUID         NOT NULL REFERENCES auth_schema.users (id) ON DELETE CASCADE,
    prefix      VARCHAR(32)  NOT NULL UNIQUE,
    key_hash    VARCHAR(64)  NOT NULL,
    status      VARCHAR(16)  NOT NULL,
    created_at  TIMESTAMP WITH TIME ZONE NOT NULL,
    expires_at  TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT ck_api_keys_status CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED')),
    CONSTRAINT ck_api_keys_expiry CHECK (expires_at > created_at)
);

CREATE INDEX ix_api_keys_user_id ON auth_schema.api_keys (user_id);
CREATE UNIQUE INDEX uq_api_keys_prefix ON auth_schema.api_keys (prefix);
