-- V3__add_refresh_tokens.sql
-- Additive expand migration: creates the auth_schema.refresh_tokens table.
-- Hash-only storage; the plaintext token is never persisted. Leaves the
-- foundation schema untouched.

CREATE TABLE auth_schema.refresh_tokens (
    id          UUID                      PRIMARY KEY,
    user_id     UUID                      NOT NULL REFERENCES auth_schema.users (id) ON DELETE CASCADE,
    token_hash  VARCHAR(64)               NOT NULL UNIQUE,
    family_id   UUID                      NOT NULL,
    issued_at   TIMESTAMP WITH TIME ZONE  NOT NULL,
    expires_at  TIMESTAMP WITH TIME ZONE  NOT NULL,
    revoked     BOOLEAN                   NOT NULL DEFAULT FALSE,
    CONSTRAINT ck_refresh_tokens_expiry CHECK (expires_at > issued_at)
);

CREATE INDEX ix_refresh_tokens_user_id ON auth_schema.refresh_tokens (user_id);
CREATE INDEX ix_refresh_tokens_family_id ON auth_schema.refresh_tokens (family_id);
