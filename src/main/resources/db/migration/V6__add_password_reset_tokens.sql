-- V6__add_password_reset_tokens.sql
-- Purely additive expand migration following the expand-contract discipline:
-- creates the auth_schema.password_reset_tokens table backing the single-use,
-- 30-minute password-reset tokens. Hash-only storage: the SHA-256 digest is
-- persisted, the plaintext token is never stored. Applies cleanly on a fresh
-- DB and on an existing DB; no columns dropped.

CREATE TABLE auth_schema.password_reset_tokens (
    id          UUID                      PRIMARY KEY,
    user_id     UUID                      NOT NULL REFERENCES auth_schema.users (id) ON DELETE CASCADE,
    token_hash  VARCHAR(64)               NOT NULL UNIQUE,
    expires_at  TIMESTAMP WITH TIME ZONE  NOT NULL,
    consumed    BOOLEAN                   NOT NULL DEFAULT FALSE
);

-- Partial index supporting the at-most-one-live-token-per-user invalidation
-- lookup (only unconsumed rows are scanned).
CREATE INDEX idx_password_reset_tokens_user_id
    ON auth_schema.password_reset_tokens (user_id)
    WHERE consumed = FALSE;
