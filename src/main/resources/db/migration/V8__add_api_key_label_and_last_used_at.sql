-- =============================================================================
-- V8: expand auth_schema.api_keys with the optional human-readable label and
-- the nullable last_used_at bookkeeping column.
--
-- Purely additive expand migration: no columns are dropped or renamed, so a
-- rolling deployment of the previous release keeps working against this
-- schema. The label is bounded to 100 characters to match the aggregate
-- invariant; last_used_at is populated by the future API-key authentication
-- ticket and is therefore nullable.
-- =============================================================================

ALTER TABLE auth_schema.api_keys
    ADD COLUMN IF NOT EXISTS label VARCHAR(100) NULL;

ALTER TABLE auth_schema.api_keys
    ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ NULL;
