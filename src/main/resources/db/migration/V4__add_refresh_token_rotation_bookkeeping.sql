-- V4__add_refresh_token_rotation_bookkeeping.sql
-- Additive expand migration: adds rotation bookkeeping columns to
-- auth_schema.refresh_tokens so exactly one concurrent rotation succeeds and
-- a rotated token can never be replayed. Purely additive; no columns dropped.

ALTER TABLE auth_schema.refresh_tokens
    ADD COLUMN used_at       TIMESTAMP WITH TIME ZONE,
    ADD COLUMN rotated_to_id UUID,
    ADD COLUMN version       BIGINT NOT NULL DEFAULT 0;

CREATE INDEX ix_refresh_tokens_used_at ON auth_schema.refresh_tokens (used_at);
