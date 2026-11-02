-- V7__add_user_status_audit_columns.sql
-- Purely additive expand migration following the expand-contract discipline.
-- Adds the status-audit columns so status changes record the acting principal
-- and timestamp. No columns dropped; applies cleanly on a fresh DB and on an
-- existing DB.

ALTER TABLE auth_schema.users
    ADD COLUMN changed_by VARCHAR(255) NULL;

ALTER TABLE auth_schema.users
    ADD COLUMN changed_at TIMESTAMP WITH TIME ZONE NULL;
