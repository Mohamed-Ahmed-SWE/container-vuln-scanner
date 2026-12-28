-- =============================================================================
-- Migration: Rename scan_audit_logs.metadata to audit_data
-- =============================================================================
-- The application writes to "audit_data". Databases created with an older copy
-- of 001_initial_schema.sql have "metadata" instead, and every scan failed.
-- Safe to run more than once.
-- =============================================================================

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'scan_audit_logs' AND column_name = 'metadata'
    ) THEN
        ALTER TABLE scan_audit_logs RENAME COLUMN metadata TO audit_data;
    END IF;
END $$;
