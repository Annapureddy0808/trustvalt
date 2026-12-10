-- ============================================================================
-- TrustVault PostgreSQL Database & Least-Privilege Role Bootstrap
-- Run as a PostgreSQL superuser (e.g. `postgres`) before `alembic upgrade head`.
-- Replace placeholder passwords before running in any non-local environment.
-- ============================================================================

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustvault_owner') THEN
        CREATE ROLE trustvault_owner LOGIN PASSWORD 'CHANGE_ME_STRONG_OWNER_PASSWORD';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustvault_app') THEN
        CREATE ROLE trustvault_app LOGIN PASSWORD 'CHANGE_ME_STRONG_APP_PASSWORD' NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;
END
$$;

-- Create database owned by trustvault_owner (run outside transaction if needed)
-- CREATE DATABASE trustvault OWNER trustvault_owner;

-- Inside the `trustvault` database:
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO trustvault_owner;
GRANT USAGE ON SCHEMA public TO trustvault_app;
