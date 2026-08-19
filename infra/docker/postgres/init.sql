-- AURA PostgreSQL initialisation
-- Creates the application role with LEAST PRIVILEGE.
-- The superuser (postgres) is NOT used by the application runtime.
--
-- In production:
--   - Connect over a private network (no public exposure)
--   - Enable TLS (sslmode=require or verify-full)
--   - Use per-environment credentials
--   - Restrict inbound access to the application host only

-- Grant only what is required for normal application operation
-- The POSTGRES_USER in docker-compose is already 'aura_app',
-- so this script documents and reinforces the principle.

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT FROM pg_catalog.pg_roles WHERE rolname = 'aura_app'
  ) THEN
    -- In production this role is created by the DBA with a strong password.
    -- NOSUPERUSER / NOCREATEDB / NOCREATEROLE is the security baseline.
    CREATE ROLE aura_app WITH
      NOSUPERUSER
      NOCREATEDB
      NOCREATEROLE
      NOINHERIT
      LOGIN
      PASSWORD 'aura_dev_change_me';
  END IF;
END
$$;

GRANT CONNECT ON DATABASE aura_dev TO aura_app;

-- Privileges are granted on schemas/tables by Alembic migrations.
-- The application role must NOT have SUPERUSER or DDL-outside-migration rights.
