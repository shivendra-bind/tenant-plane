-- The three database roles. Safe to re-run; `make db-init` does so on an existing volume.
--
--   POSTGRES_USER           superuser: creates roles, databases and extensions, and runs pytest
--   POSTGRES_MIGRATOR_USER  owns the tables: `migrate`, `audit_partitions`, `audit_prune`
--   POSTGRES_APP_USER       reads and writes rows: web, workers and every other command
\getenv owner POSTGRES_USER
\getenv migrator POSTGRES_MIGRATOR_USER
\getenv migrator_password POSTGRES_MIGRATOR_PASSWORD
\getenv app_user POSTGRES_APP_USER
\getenv app_password POSTGRES_APP_PASSWORD

SELECT :'app_user' <> :'owner' AND :'migrator' <> :'owner' AND :'app_user' <> :'migrator'
    AS distinct_roles \gset
\if :distinct_roles
\else
DO $$ BEGIN RAISE EXCEPTION
    'POSTGRES_USER, POSTGRES_MIGRATOR_USER and POSTGRES_APP_USER must all differ'; END $$;
\endif

SELECT format('CREATE ROLE %I', name)
FROM unnest(ARRAY[:'migrator', :'app_user']) AS name
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = name)
\gexec

ALTER ROLE :"migrator" WITH LOGIN PASSWORD :'migrator_password'
    NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
ALTER ROLE :"app_user" WITH LOGIN PASSWORD :'app_password'
    NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;

-- A member of the owning role can switch row-level security off and prune the audit log.
SELECT pg_has_role(:'app_user', :'migrator', 'MEMBER') AS app_is_migrator \gset
\if :app_is_migrator
DO $$ BEGIN RAISE EXCEPTION
    'POSTGRES_APP_USER must not be a member of POSTGRES_MIGRATOR_USER'; END $$;
\endif

\ir include/database-grants.sql
