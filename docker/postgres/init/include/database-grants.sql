-- Prepares the connected database for the roles from 01-roles.sql. Safe to re-run.
-- In a subdirectory so that the postgres image does not run it on its own.
\getenv owner POSTGRES_USER
\getenv migrator POSTGRES_MIGRATOR_USER
\getenv app_user POSTGRES_APP_USER

-- Installed here so that the migrator needs no right to create extensions.
CREATE EXTENSION IF NOT EXISTS btree_gist;
CREATE EXTENSION IF NOT EXISTS ltree;

SELECT format('GRANT CONNECT ON DATABASE %I TO %I, %I', current_database(), :'migrator', :'app_user')
\gexec
GRANT USAGE, CREATE ON SCHEMA public TO :"migrator";
GRANT USAGE ON SCHEMA public TO :"app_user";

-- Databases migrated before the migrator role existed: hand over what the superuser owns.
-- Sequences that belong to a column follow their table, and extension members stay.
SELECT format('ALTER TABLE %s OWNER TO %I', c.oid::regclass, :'migrator')
FROM pg_class c
WHERE c.relnamespace = 'public'::regnamespace
  AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = :'owner')
  AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
  AND NOT EXISTS (
      SELECT FROM pg_depend d
      WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
        AND (d.deptype = 'e' OR (c.relkind = 'S' AND d.deptype IN ('a', 'i')))
  )
\gexec
SELECT format('ALTER ROUTINE %s OWNER TO %I', p.oid::regprocedure, :'migrator')
FROM pg_proc p
WHERE p.pronamespace = 'public'::regnamespace
  AND p.proowner = (SELECT oid FROM pg_roles WHERE rolname = :'owner')
  AND NOT EXISTS (
      SELECT FROM pg_depend d
      WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e'
  )
\gexec

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO :"app_user";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :"app_user";

-- Default privileges belong to the role that creates the object, which is now the migrator.
ALTER DEFAULT PRIVILEGES FOR ROLE :"migrator" IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :"app_user";
ALTER DEFAULT PRIVILEGES FOR ROLE :"migrator" IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO :"app_user";
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public
    REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM :"app_user";
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public
    REVOKE USAGE, SELECT ON SEQUENCES FROM :"app_user";
