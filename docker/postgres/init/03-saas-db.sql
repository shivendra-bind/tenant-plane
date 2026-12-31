-- Database for the examples/saas project. pytest creates its own test_* databases from the main
-- one, but `makemigrations --check` and `manage.py check` connect to this one. Safe to re-run.
\getenv app_user POSTGRES_APP_USER
\getenv owner POSTGRES_USER

SELECT 'CREATE DATABASE tenant_plane_saas'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'tenant_plane_saas')\gexec

\connect tenant_plane_saas

\if :{?app_user}
GRANT CONNECT ON DATABASE tenant_plane_saas TO :"app_user";
GRANT USAGE ON SCHEMA public TO :"app_user";
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO :"app_user";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :"app_user";

ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :"app_user";
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO :"app_user";
\endif
