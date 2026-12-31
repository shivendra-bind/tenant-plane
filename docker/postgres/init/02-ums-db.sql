-- Database for the examples/ums project. pytest creates its own test_* databases from the main
-- one, but `makemigrations --check` and `manage.py check` connect to this one. Safe to re-run.
SELECT 'CREATE DATABASE tenant_plane_ums'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'tenant_plane_ums')\gexec

\connect tenant_plane_ums
\ir include/database-grants.sql
