-- Database for the examples/saas project. pytest creates its own test_* databases from the main
-- one, but `makemigrations --check` and `manage.py check` connect to this one. Safe to re-run.
SELECT 'CREATE DATABASE tenant_plane_saas'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'tenant_plane_saas')\gexec

\connect tenant_plane_saas
\ir include/database-grants.sql
