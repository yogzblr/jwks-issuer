#!/bin/sh
# Runs once on first start. Two roles: migrate (DDL, used by Flyway) and runtime (no DDL).
set -eu
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres <<SQL
CREATE ROLE piko_migrate LOGIN PASSWORD '$MIGRATE_PASSWORD';
CREATE ROLE piko_issuer  LOGIN PASSWORD '$RUNTIME_PASSWORD' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE DATABASE piko_issuer OWNER piko_migrate;
REVOKE ALL ON DATABASE piko_issuer FROM PUBLIC;
GRANT CONNECT ON DATABASE piko_issuer TO piko_issuer, piko_migrate;
SQL
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d piko_issuer <<SQL
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO piko_migrate;
GRANT USAGE ON SCHEMA public TO piko_issuer;
ALTER DEFAULT PRIVILEGES FOR ROLE piko_migrate IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO piko_issuer;
ALTER DEFAULT PRIVILEGES FOR ROLE piko_migrate IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO piko_issuer;
SQL
