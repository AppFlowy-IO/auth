#!/usr/bin/env bash
set -euo pipefail

# The CLI loads hack/test.env; its prefixed DB URL takes precedence over that file.
export GOTRUE_DB_DATABASE_URL="${DATABASE_URL:?set DATABASE_URL to a fresh self-hosted test cluster}"
export PGOPTIONS='-c search_path=auth'
psql_cmd=(psql -X -v ON_ERROR_STOP=1 "$DATABASE_URL")

"${psql_cmd[@]}" <<'SQL'
DO $$ BEGIN
    IF to_regrole('postgres') IS NOT NULL OR to_regnamespace('auth') IS NOT NULL THEN
        RAISE EXCEPTION 'test requires a fresh database with no auth schema or postgres role';
    END IF;
END $$;
SQL

if output=$(GOTRUE_DB_AUTO_CREATE_NAMESPACE=false ./auth migrate -c hack/test.env 2>&1); then
    echo 'Migration unexpectedly created a missing schema with auto-create disabled' >&2
    exit 1
fi
if [[ "$output" != *"SQLSTATE 3F000"* ]]; then
    printf 'Expected a missing-schema error, got %s\n' "$output" >&2
    exit 1
fi
GOTRUE_DB_AUTO_CREATE_NAMESPACE=true ./auth migrate -c hack/test.env

"${psql_cmd[@]}" <<'SQL'
DO $$ DECLARE
    chosen boolean;
BEGIN
    IF NOT (SELECT relrowsecurity FROM pg_class WHERE oid = 'auth.users'::regclass) THEN
        RAISE EXCEPTION 'RLS must be enabled even without the postgres role';
    END IF;
    INSERT INTO auth.users (id) VALUES ('11111111-1111-4111-8111-111111111111')
        RETURNING is_non_default_password INTO chosen;
    IF chosen IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'new users must default to a non-user-chosen password';
    END IF;
    UPDATE auth.users SET is_non_default_password = true
        WHERE id = '11111111-1111-4111-8111-111111111111';
END $$;
SQL

# An installation that provisions its schema separately can safely rerun migrations.
GOTRUE_DB_AUTO_CREATE_NAMESPACE=false ./auth migrate -c hack/test.env
"${psql_cmd[@]}" <<'SQL'
DO $$ BEGIN
    IF (SELECT is_non_default_password FROM auth.users
        WHERE id = '11111111-1111-4111-8111-111111111111') IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'rerunning migrations lost the existing password flag';
    END IF;
END $$;
SQL

# A database URL written for pgx v4, as deployments behind a transaction pooler have it, must
# still migrate a fresh database. Its options are translated when the configuration is loaded;
# passed on unchanged, PostgreSQL refuses the connection. Each option also selects how queries
# are sent, and every migration has to work that way.
url_without_query="${DATABASE_URL%%\?*}"
query=''
if [[ "$DATABASE_URL" == *\?* ]]; then
    query="${DATABASE_URL#*\?}"
fi
count_migrations=(psql -X -v ON_ERROR_STOP=1 -Atc 'SELECT count(*) FROM auth.schema_migrations')
expected=$("${count_migrations[@]}" "$DATABASE_URL")
number=0
for option in statement_cache_mode=describe prefer_simple_protocol=true \
    min_read_buffer_size=8192 statement_cache_capacity=0; do
    number=$((number + 1))
    database="legacy_url_option_${number}"
    psql -X -v ON_ERROR_STOP=1 -c "CREATE DATABASE ${database}" "$DATABASE_URL"
    fresh_url="${url_without_query%/*}/${database}${query:+?${query}}"
    legacy_url="${url_without_query%/*}/${database}?${query:+${query}&}${option}"

    if ! output=$(GOTRUE_DB_DATABASE_URL="$legacy_url" GOTRUE_DB_AUTO_CREATE_NAMESPACE=true \
        ./auth migrate -c hack/test.env 2>&1); then
        printf 'Migration failed with the database URL option %s:\n%s\n' "$option" "$output" >&2
        exit 1
    fi
    if [[ "$output" != *"DEPRECATION NOTICE"*"${option%%=*}"* ]]; then
        printf 'Expected a deprecation notice naming %s, got:\n%s\n' "${option%%=*}" "$output" >&2
        exit 1
    fi
    applied=$("${count_migrations[@]}" "$fresh_url")
    if [[ "$applied" != "$expected" ]]; then
        printf 'Expected %s migrations with the database URL option %s, found %s\n' \
            "$expected" "$option" "$applied" >&2
        exit 1
    fi
done
