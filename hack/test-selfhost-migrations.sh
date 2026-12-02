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
