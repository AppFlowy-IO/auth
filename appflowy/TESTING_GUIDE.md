# Testing appflowy4

## Full suite with Docker

Run the suite from the repository root.

```bash
make docker-test
```

This runs the upstream Go suite and AppFlowy's cases with the race detector and coverage. The runner uses the Go version in `go.mod` and a disposable PostgreSQL 15 container. It needs Docker and publishes no database ports. `./test-appflowy2.sh` is the equivalent entry point.

## Full suite with local Go and PostgreSQL

The upstream integration tests truncate tables. Use a dedicated PostgreSQL 15 test instance on localhost port 5432. Initialize that instance before running the suite.

```bash
psql -v ON_ERROR_STOP=1 -f hack/init_postgres.sql postgresql://postgres:root@localhost:5432/postgres
make migrate_test
make test
```

## Focused AppFlowy tests

Most of these tests are methods of a testify suite, so `go test -run` has to name the suite
first: `TestUser/TestUserChangePassword`, not `TestUserChangePassword`. A pattern that names
only the method matches no test, and `go test` then prints `ok ... [no tests to run]`. The
commands in this guide had that mistake until 2026-11-25, which is how tests that could not
pass were recorded as passing.

```bash
# Test password validation (regex support)
go test -v -run TestPasswordStrengthChecks ./internal/api

# Test change password endpoint, and that PUT /user also stores a chosen password
go test -v -run 'TestUser/(TestUserChangePassword|TestUserUpdatePasswordIsAChosenPassword)' ./internal/api

# Test auth info endpoint
go test -v -run 'TestUser/TestUserAuthInfo' ./internal/api

# Test IsNonDefaultPassword field
go test -v -run 'TestUser/(TestIsNonDefaultPassword|TestUserAuthInfoStruct)' ./internal/models

# Test managed domains, SAML, session expiry and provider removal
go test -race -count=1 -v -run '^Test(ManagedDomainDelegation|SSO|Signup|External|Settings_DefaultProviders)$/^TestManagedDomain' ./internal/api

# Test delegated Entra exchange, including signing key rotation
go test -count=1 -v -run '^TestTokenExchange' ./internal/api

# Test what a verified recovery and an email change do to the flag
go test -v -run 'TestVerify/(TestPasswordRecoveryResets|TestEmailChangeKeeps)' ./internal/api
```

Run the GoTrue migrations first. The nullable `auth.flow_state.saml_session_not_after` column carries the SAML deadline across PKCE exchanges. Older codes have no stored deadline and keep their previous behavior. A fresh sign-in records any deadline supplied by the provider.

Managed-domain tests temporarily install stand-ins for three Cloud SQL functions in the disposable database. Use a fresh fixture from `hack/init_postgres.sql`. The production GoTrue role only needs permission to execute the Cloud functions.

### Run the full user and verification suites

```bash
go test -v -run 'TestPasswordStrengthChecks' ./internal/api
go test -p 1 -v -run '^(TestUser|TestVerify)$' ./internal/api ./internal/models
```

The second command runs the whole `TestUser` and `TestVerify` suites. Run a suite whole at least
once: its tests share one configuration, and a test that leaves a setting changed only breaks
the tests that run after it.

---

## Full Test Suite

### Run All Tests (Entire Project)

```bash
# Using Makefile (recommended)
make test

# Or manually
go test -p 1 ./... -v -count=1
```

### Run Tests with Coverage

```bash
# Generate coverage report
go test -p 1 ./... -coverprofile=coverage.out

# View coverage in browser
go tool cover -html=coverage.out
```

### Run Tests for Specific Packages

```bash
# API tests
go test -v ./internal/api

# Model tests
go test -v ./internal/models

# Configuration tests
go test -v ./internal/conf

# All internal tests
go test -p 1 -v ./internal/...
```

---

## Common Issues and Solutions

### Issue 1: Database Connection Failed

**Error:**
```
failed to connect to `host=localhost user=supabase_auth_admin database=postgres`:
password authentication failed for user "supabase_auth_admin"
```

**Solution:**
```bash
# Run with a fresh Docker database
make docker-test

# Option B: Fix local PostgreSQL
psql -c "ALTER USER supabase_auth_admin WITH PASSWORD 'root';"
```

### Issue 2: Migration Not Applied

**Error:**
```
column "is_non_default_password" does not exist
```

**Solution:**
```bash
# Run migrations first
make migrate_test
```

### Host port 5432 is already in use

Run `make docker-test`. The database and test runner share a private network namespace and can run alongside a local PostgreSQL server.

---

## Continuous integration and upstream coverage

The Test workflow runs on pull requests, pushes to `appflowy4` and `master`, and tags. It runs `make test` against PostgreSQL. The Makefile discovers every Go package with `./...` and runs one package at a time because suites share a database. A second fresh PostgreSQL service has a custom administrator role. CI runs the migration CLI against it and checks schema creation, row-level security and preservation of the password flag on rerun. [Workflow](../.github/workflows/test.yml)

The fork inherited the Supabase Auth suite at `7337e21c`. Subsequent compatible upstream cases are backported into the corresponding Go packages beside the fork cases. Examples include Unicode password length, SSO provider queries with unspecified row order and authentication methods supported at assurance level two. [Upstream base](https://github.com/supabase/auth/commit/7337e21c288c93951cfef3b60c1988ead296c4b7) · [Password tests](https://github.com/supabase/auth/pull/2879) · [SSO tests](https://github.com/supabase/auth/pull/2466) · [Assurance-level tests](https://github.com/supabase/auth/blob/cb30720732a153c4c59992031c1c8359211e1b25/internal/models/amr_test.go)

The PostgreSQL hook tests check the configured deadline inside a successful hook and verify the database error code when a longer hook times out. [Upstream PostgreSQL error assertions](https://github.com/supabase/auth/commit/ee91c5fd31ce3fd6721cb40ae1795ba702b8c9b8)

---

## Performance Testing

### Run Tests in Parallel

```bash
# Run with parallelism
go test -p 1 ./... -parallel 4

# Note: Database tests run serially (-p 1) to avoid conflicts
```

### Run Specific Slow Tests

```bash
# Run only fast tests (< 1s)
go test -p 1 ./... -short

# Run only specific package
go test -v ./internal/api -run TestUser
```

---

## Debugging Failed Tests

### Verbose Output

```bash
# Maximum verbosity
go test -v -race -count=1 ./internal/api
```

### Run Single Test

```bash
# Run only one test function
go test -v ./internal/api -run '^TestUser$/^TestUserChangePasswordSuccess$'

# Run tests matching pattern
go test -v ./internal/api -run '^TestUser$/TestUserChangePassword'
```

### Check Test Logs

```bash
# Run with logging
GOTRUE_LOG_LEVEL=debug go test -v ./internal/api -run '^TestUser$/^TestUserChangePasswordSuccess$'
```

---

## Test Coverage Report

```bash
# Generate coverage for our changes
go test -p 1 ./internal/api ./internal/models -coverprofile=coverage.out

# View HTML report
go tool cover -html=coverage.out -o coverage.html
open coverage.html

# Check coverage percentage
go tool cover -func=coverage.out | grep total
```

---

## Quick Reference

### Essential Commands

| Command | Description |
|---------|-------------|
| `make test` | Run full test suite |
| `make migrate_test` | Run migrations for tests |
| `docker-compose -f docker-compose-dev.yml up -d postgres` | Start test database |
| `go test -p 1 ./... -v` | Run all tests verbosely |
| `go test -run TestName ./package` | Run specific test |
| `go test -p 1 ./... -coverprofile=coverage.out` | Generate coverage |

### Test configuration

The suites load the fixtures in `hack/test.env`. The Docker entry point supplies their expected roles, schema and database URL inside its own PostgreSQL container.

To run the self-hosted migration case separately, build the binary with `make auth` and supply a fresh PostgreSQL instance initialized with a custom administrator instead of the default `postgres` role. The test creates the `auth` schema on its first successful migration.

```bash
DATABASE_URL=postgresql://appflowy_owner:root@localhost:5433/postgres bash hack/test-selfhost-migrations.sh
```

---

## Continuous Testing During Development

### Watch Mode (Manual)

```bash
# Terminal 1: Keep database running
docker-compose -f docker-compose-dev.yml up postgres

# Terminal 2: Run tests on file change (using entr or similar)
find . -name "*.go" | entr -c go test ./internal/api -v
```

### Before Committing

```bash
# Run this checklist
go test -p 1 ./...                           # All tests pass
go vet ./...                            # No vet warnings
go fmt ./...                            # Code formatted
staticcheck ./...                       # Static analysis passes
```

### SCIM account repair and older SAML sessions

The native Admin list and get tests read a repaired account through the generated Admin client. PostgreSQL keeps a permanent ban on the retired UUID. The API returns its end date as `9999-12-31T23:59:59Z`, which existing clients can read. Repeating the repair keeps the original UUID and the old refresh token stays revoked.

Legacy refresh and PKCE tests cover a SAML provider that changed a person’s NameID. Multiple subjects from one eligible provider resolve to the same account. Two distinct providers, a missing identity, or revoked provisioning each prevent an ambiguous or unauthorized grant.
