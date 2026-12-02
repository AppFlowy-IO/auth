#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
repo_dir=$(pwd)
go_version=$(awk '$1 == "go" { print $2 }' go.mod)
database=$(docker run --detach --rm \
    --env POSTGRES_PASSWORD=root \
    --mount "type=bind,src=$repo_dir/hack/init_postgres.sql,dst=/docker-entrypoint-initdb.d/10-auth.sql,readonly" \
    postgres:15)
trap 'docker rm -fv "$database" >/dev/null' EXIT

# initdb uses a socket before the fixture is ready. Wait for the final TCP listener.
docker exec "$database" timeout 60 sh -c 'until pg_isready -q -h 127.0.0.1 -U postgres; do sleep 1; done'

# The upstream fixtures expect PostgreSQL on localhost:5432. Sharing its network
# namespace keeps the suite isolated from databases on the developer's machine.
docker run --rm --network "container:$database" \
    --user "$(id -u):$(id -g)" \
    --env GOPATH=/tmp/gopath --env GOCACHE=/tmp/go-build \
    --mount "type=bind,src=$repo_dir,dst=/work" --workdir /work \
    "golang:$go_version" sh -ec 'make migrate_test && make test'
