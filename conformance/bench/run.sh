#!/usr/bin/env bash
# Runs the benchmark with a temporary PostgreSQL. Arguments go to the program:
#   conformance/bench/run.sh -cpus 0 -cores 1
# LOAD_CPUS and DB_CPUS say where the load generator and the database run. They
# must not overlap with -cpus, nor share a physical core with them.
set -euo pipefail
cd "$(dirname "$0")"
docker=(docker ${DOCKER_CONTEXT_NAME:+--context "$DOCKER_CONTEXT_NAME"})
work=$(mktemp -d)
id= bench=
trap '[ -z "$bench" ] || kill "$bench" 2>/dev/null || true; [ -z "$id" ] || "${docker[@]}" stop -t 1 "$id" >/dev/null; rm -rf "$work"' EXIT
trap 'exit 1' INT TERM
go build -o "$work/" . ./goserver
id=$("${docker[@]}" run --detach --rm --cpuset-cpus "$DB_CPUS" --shm-size 512m --tmpfs /var/lib/postgresql \
	-e POSTGRES_PASSWORD=bench postgres:18-alpine -c max_connections=300 -c shared_buffers=512MB)
# The address of the container, as published ports go through a proxy process.
address=$("${docker[@]}" inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$id")
for _ in $(seq 60); do
	"${docker[@]}" exec "$id" pg_isready -q -h 127.0.0.1 -U postgres && break
	sleep .5
done
taskset -c "$LOAD_CPUS" "$work/bench" -postgres "postgres://postgres:bench@$address:5432/postgres?sslmode=disable" \
	-go "$work/goserver" -script "$PWD/server.mjs" "$@" &
bench=$!
wait "$bench"
bench=
