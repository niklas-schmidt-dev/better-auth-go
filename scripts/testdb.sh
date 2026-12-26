#!/usr/bin/env bash
# Usage: scripts/testdb.sh up | env | down
#   eval "$(scripts/testdb.sh env)" && go test ./...
set -euo pipefail
cd "$(dirname "$0")/.."
dc() { docker ${DOCKER_CONTEXT_NAME:+--context "$DOCKER_CONTEXT_NAME"} compose "$@"; }
port() { dc port "$1" "$2" 2>/dev/null | sed 's/.*://'; }
case "${1:-}" in
up) dc up -d --wait ;;
down) dc down -v ;;
env)
	echo "export BETTERAUTH_TEST_POSTGRES='postgres://user:password@127.0.0.1:$(port postgres 5432)/better_auth?sslmode=disable'"
	echo "export BETTERAUTH_TEST_MYSQL='root:root_password@tcp(127.0.0.1:$(port mysql 3306))/better_auth?parseTime=true&multiStatements=true'"
	echo "export BETTERAUTH_TEST_MONGODB='mongodb://127.0.0.1:$(port mongodb 27017)/?directConnection=true'"
	echo "export BETTERAUTH_TEST_MSSQL='sqlserver://sa:Password123!@127.0.0.1:$(port mssql 1433)?database=master'"
	echo "export BETTERAUTH_TEST_REDIS='redis://127.0.0.1:$(port redis 6379)/0'"
	;;
*) sed -n '2,4p' "$0"; exit 2 ;;
esac
