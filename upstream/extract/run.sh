#!/usr/bin/env bash
# Writes upstream/<version>/manifest.json for each version given (stable, beta
# or a number). Default: both tracked versions.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
[ $# -gt 0 ] || set -- stable beta
for version in "$@"; do
	node "$root/with-version.mjs" "$version" "$root/extract" sh -c 'node src/extract.ts "$0/$BETTER_AUTH_VERSION"' "$root"
done
