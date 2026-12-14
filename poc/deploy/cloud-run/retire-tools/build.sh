#!/bin/sh
set -eu

here=$(CDPATH='' cd "$(dirname "$0")" && pwd -P)
securi=$(CDPATH='' cd "$here/../../../.." && pwd -P)
tool="$securi/tools/retire"
upstream="$securi/retire.js"
image=${1:-portfolio-retire-tools:local}
base=${RETIRE_NODE_IMAGE:-node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070}

docker image inspect "$base" >/dev/null
stage=$(mktemp -d "${TMPDIR:-/tmp}/securi-retire-tools.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM

mkdir -p "$stage/poc/bin" "$stage/poc/src" "$stage/tools/retire" "$stage/retire.js/repository"
cp "$here/Dockerfile" "$stage/"
cp "$securi/poc/bin/engine-retire.mjs" "$stage/poc/bin/"
cp "$securi/poc/src/web-advisories.mjs" "$securi/poc/src/web-types.mjs" "$stage/poc/src/"
# Never copy the host's tools/retire/node_modules: its contents are not verified.
# Install the locked packages inside the stage instead. npm ci checks each
# tarball against the lockfile integrity, --ignore-scripts runs no install
# hooks, and --no-bin-links avoids symlinks (the Dockerfile rejects them).
cp "$tool/package.json" "$tool/package-lock.json" "$stage/tools/retire/"
(cd "$stage/tools/retire" && npm ci --ignore-scripts --no-bin-links --no-audit --no-fund)
cp "$upstream/LICENSE.md" "$upstream/NOTICE.md" "$stage/retire.js/"
cp "$upstream/repository/jsrepository-v5.json" "$stage/retire.js/repository/"

set --
if [ -n "${RETIRE_PLATFORM:-}" ]; then set -- --platform "$RETIRE_PLATFORM"; fi
docker build "$@" --pull=false --network none --build-arg RETIRE_NODE_IMAGE="$base" -t "$image" "$stage"
