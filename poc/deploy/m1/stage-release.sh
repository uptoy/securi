#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
  printf '%s\n' 'Usage: stage-release.sh <verified-assets> <new-output-directory>' >&2
  exit 2
fi

assets=$1
output=$2
here=$(CDPATH='' cd "$(dirname "$0")" && pwd -P)
poc=$(CDPATH='' cd "$here/../.." && pwd -P)
mkdir -m 0700 "$output"
node "$poc/bin/stage-engine.mjs" "$output/engine" "$assets"
mkdir -m 0755 "$output/build"
for file in Dockerfile.engine start-dnssec.mjs unbound-portfolio.conf unbound-recursive.conf; do
  cp "$poc/deploy/cloud-run/$file" "$output/build/"
done
tar -czf "$output/release.tgz" -C "$output" engine build
(cd "$output" && shasum -a 256 release.tgz > SHA256SUMS)
