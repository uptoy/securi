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
# Deterministic archive (R21-11): sorted entries, fixed epoch, uid/gid 0,
# and gzip -n (no embedded name/timestamp), so the same staged tree always
# produces the same release.tgz and SHA256SUMS. SOURCE_DATE_EPOCH overrides
# the fixed 2000-01-01 epoch. GNU tar takes the flags directly; macOS
# bsdtar has no --sort/--mtime, so normalize mtimes with touch and feed a
# sorted file list instead (uid/gid 0 via --uid/--gid/--uname/--gname).
release_epoch=${SOURCE_DATE_EPOCH:-946684800}
case "$release_epoch" in
  ''|*[!0-9]*) printf '%s\n' 'SOURCE_DATE_EPOCH must be a non-negative integer' >&2; exit 2 ;;
esac
case "$(tar --version 2>&1 | head -n 1)" in
  *'GNU tar'*)
    tar --sort=name --mtime="@$release_epoch" --owner=0 --group=0 --numeric-owner \
      -cf "$output/.release.tar" -C "$output" engine build
    ;;
  *)
    release_stamp=$(TZ=UTC date -u -r "$release_epoch" +%Y%m%d%H%M.%S 2>/dev/null || printf '%s' 200001010000.00)
    case "$release_stamp" in
      *[!0-9.]*) release_stamp=200001010000.00 ;;
    esac
    (cd "$output" && TZ=UTC find engine build -type f -exec touch -t "$release_stamp" {} + && TZ=UTC find engine build -type d -exec touch -t "$release_stamp" {} + && find engine build -print | LC_ALL=C sort > .release-list)
    (cd "$output" && tar --no-recursion --format=ustar --uid 0 --gid 0 --uname root --gname root --numeric-owner -cf .release.tar -T .release-list)
    rm -f "$output/.release-list"
    ;;
esac
gzip -n -c "$output/.release.tar" > "$output/release.tgz"
rm -f "$output/.release.tar"
(cd "$output" && shasum -a 256 release.tgz > SHA256SUMS)
