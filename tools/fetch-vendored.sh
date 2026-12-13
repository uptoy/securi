#!/usr/bin/env bash
set -euo pipefail

# Populate vendored tool directories that are excluded from git.
# For each tool: reuse the checkout if present, otherwise clone it,
# then check out the expected commit. Set DRY_RUN=1 to print the
# commands without executing them.

DRY_RUN="${DRY_RUN:-0}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

NAMES=(nuclei-templates juice-shop testssl.sh nikto)
URLS=(
  "https://github.com/projectdiscovery/nuclei-templates.git"
  "https://github.com/juice-shop/juice-shop.git"
  "https://github.com/drwetter/testssl.sh.git"
  "https://github.com/sullo/nikto.git"
)
HEADS=(b26700f 9fdb1f8 f14f661 312645d)

run() {
  if [[ "$DRY_RUN" == "1" ]]; then
    printf '+'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

for i in "${!NAMES[@]}"; do
  name="${NAMES[$i]}"
  url="${URLS[$i]}"
  expected="${HEADS[$i]}"
  dir="$ROOT/tools/$name"

  echo "== $name ($expected) =="

  if [[ -d "$dir/.git" ]]; then
    if [[ "$DRY_RUN" == "1" ]]; then
      printf '+ git -C %q status --porcelain\n' "$dir"
    elif [[ -n "$(git -C "$dir" status --porcelain)" ]]; then
      echo "error: $dir has uncommitted changes; aborting" >&2
      exit 1
    fi
    run git -C "$dir" fetch origin
    run git -C "$dir" checkout "$expected"
  elif [[ -e "$dir" && "$DRY_RUN" != "1" ]]; then
    echo "error: $dir exists but is not a git checkout; aborting" >&2
    exit 1
  else
    run git clone "$url" "$dir"
    run git -C "$dir" checkout "$expected"
  fi
done
