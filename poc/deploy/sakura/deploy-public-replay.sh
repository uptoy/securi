#!/bin/sh
set -eu
# Root-owned fixed-argument deployer for the public replay service.
#
# Installed (root-owned, mode 0755) at:
#   /usr/local/libexec/securi/deploy/deploy-public-replay
# alongside a root-owned checker copy and a root-owned staging directory.
# The only sudo-permitted entry point is this file with fixed argument
# forms (see securi-deploy.sudoers); no environment is passed on the
# command line (no SETENV): SECURI_OWN_HOST and friends come from
# /etc/securi/egress.env (root-owned, allowlisted keys only).
#
# Usage (root only):
#   deploy-public-replay <release-dir>
#   deploy-public-replay --dry-run <release-dir>
#   deploy-public-replay --rollback
#
# <release-dir> must be under /home/ubuntu/.local/share/securi/releases/
# and contain:
#   image.tar              docker-save archive of the candidate image
#   image.tar.sha256       "<sha256>  image.tar" for sha256sum -c
#   overlay/securi-public-replay.conf
#   overlay/securi-replay.service
#   overlay/replay-broker.mjs
#   overlay/securi-public-ready
# The staged works-auth.env must already exist root-owned (0600) in the
# deploy staging directory; this deployer never copies secrets from
# ubuntu-writable locations and never prints their values.

deploy_dir=/usr/local/libexec/securi/deploy
staging=$deploy_dir/staging
releases_root=/home/ubuntu/.local/share/securi/releases
state_dir=/home/ubuntu/.local/share/securi
active=securi-works-candidate
image_tag=securi-portfolio:sakura-replay

if [ "$(id -u)" -ne 0 ]; then
  echo 'deploy-public-replay must run as root.' >&2
  exit 1
fi

# --- allowlisted host-local environment (no command-line env) ----------
load_egress_env() {
  _file=/etc/securi/egress.env
  [ -f "$_file" ] || return 0
  while IFS='=' read -r _key _value || [ -n "${_key:-}" ]; do
    case "$_key" in
      SECURI_OWN_HOST|SECURI_CONSENT_DIR|SECURI_DB_DIR|PORTFOLIO_AUDIT_CRAWL_MAX_PAGES)
        # Strip one pair of surrounding double quotes, if present.
        _value=${_value#\"}
        _value=${_value%\"}
        export "$_key=$_value"
        ;;
    esac
  done < "$_file"
}
load_egress_env
: "${SECURI_OWN_HOST:?SECURI_OWN_HOST is not set in /etc/securi/egress.env}"

# --- rollback ------------------------------------------------------------
do_rollback() {
  _previous=$(docker ps -a --format '{{.Names}}' | grep -E '^securi-works-pre-replay-[0-9]+$' | sort | tail -n 1 || true)
  if [ -z "$_previous" ]; then
    echo 'rollback failed: no retained previous container found.' >&2
    exit 1
  fi
  systemctl stop securi-public.service || true
  if docker inspect "$active" >/dev/null 2>&1; then
    docker rename "$active" "securi-works-replay-failed-$(date +%s)"
  fi
  docker rename "$_previous" "$active"
  systemctl start securi-public.service
  systemctl start caddy.service
  systemctl is-active securi-replay.service securi-public.service caddy.service
  printf '%s\n' SECURI_ROLLBACK_READY
}

# --- argument forms -------------------------------------------------------
dry_run=0
release=
case "${1:-}" in
  --rollback)
    [ "$#" -eq 1 ] || { echo 'usage: deploy-public-replay --rollback' >&2; exit 2; }
    do_rollback
    exit 0
    ;;
  --dry-run)
    dry_run=1
    shift
    ;;
esac
[ "$#" -eq 1 ] || { echo 'usage: deploy-public-replay [--dry-run] <release-dir> | --rollback' >&2; exit 2; }
release=$1

# --- release validation ---------------------------------------------------
case "$release" in
  "$releases_root"/*) ;;
  *) echo "release dir must be under $releases_root" >&2; exit 2 ;;
esac
[ -d "$release" ] || { echo "release dir not found: $release" >&2; exit 2; }
canonical=$(realpath -- "$release")
case "$canonical" in
  "$releases_root"/*) ;;
  *) echo 'release dir canonicalizes outside the releases root; refusing.' >&2; exit 2 ;;
esac
for _required in image.tar image.tar.sha256 \
    overlay/securi-public-replay.conf overlay/securi-replay.service \
    overlay/replay-broker.mjs overlay/securi-public-ready; do
  if [ ! -f "$canonical/$_required" ]; then
    echo "release is missing required file: $_required" >&2
    exit 2
  fi
done
(cd "$canonical" && sha256sum -c image.tar.sha256 >/dev/null) || {
  echo 'image.tar checksum verification failed; refusing to deploy.' >&2
  exit 2
}

# Root-owned staged secrets must pre-exist; never sourced from ubuntu dirs.
if [ ! -f "$staging/works-auth.env" ]; then
  echo "staged works-auth.env missing in $staging (operator must place it root-owned 0600)." >&2
  exit 2
fi
_owner=$(stat -c '%u' "$staging/works-auth.env")
if [ "$_owner" -ne 0 ]; then
  echo 'staged works-auth.env must be root-owned.' >&2
  exit 2
fi

# --- stage root-owned installer inputs ------------------------------------
install -d -m 0755 "$staging"
for _f in securi-public-replay.conf securi-replay.service replay-broker.mjs securi-public-ready; do
  install -m 0644 "$canonical/overlay/$_f" "$staging/$_f"
done
install -m 0644 "$deploy_dir/check-replay-candidate.py" "$staging/check-replay-candidate.py"

# --- load candidate image ---------------------------------------------------
if [ "$dry_run" -eq 0 ]; then
  _loaded=$(docker load -i "$canonical/image.tar" | tail -n 1)
  _loaded_ref=${_loaded#Loaded image: }
  docker tag "$_loaded_ref" "$image_tag"
fi

# --- invoke the installer with the root-owned staging base -----------------
export SECURI_PUBLIC_BASE=$staging
if [ "$dry_run" -eq 1 ]; then
  "$deploy_dir/install-public-replay.sh" --dry-run
else
  "$deploy_dir/install-public-replay.sh"
fi
printf '%s\n' SECURI_DEPLOY_READY
