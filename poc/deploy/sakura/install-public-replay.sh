#!/bin/sh
set -eu
# Leading --dry-run (before any --modes arguments) prints the plan after the
# read-only prechecks below and changes nothing (R21-14). Usage:
#   install-public-replay.sh [--dry-run] [--modes <sha256> [--lease]]
dry_run=0
case "${1:-}" in
  --dry-run) dry_run=1; shift ;;
  -h|--help)
    printf '%s\n' 'usage: install-public-replay.sh [--dry-run] [--modes <sha256> [--lease]]' 'default (no --dry-run) installs as root' >&2
    exit 0 ;;
esac
# Own (approved) host for own-vs-public mode determination. No default in
# code and no real domain in git: set it host-locally in
# /etc/securi/egress.env (loaded into this shell) to the bare approved
# hostname (no scheme, port, or path). The same host must also appear in
# PORTFOLIO_AUDIT_HOSTS (works-auth.env), or the own-host detailed path
# stays closed. Fail loud here, before any change, rather than at the
# first own-host determination inside the container (src/own-host.mjs).
: "${SECURI_OWN_HOST:?set SECURI_OWN_HOST (e.g. in /etc/securi/egress.env)}"
case "$SECURI_OWN_HOST" in
  *[![:space:]]*) ;;
  *) echo 'SECURI_OWN_HOST is blank. Set it in /etc/securi/egress.env.' >&2; exit 2 ;;
esac
# Consent ledger mount (preparation only, default off): when
# SECURI_CONSENT_DIR names an existing host directory, the active
# container additionally gets it bind-mounted read-write at the fixed
# container path /run/securi-consent (see make_app below). --read-only
# and tmpfs /tmp stay unchanged; this directory is then the only other
# writable path. The mount alone enables nothing: consent stays off
# until works-auth.env sets PORTFOLIO_CONSENT=1 with
# PORTFOLIO_CONSENT_FILE under /run/securi-consent (conditional approval
# granted 2026-12-14 in docs/operations/APPROVAL-REGISTRY.md; the operator
# sets it during deployment). Unset means startup conditions exactly as before.
# The directory must pre-exist (the ledger adapters never mkdir), mode
# 0700 owned by the container uid (node in the image), or ledger writes
# fail closed (503). A comma cannot appear (docker --mount CSV), and
# the host root and the replay run directory are refused as sources,
# judged after canonicalization (realpath): //, /., /.., /tmp/.. and
# symlinks to them do not slip through.
if [ -n "${SECURI_CONSENT_DIR:-}" ]; then
  case "$SECURI_CONSENT_DIR" in
    /*) ;;
    *) echo 'SECURI_CONSENT_DIR must be an absolute path.' >&2; exit 2 ;;
  esac
  case "$SECURI_CONSENT_DIR" in
    *,*) echo 'SECURI_CONSENT_DIR must not contain a comma.' >&2; exit 2 ;;
  esac
  # Canonicalize before judging (AL58 F1): a plain string compare with
  # / lets //, /., /.., /tmp/.. and symlinks (including relative ones)
  # naming the root through, and /run or /run/securi-replay (the replay
  # socket dir, mounted read-only into both containers below) were not
  # refused at all. realpath also resolves symlinks, so a link to any
  # of the refused dirs is refused. When realpath cannot canonicalize
  # (missing binary, unresolvable path) and the directory exists, fail
  # loud rather than mount an unverified source. The canonical path
  # replaces the variable, so the mount in make_app uses it.
  _securi_consent_dir=
  if command -v realpath >/dev/null 2>&1; then
    if _securi_consent_dir=$(realpath -- "$SECURI_CONSENT_DIR" 2>/dev/null); then
      case "$_securi_consent_dir" in
        /*) ;;
        *) _securi_consent_dir= ;;
      esac
    fi
  fi
  case "$_securi_consent_dir" in
    /)
      echo 'SECURI_CONSENT_DIR must not be the host root directory.' >&2; exit 2 ;;
    /run|/run/securi-replay)
      echo 'SECURI_CONSENT_DIR must not be /run or /run/securi-replay (the replay run directory).' >&2; exit 2 ;;
  esac
  if [ ! -d "$SECURI_CONSENT_DIR" ]; then
    echo 'SECURI_CONSENT_DIR must name an existing directory (pre-create it 0700, owned by the container uid; the ledger adapters never mkdir).' >&2; exit 2
  fi
  if [ -z "$_securi_consent_dir" ]; then
    echo 'SECURI_CONSENT_DIR could not be canonicalized (realpath failed); refusing to mount an unverified directory.' >&2; exit 2
  fi
  SECURI_CONSENT_DIR=$_securi_consent_dir
fi

# Audit database mount (opt-in): when SECURI_DB_DIR names an existing host
# directory, containers get it bind-mounted read-write at /run/securi-db and
# SECURI_DB_PATH=/run/securi-db/audit.db is passed explicitly. The preview
# container gets its own throwaway DB directory under $proof/db. The
# directory must pre-exist (mode 0700, owned by the container uid) and must
# not be /, /run or /run/securi-replay. Unset keeps startup exactly as
# before (file consent ledger, in-memory jobs, 30-minute retention).
if [ -n "${SECURI_DB_DIR:-}" ]; then
  case "$SECURI_DB_DIR" in
    /*) ;;
    *) echo 'SECURI_DB_DIR must be an absolute path.' >&2; exit 2 ;;
  esac
  case "$SECURI_DB_DIR" in
    *,*) echo 'SECURI_DB_DIR must not contain a comma.' >&2; exit 2 ;;
  esac
  _securi_db_dir=
  if command -v realpath >/dev/null 2>&1; then
    if _securi_db_dir=$(realpath -- "$SECURI_DB_DIR" 2>/dev/null); then
      case "$_securi_db_dir" in
        /*) ;;
        *) _securi_db_dir= ;;
      esac
    fi
  fi
  case "$_securi_db_dir" in
    /)
      echo 'SECURI_DB_DIR must not be the host root directory.' >&2; exit 2 ;;
    /run|/run/securi-replay)
      echo 'SECURI_DB_DIR must not be /run or /run/securi-replay (the replay run directory).' >&2; exit 2 ;;
  esac
  if [ ! -d "$SECURI_DB_DIR" ]; then
    echo 'SECURI_DB_DIR must name an existing directory (pre-create it 0700, owned by the container uid).' >&2; exit 2
  fi
  if [ -z "$_securi_db_dir" ]; then
    echo 'SECURI_DB_DIR could not be canonicalized (realpath failed); refusing to mount an unverified directory.' >&2; exit 2
  fi
  SECURI_DB_DIR=$_securi_db_dir
fi

# Staging base holding the unit files, broker, checker and works-auth.env.
# The root-owned deployer (deploy-public-replay.sh) overrides this to its
# root-owned staging directory; the default keeps the established path.
base=${SECURI_PUBLIC_BASE:-/home/ubuntu/.local/share/securi/public-candidate}
active=securi-works-candidate
preview=securi-replay-preview
image=securi-portfolio:sakura-replay
reference_sha=
shared_lease=
state=/home/ubuntu/.local/share/securi
# Privilege + dry-run precheck (R21-14): this installer writes /etc and
# /usr/local, so a real run must be root; fail before any mutation rather
# than halfway through. --dry-run validates the read-only preconditions
# (staged files, commands) and prints the plan, changing nothing.
if [ "$dry_run" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  echo 'install-public-replay.sh must run as root (writes /etc/systemd/system and /usr/local/libexec/securi).' >&2; exit 1
fi
if [ "$dry_run" -eq 1 ]; then
  for _required in securi-public-replay.conf securi-replay.service replay-broker.mjs own-host.mjs web-types.mjs check-replay-candidate.py works-auth.env; do
    if [ ! -f "$base/$_required" ]; then
      echo "dry-run precheck failed: missing staged file $_required" >&2; exit 1
    fi
  done
  for _cmd in docker systemctl openssl sha256sum python3; do
    command -v "$_cmd" >/dev/null 2>&1 || { echo "dry-run precheck failed: command not found: $_cmd" >&2; exit 1; }
  done
  if [ "$(id -u)" -ne 0 ]; then printf '%s\n' 'dry-run note: not running as root; a real run requires root'; fi
  printf '%s\n' 'dry-run: would install the replay broker + public unit, validate a preview container on 127.0.0.1:18790, then recreate the active container on 127.0.0.1:18789 (512m cgroup, NODE_OPTIONS heap cap 384). No changes made.'
  printf '%s\n' SECURI_PUBLIC_REPLAY_DRY_RUN_READY
  exit 0
fi
# Broker startup gate (replay-broker.mjs prepareSocket): the state dir
# must be ubuntu-owned 0700 and diagnostic.lock an ubuntu-owned regular
# file, or the broker exits before binding worker.sock. Admin scripts
# create the lock via a `9>` redirect as ubuntu; this installer runs
# privileged, so create it explicitly, and only when absent (replacing
# the inode would break flock coordination with current holders).
# A pre-existing lock with the wrong owner or type is intentionally NOT
# repaired here (same inode/flock reason): chown ubuntu:ubuntu, or remove
# it while no holder has it locked, then rerun this installer.
install -d -m 0700 -o ubuntu -g ubuntu "$state"
if [ ! -e "$state/diagnostic.lock" ]; then
  install -m 0600 -o ubuntu -g ubuntu /dev/null "$state/diagnostic.lock"
fi
# Public unit drop-in (Requires/After replay + socket wait). Owned here,
# not by install-guarded-startup.sh: that one-time bootstrap must keep
# working with no replay installed, and this installer is the rerun path
# for replay upgrades (--modes) where guarded startup never reruns.
install_replay_dropin() {
  install -d -m 0755 /etc/systemd/system/securi-public.service.d
  install -m 0644 "$base/securi-public-replay.conf" /etc/systemd/system/securi-public.service.d/securi-public-replay.conf
  # Readiness gate must use /healthz (body "ok"), valid in both Basic and
  # public modes. The pre-public /report.pdf 401 expectation loops forever
  # once PORTFOLIO_AUTH=none serves the sample PDF anonymously (200).
  install -m 0755 "$base/securi-public-ready" /usr/local/sbin/securi-public-ready
}
if [ "${1:-}" = --modes ]; then
  if [ "$#" -eq 3 ] && [ "$3" = --lease ]; then shared_lease=1; else [ "$#" -eq 2 ] || exit 2; fi
  reference_sha=$2
  case "$reference_sha" in ''|*[!a-f0-9]*) exit 2 ;; esac
  [ "${#reference_sha}" -eq 64 ]
  image=securi-portfolio:sakura-modes
  systemctl is-active --quiet securi-replay.service
  install_replay_dropin
  systemctl daemon-reload
  if [ -n "$shared_lease" ]; then
    /usr/local/libexec/securi/node --check "$base/replay-broker.mjs"
    previous_broker=$(mktemp "$base/replay-broker.previous.XXXXXX")
    cp /usr/local/libexec/securi/replay-broker.mjs "$previous_broker"
    install -m 0644 "$base/replay-broker.mjs" /usr/local/libexec/securi/replay-broker.mjs
    if ! (systemctl restart securi-replay.service && systemctl start securi-public.service caddy.service); then
      install -m 0644 "$previous_broker" /usr/local/libexec/securi/replay-broker.mjs
      systemctl restart securi-replay.service
      systemctl start securi-public.service caddy.service
      exit 1
    fi
  fi
else
  [ "$#" -eq 0 ] || exit 2
install -d -m 0755 /usr/local/libexec/securi
# Bounded like every sibling create/run below (audit F4): this container
# is never started (/bin/true entrypoint, removed after `docker cp`), but
# it must not be the one unbounded create in the tree.
# 既存のアクティブコンテナのイメージを優先し、無ければ既定イメージ（新規ホスト）を使う。
node_image=$(docker inspect --format '{{.Image}}' "$active" 2>/dev/null || true)
if [ -z "$node_image" ]; then node_image=$image; fi
node_source=$(docker create --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 --network none --memory 512m --memory-swap 512m --cpus 1 --pids-limit 128 --entrypoint /bin/true "$node_image")
trap 'docker rm -f "$node_source" >/dev/null' EXIT
docker cp "$node_source:/usr/local/bin/node" /usr/local/libexec/securi/node
docker rm "$node_source" >/dev/null
trap - EXIT
/usr/local/libexec/securi/node --check "$base/replay-broker.mjs"
# replay-broker.mjs は ../../src/own-host.mjs を読む（/usr/local/libexec/securi から見て /usr/local/src）。
# 依存の2ファイル（own-host.mjs → web-types.mjs）を同じ相対位置へ配置する。
install -d -m 0755 /usr/local/src
install -m 0644 "$base/own-host.mjs" "$base/web-types.mjs" /usr/local/src/
install -m 0644 "$base/replay-broker.mjs" /usr/local/libexec/securi/replay-broker.mjs
install -m 0644 "$base/securi-replay.service" /etc/systemd/system/securi-replay.service
install_replay_dropin
systemd-analyze verify /etc/systemd/system/securi-replay.service
systemctl daemon-reload
systemctl enable --now securi-replay.service
fi
for attempt in $(seq 1 15); do
  [ ! -S /run/securi-replay/worker.sock ] || break
  sleep 1
done
test "$(stat -c '%u:%a' /run/securi-replay/worker.sock)" = 1000:600

umask 077
proof=$(mktemp -d "$base/replay-validation.XXXXXX")
password=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
hash=$(printf 'preview:%s' "$password" | sha256sum | cut -d ' ' -f 1)
sed '/^PORTFOLIO_BASIC_CREDENTIALS=/d' "$base/works-auth.env" > "$proof/app.env"
printf 'PORTFOLIO_BASIC_CREDENTIALS={"preview":"%s"}\n' "$hash" >> "$proof/app.env"

make_app() {
  name=$1
  port=$2
  config=$3
  set --
  if [ -n "$reference_sha" ]; then
    set -- -e PORTFOLIO_AUDIT_TLS_REFERENCE=/app/data/tls-reference.json \
      -e "PORTFOLIO_AUDIT_TLS_REFERENCE_SHA256=$reference_sha"
  fi
  if [ -n "$shared_lease" ]; then set -- "$@" -e PORTFOLIO_DIAGNOSTIC_LEASE=1; fi
  # Deploy-side crawl kill switch (R21-07): when the operator shell sets
  # PORTFOLIO_AUDIT_CRAWL_MAX_PAGES, pass it through (clamped in app code;
  # can only lower the mode budgets). Unset keeps startup exactly as before.
  if [ -n "${PORTFOLIO_AUDIT_CRAWL_MAX_PAGES:-}" ]; then set -- "$@" -e "PORTFOLIO_AUDIT_CRAWL_MAX_PAGES=$PORTFOLIO_AUDIT_CRAWL_MAX_PAGES"; fi
  # Consent ledger mount, prep only (SECURI_CONSENT_DIR guard above):
  # active container uses the production ledger (exactly one writer process
  # per ledger file); the preview container gets its own empty ledger dir
  # at $proof/consent so candidate checks never share the production ledger.
  if [ -n "${SECURI_CONSENT_DIR:-}" ]; then
    if [ "$name" = "$active" ]; then
      set -- "$@" --mount "type=bind,src=$SECURI_CONSENT_DIR,dst=/run/securi-consent"
    elif [ -d "$proof/consent" ]; then
      set -- "$@" --mount "type=bind,src=$proof/consent,dst=/run/securi-consent"
    fi
  fi
  # Audit database mount (opt-in, SECURI_DB_DIR guard above): the active
  # container uses the production DB directory; the preview container gets
  # its own empty DB under $proof/db so candidate checks never share it.
  if [ -n "${SECURI_DB_DIR:-}" ]; then
    if [ "$name" = "$active" ]; then
      set -- "$@" --mount "type=bind,src=$SECURI_DB_DIR,dst=/run/securi-db" -e SECURI_DB_PATH=/run/securi-db/audit.db
    elif [ -d "$proof/db" ]; then
      set -- "$@" --mount "type=bind,src=$proof/db,dst=/run/securi-db" -e SECURI_DB_PATH=/run/securi-db/audit.db
    fi
  fi
  # Heap cap (R16-01): --memory 512m bounds the cgroup, but Node's default
  # heap ignores it and can OOM-kill mid-diagnosis. Cap old-space at 384
  # (the Dockerfile.basic image ENV value), leaving 128m of the cgroup for
  # non-heap memory. The -e after --env-file wins over any NODE_OPTIONS in
  # works-auth.env, so the app env file cannot raise the heap past the cap.
  # Web-Check bridge stays default-off (DEPLOY-CONSISTENCY M3); the base URL is
  # passed through from the host env (empty unless a loopback URL is set).
  # SECURI_OWN_HOST likewise passes through from the host env (guarded
  # non-blank at the top of this script); the resolver trims/lowercases it.
  docker create --name "$name" --network securi-public --publish "127.0.0.1:$port:8080" \
    --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
    --memory 512m --memory-swap 512m --cpus 1 --pids-limit 128 --cap-drop ALL \
    --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,nosuid,nodev,size=32m \
    --sysctl net.ipv6.conf.all.disable_ipv6=1 \
    --mount type=bind,src=/run/securi-replay,dst=/run/securi-replay,readonly \
    -e "SECURI_OWN_HOST=$SECURI_OWN_HOST" \
    -e PORTFOLIO_REPLAY_SOCKET=1 -e PORTFOLIO_WEB_CHECK=0 \
    -e "PORTFOLIO_WEB_CHECK_BASE_URL=${PORTFOLIO_WEB_CHECK_BASE_URL:-}" \
    --env-file "$config" "$@" -e NODE_OPTIONS=--max-old-space-size=384 "$image" >/dev/null
}
mkdir -m 0700 "$proof/consent"
chown 1000:1000 "$proof/consent"
mkdir -m 0700 "$proof/db"
chown 1000:1000 "$proof/db"
make_app "$preview" 18790 "$proof/app.env"
trap 'docker rm -f "$preview" >/dev/null 2>&1 || true' EXIT
docker start "$preview" >/dev/null
if [ -n "$shared_lease" ]; then
  printf '%s\n' "$password" | python3 "$base/check-replay-candidate.py" --shared-lock
elif [ -n "$reference_sha" ]; then
  printf '%s\n' "$password" | python3 "$base/check-replay-candidate.py" --both-modes
else
  printf '%s\n' "$password" | python3 "$base/check-replay-candidate.py"
fi
docker rm -f "$preview" >/dev/null
trap - EXIT

systemctl stop securi-public.service
# 新規ホスト（既存のアクティブコンテナが無い）では改名を飛ばす。既存がある場合だけ改名し、失敗時に戻す。
previous=
if docker inspect "$active" >/dev/null 2>&1; then
  previous="securi-works-pre-replay-$(date +%s)"
  docker rename "$active" "$previous"
fi
recover() {
  if docker inspect "$active" >/dev/null 2>&1; then
    systemctl stop securi-public.service || true
    docker rename "$active" "securi-works-replay-failed-$(date +%s)"
  fi
  if [ -n "$previous" ]; then
    docker rename "$previous" "$active"
  fi
  systemctl start securi-public.service
  systemctl start caddy.service
}
trap recover EXIT
make_app "$active" 18789 "$base/works-auth.env"
systemctl start securi-public.service
systemctl start caddy.service
systemctl is-active securi-replay.service securi-public.service caddy.service
trap - EXIT
printf '%s\n' SECURI_PUBLIC_REPLAY_READY
