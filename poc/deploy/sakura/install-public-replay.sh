#!/bin/sh
set -eu

base=/home/ubuntu/.local/share/securi/public-candidate
active=securi-works-candidate
preview=securi-replay-preview
image=securi-portfolio:sakura-replay
reference_sha=
shared_lease=
if [ "${1:-}" = --modes ]; then
  if [ "$#" -eq 3 ] && [ "$3" = --lease ]; then shared_lease=1; else [ "$#" -eq 2 ] || exit 2; fi
  reference_sha=$2
  case "$reference_sha" in ''|*[!a-f0-9]*) exit 2 ;; esac
  [ "${#reference_sha}" -eq 64 ]
  image=securi-portfolio:sakura-modes
  systemctl is-active --quiet securi-replay.service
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
node_source=$(docker create --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 --network none --entrypoint /bin/true "$(docker inspect --format '{{.Image}}' "$active")")
trap 'docker rm -f "$node_source" >/dev/null' EXIT
docker cp "$node_source:/usr/local/bin/node" /usr/local/libexec/securi/node
docker rm "$node_source" >/dev/null
trap - EXIT
/usr/local/libexec/securi/node --check "$base/replay-broker.mjs"
install -m 0644 "$base/replay-broker.mjs" /usr/local/libexec/securi/replay-broker.mjs
install -m 0644 "$base/securi-replay.service" /etc/systemd/system/securi-replay.service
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
  # Web-Check bridge stays default-off (DEPLOY-CONSISTENCY M3); the base URL is
  # passed through from the host env (empty unless a loopback URL is set).
  docker create --name "$name" --network securi-public --publish "127.0.0.1:$port:8080" \
    --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
    --memory 512m --memory-swap 512m --cpus 1 --pids-limit 128 --cap-drop ALL \
    --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,nosuid,nodev,size=32m \
    --sysctl net.ipv6.conf.all.disable_ipv6=1 \
    --mount type=bind,src=/run/securi-replay,dst=/run/securi-replay,readonly \
    -e PORTFOLIO_REPLAY_SOCKET=1 -e PORTFOLIO_WEB_CHECK=0 \
    -e "PORTFOLIO_WEB_CHECK_BASE_URL=${PORTFOLIO_WEB_CHECK_BASE_URL:-}" \
    --env-file "$config" "$@" "$image" >/dev/null
}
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
previous="securi-works-pre-replay-$(date +%s)"
docker rename "$active" "$previous"
recover() {
  if docker inspect "$active" >/dev/null 2>&1; then
    systemctl stop securi-public.service || true
    docker rename "$active" "securi-works-replay-failed-$(date +%s)"
  fi
  docker rename "$previous" "$active"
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
