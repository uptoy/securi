#!/bin/sh
set -eu
# Production VPS IP is read from the host environment, never stored in git.
# Set it in /etc/securi/egress.env (see deploy/sakura/egress.env.example).
: "${SECURI_PROD_IP:?set SECURI_PROD_IP (e.g. in /etc/securi/egress.env)}"
# Same for the own (approved) host: a container recreated below must carry
# it, or the first own-host determination inside it throws (src/own-host.mjs).
: "${SECURI_OWN_HOST:?set SECURI_OWN_HOST (e.g. in /etc/securi/egress.env)}"
case "$SECURI_OWN_HOST" in
  *[![:space:]]*) ;;
  *) echo 'SECURI_OWN_HOST is blank. Set it in /etc/securi/egress.env.' >&2; exit 2 ;;
esac

base=/home/ubuntu/.local/share/securi/public-candidate
cd "$base"
if ! docker network inspect securi-public >/dev/null 2>&1; then
  docker network create --driver bridge --ipv6=false \
    --opt com.docker.network.bridge.name=securi-br0 \
    --opt com.docker.network.bridge.enable_icc=false securi-public >/dev/null
fi
test "$(docker network inspect --format '{{.Driver}} {{.EnableIPv6}} {{index .Options "com.docker.network.bridge.name"}} {{index .Options "com.docker.network.bridge.enable_icc"}}' securi-public)" = 'bridge false securi-br0 false'

install -m 0755 "$base/guest-egress.sh" /usr/local/sbin/securi-guest-egress
install -m 0644 "$base/securi-egress.service" /etc/systemd/system/securi-egress.service
systemctl daemon-reload
systemctl enable --now securi-egress.service
iptables -w -C DOCKER-USER -i securi-br0 -m conntrack --ctstate NEW -j SECURI-EGRESS
iptables -w -C INPUT -i securi-br0 -m conntrack --ctstate NEW -j REJECT
iptables -w -C SECURI-EGRESS -d 169.254.0.0/16 -j REJECT
iptables -w -C SECURI-EGRESS -d "$SECURI_PROD_IP"/32 -j REJECT

active=securi-works-candidate
image=$(docker inspect --format '{{.Image}}' "$active")
if [ "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$active")" != securi-public ]; then
  previous="securi-works-pre-egress-$(date +%s)"
  docker stop "$active" >/dev/null
  docker rename "$active" "$previous"
  rollback() {
    if docker inspect "$active" >/dev/null 2>&1; then
      docker stop "$active" >/dev/null 2>&1 || true
      docker rename "$active" "$active-failed-$(date +%s)"
    fi
    docker rename "$previous" "$active"
    docker start "$active" >/dev/null
  }
  trap rollback EXIT
  # Web-Check bridge stays default-off (DEPLOY-CONSISTENCY M3); the base URL is
  # passed through from the host env (empty unless a loopback URL is set).
  # Heap cap (R16-01): NODE_OPTIONS=384 under the 512m cgroup (128m non-heap
  # headroom, matching Dockerfile.basic), placed after --env-file so
  # works-auth.env cannot raise it past the cap. See install-public-replay.sh.
  docker run -d --name "$active" --restart unless-stopped --network securi-public \
    --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
    --publish 127.0.0.1:18789:8080 --memory 512m --memory-swap 512m --cpus 1 --pids-limit 128 \
    --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,nosuid,nodev,size=32m \
    --sysctl net.ipv6.conf.all.disable_ipv6=1 -e "SECURI_OWN_HOST=$SECURI_OWN_HOST" -e PORTFOLIO_WEB_CHECK=0 \
    -e "PORTFOLIO_WEB_CHECK_BASE_URL=${PORTFOLIO_WEB_CHECK_BASE_URL:-}" \
    --env-file "$base/works-auth.env" -e NODE_OPTIONS=--max-old-space-size=384 "$image" >/dev/null
  for attempt in $(seq 1 20); do
    body=$(curl -fsS --max-time 2 http://127.0.0.1:18789/healthz 2>/dev/null || true)
    [ "$body" != ok ] || break
    sleep 1
  done
  test "$body" = ok
  auth_status=$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:18789/ || true)
  test "$auth_status" = 401
  trap - EXIT
fi
install -d -m 0755 /etc/systemd/system/caddy.service.d
printf '%s\n' '[Unit]' 'Requires=securi-egress.service' 'After=securi-egress.service' \
  > /etc/systemd/system/caddy.service.d/securi-egress.conf
systemctl daemon-reload
systemctl is-active securi-egress.service caddy.service
printf '%s\n' SECURI_EGRESS_READY
