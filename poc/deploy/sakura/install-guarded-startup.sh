#!/bin/sh
set -eu
base=/home/ubuntu/.local/share/securi/public-candidate
cd "$base"
systemctl is-active --quiet securi-egress.service
test "$(docker inspect --format '{{.HostConfig.NetworkMode}}' securi-works-candidate)" = securi-public
# Docker daemon limits (R21-13): install docker-daemon-limits.json as
# /etc/docker/daemon.json on this first-boot bootstrap (the reboot below
# makes it take effect). Refuse before any change when an existing
# daemon.json differs: overwriting would silently drop host settings
# (mirrors, live-restore); merge the limits in manually, then rerun.
# A staged candidate predating the asset skips with a warning.
if [ -f docker-daemon-limits.json ]; then
  if [ -f /etc/docker/daemon.json ] && ! cmp -s docker-daemon-limits.json /etc/docker/daemon.json; then
    echo 'existing /etc/docker/daemon.json differs from docker-daemon-limits.json; refusing (merge log-driver/max-size=10m/max-file=3/default-shm-size=64m manually, then rerun)' >&2
    exit 1
  fi
else
  echo 'warning: docker-daemon-limits.json not staged; skipping daemon limits' >&2
fi
# Backup + rollback guard (R21-10): snapshot the files this script is about
# to replace, and on any failure before the success marker restore them,
# hand the container back to Docker (restart=unless-stopped + start),
# restart Caddy, and exit without rebooting. Mirrors the recover traps in
# install-public-egress.sh / install-public-replay.sh. The trap is cleared
# only after every check below passes, immediately before the reboot.
backup_dir=$(mktemp -d /tmp/securi-guarded-startup.XXXXXX)
have_ready=0
have_unit=0
have_caddy_dropin=0
if [ -f /usr/local/sbin/securi-public-ready ]; then
  cp -p /usr/local/sbin/securi-public-ready "$backup_dir/securi-public-ready"
  have_ready=1
fi
if [ -f /etc/systemd/system/securi-public.service ]; then
  cp -p /etc/systemd/system/securi-public.service "$backup_dir/securi-public.service"
  have_unit=1
fi
if [ -f /etc/systemd/system/caddy.service.d/securi-public.conf ]; then
  cp -p /etc/systemd/system/caddy.service.d/securi-public.conf "$backup_dir/securi-public.conf"
  have_caddy_dropin=1
fi
rollback() {
  _rc=$?
  trap - EXIT INT TERM
  echo 'install-guarded-startup.sh failed; rolling back to the pre-install state (no reboot)' >&2
  systemctl stop securi-public.service >/dev/null 2>&1 || true
  if [ "$have_ready" -eq 1 ]; then
    install -m 0755 "$backup_dir/securi-public-ready" /usr/local/sbin/securi-public-ready || true
  else
    rm -f /usr/local/sbin/securi-public-ready
  fi
  if [ "$have_unit" -eq 1 ]; then
    install -m 0644 "$backup_dir/securi-public.service" /etc/systemd/system/securi-public.service || true
  else
    rm -f /etc/systemd/system/securi-public.service
  fi
  if [ "$have_caddy_dropin" -eq 1 ]; then
    install -d -m 0755 /etc/systemd/system/caddy.service.d || true
    install -m 0644 "$backup_dir/securi-public.conf" /etc/systemd/system/caddy.service.d/securi-public.conf || true
  else
    rm -f /etc/systemd/system/caddy.service.d/securi-public.conf
  fi
  systemctl daemon-reload >/dev/null 2>&1 || true
  docker update --restart=unless-stopped securi-works-candidate >/dev/null 2>&1 || true
  docker start securi-works-candidate >/dev/null 2>&1 || true
  systemctl start caddy.service >/dev/null 2>&1 || true
  rm -rf "$backup_dir"
  exit "$_rc"
}
trap rollback EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
install -m 0755 securi-public-ready /usr/local/sbin/securi-public-ready
install -m 0644 securi-public.service /etc/systemd/system/securi-public.service
systemd-analyze verify /etc/systemd/system/securi-public.service
systemctl daemon-reload
docker update --restart=no securi-works-candidate >/dev/null
systemctl stop caddy.service
docker stop securi-works-candidate >/dev/null
systemctl enable --now securi-public.service
install -d -m 0755 /etc/systemd/system/caddy.service.d
printf '%s\n' '[Unit]' 'Requires=securi-public.service' 'After=securi-public.service' \
  > /etc/systemd/system/caddy.service.d/securi-public.conf
systemctl daemon-reload
systemctl start caddy.service
systemctl is-active securi-egress.service securi-public.service caddy.service
# Daemon limits (R21-13), installed only after every check above passed;
# inert until the reboot below restarts Docker with the new config.
if [ -f docker-daemon-limits.json ] && [ ! -f /etc/docker/daemon.json ]; then
  install -d -m 0755 /etc/docker
  install -m 0644 docker-daemon-limits.json /etc/docker/daemon.json
fi
printf '%s\n' SECURI_GUARDED_STARTUP_READY
trap - EXIT INT TERM
rm -rf "$backup_dir"
systemctl reboot
