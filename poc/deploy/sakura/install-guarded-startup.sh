#!/bin/sh
set -eu
base=/home/ubuntu/.local/share/securi/public-candidate
cd "$base"
systemctl is-active --quiet securi-egress.service
test "$(docker inspect --format '{{.HostConfig.NetworkMode}}' securi-works-candidate)" = securi-public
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
printf '%s\n' SECURI_GUARDED_STARTUP_READY
systemctl reboot
