#!/bin/sh
set -eu
export PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
export DOCKER_HOST=unix://$HOME/.colima/securi/docker.sock
export DOCKER_CONFIG=$HOME/.local/share/securi/docker-cli
unset DOCKER_CONTEXT
state=$HOME/.local/share/securi

docker info >/dev/null 2>&1 || colima start --profile securi
if ! colima ssh --profile securi -- sudo sh -s < "$state/guest-egress.sh"; then
  docker stop securi-m1-preview >/dev/null 2>&1 || true
  exit 1
fi
if ! docker inspect securi-m1-preview >/dev/null 2>&1; then
  echo 'securi-m1-preview container not found; nothing to start' >&2
  exit 1
fi
running=$(docker inspect --format '{{.State.Running}}' securi-m1-preview)
if [ "$running" != true ]; then docker start securi-m1-preview >/dev/null; fi
