#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
  printf '%s\n' 'Usage: deploy-image.sh <staged-release-directory>' >&2
  exit 2
fi

release=$1
host=admin@YutanoMacBook-Air.local
(cd "$release" && shasum -a 256 -c SHA256SUMS)
sha=$(cut -d ' ' -f 1 "$release/SHA256SUMS")
case "$sha" in ''|*[!a-f0-9]*) exit 2 ;; esac
[ "${#sha}" -eq 64 ]
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "$host" \
  "/bin/sh -eu -c '
    export PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
    test \"\$(uname -m)\" = arm64
    umask 077
    base=\$HOME/.local/share/securi/releases
    mkdir -p \"\$base\"
    export DOCKER_CONFIG=\$HOME/.local/share/securi/docker-cli
    mkdir -p \"\$DOCKER_CONFIG/cli-plugins\"
    plugin=\$DOCKER_CONFIG/cli-plugins/docker-buildx
    test -x \"\$plugin\" || ln -s /opt/homebrew/lib/docker/cli-plugins/docker-buildx \"\$plugin\"
    unset DOCKER_CONTEXT
    export DOCKER_HOST=unix://\$HOME/.colima/securi/docker.sock
    dir=\"\$base/$sha\"
    mkdir -p \"\$dir\"
    cd \"\$dir\"
    uploaded=\$(mktemp ./upload.XXXXXX)
    trap \"rm -f -- \\\"\$uploaded\\\"\" EXIT
    cat > \"\$uploaded\"
    printf \"%s  %s\\n\" $sha \"\$uploaded\" | shasum -a 256 -c -
    tar -xzf \"\$uploaded\"
    docker build --platform linux/arm64 \\
      --build-context engine=\$PWD/engine -f build/Dockerfile.engine \\
      -t securi-portfolio:$sha build
    docker image inspect securi-portfolio:$sha --format \"{{.Id}} {{.Architecture}}\"
  '" < "$release/release.tgz"
