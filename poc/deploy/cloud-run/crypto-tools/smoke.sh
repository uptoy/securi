#!/bin/sh
set -eu
umask 077

json=false
fixtures=
if [ "${1:-}" = --public-fixtures ]; then
  [ "$#" -eq 2 ] || exit 2
  case "$2" in /*) fixtures=$2 ;; *) exit 2 ;; esac
  shift 2
fi
if [ "${1:-}" = --json ]; then
  json=true
  shift
fi
if [ "$#" -gt 1 ]; then
  printf '%s\n' 'Usage: sh smoke.sh [--json] [local image] | sh smoke.sh --public-fixtures /new/directory' >&2
  exit 2
fi
image=${1:-portfolio-crypto-tools:local}
docker_local() {
  env -u DOCKER_HOST -u DOCKER_CONTEXT -u DOCKER_TLS_VERIFY -u DOCKER_CERT_PATH docker "$@"
}
endpoint=$(docker_local context inspect --format '{{.Endpoints.docker.Host}}')
case "$endpoint" in
  unix:///*.sock) ;;
  *) printf '%s\n' 'Smoke requires a local Docker Unix socket.' >&2; exit 2 ;;
esac
image_id=$(docker_local image inspect --format '{{.Id}}' -- "$image")
image_profile=$(docker_local image inspect --format '{{.Os}}/{{.Architecture}} {{.Config.User}}' "$image_id")
if [ "$image_profile" != 'linux/amd64 node' ]; then
  printf '%s\n' 'Expected a local Linux/amd64 crypto image with the node user.' >&2
  exit 2
fi
image_bytes=$(docker_local image inspect --format '{{.Size}}' "$image_id")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir public
chmod 0755 public
: > index.txt
printf '1000\n' > serial
printf '1000\n' > crlnumber

cat > issuer-ext.cnf <<'EOF'
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign,digitalSignature
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
cat > issuer-ca.cnf <<'EOF'
[ca]
default_ca = signer
[signer]
certificate = public/issuer.pem
private_key = issuer.key
database = index.txt
serial = serial
crlnumber = crlnumber
new_certs_dir = .
default_md = sha256
default_days = 7
default_crl_days = 1
policy = names
x509_extensions = leaf
crl_extensions = crl
[names]
commonName = supplied
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = DNS:fixture.example
[crl]
authorityKeyIdentifier = keyid:always
EOF
openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 30 \
  -subj '/CN=Smoke Root' -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' -addext 'subjectKeyIdentifier=hash' \
  -keyout root.key -out public/root.pem 2>openssl.log
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=Smoke Issuer' \
  -keyout issuer.key -out issuer.csr 2>>openssl.log
openssl x509 -req -in issuer.csr -CA public/root.pem -CAkey root.key -set_serial 1 -sha256 -days 14 \
  -extfile issuer-ext.cnf -out public/issuer.pem 2>>openssl.log
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=fixture.example' \
  -keyout leaf.key -out leaf.csr 2>>openssl.log
openssl ca -batch -notext -config issuer-ca.cnf -in leaf.csr -out public/leaf.pem 2>>openssl.log

create_evidence() {
  label=$1
  openssl ocsp -index index.txt -rsigner public/issuer.pem -rkey issuer.key -CA public/issuer.pem \
    -issuer public/issuer.pem -cert public/leaf.pem -no_nonce -rmd sha256 -ndays 1 \
    -respout "public/$label.ocsp.der" 2>>openssl.log
  openssl ca -config issuer-ca.cnf -gencrl -out status.crl.pem 2>>openssl.log
  openssl crl -in status.crl.pem -outform DER -out "public/$label.crl.der" 2>>openssl.log
}
create_evidence good
openssl ca -batch -config issuer-ca.cnf -revoke public/leaf.pem 2>>openssl.log
create_evidence revoked
printf 'invalid DER\n' > public/bad.der
chmod 0444 public/*

if [ -n "$fixtures" ]; then
  mkdir -m 0755 "$fixtures"
  for name in leaf.pem issuer.pem root.pem good.ocsp.der revoked.ocsp.der good.crl.der revoked.crl.der bad.der; do
    cp "public/$name" "$fixtures/$name"
  done
  exit 0
fi

# Each verdict gets its own cgroup. Only ephemeral public inputs enter the container.
run_case() {
  docker_local run --rm --pull=never --platform linux/amd64 --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 64 --cpus 1 --memory 512m --memory-swap 512m \
    --mount "type=bind,src=$work/public,dst=/evidence,readonly" --entrypoint /bin/sh "$image_id" -eu -c '
      tool=$1
      file=$2
      expected_code=$3
      expected_verdict=$4
      json=$5
      test "$(cat /sys/fs/cgroup/memory.max)" = 536870912
      read -r cpu_quota cpu_period < /sys/fs/cgroup/cpu.max
      test "$cpu_quota" -eq "$cpu_period"
      test "$cpu_quota" -gt 0
      sample_cpu() {
        while read -r stat value; do
          if [ "$stat" = usage_usec ]; then
            cpu_us=$value
            return 0
          fi
        done < /sys/fs/cgroup/cpu.stat
        return 1
      }
      start_ns=$(date +%s%N)
      sample_cpu
      cpu_start=$cpu_us
      code=0
      verdict=$("$tool" /evidence/leaf.pem /evidence/issuer.pem /evidence/root.pem "/evidence/$file") || code=$?
      sample_cpu
      cpu_elapsed=$((cpu_us - cpu_start))
      elapsed_ns=$(($(date +%s%N) - start_ns))
      peak=$(cat /sys/fs/cgroup/memory.peak)
      if [ "$code" != "$expected_code" ] || [ "$verdict" != "$expected_verdict" ]; then
        printf "%s %s: unexpected exit/status (exit=%s)\n" "$tool" "$file" "$code" >&2
        exit 1
      fi
      if [ "$json" = true ]; then
        printf "{\"tool\":\"%s\",\"fixture\":\"%s\",\"status\":\"%s\",\"exitCode\":%s,\"elapsedUs\":%s,\"cgroupCpuUs\":%s,\"cgroupPeakBytes\":%s}\n" \
          "$tool" "$file" "$verdict" "$code" "$((elapsed_ns / 1000))" "$cpu_elapsed" "$peak"
      else
        printf "%s %s: %s (exit=%s, elapsed_us=%s, cgroup_cpu_us=%s, cgroup_peak_bytes=%s)\n" \
          "$tool" "$file" "$verdict" "$code" "$((elapsed_ns / 1000))" "$cpu_elapsed" "$peak"
      fi
    ' crypto-smoke "$@" "$json"
}

run_all() {
  run_case verify-ocsp-offline good.ocsp.der 0 verified-good
  run_case verify-ocsp-offline revoked.ocsp.der 1 verified-revoked
  run_case verify-ocsp-offline bad.der 2 unverified
  run_case verify-crl-offline good.crl.der 0 verified-not-listed
  run_case verify-crl-offline revoked.crl.der 1 verified-revoked
  run_case verify-crl-offline bad.der 2 unverified
}

if [ "$json" = true ]; then
  run_all > cases.jsonl
  printf '{"schemaVersion":1,"mode":"synthetic-crypto-docker-network-none","measuredAt":"%s","imageId":"%s","imageBytes":%s,"platform":"linux/amd64","vCpu":1,"memoryLimitBytes":536870912,"results":[\n' \
    "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$image_id" "$image_bytes"
  awk 'NR > 1 {printf ",\n"} {printf "%s", $0}' cases.jsonl
  printf '\n]}\n'
else
  run_all
fi
