#!/bin/sh
set -eu
# LAB-ONLY — excluded from production on the VPS (70% peak rule,
# VPS-LIMITS-AUDIT.md §11): recorded peak 930.7 MiB is 90.9% of the 1g cap
# (930.7/1024), over the 70% threshold, and the 2560 MiB concurrent sum
# breached the 2048 MiB contract (F1). No systemd unit/timer or Compose
# service on the VPS may schedule this script. Run it only supervised and
# manually (lab or maintenance window) with the app container stopped, so
# the 1g/2g container fits beside OS + Docker alone. The cap flags below
# are unchanged for that manual lab use; production totals exclude Trivy.
# Technical guard (R21-06): refuse to run beside production. While
# securi-public.service or securi-replay.service (the production replay
# broker, enabled by install-public-replay.sh) is active on this host, the
# run is refused unless the operator explicitly sets SECURI_TRIVY_OVERRIDE=1
# together with SECURI_TRIVY_MAINTENANCE_EVIDENCE (approval/ticket id string;
# maintenance window where co-residency is accepted). Applies only where
# systemd is present; hosts without it (dev/lab) run unchanged. Fail-closed:
# any doubt aborts.

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  if systemctl is-active --quiet securi-public.service || systemctl is-active --quiet securi-replay.service; then
    if [ "${SECURI_TRIVY_OVERRIDE:-}" != "1" ]; then
      printf '%s\n' 'error: securi-public.service or securi-replay.service is active; refusing to run Trivy advisories beside production (70% peak rule). Stop the services first, or set SECURI_TRIVY_OVERRIDE=1 with SECURI_TRIVY_MAINTENANCE_EVIDENCE to proceed anyway.' >&2
      exit 1
    fi
    if [ -z "${SECURI_TRIVY_MAINTENANCE_EVIDENCE:-}" ]; then
      printf '%s\n' 'error: SECURI_TRIVY_OVERRIDE=1 requires SECURI_TRIVY_MAINTENANCE_EVIDENCE (approval/ticket id for the maintenance window). Refusing to run beside production without evidence.' >&2
      exit 1
    fi
    printf '%s\n' "warning: securi-public.service or securi-replay.service is active; proceeding under SECURI_TRIVY_OVERRIDE=1 (maintenance evidence: $SECURI_TRIVY_MAINTENANCE_EVIDENCE)." >&2
  fi
fi

base=$HOME/.local/share/securi
umask 077
mkdir -p "$base/measurements"
exec 9>"$base/diagnostic.lock"
flock -w 180 9
state=$(mktemp -d "$base/measurements/trivy-advisories.XXXXXX")
id=
# Remove only this run's state dir (incl. its cache bind mount). The shared
# Trivy DB cache outside it (e.g. ~/.cache/trivy) is never deleted.
cleanup() {
  if [ -n "$id" ]; then
    docker rm -f "$id" >/dev/null 2>&1 || true
  fi
  rm -rf -- "$state"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -m 1777 "$state/cache"
image=sha256:917aae2eeaf5ad682e00d4e9a01c6d69ab18d69764a680bd53950f107e6a765e
test "$(docker image inspect --format '{{.Architecture}}' "$image")" = amd64
id=$(docker run -d --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 --cap-drop ALL --security-opt no-new-privileges --read-only \
  --pids-limit 128 --memory 1g --memory-swap 2g --cpus 1 \
  --mount "type=bind,src=$state/cache,dst=/tmp" \
  -e K_REVISION=sakura-trivy-advisories "$image")
pid=$(docker inspect --format '{{.State.Pid}}' "$id")
group=$(awk -F: '$1=="0"{print $3}' "/proc/$pid/cgroup")
case "$group" in /system.slice/docker-*.scope) ;; *) exit 2 ;; esac
cg=/sys/fs/cgroup$group
cpu_before=$(awk '$1=="usage_usec"{print $2}' "$cg/cpu.stat")
start=$(date +%s%N)
docker exec "$id" node --input-type=module -e '
for (let i=0;i<40;i++) {
  let res;
  try {
    res=await fetch("http://127.0.0.1:8080/approved-advisories",{method:"POST",signal:AbortSignal.timeout(125000)});
  } catch (error) {
    if (error.cause?.code !== "ECONNREFUSED") throw error;
    await new Promise(resolve=>setTimeout(resolve,250));continue;
  }
  console.log(await res.text());process.exit(res.ok?0:1);
}
process.exit(2);
' > "$state/trivy.json" || {
  cat "$state/trivy.json"
  docker logs --tail 8 "$id" >&2
  exit 1
}
end=$(date +%s%N)
cpu_after=$(awk '$1=="usage_usec"{print $2}' "$cg/cpu.stat")
peak=$(cat "$cg/memory.peak")
swap_peak=$(cat "$cg/memory.swap.peak" 2>/dev/null || printf 'null')
cat "$state/trivy.json"
printf '{"scope":"sakura-admin","container":"%s","image":"%s","wallMs":%s,"memoryPeakBytes":%s,"swapPeakBytes":%s,"cpuUsageUs":%s}\n' \
  "$id" "$image" "$(((end-start)/1000000))" "$peak" "$swap_peak" "$((cpu_after-cpu_before))"
