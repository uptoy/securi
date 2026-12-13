#!/bin/sh
set -eu

base=$HOME/.local/share/securi
umask 077
mkdir -p "$base/measurements"
exec 9>"$base/diagnostic.lock"
flock -w 180 9
state=$(mktemp -d "$base/measurements/trivy-advisories.XXXXXX")
mkdir -m 1777 "$state/cache"
image=sha256:917aae2eeaf5ad682e00d4e9a01c6d69ab18d69764a680bd53950f107e6a765e
test "$(docker image inspect --format '{{.Architecture}}' "$image")" = amd64
id=$(docker run -d --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 --cap-drop ALL --security-opt no-new-privileges --read-only \
  --pids-limit 128 --memory 1g --memory-swap 2g --cpus 1 \
  --mount "type=bind,src=$state/cache,dst=/tmp" \
  -e K_REVISION=sakura-trivy-advisories "$image")
trap 'docker rm -f "$id" >/dev/null' EXIT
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
