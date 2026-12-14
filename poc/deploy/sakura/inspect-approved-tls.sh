#!/bin/sh
set -eu

# Fixed operator-only configuration probe. No host or flags are accepted as input.
# The tool container below resolves the own host from SECURI_OWN_HOST; it is
# passed through from the host env at docker create (never hardcoded). Fail
# loud here, before any docker work, when unset or blank (mirrors the
# install-public-*.sh guards).
: "${SECURI_OWN_HOST:?set SECURI_OWN_HOST (e.g. in /etc/securi/egress.env)}"
case "$SECURI_OWN_HOST" in
  *[![:space:]]*) ;;
  *) echo 'SECURI_OWN_HOST is blank. Set it in /etc/securi/egress.env.' >&2; exit 2 ;;
esac
test "$#" -eq 0
exec 9>"$HOME/.local/share/securi/diagnostic.lock"
flock -w 90 9
address=$(docker exec securi-works-candidate node --input-type=module -e '
  import {isIPv4} from "node:net";
  import {runPassiveAudit} from "/app/src/web-passive.mjs";
  import {getOwnHost, getOwnTarget} from "/app/src/own-host.mjs";
  let address, tls;
  const result=await runPassiveAudit(getOwnTarget(), {
    allowedHosts:[getOwnHost()], observeHttpRedirect:false,
    onAddress:value=>{address=value}, onTls:value=>{tls=value}
  });
  if (!tls?.authorized || !isIPv4(address) || result.httpStatus!==200) process.exit(1);
  console.log(address);
')
image=sha256:d0de6dd33eead81d06b3fb946032d6c9d0a7583e2c7193bb5ec150bd48f028c9
id=$(docker create --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 --network securi-public --cap-drop ALL --security-opt no-new-privileges \
  --read-only --tmpfs /tmp:rw,nosuid,nodev,size=32m --memory 512m --memory-swap 512m \
  --cpus 1 --pids-limit 128 --sysctl net.ipv6.conf.all.disable_ipv6=1 \
  -e "SECURI_OWN_HOST=$SECURI_OWN_HOST" \
  --entrypoint /bin/sh "$image" -eu -c '
    cd /tmp
    read -r started _ </proc/uptime
    result=0
    timeout -k 3s 45s /bin/bash /opt/testssl/testssl.sh --protocols --ssl-native --nodns=none \
      --warnings=batch --openssl=/usr/bin/openssl --socket-timeout=2 --openssl-timeout=3 \
      --color=0 --jsonfile /tmp/protocols.json --ip="$1" "$SECURI_OWN_HOST":443 >/tmp/tool.log 2>&1 || result=$?
    if [ "$result" -gt 1 ]; then printf "TLS protocol check failed (exit %s)\n" "$result" >&2; exit 1; fi
    read -r finished _ </proc/uptime
    peak=$(cat /sys/fs/cgroup/memory.peak)
    node --input-type=module -e '"'"'
      import {readFileSync, statSync} from "node:fs";
      import {isIPv4} from "node:net";
      import {getOwnTarget} from "/app/src/own-host.mjs";
      const [started, finished, peak, exit, address] = process.argv.slice(1);
      const uptimeMs=value=>{
        const match=/^(\d{1,10})\.(\d{2})$/.exec(value);
        return match ? Number(match[1])*1000+Number(match[2])*10 : NaN;
      };
      const elapsedMs=uptimeMs(finished)-uptimeMs(started);
      const peakBytes=Number(peak);
      if (!Number.isSafeInteger(elapsedMs) || elapsedMs<0 || elapsedMs>48_000
          || !/^[1-9]\d{0,8}$/.test(peak) || peakBytes>512*1024*1024
          || !/^[01]$/.test(exit) || !isIPv4(address)) throw Error("Invalid TLS measurement");
      const path="/tmp/protocols.json";
      const file=statSync(path);
      if (!file.isFile() || !file.size || file.size>256*1024) throw Error("Invalid TLS report size");
      const rows=JSON.parse(readFileSync(path,"utf8"));
      const endpoint=process.env.SECURI_OWN_HOST+"/"+address;
      const severities=new Set(["OK","INFO","LOW","MEDIUM","HIGH","CRITICAL","WARN","DEBUG","FATAL"]);
      if (!Array.isArray(rows) || !rows.length || rows.length>1000 || rows.some(row=>
          !row || typeof row.id!=="string" || !row.id || !severities.has(row.severity)
          || typeof row.finding!=="string" || (row.port!=="443" && row.port!==443)
          || (row.ip!==endpoint && row.ip!=="/"))) throw Error("Unexpected TLS report scope or rows");
      const time=rows.filter(row=>row.id==="scanTime");
      if (time.length!==1 || time[0].ip!==endpoint || time[0].severity!=="INFO" || !/^\d+$/.test(time[0].finding)
          || rows.some(row=>row.severity==="FATAL" || row.id==="scanProblem")) throw Error("Incomplete TLS report");
      const protocols=Object.fromEntries(["SSLv2","SSLv3","TLS1","TLS1_1","TLS1_2","TLS1_3"].map(id=>{
        const observations=rows.filter(row=>row.id===id && row.ip===endpoint);
        const row=observations.length===1?observations[0]:null;
        const finding=row?.finding.trim();
        const seen = !row || row.severity==="WARN" || row.severity==="DEBUG" ? "unverified"
          : /^offered\b/i.test(finding) ? "offered" : /^not offered$/i.test(finding) ? "not-offered" : "unverified";
        return [id,seen];
      }));
      console.log(JSON.stringify({scope:"approved-host-protocol-configuration",target:getOwnTarget(),
        ip:address, protocols,elapsedMs,peakBytes,toolExit:Number(exit)}));
    '"'"' "$started" "$finished" "$peak" "$result" "$1"
  ' fixed-job "$address")
trap 'docker rm -f "$id" >/dev/null' EXIT
docker start -a "$id"
docker inspect --format '{"container":"{{.Id}}","image":"{{.Image}}","network":"{{.HostConfig.NetworkMode}}","exit":{{.State.ExitCode}},"oom":{{.State.OOMKilled}}}' "$id"
