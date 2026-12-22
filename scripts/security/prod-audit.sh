#!/bin/sh
# shared-version: 2026-12-22
# shared-source: securi:scripts/security/prod-audit.sh
# Read-only production drift audit (VPS). Usage:
#   prod-audit.sh <securi|demo>
# Environment overrides:
#   AUDIT_HOST       canonical hostname for TLS check (default per profile)
#   EXPECTED_SHA256  path to expected Caddyfile sha256 file (optional)
# Emits one JSON line per check. Never reads env files or full inspect JSON.
# Exit: 0 pass, 1 any FAIL, 2 no FAIL but >=1 SKIP (never a silent pass).
set -u

profile="${1:-}"
case "$profile" in
  securi) default_host="securi.aigent-works.com"; expected_listeners="127.0.0.1:18789 127.0.0.1:2019 *:22 *:80 *:443" ;;
  demo)   default_host="demo.aigent-ace.com";   expected_listeners="127.0.0.1:3100 *:22 *:80 *:443" ;;
  *) echo "usage: prod-audit.sh <securi|demo>" >&2; exit 2 ;;
esac
host="${AUDIT_HOST:-$default_host}"
fails=0
skips=0

emit() {
  # emit <name> <status> <detail>
  esc=$(printf '%s' "$3" | sed 's/\\/\\\\/g; s/"/\\"/g')
  printf '{"check":"%s","status":"%s","detail":"%s"}\n' "$1" "$2" "$esc"
  case "$2" in
    FAIL) fails=1 ;;
    SKIP) skips=1 ;;
  esac
}

# 1. Listeners vs expected set
if command -v ss >/dev/null 2>&1; then
  actual=$(ss -H -ltn 2>/dev/null | awk '{print $4}' | sort -u)
  actual_flat=$(printf '%s\n' "$actual" | tr '\n' ' ')
  missing=""
  for e in $expected_listeners; do
    case " $actual_flat " in
      *" $e "*) ;;
      *) missing="$missing $e" ;;
    esac
  done
  unexpected=""
  for a in $actual; do
    case " $expected_listeners " in
      *" $a "*) ;;
      *) unexpected="$unexpected $a" ;;
    esac
  done
  if [ -n "$missing" ]; then
    emit listeners FAIL "missing expected listener(s):$missing"
  fi
  if [ -n "$unexpected" ]; then
    emit listeners FAIL "unexpected listener(s):$unexpected"
  fi
  # wildcard bind of internal ports is always FAIL
  for a in $actual; do
    case "$a" in
      0.0.0.0:18789|0.0.0.0:3100|0.0.0.0:2019|[::]:18789|[::]:3100)
        emit listeners FAIL "internal port bound on wildcard: $a" ;;
    esac
  done
  if [ -z "$missing" ] && [ -z "$unexpected" ]; then
    emit listeners PASS "listeners match expected profile set"
  fi
else
  emit listeners SKIP "ss not available"
fi

# 2. Docker hardening spot-checks (format-filtered, no env)
if command -v docker >/dev/null 2>&1 && docker ps -q >/dev/null 2>&1; then
  bad=""
  for cid in $(docker ps -q 2>/dev/null); do
    vals=$(docker inspect --format '{{.HostConfig.Privileged}}|{{.HostConfig.CapDrop}}' "$cid" 2>/dev/null)
    priv=$(printf '%s' "$vals" | cut -d'|' -f1)
    capdrop=$(printf '%s' "$vals" | cut -d'|' -f2)
    [ "$priv" = "true" ] && bad="$bad $cid(privileged)"
    [ "$capdrop" != "[ALL]" ] && bad="$bad $cid(capdrop-missing)"
  done
  if [ -n "$bad" ]; then
    emit docker-hardening FAIL "containers:$bad"
  else
    emit docker-hardening PASS "no privileged/capdrop anomalies in running containers"
  fi
else
  emit docker-hardening SKIP "docker unavailable or not permitted"
fi

# 3. Disk / memory thresholds
if command -v df >/dev/null 2>&1; then
  free_kb=$(df -P / | awk 'NR==2 {print $4}')
  if [ -z "$free_kb" ]; then
    emit disk SKIP "could not determine root free space"
  elif [ "$free_kb" -lt 1048576 ]; then
    emit disk FAIL "root free space ${free_kb}KB < 1GiB"
  else
    emit disk PASS "root free space ${free_kb}KB"
  fi
fi
if [ -r /proc/meminfo ]; then
  avail=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
  if [ -z "$avail" ]; then
    emit memory SKIP "MemAvailable not available"
  elif [ "$avail" -lt 131072 ]; then
    emit memory FAIL "MemAvailable ${avail}KB < 128MiB"
  else
    emit memory PASS "MemAvailable ${avail}KB"
  fi
else
  emit memory SKIP "/proc/meminfo unavailable"
fi

# 4. TLS expiry (loopback SNI; network failure = SKIP, not PASS)
if command -v openssl >/dev/null 2>&1; then
  certdates=$(printf '' | openssl s_client -connect 127.0.0.1:443 -servername "$host" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null)
  if [ -z "$certdates" ]; then
    emit tls-expiry SKIP "could not read certificate via loopback for $host"
  else
    enddate=$(printf '%s' "$certdates" | cut -d= -f2-)
    epoch_end=$(date -j -f "%b %d %T %Y %Z" "$enddate" +%s 2>/dev/null || date -d "$enddate" +%s 2>/dev/null || echo "")
    epoch_now=$(date +%s)
    if [ -n "$epoch_end" ]; then
      remain=$((epoch_end - epoch_now))
      if [ "$remain" -lt 864000 ]; then
        emit tls-expiry FAIL "certificate for $host expires in $((remain / 86400))d"
      elif [ "$remain" -lt 2592000 ]; then
        emit tls-expiry WARN "certificate for $host expires in $((remain / 86400))d"
      else
        emit tls-expiry PASS "certificate for $host valid $((remain / 86400))d"
      fi
    else
      emit tls-expiry SKIP "could not parse certificate enddate"
    fi
  fi
else
  emit tls-expiry SKIP "openssl unavailable"
fi

# 5. Caddyfile drift vs operator-recorded expected hash (optional)
if [ -n "${EXPECTED_SHA256:-}" ] && [ -r /etc/caddy/Caddyfile ]; then
  actual_hash=$(sha256sum /etc/caddy/Caddyfile 2>/dev/null | awk '{print $1}')
  expected_hash=$(awk '{print $1}' "$EXPECTED_SHA256" 2>/dev/null)
  if [ -n "$actual_hash" ] && [ "$actual_hash" = "$expected_hash" ]; then
    emit caddyfile-hash PASS "live Caddyfile matches recorded hash"
  else
    emit caddyfile-hash FAIL "live Caddyfile hash differs from recorded expected hash"
  fi
else
  emit caddyfile-hash SKIP "no expected hash recorded (operator setup pending)"
fi

# 6. sshd effective config (root only; SKIP-not-PASS otherwise)
if [ "$(id -u 2>/dev/null)" = "0" ] && command -v sshd >/dev/null 2>&1; then
  eff=$(sshd -T 2>/dev/null | grep -Ei '^(permitrootlogin|passwordauthentication) ' | tr '\n' ' ' | sed 's/  */ /g')
  # 必ず1行 emit する（従来は prohibit-password 等で無言通過する分岐があった）。
  root_no=no
  pw_state=other
  case "$eff" in *"permitrootlogin no"*) root_no=yes ;; esac
  case "$eff" in
    *"passwordauthentication no"*) pw_state=no ;;
    *"passwordauthentication prohibit-password"*) pw_state=prohibit ;;
    *"passwordauthentication yes"*) pw_state=yes ;;
  esac
  if [ -z "$eff" ]; then
    emit sshd SKIP "sshd -T returned no permitrootlogin/passwordauthentication lines"
  elif [ "$root_no" != yes ]; then
    emit sshd FAIL "permitrootlogin is not 'no': $eff"
  elif [ "$pw_state" = yes ]; then
    emit sshd FAIL "password authentication enabled: $eff"
  elif [ "$pw_state" = no ]; then
    emit sshd PASS "root login disabled, password auth disabled"
  elif [ "$pw_state" = prohibit ]; then
    emit sshd PASS "root login disabled; password auth prohibited (prohibit-password)"
  else
    emit sshd FAIL "unrecognized passwordauthentication value: $eff"
  fi
else
  emit sshd SKIP "sshd -T requires root; skipped (not a pass)"
fi

if [ $fails -ne 0 ]; then
  exit 1
fi
if [ $skips -ne 0 ]; then
  exit 2
fi
exit 0
