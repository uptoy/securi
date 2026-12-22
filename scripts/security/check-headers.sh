#!/bin/sh
# shared-version: 2026-12-22
# shared-source: securi:scripts/security/check-headers.sh
# Header regression check. Usage:
#   check-headers.sh [--allow-prod] <url> [<url>...]
#   CHECK_HEADERS_URLS="https://a,b" check-headers.sh [--allow-prod]
# Non-local URLs require --allow-prod (default: zero network calls, exit 2).
# One HEAD request per URL. Cookie values are never printed.
# Exit: 0 pass, 1 assertion failure, 2 usage/gate, 3 network failure.
set -u

allow_prod=0
urls=""
for a in "$@"; do
  case "$a" in
    --allow-prod) allow_prod=1 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) urls="$urls $a" ;;
  esac
done
if [ -z "$urls" ] && [ -n "${CHECK_HEADERS_URLS:-}" ]; then
  urls=$(printf '%s' "$CHECK_HEADERS_URLS" | tr ',' ' ')
fi
if [ -z "$urls" ]; then
  echo "check-headers: no URLs (args or CHECK_HEADERS_URLS)" >&2
  exit 2
fi
if ! command -v curl >/dev/null 2>&1; then
  echo "check-headers: curl not found" >&2
  exit 2
fi

is_local() {
  h=$(printf '%s' "$1" | sed -E 's#^[a-zA-Z]+://##; s#[/:].*$##')
  case "$h" in
    localhost|127.0.0.1|::1|*.local) return 0 ;;
    *) return 1 ;;
  esac
}

fail=0
netfail=0
for url in $urls; do
  if ! is_local "$url" && [ "$allow_prod" -ne 1 ]; then
    echo "check-headers: non-local URL requires --allow-prod (skipped, no request): $url" >&2
    exit 2
  fi
  hdrs=$(curl -sS -I --max-time 10 "$url" 2>/dev/null)
  rc=$?
  if [ $rc -ne 0 ] || [ -z "$hdrs" ]; then
    echo "check-headers: network failure for $url (curl exit $rc)"
    netfail=1
    continue
  fi
  low=$(printf '%s' "$hdrs" | tr 'A-Z' 'a-z')
  missing=""
  case "$url" in
    https://*)
      printf '%s' "$low" | grep -q '^strict-transport-security:' || missing="$missing HSTS"
      ;;
  esac
  printf '%s' "$low" | grep -q '^content-security-policy:' || missing="$missing CSP"
  printf '%s' "$low" | grep -q '^x-frame-options:' || printf '%s' "$low" | grep -q 'frame-ancestors' || missing="$missing XFO-or-frame-ancestors"
  printf '%s' "$low" | grep -q '^x-content-type-options:.*nosniff' || missing="$missing nosniff"
  # Cookie-value hygiene: report flag presence only; values never printed.
  cookie_tmp=$(mktemp 2>/dev/null || echo "/tmp/check-headers-cookies.$$")
  printf '%s' "$hdrs" | grep -i '^set-cookie:[[:space:]]*securi_client=' > "$cookie_tmp" || true
  while IFS= read -r cookie_line; do
    [ -n "$cookie_line" ] || continue
    flags=""
    if printf '%s' "$cookie_line" | grep -qi 'httponly'; then flags="$flags HttpOnly=yes"; else flags="$flags HttpOnly=no"; fi
    if printf '%s' "$cookie_line" | grep -qi 'samesite='; then flags="$flags SameSite=yes"; else flags="$flags SameSite=no"; fi
    if printf '%s' "$cookie_line" | grep -qi '; secure'; then flags="$flags Secure=yes"; else flags="$flags Secure=no"; fi
    echo "check-headers: $url cookie securi_client=<redacted> flags:$flags"
    printf '%s' "$cookie_line" | grep -qi 'httponly' || missing="$missing cookie-HttpOnly"
    printf '%s' "$cookie_line" | grep -qi 'samesite=' || missing="$missing cookie-SameSite"
    case "$url" in
      https://*) printf '%s' "$cookie_line" | grep -qi '; secure' || missing="$missing cookie-Secure" ;;
    esac
  done < "$cookie_tmp"
  rm -f "$cookie_tmp"
  if [ -n "$missing" ]; then
    echo "check-headers: FAIL $url missing:$missing"
    fail=1
  else
    echo "check-headers: PASS $url"
  fi
done
if [ $netfail -ne 0 ]; then
  exit 3
fi
exit $fail
