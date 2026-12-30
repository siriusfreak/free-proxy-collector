#!/usr/bin/env bash
# The API of free-proxy-collector with curl: register a site, lease a proxy,
# send one request through it, report the outcome. docs/API.md has every field.
#
#   FPC_API_TOKEN=... examples/curl.sh
#
# Replace the site below with one you are allowed to send automated requests
# to: its probe goes through hundreds of proxies.
set -euo pipefail

API="${API:-http://127.0.0.1:8080}"
AUTH="Authorization: Bearer ${FPC_API_TOKEN:?set FPC_API_TOKEN}"
SITE="${SITE:-shop}"
URL="${URL:-https://api.shop.example/v1/catalog?lang=en}"

# 1. Register the site (idempotent: the same probe and rules keep what was learnt).
curl -fsS -X PUT -H "$AUTH" "$API/v1/sites/$SITE" -d '{
  "probe":  {"url": "'"$URL"'", "headers": {"Accept": "application/json"}, "timeout_ms": 15000},
  "accept": {"statuses": [200], "contains": ["items"]},
  "refuse": {"statuses": [403, 429], "contains": ["captcha"]},
  "pace_ms": 2000,
  "per_proxy_hour": 20
}' >/dev/null

# 2. Lease a proxy. 503 means nothing usable yet: wait Retry-After seconds.
lease="$(curl -fsS -H "$AUTH" "$API/v1/proxy?site=$SITE&wait_ms=5000")"
id="$(printf '%s' "$lease" | sed -n 's/.*"lease":"\([^"]*\)".*/\1/p')"
scheme="$(printf '%s' "$lease" | sed -n 's/.*"scheme":"\([^"]*\)".*/\1/p')"
dial="$(printf '%s' "$lease" | sed -n 's/.*"dial":"\([^"]*\)".*/\1/p')"
echo "leased $scheme://$dial" >&2

# 3. One request through it. curl -x takes http:// and socks5h:// proxies.
proxy="http://$dial"
[ "$scheme" = socks5 ] && proxy="socks5h://$dial"
answer="$(mktemp)"
trap 'rm -f "$answer"' EXIT
status="$(curl -sS -o "$answer" -w '%{http_code}' -x "$proxy" --max-time 20 "$URL" || true)"

# 4. Report: ok (the site's data), refused (403, 429, a bot page), failed (anything else).
case "$status" in
2??) grep -q items "$answer" && outcome=ok || outcome=failed ;;
403 | 429) outcome=refused ;;
*) outcome=failed ;;
esac
case "$status" in
[1-5]??) report='{"lease":"'"$id"'","outcome":"'"$outcome"'","status":'"$status"'}' ;;
*) report='{"lease":"'"$id"'","outcome":"'"$outcome"'"}' ;;
esac
curl -fsS -X POST -H "$AUTH" "$API/v1/report" -d "$report"
echo "HTTP $status: reported $outcome" >&2

# Lists and numbers.
curl -fsS -H "$AUTH" "$API/v1/proxies?site=$SITE&limit=10&format=txt"
curl -fsS -H "$AUTH" "$API/v1/stats" | head -c 600; echo
curl -fsS "$API/healthz"; echo
