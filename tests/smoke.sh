#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8787}"

health="$(curl --fail --silent --show-error "${BASE_URL}/health")"
printf '%s' "$health" | grep -q '"status":"ok"'
printf 'PASS health endpoint\n'

unauthorized_status="$(
  curl --silent --output /dev/null --write-out '%{http_code}' \
    -X POST "${BASE_URL}/v1/auth/verify"
)"
test "$unauthorized_status" = "401"
printf 'PASS auth endpoint rejects missing bearer token\n'

send_status="$(
  curl --silent --output /dev/null --write-out '%{http_code}' \
    -X POST "${BASE_URL}/v1/email/send" \
    -H 'Content-Type: application/json' \
    --data '{}'
)"
test "$send_status" = "401"
printf 'PASS email endpoint rejects missing bearer token\n'

printf 'Smoke checks complete.\n'
