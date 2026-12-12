#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8787}"
DELIVERY_API_KEY="${DELIVERY_API_KEY:-ci-only-delivery-key-0123456789abcdef}"

health="$(curl --fail --silent --show-error "${BASE_URL}/health")"
printf '%s' "$health" | grep -q '"status":"ok"'
printf 'PASS health endpoint\n'

auth_status="$(
  curl --silent --output /dev/null --write-out '%{http_code}' \
    -X POST "${BASE_URL}/v1/auth/verify"
)"
test "$auth_status" = "401"
printf 'PASS auth endpoint rejects missing bearer token\n'

missing_key_status="$(
  curl --silent --output /dev/null --write-out '%{http_code}' \
    -X POST "${BASE_URL}/v1/email/send" \
    -H 'Content-Type: application/json' \
    --data '{}'
)"
test "$missing_key_status" = "401"
printf 'PASS email endpoint rejects missing delivery key\n'

bearer_only_status="$(
  curl --silent --output /dev/null --write-out '%{http_code}' \
    -X POST "${BASE_URL}/v1/email/send" \
    -H 'Authorization: Bearer general-user-token' \
    -H 'Content-Type: application/json' \
    --data '{}'
)"
test "$bearer_only_status" = "401"
printf 'PASS email endpoint rejects general user bearer token\n'

wrong_key_status="$(
  curl --silent --output /dev/null --write-out '%{http_code}' \
    -X POST "${BASE_URL}/v1/email/send" \
    -H 'X-Delivery-API-Key: incorrect-delivery-key' \
    -H 'Content-Type: application/json' \
    --data '{}'
)"
test "$wrong_key_status" = "401"
printf 'PASS email endpoint rejects incorrect delivery key\n'

valid_key_status="$(
  curl --silent --output /dev/null --write-out '%{http_code}' \
    -X POST "${BASE_URL}/v1/email/send" \
    -H "X-Delivery-API-Key: ${DELIVERY_API_KEY}" \
    -H 'Content-Type: application/json' \
    --data '{}'
)"
test "$valid_key_status" = "422"
printf 'PASS dedicated delivery key passes email authorization\n'

for endpoint in issue verify; do
  missing_otp_key_status="$(
    curl --silent --output /dev/null --write-out '%{http_code}' \
      -X POST "${BASE_URL}/v1/otp/${endpoint}" \
      -H 'Content-Type: application/json' \
      --data '{}'
  )"
  test "$missing_otp_key_status" = "401"
  printf 'PASS OTP %s rejects missing delivery key\n' "$endpoint"

  bearer_only_otp_status="$(
    curl --silent --output /dev/null --write-out '%{http_code}' \
      -X POST "${BASE_URL}/v1/otp/${endpoint}" \
      -H 'Authorization: Bearer general-user-token' \
      -H 'Content-Type: application/json' \
      --data '{}'
  )"
  test "$bearer_only_otp_status" = "401"
  printf 'PASS OTP %s rejects general user bearer token\n' "$endpoint"

  wrong_otp_key_status="$(
    curl --silent --output /dev/null --write-out '%{http_code}' \
      -X POST "${BASE_URL}/v1/otp/${endpoint}" \
      -H 'X-Delivery-API-Key: incorrect-delivery-key' \
      -H 'Content-Type: application/json' \
      --data '{}'
  )"
  test "$wrong_otp_key_status" = "401"
  printf 'PASS OTP %s rejects incorrect delivery key\n' "$endpoint"

  valid_otp_key_status="$(
    curl --silent --output /dev/null --write-out '%{http_code}' \
      -X POST "${BASE_URL}/v1/otp/${endpoint}" \
      -H "X-Delivery-API-Key: ${DELIVERY_API_KEY}" \
      -H 'Content-Type: application/json' \
      --data '{}'
  )"
  test "$valid_otp_key_status" = "422"
  printf 'PASS OTP %s accepts service key and validates payload\n' "$endpoint"
done

printf 'Smoke checks complete.\n'

# AgriField routes must require a valid Logto bearer token.
for route in /v1/orgs/invites/claim /v1/lots/demo/events /v1/lots/demo /v1/lots/demo/checkpoint; do
  status="$(curl --silent --output /dev/null --write-out '%{http_code}' -X POST "${BASE_URL}${route}" -H 'Content-Type: application/json' --data '{}')"
  test "$status" = "401"
  printf 'PASS AgriField route rejects missing bearer token: %s\\n' "$route"
done
