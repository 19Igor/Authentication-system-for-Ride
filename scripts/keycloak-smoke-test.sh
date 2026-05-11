#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${ENV_FILE:-$ROOT_DIR/.env}"

AUTH_TEST_BASE_URL_OVERRIDE="${AUTH_TEST_BASE_URL:-}"
AUTH_PUBLIC_BASE_URL_OVERRIDE="${AUTH_PUBLIC_BASE_URL:-}"
AUTH_API_PREFIX_OVERRIDE="${AUTH_API_PREFIX:-}"

if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

# Explicit environment variables passed by the caller must win over .env values.
if [[ -n "$AUTH_TEST_BASE_URL_OVERRIDE" ]]; then
  AUTH_TEST_BASE_URL="$AUTH_TEST_BASE_URL_OVERRIDE"
fi
if [[ -n "$AUTH_PUBLIC_BASE_URL_OVERRIDE" ]]; then
  AUTH_PUBLIC_BASE_URL="$AUTH_PUBLIC_BASE_URL_OVERRIDE"
fi
if [[ -n "$AUTH_API_PREFIX_OVERRIDE" ]]; then
  AUTH_API_PREFIX="$AUTH_API_PREFIX_OVERRIDE"
fi

need() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: required command '$1' is not installed" >&2
    exit 1
  fi
}

assert_eq() {
  local expected="$1" actual="$2" message="$3"
  if [[ "$expected" != "$actual" ]]; then
    echo "FAIL: $message" >&2
    echo "  expected: $expected" >&2
    echo "  actual:   $actual" >&2
    exit 1
  fi
  echo "PASS: $message"
}

need curl
need jq

BASE_URL="${AUTH_TEST_BASE_URL:-${AUTH_PUBLIC_BASE_URL:-http://localhost:8080}}"
REALM="${KEYCLOAK_REALM:-reflex-ide}"
CLIENT_ID="${KEYCLOAK_CLIENT_ID:-reflex-web-client}"
API_PREFIX="${AUTH_API_PREFIX:-/auth-api}"
EXPECTED_ISSUER="${SPRING_SECURITY_OAUTH2_RESOURCESERVER_JWT_ISSUER_URI:-${AUTH_PUBLIC_BASE_URL:-http://localhost:8080}/realms/$REALM}"
TEST_USERNAME="${KEYCLOAK_TEST_USERNAME:-student1}"
TEST_PASSWORD="${KEYCLOAK_TEST_PASSWORD:-student1}"
TEST_EMAIL="${KEYCLOAK_TEST_EMAIL:-student1@example.com}"
ADMIN_USERNAME="${KEYCLOAK_ADMIN_USERNAME:-admin}"
ADMIN_PASSWORD="${KEYCLOAK_ADMIN_PASSWORD:-admin}"

OIDC_URL="$BASE_URL/realms/$REALM/.well-known/openid-configuration"
TOKEN_URL="$BASE_URL/realms/$REALM/protocol/openid-connect/token"
PROFILE_URL="$BASE_URL$API_PREFIX/api/profile/me"
PUBLIC_URL="$BASE_URL$API_PREFIX/api/public/ping"
ADMIN_REALM_URL="$BASE_URL/admin/realms/$REALM"

echo "Testing Keycloak at $BASE_URL"
echo "Realm: $REALM"

oidc_json="$(curl -fsS "$OIDC_URL")"
issuer="$(jq -r '.issuer' <<<"$oidc_json")"
assert_eq "$EXPECTED_ISSUER" "$issuer" "OIDC issuer matches backend configuration"

authorization_endpoint="$(jq -r '.authorization_endpoint' <<<"$oidc_json")"
if [[ "$authorization_endpoint" != *"/realms/$REALM/protocol/openid-connect/auth" ]]; then
  echo "FAIL: authorization endpoint has unexpected shape: $authorization_endpoint" >&2
  exit 1
fi
echo "PASS: OIDC authorization endpoint is present"

public_response="$(curl -fsS "$PUBLIC_URL")"
assert_eq "public" "$public_response" "public backend endpoint responds through nginx"

status_without_token="$(curl -s -o /tmp/keycloak-smoke-unauthorized.txt -w '%{http_code}' "$PROFILE_URL")"
assert_eq "401" "$status_without_token" "protected profile endpoint rejects anonymous request"

user_token_json="$(curl -fsS -X POST "$TOKEN_URL" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=password' \
  --data-urlencode "client_id=$CLIENT_ID" \
  --data-urlencode "username=$TEST_USERNAME" \
  --data-urlencode "password=$TEST_PASSWORD")"
user_access_token="$(jq -r '.access_token' <<<"$user_token_json")"
if [[ -z "$user_access_token" || "$user_access_token" == "null" ]]; then
  echo "FAIL: user access token was not issued" >&2
  exit 1
fi
echo "PASS: user access token is issued"

profile_json="$(curl -fsS -H "Authorization: Bearer $user_access_token" "$PROFILE_URL")"
profile_username="$(jq -r '.user.username' <<<"$profile_json")"
profile_email="$(jq -r '.user.email' <<<"$profile_json")"
profile_role="$(jq -r '.globalRoles[0]' <<<"$profile_json")"
assert_eq "$TEST_USERNAME" "$profile_username" "backend profile username comes from JWT"
assert_eq "$TEST_EMAIL" "$profile_email" "backend profile email comes from JWT"
assert_eq "ROLE_USER" "$profile_role" "backend maps realm role"

admin_token_json="$(curl -fsS -X POST "$BASE_URL/realms/master/protocol/openid-connect/token" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=password' \
  --data-urlencode 'client_id=admin-cli' \
  --data-urlencode "username=$ADMIN_USERNAME" \
  --data-urlencode "password=$ADMIN_PASSWORD")"
admin_access_token="$(jq -r '.access_token' <<<"$admin_token_json")"
if [[ -z "$admin_access_token" || "$admin_access_token" == "null" ]]; then
  echo "FAIL: admin access token was not issued" >&2
  exit 1
fi
echo "PASS: admin access token is issued"

admin_realm_json="$(curl -fsS -H "Authorization: Bearer $admin_access_token" "$ADMIN_REALM_URL")"
admin_realm="$(jq -r '.realm' <<<"$admin_realm_json")"
assert_eq "$REALM" "$admin_realm" "admin API can read target realm"

echo "All Keycloak smoke checks passed."
