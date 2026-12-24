#!/bin/sh
set -eu

# Runs in the DHI nginx Alpine runtime with envsubst and jq added (docs/abip-compliance.md, SPA
# start-up tools). Shell built-ins, sh, envsubst and jq only: the base's busybox has awk, sed, cat and
# grep, but this script does not use them, and scripts/spa-parity runs it with nothing else on PATH.

# Runtime config injection: one published image serves every deployment (MC-41).
#
#   GIANO_CHAINS     JSON array of wallet chain descriptors, passed through verbatim (MC-94). A
#                    deployment with one chain passes a list of one entry:
#                    [{ "chainId": 8453, "name": "Base", "factoryAddress": "0x…", "sponsorship": "service" }]
#
# No node or bundler URL is needed: the SPA reads through wallet-api's relays
# (/api/v1/rpc/<chainId>, /api/v1/bundler/<chainId>), so the chain endpoints stay in wallet-api.
# An entry's rpcUrl / bundlerUrl are explicit overrides to dial a node or bundler directly
# (development); they must then be CORS-enabled and safe to publish, and their origins go in
# GIANO_CSP_CONNECT_SRC.

# The single-chain variables were removed in 10.0.0. One that is still set stops the container,
# naming the field of a GIANO_CHAINS entry that replaces it: starting anyway would serve a chain
# list that differs from what the environment says.
GIANO_REMOVED=""
removed() {
  echo "FATAL: $1 is no longer read: set $2 in the GIANO_CHAINS entry" >&2
  GIANO_REMOVED=1
}
[ -z "${GIANO_CHAIN_ID:-}" ] || removed GIANO_CHAIN_ID chainId
[ -z "${GIANO_RPC_URL:-}" ] || removed GIANO_RPC_URL rpcUrl
[ -z "${GIANO_BUNDLER_URL:-}" ] || removed GIANO_BUNDLER_URL bundlerUrl
[ -z "${GIANO_FACTORY_ADDRESS:-}" ] || removed GIANO_FACTORY_ADDRESS factoryAddress
[ -z "${GIANO_PAYMASTER_ADDRESS:-}" ] || removed GIANO_PAYMASTER_ADDRESS testPaymasterAddress
[ -z "${GIANO_SPONSORSHIP_MODE:-}" ] || removed GIANO_SPONSORSHIP_MODE sponsorship
[ -z "${GIANO_PAYMASTER_SERVICE_URL:-}" ] || removed GIANO_PAYMASTER_SERVICE_URL paymasterServiceUrl
[ -z "${GIANO_NATIVE_CURRENCY_SYMBOL:-}" ] || removed GIANO_NATIVE_CURRENCY_SYMBOL nativeCurrency.symbol
[ -z "${GIANO_NATIVE_CURRENCY_DECIMALS:-}" ] || removed GIANO_NATIVE_CURRENCY_DECIMALS nativeCurrency.decimals
[ -z "$GIANO_REMOVED" ] || exit 1

: "${GIANO_CHAINS:?GIANO_CHAINS is required: a JSON array of wallet chain descriptors, one entry per chain}"
# wallet-api base URL nginx proxies /api and /.well-known/webauthn to, e.g. http://wallet-api:8080
: "${GIANO_WALLET_API_UPSTREAM:?GIANO_WALLET_API_UPSTREAM is required (e.g. http://wallet-api:8080)}"
# base URL the SPA calls wallet-api on; /api = same-origin through nginx
export GIANO_WALLET_API_URL="${GIANO_WALLET_API_URL:-/api}"
# The dApp allowlist, the RP ID and the brand name are not set here: the SPA reads them from
# wallet-api's /v1/tenant-config, for the tenant that owns the host the browser used.
# A UI suggestion only: preserve browser choice and credential eligibility.
export GIANO_PASSKEY_DEVICE_PREFERENCE="${GIANO_PASSKEY_DEVICE_PREFERENCE:-browser-default}"
case "$GIANO_PASSKEY_DEVICE_PREFERENCE" in
  browser-default|prefer-mobile) ;;
  *) echo "GIANO_PASSKEY_DEVICE_PREFERENCE must be browser-default or prefer-mobile" >&2; exit 1 ;;
esac
# extra CSP connect-src entries, space-separated; only needed when a node/bundler is dialled directly
export GIANO_CSP_CONNECT_SRC="${GIANO_CSP_CONNECT_SRC:-}"

export GIANO_CHAINS
envsubst '${GIANO_CHAINS} ${GIANO_WALLET_API_URL} ${GIANO_PASSKEY_DEVICE_PREFERENCE}' \
  < /etc/giano/config.json.template > /usr/share/nginx/html/config.json

# The nameserver nginx re-resolves the wallet-api upstream through — per request, not once at config
# load (nginx.conf.template). The VPC resolver under ECS, Docker's embedded DNS under compose;
# either way the container is handed one, so there is nothing to configure. First match only: the
# directive takes one address.
GIANO_RESOLVER=""
while read -r key value _ || [ -n "${key:-}" ]; do
  if [ "$key" = nameserver ]; then
    case "$value" in
      '' | *[!0-9.]*) ;;
      *) GIANO_RESOLVER=$value; break ;;
    esac
  fi
  key=""
done < /etc/resolv.conf
: "${GIANO_RESOLVER:?/etc/resolv.conf names no IPv4 nameserver}"
export GIANO_RESOLVER

envsubst '${GIANO_WALLET_API_UPSTREAM} ${GIANO_CSP_CONNECT_SRC} ${GIANO_RESOLVER}' \
  < /etc/giano/nginx.conf.template > /etc/nginx/conf.d/default.conf

exec nginx -g 'daemon off;'
