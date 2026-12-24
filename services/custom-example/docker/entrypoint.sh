#!/bin/sh
set -eu

# Runs in the DHI nginx Alpine runtime with envsubst and jq added (docs/abip-compliance.md, SPA
# start-up tools). Shell built-ins, sh, envsubst and jq only: the base's busybox has sed, tr, grep and
# awk, but this script does not use them, which is why every JSON-shaped value below goes through jq.

# Runtime config injection (R16, demo-deployment spec). One published image serves every deployment,
# so this entrypoint — not the build — decides which chains the demo talks to and which wallet origin
# it is pinned to. The pattern is the one Baanx uses for its static frontends: placeholders substituted
# from the environment at container start, then exec nginx. Nothing `VITE_*` exists in this image.
#
# Contract (see .env.development for the same names under `pnpm dev`):
#   GIANO_WALLET_URL          required  the TENANT wallet origin
#   GIANO_CHAINS              required  JSON array of { chainId, name, rpcUrl, explorerUrl?, defaultToken?, privateToken? }
#   GIANO_OTHER_WALLET_URL    optional  a wallet origin that does not allow-list this dApp (failure lab)
#   GIANO_APP_LABEL           optional  free-text tag beside the title
#   GIANO_RPC_UPSTREAM_<id>   optional  keyed RPC for chain <id>, proxied same-origin at /rpc/<id>
#   GIANO_CSP_CONNECT_SRC     optional  override for the CSP connect-src list
#
# Removed, and refused when still set (below):
#   GIANO_CHAIN_ID GIANO_CHAIN_NAME GIANO_RPC_URL GIANO_CHAIN_B_ID GIANO_CHAIN_B_NAME GIANO_RPC_B_URL
#   GIANO_TEST_ERC20 GIANO_RPC_UPSTREAM

# --- removed --------------------------------------------------------------------------------
# The scalar pair is gone. One of its variables that is still set stops the container, naming what
# replaces it: starting anyway would serve a chain list that differs from what the environment says.
GIANO_REMOVED=""
removed() {
  echo "FATAL: $1 is no longer read: set $2" >&2
  GIANO_REMOVED=1
}
[ -z "${GIANO_CHAIN_ID:-}" ] || removed GIANO_CHAIN_ID "chainId in a GIANO_CHAINS entry"
[ -z "${GIANO_CHAIN_NAME:-}" ] || removed GIANO_CHAIN_NAME "name in a GIANO_CHAINS entry"
[ -z "${GIANO_RPC_URL:-}" ] || removed GIANO_RPC_URL "rpcUrl in a GIANO_CHAINS entry"
[ -z "${GIANO_CHAIN_B_ID:-}" ] || removed GIANO_CHAIN_B_ID "chainId in a second GIANO_CHAINS entry"
[ -z "${GIANO_CHAIN_B_NAME:-}" ] || removed GIANO_CHAIN_B_NAME "name in a second GIANO_CHAINS entry"
[ -z "${GIANO_RPC_B_URL:-}" ] || removed GIANO_RPC_B_URL "rpcUrl in a second GIANO_CHAINS entry"
[ -z "${GIANO_TEST_ERC20:-}" ] || removed GIANO_TEST_ERC20 "defaultToken in each GIANO_CHAINS entry"
[ -z "${GIANO_RPC_UPSTREAM:-}" ] || removed GIANO_RPC_UPSTREAM "GIANO_RPC_UPSTREAM_<chainId>, beside the GIANO_CHAINS entry it proxies"
[ -z "$GIANO_REMOVED" ] || exit 1

# --- required -----------------------------------------------------------------------------
# The TENANT's wallet hostname, never Giano's own serving hostname. Pointing this at the shared
# `wallet.<apex>` binds this tenant's passkeys to infrastructure, irreversibly (R1) — it is the
# one-character mistake §18 step 10 exists to catch.
: "${GIANO_WALLET_URL:?set GIANO_WALLET_URL — the TENANT wallet origin, e.g. https://wallet.example.dev.giano.appliedblockchain.dev}"

# --- chains ---------------------------------------------------------------------------------
: "${GIANO_CHAINS:?set GIANO_CHAINS — a JSON array of chains, one entry per chain}"

# Shape check at the edge: a JSON array. The browser validates every field (src/config.ts) and
# renders a configuration-error screen naming what is wrong — but only if config.js parses, so a
# value that is not JSON at all stops the container here rather than blanking the page.
if ! printf '%s' "$GIANO_CHAINS" | jq -e 'type == "array"' > /dev/null 2>&1; then
  echo "FATAL: GIANO_CHAINS must be a JSON array, got: ${GIANO_CHAINS}" >&2
  exit 1
fi
# One line: keeps the rendered file readable and the log line greppable.
GIANO_CHAINS=$(printf '%s' "$GIANO_CHAINS" | jq -c .)
export GIANO_CHAINS

# --- optional -----------------------------------------------------------------------------
GIANO_OTHER_WALLET_URL="${GIANO_OTHER_WALLET_URL:-}"
GIANO_APP_LABEL="${GIANO_APP_LABEL:-}"
export GIANO_WALLET_URL GIANO_OTHER_WALLET_URL

# Where the browser may connect: the wallet origin (the connector polls
# `${walletUrl}/api/v1/userops/<hash>/receipt` cross-origin — leaving it out makes a sponsored
# transaction hang at "waiting for receipt"), the other wallet origin when set, and every chain RPC
# origin. Same-origin `/rpc/<id>` paths are skipped: 'self' covers them.
#
# CSP source expressions match on scheme+host+port, so only the ORIGIN belongs in the header — and
# dropping the path matters: an RPC URL that embeds an API key would otherwise be echoed into a
# response header on every request.
if [ -z "${GIANO_CSP_CONNECT_SRC:-}" ]; then
  GIANO_CSP_CONNECT_SRC=$(jq -rn '
    def origin: (capture("^(?<o>[a-zA-Z][a-zA-Z0-9+.-]*://[^/]+)").o) // .;
    [ (env.GIANO_WALLET_URL | origin),
      (env.GIANO_OTHER_WALLET_URL | select(. != "") | origin),
      (env.GIANO_CHAINS | fromjson | .[] | .rpcUrl? | strings | select(test("^https?://")) | origin) ]
    | join(" ")')
fi
export GIANO_CSP_CONNECT_SRC

# Same-origin RPC proxies: one `location = /rpc/<id>` per chain that has GIANO_RPC_UPSTREAM_<id>.
# That is the posture for a keyed provider URL — the key stays server-side (R17) — and the chain's
# rpcUrl in GIANO_CHAINS is then `/rpc/<id>`. jq reads the per-chain variable from the environment
# by name, which is what `eval` did before.
GIANO_RPC_LOCATIONS=$(jq -rn '
  env.GIANO_CHAINS | fromjson | .[] | .chainId? | numbers | tostring as $id
  | env["GIANO_RPC_UPSTREAM_" + $id] // empty | select(. != "")
  | "\n    location = /rpc/\($id) {\n        proxy_pass \(.);\n        proxy_set_header Host $proxy_host;\n        proxy_ssl_server_name on;\n    }"')
export GIANO_RPC_LOCATIONS

# The free-text values become JSON string literals in config.js.template — valid JavaScript, and
# an apostrophe, quote, backslash or `$` in one of them round-trips unchanged.
GIANO_WALLET_URL_JS=$(jq -rn 'env.GIANO_WALLET_URL | @json')
GIANO_OTHER_WALLET_URL_JS=$(jq -rn 'env.GIANO_OTHER_WALLET_URL | @json')
GIANO_APP_LABEL_JS=$(GIANO_APP_LABEL="$GIANO_APP_LABEL" jq -rn 'env.GIANO_APP_LABEL | @json')
export GIANO_WALLET_URL_JS GIANO_OTHER_WALLET_URL_JS GIANO_APP_LABEL_JS

# Explicit allowlists on both, so a `$var`-looking string in a template or a brand name cannot be
# substituted by accident.
envsubst '${GIANO_WALLET_URL_JS} ${GIANO_OTHER_WALLET_URL_JS} ${GIANO_APP_LABEL_JS} ${GIANO_CHAINS}' \
  < /etc/giano/config.js.template > /usr/share/nginx/html/config.js
envsubst '${GIANO_CSP_CONNECT_SRC} ${GIANO_RPC_LOCATIONS}' \
  < /etc/giano/nginx.conf.template > /etc/nginx/conf.d/default.conf

echo "giano-example: wallet ${GIANO_WALLET_URL} · chains ${GIANO_CHAINS} · connect-src ${GIANO_CSP_CONNECT_SRC}"
exec nginx -g 'daemon off;'
