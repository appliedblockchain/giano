#!/bin/sh
set -eu

# Runs in the DHI nginx Alpine runtime with envsubst and jq added (docs/abip-compliance.md, SPA
# start-up tools). Shell built-ins, sh, envsubst and jq only: the base's busybox utilities go unused.

# Runtime config injection: one published image serves every deployment, so nothing about which
# chains or which paymasters this console administers is baked in at build time.
#
# Two ways to say it. `GIANO_DEPLOYMENTS` is a JSON array and is the general form — several
# environments in one console, which is what the deployment picker switches between. Its entries
# are chain descriptors, spelled as `packages/contracts/chains.ts` spells them, so a deployment
# that also runs wallet-api passes that service's own `GIANO_CHAINS` value straight through and
# the chain list is authored once. The `GIANO_CHAIN_ID` / `GIANO_RPC_URL` / … variables are the
# single-deployment shorthand, kept because most deployments administer one chain and because it is
# what a simple compose block or Helm values file naturally produces.

if [ -z "${GIANO_DEPLOYMENTS:-}" ]; then
  : "${GIANO_CHAIN_ID:?set GIANO_DEPLOYMENTS (a JSON array) or GIANO_CHAIN_ID + GIANO_RPC_URL}"
  : "${GIANO_RPC_URL:?set GIANO_DEPLOYMENTS (a JSON array) or GIANO_CHAIN_ID + GIANO_RPC_URL}"

  # Optional. An empty address asks the SDK to resolve it from the contracts registry — which no
  # chain currently populates, so in practice this should be set.
  GIANO_PAYMASTER_ADDRESS="${GIANO_PAYMASTER_ADDRESS:-}"
  GIANO_ENVIRONMENT_LABEL="${GIANO_ENVIRONMENT_LABEL:-chain ${GIANO_CHAIN_ID}}"
  GIANO_REFRESH_SECONDS="${GIANO_REFRESH_SECONDS:-15}"

  # Optional. The address a wallet should dial when it has to add this network itself, for the
  # common case where GIANO_RPC_URL is keyed or otherwise not for publication.
  GIANO_WALLET_RPC_URL="${GIANO_WALLET_RPC_URL:-}"

  # Optional. The paymaster's GianoTimelock (G9); empty on a deployment that has not been handed off.
  GIANO_TIMELOCK_ADDRESS="${GIANO_TIMELOCK_ADDRESS:-}"

  # Optional. A block explorer to link transactions and addresses to; empty on a devnet.
  GIANO_EXPLORER_URL="${GIANO_EXPLORER_URL:-}"

  # Optional. The timelock delays the chain publishes, as a JSON object in seconds: its profile's
  # `timelock.delays` (deploy/chains/*.json), every name. Health compares the timelock against them.
  GIANO_TIMELOCK_DELAYS="${GIANO_TIMELOCK_DELAYS:-null}"
  if ! printf '%s' "$GIANO_TIMELOCK_DELAYS" | jq -e 'type == "object" or type == "null"' > /dev/null; then
    echo "FATAL: GIANO_TIMELOCK_DELAYS must be a JSON object of delays in seconds" >&2
    exit 1
  fi

  GIANO_DEPLOYMENTS=$(printf '[{"name":"%s","chainId":%s,"rpcUrl":"%s","walletRpcUrl":"%s","sponsorshipPaymaster":"%s","timelockAddress":"%s","timelockDelays":%s,"explorerUrl":"%s","refreshSeconds":%s}]' \
    "$GIANO_ENVIRONMENT_LABEL" "$GIANO_CHAIN_ID" "$GIANO_RPC_URL" "$GIANO_WALLET_RPC_URL" "$GIANO_PAYMASTER_ADDRESS" "$GIANO_TIMELOCK_ADDRESS" "$GIANO_TIMELOCK_DELAYS" "$GIANO_EXPLORER_URL" "$GIANO_REFRESH_SECONDS")

  # Optional. Silent Data only (README, `writeGasLimit`).
  if [ -n "${GIANO_WRITE_GAS_LIMIT:-}" ]; then
    GIANO_DEPLOYMENTS=$(printf '%s' "$GIANO_DEPLOYMENTS" | jq -c --arg limit "$GIANO_WRITE_GAS_LIMIT" '.[0].writeGasLimit = $limit')
  fi
fi

# Keep the fields the console reads and drop the rest.
#
# A deployment serving both hands this variable the same backend chain document wallet-api and
# the bundler read as GIANO_CHAINS (packages/contracts/chains.ts), which is what keeps the chain
# list authored once. name, chainId, rpcUrl and sponsorshipPaymaster are its shared fields; the
# console's own settings are its `paymasterAdmin` section, and a standalone list may spell them flat
# instead. The document also carries entryPoint and the other services' sections, and /config.json
# is served to the browser: naming what is kept means a field added later is not published to every
# console user by default.
#
# Malformed JSON stops the container here, naming the variable and then letting jq name the defect.
# That is the intended failure: the alternative is nginx serving a /config.json the SPA refuses to
# parse, which presents as a blank console with nothing to read.
#
# `walletRpcUrl` is the one field here a chain descriptor does not carry — it is a property of how
# this console is published rather than of the chain — and, unlike rpcUrl, it is left exactly as
# written: it is meant to be dialled from outside this page, so proxying it would defeat it.
if ! printf '%s' "$GIANO_DEPLOYMENTS" | jq -e 'type == "array"' > /dev/null; then
  echo "FATAL: GIANO_DEPLOYMENTS must be a JSON array of deployment descriptors" >&2
  exit 1
fi
GIANO_DEPLOYMENTS=$(printf '%s' "$GIANO_DEPLOYMENTS" | jq -c '
  [ .[]
    | { name, chainId, rpcUrl, sponsorshipPaymaster, nativeCurrency,
        walletRpcUrl: (.paymasterAdmin.walletRpcUrl // .walletRpcUrl),
        timelockAddress: (.paymasterAdmin.timelockAddress // .timelockAddress),
        timelockDelays: (.paymasterAdmin.timelockDelays // .timelockDelays),
        explorerUrl: (.paymasterAdmin.explorerUrl // .explorerUrl),
        writeGasLimit: (.paymasterAdmin.writeGasLimit // .writeGasLimit),
        addresses: (.paymasterAdmin.addresses // .addresses),
        refreshSeconds: (.paymasterAdmin.refreshSeconds // .refreshSeconds // 15) }
    # Only the optional fields are dropped when empty. Every other field keeps an empty
    # string on purpose: the proxy step below asks whether rpcUrl looks absolute, and a missing key
    # would make that `null | test(...)`, which stops the container with a jq message instead of
    # letting the SPA report "deployment N has no rpcUrl".
    | if (.walletRpcUrl // "") == "" then del(.walletRpcUrl) else . end
    | if (.timelockAddress // "") == "" then del(.timelockAddress) else . end
    | if (.explorerUrl // "") == "" then del(.explorerUrl) else . end
    | with_entries(select(.value != null)) ]')
export GIANO_DEPLOYMENTS

# Keep the provider keys server-side.
#
# A deployment descriptor's rpcUrl is browser-facing: it is written into /config.json and dialled
# by the SPA, so a keyed endpoint handed over as-is is readable by everyone who can open the
# console, and usable by them until the key is rotated. So every absolute rpcUrl is proxied through
# this origin instead — nginx holds the keyed URL, the browser sees only /rpc/<chainId>, and
# connect-src collapses to 'self'. A relative rpcUrl is already same-origin and passes through.
#
# On by default. A console that leaks its provider credentials by default is the wrong shape for
# something an operator stands up quickly, and the cost of the proxy where it is not needed is one
# hop inside the same container. GIANO_RPC_PROXY=false opts out — for a node that must be dialled
# from the browser directly, or an upstream nginx cannot reach from where it runs.
#
# One generated location per chain, each with a literal upstream, so nginx resolves every host at
# config load: a name that does not resolve stops the container here rather than failing the first
# call an operator makes.
#
# But an nginx proxy can only hide the key, not ration it: it cannot read a JSON-RPC body, so it
# forwards any method the provider sells to whoever can reach this page. So where wallet-api is
# configured, the console reads through wallet-api's platform read relay instead
# (/api/v1/platform/rpc/<chainId>, openspec platform-chain-reads): a platform admin session, a
# read-only allowlist, and per-session limits, with the keyed URL held by wallet-api alone. No
# /rpc location is rendered then, whatever GIANO_RPC_PROXY says — the keyed URL never reaches
# this container's nginx configuration at all.
#
# Without wallet-api the proxy below stays, rate- and size-limited, and the console must sit
# behind the operator's own SSO or VPN (README, "Access").
GIANO_RPC_PROXY="${GIANO_RPC_PROXY:-true}"
GIANO_RPC_LOCATIONS=""
GIANO_RPC_LIMIT_ZONE=""

if [ -n "${GIANO_WALLET_API_UPSTREAM:-}" ]; then
  GIANO_RPC_PROXY=false
  GIANO_DEPLOYMENTS=$(printf '%s' "$GIANO_DEPLOYMENTS" | jq -c '
    [ .[] | .rpcUrl = "/api/v1/platform/rpc/\(.chainId)" ]')
  export GIANO_DEPLOYMENTS
fi

if [ "$GIANO_RPC_PROXY" = "true" ]; then
  # One budget for every client together: what is being protected is the provider's quota, not
  # fairness between visitors. `20r/s` or `600r/m`; the burst absorbs one console refresh (below).
  GIANO_RPC_PROXY_RATE="${GIANO_RPC_PROXY_RATE:-20r/s}"
  GIANO_RPC_RATE_NUMBER="${GIANO_RPC_PROXY_RATE%r/?}"
  case "${GIANO_RPC_PROXY_RATE#"$GIANO_RPC_RATE_NUMBER"}:$GIANO_RPC_RATE_NUMBER" in
    r/s:[1-9]* | r/m:[1-9]*)
      case "$GIANO_RPC_RATE_NUMBER" in
        *[!0-9]*) GIANO_RPC_RATE_NUMBER="" ;;
      esac ;;
    *) GIANO_RPC_RATE_NUMBER="" ;;
  esac
  if [ -z "$GIANO_RPC_RATE_NUMBER" ]; then
    echo "FATAL: GIANO_RPC_PROXY_RATE must look like 20r/s or 600r/m (got \"$GIANO_RPC_PROXY_RATE\")" >&2
    exit 1
  fi
  # Two seconds of the rate, and never less than one console refresh. For a per-minute rate two
  # seconds is ceil(n/60) * 2, not n * 2: 600r/m is 10r/s, so two seconds of it is 20, not 1200.
  # The rounding is up, to whole requests per second, so 1r/m to 60r/m all come to 2.
  #
  # The floor is one refresh of one chain (usePaymaster.ts), sent within a few hundred
  # milliseconds with no JSON-RPC batching: eth_blockNumber, then getOverview's eth_chainId, four
  # config reads, getDepositInfo, three roster reads, getSigners, eleven getRoleMembers, treasury
  # and getDeposit, 24 in all. The first refresh of a client adds getCode, eth_chainId,
  # tenantCount and two entryPoint reads, 29. Below that a low rate would refuse part of every
  # refresh rather than slow it; 30 lets one through whole, and the rate then decides how often.
  case "$GIANO_RPC_PROXY_RATE" in
    *r/m) GIANO_RPC_BURST=$((((GIANO_RPC_RATE_NUMBER + 59) / 60) * 2)) ;;
    *) GIANO_RPC_BURST=$((GIANO_RPC_RATE_NUMBER * 2)) ;;
  esac
  GIANO_RPC_BURST_FLOOR=30
  if [ "$GIANO_RPC_BURST" -lt "$GIANO_RPC_BURST_FLOOR" ]; then
    GIANO_RPC_BURST=$GIANO_RPC_BURST_FLOOR
  fi

  # limit_req_zone keys on a variable, so a map gives it one that is the same for every request.
  GIANO_RPC_LIMIT_ZONE=$(printf '%s\n' \
    'map "" $giano_rpc_limit_key { default rpc; }' \
    "limit_req_zone \$giano_rpc_limit_key zone=giano_rpc:1m rate=${GIANO_RPC_PROXY_RATE};")

  GIANO_RPC_LOCATIONS=$(printf '%s' "$GIANO_DEPLOYMENTS" | jq -r --arg burst "$GIANO_RPC_BURST" '
    .[]
    | select(.rpcUrl | test("^https?://"))
    | "    location = /rpc/\(.chainId) {\n" +
      # A proxy_pass with no URI part forwards the request URI unchanged, so the upstream would
      # be asked for /rpc/<chainId>; one with a URI replaces the matched location. Always give
      # it a URI, even when the endpoint is a bare host:port as a devnet node is.
      "        proxy_pass \(if (.rpcUrl | test("^https?://[^/]+$")) then .rpcUrl + "/" else .rpcUrl end);\n" +
      "        proxy_http_version 1.1;\n" +
      "        proxy_ssl_server_name on;\n" +
      "        proxy_set_header Host $proxy_host;\n" +
      # A JSON-RPC read is a few hundred bytes; nothing the console sends comes near this.
      "        client_max_body_size 16k;\n" +
      "        limit_req zone=giano_rpc burst=\($burst) nodelay;\n" +
      "        limit_req_status 429;\n" +
      "    }\n"')

  GIANO_DEPLOYMENTS=$(printf '%s' "$GIANO_DEPLOYMENTS" | jq -c '
    [ .[] | if (.rpcUrl | test("^https?://")) then .rpcUrl = "/rpc/\(.chainId)" else . end ]')
  export GIANO_DEPLOYMENTS
fi

# Where the browser may talk to. The console reads over JSON-RPC and writes through an injected
# wallet extension, so 'self' plus whatever RPC origins remain is the whole of it.
#
# Derived from the array rather than configured alongside it: a chain added without a matching
# connect-src entry has every call blocked by the CSP, with nothing in the UI to say why. With the
# proxy on there are no origins left to name, and this resolves to nothing at all.
#
# walletRpcUrl is deliberately not among them. The page never dials it — it is handed to a wallet
# extension, which makes that call from its own context, outside this document's CSP.
GIANO_CSP_CONNECT_SRC="${GIANO_CSP_CONNECT_SRC:-$(
  printf '%s' "$GIANO_DEPLOYMENTS" |
    jq -r '[ .[].rpcUrl // empty | capture("^(?<origin>[a-z]+://[^/]+)").origin ] | unique | join(" ")'
)}"
export GIANO_RPC_LOCATIONS GIANO_RPC_LIMIT_ZONE GIANO_CSP_CONNECT_SRC

# The platform API (specs/PLATFORM-ADMIN-SPECS.md §11.1), only where it is asked for.
#
# With GIANO_WALLET_API_UPSTREAM set, /api/* is proxied to wallet-api on this origin, and the
# console shows its Platform area. Unset, nothing below is rendered and the console is exactly the
# read-mostly paymaster view it was — so every existing deployment keeps its nginx config byte for
# byte.
#
# The proxy drops the browser's Origin: wallet-api refuses any platform request that carries one,
# which is what keeps a page on another origin from calling those routes, and this same-origin hop
# is the one path a browser is meant to take.
#
# wallet-api is re-resolved per request, as wallet-web does it and for the same reason: under ECS
# its address changes on every rollout, and a literal proxy_pass host would be resolved once at
# config load and held. A variable in proxy_pass is what defers the lookup, and a variable needs a
# resolver — the container's own nameserver, read from /etc/resolv.conf. First IPv4 match only:
# the directive takes one address.
GIANO_API_LOCATION=""
GIANO_PLATFORM_API=false
if [ -n "${GIANO_WALLET_API_UPSTREAM:-}" ]; then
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

  # Regex, not prefix: a proxy_pass carrying a variable does no URI rewrite, so the /api/ prefix is
  # captured and the rest re-appended. /api/v1/x → <upstream>/v1/x.
  # Starts with a newline: the template places it straight after the RPC locations.
  GIANO_API_LOCATION=$(printf '%s\n' \
    '' \
    "    resolver ${GIANO_RESOLVER} valid=10s ipv6=off;" \
    '    resolver_timeout 5s;' \
    "    set \$giano_wallet_api ${GIANO_WALLET_API_UPSTREAM};" \
    '' \
    '    location ~ ^/api/(?<giano_api_path>.*)$ {' \
    '        proxy_pass $giano_wallet_api/$giano_api_path$is_args$args;' \
    '        proxy_http_version 1.1;' \
    '        proxy_set_header Host $proxy_host;' \
    '        proxy_set_header Origin "";' \
    '        add_header Cache-Control "no-store" always;' \
    '    }')
  GIANO_PLATFORM_API=true
fi
export GIANO_API_LOCATION GIANO_PLATFORM_API

envsubst '${GIANO_DEPLOYMENTS} ${GIANO_PLATFORM_API}' < /etc/giano/config.json.template > /usr/share/nginx/html/config.json
envsubst '${GIANO_RPC_LIMIT_ZONE} ${GIANO_RPC_LOCATIONS} ${GIANO_CSP_CONNECT_SRC} ${GIANO_API_LOCATION}' \
  < /etc/giano/nginx.conf.template > /etc/nginx/conf.d/default.conf

exec nginx -g 'daemon off;'
