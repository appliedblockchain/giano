# giano-wallet-web — build from the REPO ROOT:
#   docker build -f services/wallet-web/Dockerfile -t ghcr.io/appliedblockchain/giano-wallet-web .
# Static SPA + nginx; runtime config injected at start via /config.json (envsubst).
#
# ABIP-2: digest-pinned Docker Hardened Images. The runtime is DHI nginx on Alpine, which runs as nginx
# (65532:65532) and ships busybox, its /bin/sh included (a recorded deviation, docs/abip-compliance.md);
# the start-up script renders /config.json and the server block from GIANO_* variables, so exactly
# envsubst and jq are copied in from the nginx -dev image and the script uses nothing else.

FROM dhi.io/node:26-alpine3.23-dev@sha256:01923da62465b82d1b6beec0a3265cf88b1e221b7b7bed6b59459a2619a502ba AS build
RUN corepack enable
WORKDIR /repo
COPY pnpm-lock.yaml pnpm-workspace.yaml package.json tsconfig.base.json tsdown.base.mts ./
COPY packages/contracts/package.json packages/contracts/package.json
COPY packages/contracts/vendor/account-abstraction packages/contracts/vendor/account-abstraction
COPY packages/wallet-core/package.json packages/wallet-core/package.json
COPY packages/wallet-transport/package.json packages/wallet-transport/package.json
COPY packages/wallet-kit/package.json packages/wallet-kit/package.json
COPY packages/tx-describe/package.json packages/tx-describe/package.json
COPY services/wallet-web/package.json services/wallet-web/package.json
RUN pnpm install --frozen-lockfile --filter @appliedblockchain/giano-wallet-web...
COPY packages/contracts packages/contracts
COPY packages/wallet-core packages/wallet-core
COPY packages/wallet-transport packages/wallet-transport
COPY packages/tx-describe packages/tx-describe
COPY packages/wallet-kit packages/wallet-kit
COPY services/wallet-web services/wallet-web
RUN pnpm --filter @appliedblockchain/giano-contracts build:ts \
 && pnpm --filter @appliedblockchain/giano-wallet-core build \
 && pnpm --filter @appliedblockchain/giano-wallet-transport build \
 && pnpm --filter @appliedblockchain/giano-tx-describe build \
 && pnpm --filter @appliedblockchain/giano-wallet-kit build \
 && pnpm --filter @appliedblockchain/giano-wallet-web build

# The SPA start-up tools, envsubst and jq, staged at their real paths with exactly the shared
# libraries they link beyond what the runtime already has (musl and its loader), plus the html root
# owned by nginx so the entrypoint can render config.json into it. The runtime's busybox provides
# /bin/sh. The final stage takes all of it in one COPY.
FROM dhi.io/nginx:1.30-alpine3.23-dev@sha256:9311d43062889f822a6ceb89888be0d6bb8614db3015bf95de063bb725b536ab AS tools
RUN apk add --no-cache jq gettext-envsubst
COPY deploy/docker/stage-spa-tools.sh /usr/local/bin/stage-spa-tools.sh
RUN sh /usr/local/bin/stage-spa-tools.sh /staging

FROM dhi.io/nginx:1.30-alpine3.23@sha256:37fb0e631c4bc021687aad0e2f8bab87463f65d42cc370a4462f303262297d02
COPY --from=tools /staging/ /
COPY --from=build --chown=65532:65532 /repo/services/wallet-web/dist /usr/share/nginx/html
COPY services/wallet-web/docker/nginx.conf.template /etc/giano/nginx.conf.template
COPY services/wallet-web/docker/config.json.template /etc/giano/config.json.template
COPY services/wallet-web/docker/config.multichain.json.template /etc/giano/config.multichain.json.template
COPY --chmod=0755 services/wallet-web/docker/entrypoint.sh /entrypoint.sh
EXPOSE 8080
# Liveness from shell built-ins (nginx is up, config is rendered), with busybox's sh from the base.
# The HTTP check on / is the ALB's, Helm's httpGet probe, and e2e.yml's curl.
HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
  CMD ["/bin/sh", "-c", "test -s /run/nginx/nginx.pid && test -s /usr/share/nginx/html/config.json"]
ENTRYPOINT ["/entrypoint.sh"]
