# giano-wallet-byo — build from the REPO ROOT:
#   docker build -f services/wallet-byo/Dockerfile -t ghcr.io/appliedblockchain/giano-wallet-byo .
#
# Tenant `byoui`'s wallet origin: the framework-free SPA a real BYO tenant copies
# (DEVELOPER-GUIDE.md §5.5b). §16.5 of specs/INFRASTRUCTURE.md.
#
# There is NO build step, deliberately: serve.mjs bundles the SPA with esbuild at CONTAINER
# START, from environment. That is what makes this image environment-independent in the way
# §16.1 has to *make* custom-example be — one image, every deployment, with no /config.json
# machinery — and §16.5 says to keep it. The cost is that node_modules ships in the runtime
# image, which for a fixture-sized SPA is the right trade.
#
# It is also the only service in the deployment Giano would not run in a real environment: a
# real BYO tenant hosts its own UI. It exists here so the BYO serving contract is exercised
# rather than described (D17).
#
# ABIP-2: digest-pinned Docker Hardened Images, -dev to build and the runtime variant to run. The
# runtime has no shell, no tini and no curl; it runs as node (1000:1000), and serve.mjs handles
# SIGTERM itself — which is all tini was for.

# esbuild, compiled from source with a current Go (G25). The prebuilt esbuild binaries on npm are
# built with an older Go (0.25.4 with Go 1.23.8), whose standard library has High and Critical
# advisories that fail the image scan, and Trivy cannot read the Go version of newer ones, so they
# hide findings rather than fix them. The version, 0.28.2, must match this package's esbuild
# (services/wallet-byo/package.json), because the JS API refuses a binary whose --version differs. `go install` fetches the
# module through the Go module proxy and checks it against the Go checksum database, so a tampered
# source fails the build. CGO is off, so the binary is static and runs on the musl runtime.
FROM dhi.io/golang:1.27.5-alpine3.23-dev@sha256:8b95a5e0101b0561f92ebfeada8f19e3e699d778a70891a3927b4f3e0f329c37 AS esbuild
ENV CGO_ENABLED=0
RUN go install -trimpath github.com/evanw/esbuild/cmd/esbuild@v0.28.2 \
 && /go/bin/esbuild --version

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
COPY packages/connector/package.json packages/connector/package.json
COPY services/wallet-byo/package.json services/wallet-byo/package.json
# The SPA's dependencies are esbuild, viem and wallet-kit. The install cannot be --prod: the
# workspace packages are built below, and that needs their devDependencies. wallet-kit brings in
# wallet-core and wallet-transport.
RUN pnpm install --frozen-lockfile --filter @appliedblockchain/giano-wallet-byo...
COPY packages/contracts packages/contracts
COPY packages/wallet-core packages/wallet-core
COPY packages/wallet-transport packages/wallet-transport
COPY packages/tx-describe packages/tx-describe
COPY packages/wallet-kit packages/wallet-kit
COPY packages/connector packages/connector
COPY services/wallet-byo services/wallet-byo
# TypeScript is a type-only optional peer of viem, ox and abitype. pnpm links it to them because
# the workspace has it as a devDependency, so this image would ship it. Nothing loads it at
# runtime, and its native compiler (a Go binary) carries Go stdlib advisories that fail the image
# scan (G25), so it is removed after the build. serve.mjs needs only esbuild. The links to it then
# point to nothing, so code that imports typescript at runtime fails with ENOENT.
# The prebuilt esbuild binaries (@esbuild/<platform>) are removed for the same reason. The runtime
# stage replaces them with the esbuild stage's binary, through ESBUILD_BINARY_PATH.
# Only the workspace packages need compiling — the SPA itself is bundled at container start.
# The order is a dependency order, not alphabetical: wallet-core depends on contracts, and the
# kit on both wallet-core and wallet-transport.
RUN pnpm --filter @appliedblockchain/giano-contracts build:ts \
 && pnpm --filter @appliedblockchain/giano-wallet-transport build \
 && pnpm --filter @appliedblockchain/giano-wallet-core build \
 && pnpm --filter @appliedblockchain/giano-tx-describe build \
 && pnpm --filter @appliedblockchain/giano-wallet-kit build \
 && rm -rf /repo/node_modules/.pnpm/typescript@* /repo/node_modules/.pnpm/@typescript+* \
   /repo/node_modules/.pnpm/@esbuild+*

FROM dhi.io/node:26-alpine3.23@sha256:2961e909c12466ebea9e9ab1a57e550d51a6cf8bf2e8c727a16151dafae12785
# The whole tree, so pnpm's symlinks into node_modules/.pnpm stay internally consistent, apart
# from the links to the removed TypeScript. The pnpm store itself lives outside /repo and is left
# behind here.
COPY --from=build --chown=1000:1000 /repo /repo
# The esbuild JS package finds its binary here instead of in the removed @esbuild/<platform> package.
COPY --from=esbuild /go/bin/esbuild /usr/local/bin/esbuild
ENV ESBUILD_BINARY_PATH=/usr/local/bin/esbuild
WORKDIR /repo/services/wallet-byo
# Matches var.container_port, and means the image runs correctly with no environment at all
# beyond the endpoints it cannot guess.
ENV BYO_WALLET_PORT=8080
EXPOSE 8080
# ⚠ NOT copied into this image, and that is the point of §16.5: e2e/devnet/addresses.json and
# e2e/origins.mjs. serve.mjs used to read both unconditionally at start-up and crashed without
# them; they are devnet artefacts with no business in a deployed image. Absent, every value
# they used to default becomes a required environment variable that fails loudly.
HEALTHCHECK --interval=15s --timeout=3s --start-period=15s --retries=5 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:8080/',{signal:AbortSignal.timeout(2500)}).then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
ENTRYPOINT ["node", "serve.mjs"]
