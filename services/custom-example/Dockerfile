# giano-example — build from the REPO ROOT:
#   docker build -f services/custom-example/Dockerfile --secret id=github_token,env=GITHUB_TOKEN \
#     -t ghcr.io/appliedblockchain/giano-example .
# GITHUB_TOKEN needs read:packages: the connector is installed from GitHub Packages, not built here.
# Static SPA + nginx; runtime config injected at start via /config.js (envsubst, the Baanx pattern).
#
# ONE image serves every deployment and BOTH demo tenants: `custom-example` and `custom-example-byoui`
# are the same image with a different GIANO_WALLET_URL and GIANO_APP_LABEL. Nothing
# environment-specific may enter this build — there are no `VITE_*` build args, and the post-build
# scan (scripts/scan-bundle.mjs) fails the build if one leaks into dist/.
#
# ABIP-2: digest-pinned Docker Hardened Images. The runtime is DHI nginx on Alpine, which runs as nginx
# (65532:65532) and ships busybox, its /bin/sh included (a recorded deviation, docs/abip-compliance.md);
# the start-up script renders /config.js and the server block from GIANO_* variables, so exactly
# envsubst and jq are copied in from the nginx -dev image and the script uses nothing else.

FROM dhi.io/node:24-alpine3.23-dev@sha256:93960e52ba08d91ed90a09d26c112752fa6b1ee64e5471716923d125c61c509f AS build
RUN corepack enable
WORKDIR /app
# The demo is its own pnpm workspace (lockfile, policy, .npmrc), outside the repo's — it installs Giano
# the way an integrator does, from GitHub Packages.
COPY services/custom-example/package.json services/custom-example/pnpm-lock.yaml services/custom-example/pnpm-workspace.yaml services/custom-example/.npmrc ./
# GitHub Packages refuses anonymous reads. The token arrives as a BuildKit secret (docker.yml passes
# GITHUB_TOKEN; locally `--secret id=github_token,env=GITHUB_TOKEN`) and is appended to .npmrc only for
# this RUN, then restored, so no layer holds it.
RUN --mount=type=secret,id=github_token,required=true \
    cp .npmrc .npmrc.orig \
 && printf '//npm.pkg.github.com/:_authToken=%s\n' "$(cat /run/secrets/github_token)" >> .npmrc \
 && pnpm install --frozen-lockfile ; \
    status=$?; mv .npmrc.orig .npmrc; exit $status
COPY services/custom-example ./
# lint + typecheck + vite build + bundle scan (package.json `build`)
# Biome's launcher detects musl with `ldd --version`, which this image lacks, so it would pick the
# glibc binary; pnpm installed the musl one, which BIOME_BINARY names (resolved as a module path).
ARG TARGETARCH
RUN case "$TARGETARCH" in amd64) arch=x64 ;; *) arch="$TARGETARCH" ;; esac \
 && BIOME_BINARY="@biomejs/cli-linux-${arch}-musl/biome" pnpm build

# The SPA start-up tools, envsubst and jq, staged at their real paths with exactly the shared
# libraries they link beyond what the runtime already has (musl and its loader), plus the html root
# owned by nginx so the entrypoint can render config.js into it. The runtime's busybox provides
# /bin/sh. The final stage takes all of it in one COPY.
FROM dhi.io/nginx:1.30-alpine3.23-dev@sha256:9311d43062889f822a6ceb89888be0d6bb8614db3015bf95de063bb725b536ab AS tools
RUN apk add --no-cache jq gettext-envsubst
COPY deploy/docker/stage-spa-tools.sh /usr/local/bin/stage-spa-tools.sh
RUN sh /usr/local/bin/stage-spa-tools.sh /staging

FROM dhi.io/nginx:1.30-alpine3.23@sha256:37fb0e631c4bc021687aad0e2f8bab87463f65d42cc370a4462f303262297d02
COPY --from=tools /staging/ /
# The dist carries a placeholder public/config.js so `pnpm dev` and `pnpm preview` work; the
# entrypoint overwrites it at start, which is why the html root is the nginx user's.
COPY --from=build --chown=65532:65532 /app/dist /usr/share/nginx/html
COPY services/custom-example/docker/nginx.conf.template /etc/giano/nginx.conf.template
COPY services/custom-example/docker/config.js.template /etc/giano/config.js.template
COPY --chmod=0755 services/custom-example/docker/entrypoint.sh /entrypoint.sh
EXPOSE 8080
# Liveness from shell built-ins (nginx is up, config is rendered), with busybox's sh from the base.
# The HTTP check on / is the ALB's, Helm's httpGet probe, and e2e.yml's curl.
HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
  CMD ["/bin/sh", "-c", "test -s /run/nginx/nginx.pid && test -s /usr/share/nginx/html/config.js"]
ENTRYPOINT ["/entrypoint.sh"]
