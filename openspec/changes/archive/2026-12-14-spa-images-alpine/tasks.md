## 1. Images

- [x] 1.1 Move the tools and final stages of `services/wallet-web`, `services/paymaster-admin` and `services/custom-example` to `dhi.io/nginx:1.30-alpine3.23-dev` and `dhi.io/nginx:1.30-alpine3.23`, pinned by digest; install `jq` and `gettext-envsubst` with `apk`.
- [x] 1.2 `deploy/docker/stage-spa-tools.sh`: stage `envsubst` and `jq` with the libraries the musl runtime lacks; drop `dash`.
- [x] 1.3 `scripts/spa-parity/Dockerfile.hardened`: stand in for the Alpine runtime (busybox's sh, `envsubst`, `jq`).

## 2. Contract and record

- [x] 2.1 `container-images` delta: the SPA images may carry what their Alpine base ships; only `envsubst` and `jq` are added; liveness stays on shell built-ins.
- [x] 2.2 `docs/abip-compliance.md`: the image table, the SPA tools section and the recorded deviation.

## 3. Verification

- [x] 3.1 `node scripts/check-dockerfiles.mjs` and its tests; lint.
- [x] 3.2 Build the three images; check user 65532, the staged files, the rendered configuration and the healthcheck.
- [x] 3.3 Docker Scout: no high or critical finding in the three images.
- [x] 3.4 e2e against the rebuilt wallet-web and paymaster-admin (console, platform console, member invites, wallet management).
