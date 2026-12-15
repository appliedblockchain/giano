## Why

The DHI nginx Debian 13 runtime that the three SPA images use (`giano-wallet-web`, `giano-paymaster-admin`, `giano-example`) ships OpenSSL 3.5.9, and the image gate fails on two HIGH CVEs in it: CVE-2026-107494 and CVE-2026-124709, fixed in 3.5.10. DHI has not shipped a fixed Debian 13 build: the newest digest still has 3.5.9, and Docker Scout reports both as not fixed. Every image build fails on `main` and on every PR.

The DHI nginx Alpine 3.23 runtime has no high or critical finding. It ships busybox, though: a shell (`ash`), `wget`, `nc`, `grep`, `sed` and some 300 other applets. The `container-images` capability forbids network clients and any shell or utility beyond `sh`, `envsubst` and `jq` in these images, and a final stage cannot remove what its base ships. Every DHI nginx Alpine tag available to the project (3.22, 3.23, 3.24) ships busybox; the FIPS variants are not available to it. The project's tech lead approved relaxing the requirement for these three images: an attacker who can run commands inside the container is not stopped by the absence of `wget`.

## What Changes

- The three SPA images build on `dhi.io/nginx:1.30-alpine3.23` (runtime) and its `-dev` variant (tools stage), pinned by digest, instead of `1.30-debian13`.
- The tools stage installs `jq` and `gettext-envsubst` with `apk`. `deploy/docker/stage-spa-tools.sh` stages `envsubst` and `jq` with the libraries they link that the runtime lacks (`libjq`, `libonig`, `libintl`). It no longer stages `dash`: the runtime's busybox provides `/bin/sh`.
- **BREAKING** for the ABIP-2 contract: the SPA images' final stage contains the busybox applets their base ships, network clients included. This is recorded as a deviation in `docs/abip-compliance.md`.
- The start-up scripts still use only `sh`, `envsubst`, `jq` and shell built-ins. The parity runner (`scripts/spa-parity`) stands in for the Alpine runtime.
- The Node images are unchanged: no shell, no network client.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `container-images`: the SPA images may carry the utilities their DHI nginx Alpine base ships (busybox, network clients included); the repository adds only `envsubst` and `jq`; their liveness check no longer relies on the absence of an HTTP client.

## Impact

- `services/wallet-web/Dockerfile`, `services/paymaster-admin/Dockerfile`, `services/custom-example/Dockerfile`
- `deploy/docker/stage-spa-tools.sh`, `scripts/spa-parity/Dockerfile.hardened` and its runner comment
- `docs/abip-compliance.md`
- The time-limited exceptions for the two CVEs (AF-050 to AF-061, proposed separately) become unnecessary for these images.
