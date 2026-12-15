## MODIFIED Requirements

### Requirement: The final stage contains only the runtime
The final stage of each image SHALL consist only of `COPY`, `ENV`, `EXPOSE`, `WORKDIR`, `LABEL`, `VOLUME`,
`HEALTHCHECK`, `STOPSIGNAL` and `ENTRYPOINT`/`CMD` instructions. It SHALL contain no `RUN` instruction. It SHALL contain
only the application's compiled output, its runtime dependencies and the static assets it serves.

Compilers, native-build toolchains (`python3`, `make`, `g++`), package managers (`npm`, `pnpm`, `corepack`, `apk`,
`apt`) and network utilities (`curl`, `wget`) SHALL NOT be present in the final stage. A shell and other utilities
SHALL NOT be present either, except under the SPA image allowance below, where the base itself ships them. The start command SHALL invoke the runtime
binary directly (`node …` or `nginx …`) and never go through a package manager. Application code that runs in the
final stage SHALL NOT use shell-mode `child_process` APIs (`exec`, `execSync`, or `spawn` with `shell: true`).

#### Scenario: No shell in the Node images
- **WHEN** `docker run --entrypoint sh <image>` is attempted against wallet-api, wallet-byo or bundler
- **THEN** it fails because no shell exists in the image

#### Scenario: RUN in the final stage rejected
- **WHEN** the final stage of a Dockerfile in the image list contains a `RUN` instruction
- **THEN** the policy check fails CI

### Requirement: SPA images add only the minimal start-up tools
The final stage of `giano-wallet-web`, `giano-paymaster-admin` and `giano-example` SHALL build on the DHI nginx Alpine
runtime. That runtime ships busybox, which provides `/bin/sh` and other utilities, network clients (`wget`, `nc`)
included; these images MAY carry what their base ships, and this deviation from the requirement above SHALL be recorded
in `docs/abip-compliance.md`. On top of the base, the final stage MAY add exactly `envsubst` and `jq`, together with the
shared libraries they need that the runtime lacks, copied from the `-dev` variant of the same DHI nginx image. These
images SHALL add no other binary: no shell, no stream editor, no network client and no package manager beyond what the
base ships. The start-up scripts of these images SHALL use only `sh`, `envsubst`, `jq` and shell built-ins, and SHALL
work with a `PATH` that holds nothing else.

#### Scenario: Only the allowed tools are added
- **WHEN** an SPA image's final filesystem is compared with its DHI nginx base
- **THEN** the only added executables are `envsubst` and `jq`, and `apk` is absent

#### Scenario: Start-up does not depend on base utilities
- **WHEN** an SPA start-up script runs with `PATH` restricted to `sh`, `envsubst` and `jq`
- **THEN** it renders the same configuration as with the full image

### Requirement: Shell-free healthchecks for the Node images
Healthchecks declared in the Node images, and in the repository's compose files for those images, SHALL use the exec
form, SHALL invoke `node` directly, and SHALL NOT depend on a shell, `curl` or `wget`. They SHALL probe the same
endpoint they probe today: `/healthz` for wallet-api, `/` for wallet-byo, and `eth_supportedEntryPoints` for the
bundler. The SPA images SHALL declare a liveness check built from shell built-ins only, and SHALL NOT use the
`wget` or `nc` their base ships for it: the nginx PID file and the rendered configuration file both exist. Their HTTP-level checks remain with
the ALB, Helm `httpGet` probes and `e2e.yml`.

#### Scenario: Compose waits on health
- **WHEN** `docker compose -f deploy/docker-compose.e2e.yml up --build --wait` runs
- **THEN** every service built from this repository reaches `healthy`
