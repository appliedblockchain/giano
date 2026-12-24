// Local CI manifest (openspec: local-ci, pr-pipeline-guardrails design D1).
//
// One entry per GitHub CI job that runs on pull_request, read by scripts/ci-local.mjs. Each
// runnable entry carries the CI job's own `run` steps, in CI order, so a local pass means the same
// commands passed. The setup steps that are GitHub actions (checkout, setup-node, pnpm and Foundry
// installs, registry logins) and `pnpm install` are not repeated: the runner's preflight checks
// that the tools, the logins and an install matching the lockfile are already there.
// scripts/check-ci-local.mjs fails CI when a pull_request job is neither referenced by an entry's
// `ci` nor by a `githubOnly` entry, or when an entry names a job that no longer exists.
//
// An entry:
//   id          the local job's name (logs, stamps, --list)
//   ci          the GitHub jobs it stands for, as "<workflow file>#<job id>"
//   always      selected whatever the branch changes
//   paths       selected when a changed file equals one of these, or is under one ending in "/"
//   needs       checked by the preflight before any job runs:
//                 tools       [{ name, version?, strict?, versionArgs?, hint }]: binaries on PATH.
//                             `version` is CI's pin; a different version fails the preflight when
//                             `strict`, and is only reported otherwise.
//                 docker      a Docker daemon answers
//                 logins      registries `docker login` must have credentials for
//                 ports       TCP ports that must be free
//                 workspaces  pnpm workspaces whose node_modules must match their lockfile
//                 submodules  git submodules must be checked out at their recorded commits
//                 env         [{ name, hint }]: variables the job reads from the developer's shell
//   env         fixed variables for the job
//   run         steps: { name, cmd: [file, ...args], cwd? }, run in order, stopping at the first
//               failure
//   after       steps that run after `run`, pass or fail (tear down what the job started)
//   full        slow (image builds, E2E): selected by the files changed since the last green run
//               on the branch, not since the merge base, unless --full (ci-local.mjs)
//   exclusive   writes build outputs that another job also writes (the contracts' dist/, forge's
//               out/ and cache/): with --jobs N it does not run beside other jobs
//   githubOnly  why the job cannot run locally; such an entry has no `run`
//
// Every step runs with only PATH, HOME, TMPDIR, LANG, TERM, the detected DOCKER_HOST, CI=true, the
// job's `env` and its `needs.env`, plus what the runner provides for CI's own variables:
//   RUNNER_TEMP   an empty directory per job
//   BASE_REF      the base branch (github.base_ref)
//   BASE_SHA      the merge base with origin/<base> (github.event.pull_request.base.sha)
//   HEAD_SHA      HEAD (github.event.pull_request.head.sha)
//   NATIVE_ARCH   amd64 or arm64, the host's architecture (matrix.platform.arch)
// A shell step is `bash -e -c`, as GitHub runs a `run:` step.

// --- Shared pieces -------------------------------------------------------------------------------

/** A shell step, run as GitHub runs a `run:` step (`bash -e {0}`). */
const sh = (name, script, cwd) => ({
	name,
	cmd: ["bash", "--noprofile", "--norc", "-e", "-c", script],
	...(cwd ? { cwd } : {}),
});
/** A step that runs one command without a shell. */
const step = (name, cmd, cwd) => ({ name, cmd, ...(cwd ? { cwd } : {}) });
const pnpmFilter = (pkg, script) =>
	step(`${pkg} ${script}`, [
		"pnpm",
		"--filter",
		`@appliedblockchain/giano-${pkg}`,
		script,
	]);

// The Foundry release CI pins everywhere (the anvil image, e2e/devnet/with-pinned-anvil.mjs).
const FOUNDRY = "1.7.1";
const FOUNDRY_HINT = `foundryup --install v${FOUNDRY}`;
const forge = {
	name: "forge",
	version: FOUNDRY,
	strict: true,
	hint: FOUNDRY_HINT,
};
const anvil = (strict) => ({
	name: "anvil",
	version: FOUNDRY,
	strict,
	hint: FOUNDRY_HINT,
});
const pnpm = {
	name: "pnpm",
	hint: "corepack enable (the version is package.json's packageManager)",
};
const bash = { name: "bash", hint: "install bash" };
const docker = { name: "docker", hint: "install OrbStack (or Docker Desktop)" };
const curl = { name: "curl", hint: "install curl" };

const ROOT_WS = ".";
const EXAMPLE_WS = "services/custom-example";

// Files whose change can change any build, test or check of the root workspace.
const ROOT_INPUTS = [
	"package.json",
	"pnpm-lock.yaml",
	"pnpm-workspace.yaml",
	"tsconfig.base.json",
	"tsdown.base.mts",
	".nvmrc",
];

// Inputs of every image build: the build context's filter and the workflow that builds it.
const IMAGE_INPUTS = [".dockerignore", ".github/workflows/docker.yml"];

// The ports deploy/docker-compose.e2e.yml publishes (with the `portless` profile's port-80
// relay), and the ones Playwright's fixtures listen on (e2e/origins.mjs).
const E2E_PORTS = [
	80, 4337, 8080, 8081, 8083, 8545, 8546, 8547, 8548, 4400, 4401, 4410, 4411,
	8082,
];

const E2E_COMPOSE = [
	"docker",
	"compose",
	"--profile",
	"portless",
	"-f",
	"deploy/docker-compose.e2e.yml",
];

/**
 * The build of one docker.yml `build` leg, for the host's own architecture (openspec slim-local-ci
 * D1). The DHI signature check, the Trivy scan and the findings check run on GitHub only.
 */
function image({ name, dockerfile, paths, secret }) {
	const tag = `giano-local/${name}:ci-local`;
	// Read access to GitHub Packages for giano-example's published connector, as in CI.
	const secretArgs = secret ? "--secret id=github_token,env=GITHUB_TOKEN" : "";
	return {
		id: `docker-${name.replace(/^giano-/, "")}`,
		ci: ["docker.yml#build"],
		full: true,
		paths: [...paths, ...IMAGE_INPUTS],
		needs: {
			tools: [docker, bash],
			docker: true,
			logins: ["dhi.io"],
			...(secret
				? {
						env: [
							{
								name: "GITHUB_TOKEN",
								hint: 'a token with read:packages for the published connector: export GITHUB_TOKEN="$(gh auth token)" (gh auth refresh -s read:packages if it lacks the scope)',
							},
						],
					}
				: {}),
		},
		run: [
			sh(
				"Build the image",
				`docker buildx build --platform "linux/$NATIVE_ARCH" -f ${dockerfile} --provenance=false --sbom=false ${secretArgs} --load -t ${tag} .`,
			),
		],
		after: [
			step("Remove the local image", ["docker", "image", "rm", "-f", tag]),
		],
	};
}

// --- The jobs ------------------------------------------------------------------------------------

/** @type {Array<Record<string, any>>} */
export const JOBS = [
	// ---- ci.yml: lint, builds, unit tests -----------------------------------------------------------------------
	{
		id: "lint",
		ci: ["ci.yml#packages"],
		always: true,
		needs: { tools: [pnpm], workspaces: [ROOT_WS] },
		run: [
			// CI runs `biome ci --error-on-warnings .` on a fresh checkout. Locally, the same check runs
			// on tracked files only, so untracked build output in the developer's tree doesn't fail it.
			step("Lint and format check (Biome)", [
				"node",
				"scripts/biome-tracked.mjs",
				"--error-on-warnings",
			]),
		],
	},
	{
		id: "packages",
		exclusive: true,
		ci: ["ci.yml#packages"],
		paths: [
			...ROOT_INPUTS,
			"packages/",
			"services/",
			"e2e/",
			"tsconfig.json",
			".changeset/",
		],
		needs: {
			// The wallet-core wire-format test runs against anvil; it is skipped without one.
			tools: [pnpm, bash, anvil(false)],
			workspaces: [ROOT_WS],
		},
		run: [
			step("BYO wallet fixture chain list", [
				"node",
				"--test",
				"services/wallet-byo/chains.test.mjs",
			]),
			step("E2E tenant allowlists", [
				"node",
				"--test",
				"e2e/tenant-fixtures.test.mjs",
			]),
			pnpmFilter("contracts", "test:deploy"),
			pnpmFilter("contracts", "build:ts"),
			pnpmFilter("wallet-core", "build"),
			pnpmFilter("wallet-core", "test"),
			pnpmFilter("wallet-transport", "build"),
			pnpmFilter("wallet-transport", "test"),
			pnpmFilter("connector", "build"),
			pnpmFilter("connector", "test"),
			pnpmFilter("tx-describe", "build"),
			pnpmFilter("tx-describe", "test"),
			pnpmFilter("wallet-kit", "build"),
			pnpmFilter("wallet-kit", "test"),
			pnpmFilter("paymaster-sdk", "build"),
			pnpmFilter("paymaster-sdk", "test"),
			pnpmFilter("paymaster-admin", "build"),
			pnpmFilter("paymaster-admin", "test"),
			pnpmFilter("evm-hsm", "build"),
			pnpmFilter("evm-hsm", "test"),
			// CI wraps this in GNU `/usr/bin/time -v`, which macOS does not have.
			step("Typecheck every package and service", ["pnpm", "typecheck"]),
			sh(
				"addresses.ts drift check",
				`pnpm --filter @appliedblockchain/giano-contracts gen:addresses
git diff --exit-code packages/contracts/addresses.ts`,
			),
			sh(
				"Changesets config is valid",
				`node -e "
  const from = { paths: [require.resolve('@changesets/cli/package.json')] };
  const { read } = require(require.resolve('@changesets/config', from));
  const { getPackages } = require(require.resolve('@manypkg/get-packages', from));
  getPackages(process.cwd())
    .then((packages) => read(process.cwd(), packages))
    .then(() => console.log('changesets config ok'))
    .catch((error) => { console.error(error.message); process.exit(1); });
"`,
			),
			sh(
				"A change to a publishable package carries a changeset",
				`if git diff --quiet "origin/$BASE_REF...HEAD" -- packages/ \\
     ':(exclude)packages/*/package.json' ':(exclude)packages/*/CHANGELOG.md'; then
  echo "no publishable source touched — no changeset required"
  exit 0
fi
pnpm changeset status --since="origin/$BASE_REF"`,
			),
		],
	},
	{
		id: "dockerfile-policy",
		ci: ["ci.yml#dockerfile-policy"],
		githubOnly:
			"policy check: GitHub runs it on every push, including drafts; local CI runs only tests, lint, types, builds and E2E (openspec slim-local-ci D1)",
	},
	{
		id: "release-age-policy",
		ci: ["ci.yml#release-age-policy"],
		githubOnly:
			"policy check: GitHub runs it on every push, including drafts; local CI runs only tests, lint, types, builds and E2E (openspec slim-local-ci D1)",
	},
	{
		id: "pinned-versions",
		ci: ["ci.yml#pinned-versions"],
		githubOnly:
			"policy check: GitHub runs it on every push, including drafts; local CI runs only tests, lint, types, builds and E2E (openspec slim-local-ci D1)",
	},
	{
		id: "accepted-findings",
		ci: ["ci.yml#accepted-findings"],
		githubOnly:
			"policy check: GitHub runs it on every push, including drafts; local CI runs only tests, lint, types, builds and E2E (openspec slim-local-ci D1)",
	},
	{
		id: "pr-pipeline",
		ci: ["ci.yml#pr-pipeline"],
		paths: [
			".claude/hooks/",
			"scripts/lib/",
			"scripts/pr-ledger.mjs",
			"scripts/pr-ledger.test.mjs",
		],
		run: [
			step("Ledger unit tests", [
				"node",
				"--test",
				"scripts/pr-ledger.test.mjs",
				"scripts/lib/exec.test.mjs",
			]),
			step("Hook unit tests", [
				"node",
				"--test",
				".claude/hooks/pr-pipeline.test.mjs",
			]),
		],
	},
	{
		id: "ci-local-manifest",
		ci: ["ci.yml#ci-local"],
		// The unit tests only: the check that every pull_request job is mapped runs on GitHub.
		paths: [
			"scripts/ci-local.mjs",
			"scripts/ci-local.jobs.mjs",
			"scripts/ci-local.test.mjs",
			"scripts/check-ci-local.mjs",
			"scripts/check-ci-local.test.mjs",
			"scripts/lib/",
		],
		needs: { workspaces: [ROOT_WS] },
		run: [
			step("Local CI unit tests", [
				"node",
				"--test",
				"scripts/ci-local.test.mjs",
				"scripts/check-ci-local.test.mjs",
			]),
		],
	},
	{
		id: "ci-gate",
		ci: ["ci.yml#ci-passed"],
		githubOnly:
			"policy check: GitHub runs it on every push, including drafts; local CI runs only tests, lint, types, builds and E2E (openspec slim-local-ci D1)",
	},
	{
		id: "dependency-audit",
		ci: ["ci.yml#dependency-audit"],
		githubOnly:
			"security scan: GitHub runs it on every push, including drafts; local CI runs only tests, lint, types, builds and E2E (openspec slim-local-ci D1)",
	},
	{
		id: "secret-scan",
		ci: ["ci.yml#secret-scan"],
		githubOnly:
			"security scan: GitHub runs it on every push, including drafts; local CI runs only tests, lint, types, builds and E2E (openspec slim-local-ci D1)",
	},

	// ---- ci.yml: services and contracts ------------------------------------------------------------------------
	{
		id: "wallet-api",
		ci: ["ci.yml#wallet-api"],
		paths: [
			...ROOT_INPUTS,
			"services/wallet-api/",
			"packages/contracts/",
			"packages/tx-describe/",
			"packages/evm-hsm/",
		],
		// testcontainers starts Postgres through Docker.
		needs: { tools: [pnpm, docker], docker: true, workspaces: [ROOT_WS] },
		run: [
			pnpmFilter("contracts", "build:ts"),
			pnpmFilter("tx-describe", "build"),
			pnpmFilter("evm-hsm", "build"),
			pnpmFilter("wallet-api", "typecheck"),
			pnpmFilter("wallet-api", "test"),
			pnpmFilter("wallet-api", "openapi:check"),
		],
	},
	{
		id: "bundler",
		exclusive: true,
		ci: ["ci.yml#bundler"],
		paths: [
			...ROOT_INPUTS,
			"services/bundler/",
			"packages/contracts/",
			"scripts/migrate-chains-document.mjs",
			"scripts/migrate-chains-document.test.mjs",
		],
		needs: { tools: [pnpm, anvil(false)], workspaces: [ROOT_WS] },
		run: [
			pnpmFilter("contracts", "build:ts"),
			pnpmFilter("bundler", "typecheck"),
			pnpmFilter("bundler", "test"),
			pnpmFilter("contracts", "test:deploy:integration"),
			step("Chain document migration script", [
				"node",
				"--test",
				"scripts/migrate-chains-document.test.mjs",
			]),
		],
	},
	{
		id: "custom-example",
		ci: ["ci.yml#custom-example"],
		paths: ["services/custom-example/"],
		// CI installs it with a GitHub Packages token first; locally the preflight checks that
		// services/custom-example is installed from its own lockfile.
		needs: { tools: [pnpm], workspaces: [EXAMPLE_WS] },
		run: [
			step("Lint", ["pnpm", "lint"], EXAMPLE_WS),
			step("Typecheck", ["pnpm", "typecheck"], EXAMPLE_WS),
			step("Unit tests", ["pnpm", "test"], EXAMPLE_WS),
		],
	},
	{
		id: "spa-parity",
		ci: ["ci.yml#spa-parity"],
		paths: [
			"scripts/spa-parity/",
			"services/wallet-web/docker/",
			"services/paymaster-admin/docker/",
			"services/custom-example/docker/",
		],
		// Each fixture is rendered in a container; the test has no dependency to install.
		needs: { tools: [docker], docker: true },
		run: [
			step("Every fixture renders as recorded", [
				"node",
				"--test",
				"scripts/spa-parity/parity.test.mjs",
			]),
		],
	},
	{
		id: "generated-drift",
		exclusive: true,
		ci: ["ci.yml#generated-drift"],
		paths: [...ROOT_INPUTS, "packages/contracts/"],
		needs: {
			tools: [pnpm, forge],
			workspaces: [ROOT_WS],
			submodules: true,
		},
		run: [
			step(
				"Recompile and regenerate ABIs",
				["pnpm", "gen:abis"],
				"packages/contracts",
			),
			step(
				"The private test token artifact matches its source and UCEF",
				["pnpm", "gen:fixtures", "--check"],
				"packages/contracts",
			),
			step("Verify final v0.9 upstream artifacts", [
				"node",
				"packages/contracts/scripts/generate-entrypoint-artifacts.mjs",
				"--check",
			]),
			step("Fail on drift", [
				"git",
				"diff",
				"--exit-code",
				"packages/contracts/generated.ts",
			]),
		],
	},
	{
		id: "forge",
		exclusive: true,
		ci: ["ci.yml#forge"],
		paths: [...ROOT_INPUTS, "packages/contracts/"],
		needs: { tools: [forge], workspaces: [ROOT_WS], submodules: true },
		run: [step("forge test", ["forge", "test", "-vvv"], "packages/contracts")],
	},
	{
		id: "forge-coverage",
		ci: ["ci.yml#forge-coverage"],
		githubOnly:
			"slow: coverage recompiles every contract without the optimizer. The forge job runs the same tests locally; the thresholds (scripts/check-coverage.mjs) are checked on GitHub, or by hand with `pnpm coverage:check` in packages/contracts",
	},
	{
		id: "solidity-analysis",
		ci: ["ci.yml#solidity-analysis"],
		githubOnly:
			"security scan: GitHub runs it on every push, including drafts; local CI runs only tests, lint, types, builds and E2E (openspec slim-local-ci D1)",
	},

	// ---- determinism.yml (GitHub only) -----------------------------------------------
	{
		id: "determinism",
		ci: ["determinism.yml#canonical"],
		githubOnly:
			"release-integrity check: GitHub runs it on every push that touches its paths; local CI runs only tests, lint, types, builds and E2E (openspec slim-local-ci D1)",
	},
	{
		id: "storage-layout",
		ci: ["determinism.yml#storage-layout"],
		githubOnly:
			"release-integrity check: GitHub runs it on every push that touches its paths; local CI runs only tests, lint, types, builds and E2E (openspec slim-local-ci D1)",
	},

	// ---- terraform-check.yml ----------------------------------------------------------------------
	{
		id: "terraform",
		ci: ["terraform-check.yml#check"],
		githubOnly:
			"infrastructure check: GitHub runs it on every push that touches infra/; local CI runs only tests, lint, types, builds and E2E (openspec slim-local-ci D1)",
	},

	// ---- e2e.yml ----------------------------------------------------------------------------------
	{
		// The three CI legs on one stack: the main suite unsharded, then the reference demo. CI
		// gives each leg a fresh stack on its own runner; the demo makes a new passkey per run,
		// so it does not need a fresh chain.
		id: "e2e",
		ci: ["e2e.yml#playwright"],
		full: true,
		// The stack also builds the bundler image, but a bundler-only change is covered by the
		// bundler job's anvil integration suite and its image build (spec: "Change to one
		// service"); GitHub runs E2E when the PR leaves draft.
		paths: [
			...ROOT_INPUTS,
			"packages/",
			"services/wallet-api/",
			"services/wallet-web/",
			"services/paymaster-admin/",
			"services/silent-data-gateway/",
			"services/custom-example/",
			"services/wallet-byo/",
			"e2e/",
			"deploy/docker-compose.e2e.yml",
			"deploy/docker-compose.devnet.yml",
			".github/workflows/e2e.yml",
			".github/actions/",
		],
		needs: {
			tools: [pnpm, docker, curl, bash],
			docker: true,
			logins: ["dhi.io"],
			ports: E2E_PORTS,
			workspaces: [ROOT_WS, EXAMPLE_WS],
		},
		run: [
			// CI adds deploy/docker-compose.e2e.ci.yml, whose GitHub Actions cache only works on
			// GitHub, and runs the proxy on port 80 under sudo; locally the `portless` profile's
			// relay holds port 80 instead (e2e/README.md).
			step("Start the stack", [
				...E2E_COMPOSE,
				"up",
				"--build",
				"-d",
				"--wait",
				"--wait-timeout",
				"300",
			]),
			sh(
				"Build packages",
				`pnpm --filter @appliedblockchain/giano-contracts build:ts
pnpm --filter @appliedblockchain/giano-wallet-core build
pnpm --filter @appliedblockchain/giano-wallet-transport build
pnpm --filter @appliedblockchain/giano-tx-describe build
pnpm --filter @appliedblockchain/giano-wallet-kit build
pnpm --filter @appliedblockchain/giano-connector build`,
			),
			step(
				"Install Playwright browsers",
				["pnpm", "exec", "playwright", "install", "chromium"],
				"e2e",
			),
			step("Start the portless proxy", ["node", "portless-setup.mjs"], "e2e"),
			sh(
				"Wait for services",
				`wait_for() {
  local label="$1"; shift
  for i in $(seq 1 60); do
    "$@" > /dev/null 2>&1 && return 0
    sleep 2
  done
  echo "timed out waiting for $label"
  "$@" || true
  return 1
}
wait_for 'wallet-web config.json' curl -fsS http://wallet.localhost/config.json
wait_for 'wallet-api /api/healthz' curl -fsS http://wallet.localhost/api/healthz
wait_for 'silent data gateway' curl -fsS -H 'content-type: application/json' \\
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' http://rpc-sd.localhost
wait_for 'tenant stock' curl -fsS -H 'Host: wallet.localhost' http://127.0.0.1:8080/.well-known/webauthn
wait_for 'tenant byo' curl -fsS -H 'Host: wallet-byo.localhost' http://127.0.0.1:8080/.well-known/webauthn
wait_for 'sponsorship ready' bash -c "curl -fsS http://api.localhost/readyz | grep -q '\\"sponsorship\\":\\"ok\\"'"
curl -fsS http://wallet.localhost/config.json
curl -fsS http://api.localhost/readyz`,
			),
			step("Run E2E (main)", ["pnpm", "test", "--reporter=list"], "e2e"),
			step(
				"Run E2E (reference demo)",
				["pnpm", "test:demo", "--reporter=list"],
				"e2e",
			),
		],
		after: [
			step("Stop the portless proxy", ["node", "portless-down.mjs"], "e2e"),
			step("Stop the stack", [...E2E_COMPOSE, "down", "-v"]),
		],
	},
	{
		id: "e2e-result",
		ci: ["e2e.yml#result"],
		githubOnly:
			"a gate that reads the Playwright legs' results on GitHub; the local e2e job runs every leg",
	},

	// ---- docker.yml (build only, native architecture) -----------------------------------------
	{
		id: "docker-setup",
		ci: ["docker.yml#setup"],
		githubOnly:
			"enumerates the image matrix for GitHub; the local docker-* jobs list the images, and the preflight checks the dhi.io login",
	},
	image({
		name: "giano-wallet-api",
		dockerfile: "services/wallet-api/Dockerfile",
		paths: [
			...ROOT_INPUTS,
			"services/wallet-api/",
			"packages/contracts/",
			"packages/tx-describe/",
			"packages/evm-hsm/",
			"packages/connector/package.json",
		],
	}),
	image({
		name: "giano-wallet-web",
		dockerfile: "services/wallet-web/Dockerfile",
		paths: [
			...ROOT_INPUTS,
			"services/wallet-web/",
			"packages/contracts/",
			"packages/wallet-core/",
			"packages/wallet-transport/",
			"packages/wallet-kit/",
			"packages/tx-describe/",
			"deploy/docker/",
		],
	}),
	image({
		name: "giano-paymaster-admin",
		dockerfile: "services/paymaster-admin/Dockerfile",
		paths: [
			...ROOT_INPUTS,
			"services/paymaster-admin/",
			"packages/contracts/",
			"packages/paymaster-sdk/",
			"deploy/docker/",
		],
	}),
	image({
		name: "giano-example",
		dockerfile: "services/custom-example/Dockerfile",
		paths: ["services/custom-example/", "deploy/docker/"],
		secret: true,
	}),
	image({
		name: "giano-wallet-byo",
		dockerfile: "services/wallet-byo/Dockerfile",
		paths: [
			...ROOT_INPUTS,
			"services/wallet-byo/",
			"packages/contracts/",
			"packages/wallet-core/",
			"packages/wallet-transport/",
			"packages/wallet-kit/",
			"packages/tx-describe/",
			"packages/connector/",
		],
	}),
	image({
		name: "giano-bundler",
		dockerfile: "services/bundler/Dockerfile",
		paths: [...ROOT_INPUTS, "services/bundler/", "packages/contracts/"],
	}),
	image({
		name: "giano-devnet",
		dockerfile: "services/devnet/Dockerfile",
		paths: [
			"services/devnet/",
			"e2e/devnet/state.json",
			"e2e/devnet/addresses.json",
		],
	}),
	image({
		name: "giano-contracts-deployer",
		dockerfile: "packages/contracts/Dockerfile.deployer",
		paths: [...ROOT_INPUTS, "packages/contracts/"],
	}),
	{
		id: "docker-other-arch",
		ci: ["docker.yml#build"],
		githubOnly:
			"the build leg of the other architecture (amd64 on Apple silicon): only the host's native architecture is built locally, emulation is too slow",
	},
	{
		id: "docker-merge",
		ci: ["docker.yml#merge"],
		githubOnly:
			"publishes, tags and signs the images; it never runs on a pull request",
	},

	// ---- codeql.yml -------------------------------------------------------------------------------
	{
		id: "codeql",
		ci: ["codeql.yml#analyze"],
		githubOnly:
			"CodeQL runs on GitHub's code scanning, with results in the Security tab",
	},
];

export default JOBS;
