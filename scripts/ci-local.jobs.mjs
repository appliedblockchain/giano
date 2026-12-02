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
//   tier        "quick" (before every push) or "full" (before the PR leaves draft)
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
const cast = {
	name: "cast",
	version: FOUNDRY,
	strict: false,
	hint: FOUNDRY_HINT,
};
const pnpm = {
	name: "pnpm",
	hint: "corepack enable (the version is package.json's packageManager)",
};
const bash = { name: "bash", hint: "install bash" };
const gitleaks = {
	name: "gitleaks",
	version: "8.30.1",
	versionArgs: ["version"],
	strict: false,
	hint: "download the v8.30.1 release binary of gitleaks/gitleaks from GitHub (check its sha256 against the release checksums file) and put it on PATH; brew install gitleaks also works, at its own version",
};
const trivy = {
	name: "trivy",
	version: "0.76.1",
	strict: false,
	hint: "download the v0.76.1 release binary of aquasecurity/trivy from GitHub and put it on PATH (docker.yml pins its sha256 values); brew install trivy also works, at its own version",
};
const cosign = {
	name: "cosign",
	version: "3.1.3",
	versionArgs: ["version"],
	strict: false,
	hint: "download the v3.1.3 release binary of sigstore/cosign from GitHub and put it on PATH; brew install cosign also works, at its own version",
};
const slither = {
	name: "slither",
	version: "0.11.6",
	strict: true,
	hint: 'python3.12 -m venv "$HOME/.venvs/slither" && "$HOME/.venvs/slither/bin/pip" install --require-hashes -r packages/contracts/requirements-ci.txt, then add "$HOME/.venvs/slither/bin" to PATH',
};
const terraform = {
	name: "terraform",
	version: "1.11.4",
	strict: false,
	hint: "install Terraform 1.11.4 (tfenv install 1.11.4)",
};
const docker = { name: "docker", hint: "install OrbStack (or Docker Desktop)" };
const curl = { name: "curl", hint: "install curl" };
const jq = { name: "jq", hint: "install jq" };

const ROOT_WS = ".";
const EXAMPLE_WS = "services/custom-example";

// Files whose change can change any build, test or check of the root workspace.
const ROOT_INPUTS = [
	"package.json",
	"pnpm-lock.yaml",
	"pnpm-workspace.yaml",
	"tsconfig.base.json",
	".nvmrc",
];

// Inputs of every image build: the build context's filter, the scan and the signature check.
const IMAGE_INPUTS = [
	".dockerignore",
	".github/workflows/docker.yml",
	"scripts/verify-dhi-bases.mjs",
	"scripts/check-accepted-findings.mjs",
	"security/accepted-findings.json",
];

// The contracts paths determinism.yml runs on (its `pull_request.paths`, as prefixes).
const DETERMINISM_PATHS = [
	"packages/contracts/src/",
	"packages/contracts/foundry.toml",
	"packages/contracts/remappings.txt",
	"packages/contracts/package.json",
	"packages/contracts/releases/",
	"packages/contracts/deploy/",
	"packages/contracts/vendor/",
	"packages/contracts/fixtures/",
	"packages/contracts/scripts/check-determinism.ts",
	"packages/contracts/scripts/release.ts",
	"packages/contracts/scripts/generate-releases.ts",
	"packages/contracts/release-fingerprints.ts",
	"packages/contracts/release-code.ts",
	".github/workflows/determinism.yml",
];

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
 * One docker.yml `build` leg, for the host's own architecture: verify the DHI bases, build the
 * image, scan it with Trivy and check the findings against the register. CI builds to a tar with
 * build-push-action; locally the image is loaded and saved to the same tar, which works with any
 * buildx driver.
 */
function image({ name, dockerfile, paths, secret }) {
	const tag = `giano-local/${name}:ci-local`;
	// Read access to GitHub Packages for giano-example's published connector, as in CI.
	const secretArgs = secret ? "--secret id=github_token,env=GITHUB_TOKEN" : "";
	return {
		id: `docker-${name.replace(/^giano-/, "")}`,
		ci: ["docker.yml#build"],
		tier: "full",
		paths: [...paths, ...IMAGE_INPUTS],
		needs: {
			tools: [docker, cosign, trivy, bash],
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
		env: { IMAGE: name },
		run: [
			step("Verify the DHI base signatures", [
				"node",
				"scripts/verify-dhi-bases.mjs",
				dockerfile,
			]),
			sh(
				"Build the image for the scan",
				`docker buildx build --platform "linux/$NATIVE_ARCH" -f ${dockerfile} --provenance=false --sbom=false ${secretArgs} --load -t ${tag} .
docker save -o "$RUNNER_TEMP/image.tar" ${tag}`,
			),
			sh(
				"Scan the image (Trivy)",
				`mkdir -p "$RUNNER_TEMP/trivy-run" && cd "$RUNNER_TEMP/trivy-run"
if env | grep -q '^TRIVY_'; then
  echo "::error::a TRIVY_ environment variable is set; it would change the scan"
  exit 1
fi
trivy image --input "$RUNNER_TEMP/image.tar" \\
  --config "" --ignorefile "" \\
  --scanners vuln --pkg-types os,library \\
  --db-repository mirror.gcr.io/aquasec/trivy-db:2,public.ecr.aws/aquasecurity/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2 \\
  --java-db-repository mirror.gcr.io/aquasec/trivy-java-db:1,public.ecr.aws/aquasecurity/trivy-java-db:1,ghcr.io/aquasecurity/trivy-java-db:1 \\
  --cache-dir "$RUNNER_TEMP/trivy-cache" --skip-version-check --no-progress \\
  --format json --output "$RUNNER_TEMP/trivy-$IMAGE-$NATIVE_ARCH.json"`,
			),
			sh(
				"Vulnerabilities are fixed or accepted",
				`node scripts/check-accepted-findings.mjs --tool trivy --image "$IMAGE" \\
  --report "$RUNNER_TEMP/trivy-$IMAGE-$NATIVE_ARCH.json"`,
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
	// ---- ci.yml: quick tier -----------------------------------------------------------------------
	{
		id: "lint",
		ci: ["ci.yml#packages"],
		tier: "quick",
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
		ci: ["ci.yml#packages"],
		tier: "quick",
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
				"e2e/wallet-byo/chains.test.mjs",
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
			pnpmFilter("tx-describe", "build"),
			pnpmFilter("tx-describe", "test"),
			pnpmFilter("wallet-kit", "build"),
			pnpmFilter("wallet-kit", "test"),
			pnpmFilter("paymaster-sdk", "build"),
			pnpmFilter("paymaster-sdk", "test"),
			pnpmFilter("paymaster-admin", "build"),
			pnpmFilter("paymaster-admin", "test"),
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
		tier: "quick",
		always: true,
		run: [
			step("Policy check unit tests", [
				"node",
				"--test",
				"scripts/check-dockerfiles.test.mjs",
			]),
			step("Check every published Dockerfile", [
				"node",
				"scripts/check-dockerfiles.mjs",
			]),
		],
	},
	{
		id: "release-age-policy",
		ci: ["ci.yml#release-age-policy"],
		tier: "quick",
		always: true,
		needs: { workspaces: [ROOT_WS] },
		run: [
			step("Policy check unit tests", [
				"node",
				"--test",
				"scripts/check-release-age.test.mjs",
			]),
			step("Check both workspaces, every workflow and Dockerfile", [
				"node",
				"scripts/check-release-age.mjs",
				"--registry",
			]),
		],
	},
	{
		id: "pinned-versions",
		ci: ["ci.yml#pinned-versions"],
		tier: "quick",
		always: true,
		run: [
			step("Pin check unit tests", [
				"node",
				"--test",
				"scripts/check-pinned-versions.test.mjs",
			]),
			step("Stale-pins report unit tests", [
				"node",
				"--test",
				"scripts/check-stale-pins.test.mjs",
			]),
			step("Check every manifest and override", [
				"node",
				"scripts/check-pinned-versions.mjs",
			]),
		],
	},
	{
		id: "accepted-findings",
		ci: ["ci.yml#accepted-findings"],
		tier: "quick",
		always: true,
		run: [
			step("Register check unit tests", [
				"node",
				"--test",
				"scripts/check-accepted-findings.test.mjs",
			]),
			step("Check the register, the tool configs and the contract sources", [
				"node",
				"scripts/check-accepted-findings.mjs",
			]),
		],
	},
	{
		id: "pr-pipeline",
		ci: ["ci.yml#pr-pipeline"],
		tier: "quick",
		always: true,
		run: [
			step("Ledger unit tests", [
				"node",
				"--test",
				"scripts/pr-ledger.test.mjs",
			]),
			step("Hook unit tests", [
				"node",
				"--test",
				".claude/hooks/pr-pipeline.test.mjs",
			]),
			step("Scope and test-integrity guard unit tests", [
				"node",
				"--test",
				"scripts/pr-guards.test.mjs",
			]),
			step("Door classifier unit tests", [
				"node",
				"--test",
				"scripts/pr-door.test.mjs",
			]),
		],
	},
	{
		id: "ci-local-manifest",
		ci: ["ci.yml#ci-local"],
		tier: "quick",
		always: true,
		needs: { workspaces: [ROOT_WS] },
		run: [
			step("Local CI unit tests", [
				"node",
				"--test",
				"scripts/ci-local.test.mjs",
				"scripts/check-ci-local.test.mjs",
			]),
			step("Every pull_request job is mapped or GitHub-only", [
				"node",
				"scripts/check-ci-local.mjs",
			]),
		],
	},
	{
		id: "ci-gate",
		// The gate's own checks. Its last step, which reads the other jobs' results, is GitHub's.
		ci: ["ci.yml#ci-passed"],
		tier: "quick",
		always: true,
		needs: { workspaces: [ROOT_WS] },
		run: [
			step("CI gate check unit tests", [
				"node",
				"--test",
				"scripts/check-ci-gate.test.mjs",
			]),
			step("Every other job in ci.yml is in needs", [
				"node",
				"scripts/check-ci-gate.mjs",
			]),
		],
	},
	{
		id: "dependency-audit",
		ci: ["ci.yml#dependency-audit"],
		tier: "quick",
		always: true,
		needs: { tools: [pnpm, bash] },
		run: [
			sh(
				"Audit the root workspace",
				`mkdir -p "$RUNNER_TEMP/reports"
pnpm audit --json --registry https://registry.npmjs.org/ --config.https-proxy= --config.proxy= --ignore-pnpmfile > "$RUNNER_TEMP/reports/audit-root.json" || true`,
			),
			sh(
				"Audit services/custom-example",
				`pnpm audit --json --registry https://registry.npmjs.org/ --config.https-proxy= --config.proxy= --ignore-pnpmfile > "$RUNNER_TEMP/reports/audit-custom-example.json" || true`,
				EXAMPLE_WS,
			),
			sh(
				"Root workspace advisories are fixed or accepted",
				`node scripts/check-accepted-findings.mjs --tool pnpm-audit --workspace . --report "$RUNNER_TEMP/reports/audit-root.json"`,
			),
			sh(
				"services/custom-example advisories are fixed or accepted",
				`node scripts/check-accepted-findings.mjs --tool pnpm-audit --workspace services/custom-example --report "$RUNNER_TEMP/reports/audit-custom-example.json"`,
			),
		],
	},
	{
		id: "secret-scan",
		ci: ["ci.yml#secret-scan"],
		tier: "quick",
		always: true,
		needs: { tools: [gitleaks, bash] },
		run: [
			sh(
				"Scan the commits of this pull request",
				`set -o pipefail
mkdir -p "$RUNNER_TEMP/reports"
git rev-list --count "$BASE_SHA..$HEAD_SHA" > /dev/null
LOG_OPTS="--text --no-textconv --diff-merges=remerge $BASE_SHA..$HEAD_SHA"
# shellcheck disable=SC2086
adding=$(git log $LOG_OPTS --format='commit %H' --numstat |
  awk '$1 == "commit" { c = $2; next } $1 ~ /^[0-9]+$/ && $1 > 0 && !(c in seen) { seen[c] = 1; n++ } END { print n + 0 }')
if ! gitleaks git . --config .gitleaks.toml --log-opts="$LOG_OPTS" \\
    --redact --ignore-gitleaks-allow --no-banner --no-color \\
    --report-format json --report-path "$RUNNER_TEMP/reports/gitleaks.json" \\
    --exit-code 0 2> "$RUNNER_TEMP/gitleaks.log"; then
  cat "$RUNNER_TEMP/gitleaks.log"
  exit 1
fi
cat "$RUNNER_TEMP/gitleaks.log"
scanned=$(grep -oE '[0-9]+ commits scanned' "$RUNNER_TEMP/gitleaks.log" | cut -d' ' -f1 || true)
if grep -qE '^[^ ]+ (ERR|FTL) ' "$RUNNER_TEMP/gitleaks.log"; then
  echo "::error::gitleaks logged an error, so it may not have scanned every commit"
  exit 1
fi
if [ -z "$scanned" ] || [ "$scanned" -lt "$adding" ]; then
  echo "::error::gitleaks scanned \${scanned:-no} commits, but $adding commits of the pull request add lines"
  exit 1
fi`,
			),
			sh(
				"Secrets are fixed or accepted",
				`node scripts/check-accepted-findings.mjs --tool gitleaks --report "$RUNNER_TEMP/reports/gitleaks.json"`,
			),
		],
	},

	// ---- ci.yml: full tier ------------------------------------------------------------------------
	{
		id: "wallet-api",
		ci: ["ci.yml#wallet-api"],
		tier: "full",
		paths: [
			...ROOT_INPUTS,
			"services/wallet-api/",
			"packages/contracts/",
			"packages/tx-describe/",
		],
		// testcontainers starts Postgres through Docker.
		needs: { tools: [pnpm, docker], docker: true, workspaces: [ROOT_WS] },
		run: [
			pnpmFilter("contracts", "build:ts"),
			pnpmFilter("tx-describe", "build"),
			pnpmFilter("wallet-api", "typecheck"),
			pnpmFilter("wallet-api", "test"),
			pnpmFilter("wallet-api", "openapi:check"),
		],
	},
	{
		id: "bundler",
		ci: ["ci.yml#bundler"],
		tier: "full",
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
		tier: "full",
		paths: ["services/custom-example/"],
		// CI installs it with a GitHub Packages token first; locally the preflight checks that
		// services/custom-example is installed from its own lockfile.
		needs: { tools: [pnpm], workspaces: [EXAMPLE_WS] },
		run: [step("Unit tests", ["pnpm", "test"], EXAMPLE_WS)],
	},
	{
		id: "generated-drift",
		ci: ["ci.yml#generated-drift"],
		tier: "full",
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
		ci: ["ci.yml#forge"],
		tier: "full",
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
		tier: "full",
		paths: [
			"packages/contracts/src/",
			"packages/contracts/foundry.toml",
			"packages/contracts/remappings.txt",
			"packages/contracts/slither.config.json",
			"packages/contracts/requirements-ci.txt",
			"security/accepted-findings.json",
		],
		needs: {
			tools: [forge, slither, bash],
			workspaces: [ROOT_WS],
			submodules: true,
		},
		run: [
			sh(
				"Slither",
				`mkdir -p "$RUNNER_TEMP/reports"
rm -f "$RUNNER_TEMP/reports/slither.json" "$RUNNER_TEMP/reports/slither.sarif"
slither . --config-file slither.config.json --json "$RUNNER_TEMP/reports/slither.json" --sarif "$RUNNER_TEMP/reports/slither.sarif" || true`,
				"packages/contracts",
			),
			sh(
				"Slither High findings are fixed or accepted",
				`node scripts/check-accepted-findings.mjs --tool slither --report "$RUNNER_TEMP/reports/slither.json"`,
			),
		],
	},

	// ---- determinism.yml (full tier, its own paths) -----------------------------------------------
	{
		id: "determinism",
		ci: ["determinism.yml#canonical"],
		tier: "full",
		paths: DETERMINISM_PATHS,
		needs: {
			tools: [pnpm, forge, anvil(true), cast, bash],
			workspaces: [ROOT_WS],
			submodules: true,
			ports: [8545],
		},
		run: [
			pnpmFilter("contracts", "test:deploy:integration"),
			step(
				"Unreleased contract changes (informational)",
				["pnpm", "release:status"],
				"packages/contracts",
			),
			step(
				"Every release reproduces from its standard-JSON input with plain solc",
				["pnpm", "release:verify"],
				"packages/contracts",
			),
			step(
				"Release compilation reports every immutable",
				["pnpm", "test:releases"],
				"packages/contracts",
			),
			sh(
				"release-fingerprints.ts matches the releases",
				`pnpm gen:releases
git diff --exit-code release-fingerprints.ts`,
				"packages/contracts",
			),
			step(
				"Every configured class deployer lands on its CREATE3 addresses",
				["pnpm", "check:determinism"],
				"packages/contracts",
			),
			// The background anvil is in the step's process group, which the runner kills when the
			// step ends.
			sh(
				"The deploy CLI deploys every core contract and fixture, then re-runs as a no-op",
				`anvil --host 127.0.0.1 --chain-id 31337 > "$RUNNER_TEMP/anvil.log" 2>&1 &
for i in $(seq 1 50); do cast chain-id --rpc-url http://127.0.0.1:8545 >/dev/null 2>&1 && break; sleep 0.2; done
pnpm local:deploy
pnpm local:deploy | tee "$RUNNER_TEMP/second-run.log"
if grep -E '^\\s+\\+ ' "$RUNNER_TEMP/second-run.log"; then
  echo "the second run deployed something; the deploy CLI is not idempotent"
  exit 1
fi
node --input-type=module -e "
  import fs from 'node:fs';
  const devnet = JSON.parse(fs.readFileSync('../../e2e/devnet/addresses.json', 'utf8'));
  const { contracts } = JSON.parse(fs.readFileSync('deployments/31337.json', 'utf8'));
  const pairs = [['factory', 'factory'], ['walletImplementation', 'implementation'], ['paymasterProxy', 'sponsorshipPaymaster'], ['paymasterImplementation', 'sponsorshipPaymasterImplementation'], ['testErc20', 'testErc20'], ['testPaymaster', 'testPaymaster']];
  for (const [key, field] of pairs) {
    const c = contracts[key];
    if (c.address.toLowerCase() !== devnet[field].toLowerCase()) { console.error('DETERMINISM FAILURE:', key, c.address, 'is not the devnet', field, devnet[field]); process.exit(1); }
    if (!c.deterministic || !c.fingerprint) { console.error('DETERMINISM FAILURE:', key, 'is not recorded as deterministic release code'); process.exit(1); }
    console.log('OK', key, c.address, c.release, c.fingerprint);
  }
  const fixture = contracts.privateTestErc20;
  const artifact = JSON.parse(fs.readFileSync('fixtures/private-test-erc20.json', 'utf8'));
  if (!fixture?.deterministic || fixture.release !== 'fixture' || fixture.fingerprint !== artifact.fingerprint) { console.error('DETERMINISM FAILURE: privateTestErc20 is not recorded as the deterministic fixture artifact', fixture); process.exit(1); }
  console.log('OK privateTestErc20', fixture.address, fixture.release, fixture.fingerprint);
"`,
				"packages/contracts",
			),
		],
	},
	{
		id: "storage-layout",
		ci: ["determinism.yml#storage-layout"],
		tier: "full",
		paths: DETERMINISM_PATHS,
		needs: { tools: [pnpm, forge], workspaces: [ROOT_WS], submodules: true },
		run: [
			step(
				"Storage layout matches the committed snapshot",
				["pnpm", "storage:check"],
				"packages/contracts",
			),
		],
	},

	// ---- terraform-check.yml ----------------------------------------------------------------------
	{
		id: "terraform",
		ci: ["terraform-check.yml#check"],
		tier: "full",
		paths: ["infra/", ".github/workflows/terraform-check.yml"],
		needs: { tools: [terraform, jq, bash] },
		run: [
			step(
				"terraform init",
				["terraform", "init", "-backend=false", "-input=false"],
				"infra/iac",
			),
			step(
				"terraform fmt",
				["terraform", "fmt", "-check", "-recursive", "-diff"],
				"infra/iac",
			),
			step("terraform validate", ["terraform", "validate"], "infra/iac"),
			sh(
				"Validate infra/versions.json",
				`jq -e 'has("dev") and has("stg") and has("prd")' infra/versions.json > /dev/null
tag=$(jq -er '.dev' infra/versions.json)
[[ "$tag" =~ ^[0-9a-f]{40}$ ]] || {
  echo "::error::infra/versions.json .dev must be a 40-character commit SHA, got '$tag'"
  exit 1
}`,
			),
		],
	},

	// ---- e2e.yml ----------------------------------------------------------------------------------
	{
		// The three CI legs on one stack: the main suite unsharded, then the reference demo. CI
		// gives each leg a fresh stack on its own runner; the demo makes a new passkey per run,
		// so it does not need a fresh chain.
		id: "e2e",
		ci: ["e2e.yml#playwright"],
		tier: "full",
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
			"e2e/",
			"deploy/docker-compose.e2e.yml",
			".github/workflows/e2e.yml",
		],
		needs: {
			tools: [pnpm, docker, cosign, curl, bash],
			docker: true,
			logins: ["dhi.io"],
			ports: E2E_PORTS,
			workspaces: [ROOT_WS, EXAMPLE_WS],
		},
		run: [
			step("Verify the DHI base signatures", [
				"node",
				"scripts/verify-dhi-bases.mjs",
				"services/wallet-api/Dockerfile",
				"services/wallet-web/Dockerfile",
				"services/paymaster-admin/Dockerfile",
				"services/bundler/Dockerfile",
				"services/silent-data-gateway/Dockerfile",
			]),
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

	// ---- docker.yml (full tier, native architecture only) -----------------------------------------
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
		dockerfile: "e2e/wallet-byo/Dockerfile",
		paths: [
			...ROOT_INPUTS,
			"e2e/wallet-byo/",
			"e2e/package.json",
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
