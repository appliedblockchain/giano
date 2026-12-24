#!/usr/bin/env node
// Entry point of the giano-contracts-deployer image (Dockerfile.deployer). No shell: the image's
// runtime has none (ABIP-2), so the CLI runs as a child `node` process with an argument array.
//
//   RPC_URL, CHAIN_ID          the chain (CHAIN_ID is checked against what the endpoint reports)
//   CANONICAL_DEPLOYER_PRIVATE_KEY
//                              optional. Unset, the run only verifies: every Giano contract must
//                              already be on the chain with a release's code, and nothing is sent.
//                              The name read before stops the run when it is set: the CLI
//                              refuses it (deploy/keys.ts).
//                              The canonical deployer keys are Applied Blockchain development-team
//                              keys kept in 1Password (docs/key-ceremony.md): never put one in a
//                              client's secret. Adopting a new chain is Applied Blockchain's operation.
//   DEPLOYER_IMPERSONATE=true  local chains (31337/31338/31339) only: impersonate the canonical deployer
//                              instead of signing; the CLI refuses it on any other chain
//   CHAIN_PROFILE_JSON         the chain's profile (deploy/chains/<profile>.json, verbatim): its network
//                              class, address overrides and paymaster parameters. The image ships no
//                              profiles, so a chain with overrides needs this or DEPLOYMENT_RECORD_JSON.
//   DEPLOYMENT_RECORD_JSON     the chain's committed record (deployments/<chainId>.json, verbatim). It
//                              seeds OUT_DIR when OUT_DIR has no record yet, so a chain recorded at
//                              non-deterministic addresses is verified where it is, not at the
//                              class's deterministic addresses.
//   NETWORK                    mainnet or testnet: the chain's network class, which picks the
//                              canonical deployer whose addresses are expected. Required for any
//                              chain but a local one (31337/31338/31339) unless CHAIN_PROFILE_JSON is set;
//                              with it, it must agree with the profile.
//   ROLE_ADMIN                 the paymaster's sole ROLE_ADMIN; a TimelockController in production
//   ACCEPT_UNVERIFIED_IMPLEMENTATION=true
//                              on an RPC that refuses eth_getStorageAt (Silent Data), accept the
//                              paymaster implementation read from the proxy's Upgraded logs, with a
//                              warning (`core --accept-unverified-implementation`). Without it, `core`
//                              refuses that implementation, because it is not verified.
//   SELF_HOSTED=true           CANONICAL_DEPLOYER_PRIVATE_KEY is this chain's own deployer, for a self-hosted
//                              install that serves only this chain (`core --self-hosted`). Its own
//                              CREATE3 addresses are then the expected ones, on a testnet or a mainnet,
//                              without the guided wizard. Overrides and contracts recorded elsewhere
//                              are still refused on a mainnet. Never with a Giano canonical deployer.
//                              The run marks the record self-hosted, so every later command (provision,
//                              sponsorship, upgrade, doctor, core reruns) takes the key as the chain's
//                              deployer with no flag. Rerun once to mark a record an earlier release wrote.
//   RELEASE                    optional; the latest release by default
//   DEPLOY_TESTING=true        also deploy PrivateERC20 + PermissivePaymaster (never on 8453/84532/11155111),
//                              and the private test token (fixtures/private-test-erc20.json) on a
//                              local chain, or when CHAIN_PROFILE_JSON sets "privateTestErc20": true.
//                              The registry JSON lists the private test token only where it is deployed.
//   PAYMASTER_FUND_ETH         the test paymaster's initial EntryPoint deposit (default 0)
//   OUT_DIR                    where the record and the registry JSON go (default /out)

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const CLI = resolve(
	dirname(fileURLToPath(import.meta.url)),
	"..",
	"dist-deployer",
	"cli.mjs",
);

const env = process.env;
function required(name, why = "") {
	if (!env[name]) {
		console.error(`${name} is required${why}`);
		process.exit(1);
	}
	return env[name];
}

const rpcUrl = required("RPC_URL");
const chainId = Number(required("CHAIN_ID"));
const impersonate = env.DEPLOYER_IMPERSONATE === "true";
const roleAdmin = required("ROLE_ADMIN", " (the paymaster ROLE_ADMIN)");
const outDir = env.OUT_DIR || "/out";
const common = [
	"--rpc",
	rpcUrl,
	"--record-dir",
	outDir,
	...(env.RELEASE ? ["--release", env.RELEASE] : []),
];
if (impersonate) common.push("--impersonate");
if (env.NETWORK) common.push("--network", env.NETWORK);

function parseJson(name) {
	try {
		return JSON.parse(env[name]);
	} catch {
		// Never echo the value: it is operator input.
		console.error(`${name} is not valid JSON`);
		process.exit(1);
	}
}

// The image ships no profiles, so this is the CLI's only profile.
const profile = env.CHAIN_PROFILE_JSON ? parseJson("CHAIN_PROFILE_JSON") : null;
if (profile) {
	if (profile.chainId !== chainId) {
		console.error(
			`CHAIN_PROFILE_JSON is chain ${profile.chainId}, not CHAIN_ID=${chainId}`,
		);
		process.exit(1);
	}
	const file = `${outDir}/chain-profile.${chainId}.json`;
	writeFileSync(file, JSON.stringify(profile, null, 2));
	common.push("--chain-config", file);
}

// A record already in OUT_DIR is this volume's own (a re-run picks up where it left off); otherwise the
// committed record tells the CLI where the chain's contracts are.
const recordFile = `${outDir}/${chainId}.json`;
if (env.DEPLOYMENT_RECORD_JSON && !existsSync(recordFile)) {
	const seed = parseJson("DEPLOYMENT_RECORD_JSON");
	if (seed.chainId !== chainId) {
		console.error(
			`DEPLOYMENT_RECORD_JSON is chain ${seed.chainId}, not CHAIN_ID=${chainId}`,
		);
		process.exit(1);
	}
	writeFileSync(recordFile, JSON.stringify(seed, null, 2));
}

function cli(args) {
	const { status, error } = spawnSync(process.execPath, [CLI, ...args], {
		stdio: "inherit",
	});
	if (error) throw error;
	if (status !== 0) process.exit(status ?? 1);
}

// The release defaults to the latest; RELEASE pins one. The record lands in OUT_DIR, so a re-run
// against the same volume picks up where it left off.
cli([
	"core",
	"--role-admin",
	roleAdmin,
	...(env.ACCEPT_UNVERIFIED_IMPLEMENTATION === "true"
		? ["--accept-unverified-implementation"]
		: []),
	...(env.SELF_HOSTED === "true" ? ["--self-hosted"] : []),
	...common,
]);

const testing = env.DEPLOY_TESTING === "true";
// The rule `testing` selects the private test token by (privateTestErc20Wanted in deploy/deploy.ts):
// a local chain (LOCAL_CHAIN_IDS in chains.ts), or a profile that opts in. Otherwise `testing`
// neither deploys nor checks it. This file cannot import either, so deploy/deployer-entrypoint.test.ts
// keeps this copy in step.
const privateTestErc20 =
	testing &&
	([31337, 31338, 31339].includes(chainId) ||
		profile?.privateTestErc20 === true);
if (testing) {
	cli([
		"testing",
		"--holder",
		roleAdmin,
		"--owner",
		roleAdmin,
		"--fund-eth",
		env.PAYMASTER_FUND_ETH || "0",
		...common,
	]);
}

// The registry entry for this chain in the shared schema (GianoDeployment in addresses.ts).
const record = JSON.parse(readFileSync(recordFile, "utf8"));
if (record.chainId !== chainId) {
	throw new Error(
		`the endpoint is chain ${record.chainId}, not CHAIN_ID=${chainId}`,
	);
}
const c = record.contracts;
const entry = {
	chainId,
	entryPoint: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
	factory: c.factory.address,
	implementation: c.walletImplementation.address,
	sponsorshipPaymaster: c.paymasterProxy.address,
	sponsorshipPaymasterImplementation: c.paymasterImplementation.address,
	...(c.testPaymaster ? { testPaymaster: c.testPaymaster.address } : {}),
	...(c.testErc20 ? { testErc20: c.testErc20.address } : {}),
	...(privateTestErc20 && c.privateTestErc20
		? { privateTestErc20: c.privateTestErc20.address }
		: {}),
};
const path = `${outDir}/giano-addresses.${chainId}.json`;
writeFileSync(path, JSON.stringify(entry, null, 2));
console.log(`wrote ${path}`);
