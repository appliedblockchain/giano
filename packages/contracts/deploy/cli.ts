/**
 * giano-deploy — deploys the Giano contracts with CREATE3 through CreateX.
 *
 *   pnpm deploy:cli addresses
 *   pnpm deploy:cli core     --rpc <url> --role-admin <0x…> [--release vN] [paymaster options]
 *                            [--chain <profile> | --chain-config <file> | --network mainnet|testnet]
 *                            [--signed-rpc]   (sign every request with CANONICAL_DEPLOYER_PRIVATE_KEY)
 *                            [--accept-unverified-implementation] [--self-hosted]
 *   pnpm deploy:cli testing  --rpc <url> --holder <0x…> --owner <0x…> [--fund-eth <n>]
 *   pnpm deploy:cli test-token --rpc <url> [--holder <0x…>]      (--holder required to deploy)
 *       The test ERC-20 alone, for the reference dApp: allowed on the served testnets, never on a
 *       mainnet, and only from the class's canonical deployer (R-29 keeps `testing` off both).
 *   pnpm deploy:cli private-test-token --rpc <url> --chain <profile> [--signed-rpc]
 *       The private test token alone (GianoTestPrivateErc20), for the demo on a Silent Data chain:
 *       only where the profile sets `privateTestErc20: true`, never on a production chain, and only
 *       from the class's canonical deployer. Unlike `testing`, no permissive paymaster.
 *   pnpm deploy:cli upgrade  --rpc <url> --contract paymaster|wallet [--release vN] [--execute]
 *                            [--timelock <0x…> [--salt <0x…>] [--safe-json <file>]]
 *   pnpm deploy:cli timelock --rpc <url> --proposer <safe> [--proposer …] [--executor <0x…> …]
 *                            --min-delay <dur> --delay <function>=<dur> … [--release vN]
 *   pnpm deploy:cli handoff  --rpc <url> --timelock <0x…> [--execute] [--safe-json <file>]
 *   --signed-rpc (core, testing, private-test-token, upgrade, p256, timelock, handoff) signs every request after the
 *       chain id read with the key the command sends from: CANONICAL_DEPLOYER_PRIVATE_KEY, and for
 *       `upgrade --execute` also UPGRADER_PRIVATE_KEY for the upgrader's own requests;
 *       ROLE_ADMIN_PRIVATE_KEY for `timelock` and `handoff --execute`. A `handoff` plan only reads,
 *       so it goes unsigned and needs no key. It is for an RPC that replaces `from` on an unsigned
 *       eth_call or eth_estimateGas (Silent Data). A missing key is refused before any request is
 *       sent. `upgrade --execute` checks UPGRADER_PRIVATE_KEY before any request, with or without
 *       the flag.
 *   pnpm deploy:cli p256     --rpc <url>     (optional: a gas optimisation, never a requirement)
 *       The wallet verifies passkeys with FreshCryptoLib built into its own code, so a chain without
 *       the RIP-7212 precompile works without this verifier. It funds the Arachnid signer with 0.1 ETH
 *       and then broadcasts a presigned pre-EIP-155 transaction, which many public RPCs reject. Check
 *       that the RPC accepts one before funding, or the 0.1 ETH is stranded.
 *   pnpm deploy:cli install-createx | install-entrypoint --rpc <url>      (local chains only)
 *
 * Network class: local chains (31337/31338/31339) are `local`. Any other chain takes its class, and any
 * address overrides, from --chain <profile> (deploy/chains/) or --chain-config <file>, else from the
 * committed profile with its chain id, else from --network. A profile always wins: --network may
 * restate its class but never change it. The class picks the canonical deployer whose CREATE3 addresses
 * are expected (deploy/config.ts DEPLOYERS); a class whose deployer is not configured yet is
 * planned but never signed for.
 *
 * Signing: CANONICAL_DEPLOYER_PRIVATE_KEY, or --impersonate on a local chain. The name read before
 * stops every command when it is set (deploy/keys.ts). A key that is not the class's
 * canonical deployer deploys at its own CREATE3 addresses: every such contract is a deviation. On a
 * mainnet `core` always refuses a deviation (an override, another key, a contract recorded
 * elsewhere): this command has no prompt, and nothing skips the typed confirmation, so a deviating
 * mainnet deployment goes through the guided wizard (deploy/guided.ts), which shows the deviations
 * and asks for it. `--self-hosted` is for an operator who deploys their own Giano for the one chain
 * their install serves: CANONICAL_DEPLOYER_PRIVATE_KEY becomes this chain's canonical deployer for the run
 * (deploy/config.ts activateSelfHosted), so its own addresses are expected and no wizard is needed,
 * on a mainnet too. Overrides and contracts recorded elsewhere are still deviations. The run marks the
 * deployment record self-hosted (`selfHosted: true`, the key as `deployer`), and refuses a record
 * another deployer wrote, or one with no deployer that lists contracts away from the key's addresses.
 * Later `core` and `upgrade` runs need no flag: a marked record makes its deployer the chain's
 * canonical deployer (records.ts activateRecordedSelfHosted), so `core` signs only with that key,
 * `upgrade` signs with it, and a verify-only `core` checks its addresses. `timelock` and
 * `handoff` need no flag: they read the contracts from the record. On a non-local chain
 * `--role-admin` must not be a deployer key. Without a key,
 * `core` and `testing` only verify: every contract must already be in place with a release's code,
 * and nothing is sent. An existing paymaster proxy must already be configured as `core` would
 * deploy it (implementation, ROLE_ADMIN, EntryPoint, no deployer holding ROLE_ADMIN); fees that
 * differ from the paymaster flags, else the profile's, are only reported. On an RPC that refuses
 * eth_getStorageAt (Silent Data), the paymaster implementation can only be read from the proxy's
 * Upgraded logs, which the code it delegates to can forge: `core` refuses it unless
 * --accept-unverified-implementation, and then warns. The release is --release,
 * else the profile's, else the latest; a verify-only run accepts existing code of any release. A deployment record that states another network
 * class than the one resolved here is refused: a chain's class never changes. The canonical deployer keys are development-team keys kept in 1Password
 * (docs/key-ceremony.md): load one into this shell's environment only, never into a file or a
 * client's configuration.
 * `upgrade --execute` sends the paymaster's upgradeToAndCall from UPGRADER_PRIVATE_KEY;
 * without --execute it prints the calldata for whoever holds UPGRADER_ROLE. With --timelock it
 * prints the timelock proposal instead (schedule / execute / cancel calldata, and with --safe-json
 * a Safe Transaction Builder file for the proposer Safe).
 *
 * Timelock (G9): `timelock` deploys a GianoTimelock with one delay per timelocked paymaster
 * function (timelock.ts lists them; durations like 7d or 12h). It signs with
 * ROLE_ADMIN_PRIVATE_KEY, or --impersonate --role-admin <0x…> on a local chain. `handoff` gives the
 * timelock every timelocked role and takes them from every other holder, renouncing the sender's
 * ROLE_ADMIN last. Without --execute it prints the calls (with --safe-json it also writes them as
 * a Safe batch, for a ROLE_ADMIN that is itself a Safe); with --execute it sends them from
 * ROLE_ADMIN_PRIVATE_KEY. Only the timelock can undo the hand-off.
 *
 * Test fixtures: `testing` deploys PrivateERC20 and PermissivePaymaster, never on a production chain
 * (R-29). It also deploys the private test token GianoTestPrivateErc20 (`giano.test.private-erc20`)
 * where the chain's profile sets `privateTestErc20: true`, which only a chain whose RPC enforces
 * private reads should do, and on every local chain. The token comes from its committed artifact
 * (fixtures/, deploy/fixtures.ts), not from the release. On a remote chain that the platform serves,
 * use `private-test-token` instead: it deploys that token alone.
 *
 * Every run records what it found and deployed in deployments/<chainId>.json (or --record-dir).
 * Commit that file for any chain other than 31337/31338/31339.
 */

import { parseArgs } from "node:util";
import { ENTRY_POINT_ADDRESS } from "../entrypoint";
import * as addresses from "./commands/addresses";
import { type Cli, createCli } from "./commands/context";
import * as core from "./commands/core";
import * as handoff from "./commands/handoff";
import * as local from "./commands/local";
import * as p256 from "./commands/p256";
import * as privateTestToken from "./commands/private-test-token";
import * as testToken from "./commands/test-token";
import * as testing from "./commands/testing";
import * as timelock from "./commands/timelock";
import * as upgrade from "./commands/upgrade";
import { redactRpcUrls } from "./config";
import { type KeyRole, refuseFormerKeyName } from "./keys";
import { selfHostedProblem } from "./preflight";
import { formerProfileSelectionProblem } from "./profiles";

const { positionals, values } = parseArgs({
	allowPositionals: true,
	options: {
		rpc: { type: "string" },
		release: { type: "string" },
		impersonate: { type: "boolean", default: false },
		/**
		 * Sign every RPC request with the command's key (rpcSigner), for an RPC that replaces `from`
		 * on an unsigned eth_call or eth_estimateGas (Silent Data). Without it the CreateX simulation
		 * runs from a random address, and role-gated estimates fail.
		 */
		"signed-rpc": { type: "boolean", default: false },
		"record-dir": { type: "string" },
		// network class: a committed profile, or the class alone
		chain: { type: "string" },
		/** A profile file outside deploy/chains/ (the operator workflows pass the one they selected). */
		"chain-config": { type: "string" },
		network: { type: "string" },
		// The former spellings of other tools, declared so they are refused by name (main).
		config: { type: "string" },
		profile: { type: "string" },
		// core
		"role-admin": { type: "string" },
		"entry-point": { type: "string", default: ENTRY_POINT_ADDRESS },
		// The paymaster parameters: these flags, else the chain profile's, else PAYMASTER_DEFAULTS.
		"default-fee-wei": { type: "string" },
		"post-op-gas-allowance": { type: "string" },
		"penalty-bps": { type: "string" },
		/** Accept a paymaster implementation read from Upgraded logs (header; deploy/plan.ts). */
		"accept-unverified-implementation": { type: "boolean", default: false },
		/** The signing key is this chain's own deployer: a single-chain, self-hosted install (deploy/config.ts activateSelfHosted). */
		"self-hosted": { type: "boolean", default: false },
		// testing
		holder: { type: "string" },
		owner: { type: "string" },
		"fund-eth": { type: "string", default: "0" },
		// upgrade
		contract: { type: "string" },
		execute: { type: "boolean", default: false },
		// timelock / handoff
		timelock: { type: "string" },
		salt: { type: "string" },
		"safe-json": { type: "string" },
		/** handoff: the timelock's deployment block, when its record has no deployment transaction (never later than a recorded one). */
		"from-block": { type: "string" },
		proposer: { type: "string", multiple: true },
		executor: { type: "string", multiple: true },
		"min-delay": { type: "string" },
		delay: { type: "string", multiple: true },
	},
});

export type CliValues = typeof values;

const [command] = positionals;

/** Each command, by the name it is called with. The modules are under deploy/commands/. */
const COMMANDS = new Map<string, (cli: Cli) => Promise<void>>([
	["addresses", addresses.run],
	["install-createx", local.run],
	["install-entrypoint", local.run],
	["p256", p256.run],
	["core", core.run],
	["testing", testing.run],
	["test-token", testToken.run],
	["private-test-token", privateTestToken.run],
	["upgrade", upgrade.run],
	["timelock", timelock.run],
	["handoff", handoff.run],
]);

/** The keys each command signs with; every other command signs as the canonical deployer. */
const COMMAND_KEYS: Record<string, KeyRole[]> = {
	timelock: ["roleAdmin"],
	handoff: ["roleAdmin"],
	upgrade: ["canonicalDeployer", "upgrader"],
};

async function main(): Promise<void> {
	// Before anything else, a request included: the name these commands read before must not be
	// ignored, or `core` and `testing` would run verify-only for an operator who still sets it.
	refuseFormerKeyName(
		command ? `deploy:cli ${command}` : "deploy:cli",
		COMMAND_KEYS[command] ?? ["canonicalDeployer"],
	);
	const formerSelection = formerProfileSelectionProblem(values);
	if (formerSelection) throw new Error(formerSelection);
	// Every command parses every option: refuse the flag here, or a command that never reaches
	// deployerContext would ignore it without a word.
	if (values["self-hosted"] && command !== "core")
		throw new Error(
			selfHostedProblem({ command, local: false }) ??
				"--self-hosted is for `core` only",
		);
	const run = COMMANDS.get(command);
	if (!run) {
		console.error(
			"usage: giano-deploy addresses | core | testing | test-token | private-test-token | upgrade | timelock | handoff | p256 | install-createx | install-entrypoint  (see deploy/cli.ts)",
		);
		process.exit(2);
	}
	await run(createCli(values, command));
}

main().catch((error: unknown) => {
	const message = error instanceof Error ? error.message : String(error);
	// viem quotes the request URL in its errors ("URL: …"), and a provider key can sit in it.
	console.error(redactRpcUrls(message, [values.rpc]));
	process.exit(1);
});
