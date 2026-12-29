/**
 * giano-doctor — verify a chain's Giano deployment and inspect passkey wallets.
 *
 * Usage (run from the repo root):
 *   pnpm --filter @appliedblockchain/giano-contracts doctor -- chain \
 *     --rpc <url> (--chain <name> | --chain-config <file> | --chain-id <id>) [--factory 0x..] \
 *     [--sponsorship-paymaster 0x..] [--require-paymaster] [--tenants <uuid,uuid>] \
 *     [--role-admin 0x..] [--signers 0x..,0x..] [--executor 0x..] \
 *     [--timelock 0x.. [--timelock-delays minDelay=2d,upgradeToAndCall=7d,..]
 *     [--timelock-proposers 0x..,0x..]] [--require-timelock] [--wallet-api <url>]
 *
 *   pnpm --filter @appliedblockchain/giano-contracts doctor -- wallet \
 *     --rpc <url> (--chain <name> | --chain-config <file> | --chain-id <id>) [--factory 0x..] \
 *     (--pubkey <x>,<y> | --address 0x..) [--nonce 0]
 *
 * The chain: --chain <name> selects a profile under deploy/chains/, --chain-config <file> one
 * elsewhere, as in every contract tool. The chain id then comes from the profile, and an RPC that
 * answers another id stops the run. A chain without a profile (a local chain, the test chain) is
 * named with --chain-id. The former --profile, --config and GIANO_PROFILE are refused.
 *
 * The sponsorship paymaster is always reported on: its checks (stake, deposit, tenant roster,
 * accounting invariant, role topology) need an address, and when none resolves the report says so
 * rather than falling silent. `--require-paymaster` makes that absence critical, which is what an
 * environment that is meant to sponsor should gate on. The tenant roster is read from the
 * paymaster, so `--tenants` is only needed for a deployment that predates it.
 *
 * Flags fall back to env: RPC_URL, CHAIN_ID (without a profile), FACTORY_ADDRESS, ENTRYPOINT_ADDRESS,
 * BUNDLER_EXECUTOR_ADDRESS,
 * SPONSORSHIP_PAYMASTER_ADDRESS, PAYMASTER_TENANT_IDS, PAYMASTER_ROLE_ADMIN, SPONSORSHIP_SIGNERS,
 * GIANO_REQUIRE_PAYMASTER, PAYMASTER_TIMELOCK, PAYMASTER_TIMELOCK_DELAYS, PAYMASTER_TIMELOCK_PROPOSERS,
 * GIANO_REQUIRE_TIMELOCK, GIANO_DOCTOR_WALLET_API_URL.
 *
 * Drift (B5): with wallet-api's URL (--wallet-api or GIANO_DOCTOR_WALLET_API_URL, https) and a platform admin
 * session token in GIANO_PLATFORM_SESSION (environment only, never a flag, so it stays out of shell
 * history), every tenant whose registry, ledger and paymaster disagree fails the run, read from the
 * comparison wallet-api itself makes (GET /v1/platform/drift). A tenant another deployment
 * registered on a shared paymaster warns, as does a result too old to be current or tenants not
 * compared. Without them, drift is not checked.
 *
 * Timelock (G9 R4, B2): with --timelock, every timelocked role (timelock.ts) must be held by that
 * GianoTimelock alone and each timelocked function must wait at least its --timelock-delays value.
 * `pnpm contracts:doctor --chain <profile>` passes the profile and its timelock, delays and proposers
 * (deploy/operations.ts), so a published policy is asserted without flags. A timelocked role on a
 * key fails the run when a timelock is required (--require-timelock, or a mainnet chain), and warns
 * otherwise. The verdicts are the ones the SDK's `assessHealth` reaches, from the same functions.
 * For registry chains the addresses default from the contracts registry.
 *
 * Addresses are per chain: nothing is compared with a fixed address. Code is checked against the
 * release fingerprints (releaseOf), the immutables they mask against the chain's own addresses
 * (the factory clones the registered implementation, the paymaster proxy points at paymaster
 * release code), and each address is reported as deterministic or not for the configured class
 * deployers. With a profile (--chain or --chain-config; contracts:doctor passes it) the chain's
 * class is known, and on a mainnet a non-deterministic address the deployment record does not list
 * as a confirmed deviation fails the run.
 *
 * Exits non-zero if any CRITICAL check fails, so it doubles as a CI / pre-flight gate.
 *
 * Reads the chain through viem, as the deploy tooling does, with no build step; what it prints is
 * kept as it always was (scripts/format.ts). The chain prerequisites come from deploy/preflight.ts,
 * the check the deploy tooling runs before signing.
 */
import { flaggedRpcUrls, redactRpcUrls } from "../deploy/config";
import { refuseFormerKeyName } from "../deploy/keys";
import { doctorChain } from "./doctor/chain";
import { failed, rpcInUse } from "./doctor/report";
import { parseArgs } from "./doctor/resolve";
import { doctorWallet } from "./doctor/wallet";
import { errorLine } from "./format";

async function main() {
	// Strip standalone `--` separators (pnpm forwards them through the run-script passthrough).
	const argv = process.argv.slice(2).filter((token) => token !== "--");
	const { cmd, flags } = parseArgs(argv);
	// The doctor reads no key, but it stops like every contract tool when the former key name is
	// set, so an operator learns of the rename at the first command they run (deploy/keys.ts).
	if (cmd === "chain" || cmd === "wallet")
		refuseFormerKeyName("the doctor", []);
	if (cmd === "chain") {
		await doctorChain(flags);
	} else if (cmd === "wallet") {
		await doctorWallet(flags);
	} else {
		console.error(
			[
				"giano-doctor — verify a Giano deployment or inspect a wallet.",
				"",
				"Usage:",
				"  doctor chain  --rpc <url> (--chain <name> | --chain-config <file> | --chain-id <id>)",
				"                [--factory 0x..] [--sponsorship-paymaster 0x..]",
				"                [--require-paymaster] [--tenants <uuid,uuid>] [--role-admin 0x..]",
				"                [--signers 0x..,0x..] [--executor 0x..] [--timelock 0x..]",
				"                [--timelock-delays minDelay=2d,upgradeToAndCall=7d,..] [--timelock-proposers 0x..]",
				"                [--require-timelock]",
				"  doctor wallet --rpc <url> (--chain <name> | --chain-config <file> | --chain-id <id>)",
				"                [--factory 0x..] (--pubkey <x>,<y> | --address 0x..) [--nonce 0]",
				"",
				"  --chain selects a profile under deploy/chains/, --chain-config a profile file; the chain id",
				"  comes from it. --chain-id names a chain without a profile (a local chain, the test chain).",
			].join("\n"),
		);
		process.exit(2);
	}
	console.log("");
	if (failed()) {
		console.error("doctor: one or more critical checks FAILED");
		process.exit(1);
	}
	console.log("doctor: all critical checks passed");
}

void main().catch((error) => {
	// The last line of defence: any RPC URL this run could have used, whatever threw.
	console.error(
		`doctor: ${redactRpcUrls(errorLine(error), [rpcInUse(), process.env.RPC_URL, ...flaggedRpcUrls(process.argv)])}`,
	);
	process.exit(1);
});
