/**
 * One command to give a local anvil chain everything Giano expects of a public chain, then the
 * Giano contracts and the test fixtures at the local class's deterministic addresses:
 *
 *   CreateX, EntryPoint v0.9, the P-256 verifier, the wallet factory + implementation, the paymaster
 *   (proxy initialised with ROLE_ADMIN on anvil account 0), PrivateERC20 and PermissivePaymaster,
 *   and the private test token GianoTestPrivateErc20 from its committed artifact (fixtures/).
 *
 * The fixed local deployer (DEPLOYERS.local, deploy/config.ts) is impersonated, so no key is
 * involved, and the addresses never move when a real mainnet or testnet deployer is set. Writes deployments/<chainId>.json
 * (gitignored for local chains). Provisioning the paymaster (roles, stake, tenants) is separate:
 * `pnpm provision:paymaster`, or e2e/devnet/generate-state.mjs, which does all of it.
 *
 *   RPC_URL=http://127.0.0.1:8545 pnpm local:deploy        (RPC_URL defaults to that)
 *   PAYMASTER_FUND_ETH=500                                  (the test paymaster's deposit)
 */
import { parseEther } from "viem";
import {
	DEPLOYERS,
	LOCAL_CHAIN_IDS,
	PAYMASTER_DEFAULTS,
} from "../deploy/config";
import {
	type DeployContext,
	deployCore,
	deployTesting,
	privateTestErc20Wanted,
} from "../deploy/deploy";
import { bootLocalChain } from "../deploy/local";
import { deployP256Verifier } from "../deploy/p256";
import { readRecord, writeRecord } from "../deploy/records";
import { latestRelease, loadRelease } from "../deploy/release";
import { openChain, testClientFor, walletFor } from "../deploy/session";
import { ENTRY_POINT_ADDRESS } from "../entrypoint";

/** Anvil's first default account. Never used anywhere real. */
const ANVIL_ACCOUNT_0 = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

const log = (line: string) => console.log(line);

async function main(): Promise<void> {
	const url = process.env.RPC_URL ?? "http://127.0.0.1:8545";
	const session = await openChain(url, { name: (id) => `local-${id}` });
	const { chainId, publicClient } = session;
	if (!session.local)
		throw new Error(
			`chain ${chainId} is not a local chain (${LOCAL_CHAIN_IDS.join(", ")})`,
		);
	const testClient = testClientFor(session);
	const release = loadRelease(process.env.RELEASE || latestRelease());
	log(
		`Local deployment on chain ${chainId} (${url}), release ${release.version}, deployer ${DEPLOYERS.local} (impersonated)`,
	);

	// The EntryPoint is sent by the impersonated deployer, so anvil account 0 (the operator) keeps a
	// clean nonce.
	await bootLocalChain(publicClient, testClient, DEPLOYERS.local, log);
	const walletClient = walletFor(session, DEPLOYERS.local);
	const ctx: DeployContext = {
		publicClient,
		walletClient,
		deployer: DEPLOYERS.local,
		network: "local",
		record: readRecord(chainId, DEPLOYERS.local),
		log,
	};
	await deployP256Verifier(publicClient, walletClient, log);
	await deployCore(ctx, release, {
		entryPoint: ENTRY_POINT_ADDRESS,
		roleAdmin: ANVIL_ACCOUNT_0,
		...PAYMASTER_DEFAULTS,
	});
	await deployTesting(ctx, release, {
		holder: ANVIL_ACCOUNT_0,
		owner: ANVIL_ACCOUNT_0,
		entryPoint: ENTRY_POINT_ADDRESS,
		fundWei: parseEther(process.env.PAYMASTER_FUND_ETH ?? "500"),
		privateTestErc20: privateTestErc20Wanted({ local: true }),
	});
	log(`recorded in ${writeRecord(ctx.record)}`);
}

main().catch((error: unknown) => {
	console.error(error instanceof Error ? error.message : error);
	process.exit(1);
});
