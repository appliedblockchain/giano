/** Upgrade the baked local paymaster through UUPS, preserving its proxy and funded tenants.
 * Run on a fresh pinned anvil via `pnpm devnet:upgrade:paymaster:all` (or `devnet:upgrade:paymaster`
 * for chain 31337 alone, `:b` for chain 31338, `:sd` for chain 31339). Each chain has its own state
 * file, so all three must be upgraded, or a chain keeps the old paymaster while addresses.json names
 * the new implementation.
 * This script loads and writes local fixture state only; it refuses non-Anvil nodes.
 *
 * The new implementation is the working tree's (`--release dev`), deployed by the deploy CLI under
 * a content-addressed upgrade label and installed with upgradeToAndCall from anvil account 0, which
 * holds UPGRADER_ROLE in the baked state.
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";

const RPC = process.env.RPC_URL ?? "http://127.0.0.1:18545";
const CHAIN_ID = Number(process.env.CHAIN_ID ?? 31337);
const STATE_FILE = CHAIN_ID === 31337 ? "state.json" : `state-${CHAIN_ID}.json`;
/** Anvil's account 0. Never used anywhere real. */
const ANVIL_KEY =
	"0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

let id = 0;
async function rpc(method, params = []) {
	const response = await fetch(RPC, {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
	});
	const body = await response.json();
	if (body.error) throw new Error(`${method}: ${body.error.message}`);
	return body.result;
}

// The Anvil release the devnet state is generated with (e2e/devnet/generate-state.mjs).
const PINNED_ANVIL_VERSION = "1.7.1";
const version = await rpc("web3_clientVersion");
if (!version.includes("anvil") || !version.includes(PINNED_ANVIL_VERSION))
	throw new Error(`requires the pinned local Anvil ${PINNED_ANVIL_VERSION}`);
// A copy of LOCAL_CHAIN_IDS (packages/contracts/chains.ts): this script does not depend on that package.
if (![31337, 31338, 31339].includes(CHAIN_ID))
	throw new Error(`CHAIN_ID ${CHAIN_ID} is not a local devnet chain`);
if (Number(BigInt(await rpc("eth_chainId"))) !== CHAIN_ID)
	throw new Error(
		`requires devnet chain ${CHAIN_ID} (ANVIL_CHAIN_ID=${CHAIN_ID} for with-pinned-anvil.mjs)`,
	);

const statePath = new URL(`./${STATE_FILE}`, import.meta.url);
const addressesPath = new URL("./addresses.json", import.meta.url);
const addresses = JSON.parse(readFileSync(addressesPath, "utf8"));
// Anvil accepts its compressed dump format. Compress before hex encoding so the
// growing fixture stays below the JSON-RPC request-size limit.
await rpc("anvil_loadState", [
	`0x${gzipSync(readFileSync(statePath)).toString("hex")}`,
]);

const recordDir = mkdtempSync(join(tmpdir(), "giano-devnet-upgrade-"));
try {
	execFileSync(
		"pnpm",
		[
			"--filter",
			"@appliedblockchain/giano-contracts",
			"deploy:cli",
			"upgrade",
			"--rpc",
			RPC,
			"--impersonate",
			"--contract",
			"paymaster",
			"--release",
			"dev",
			"--execute",
			"--record-dir",
			recordDir,
		],
		{
			stdio: "inherit",
			env: { ...process.env, UPGRADER_PRIVATE_KEY: ANVIL_KEY },
		},
	);
	const record = JSON.parse(
		readFileSync(join(recordDir, `${CHAIN_ID}.json`), "utf8"),
	);
	const implementation = record.contracts.paymasterImplementation.address;
	// The upgrade label is content-addressed (CREATE3), so every chain lands the same implementation
	// address. addresses.json is shared; refuse to let the chains drift apart.
	if (
		CHAIN_ID !== 31337 &&
		implementation.toLowerCase() !==
			addresses.sponsorshipPaymasterImplementation.toLowerCase()
	)
		throw new Error(
			`chain ${CHAIN_ID} upgraded to ${implementation}, but addresses.json names ${addresses.sponsorshipPaymasterImplementation} — upgrade chain 31337 first (pnpm devnet:upgrade:paymaster:all)`,
		);
	addresses.sponsorshipPaymasterImplementation = implementation;
} finally {
	rmSync(recordDir, { recursive: true, force: true });
}

const dumped = await rpc("anvil_dumpState");
let bytes = Buffer.from(dumped.slice(2), "hex");
if (bytes[0] === 0x1f && bytes[1] === 0x8b) bytes = gunzipSync(bytes);
writeFileSync(statePath, JSON.stringify(JSON.parse(bytes.toString("utf8"))));
if (CHAIN_ID === 31337)
	writeFileSync(addressesPath, `${JSON.stringify(addresses, null, 2)}\n`);
console.log(
	`Upgraded chain ${CHAIN_ID} paymaster ${addresses.sponsorshipPaymaster} to ${addresses.sponsorshipPaymasterImplementation} (${STATE_FILE})`,
);
