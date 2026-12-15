/**
 * Deploys the first-generation Giano contracts and the reference app's example contracts on a local
 * chain, from contracts.json, through the deterministic-deployment proxy. Dependency-free (Node's
 * fetch only), so the e2e stack can run it in a plain node container.
 *
 *   RPC_URL=http://127.0.0.1:8545 node e2e/devnet/legacy/deploy.mjs
 *
 * Idempotent: a contract that already has code at its address is skipped. It fails if a contract
 * does not land at its committed address. Sends from an unlocked anvil account, so it is for local
 * anvil chains only.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const RPC_URL = process.env.RPC_URL ?? "http://127.0.0.1:8545";
/** anvil account 6, the example's operator; unlocked on every anvil. */
const FROM =
	process.env.DEPLOY_FROM ?? "0x976EA74026E726554dB657fA54763abd0C3a0aa9";
/** The deterministic-deployment proxy's runtime code, installed if the chain lacks it. */
const PROXY_RUNTIME =
	"0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";

const { deploymentProxy, order, contracts } = JSON.parse(
	readFileSync(join(here, "contracts.json"), "utf8"),
);

let id = 0;
async function rpc(method, params = []) {
	const response = await fetch(RPC_URL, {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
	});
	const body = await response.json();
	if (body.error)
		throw new Error(
			`${method}: ${body.error.message ?? JSON.stringify(body.error)}`,
		);
	return body.result;
}
const hasCode = async (address) => {
	const code = await rpc("eth_getCode", [address, "latest"]);
	return code && code !== "0x";
};
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

for (let attempt = 0; ; attempt++) {
	try {
		await rpc("eth_chainId");
		break;
	} catch (error) {
		if (attempt > 120) throw error;
		await sleep(500);
	}
}

if (!(await hasCode(deploymentProxy))) {
	await rpc("anvil_setCode", [deploymentProxy, PROXY_RUNTIME]);
	console.log(
		`installed the deterministic-deployment proxy at ${deploymentProxy}`,
	);
}

let deployed = 0;
for (const name of order) {
	const { address, salt, initCode } = contracts[name];
	if (await hasCode(address)) {
		console.log(`= ${name.padEnd(28)} ${address} (already deployed)`);
		continue;
	}
	const hash = await rpc("eth_sendTransaction", [
		{
			from: FROM,
			to: deploymentProxy,
			data: `${salt}${initCode.slice(2)}`,
			gas: "0xe4e1c0", // 15M: EntryPoint v0.7 is the largest
		},
	]);
	let receipt = null;
	for (let i = 0; i < 200 && !receipt; i++) {
		receipt = await rpc("eth_getTransactionReceipt", [hash]);
		if (!receipt) await sleep(100);
	}
	if (receipt?.status !== "0x1")
		throw new Error(`${name}: deployment transaction ${hash} failed`);
	if (!(await hasCode(address)))
		throw new Error(
			`${name}: no code at ${address} after deploying; contracts.json is stale, run build.mjs`,
		);
	console.log(`+ ${name.padEnd(28)} ${address}`);
	deployed += 1;
}
console.log(
	`legacy contracts ready (${deployed} deployed, ${order.length - deployed} already there)`,
);
