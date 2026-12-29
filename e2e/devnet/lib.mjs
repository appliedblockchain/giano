/**
 * What the devnet scripts share: the state file naming and the JSON-RPC call of the
 * state scripts (generate-state.mjs, upgrade-paymaster.mjs), and the wallet-api address, chain list
 * and tenant admin keys of the provisioners (provision-sponsorship.mjs, provision-tx-mappings.mjs).
 *
 * No dependency, not even on the workspace: the provisioners run in a plain node container with
 * only this directory mounted (`../e2e/devnet:/provision` in the compose stacks).
 */

// ── the state scripts ────────────────────────────────────────────────────────

/**
 * The anvil version `deploy/docker-compose.devnet.yml` and `services/devnet/Dockerfile` run, and the
 * one the state scripts require. Keep the three in step: a state written with any other version
 * may not load there. scripts/check-stale-pins.mjs reads the pin from this line.
 */
export const PINNED_ANVIL_VERSION = "1.7.1";

/** The state file of a devnet chain: `state.json` for 31337 (chain A), `state-<id>.json` otherwise. */
export function stateFileFor(chainId) {
	return chainId === 31337 ? "state.json" : `state-${chainId}.json`;
}

/** A JSON-RPC caller for one node: `rpc(method, params)` returns the result or throws the error. */
export function createRpc(url) {
	let rpcId = 0;
	return async function rpc(method, params = []) {
		const response = await fetch(url, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params }),
		});
		const body = await response.json();
		if (body.error) throw new Error(`${method}: ${body.error.message}`);
		return body.result;
	};
}

// ── the provisioners ─────────────────────────────────────────────────────────

// Compose sets WALLET_API_URL to the container address; the default is for host-side runs,
// where the wallet-api answers to the name portless publishes (see e2e/origins.mjs).
export const apiUrl = (
	process.env.WALLET_API_URL ?? "http://api.localhost"
).replace(/\/$/, "");

/**
 * Every chain the stack sponsors on, provisioned identically (MC-117) so a sponsored
 * transaction can be exercised on any of them without per-test setup. Sponsorship rules and
 * transaction-display mappings are per (tenant, chain) and never inherited (MC-67), so each chain
 * gets its own explicit PUT — which is also exactly what enabling a chain looks like for a real
 * tenant.
 */
export const CHAIN_IDS = (process.env.SPONSOR_CHAIN_IDS ?? "31337,31338,31339")
	.split(",")
	.map((id) => Number(id.trim()));

/** Admin keys as the init service creates them (TENANT_FIXTURES in deploy/docker-compose.e2e.yml). */
export const TENANT_ADMIN_KEYS = {
	stock: process.env.STOCK_ADMIN_KEY ?? "e2e-admin-key-stock",
	byo: process.env.BYO_ADMIN_KEY ?? "e2e-admin-key-byo00",
};
