/**
 * Installs the demo tenants' sponsorship rules through the real admin API.
 *
 * Deliberately *not* baked into the devnet state and deliberately *not* part of the tenant fixtures.
 *
 * Settings and rules are a tenant's own to edit, so they go in the way a tenant would put them in,
 * with the tenant's own admin key: a `PUT` to `/v1/admin/sponsorship` that carries the version read
 * as `If-Match`, then one `POST /v1/admin/sponsorship/rules` per contract. A rerun converges: a
 * contract that already has a rule keeps it, with its functions brought to "all". That means there is no dev-only seeding
 * mechanism that would then have to be disabled in production — "a tenant with no configuration
 * gets no sponsorship" stays true for real tenants because it is true here too. It also means a
 * restart cannot revert a tenant's edit.
 *
 * The settings are deliberately generous — a rule for each demo contract, a high cost cap, a
 * large balance — so that fixtures which merely need a sponsored transaction never trip a rule
 * they were not written to exercise. The sponsorship suite narrows the settings per scenario through
 * the same endpoint.
 *
 * Fails loudly: a stack that cannot sponsor must fail to come up rather than come up broken.
 *
 * Usage:  WALLET_API_URL=http://api.localhost node e2e/devnet/provision-sponsorship.mjs
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { apiUrl, CHAIN_IDS, TENANT_ADMIN_KEYS } from "./lib.mjs";

const dir = path.dirname(fileURLToPath(import.meta.url));

/**
 * Stacks other than the e2e devnet supply their tenants and demo ERC-20 through the environment
 * instead of `addresses.json`, which is a devnet artefact. `SPONSOR_TENANTS` is a JSON array of
 * `{ slug, adminKey }`; the Sepolia demo (deploy/contracts/provision-sponsorship.sh) passes it.
 *
 * `SPONSOR_ERC20` is optional alongside it: a production chain (R-29) carries no demo ERC-20. There
 * the tenant's own contracts come from `SPONSOR_ALLOWLIST` (comma-separated addresses), because the
 * wallet-api sponsors nothing, wallet management included, for a tenant with no rule.
 *
 * The point of the override is that this stays the *single* implementation of "install a tenant's
 * rules through the real admin API". A per-stack copy would drift, and the drift would show up as
 * a stack that comes up fine and silently refuses every sponsorship.
 */
const tenantsOverride = process.env.SPONSOR_TENANTS
	? JSON.parse(process.env.SPONSOR_TENANTS)
	: undefined;
const addresses = tenantsOverride
	? {
			tenants: tenantsOverride,
			testErc20: process.env.SPONSOR_ERC20 || undefined,
		}
	: JSON.parse(fs.readFileSync(path.join(dir, "addresses.json"), "utf8"));

/**
 * The contracts to sponsor, one rule each: the demo ERC-20, the private test token, then SPONSOR_ALLOWLIST, each contract
 * once, every function. The private test token (`privateTestErc20`) comes only from
 * addresses.json: every devnet chain carries it at the same address, and the demo's private token
 * section on Devnet SD (31339) mints and transfers it. The list is the same on every chain, so the
 * entry is on Devnet A and B too, where it is harmless. A SPONSOR_TENANTS stack has no
 * addresses.json and names its contracts in SPONSOR_ALLOWLIST.
 */
const allowlisted = [
	...new Set(
		[
			addresses.testErc20,
			addresses.privateTestErc20,
			...(process.env.SPONSOR_ALLOWLIST ?? "").split(","),
		]
			.map((contract) => contract?.trim().toLowerCase())
			.filter(Boolean),
	),
];
if (allowlisted.length === 0) {
	throw new Error(
		"No contract to sponsor: no demo ERC-20 and no SPONSOR_ALLOWLIST. The wallet-api sponsors nothing, " +
			"not even wallet management, for a tenant with no rule.",
	);
}

/**
 * The demo's settings. The contracts sponsored are rules (`allowlisted`, every function), written
 * after the settings. Wallet management needs no rule of its own, because it is governed by
 * platform policy rather than by a tenant's rules — the "add a passkey on a new device" flow is the
 * case where a user is least likely to hold a native token, so a tenant must not be able to break
 * it by leaving something out of a list. It still needs sponsorship to be on, and the wallet-api
 * treats a tenant with no rule as off.
 */
function demoSettings() {
	return {
		enabled: true,
		// 0.5 ETH per transaction: far above anything the demo does, and low enough that the cap is
		// still a real rule rather than a decoration.
		maxCostPerTxWei: (5n * 10n ** 17n).toString(),
		// No `walletManagement` block: its absence means sponsored, which is the point. The cap comes
		// from SPONSORSHIP_WALLET_MANAGEMENT_CAP_WEI, set generously for this stack because the baked
		// devnet state leaves the base fee high (~100 gwei after the deployment blocks) and a tight cap
		// would refuse fixtures for a reason that has nothing to do with what they test.
		//
		// A tenant may add the block to *lower* that cap, or to switch sponsorship of it off entirely;
		// it can never raise it.
		lowBalanceThresholdWei: (10n ** 18n).toString(),
	};
}

async function waitForReady(attempts = 120) {
	for (let i = 0; i < attempts; i++) {
		try {
			const response = await fetch(`${apiUrl}/readyz`);
			if (response.ok) return await response.json();
			// 503 with a signer problem is a real failure, not a not-yet: report it rather than spin.
			if (response.status === 503 && i > 20) {
				const body = await response.text();
				throw new Error(`wallet-api is not ready after ${i} attempts: ${body}`);
			}
		} catch (error) {
			if (i === attempts - 1) throw error;
		}
		await new Promise((resolve) => setTimeout(resolve, 500));
	}
	throw new Error(`${apiUrl}/readyz never became ready`);
}

const ready = await waitForReady();
console.log(`wallet-api ready: ${JSON.stringify(ready)}`);

if (ready.sponsorship !== "ok") {
	throw new Error(
		`wallet-api reports sponsorship as "${ready.sponsorship ?? "absent"}" — the demo is supposed to transact through the ` +
			"production paymaster. Check SPONSORSHIP_ENABLED and the signer configuration.",
	);
}

/**
 * One rule per contract, every function, through the rules routes. A contract that already has an
 * active rule answers 409 `duplicate-contract` with that rule, whose functions are then set to
 * "all" unless they are already. Returns the first failure, or undefined.
 */
async function installRules(chainId, headers) {
	const rules = `${apiUrl}/v1/admin/sponsorship/rules`;
	for (const contract of allowlisted) {
		const create = await fetch(`${rules}?chainId=${chainId}`, {
			method: "POST",
			headers,
			body: JSON.stringify({ contract, functions: "all" }),
		});
		if (create.ok) continue;
		const text = await create.text();
		let refusal = {};
		try {
			refusal = JSON.parse(text);
		} catch {
			// Not the API's JSON error body: reported as it came.
		}
		if (
			create.status !== 409 ||
			refusal.error !== "duplicate-contract" ||
			!refusal.rule
		) {
			return `POST /v1/admin/sponsorship/rules for ${contract} returned ${create.status} ${text}`;
		}
		if (refusal.rule.functions === "all") continue;
		const patch = await fetch(
			`${rules}/${refusal.rule.id}?chainId=${chainId}`,
			{ method: "PATCH", headers, body: JSON.stringify({ functions: "all" }) },
		);
		if (!patch.ok) {
			return `PATCH /v1/admin/sponsorship/rules/${refusal.rule.id} for ${contract} returned ${patch.status} ${await patch.text()}`;
		}
	}
	return undefined;
}

let failures = 0;

for (const chainId of CHAIN_IDS) {
	for (const tenant of addresses.tenants) {
		const adminKey = tenant.adminKey ?? TENANT_ADMIN_KEYS[tenant.slug];
		if (!adminKey) {
			console.error(`  ✗ ${tenant.slug}: no admin key known for this tenant`);
			failures += 1;
			continue;
		}

		const url = `${apiUrl}/v1/admin/sponsorship?chainId=${chainId}`;
		const authorized = { authorization: `Bearer ${adminKey}` };
		const json = { "content-type": "application/json", ...authorized };

		// A settings write must say which version it replaces; a tenant with no settings is at 0.
		const current = await fetch(url, { headers: authorized });
		if (!current.ok) {
			console.error(
				`  ✗ ${tenant.slug}@${chainId}: GET /v1/admin/sponsorship returned ${current.status} ${await current.text()}`,
			);
			failures += 1;
			continue;
		}
		const { version } = await current.json();
		const write = await fetch(url, {
			method: "PUT",
			headers: { ...json, "if-match": `"${version}"` },
			body: JSON.stringify(demoSettings()),
		});

		if (!write.ok) {
			console.error(
				`  ✗ ${tenant.slug}@${chainId}: PUT /v1/admin/sponsorship returned ${write.status} ${await write.text()}`,
			);
			failures += 1;
			continue;
		}

		const ruleFailure = await installRules(chainId, json);
		if (ruleFailure) {
			console.error(`  ✗ ${tenant.slug}@${chainId}: ${ruleFailure}`);
			failures += 1;
			continue;
		}
		console.log(`  ✓ ${tenant.slug}@${chainId}: sponsorship rules installed`);

		// Read back rather than trusting the write: the stored value is re-validated on read, and a row
		// that no longer parses means no sponsorship — which is exactly the silent failure this whole
		// step exists to prevent.
		const readBack = await fetch(
			`${apiUrl}/v1/admin/sponsorship?chainId=${chainId}`,
			{ headers: { authorization: `Bearer ${adminKey}` } },
		);
		const stored = await readBack.json();
		if (!stored.configured || !stored.valid || stored.config.enabled !== true) {
			console.error(
				`  ✗ ${tenant.slug}@${chainId}: read-back says configured=${stored.configured} valid=${stored.valid}`,
			);
			failures += 1;
			continue;
		}

		const balance = await fetch(
			`${apiUrl}/v1/admin/sponsorship/balance?chainId=${chainId}`,
			{ headers: { authorization: `Bearer ${adminKey}` } },
		);
		if (!balance.ok) {
			console.error(
				`  ✗ ${tenant.slug}@${chainId}: GET /v1/admin/sponsorship/balance returned ${balance.status}`,
			);
			failures += 1;
			continue;
		}
		const position = await balance.json();
		if (!position.registered) {
			console.error(
				`  ✗ ${tenant.slug}@${chainId}: not registered on the paymaster at ${position.paymasterAddress}`,
			);
			failures += 1;
			continue;
		}
		if (BigInt(position.availableWei) === 0n) {
			console.error(
				`  ✗ ${tenant.slug}@${chainId}: registered but holds no available balance — nothing can be sponsored`,
			);
			failures += 1;
			continue;
		}
		console.log(
			`    balance ${position.balanceWei} wei, available ${position.availableWei} wei, fee ${position.feeWei} wei`,
		);
	}
}

if (failures > 0) {
	console.error(
		`\nsponsorship provisioning FAILED for ${failures} tenant(s) — this stack cannot sponsor`,
	);
	process.exit(1);
}

console.log(
	`\nSponsorship provisioned for every demo tenant on chains ${CHAIN_IDS.join(", ")}.`,
);
