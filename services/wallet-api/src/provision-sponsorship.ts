/**
 * Installs one tenant's sponsorship rules through the real admin API.
 *
 * The deployable counterpart of `e2e/devnet/provision-sponsorship.mjs`, which hardcodes the e2e
 * tenants' admin keys and reads `e2e/devnet/addresses.json` (INFRASTRUCTURE §16.3). Everything
 * here comes from the environment instead: tenant slug, chain ids, settings and contracts in; out, a
 * `PUT /v1/admin/sponsorship` carrying `If-Match`, then one `POST /v1/admin/sponsorship/rules` per
 * contract. Run by `aws ecs run-task` against the one-shot task definition in
 * `infra/iac/ecs_tasks_oneshot.tf`, once per tenant.
 *
 * `SPONSORSHIP_CONFIG` is this script's own input: the settings, plus an `allowlist` of
 * `{ contract, functions }` naming the contracts to sponsor. The API's settings have no such field;
 * the script turns each entry into a rule. A rerun converges: a contract that already has a rule
 * keeps it, with its functions brought to what the input says. A rule the input no longer names is
 * left alone, since a tenant may have added it.
 *
 * Settings and rules go in the way a tenant would put them in — with that tenant's own admin key —
 * rather than through a seeding path that would then have to be disabled in production. "A tenant
 * with no configuration gets no sponsorship" therefore stays true for real tenants because it is
 * true here too, and a restart cannot revert a tenant's edit.
 *
 * Fails loudly and with a non-zero exit. An environment that cannot sponsor must announce it here,
 * where an operator is watching, rather than at a user's first transaction — where it presents as
 * "every transaction is refused", which looks exactly like a bug in the wallet.
 */
import { z } from "zod";
import {
	ruleContractSchema,
	ruleFunctionsSchema,
	sponsorshipConfigSchema,
} from "./services/sponsorship-config.js";

const fail = (message: string): never => {
	console.error(message);
	process.exit(1);
};

const required = (name: string): string =>
	process.env[name] ?? fail(`${name} is required`);

const apiUrl = (() => {
	const raw = required("WALLET_API_URL");
	let url: URL;
	try {
		url = new URL(raw);
	} catch {
		return fail("WALLET_API_URL must be a valid HTTPS URL");
	}
	if (url.protocol !== "https:") fail("WALLET_API_URL must use HTTPS");
	return url.toString().replace(/\/$/, "");
})();
const tenantSlug = required("TENANT_SLUG");

/**
 * Rules are per (tenant, chain) and never inherited (MC-67), so a deployment serving two chains
 * needs two writes. Accepting a list rather than demanding one run per chain keeps that a property
 * of the configuration instead of something an operator has to remember at the command line.
 */
const chainIds = required("CHAIN_ID")
	.split(",")
	.map((value) => value.trim())
	.filter(Boolean)
	.map((value) => {
		const chainId = Number(value);
		if (!Number.isInteger(chainId) || chainId <= 0)
			fail(`CHAIN_ID contains "${value}", which is not a chain id`);
		return chainId;
	});
if (chainIds.length === 0) fail("CHAIN_ID is required");

/**
 * Validated here as well as by the API, because the two failures read very differently: a typo
 * caught locally names the field, while a 400 arriving after the run has started reads as the
 * environment rejecting the operator.
 */
const provisionInputSchema = sponsorshipConfigSchema.extend({
	allowlist: z
		.array(
			z.object({
				contract: ruleContractSchema,
				functions: ruleFunctionsSchema,
			}),
		)
		.optional(),
});

const input = (() => {
	const raw = required("SPONSORSHIP_CONFIG");
	let json: unknown;
	try {
		json = JSON.parse(raw);
	} catch (error) {
		return fail(
			`SPONSORSHIP_CONFIG is not valid JSON: ${(error as Error).message}`,
		);
	}
	const parsed = provisionInputSchema.safeParse(json);
	if (!parsed.success) {
		return fail(
			`SPONSORSHIP_CONFIG is not a valid rule set:\n${parsed.error.issues
				.map(
					(issue) => `  ${issue.path.join(".") || "(root)"}: ${issue.message}`,
				)
				.join("\n")}`,
		);
	}
	const { allowlist = [], ...settings } = parsed.data;
	// The API accepts sponsorship on with no contracts (the rules may come from the rules API), but
	// this one-shot provisioner writes the contracts itself: on with none here sponsors nothing.
	if (settings.enabled && allowlist.length === 0) {
		return fail(
			"SPONSORSHIP_CONFIG has enabled: true but no allowlist entry, so it would sponsor nothing",
		);
	}
	// A contract has one rule, so two entries for it leave which functions win to the order.
	const contracts = allowlist.map((entry) => entry.contract);
	const repeated = contracts.find(
		(contract, index) => contracts.indexOf(contract) !== index,
	);
	if (repeated) {
		return fail(
			`SPONSORSHIP_CONFIG lists ${repeated} twice in allowlist: merge the function lists into one entry`,
		);
	}
	return { settings, allowlist };
})();
/** The settings the API stores: `SPONSORSHIP_CONFIG` without its `allowlist`. */
const config = input.settings;

/**
 * The tenant's admin key, as paymaster-admin issued it. Never logged, and never echoed back by
 * the API.
 */
const adminKey = required("ADMIN_API_KEY");

/**
 * Optional, and a cross-check rather than an input: the provisioner writes rules, it does not
 * choose a paymaster. A mismatch means this task and the API disagree about which contract holds
 * the tenant's balance, which is worth catching before someone funds the wrong address.
 */
const expectedPaymaster =
	process.env.SPONSORSHIP_PAYMASTER_ADDRESS?.toLowerCase();

/**
 * Registration and funding are chain operations that happen outside this task, so an environment
 * being provisioned before it is funded is legitimate. It is still a failure by default: rules
 * installed against an unfunded tenant sponsor nothing, and a green run that leaves every
 * transaction refused is the outcome this task exists to prevent.
 */
const requireFunded =
	(process.env.SPONSORSHIP_REQUIRE_FUNDED ?? "true") !== "false";

const authorized = { authorization: `Bearer ${adminKey}` };

/** Bound requests and response-body reads; redirects must not bypass HTTPS validation. */
const request = (url: string, init: RequestInit = {}): Promise<Response> =>
	fetch(url, {
		...init,
		signal: AbortSignal.timeout(10_000),
		redirect: "error",
	});

/** Poll readiness with bounded requests, reporting the last failure if the API never becomes ready. */
async function waitForReady(
	attempts = 120,
): Promise<{ status: string; sponsorship?: string }> {
	let last = "";
	for (let attempt = 0; attempt < attempts; attempt++) {
		try {
			const response = await request(`${apiUrl}/readyz`);
			if (response.ok)
				return (await response.json()) as {
					status: string;
					sponsorship?: string;
				};
			last = `${response.status} ${await response.text()}`;
			// A persistent 503 is a real failure, not a not-yet: report it rather than spin for a minute.
			if (response.status === 503 && attempt > 20) break;
		} catch (error) {
			last = (error as Error).message;
		}
		await new Promise((resolve) => setTimeout(resolve, 500));
	}
	return fail(`${apiUrl}/readyz never became ready: ${last}`);
}

const ready = await waitForReady();
console.log(`wallet-api ready: ${JSON.stringify(ready)}`);
if (ready.sponsorship !== "ok") {
	fail(
		`wallet-api reports sponsorship as "${ready.sponsorship ?? "absent"}" — rules written now would be stored and ` +
			"never applied. Check SPONSORSHIP_ENABLED, the signer configuration and the chain descriptors.",
	);
}

const errorBody = z
	.object({ error: z.string().optional(), message: z.string().optional() })
	.passthrough();
const describe = async (response: Response) => {
	const text = await response.text();
	try {
		const parsed = errorBody.safeParse(JSON.parse(text || "{}"));
		if (parsed.success && parsed.data.message)
			return `${response.status} ${parsed.data.message}`;
	} catch {
		// Intermediaries may return HTML or plaintext rather than the API's JSON error body.
	}
	return `${response.status} ${text}`;
};

let failures = 0;
const failChain = (chainId: number, message: string) => {
	console.error(`  ✗ ${tenantSlug}@${chainId}: ${message}`);
	failures += 1;
};

type StoredRule = { id: string; contract: string; functions: "all" | string[] };

const sameFunctions = (a: "all" | string[], b: "all" | string[]): boolean => {
	if (a === "all" || b === "all") return a === b;
	const left = new Set(a.map((selector) => selector.toLowerCase()));
	return (
		left.size === new Set(b.map((selector) => selector.toLowerCase())).size &&
		b.every((selector) => left.has(selector.toLowerCase()))
	);
};

/**
 * Makes one contract's rule what the input says, through the rules routes. Returns the reason it
 * could not, or undefined. A contract that already has an active rule answers 409 with that rule,
 * whose functions are then changed only when they differ.
 */
async function installRule(
	chainId: number,
	entry: (typeof input.allowlist)[number],
): Promise<string | undefined> {
	const json = { "content-type": "application/json", ...authorized };
	const create = await request(
		`${apiUrl}/v1/admin/sponsorship/rules?chainId=${chainId}`,
		{ method: "POST", headers: json, body: JSON.stringify(entry) },
	);
	if (create.ok) return undefined;
	if (create.status !== 409)
		return `POST /v1/admin/sponsorship/rules for ${entry.contract} returned ${await describe(create)}`;
	const refusal = (await create.json()) as {
		error?: string;
		message?: string;
		rule?: StoredRule;
	};
	if (refusal.error !== "duplicate-contract" || !refusal.rule)
		return `POST /v1/admin/sponsorship/rules for ${entry.contract} returned 409 ${refusal.message ?? refusal.error ?? ""}`;
	if (sameFunctions(refusal.rule.functions, entry.functions)) return undefined;
	const patch = await request(
		`${apiUrl}/v1/admin/sponsorship/rules/${refusal.rule.id}?chainId=${chainId}`,
		{
			method: "PATCH",
			headers: json,
			body: JSON.stringify({ functions: entry.functions }),
		},
	);
	return patch.ok
		? undefined
		: `PATCH /v1/admin/sponsorship/rules/${refusal.rule.id} for ${entry.contract} returned ${await describe(patch)}`;
}

for (const chainId of chainIds) {
	try {
		// A settings write must say which version it replaces; a tenant with no settings is at 0.
		const current = await request(
			`${apiUrl}/v1/admin/sponsorship?chainId=${chainId}`,
			{ headers: authorized },
		);
		if (!current.ok) {
			failChain(
				chainId,
				`GET /v1/admin/sponsorship returned ${await describe(current)}`,
			);
			continue;
		}
		const { version } = (await current.json()) as { version: number };
		const write = await request(
			`${apiUrl}/v1/admin/sponsorship?chainId=${chainId}`,
			{
				method: "PUT",
				headers: {
					"content-type": "application/json",
					"if-match": `"${version}"`,
					...authorized,
				},
				body: JSON.stringify(config),
			},
		);
		if (!write.ok) {
			failChain(
				chainId,
				`PUT /v1/admin/sponsorship returned ${await describe(write)}`,
			);
			continue;
		}

		let ruleFailure: string | undefined;
		for (const entry of input.allowlist) {
			ruleFailure = await installRule(chainId, entry);
			if (ruleFailure) break;
		}
		if (ruleFailure) {
			failChain(chainId, ruleFailure);
			continue;
		}
		console.log(`  ✓ ${tenantSlug}@${chainId}: sponsorship rules installed`);

		// Read back rather than trusting the write: the stored value is re-validated on read, and a row
		// that no longer parses means no sponsorship — exactly the silent failure this step prevents.
		const readBack = await request(
			`${apiUrl}/v1/admin/sponsorship?chainId=${chainId}`,
			{ headers: authorized },
		);
		if (!readBack.ok) {
			failChain(
				chainId,
				`GET /v1/admin/sponsorship returned ${await describe(readBack)}`,
			);
			continue;
		}
		const stored = (await readBack.json()) as {
			configured: boolean;
			valid: boolean;
			config: { enabled?: boolean };
		};
		if (
			!stored.configured ||
			!stored.valid ||
			stored.config.enabled !== config.enabled
		) {
			failChain(
				chainId,
				`read-back says configured=${stored.configured} valid=${stored.valid} enabled=${stored.config.enabled}`,
			);
			continue;
		}

		const balance = await request(
			`${apiUrl}/v1/admin/sponsorship/balance?chainId=${chainId}`,
			{ headers: authorized },
		);
		if (!balance.ok) {
			failChain(
				chainId,
				`GET /v1/admin/sponsorship/balance returned ${await describe(balance)}`,
			);
			continue;
		}
		const position = (await balance.json()) as {
			paymasterAddress: string;
			registered: boolean;
			balanceWei: string;
			availableWei: string;
			feeWei: string;
			fundingInstructions: { to: string; call: string };
		};

		if (
			expectedPaymaster &&
			position.paymasterAddress.toLowerCase() !== expectedPaymaster
		) {
			failChain(
				chainId,
				`the API sponsors through ${position.paymasterAddress} but SPONSORSHIP_PAYMASTER_ADDRESS says ${expectedPaymaster} — ` +
					"one of the two is pointed at the wrong contract, and funding the wrong one loses the money",
			);
			continue;
		}

		const funding = `${position.fundingInstructions.call} on ${position.fundingInstructions.to}`;
		if (!position.registered) {
			const message = `not registered on the paymaster at ${position.paymasterAddress} — register it, then ${funding}`;
			if (requireFunded) failChain(chainId, message);
			else console.warn(`  ! ${tenantSlug}@${chainId}: ${message}`);
			continue;
		}
		if (BigInt(position.availableWei) === 0n) {
			const message = `registered but holds no available balance — nothing can be sponsored until ${funding}`;
			if (requireFunded) failChain(chainId, message);
			else console.warn(`  ! ${tenantSlug}@${chainId}: ${message}`);
			continue;
		}

		console.log(
			`    balance ${position.balanceWei} wei, available ${position.availableWei} wei, fee ${position.feeWei} wei`,
		);
	} catch (error) {
		failChain(
			chainId,
			`request or response failed: ${(error as Error).message}`,
		);
	}
}

if (failures > 0) {
	console.error(
		`\nsponsorship provisioning FAILED for ${tenantSlug} on ${failures} of ${chainIds.length} chain(s)`,
	);
	process.exit(1);
}

console.log(
	`\nSponsorship provisioned for "${tenantSlug}" on chains ${chainIds.join(", ")}.`,
);
