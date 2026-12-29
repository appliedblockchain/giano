// The chains the BYO wallet serves: ids and names only, because every endpoint is wallet-api's.
// serve.mjs calls resolveChains() once at start-up and bakes the result into the SPA.
//
// One form:
//
//   CHAINS                        a JSON array of { chainId, name }, e.g.
//                                 [{"chainId":84532,"name":"Base Sepolia"}]
//                                 A deployment with one chain lists one entry.
//
// In a devnet checkout (../../e2e/devnet/addresses.json and ../../e2e/origins.mjs present) and with
// CHAINS unset, the list is every devnet chain, from CHAINS in e2e/origins.mjs: Devnet A (31337),
// Devnet B (31338) and Devnet SD (Silent Data) (31339). Outside a checkout CHAINS is required.
//
// The older pair CHAIN_ID / CHAIN_NAME / CHAIN_B_ID / CHAIN_B_NAME was removed in 10.0.0. One of
// its variables that is still set stops the service at start-up, with or without CHAINS, naming
// the field of a CHAINS entry that replaces it: starting anyway would serve a chain list that
// differs from what the environment says.
//
// Every list, from CHAINS or from e2e/origins.mjs, is checked: it is not empty, every id is a
// positive integer, no id repeats, and no name is empty.

/** A refusal. serve.mjs prints the message and exits non-zero before it serves anything. */
export class ChainsConfigError extends Error {
	name = "ChainsConfigError";
}

const isSet = (value) => value !== undefined && value !== "";

/** The removed pair, and the field of a CHAINS entry that replaces each variable. */
const REMOVED_VARIABLES = {
	CHAIN_ID: "chainId",
	CHAIN_NAME: "name",
	CHAIN_B_ID: "chainId, in a second entry",
	CHAIN_B_NAME: "name, in a second entry",
};

/** Every chain the local stacks run: CHAINS in e2e/origins.mjs, an object of { chainId, name }. */
function fromLocalChains(localChains) {
	return Object.entries(localChains).map(([key, { chainId, name }]) => ({
		chainId,
		name,
		idLabel: `e2e/origins.mjs CHAINS.${key}.chainId`,
		nameLabel: `e2e/origins.mjs CHAINS.${key}.name`,
	}));
}

/** The id as a number, or NaN when it is not a positive integer. Env values are strings. */
function parseId(value) {
	const id =
		typeof value === "number"
			? value
			: typeof value === "string" && /^[0-9]+$/.test(value)
				? Number(value)
				: Number.NaN;
	return Number.isSafeInteger(id) && id > 0 ? id : Number.NaN;
}

function fromChainsVariable(raw) {
	let parsed;
	try {
		parsed = JSON.parse(raw);
	} catch (error) {
		throw new ChainsConfigError(
			`CHAINS is not valid JSON (${error.message}). Set it to a JSON array of { chainId, name }.`,
		);
	}
	if (!Array.isArray(parsed)) {
		throw new ChainsConfigError(
			"CHAINS must be a JSON array of { chainId, name }.",
		);
	}
	return parsed.map((entry, index) => {
		const where = `CHAINS[${index}]`;
		if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
			throw new ChainsConfigError(
				`${where} must be an object { chainId, name }.`,
			);
		}
		if (typeof entry.chainId !== "number") {
			throw new ChainsConfigError(
				`${where}.chainId must be a positive integer, got ${JSON.stringify(entry.chainId)}.`,
			);
		}
		if (typeof entry.name !== "string") {
			throw new ChainsConfigError(
				`${where}.name must be a non-empty string, got ${JSON.stringify(entry.name)}.`,
			);
		}
		return {
			chainId: entry.chainId,
			name: entry.name,
			idLabel: `${where}.chainId`,
			nameLabel: `${where}.name`,
		};
	});
}

/**
 * The chain list from the environment.
 *
 * @param {Record<string, string | undefined>} env usually process.env
 * @param {object | null} devnet ../../e2e/devnet/addresses.json, or null outside a checkout
 * @param {Record<string, { chainId: number, name: string }> | null} localChains CHAINS from
 *   ../../e2e/origins.mjs, or null outside a checkout
 * @returns {{ chainId: number, name: string }[]}
 * @throws {ChainsConfigError} when the configuration is refused
 */
export function resolveChains(env, devnet = null, localChains = null) {
	const leftover = Object.keys(REMOVED_VARIABLES).filter((name) =>
		isSet(env[name]),
	);
	if (leftover.length > 0) {
		throw new ChainsConfigError(
			leftover
				.map(
					(name) =>
						`${name} is no longer read: set ${REMOVED_VARIABLES[name]} of the CHAINS list`,
				)
				.join("\n       ") +
				'\n       (CHAINS is a JSON array of { chainId, name }, e.g. [{"chainId":84532,"name":"Base Sepolia"}])',
		);
	}

	let chains;
	if (isSet(env.CHAINS)) {
		chains = fromChainsVariable(env.CHAINS);
		if (chains.length === 0) {
			throw new ChainsConfigError(
				"CHAINS is an empty list. It must name at least one chain.",
			);
		}
	} else if (devnet && localChains) {
		chains = fromLocalChains(localChains);
	} else {
		throw new ChainsConfigError(
			"CHAINS is required — the chains this wallet origin serves, a JSON array of " +
				'{ chainId, name }, e.g. [{"chainId":84532,"name":"Base Sepolia"}]\n' +
				"       (it defaults only in an e2e checkout, to the chains of ../../e2e/origins.mjs)",
		);
	}

	const seen = new Set();
	for (const chain of chains) {
		if (Number.isNaN(parseId(chain.chainId))) {
			throw new ChainsConfigError(
				`${chain.idLabel} must be a positive integer, got ${JSON.stringify(chain.chainId)}.`,
			);
		}
		if (seen.has(chain.chainId)) {
			throw new ChainsConfigError(
				`Chain ${chain.chainId} appears twice (${chain.idLabel}). Each chain id must be unique.`,
			);
		}
		seen.add(chain.chainId);
		if (chain.name.trim() === "") {
			throw new ChainsConfigError(
				`${chain.nameLabel} is empty. Each chain needs a name: the consent screens show it.`,
			);
		}
	}
	return chains.map(({ chainId, name }) => ({ chainId, name }));
}
