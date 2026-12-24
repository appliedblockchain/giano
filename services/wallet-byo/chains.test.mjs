// node --test services/wallet-byo/chains.test.mjs
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { CHAINS as LOCAL_CHAINS } from "../../e2e/origins.mjs";
import { ChainsConfigError, resolveChains } from "./chains.mjs";

/** The part of ../../e2e/devnet/addresses.json that resolveChains reads. */
const DEVNET = { chainId: 31337 };

/** Asserts a refusal whose message contains every one of `names`. */
function refuses(env, devnet, ...names) {
	refusesWith(() => resolveChains(env, devnet), ...names);
}

function refusesWith(resolve, ...names) {
	assert.throws(resolve, (error) => {
		assert.ok(error instanceof ChainsConfigError, String(error));
		for (const name of names) assert.match(error.message, new RegExp(name));
		return true;
	});
}

describe("CHAINS", () => {
	it("serves every chain in the list, in order", () => {
		const chains = [
			{ chainId: 31337, name: "Devnet A" },
			{ chainId: 31338, name: "Devnet B" },
			{ chainId: 31339, name: "Devnet SD (Silent Data)" },
		];
		assert.deepEqual(
			resolveChains({ CHAINS: JSON.stringify(chains) }, null),
			chains,
		);
	});

	it("wins over the devnet default", () => {
		assert.deepEqual(
			resolveChains(
				{ CHAINS: '[{"chainId":84532,"name":"Base Sepolia"}]' },
				DEVNET,
			),
			[{ chainId: 84532, name: "Base Sepolia" }],
		);
	});

	it("drops keys other than chainId and name", () => {
		assert.deepEqual(
			resolveChains(
				{ CHAINS: '[{"chainId":84532,"name":"Base Sepolia","rpcUrl":"x"}]' },
				null,
			),
			[{ chainId: 84532, name: "Base Sepolia" }],
		);
	});

	it("is required when empty, outside a devnet checkout", () => {
		refuses({ CHAINS: "" }, null, "CHAINS is required");
	});

	it("refuses an empty list", () => {
		refuses({ CHAINS: "[]" }, DEVNET, "CHAINS", "empty");
	});

	it("refuses JSON that is not an array of objects", () => {
		refuses({ CHAINS: "not json" }, null, "CHAINS", "JSON");
		refuses({ CHAINS: '{"chainId":1,"name":"x"}' }, null, "CHAINS", "array");
		refuses({ CHAINS: "[1]" }, null, "CHAINS\\[0\\]", "object");
	});

	it("refuses an id that is not a positive integer", () => {
		for (const chainId of [0, -1, 1.5, "84532", null, 2 ** 53]) {
			refuses(
				{ CHAINS: JSON.stringify([{ chainId, name: "x" }]) },
				null,
				"CHAINS\\[0\\]\\.chainId",
				"positive integer",
			);
		}
	});

	it("refuses a repeated id", () => {
		refuses(
			{
				CHAINS: JSON.stringify([
					{ chainId: 1, name: "a" },
					{ chainId: 1, name: "b" },
				]),
			},
			null,
			"Chain 1 appears twice",
			"CHAINS\\[1\\]",
		);
	});

	it("refuses an empty or missing name", () => {
		refuses(
			{ CHAINS: '[{"chainId":1,"name":"  "}]' },
			null,
			"CHAINS\\[0\\]\\.name",
		);
		refuses({ CHAINS: '[{"chainId":1}]' }, null, "CHAINS\\[0\\]\\.name");
	});
});

// The pair was removed in 10.0.0 (openspec local-silent-data-chain, "Legacy pair" and "Both forms
// set"): a leftover variable stops start-up, naming it and the CHAINS field that replaces it.
describe("the removed CHAIN_ID / CHAIN_B_ID pair", () => {
	const LIST = '[{"chainId":1,"name":"a"}]';

	it("refuses CHAINS set together with CHAIN_ID", () => {
		refuses(
			{ CHAINS: LIST, CHAIN_ID: "1" },
			null,
			"CHAIN_ID is no longer read",
			"chainId",
			"CHAINS",
		);
	});

	it("refuses CHAINS set together with CHAIN_B_ID", () => {
		refuses(
			{ CHAINS: LIST, CHAIN_B_ID: "2" },
			null,
			"CHAIN_B_ID is no longer read",
			"CHAINS",
		);
	});

	it("refuses CHAINS with both, and names all three variables", () => {
		refuses(
			{ CHAINS: LIST, CHAIN_ID: "1", CHAIN_B_ID: "2" },
			DEVNET,
			"CHAINS",
			"CHAIN_ID is no longer read",
			"CHAIN_B_ID is no longer read",
		);
	});

	it("refuses CHAINS set together with a leftover name", () => {
		for (const name of ["CHAIN_NAME", "CHAIN_B_NAME"]) {
			refuses(
				{ CHAINS: LIST, [name]: "Base Sepolia" },
				null,
				`${name} is no longer read`,
				"name",
			);
		}
	});

	it("refuses CHAINS set together with CHAIN_B_ID=0", () => {
		refuses(
			{ CHAINS: LIST, CHAIN_B_ID: "0" },
			null,
			"CHAIN_B_ID is no longer read",
		);
	});

	it("refuses the pair alone: two named chains", () => {
		refuses(
			{
				CHAIN_ID: "84532",
				CHAIN_NAME: "Base Sepolia",
				CHAIN_B_ID: "11155111",
				CHAIN_B_NAME: "Ethereum Sepolia",
			},
			null,
			"CHAIN_ID is no longer read: set chainId",
			"CHAIN_NAME is no longer read: set name",
			"CHAIN_B_ID is no longer read: set chainId, in a second entry",
			"CHAIN_B_NAME is no longer read: set name, in a second entry",
			"CHAINS",
		);
	});

	it("refuses the ids alone (what the AWS dev environment used to set)", () => {
		refuses(
			{ CHAIN_ID: "84532", CHAIN_B_ID: "11155111" },
			null,
			"CHAIN_ID is no longer read",
			"CHAIN_B_ID is no longer read",
			"CHAINS",
		);
	});

	it("refuses CHAIN_ID alone, whatever CHAIN_B_ID is", () => {
		for (const CHAIN_B_ID of [undefined, "", "0", " ", "0\n"]) {
			refuses(
				{ CHAIN_ID: "84532", CHAIN_B_ID },
				null,
				"CHAIN_ID is no longer read",
				"CHAINS",
			);
		}
	});

	it("refuses an id with spaces or a newline around it like any other", () => {
		refuses(
			{ CHAIN_ID: " 84532\n", CHAIN_B_ID: "11155111 " },
			null,
			"CHAIN_ID is no longer read",
			"CHAIN_B_ID is no longer read",
		);
	});

	it("requires CHAINS outside a devnet checkout", () => {
		refuses({}, null, "CHAINS is required");
		// an empty leftover says nothing, so it is CHAINS that is missing
		refuses({ CHAIN_ID: "" }, null, "CHAINS is required");
		refuses({ CHAIN_B_ID: "2" }, null, "CHAIN_B_ID is no longer read");
	});

	it("refuses the pair before it looks at the values", () => {
		refuses({ CHAIN_ID: "abc" }, null, "CHAIN_ID is no longer read");
		refuses({ CHAIN_ID: "-5" }, null, "CHAIN_ID is no longer read");
		refuses(
			{ CHAIN_ID: "1", CHAIN_B_ID: "1.5" },
			null,
			"CHAIN_B_ID is no longer read",
		);
	});

	it("refuses the ids serve.mjs once passed to Number()", () => {
		refuses({ CHAIN_ID: "0x14a34" }, null, "CHAIN_ID is no longer read");
		for (const CHAIN_B_ID of ["00", "-1"]) {
			refuses(
				{ CHAIN_ID: "84532", CHAIN_B_ID },
				null,
				"CHAIN_B_ID is no longer read",
			);
		}
	});

	it("refuses the same id twice in the pair as a leftover, not as a duplicate", () => {
		refuses(
			{ CHAIN_ID: "84532", CHAIN_B_ID: "84532" },
			null,
			"CHAIN_ID is no longer read",
			"CHAIN_B_ID is no longer read",
		);
	});

	it("refuses a leftover name", () => {
		refuses({ CHAINS: LIST, CHAIN_NAME: " " }, null, "CHAIN_NAME");
		refuses(
			{ CHAIN_ID: "1", CHAIN_B_ID: "2", CHAIN_B_NAME: " " },
			null,
			"CHAIN_B_NAME is no longer read",
		);
	});
});

describe("devnet checkout", () => {
	it("defaults to every devnet chain with no chain variable", () => {
		assert.deepEqual(resolveChains({}, DEVNET, LOCAL_CHAINS), [
			{ chainId: 31337, name: "Devnet A" },
			{ chainId: 31338, name: "Devnet B" },
			{ chainId: 31339, name: "Devnet SD (Silent Data)" },
		]);
	});

	it("takes the local chains from e2e/origins.mjs", () => {
		assert.deepEqual(
			resolveChains({}, DEVNET, LOCAL_CHAINS),
			Object.values(LOCAL_CHAINS).map(({ chainId, name }) => ({
				chainId,
				name,
			})),
		);
	});

	it("checks the local chains like any other list", () => {
		refusesWith(
			() =>
				resolveChains({}, DEVNET, {
					a: { chainId: 31337, name: "Devnet A" },
					b: { chainId: 31337, name: "Devnet B" },
				}),
			"appears twice",
			"CHAINS\\.b\\.chainId",
		);
		refusesWith(
			() => resolveChains({}, DEVNET, { a: { chainId: 0, name: "Devnet A" } }),
			"CHAINS\\.a\\.chainId must be a positive integer",
		);
		refusesWith(
			() => resolveChains({}, DEVNET, { a: { chainId: 31337, name: " " } }),
			"CHAINS\\.a\\.name is empty",
		);
	});

	it("requires CHAINS without the local chains, as outside a checkout", () => {
		refusesWith(() => resolveChains({}, DEVNET, null), "CHAINS is required");
	});

	it("defaults to every devnet chain when CHAINS is empty", () => {
		assert.equal(resolveChains({ CHAINS: "" }, DEVNET, LOCAL_CHAINS).length, 3);
	});

	it("refuses a pair variable in a devnet checkout too", () => {
		refusesWith(
			() => resolveChains({ CHAIN_ID: "31337" }, DEVNET, LOCAL_CHAINS),
			"CHAIN_ID is no longer read",
			"CHAINS",
		);
		refusesWith(
			() => resolveChains({ CHAIN_NAME: "A" }, DEVNET, LOCAL_CHAINS),
			"CHAIN_NAME is no longer read",
		);
	});

	it("refuses overridden ids in a devnet checkout", () => {
		refusesWith(
			() =>
				resolveChains({ CHAIN_ID: "1", CHAIN_B_ID: "2" }, DEVNET, LOCAL_CHAINS),
			"CHAIN_ID is no longer read",
			"CHAIN_B_ID is no longer read",
		);
	});

	it("keeps every devnet chain when CHAIN_B_ID is empty", () => {
		assert.equal(
			resolveChains({ CHAIN_B_ID: "" }, DEVNET, LOCAL_CHAINS).length,
			3,
		);
	});

	it("serves one devnet chain from a one-entry CHAINS", () => {
		assert.deepEqual(
			resolveChains(
				{ CHAINS: '[{"chainId":31337,"name":"Devnet A"}]' },
				DEVNET,
				LOCAL_CHAINS,
			),
			[{ chainId: 31337, name: "Devnet A" }],
		);
	});
});
