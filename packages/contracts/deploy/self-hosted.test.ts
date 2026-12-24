/**
 * Self-hosted mode (deploy/config.ts `activateSelfHosted`, `core --self-hosted`): an operator's own key
 * is the canonical deployer of the one chain their install serves, so a mainnet deploy from that key
 * runs without the wizard. Overrides and contracts recorded elsewhere still gate as before.
 */
import assert from "node:assert/strict";
import { afterEach, describe, test } from "node:test";
import { getAddress, type Hex, type PublicClient } from "viem";
import {
	activateRehearsal,
	activateSelfHosted,
	classDeployer,
	DEPLOYERS,
	isClassDeployer,
	LABELS,
	REHEARSAL_DEPLOYER_ENV,
	resetRehearsal,
	resetSelfHosted,
	selfHostedDeployerAddress,
} from "./config";
import { create3Address } from "./create3";
import {
	CORE_KEYS,
	deviationGate,
	placements,
	planCore,
	undeclaredDeviations,
	upgradeDeviation,
} from "./plan";
import {
	assertRoleAdminNotDeployer,
	selfHostedProblem,
	selfHostedRecordProblem,
} from "./preflight";
import { activateRecordedSelfHosted, type DeploymentRecord } from "./records";

const OWN_KEY = getAddress("0x4000000000000000000000000000000000000004");

/** A chain with no Giano contract yet. */
const emptyChain = {
	getCode: async () => "0x" as Hex,
} as unknown as PublicClient;

afterEach(() => {
	resetSelfHosted();
	resetRehearsal();
});

describe("activateSelfHosted", () => {
	test("makes the operator's key the canonical deployer of every non-local class", () => {
		assert.equal(selfHostedDeployerAddress(), null);
		assert.equal(activateSelfHosted(OWN_KEY), OWN_KEY);
		assert.equal(classDeployer("mainnet"), OWN_KEY);
		assert.equal(classDeployer("testnet"), OWN_KEY);
		assert.equal(classDeployer("local"), DEPLOYERS.local);
	});

	test("leaves the canonical deployers alone when it is not active", () => {
		assert.equal(classDeployer("mainnet"), DEPLOYERS.mainnet);
		assert.equal(classDeployer("testnet"), DEPLOYERS.testnet);
	});

	test("keeps the role admin off the operator's deployer", () => {
		activateSelfHosted(OWN_KEY);
		assert.equal(isClassDeployer(OWN_KEY), true);
		assert.throws(
			() => assertRoleAdminNotDeployer(OWN_KEY, null, false),
			/is a deployer key/,
		);
	});

	test("refuses a Giano canonical deployer", () => {
		const testnet = DEPLOYERS.testnet;
		assert.ok(testnet);
		assert.throws(
			() => activateSelfHosted(testnet),
			/is a Giano canonical deployer/,
		);
		assert.throws(
			() => activateSelfHosted(DEPLOYERS.local),
			/is a Giano canonical deployer/,
		);
		assert.equal(selfHostedDeployerAddress(), null);
	});

	test("refuses to run during a rehearsal", async () => {
		const fork = {
			request: async () => ({
				forkConfig: { forkUrl: "https://sepolia.base.org" },
			}),
		};
		await activateRehearsal(fork, {
			[REHEARSAL_DEPLOYER_ENV]: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
		});
		assert.throws(() => activateSelfHosted(OWN_KEY), /during a rehearsal/);
	});
});

/** A mainnet record, marked self-hosted by `core --self-hosted` unless the test says otherwise. */
function record(fields: Partial<DeploymentRecord> = {}): DeploymentRecord {
	return {
		chainId: 19937,
		network: "mainnet",
		deployer: OWN_KEY,
		selfHosted: true,
		contracts: {},
		upgrades: [],
		...fields,
	};
}

describe("activateRecordedSelfHosted", () => {
	test("activates nothing for a record that is not marked, as a record written before the field existed", () => {
		const { selfHosted: _, ...old } = record();
		assert.equal(activateRecordedSelfHosted(old), null);
		assert.equal(
			activateRecordedSelfHosted(record({ selfHosted: false })),
			null,
		);
		assert.equal(selfHostedDeployerAddress(), null);
		assert.equal(classDeployer("mainnet"), DEPLOYERS.mainnet);
	});

	test("makes a marked record's deployer the canonical deployer of the chain's class", () => {
		assert.equal(activateRecordedSelfHosted(record()), OWN_KEY);
		assert.equal(classDeployer("mainnet"), OWN_KEY);
	});

	test("refuses a marked record with no deployer", () => {
		assert.throws(
			() => activateRecordedSelfHosted(record({ deployer: null })),
			/marked self-hosted but names no deployer/,
		);
		assert.equal(selfHostedDeployerAddress(), null);
	});

	test("refuses a marked record that names a Giano canonical deployer", () => {
		for (const deployer of [DEPLOYERS.testnet, DEPLOYERS.local]) {
			assert.ok(deployer);
			assert.throws(
				() => activateRecordedSelfHosted(record({ deployer })),
				/marked self-hosted: .*is a Giano canonical deployer/,
			);
		}
		assert.equal(selfHostedDeployerAddress(), null);
	});

	test("refuses a marked record during a rehearsal", async () => {
		await activateRehearsal(
			{
				request: async () => ({
					forkConfig: { forkUrl: "https://sepolia.base.org" },
				}),
			},
			{
				[REHEARSAL_DEPLOYER_ENV]: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
			},
		);
		assert.throws(
			() => activateRecordedSelfHosted(record()),
			/marked self-hosted: .*during a rehearsal/,
		);
		assert.equal(selfHostedDeployerAddress(), null);
	});
});

describe("selfHostedProblem", () => {
	test("accepts core on a remote chain with a key", () => {
		assert.equal(
			selfHostedProblem({ command: "core", local: false, signer: OWN_KEY }),
			undefined,
		);
	});

	test("refuses any other command, which reads the deployer from the record", () => {
		for (const command of ["timelock", "handoff", "upgrade", "testing"])
			assert.match(
				selfHostedProblem({ command, local: false, signer: OWN_KEY }) ?? "",
				/for `core` only: every other command reads the self-hosted deployer from the deployment record/,
			);
	});

	test("refuses a local chain", () => {
		assert.match(
			selfHostedProblem({ command: "core", local: true, signer: OWN_KEY }) ??
				"",
			/local chain/,
		);
	});

	test("refuses a run without a key", () => {
		assert.match(
			selfHostedProblem({ command: "core", local: false }) ?? "",
			/needs CANONICAL_DEPLOYER_PRIVATE_KEY/,
		);
	});
});

describe("selfHostedRecordProblem", () => {
	const file = "deployments/19937.json";

	test("accepts a record with no deployer yet, or one the key wrote", () => {
		assert.equal(
			selfHostedRecordProblem({ deployer: null }, OWN_KEY, file),
			undefined,
		);
		assert.equal(
			selfHostedRecordProblem(
				{ deployer: OWN_KEY.toLowerCase() as typeof OWN_KEY },
				OWN_KEY,
				file,
			),
			undefined,
		);
	});

	test("refuses a record another deployer wrote", () => {
		const testnet = DEPLOYERS.testnet;
		assert.ok(testnet);
		assert.match(
			selfHostedRecordProblem({ deployer: testnet }, OWN_KEY, file) ?? "",
			new RegExp(`${file} was written by deployer ${testnet}, not ${OWN_KEY}`),
		);
	});

	const entry = (deployer: typeof OWN_KEY, label: string) => ({
		address: create3Address(deployer, label),
		label,
		release: "9.4.0",
		codehash: `0x${"00".repeat(32)}` as Hex,
	});

	test("refuses a record with no deployer that lists another deployer's contracts", () => {
		const testnet = DEPLOYERS.testnet;
		assert.ok(testnet);
		const problem = selfHostedRecordProblem(
			{
				deployer: null,
				contracts: {
					factory: entry(OWN_KEY, LABELS.factory),
					paymasterProxy: entry(testnet, LABELS.paymasterProxy),
				},
				upgrades: [],
			},
			OWN_KEY,
			file,
		);
		assert.match(
			problem ?? "",
			new RegExp(
				`${file} names no deployer but lists paymasterProxy at ${create3Address(testnet, LABELS.paymasterProxy)}, which is not ${OWN_KEY}'s CREATE3 address`,
			),
		);
	});

	test("refuses a record with no deployer whose upgrade target another deployer deployed", () => {
		const testnet = DEPLOYERS.testnet;
		assert.ok(testnet);
		const label = `${LABELS.paymasterImplementation}@v2`;
		assert.match(
			selfHostedRecordProblem(
				{
					deployer: null,
					contracts: {},
					upgrades: [
						{ ...entry(testnet, label), of: "paymasterImplementation" },
					],
				},
				OWN_KEY,
				file,
			) ?? "",
			/names no deployer but lists paymasterImplementation/,
		);
	});

	test("accepts a record with no deployer whose contracts sit at the key's own addresses or at the profile's overrides", () => {
		const elsewhere = getAddress("0x5000000000000000000000000000000000000005");
		const contracts = Object.fromEntries(
			CORE_KEYS.map((key) => [key, entry(OWN_KEY, LABELS[key])]),
		);
		contracts.factory = {
			...entry(OWN_KEY, LABELS.factory),
			address: elsewhere,
		};
		const record = { deployer: null, contracts, upgrades: [] };
		assert.match(
			selfHostedRecordProblem(record, OWN_KEY, file) ?? "",
			/lists factory/,
		);
		assert.equal(
			selfHostedRecordProblem(record, OWN_KEY, file, { factory: elsewhere }),
			undefined,
		);
		const { factory: _, ...own } = contracts;
		assert.equal(
			selfHostedRecordProblem(
				{ deployer: null, contracts: own, upgrades: [] },
				OWN_KEY,
				file,
			),
			undefined,
		);
	});
});

describe("a mainnet plan for the operator's own key", () => {
	test("without self-hosted mode, core cannot sign: the mainnet deployer is not configured", async () => {
		assert.equal(DEPLOYERS.mainnet, null, "update this test once it is");
		const plan = await planCore(emptyChain, {
			network: "mainnet",
			signer: OWN_KEY,
		});
		assert.match(
			plan.blockers.join("\n"),
			/canonical deployer is not configured/,
		);
	});

	test("in self-hosted mode, it plans the key's own addresses with no blocker and no deviation", async () => {
		activateSelfHosted(OWN_KEY);
		const plan = await planCore(emptyChain, {
			network: "mainnet",
			signer: OWN_KEY,
		});
		assert.deepEqual(plan.blockers, []);
		assert.deepEqual(plan.deviations, []);
		for (const contract of plan.contracts) {
			assert.equal(
				contract.actual,
				create3Address(OWN_KEY, LABELS[contract.key]),
			);
			assert.equal(contract.expected, contract.actual);
		}
		assert.equal(plan.contracts.length, CORE_KEYS.length);
		assert.deepEqual(
			deviationGate(plan, "chain-19937", { interactive: false, signs: true }),
			{ kind: "none" },
		);
	});

	test("in self-hosted mode, an override is still a deviation the mainnet gate refuses", async () => {
		activateSelfHosted(OWN_KEY);
		const override = getAddress("0x5000000000000000000000000000000000000005");
		const plan = await planCore(emptyChain, {
			network: "mainnet",
			signer: OWN_KEY,
			overrides: { factory: override },
		});
		assert.deepEqual(
			plan.deviations.map((d) => [d.key, d.reason]),
			[["factory", "override"]],
		);
		assert.equal(
			deviationGate(plan, "chain-19937", { interactive: false, signs: true })
				.kind,
			"refuse",
		);
	});
});

describe("an upgrade on a self-hosted mainnet", () => {
	const label = `${LABELS.paymasterImplementation}@v9`;

	test("the recorded deployer's key upgrades with no deviation", () => {
		activateRecordedSelfHosted(record());
		assert.deepEqual(
			upgradeDeviation(
				"mainnet",
				classDeployer("mainnet"),
				OWN_KEY,
				"paymasterImplementation",
				label,
			),
			{ kind: "none" },
		);
	});

	test("another key is refused, and the refusal names the recorded deployer", () => {
		activateRecordedSelfHosted(record());
		const other = getAddress("0x6000000000000000000000000000000000000006");
		const check = upgradeDeviation(
			"mainnet",
			classDeployer("mainnet"),
			other,
			"paymasterImplementation",
			label,
		);
		assert.equal(check.kind, "refuse");
		assert.ok(check.kind === "refuse");
		assert.match(
			check.reason,
			new RegExp(`This chain is self-hosted: load the key of ${OWN_KEY}`),
		);
		assert.doesNotMatch(check.reason, /1Password/);
	});
});

describe("the doctor on a self-hosted mainnet", () => {
	test("addresses at the recorded deployer's CREATE3 addresses are deterministic, with no undeclared deviation", () => {
		const marked = record();
		activateRecordedSelfHosted(marked);
		const inUse = Object.fromEntries(
			CORE_KEYS.map((key) => [key, create3Address(OWN_KEY, LABELS[key])]),
		);
		// What scripts/doctor/placement.ts reportPlacement does for a mainnet profile.
		const inUsePlacements = placements(
			inUse,
			classDeployer("mainnet"),
			marked.upgrades,
		);
		assert.equal(inUsePlacements.length, CORE_KEYS.length);
		assert.ok(inUsePlacements.every((p) => p.deterministic));
		assert.deepEqual(
			undeclaredDeviations(inUsePlacements, marked, { confirmedOnly: true }),
			[],
		);
	});
});
