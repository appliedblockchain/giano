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
import { CORE_KEYS, deviationGate, planCore } from "./plan";
import { assertRoleAdminNotDeployer, selfHostedProblem } from "./preflight";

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

describe("selfHostedProblem", () => {
	test("accepts core on a remote chain with a key", () => {
		assert.equal(
			selfHostedProblem({ command: "core", local: false, signer: OWN_KEY }),
			undefined,
		);
	});

	test("refuses any other command", () => {
		for (const command of ["timelock", "handoff", "upgrade", "testing"])
			assert.match(
				selfHostedProblem({ command, local: false, signer: OWN_KEY }) ?? "",
				/for `core` only/,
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
			/needs DEPLOYER_PRIVATE_KEY/,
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
