import assert from "node:assert";
import {
	type Address,
	getContractAddress,
	type Hex,
	keccak256,
	parseEther,
} from "viem";
import {
	entryPoint09Abi,
	getUserOperationHash,
	toPackedUserOperation,
} from "viem/account-abstraction";
import { privateKeyToAccount } from "viem/accounts";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
	anvilAvailable,
	type Bundler,
	type Devnet,
	executeCall,
	KEYS,
	rpc,
	startBundler,
	startDevnet,
} from "./harness.js";
import { createOps, stubSignature } from "./ops.js";

/** The `giano_executors` answer, as the RPC server builds it. */
type ExecutorsAnswer = {
	gasPriceWei: Hex;
	laneStuckAfterSeconds: Hex;
	executors: {
		address: Address;
		balanceWei: Hex;
		busy: boolean;
		busySince: Hex | null;
		latestNonce: Hex;
	}[];
};

/**
 * The bundler end to end against anvil: the same JSON-RPC calls wallet-api makes, an account
 * deployed by its first operation, sponsorship through a paymaster, and the executor's own
 * economics — it must never pay more for a transaction than the EntryPoint reimburses it.
 */

const executor = privateKeyToAccount(KEYS.executor);
const recipient: Address = "0x000000000000000000000000000000000000dEaD";

describe.skipIf(!anvilAvailable)("bundler against anvil", () => {
	let devnet: Devnet;
	let bundler: Bundler;

	beforeAll(async () => {
		devnet = await startDevnet();
		bundler = await startBundler(devnet);
	});
	afterAll(async () => {
		await bundler?.stop();
		devnet?.stop();
	});

	const ops = () => createOps(devnet, bundler.url);
	const draft = (...args: Parameters<ReturnType<typeof createOps>["draft"]>) =>
		ops().draft(...args);
	const prepare = (
		...args: Parameters<ReturnType<typeof createOps>["prepare"]>
	) => ops().prepare(...args);
	const waitForReceipt = (hash: Hex) => ops().waitForReceipt(hash);

	it("answers the configuration methods locally", async () => {
		expect((await rpc(bundler.url, "eth_chainId")).result).toBe("0x7a69");
		expect((await rpc(bundler.url, "eth_supportedEntryPoints")).result).toEqual(
			[devnet.entryPoint],
		);
		expect(
			(await rpc(bundler.url, "pimlico_getUserOperationGasPrice")).error?.code,
		).toBe(-32601);
	});

	it("reports its executor with the balance and nonces the chain holds", async () => {
		const { result } = await rpc<ExecutorsAnswer>(
			bundler.url,
			"giano_executors",
		);
		assert(result, "giano_executors returned no result");
		const [lane] = result.executors;
		expect(result.executors).toHaveLength(1);
		expect(lane.address).toBe(executor.address);
		expect(BigInt(lane.balanceWei)).toBe(
			await devnet.client.getBalance({ address: executor.address }),
		);
		expect(Number(lane.latestNonce)).toBe(
			await devnet.client.getTransactionCount({ address: executor.address }),
		);
		expect(lane.busy).toBe(false);
		expect(lane.busySince).toBeNull();
		expect(Number(result.laneStuckAfterSeconds)).toBeGreaterThan(0);
		expect(BigInt(result.gasPriceWei)).toBeGreaterThan(0n);
		// the real executor's key is not in the answer
		expect(JSON.stringify(result).toLowerCase()).not.toContain(
			KEYS.executor.slice(2).toLowerCase(),
		);
	});

	it("matches v0.9 EIP-712 hashing on chain and rejects a v0.7 signature", async () => {
		const { op, hash } = await prepare(900n, "0x", true);
		const userOperation = ops().toOp(op);
		expect(
			await devnet.client.readContract({
				address: devnet.entryPoint,
				abi: entryPoint09Abi,
				functionName: "getUserOpHash",
				args: [toPackedUserOperation(userOperation)],
			}),
		).toBe(hash);
		const legacyHash = getUserOperationHash({
			chainId: devnet.chainId,
			entryPointAddress: devnet.entryPoint,
			entryPointVersion: "0.7",
			userOperation,
		});
		expect(legacyHash).not.toBe(hash);
		const owner = privateKeyToAccount(KEYS.owner);
		const signature = await owner.sign({ hash: legacyHash });
		expect(
			(
				await rpc(bundler.url, "eth_sendUserOperation", [
					{ ...op, signature },
					devnet.entryPoint,
				])
			).error?.message,
		).toMatch(/AA24/);
	});

	it("deploys a self-funded account with its first operation, and the executor is reimbursed", async () => {
		const salt = 1n;
		const { op: drafted } = { op: await draft(salt, "0x", false) };
		await devnet.test.setBalance({
			address: drafted.sender as Address,
			value: parseEther("1"),
		});

		const { op, hash } = await prepare(
			salt,
			executeCall(recipient, parseEther("0.01")),
		);
		const before = await devnet.client.getBalance({
			address: executor.address,
		});
		const sent = await rpc(bundler.url, "eth_sendUserOperation", [
			op,
			devnet.entryPoint,
		]);
		expect(sent).toMatchObject({ result: hash });

		const receipt = await waitForReceipt(hash);
		expect(receipt).toMatchObject({
			userOpHash: hash,
			sender: op.sender,
			nonce: "0x0",
			success: true,
			receipt: {
				status: "0x1",
				from: executor.address.toLowerCase(),
				to: devnet.entryPoint.toLowerCase(),
			},
		});
		expect(receipt).not.toHaveProperty("paymaster");
		expect(receipt.logs.length).toBeGreaterThan(0);
		expect(
			await devnet.client.getBalance({ address: recipient }),
		).toBeGreaterThanOrEqual(parseEther("0.01"));

		const after = await devnet.client.getBalance({ address: executor.address });
		expect(after).toBeGreaterThanOrEqual(before);

		const byHash = await rpc(bundler.url, "eth_getUserOperationByHash", [hash]);
		expect(byHash.result).toMatchObject({
			entryPoint: devnet.entryPoint,
			transactionHash: receipt.receipt.transactionHash,
			userOperation: {
				sender: op.sender,
				nonce: "0x0",
				factory: devnet.factory,
				signature: op.signature,
			},
		});
	});

	it("submits a sponsored operation for an account with no balance at all", async () => {
		const { op, hash } = await prepare(2n, executeCall(recipient, 0n), true);
		expect(
			await devnet.client.getBalance({ address: op.sender as Address }),
		).toBe(0n);
		const deposit = await devnet.client.readContract({
			address: devnet.entryPoint,
			abi: entryPoint09Abi,
			functionName: "balanceOf",
			args: [devnet.paymaster],
		});
		const before = await devnet.client.getBalance({
			address: executor.address,
		});

		expect(
			(await rpc(bundler.url, "eth_sendUserOperation", [op, devnet.entryPoint]))
				.result,
		).toBe(hash);
		const receipt = await waitForReceipt(hash);
		expect(receipt).toMatchObject({
			success: true,
			paymaster: devnet.paymaster,
		});

		const charged =
			deposit -
			(await devnet.client.readContract({
				address: devnet.entryPoint,
				abi: entryPoint09Abi,
				functionName: "balanceOf",
				args: [devnet.paymaster],
			}));
		expect(charged).toBe(BigInt(receipt.actualGasCost));
		expect(
			await devnet.client.getBalance({ address: executor.address }),
		).toBeGreaterThanOrEqual(before);
	});

	it("reports a call that would revert during estimation, with its reason", async () => {
		// A transfer of more than the account holds reverts inside execute().
		const op = await draft(
			1n,
			executeCall(recipient, parseEther("1000")),
			false,
		);
		const estimate = await rpc(bundler.url, "eth_estimateUserOperationGas", [
			op,
			devnet.entryPoint,
		]);
		expect(estimate.error?.code).toBe(-32521);
		expect(estimate.error?.message).toMatch(/reverted during simulation/);
	});

	it("estimates a first operation on an RPC without the SenderCreator, from its state override", async () => {
		// The devnet deploys the EntryPoint canonically, so its SenderCreator exists; remove it to
		// exercise the patched senderCreatorCode the estimator always supplies.
		const senderCreator = getContractAddress({
			from: devnet.entryPoint,
			nonce: 1n,
		});
		const code = await devnet.client.getCode({ address: senderCreator });
		assert(code && code !== "0x", "the SenderCreator has no code to remove");
		await devnet.test.setCode({ address: senderCreator, bytecode: "0x" });
		try {
			const op = await draft(951n, executeCall(recipient, 0n), false);
			expect(op.factory).toBe(devnet.factory);
			// Self-funded, so the final real-price validation passes too.
			await devnet.test.setBalance({
				address: op.sender as Address,
				value: parseEther("1"),
			});
			const estimate = await rpc(bundler.url, "eth_estimateUserOperationGas", [
				op,
				devnet.entryPoint,
			]);
			expect(estimate.error).toBeUndefined();
		} finally {
			await devnet.test.setCode({ address: senderCreator, bytecode: code });
		}
	});

	it("refuses what the EntryPoint would refuse, with Alto's codes", async () => {
		const { op } = await prepare(1n, executeCall(recipient, 1n));

		const badSignature = await rpc(bundler.url, "eth_sendUserOperation", [
			{ ...op, signature: stubSignature },
			devnet.entryPoint,
		]);
		expect(badSignature.error).toMatchObject({ code: -32507 });
		expect(badSignature.error?.message).toMatch(/AA24/);

		const lowPvg = await rpc(bundler.url, "eth_sendUserOperation", [
			{ ...op, preVerificationGas: "0x5208" },
			devnet.entryPoint,
		]);
		expect(lowPvg.error).toMatchObject({ code: -32500 });
		expect(lowPvg.error?.message).toMatch(/preVerificationGas is not enough/);

		const cheap = await rpc(bundler.url, "eth_sendUserOperation", [
			{ ...op, maxFeePerGas: "0x1", maxPriorityFeePerGas: "0x1" },
			devnet.entryPoint,
		]);
		expect(cheap.error).toMatchObject({ code: -32602 });
		expect(cheap.error?.message).toMatch(/maxFeePerGas must be at least/);

		const otherEntryPoint = await rpc(bundler.url, "eth_sendUserOperation", [
			op,
			recipient,
		]);
		expect(otherEntryPoint.error).toMatchObject({ code: -32602 });

		const sent = await rpc<Hex>(bundler.url, "eth_sendUserOperation", [
			op,
			devnet.entryPoint,
		]);
		assert(sent.result, "eth_sendUserOperation returned no hash");
		await waitForReceipt(sent.result);
		// The same nonce again, now used.
		const { op: replay } = {
			op: { ...op, callData: executeCall(recipient, 2n) },
		};
		const reused = await rpc(bundler.url, "eth_sendUserOperation", [
			replay,
			devnet.entryPoint,
		]);
		expect(reused.error?.message).toMatch(/AA2[45]/);
	});

	it("refuses a factory that is not the chain's own, and spends nothing on it", async () => {
		// A signed, sponsored first operation of a fresh account, renamed to another factory with
		// code on the chain (the paymaster stands in for one): it never reaches a simulation.
		const { op } = await prepare(7n, executeCall(recipient, 0n), true);
		expect(op.factory).toBe(devnet.factory);
		const nonceBefore = await devnet.client.getTransactionCount({
			address: executor.address,
		});
		const refused = await rpc(bundler.url, "eth_sendUserOperation", [
			{ ...op, factory: devnet.paymaster },
			devnet.entryPoint,
		]);
		expect(refused.error).toEqual({
			code: -32602,
			message: `factory ${devnet.paymaster} is not this chain's wallet factory`,
		});
		expect(bundler.submitter.pending()).toBe(0);
		expect(
			await devnet.client.getTransactionCount({ address: executor.address }),
		).toBe(nonceBefore);
	});

	it("is idempotent for an operation it already has", async () => {
		const { op, hash } = await prepare(1n, executeCall(recipient, 3n));
		const [first, second] = await Promise.all([
			rpc(bundler.url, "eth_sendUserOperation", [op, devnet.entryPoint]),
			rpc(bundler.url, "eth_sendUserOperation", [op, devnet.entryPoint]),
		]);
		expect(first.result).toBe(hash);
		expect(second.result).toBe(hash);
		await waitForReceipt(hash);
		expect(bundler.submitter.get(hash)?.transactions).toHaveLength(1);
	});

	it("answers null for an operation it has never seen", async () => {
		const unknown = keccak256("0x1234");
		expect(
			(await rpc(bundler.url, "eth_getUserOperationReceipt", [unknown])).result,
		).toBeNull();
		expect(
			(await rpc(bundler.url, "eth_getUserOperationByHash", [unknown])).result,
		).toBeNull();
	});

	it("finds a receipt from the chain after a restart", async () => {
		const { op, hash } = await prepare(1n, executeCall(recipient, 4n));
		await rpc(bundler.url, "eth_sendUserOperation", [op, devnet.entryPoint]);
		const receipt = await waitForReceipt(hash);

		const restarted = await startBundler(devnet);
		try {
			expect(restarted.submitter.get(hash)).toBeUndefined();
			expect(
				(await rpc(restarted.url, "eth_getUserOperationReceipt", [hash]))
					.result,
			).toEqual(receipt);
			expect(
				(await rpc(restarted.url, "eth_getUserOperationByHash", [hash])).result,
			).toMatchObject({ transactionHash: receipt.receipt.transactionHash });
		} finally {
			await restarted.stop();
		}
	});

	describe("a transaction that is not mined", () => {
		let slow: Bundler;
		beforeAll(async () => {
			slow = await startBundler(devnet, {
				resubmitTimeoutMs: 300,
				maxReplacements: 1,
			});
			await devnet.test.setAutomine(false);
		});
		afterAll(async () => {
			await devnet.test.setAutomine(true);
			await slow.stop();
		});

		it("is sent again at the operation's own fees, never re-priced above them, before it is cancelled", async () => {
			const { op, hash } = await prepare(1n, executeCall(recipient, 5n));
			expect(
				(await rpc(slow.url, "eth_sendUserOperation", [op, devnet.entryPoint]))
					.result,
			).toBe(hash);
			await until(() => slow.submitter.get(hash)?.status === "failed");
			expect(slow.submitter.get(hash)?.transactions).toHaveLength(1);
			await devnet.test.mine({ blocks: 1 });
			expect(
				(await rpc(slow.url, "eth_getUserOperationReceipt", [hash])).result,
			).toBeNull();
		});

		it("is cancelled once the re-sends are exhausted, which frees the executor nonce", async () => {
			const { op, hash } = await prepare(1n, executeCall(recipient, 6n));
			await rpc(slow.url, "eth_sendUserOperation", [op, devnet.entryPoint]);
			await until(() => slow.submitter.get(hash)?.status === "failed");
			await devnet.test.mine({ blocks: 1 });
			const nonce = await devnet.client.getTransactionCount({
				address: executor.address,
				blockTag: "latest",
			});
			expect(
				await devnet.client.getTransactionCount({
					address: executor.address,
					blockTag: "pending",
				}),
			).toBe(nonce);
			expect(
				(await rpc(slow.url, "eth_getUserOperationReceipt", [hash])).result,
			).toBeNull();
		});
	});
});

async function until<T>(
	probe: () => T | Promise<T>,
	timeoutMs = 10_000,
): Promise<NonNullable<T>> {
	const deadline = Date.now() + timeoutMs;
	for (;;) {
		const value = await probe();
		if (value) return value as NonNullable<T>;
		if (Date.now() > deadline) throw new Error("timed out");
		await new Promise((resolve) => setTimeout(resolve, 50));
	}
}
