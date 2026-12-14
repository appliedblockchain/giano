import type { AddressInfo } from "node:net";
import { pino } from "pino";
import {
	type Address,
	type Hex,
	hexToBytes,
	isAddressEqual,
	type LocalAccount,
	toHex,
} from "viem";
import {
	generatePrivateKey,
	privateKeyToAccount,
	toAccount,
} from "viem/accounts";
import { afterEach, describe, expect, it } from "vitest";
import { ERROR_CODES } from "../src/errors.js";
import {
	KeyServiceError,
	KMS_PROBE_DIGEST,
	type LaneSet,
	localLanes,
	resolveLanes,
} from "../src/lanes.js";
import { createMetrics } from "../src/metrics.js";
import type { ChainRegistry } from "../src/registry.js";
import {
	createMethods,
	createRpcServer,
	handleJsonRpc,
	type RpcContext,
} from "../src/rpc.js";
import { createSubmitter, type Submitter } from "../src/submitter.js";
import type { UserOp } from "../src/userop.js";
import {
	FakeKmsKey,
	type FakeNode,
	fakeNode,
	keyRef,
	recordingLogger,
	until,
	userOp,
} from "./lane-fakes.js";

/**
 * Executor lane availability (OpenSpec `hsm-signing-keys`, task 3.4, design D5): the real lane set
 * and submitter over fake KMS keys and a fake node. A KMS key that does not sign takes its lane out
 * of service on every chain, never the process, and the background check returns it.
 */

const ENTRY_POINT: Address = "0x433709009B8330FDa32311DF1C2AFA402eD8D009";
const CHAIN_ID = 84532;
const OTHER_CHAIN_ID = 11155111;
/** The KMS call deadline in these tests: a key in `hang` mode misses it quickly. */
const DEADLINE_MS = 50;

const cleanups: Array<() => void> = [];
afterEach(() => {
	for (const cleanup of cleanups.splice(0)) cleanup();
});

/** One KMS lane per fake key, resolved as at boot. */
async function kmsLanes(keys: FakeKmsKey[]) {
	const { log, entries } = recordingLogger();
	const refs = keys.map((_, index) => keyRef(index + 1));
	const lanes = await resolveLanes(
		refs.map((ref) => ({ kind: "hsm" as const, keyRef: ref })),
		{
			providerFor: (ref) => keys[refs.indexOf(ref)],
			deadlineMs: DEADLINE_MS,
			log,
		},
	);
	cleanups.push(() => lanes.stop());
	return { lanes, log, entries };
}

/** One chain's submitter over the shared lanes and its own fake node. */
function chain(
	lanes: LaneSet,
	options: {
		chainId?: number;
		resubmitTimeoutMs?: number;
		maxReplacements?: number;
		log?: ReturnType<typeof recordingLogger>["log"];
	} = {},
): { node: FakeNode; submitter: Submitter } {
	const node = fakeNode(ENTRY_POINT);
	const submitter = createSubmitter({
		client: node.client,
		chainId: options.chainId ?? CHAIN_ID,
		chainType: "default",
		entryPoint: ENTRY_POINT,
		lanes,
		resubmitTimeoutMs: options.resubmitTimeoutMs ?? 60_000,
		maxReplacements: options.maxReplacements ?? 2,
		pollIntervalMs: 5,
		log: options.log ?? pino({ level: "silent" }),
		metrics: createMetrics(),
	});
	cleanups.push(() => {
		// Settle every watched transaction, so no watch loop outlives its test.
		for (const transaction of [...node.sent]) node.mine(transaction);
		submitter.stop();
	});
	return { node, submitter };
}

const laneOf = (lanes: LaneSet, address: Address) => {
	const lane = lanes.list().find((item) => item.address === address);
	if (!lane) throw new Error(`no lane for ${address}`);
	return lane;
};

/** Resolves once the promise settles either way: true when it did within `ms`. */
const settlesWithin = (promise: Promise<unknown>, ms: number) =>
	Promise.race([
		promise.then(
			() => true,
			() => true,
		),
		new Promise<boolean>((resolve) => setTimeout(() => resolve(false), ms)),
	]);

/** `/health` of a bundler serving one ready chain over these lanes. */
async function health(lanes: LaneSet) {
	const registry = {
		all: () => [
			{
				config: {
					chainId: CHAIN_ID,
					name: "base-sepolia",
					entryPoint: ENTRY_POINT,
				},
				status: "ready",
				services: { chainType: "default", submitter: { pending: () => 0 } },
			},
		],
		lanes,
		get: () => undefined,
		servedChainIds: () => [CHAIN_ID],
	} as unknown as ChainRegistry;
	const server = createRpcServer({
		registry,
		metrics: createMetrics(),
		log: pino({ level: "silent" }),
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	try {
		const { port } = server.address() as AddressInfo;
		const response = await fetch(`http://127.0.0.1:${port}/health`);
		return {
			status: response.status,
			body: (await response.json()) as {
				status: string;
				executors: { address: Address; available: boolean }[];
				pendingLanes: { keyRef: string; available: boolean }[];
			},
		};
	} finally {
		server.close();
	}
}

/** eth_sendUserOperation through the JSON-RPC handler, so the client's error code is the one checked. */
async function rpcSend(submitter: Submitter, op: UserOp) {
	const context = {
		chainId: CHAIN_ID,
		entryPoint: ENTRY_POINT,
		submitter,
		estimator: {},
		lookup: {},
		metrics: createMetrics(),
		log: pino({ level: "silent" }),
	} as unknown as RpcContext;
	const wire = Object.fromEntries(
		Object.entries(op).map(([field, value]) => [
			field,
			typeof value === "bigint" ? toHex(value) : value,
		]),
	);
	return handleJsonRpc(context, createMethods(context), {
		jsonrpc: "2.0",
		id: 1,
		method: "eth_sendUserOperation",
		params: [wire, ENTRY_POINT],
	});
}

describe("a key-service failure takes a lane out of service, not the process", () => {
	it("serves with the other two lanes when one of three keys cannot be reached, and lists that lane as unavailable", async () => {
		const keys = [new FakeKmsKey(), new FakeKmsKey(), new FakeKmsKey()];
		const { lanes } = await kmsLanes(keys);
		const { node, submitter } = chain(lanes);
		keys[0].mode = "down";

		await submitter.send(userOp(10n));
		await submitter.send(userOp(20n));

		expect(node.sent.map((transaction) => transaction.from)).toEqual([
			keys[1].address,
			keys[2].address,
		]);
		const status = await submitter.executorStatus();
		expect(
			status.executors.map((lane) => [lane.address, lane.available]),
		).toEqual([
			[keys[0].address, false],
			[keys[1].address, true],
			[keys[2].address, true],
		]);
		const answer = await health(lanes);
		expect(answer.status).toBe(200);
		expect(answer.body.status).toBe("ok");
		expect(answer.body.executors).toEqual([
			{ address: keys[0].address, available: false },
			{ address: keys[1].address, available: true },
			{ address: keys[2].address, available: true },
		]);
	});

	it.each([
		["refuses to sign", "refuse-sign"],
		["does not answer within the deadline", "hang"],
	] as const)(
		"submits the operation on another lane when KMS %s, and marks the first lane unavailable",
		async (_, mode) => {
			const keys = [new FakeKmsKey(), new FakeKmsKey()];
			const { lanes, entries } = await kmsLanes(keys);
			const { node, submitter } = chain(lanes);
			keys[0].mode = mode;

			const hash = await submitter.send(userOp(10n));

			expect(node.sent).toHaveLength(1);
			expect(node.sent[0].from).toBe(keys[1].address);
			expect(submitter.get(hash)?.status).toBe("submitted");
			expect(laneOf(lanes, keys[0].address).available).toBe(false);
			expect(entries).toContainEqual(
				expect.objectContaining({
					level: 50,
					msg: "executor lane out of service: its KMS key did not sign",
					keyRef: keyRef(1),
				}),
			);
		},
	);

	it("keeps running when no key can be reached: /health answers 503, a new operation fails at once with the internal error, and the lanes return when their keys answer", async () => {
		const keys = [new FakeKmsKey(), new FakeKmsKey()];
		const { lanes } = await kmsLanes(keys);
		const { node, submitter } = chain(lanes);
		for (const key of keys) key.mode = "down";

		// The first operation finds both keys down: the first lane, then the one retry.
		await expect(submitter.send(userOp(10n))).rejects.toBeInstanceOf(
			KeyServiceError,
		);
		expect(lanes.anyAvailable()).toBe(false);

		// A new operation fails at once: no KMS call, no wait for a lane.
		const signed = keys.map((key) => key.digests.length);
		expect(await rpcSend(submitter, userOp(20n))).toMatchObject({
			error: {
				code: ERROR_CODES.internal,
				message: expect.stringContaining("no executor lane in service"),
			},
		});
		expect(keys.map((key) => key.digests.length)).toEqual(signed);
		expect(node.sent).toEqual([]);
		const down = await health(lanes);
		expect(down.status).toBe(503);
		expect(down.body.status).toBe("no-executor-lane");
		expect(down.body.executors.every((lane) => !lane.available)).toBe(true);

		for (const key of keys) key.mode = "ok";
		await lanes.check();

		expect(lanes.list().every((lane) => lane.available)).toBe(true);
		expect((await health(lanes)).status).toBe(200);
		await submitter.send(userOp(30n));
		expect(node.sent).toHaveLength(1);
	});

	it("fails at once, with the internal error, an operation that would queue behind its predecessor while no lane is in service", async () => {
		const key = new FakeKmsKey();
		const { lanes } = await kmsLanes([key]);
		const { node, submitter } = chain(lanes, {
			resubmitTimeoutMs: 30,
			maxReplacements: 100,
		});
		// Both through JSON-RPC, so the two operations carry the sender in the same form.
		const { result: predecessor } = (await rpcSend(submitter, userOp(10n))) as {
			result: Hex;
		};
		key.mode = "down";
		await until(
			() => !lanes.anyAvailable(),
			"the only lane out of service on its re-pricing",
		);

		// The sender's next nonce: it would wait for its predecessor, which is still submitted.
		expect(await rpcSend(submitter, userOp(11n))).toMatchObject({
			error: {
				code: ERROR_CODES.internal,
				message: expect.stringContaining("no executor lane in service"),
			},
		});
		expect(submitter.get(predecessor)?.status).toBe("submitted");
		expect(submitter.pending()).toBe(1);
		expect(node.sent).toHaveLength(1);
	});

	it("refuses the waiting operations when the last available lane goes out of service", async () => {
		const key = new FakeKmsKey();
		const { lanes } = await kmsLanes([key]);
		const { node, submitter } = chain(lanes, {
			resubmitTimeoutMs: 30,
			maxReplacements: 100,
		});
		await submitter.send(userOp(10n));
		const waiting = submitter.send(userOp(20n));
		key.mode = "down";

		// The lane's next re-pricing is not signed, so the lane goes out of service.
		await expect(waiting).rejects.toMatchObject({
			code: ERROR_CODES.internal,
			message: expect.stringContaining("no executor lane in service"),
		});
		expect(node.sent.every((transaction) => transaction.nonce === 0)).toBe(
			true,
		);
	});

	it("gives a returning lane to the first waiting operation on each chain", async () => {
		const keys = [new FakeKmsKey(), new FakeKmsKey()];
		const { lanes } = await kmsLanes(keys);
		const first = chain(lanes);
		const second = chain(lanes, { chainId: OTHER_CHAIN_ID });
		keys[0].mode = "down";

		// Lane 1 goes out of service on the first chain's operation; lane 2 is then busy on both chains.
		await first.submitter.send(userOp(10n));
		await second.submitter.send(userOp(10n));
		expect(laneOf(lanes, keys[0].address).available).toBe(false);
		const waiting = [
			first.submitter.send(userOp(20n)),
			second.submitter.send(userOp(20n)),
		];
		expect(await settlesWithin(Promise.race(waiting), 30)).toBe(false);

		keys[0].mode = "ok";
		await lanes.check();
		await Promise.all(waiting);

		for (const { node } of [first, second]) {
			expect(
				node.sent.map((transaction) => [transaction.from, transaction.nonce]),
			).toEqual([
				[keys[1].address, 0],
				[keys[0].address, 0],
			]);
		}
	});

	it("keeps a returning lane with the transaction it still holds, so no operation uses its next nonce until that one settles", async () => {
		const keys = [new FakeKmsKey(), new FakeKmsKey()];
		const { lanes } = await kmsLanes(keys);
		const { node, submitter } = chain(lanes, {
			resubmitTimeoutMs: 30,
			maxReplacements: 100,
		});
		const held = await submitter.send(userOp(10n));
		await submitter.send(userOp(20n));
		expect(node.sent.map((transaction) => transaction.from)).toEqual([
			keys[0].address,
			keys[1].address,
		]);
		keys[0].mode = "down";
		await until(
			() => !laneOf(lanes, keys[0].address).available,
			"lane 1 out of service on its re-pricing",
		);
		const waiting = submitter.send(userOp(30n));
		let taken = false;
		void waiting.then(() => {
			taken = true;
		});

		keys[0].mode = "ok";
		await lanes.check();
		expect(laneOf(lanes, keys[0].address).available).toBe(true);
		// Lane 1 re-prices its own transaction at nonce 0, and takes no new operation.
		const sentBefore = node.sent.length;
		await until(
			() =>
				node.sent
					.slice(sentBefore)
					.some((transaction) => transaction.from === keys[0].address),
			"lane 1 re-pricing again",
		);
		expect(taken).toBe(false);
		expect(node.sent.every((transaction) => transaction.nonce === 0)).toBe(
			true,
		);

		const latest = node.sent
			.filter((transaction) => transaction.from === keys[0].address)
			.at(-1);
		if (!latest) throw new Error("lane 1 sent nothing");
		node.mine(latest, held);
		await until(() => submitter.get(held)?.status === "included", "inclusion");
		await waiting;

		// The waiting operation went to lane 1 at its next nonce. Lane 2 still re-prices its own.
		expect(
			node.sent
				.filter((transaction) => transaction.nonce === 1)
				.map((transaction) => transaction.from),
		).toEqual([keys[0].address]);
	});

	it("keeps a lane out of service while KMS answers GetPublicKey but refuses Sign", async () => {
		const keys = [new FakeKmsKey(), new FakeKmsKey()];
		const { lanes } = await kmsLanes(keys);
		const { submitter } = chain(lanes);
		keys[0].mode = "down";
		await submitter.send(userOp(10n));
		expect(laneOf(lanes, keys[0].address).available).toBe(false);

		keys[0].mode = "refuse-sign";
		await expect(keys[0].getPublicKey()).resolves.toBeInstanceOf(Uint8Array);
		const before = keys[0].digests.length;
		await lanes.check();

		expect(keys[0].digests.slice(before)).toEqual([KMS_PROBE_DIGEST]);
		expect(laneOf(lanes, keys[0].address).available).toBe(false);
	});

	it("keeps watching through a KMS outage longer than the re-pricing and cancellation budget, uses no budget, and re-prices once KMS answers", async () => {
		const key = new FakeKmsKey();
		const { lanes } = await kmsLanes([key]);
		const maxReplacements = 2;
		const cancelBumps = 3;
		const { node, submitter } = chain(lanes, {
			resubmitTimeoutMs: 20,
			maxReplacements,
		});
		const hash = await submitter.send(userOp(10n));
		key.mode = "down";

		// Each interval tries the replacement again; more tries than the whole budget allows.
		const before = key.digests.length;
		await until(
			() => key.digests.length - before > maxReplacements + cancelBumps + 1,
			"signing attempts past the budget",
		);
		expect(node.sent).toHaveLength(1);
		expect(submitter.get(hash)?.status).toBe("submitted");
		expect(submitter.get(hash)?.error).toBeUndefined();
		expect(laneOf(lanes, key.address).available).toBe(false);

		key.mode = "ok";
		await until(() => node.sent.length > 1, "the re-priced transaction");
		const [original, replacement] = node.sent;
		// A re-pricing of the operation, not a cancellation: the budget is untouched.
		expect(isAddressEqual(replacement.to as Address, ENTRY_POINT)).toBe(true);
		expect(replacement.nonce).toBe(original.nonce);
		expect(replacement.maxFeePerGas).toBeGreaterThan(
			original.maxFeePerGas as bigint,
		);
		node.mine(replacement, hash);
		await until(() => submitter.get(hash)?.status === "included", "inclusion");
		await lanes.check();
		expect(laneOf(lanes, key.address).available).toBe(true);
	});
});

describe("only a key-service error changes a lane's availability", () => {
	const throwing = (): LocalAccount => {
		const account = privateKeyToAccount(generatePrivateKey());
		return toAccount({
			address: account.address,
			signMessage: account.signMessage,
			signTypedData: account.signTypedData,
			signTransaction: async () => {
				throw new Error("the signer has a bug");
			},
		});
	};

	it("fails the operation on a local lane whose signTransaction throws, with the internal error, no retry and the lane still available", async () => {
		const broken = throwing();
		const good = privateKeyToAccount(generatePrivateKey());
		const lanes = localLanes([broken, good]);
		const { node, submitter } = chain(lanes);

		expect(await rpcSend(submitter, userOp(10n))).toMatchObject({
			error: { code: ERROR_CODES.internal },
		});
		expect(node.sent).toEqual([]);
		expect(lanes.list().every((lane) => lane.available)).toBe(true);
	});

	it("fails a submitted operation whose re-pricing signTransaction throws, keeps the lane available with its nonce, and cancels that nonce", async () => {
		const account = privateKeyToAccount(generatePrivateKey());
		let signings = 0;
		const once: LocalAccount = toAccount({
			address: account.address,
			signMessage: account.signMessage,
			signTypedData: account.signTypedData,
			// Signs the first broadcast, throws on the first re-pricing, then signs again.
			signTransaction: async (transaction) => {
				signings++;
				if (signings === 2) throw new Error("the signer has a bug");
				return account.signTransaction(transaction);
			},
		});
		const lanes = localLanes([once]);
		const { node, submitter } = chain(lanes, {
			resubmitTimeoutMs: 20,
			maxReplacements: 100,
		});
		const hash = await submitter.send(userOp(10n));

		await until(() => submitter.get(hash)?.status === "failed", "the failure");
		expect(submitter.get(hash)?.error).toBe(
			"the bundler could not sign its transaction",
		);
		expect(lanes.list().every((lane) => lane.available)).toBe(true);

		// The lane keeps its nonce: the next transaction cancels it, it does not re-price the operation.
		await until(() => node.sent.length > 1, "the cancellation");
		const [original, cancellation] = node.sent;
		expect(cancellation.nonce).toBe(original.nonce);
		expect(isAddressEqual(cancellation.to as Address, account.address)).toBe(
			true,
		);
		expect(submitter.get(hash)?.error).toBe(
			"the bundler could not sign its transaction",
		);
	});

	it("fails the operation on a KMS lane whose signature does not recover, with no retry and the lane still available", async () => {
		const keys = [new FakeKmsKey(), new FakeKmsKey()];
		const { lanes } = await kmsLanes(keys);
		const { node, submitter } = chain(lanes);
		keys[0].mode = "garbage";
		const otherSigned = keys[1].digests.length;

		expect(await rpcSend(submitter, userOp(10n))).toMatchObject({
			error: { code: ERROR_CODES.internal },
		});
		expect(node.sent).toEqual([]);
		expect(keys[1].digests).toHaveLength(otherSigned);
		expect(lanes.list().every((lane) => lane.available)).toBe(true);
	});
});

describe("a lane joins only with a known and unique address", () => {
	it("keeps a key that answers after boot pending, then joins it to the lanes, where it takes a waiting operation", async () => {
		const keys = [new FakeKmsKey(), new FakeKmsKey()];
		keys[1].mode = "down";
		const { lanes } = await kmsLanes(keys);
		const { node, submitter } = chain(lanes);

		const status = await submitter.executorStatus();
		expect(status.executors.map((lane) => lane.address)).toEqual([
			keys[0].address,
		]);
		expect(status.pendingLanes).toEqual([{ keyRef: keyRef(2) }]);
		expect((await health(lanes)).body).toMatchObject({
			status: "ok",
			executors: [{ address: keys[0].address, available: true }],
			pendingLanes: [{ keyRef: keyRef(2), available: false }],
		});
		await submitter.send(userOp(10n));
		const waiting = submitter.send(userOp(20n));

		keys[1].mode = "ok";
		await lanes.check();
		await waiting;

		expect(lanes.pending()).toEqual([]);
		expect(lanes.list().map((lane) => [lane.address, lane.available])).toEqual([
			[keys[0].address, true],
			[keys[1].address, true],
		]);
		expect(node.sent.map((transaction) => transaction.from)).toEqual([
			keys[0].address,
			keys[1].address,
		]);
	});

	it("keeps a lane whose late address duplicates another lane out of service, and logs both key references at error level", async () => {
		const original = new FakeKmsKey();
		const twin = new FakeKmsKey(original.privateKey);
		twin.mode = "down";
		const { lanes, entries } = await kmsLanes([original, twin]);
		expect(lanes.pending()).toEqual([{ keyRef: keyRef(2) }]);

		twin.mode = "ok";
		await lanes.check();

		expect(lanes.list().map((lane) => lane.keyRef)).toEqual([keyRef(1)]);
		expect(lanes.pending()).toEqual([{ keyRef: keyRef(2) }]);
		expect(entries).toContainEqual(
			expect.objectContaining({
				level: 50,
				msg: "executor lane stays out of service: its KMS key has the address of another lane",
				keyRef: keyRef(2),
				duplicateOf: keyRef(1),
			}),
		);
	});
});

describe("KMS executor keys never enter the process", () => {
	it("sends a transaction the chain accepts from the lane's address, and sends KMS only its 32-byte signing hash", async () => {
		const key = new FakeKmsKey();
		const { lanes } = await kmsLanes([key]);
		const { node, submitter } = chain(lanes);
		// At boot, KMS signed only the probe digest.
		expect(key.digests).toEqual([KMS_PROBE_DIGEST]);

		await submitter.send(userOp(10n));

		const [transaction] = node.sent;
		expect(transaction.from).toBe(key.address);
		expect(key.digests.slice(1)).toEqual([transaction.signingHash]);
		for (const digest of key.digests as Hex[])
			expect(hexToBytes(digest)).toHaveLength(32);
	});
});
