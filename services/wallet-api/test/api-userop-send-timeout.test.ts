import assert from "node:assert";
import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import { encodeFunctionData } from "viem";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { buildApp } from "../src/app.js";
import { ceremonyHelpers } from "./helpers/ceremony.js";
import { RELAY, type RelayAnswer, sendUserOperation } from "./helpers/relay.js";
import {
	createMockBundlerFetch,
	startTestStack,
	stopTestStack,
	type TestContext,
} from "./setup.js";
import { createAuthenticator } from "./webauthn-fixtures.js";

let ctx: TestContext;

beforeAll(async () => {
	// a small receipt budget keeps the per-IP limit test short
	ctx = await startTestStack({ USEROP_RECEIPT_RATE_LIMIT_PER_MINUTE: "5" });
}, 120_000);

afterAll(async () => {
	if (ctx) await stopTestStack(ctx);
});

const { register } = ceremonyHelpers(() => ctx);

describe("a send the bundler does not confirm in time (G37)", () => {
	const SEND_TIMEOUT_MS = 200;
	const target = "0x3333333333333333333333333333333333333333";
	let sessionToken: string;
	let walletAddress: string;
	let app: Awaited<ReturnType<typeof buildApp>>;
	/** What the bundler answers to eth_getUserOperationByHash: null until the op is on chain. */
	let onChain = false;
	/**
	 * The RPC hides transaction calldata (Silent Data): eth_getUserOperationByHash stays null even
	 * on chain, and only the receipt finds the operation.
	 */
	let calldataHidden = false;
	/** How the bundler answers eth_sendUserOperation: hold it forever, accept it, or refuse it. */
	let sendAnswer: "hold" | "accept" | "refuse" | "drop" | "http502" = "hold";
	let sends = 0;

	const makeOp = (nonce: number) => ({
		sender: walletAddress,
		nonce: `0x${nonce.toString(16)}`,
		callData: encodeFunctionData({
			abi: gianoSmartWalletAbi,
			functionName: "execute",
			args: [target, 0n, "0x"],
		}),
		callGasLimit: "0x30000",
		verificationGasLimit: "0x30000",
		preVerificationGas: "0x10000",
		maxFeePerGas: "0x3b9aca00",
		maxPriorityFeePerGas: "0x3b9aca00",
		signature: "0x1234",
	});

	beforeAll(async () => {
		const registered = await register(
			"send-timeout-user",
			createAuthenticator(),
		);
		sessionToken = registered.session.token;
		walletAddress = registered.walletAddress;

		// A bundler that holds every send, as giano-bundler does while all its lanes are busy.
		const mock = createMockBundlerFetch();
		const fetchImpl: typeof fetch = async (url, init) => {
			const { id, method } = JSON.parse(String(init?.body)) as {
				id: number;
				method: string;
			};
			if (method === "eth_sendUserOperation") {
				sends++;
				if (sendAnswer === "hold") return new Promise(() => {});
				if (sendAnswer === "drop") throw new TypeError("fetch failed");
				if (sendAnswer === "http502")
					return new Response("bad gateway", { status: 502 });
				if (sendAnswer === "refuse")
					return new Response(
						JSON.stringify({
							jsonrpc: "2.0",
							id,
							error: { code: -32602, message: "AA25 invalid account nonce" },
						}),
					);
			}
			if (method === "eth_getUserOperationByHash")
				return new Response(
					JSON.stringify({
						jsonrpc: "2.0",
						id,
						result:
							onChain && !calldataHidden
								? { transactionHash: `0x${"12".repeat(32)}` }
								: null,
					}),
				);
			if (method === "eth_getUserOperationReceipt")
				return new Response(
					JSON.stringify({
						jsonrpc: "2.0",
						id,
						result: onChain
							? {
									success: true,
									receipt: { transactionHash: `0x${"12".repeat(32)}` },
								}
							: null,
					}),
				);
			return mock.fetchImpl(url, init);
		};
		app = await buildApp({
			config: { ...ctx.config, UPSTREAM_SEND_TIMEOUT_MS: SEND_TIMEOUT_MS },
			db: ctx.db,
			fetchImpl,
		});
	});

	afterAll(async () => {
		await app?.close();
	});

	/** The refusal of a send the bundler did not confirm: -32023 with the hash to poll in `data`. */
	const unknownOutcome = (answer: RelayAnswer) => {
		expect(answer.status).toBe(200);
		expect(answer.error?.code).toBe(RELAY.bundler);
		expect(answer.error?.data?.reason).toBe("send-outcome-unknown");
		const userOperationHash = answer.error?.data?.userOperationHash;
		assert(userOperationHash, "expected the hash to poll in error.data");
		return { userOperationHash };
	};

	const statusOf = async (hash: string) => {
		const res = await app.inject({
			method: "GET",
			url: `/v1/userops/${hash}`,
			headers: { authorization: `Bearer ${sessionToken}` },
		});
		expect(res.statusCode).toBe(200);
		return (res.json() as { status: string }).status;
	};

	it("answers send-outcome-unknown with the hash to poll, and does not record the op as failed", async () => {
		onChain = false;
		const op = makeOp(0x100);
		const res = await sendUserOperation(app, sessionToken, op);
		const body = unknownOutcome(res);
		expect(res.error?.message).toContain("may still be included");
		expect(body.userOperationHash).toMatch(/^0x[0-9a-f]{64}$/);

		// Not on chain yet: still unconfirmed, never failed.
		expect(await statusOf(body.userOperationHash)).toBe("accepted");

		// Sending the same op again reaches the bundler again. While it still holds the send, the
		// outcome stays unknown: never an accepted hash that no bundler confirmed.
		const sendsBefore = sends;
		const again = await sendUserOperation(app, sessionToken, op);
		expect(unknownOutcome(again).userOperationHash).toBe(
			body.userOperationHash,
		);
		expect(sends).toBe(sendsBefore + 1);
		expect(await statusOf(body.userOperationHash)).toBe("accepted");

		// The bundler lands it later: the status route settles it from the chain.
		onChain = true;
		expect(await statusOf(body.userOperationHash)).toBe("submitted");
		onChain = false;
		expect(await statusOf(body.userOperationHash)).toBe("submitted");
	});

	it("settles an unconfirmed op from its receipt where the RPC hides calldata (Silent Data)", async () => {
		onChain = false;
		calldataHidden = true;
		sendAnswer = "hold";
		try {
			const res = await sendUserOperation(app, sessionToken, makeOp(0x1a0));
			const { userOperationHash } = unknownOutcome(res);
			expect(await statusOf(userOperationHash)).toBe("accepted");

			// Mined: eth_getUserOperationByHash still answers null, the receipt does not.
			onChain = true;
			expect(await statusOf(userOperationHash)).toBe("submitted");
		} finally {
			onChain = false;
			calldataHidden = false;
		}
	});

	it("resends an unconfirmed op the bundler lost, and answers its hash once the bundler accepts it", async () => {
		onChain = false;
		sendAnswer = "hold";
		const op = makeOp(0x102);
		const first = await sendUserOperation(app, sessionToken, op);
		const { userOperationHash } = unknownOutcome(first);

		// The bundler restarted and lost its queue; it now accepts the resend.
		sendAnswer = "accept";
		const sendsBefore = sends;
		const again = await sendUserOperation(app, sessionToken, op);
		sendAnswer = "hold";
		expect(again.error).toBeUndefined();
		expect(again.hash).toBe(userOperationHash);
		expect(sends).toBe(sendsBefore + 1);
		expect(await statusOf(userOperationHash)).toBe("submitted");

		// Once the bundler has accepted it, a further resend is the plain duplicate, with no send.
		const third = await sendUserOperation(app, sessionToken, op);
		expect(third.error).toBeUndefined();
		expect(third.hash).toBe(userOperationHash);
		expect(sends).toBe(sendsBefore + 1);
	});

	it("keeps an unconfirmed op accepted when the bundler refuses its resend", async () => {
		onChain = false;
		sendAnswer = "hold";
		const op = makeOp(0x103);
		const first = await sendUserOperation(app, sessionToken, op);
		const { userOperationHash } = unknownOutcome(first);

		// The first send may still land, so a refused resend says nothing about it.
		sendAnswer = "refuse";
		const again = await sendUserOperation(app, sessionToken, op);
		sendAnswer = "hold";
		// The bundler's own refusal, with the bundler's code.
		expect(again.error?.code).toBe(-32602);
		expect(again.hash).toBeUndefined();
		expect(await statusOf(userOperationHash)).toBe("accepted");
	});

	it("a late refusal of the first send does not turn a resend's confirmed submission into failed", async () => {
		// The bundler refuses the first send only after a concurrent resend was accepted. Its own
		// app has a long send limit, so the first send cannot end on its deadline instead.
		const firstSend: { answer?: (response: Response) => void } = {};
		const mock = createMockBundlerFetch();
		const raceFetch: typeof fetch = async (url, init) => {
			const { method } = JSON.parse(String(init?.body)) as { method: string };
			if (method === "eth_sendUserOperation" && !firstSend.answer)
				return new Promise((resolve) => {
					firstSend.answer = resolve;
				});
			return mock.fetchImpl(url, init);
		};
		const raceApp = await buildApp({
			config: { ...ctx.config, UPSTREAM_SEND_TIMEOUT_MS: 10_000 },
			db: ctx.db,
			fetchImpl: raceFetch,
		});
		try {
			const op = makeOp(0x104);
			const post = () => sendUserOperation(raceApp, sessionToken, op);
			const first = post();
			await vi.waitFor(() => expect(firstSend.answer).toBeDefined());

			const resend = await post();
			const userOperationHash = resend.hash;
			assert(userOperationHash, "expected the resend to be accepted");
			expect(await statusOf(userOperationHash)).toBe("submitted");

			firstSend.answer?.(
				new Response(
					JSON.stringify({
						jsonrpc: "2.0",
						id: 1,
						error: { code: -32602, message: "AA25 invalid account nonce" },
					}),
				),
			);
			expect((await first).error?.code).toBe(-32602);
			expect(await statusOf(userOperationHash)).toBe("submitted");
		} finally {
			await raceApp.close();
		}
	});

	it("treats a dropped connection on send as an unknown outcome, not a failure", async () => {
		onChain = false;
		sendAnswer = "drop";
		const op = makeOp(0x105);
		const res = await sendUserOperation(app, sessionToken, op);
		sendAnswer = "hold";
		// The connection may have dropped after the bundler took the operation.
		const body = unknownOutcome(res);
		expect(await statusOf(body.userOperationHash)).toBe("accepted");

		// So a resend still reaches the bundler, and settles it once the bundler accepts it.
		sendAnswer = "accept";
		const again = await sendUserOperation(app, sessionToken, op);
		sendAnswer = "hold";
		expect(again.hash).toBe(body.userOperationHash);
		expect(await statusOf(body.userOperationHash)).toBe("submitted");
	});

	it("JSON-RPC: treats a non-2xx HTTP status on send as an unknown outcome, not a failure", async () => {
		onChain = false;
		sendAnswer = "http502";
		const res = await app.inject({
			method: "POST",
			url: "/v1/bundler/31337",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: {
				jsonrpc: "2.0",
				id: 10,
				method: "eth_sendUserOperation",
				params: [makeOp(0x106), "0x433709009B8330FDa32311DF1C2AFA402eD8D009"],
			},
		});
		sendAnswer = "hold";
		const { error } = res.json() as {
			error: {
				code: number;
				data: { reason: string; userOperationHash: string };
			};
		};
		expect(error.code).toBe(-32023);
		expect(error.data.reason).toBe("send-outcome-unknown");
		expect(await statusOf(error.data.userOperationHash)).toBe("accepted");
	});

	it("JSON-RPC: answers -32023 with the hash in data, and does not record the op as failed", async () => {
		onChain = false;
		const res = await app.inject({
			method: "POST",
			url: "/v1/bundler/31337",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: {
				jsonrpc: "2.0",
				id: 9,
				method: "eth_sendUserOperation",
				params: [makeOp(0x101), "0x433709009B8330FDa32311DF1C2AFA402eD8D009"],
			},
		});
		expect(res.statusCode).toBe(200);
		const { error } = res.json() as {
			error: {
				code: number;
				message: string;
				data: { reason: string; userOperationHash: string };
			};
		};
		expect(error.code).toBe(-32023);
		expect(error.data.reason).toBe("send-outcome-unknown");
		expect(await statusOf(error.data.userOperationHash)).toBe("accepted");
	});

	it("counts the unknown outcome on its own", async () => {
		const metrics = await app.inject({ method: "GET", url: "/metrics" });
		expect(metrics.body).toMatch(
			/giano_userop_relayed_total\{[^}]*status="unknown"[^}]*\} \d+/,
		);
		expect(metrics.body).toMatch(
			/giano_bundler_relay_requests_total\{[^}]*outcome="send-outcome-unknown"[^}]*\} \d+/,
		);
	});
});
