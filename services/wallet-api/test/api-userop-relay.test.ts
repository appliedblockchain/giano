import assert from "node:assert";
import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import { eq, like } from "drizzle-orm";
import { encodeFunctionData } from "viem";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { chainRelayPolicy, tenants, useropLog } from "../src/db/schema.js";
import { ceremonyHelpers } from "./helpers/ceremony.js";
import {
	startTestStack,
	stopTestStack,
	TENANT_A,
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

describe("userop relay", () => {
	let sessionToken: string;
	let walletAddress: string;
	const target = "0x3333333333333333333333333333333333333333";

	const makeOp = (nonce: number, overrides: Record<string, string> = {}) => ({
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
		...overrides,
	});

	beforeAll(async () => {
		const registered = await register("userop-user", createAuthenticator());
		sessionToken = registered.session.token;
		walletAddress = registered.walletAddress;
	});

	it("requires a session", async () => {
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			payload: { userOperation: makeOp(1) },
		});
		expect(res.statusCode).toBe(401);
	});

	it("relays a compliant op to the bundler with the SERVER EntryPoint", async () => {
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: makeOp(1) },
		});
		expect(res.statusCode).toBe(200);
		const { userOperationHash } = res.json() as { userOperationHash: string };
		expect(userOperationHash).toMatch(/^0x[0-9a-f]{64}$/);

		const send = ctx.bundlerCalls.find(
			(c) => c.method === "eth_sendUserOperation",
		);
		assert(send, "expected an eth_sendUserOperation call");
		// EntryPoint param comes from server config, never the request
		expect(send.params[1]).toBe("0x433709009B8330FDa32311DF1C2AFA402eD8D009");

		// status endpoint sees it under the server-computed hash
		const opRow = await ctx.app.inject({
			method: "GET",
			url: `/v1/userops/${userOperationHash}`,
			headers: { authorization: `Bearer ${sessionToken}` },
		});
		expect(opRow.statusCode).toBe(200);
		expect((opRow.json() as { status: string }).status).toBe("submitted");
	});

	it("is idempotent for duplicate submissions", async () => {
		const op = makeOp(2);
		const first = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: op },
		});
		expect(first.statusCode).toBe(200);
		const second = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: op },
		});
		expect(second.statusCode).toBe(200);
		expect((second.json() as { duplicate?: boolean }).duplicate).toBe(true);
	});

	it("rejects sender mismatch with a per-rule audit trail", async () => {
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: {
				userOperation: makeOp(3, {
					sender: "0x9999999999999999999999999999999999999999",
				}),
			},
		});
		expect(res.statusCode).toBe(403);
		const body = res.json() as {
			error: string;
			policy: { rule: string; passed: boolean }[];
		};
		expect(body.error).toBe("policy-rejected");
		const senderBinding = body.policy.find((r) => r.rule === "sender-binding");
		assert(senderBinding, "expected a sender-binding rule result");
		expect(senderBinding.passed).toBe(false);
		expect(body.policy.length).toBeGreaterThan(1);
	});

	it("a policy-rejected submission by another user does not block the owner's identical op", async () => {
		const squatter = await register("userop-squatter", createAuthenticator());
		const op = makeOp(43);
		const squat = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${squatter.session.token}` },
			payload: { userOperation: { ...op, signature: "0x" } },
		});
		expect(squat.statusCode).toBe(403);

		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: op },
		});
		expect(res.statusCode).toBe(200);
		expect((res.json() as { duplicate?: boolean }).duplicate).toBeUndefined();
	});

	it("rejects over-cap gas", async () => {
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: makeOp(4, { callGasLimit: "0x4c4b4000" }) }, // 1.28B gas
		});
		expect(res.statusCode).toBe(403);
		expect((res.json() as { message: string }).message).toContain(
			"call-gas-cap",
		);
	});

	it("applies an edit to the chain's stored policy to the very next operation (chain-relay-policy-console D6)", async () => {
		const [stored] = await ctx.db
			.select()
			.from(chainRelayPolicy)
			.where(eq(chainRelayPolicy.chainId, 31337));
		assert(stored, "the test chain's policy was seeded at boot");
		await ctx.db
			.update(chainRelayPolicy)
			.set({ policy: { ...(stored.policy as object), maxCallGas: "1000" } })
			.where(eq(chainRelayPolicy.chainId, 31337));
		try {
			const res = await ctx.app.inject({
				method: "POST",
				url: "/v1/userops",
				headers: { authorization: `Bearer ${sessionToken}` },
				payload: { userOperation: makeOp(41) },
			});
			expect(res.statusCode).toBe(403);
			expect((res.json() as { message: string }).message).toMatch(
				/^call-gas-cap: callGasLimit \d+ > cap 1000/,
			);
		} finally {
			await ctx.db
				.update(chainRelayPolicy)
				.set({ policy: stored.policy })
				.where(eq(chainRelayPolicy.chainId, 31337));
		}
	});

	it("fails closed when the chain's stored policy cannot be parsed, in every deployment class", async () => {
		const [stored] = await ctx.db
			.select()
			.from(chainRelayPolicy)
			.where(eq(chainRelayPolicy.chainId, 31337));
		assert(stored, "the test chain's policy was seeded at boot");
		// a hand edit: a number where a decimal string belongs
		await ctx.db
			.update(chainRelayPolicy)
			.set({ policy: { maxCallGas: 5 } })
			.where(eq(chainRelayPolicy.chainId, 31337));
		try {
			const sendsBefore = ctx.bundlerCalls.filter(
				(c) => c.method === "eth_sendUserOperation",
			).length;
			const res = await ctx.app.inject({
				method: "POST",
				url: "/v1/userops",
				headers: { authorization: `Bearer ${sessionToken}` },
				payload: { userOperation: makeOp(42) },
			});
			expect(res.statusCode).toBe(403);
			const body = res.json() as {
				message: string;
				policy: { rule: string; passed: boolean }[];
			};
			// the caller is told the chain is refused, not how the deployment is configured
			expect(body.message).toMatch(/^chain-policy: this chain's relay policy/);
			expect(body.message).not.toMatch(/maxCallGas|GIANO_CHAINS|USEROP_/);
			expect(body.policy[0]).toMatchObject({
				rule: "chain-policy",
				passed: false,
			});
			// the audit row keeps the full problem for the operator
			const audited = await ctx.db
				.select({ rejectReason: useropLog.rejectReason })
				.from(useropLog)
				.where(like(useropLog.rejectReason, "chain-policy:%"));
			expect(audited.at(-1)?.rejectReason).toMatch(
				/^chain-policy: chain 31337's stored relay policy is invalid.*maxCallGas/,
			);
			expect(
				ctx.bundlerCalls.filter((c) => c.method === "eth_sendUserOperation")
					.length,
			).toBe(sendsBefore);
		} finally {
			await ctx.db
				.update(chainRelayPolicy)
				.set({ policy: stored.policy })
				.where(eq(chainRelayPolicy.chainId, 31337));
		}
	});

	it("fails closed when the tenant's stored policy cannot be parsed (G6 R4)", async () => {
		const [stored] = await ctx.db
			.select({ policy: tenants.policy })
			.from(tenants)
			.where(eq(tenants.slug, TENANT_A.slug));
		// A row the write schema would refuse, as a manual edit or an old schema could leave it.
		await ctx.db
			.update(tenants)
			.set({ policy: { maxCallGas: 12345, perChain: { x: {} } } })
			.where(eq(tenants.slug, TENANT_A.slug));
		try {
			const sendsBefore = ctx.bundlerCalls.filter(
				(c) => c.method === "eth_sendUserOperation",
			).length;
			const res = await ctx.app.inject({
				method: "POST",
				url: "/v1/userops",
				headers: { authorization: `Bearer ${sessionToken}` },
				payload: { userOperation: makeOp(40) },
			});
			expect(res.statusCode).toBe(403);
			const body = res.json() as {
				message: string;
				policy: { rule: string; passed: boolean }[];
			};
			expect(body.message).toMatch(
				/^tenant-policy: this application's relay policy/,
			);
			expect(body.message).not.toMatch(/maxCallGas|perChain/);
			expect(body.policy[0]).toMatchObject({
				rule: "chain-policy",
				passed: true,
			});
			expect(body.policy[1]).toMatchObject({
				rule: "tenant-policy",
				passed: false,
			});
			// nothing reached the bundler, and the refusal is counted under its own rule
			expect(
				ctx.bundlerCalls.filter((c) => c.method === "eth_sendUserOperation")
					.length,
			).toBe(sendsBefore);
			const metrics = await ctx.app.inject({
				method: "GET",
				url: "/metrics",
				headers: ctx.config.METRICS_BEARER_TOKEN
					? { authorization: `Bearer ${ctx.config.METRICS_BEARER_TOKEN}` }
					: {},
			});
			expect(metrics.body).toMatch(
				/giano_userop_policy_rejections_total\{rule="tenant-policy",tenant="[^"]+",chain="\d+"\} [1-9]/,
			);
		} finally {
			await ctx.db
				.update(tenants)
				.set({ policy: stored.policy })
				.where(eq(tenants.slug, TENANT_A.slug));
		}
	});

	it("never accepts an entryPoint from the request body", async () => {
		const op = {
			...makeOp(5),
			account: {
				entryPoint: { address: "0x9999999999999999999999999999999999999999" },
			},
		};
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: op },
		});
		expect(res.statusCode).toBe(200);
		const send = ctx.bundlerCalls
			.filter((c) => c.method === "eth_sendUserOperation")
			.at(-1);
		assert(send, "expected an eth_sendUserOperation call");
		expect(send.params[1]).toBe("0x433709009B8330FDa32311DF1C2AFA402eD8D009");
	});

	it("serves the receipt of a relayed op publicly, from the bundler", async () => {
		const submitted = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: makeOp(6) },
		});
		expect(submitted.statusCode).toBe(200);
		const { userOperationHash } = submitted.json() as {
			userOperationHash: string;
		};

		const res = await ctx.app.inject({
			method: "GET",
			url: `/v1/userops/${userOperationHash}/receipt`,
		});
		expect(res.statusCode).toBe(200);
		// No receipt yet, and the chain the operation went to.
		expect(res.json()).toEqual({ receipt: null, chainId: 31337 });
		expect(ctx.bundlerCalls.at(-1)).toMatchObject({
			method: "eth_getUserOperationReceipt",
			params: [userOperationHash],
		});
	});

	it("names the chain the logged op went to, not a served one, and never asks a bundler for it", async () => {
		const tenantA = await ctx.db.query.tenants.findFirst({
			where: eq(tenants.slug, TENANT_A.slug),
		});
		if (!tenantA) throw new Error("tenant A is missing");
		const hash = `0x${"5c".repeat(32)}`;
		// Logged on a chain this deployment does not serve (any more): another chain's op.
		await ctx.db.insert(useropLog).values({
			useropHash: hash,
			chainId: 999,
			sender: "0x000000000000000000000000000000000000beef",
			tenantId: tenantA.id,
			status: "submitted",
		});
		const before = ctx.bundlerCalls.length;
		const res = await ctx.app.inject({
			method: "GET",
			url: `/v1/userops/${hash}/receipt`,
		});
		expect(res.statusCode).toBe(200);
		expect(res.json()).toEqual({ receipt: null, chainId: 999 });
		expect(ctx.bundlerCalls.length).toBe(before);
	});

	it("finds a relayed op's receipt whatever the hex casing of the hash", async () => {
		const submitted = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: makeOp(7) },
		});
		expect(submitted.statusCode).toBe(200);
		const { userOperationHash } = submitted.json() as {
			userOperationHash: string;
		};
		const upper = `0x${userOperationHash.slice(2).toUpperCase()}`;
		expect(upper).not.toBe(userOperationHash);

		const res = await ctx.app.inject({
			method: "GET",
			url: `/v1/userops/${upper}/receipt`,
		});
		expect(res.statusCode).toBe(200);
		expect(ctx.bundlerCalls.at(-1)).toMatchObject({
			method: "eth_getUserOperationReceipt",
			params: [userOperationHash],
		});
	});

	it("answers an unknown hash with no receipt and never calls the bundler", async () => {
		const before = ctx.bundlerCalls.length;
		const res = await ctx.app.inject({
			method: "GET",
			url: `/v1/userops/0x${"ef".repeat(32)}/receipt`,
		});
		expect(res.statusCode).toBe(200);
		expect(res.json()).toEqual({ receipt: null });
		expect(ctx.bundlerCalls.length).toBe(before);
	});

	it("rate-limits the public receipt lookup per client IP", async () => {
		const lookup = (remoteAddress: string) =>
			ctx.app.inject({
				method: "GET",
				url: `/v1/userops/0x${"ef".repeat(32)}/receipt`,
				remoteAddress,
			});
		const max = ctx.config.USEROP_RECEIPT_RATE_LIMIT_PER_MINUTE;
		for (let i = 0; i < max; i++) {
			expect((await lookup("198.51.100.7")).statusCode).toBe(200);
		}
		expect((await lookup("198.51.100.7")).statusCode).toBe(429);
		// another client keeps its own budget
		expect((await lookup("198.51.100.8")).statusCode).toBe(200);
	});
});
