import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { loadConfig, RPC_RELAY_PER_IP_DEFAULT } from "../src/config.js";
import type { ChainServices } from "../src/services/chains.js";
import {
	clientRateKey,
	createRateWindows,
} from "../src/services/rate-window.js";
import { createReadRelay } from "../src/services/rpc-read-relay.js";
import {
	startTestStack,
	stopTestStack,
	TENANT_A,
	TENANT_B,
	type TestContext,
} from "./setup.js";

/**
 * The ceremony rate limit is keyed on tenant + request.ip. Behind the ALB or wallet-web's nginx,
 * request.ip is the client only when TRUST_PROXY names those proxies; otherwise every user shares
 * the proxy's address and one client can exhaust the limit for the whole tenant.
 */
describe("TRUST_PROXY", () => {
	const baseEnv = {
		NODE_ENV: "test",
		GIANO_DEPLOYMENT_CLASS: "development",
		GIANO_ENVIRONMENT: "test",
		DATABASE_URL: "postgres://u:p@localhost:5432/db",
		CHAIN_ID: "31337",
		RPC_URL: "http://localhost:8545",
		BUNDLER_URL: "http://localhost:4337",
		ENTRYPOINT_ADDRESS: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
		FACTORY_ADDRESS: "0x2222222222222222222222222222222222222222",
	};
	const trustProxy = (value?: string) =>
		loadConfig({
			...baseEnv,
			...(value === undefined ? {} : { TRUST_PROXY: value }),
		} as NodeJS.ProcessEnv).TRUST_PROXY;

	it("trusts no proxy when unset or empty", () => {
		expect(trustProxy()).toBe(false);
		expect(trustProxy("")).toBe(false);
	});

	it("accepts IPs, CIDRs and named ranges", () => {
		expect(trustProxy("10.40.0.0/16, 127.0.0.1,fd00::/8,uniquelocal")).toEqual([
			"10.40.0.0/16",
			"127.0.0.1",
			"fd00::/8",
			"uniquelocal",
		]);
	});

	// The read relay's per-client window needs request.ip to be the client. Behind a proxy with
	// TRUST_PROXY unset it is the proxy, so the window stays off unless the operator asks for it.
	it("turns the read relay's per-client window on with TRUST_PROXY, or when set explicitly", () => {
		const perIp = (env: Record<string, string>) =>
			loadConfig({ ...baseEnv, ...env } as NodeJS.ProcessEnv)
				.RPC_RELAY_RATE_LIMIT_PER_IP_PER_MINUTE;
		const explicit = { RPC_RELAY_RATE_LIMIT_PER_IP_PER_MINUTE: "250" };
		expect(perIp({})).toBe(0);
		expect(perIp({ RPC_RELAY_RATE_LIMIT_PER_IP_PER_MINUTE: "" })).toBe(0);
		expect(perIp({ TRUST_PROXY: "10.40.0.0/16" })).toBe(
			RPC_RELAY_PER_IP_DEFAULT,
		);
		expect(perIp(explicit)).toBe(250);
		expect(perIp({ TRUST_PROXY: "10.40.0.0/16", ...explicit })).toBe(250);
		expect(
			perIp({
				TRUST_PROXY: "10.40.0.0/16",
				RPC_RELAY_RATE_LIMIT_PER_IP_PER_MINUTE: "0",
			}),
		).toBe(0);
		expect(() =>
			perIp({ RPC_RELAY_RATE_LIMIT_PER_IP_PER_MINUTE: "-1" }),
		).toThrow(/RPC_RELAY_RATE_LIMIT_PER_IP_PER_MINUTE/);
	});

	it("refuses `true`, a hop count and malformed entries", () => {
		expect(() => trustProxy("true")).toThrow(/would trust every peer/);
		expect(() => trustProxy("2")).toThrow(/TRUST_PROXY/);
		expect(() => trustProxy("10.40.0.0/33")).toThrow(/TRUST_PROXY/);
		expect(() => trustProxy("10.40.0.0/16,proxy.local")).toThrow(
			/proxy\.local/,
		);
	});
});

describe("per-IP rate limits behind a trusted proxy", () => {
	const LIMIT = 2;
	const PROXY = "10.40.1.5";
	let ctx: TestContext;

	beforeAll(async () => {
		ctx = await startTestStack({
			CEREMONY_RATE_LIMIT_PER_MINUTE: String(LIMIT),
			USEROP_RECEIPT_RATE_LIMIT_PER_MINUTE: String(LIMIT),
			TRUST_PROXY: "10.40.0.0/16",
		});
	}, 120_000);

	// The public receipt lookup is keyed on request.ip alone (it has no tenant). Without a trusted
	// proxy, one client polling hard would use the budget of every dApp's receipt wait.
	it("gives each client its own receipt-lookup budget", async () => {
		const receipt = (forwardedFor: string) =>
			ctx.app
				.inject({
					method: "GET",
					url: `/v1/userops/0x${"ab".repeat(32)}/receipt`,
					remoteAddress: PROXY,
					headers: { "x-forwarded-for": forwardedFor },
				})
				.then((res) => res.statusCode);

		const flooder = [];
		for (let i = 0; i <= LIMIT; i++) {
			flooder.push(await receipt("198.51.100.20"));
		}
		expect(flooder).toEqual([200, 200, 429]);

		// Same proxy, another client: its receipt wait is unaffected.
		expect(await receipt("198.51.100.21")).toBe(200);
	});

	afterAll(async () => {
		if (ctx) await stopTestStack(ctx);
	});

	const options = (remoteAddress: string, forwardedFor?: string) =>
		ctx.app
			.inject({
				method: "POST",
				url: "/v1/webauthn/options",
				remoteAddress,
				headers: {
					origin: TENANT_A.walletOrigin,
					...(forwardedFor ? { "x-forwarded-for": forwardedFor } : {}),
				},
				payload: { externalUserId: "trust-proxy-user" },
			})
			.then((res) => res.statusCode);

	it("gives each client behind the proxy its own budget", async () => {
		const attacker = [];
		for (let i = 0; i <= LIMIT; i++) {
			attacker.push(await options(PROXY, "198.51.100.1"));
		}
		expect(attacker).toEqual([200, 200, 429]);

		// Same tenant, same proxy, another client: not locked out.
		expect(await options(PROXY, "198.51.100.2")).toBe(200);
	});

	it("takes the address the proxy saw, not one the client wrote into the header", async () => {
		// The client prepends a fresh address each time; the proxy appends the real one last.
		const codes = [];
		for (let i = 0; i <= LIMIT; i++) {
			codes.push(await options(PROXY, `192.0.2.${i + 1}, 198.51.100.3`));
		}
		expect(codes).toEqual([200, 200, 429]);
	});

	it("ignores X-Forwarded-For from a peer that is not a trusted proxy", async () => {
		const codes = [];
		for (let i = 0; i <= LIMIT; i++) {
			codes.push(await options("203.0.113.9", `192.0.2.${i + 10}`));
		}
		expect(codes).toEqual([200, 200, 429]);
	});

	// The new device polls /claim for the other device's decision; the approving device is often on
	// the same IP. The poll has its own bucket, so it cannot 429 the other ceremony routes.
	it("keeps the claim poll's budget apart from the other ceremony routes", async () => {
		const claim = () =>
			ctx.app
				.inject({
					method: "POST",
					url: "/v1/wallet/pending-additions/claim",
					remoteAddress: PROXY,
					headers: {
						origin: TENANT_A.walletOrigin,
						"x-forwarded-for": "198.51.100.40",
					},
					payload: { claimCode: "NOSUCHCD" },
				})
				.then((res) => res.statusCode);

		const polls = [];
		for (let i = 0; i <= LIMIT; i++) polls.push(await claim());
		expect(polls[LIMIT]).toBe(429);
		expect(polls.slice(0, LIMIT)).not.toContain(429);

		// Same tenant and client: another ceremony route still answers.
		expect(await options(PROXY, "198.51.100.40")).toBe(200);
	});
});

/**
 * The tenant read relay needs no session: the tenant comes from the Origin header, which anyone can
 * send. Its tenant-wide window alone let one client spend every user's reads.
 */
describe("the read relay's per-client window", () => {
	const PER_CLIENT = 3;
	const PER_TENANT = 5;
	const PROXY = "10.40.1.5";
	const RATE_LIMITED = -32021;

	type Answer = { result?: string; error?: { code: number; message: string } };
	const read = (
		app: TestContext["app"],
		client: { forwardedFor?: string; remoteAddress?: string },
		origin = TENANT_A.walletOrigin,
		url = "/v1/rpc",
	) =>
		app
			.inject({
				method: "POST",
				url,
				remoteAddress: client.remoteAddress ?? PROXY,
				headers: {
					origin,
					...(client.forwardedFor
						? { "x-forwarded-for": client.forwardedFor }
						: {}),
				},
				payload: {
					jsonrpc: "2.0",
					id: 1,
					method: "eth_getBalance",
					params: [`0x${"22".repeat(20)}`, "latest"],
				},
			})
			.then((res) => res.json() as Answer);
	const outcome = (answer: Answer) =>
		answer.error
			? answer.error.code === RATE_LIMITED
				? answer.error.message.includes("per client")
					? "client-limit"
					: "tenant-limit"
				: `error ${answer.error.code}`
			: "ok";

	describe("behind a trusted proxy", () => {
		let ctx: TestContext;
		beforeAll(async () => {
			ctx = await startTestStack({
				TRUST_PROXY: "10.40.0.0/16",
				RPC_RELAY_RATE_LIMIT_PER_IP_PER_MINUTE: String(PER_CLIENT),
				RPC_RELAY_RATE_LIMIT_PER_MINUTE: String(PER_TENANT),
			});
		}, 120_000);
		afterAll(async () => {
			if (ctx) await stopTestStack(ctx);
		});

		it("gives each client its own budget, refuses a flooder without spending the tenant's, and keeps the tenant ceiling", async () => {
			const flooder = { forwardedFor: "198.51.100.1" };
			const other = { forwardedFor: "198.51.100.2" };

			const flood = [];
			for (let i = 0; i < PER_CLIENT + 4; i++)
				flood.push(outcome(await read(ctx.app, flooder)));
			expect(flood).toEqual([
				"ok",
				"ok",
				"ok",
				"client-limit",
				"client-limit",
				"client-limit",
				"client-limit",
			]);

			// Same tenant, same proxy, another client: served. The flooder took 3 of the tenant's 5
			// slots and its 4 refused calls took none, so exactly 2 are left.
			const others = [];
			for (let i = 0; i < 3; i++)
				others.push(outcome(await read(ctx.app, other)));
			expect(others).toEqual(["ok", "ok", "tenant-limit"]);

			// The tenant's window is the ceiling whoever asks: a third client is refused by it too.
			expect(
				outcome(await read(ctx.app, { forwardedFor: "198.51.100.3" })),
			).toBe("tenant-limit");
		});

		it("counts per tenant and client: the same client on another tenant has its own budget", async () => {
			// TENANT_A's window is spent by the test above; the same address under TENANT_B is not.
			const client = { forwardedFor: "198.51.100.1" };
			const answers = [];
			for (let i = 0; i <= PER_CLIENT; i++)
				answers.push(
					outcome(await read(ctx.app, client, TENANT_B.walletOrigin)),
				);
			expect(answers).toEqual(["ok", "ok", "ok", "client-limit"]);
		});

		it("answers the refusal as the relay's rate-limited JSON-RPC error, on both paths", async () => {
			const client = { forwardedFor: "198.51.100.1" };
			for (const url of ["/v1/rpc", "/v1/rpc/31337"]) {
				const answer = await read(ctx.app, client, TENANT_B.walletOrigin, url);
				expect(answer.error).toEqual({
					code: RATE_LIMITED,
					message: `RPC relay limit of ${PER_CLIENT}/minute per client exceeded`,
				});
			}
		});
	});

	describe("with TRUST_PROXY and the variable unset", () => {
		let ctx: TestContext;
		beforeAll(async () => {
			ctx = await startTestStack({
				RPC_RELAY_RATE_LIMIT_PER_MINUTE: String(PER_TENANT),
			});
		}, 120_000);
		afterAll(async () => {
			if (ctx) await stopTestStack(ctx);
		});

		it("behaves as before: one window per tenant, whatever address connects", async () => {
			expect(ctx.config.RPC_RELAY_RATE_LIMIT_PER_IP_PER_MINUTE).toBe(0);
			const answers = [];
			for (let i = 0; i <= PER_TENANT; i++)
				answers.push(
					outcome(
						await read(ctx.app, {
							remoteAddress: `203.0.113.${i + 1}`,
							forwardedFor: `198.51.100.${i + 1}`,
						}),
					),
				);
			expect(answers).toEqual(["ok", "ok", "ok", "ok", "ok", "tenant-limit"]);
		});
	});

	describe("an IPv6 client", () => {
		let ctx: TestContext;
		beforeAll(async () => {
			ctx = await startTestStack({
				TRUST_PROXY: "10.40.0.0/16",
				RPC_RELAY_RATE_LIMIT_PER_IP_PER_MINUTE: "2",
				RPC_RELAY_RATE_LIMIT_PER_MINUTE: "100",
			});
		}, 120_000);
		afterAll(async () => {
			if (ctx) await stopTestStack(ctx);
		});

		it("is counted by its /64, so rotating the interface half buys nothing", async () => {
			const answers = [];
			for (const host of [
				"0:0:0:1",
				"0:0:0:2",
				"dead:beef:0:1",
				"ffff:ffff:ffff:ffff",
			])
				answers.push(
					outcome(
						await read(ctx.app, { forwardedFor: `2001:db8:1:2:${host}` }),
					),
				);
			expect(answers).toEqual(["ok", "ok", "client-limit", "client-limit"]);
			// The next /64 is another subscriber.
			expect(
				outcome(await read(ctx.app, { forwardedFor: "2001:db8:1:3::1" })),
			).toBe("ok");
		});
	});
});

describe("clientRateKey", () => {
	it("keeps an IPv4 address and reduces an IPv6 address to its /64", () => {
		expect(clientRateKey("198.51.100.7")).toBe("198.51.100.7");
		expect(clientRateKey("2001:db8:1:2:3:4:5:6")).toBe("2001:db8:1:2::/64");
		expect(clientRateKey("2001:0DB8:0001:0002::1")).toBe("2001:db8:1:2::/64");
		expect(clientRateKey("2001:db8::1")).toBe("2001:db8:0:0::/64");
		expect(clientRateKey("::1")).toBe("0:0:0:0::/64");
		expect(clientRateKey("fe80::1%en0")).toBe("fe80:0:0:0::/64");
		expect(clientRateKey("64:ff9b::192.0.2.1")).toBe("64:ff9b:0:0::/64");
	});

	it("counts an IPv4-mapped IPv6 address as the IPv4 address", () => {
		expect(clientRateKey("::ffff:198.51.100.7")).toBe("198.51.100.7");
		expect(clientRateKey("::FFFF:198.51.100.7")).toBe("198.51.100.7");
	});

	it("leaves anything that is not an address as it is", () => {
		expect(clientRateKey("")).toBe("");
		expect(clientRateKey("not-an-ip")).toBe("not-an-ip");
	});
});

describe("createRateWindows", () => {
	it("refuses past the limit and starts again after a minute", () => {
		let at = 1_000_000;
		const windows = createRateWindows({ maxKeys: 10, now: () => at });
		expect(windows.take("a", 2)).toBe("ok");
		expect(windows.take("a", 2)).toBe("ok");
		expect(windows.take("a", 2)).toBe("refused");
		expect(windows.take("b", 2)).toBe("ok");
		at += 59_999;
		expect(windows.take("a", 2)).toBe("refused");
		at += 1;
		expect(windows.take("a", 2)).toBe("ok");
	});

	it("never holds more than maxKeys windows, and at the cap neither evicts nor refuses", () => {
		let at = 1_000_000;
		const windows = createRateWindows({ maxKeys: 3, now: () => at });
		expect(windows.take("flooder", 1)).toBe("ok");
		expect(windows.take("flooder", 1)).toBe("refused");
		expect(windows.take("b", 1)).toBe("ok");
		expect(windows.take("c", 1)).toBe("ok");
		expect(windows.size).toBe(3);

		// A thousand new keys: none is counted, none is refused, and the map does not grow.
		for (let i = 0; i < 1000; i++) {
			at += 1;
			expect(windows.take(`new-${i}`, 1)).toBe("untracked");
		}
		expect(windows.size).toBe(3);
		// No live window was evicted to make room: the refused key is still refused.
		expect(windows.take("flooder", 1)).toBe("refused");
		expect(windows.take("b", 1)).toBe("refused");
	});

	it("frees the windows a minute old, so a full map recovers by itself", () => {
		let at = 1_000_000;
		const windows = createRateWindows({ maxKeys: 3, now: () => at });
		for (const key of ["a", "b", "c"]) windows.take(key, 1);
		expect(windows.take("d", 1)).toBe("untracked");
		at += 60_000;
		expect(windows.take("d", 1)).toBe("ok");
		expect(windows.size).toBe(1);
		expect(windows.take("d", 1)).toBe("refused");
	});
});

describe("the read relay at the client-window cap", () => {
	const chain = {
		chainId: 31337,
		nodeRpc: { call: async () => "0x1" },
	} as unknown as ChainServices;
	const log = { warn: () => {}, error: () => {} } as never;

	it("serves a client it has no room to count under the tenant's window alone, and still refuses the ones it counts", async () => {
		const relay = createReadRelay({
			limitPerMinute: 8,
			limitMessage: "tenant limit",
			client: { limitPerMinute: 1, limitMessage: "client limit" },
			maxClientKeys: 2,
			count: () => {},
		});
		const read = async (clientKey: string) => {
			const answer = await relay.handle({
				body: { jsonrpc: "2.0", id: 1, method: "eth_blockNumber" },
				chain,
				key: "tenant",
				clientKey,
				log,
				labels: {},
			});
			return answer.error?.message ?? "ok";
		};

		expect(await read("a")).toBe("ok");
		expect(await read("b")).toBe("ok");
		// The map is full. A new client is not locked out, and is not limited per client either.
		expect(await read("c")).toBe("ok");
		expect(await read("c")).toBe("ok");
		expect(await read("d")).toBe("ok");
		// The clients already counted keep their limit, and their refusals spend no tenant slot.
		expect(await read("a")).toBe("client limit");
		expect(await read("b")).toBe("client limit");
		// 5 of the tenant's 8 slots are spent: the uncounted clients stop at its ceiling.
		expect(await read("e")).toBe("ok");
		expect(await read("f")).toBe("ok");
		expect(await read("g")).toBe("ok");
		expect(await read("h")).toBe("tenant limit");
		expect(await read("a")).toBe("client limit");
	});

	it("has no client window unless the door asks for one", async () => {
		const relay = createReadRelay({
			limitPerMinute: 2,
			limitMessage: "tenant limit",
			count: () => {},
		});
		const read = async () => {
			const answer = await relay.handle({
				body: { jsonrpc: "2.0", id: 1, method: "eth_blockNumber" },
				chain,
				key: "session",
				clientKey: "198.51.100.1",
				log,
				labels: {},
			});
			return answer.error?.message ?? "ok";
		};
		expect([await read(), await read(), await read()]).toEqual([
			"ok",
			"ok",
			"tenant limit",
		]);
	});
});
