import assert from "node:assert";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const adminKey = "provisioner-test-admin-key";
const paymaster = "0x1111111111111111111111111111111111111111";
/** The settings the API stores; the script's input adds the contracts to sponsor. */
const settings = { enabled: true, maxCostPerTxWei: "1000" };
const config = {
	...settings,
	allowlist: [{ contract: paymaster, functions: "all" }],
};
const json = (body: unknown) =>
	new Response(JSON.stringify(body), {
		headers: { "content-type": "application/json" },
	});
const run = () => import("../src/provision-sponsorship.js");

beforeEach(() => {
	vi.resetModules();
	vi.stubEnv("WALLET_API_URL", "https://wallet.example.test/");
	vi.stubEnv("TENANT_SLUG", "example");
	vi.stubEnv("CHAIN_ID", "84532,11155111");
	vi.stubEnv("SPONSORSHIP_CONFIG", JSON.stringify(config));
	vi.stubEnv("ADMIN_API_KEY", adminKey);
	vi.stubEnv("SPONSORSHIP_PAYMASTER_ADDRESS", paymaster);
	vi.stubEnv("SPONSORSHIP_REQUIRE_FUNDED", "true");
	vi.spyOn(process, "exit").mockImplementation(() => {
		throw new Error("exit 1");
	});
	vi.spyOn(console, "log").mockImplementation(() => {});
	vi.spyOn(console, "error").mockImplementation(() => {});
	vi.spyOn(console, "warn").mockImplementation(() => {});
});

afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllEnvs();
	vi.unstubAllGlobals();
});

type Call = { url: string; method: string; init?: RequestInit };
type Stage = "version read" | "PUT" | "rule" | "read-back" | "balance";

/** Which step of one chain's provisioning a request is. */
function stageOf(call: Call, seen: Call[]): Stage | undefined {
	const path = new URL(call.url).pathname;
	if (path === "/v1/admin/sponsorship/balance") return "balance";
	if (path.startsWith("/v1/admin/sponsorship/rules")) return "rule";
	if (path !== "/v1/admin/sponsorship") return undefined;
	if (call.method === "PUT") return "PUT";
	// The settings are read twice per chain: for the version, and back after the writes.
	const wrote = seen.some(
		(earlier) =>
			earlier.method === "PUT" &&
			new URL(earlier.url).search === new URL(call.url).search,
	);
	return wrote ? "read-back" : "version read";
}

/**
 * Successful API responses. `intercept` answers one request differently, to exercise a failure: it
 * gets the request and its stage, and returns nothing to let the request succeed.
 */
function mockApi(
	intercept?: (
		call: Call,
		stage: Stage | undefined,
	) => Response | Promise<Response> | undefined,
	state: { version?: number; existing?: Record<string, unknown> } = {},
) {
	const seen: Call[] = [];
	const fetch = vi.fn(async (url: string, init?: RequestInit) => {
		const call = { url, method: init?.method ?? "GET", init };
		const stage = url.endsWith("/readyz") ? undefined : stageOf(call, seen);
		seen.push(call);
		const answer = await intercept?.(call, stage);
		if (answer) return answer;
		if (url.endsWith("/readyz"))
			return json({ status: "ok", sponsorship: "ok" });
		if (stage === "balance")
			return json({
				paymasterAddress: paymaster,
				registered: true,
				balanceWei: "100",
				availableWei: "100",
				feeWei: "0",
				fundingInstructions: { to: paymaster, call: "deposit" },
			});
		if (stage === "rule") {
			const body = JSON.parse(String(init?.body));
			if (call.method === "POST" && state.existing)
				return new Response(
					JSON.stringify({
						error: "duplicate-contract",
						message: "already has an active rule",
						rule: state.existing,
					}),
					{ status: 409, headers: { "content-type": "application/json" } },
				);
			return new Response(JSON.stringify({ id: "rule-1", ...body }), {
				status: call.method === "POST" ? 201 : 200,
				headers: { "content-type": "application/json" },
			});
		}
		if (stage === "PUT") return json({ config: settings, version: 1 });
		if (stage === "version read")
			return json({
				configured: (state.version ?? 0) > 0,
				valid: true,
				config: { enabled: false },
				version: state.version ?? 0,
			});
		return json({
			configured: true,
			valid: true,
			config: settings,
			version: (state.version ?? 0) + 1,
		});
	});
	vi.stubGlobal("fetch", fetch);
	return fetch;
}

const on = (chainId: number, call: Call) =>
	new URL(call.url).searchParams.get("chainId") === String(chainId);

describe("deployable sponsorship provisioner", () => {
	it.each([
		["http://wallet.example.test", "WALLET_API_URL must use HTTPS"],
		["ftp://wallet.example.test", "WALLET_API_URL must use HTTPS"],
		["not-a-url", "WALLET_API_URL must be a valid HTTPS URL"],
		[undefined, "WALLET_API_URL is required"],
	])("rejects URL %s before any network request", async (url, message) => {
		vi.stubEnv("WALLET_API_URL", url);
		const fetch = mockApi();
		await expect(run()).rejects.toThrow("exit 1");
		expect(console.error).toHaveBeenCalledWith(message);
		expect(fetch).not.toHaveBeenCalled();
	});

	it("provisions both chains through normalized HTTPS URLs with bounded requests and no redirects", async () => {
		const fetch = mockApi();
		await run();
		// Readiness once; then per chain the version, the settings, one rule, the read-back, the balance.
		expect(fetch).toHaveBeenCalledTimes(11);
		expect(fetch.mock.calls[0][0]).toBe("https://wallet.example.test/readyz");
		for (const [url, init] of fetch.mock.calls) {
			expect(init?.signal).toBeInstanceOf(AbortSignal);
			expect(init?.redirect).toBe("error");
			if (!url.endsWith("/readyz"))
				expect(init?.headers).toMatchObject({
					authorization: `Bearer ${adminKey}`,
				});
		}
		expect(process.exit).not.toHaveBeenCalled();
	});

	it("writes the settings with the version it read as If-Match, and without the allowlist", async () => {
		const fetch = mockApi(undefined, { version: 4 });
		await run();
		const puts = fetch.mock.calls.filter(([, init]) => init?.method === "PUT");
		expect(puts.map(([url]) => url)).toEqual([
			"https://wallet.example.test/v1/admin/sponsorship?chainId=84532",
			"https://wallet.example.test/v1/admin/sponsorship?chainId=11155111",
		]);
		for (const [, init] of puts) {
			expect(init?.headers).toMatchObject({ "if-match": '"4"' });
			expect(JSON.parse(String(init?.body))).toEqual(settings);
		}
	});

	it("writes a tenant's first settings with If-Match 0", async () => {
		const fetch = mockApi();
		await run();
		const [, init] =
			fetch.mock.calls.find(([, init]) => init?.method === "PUT") ?? [];
		expect(init?.headers).toMatchObject({ "if-match": '"0"' });
	});

	it("creates one rule per contract through the rules route, after the settings", async () => {
		const second = "0x2222222222222222222222222222222222222222";
		vi.stubEnv("CHAIN_ID", "84532");
		vi.stubEnv(
			"SPONSORSHIP_CONFIG",
			JSON.stringify({
				...settings,
				allowlist: [
					{ contract: paymaster, functions: "all" },
					{ contract: second, functions: ["transfer(address,uint256)"] },
				],
			}),
		);
		const fetch = mockApi();
		await run();
		const sent = fetch.mock.calls
			.slice(1)
			.map(
				([url, init]) => `${init?.method ?? "GET"} ${new URL(url).pathname}`,
			);
		expect(sent).toEqual([
			"GET /v1/admin/sponsorship",
			"PUT /v1/admin/sponsorship",
			"POST /v1/admin/sponsorship/rules",
			"POST /v1/admin/sponsorship/rules",
			"GET /v1/admin/sponsorship",
			"GET /v1/admin/sponsorship/balance",
		]);
		const rules = fetch.mock.calls
			.filter(([, init]) => init?.method === "POST")
			.map(([, init]) => JSON.parse(String(init?.body)));
		expect(rules).toEqual([
			{ contract: paymaster, functions: "all" },
			{ contract: second, functions: ["0xa9059cbb"] },
		]);
	});

	it("leaves a contract's rule alone on a rerun when it already says the same", async () => {
		vi.stubEnv("CHAIN_ID", "84532");
		const fetch = mockApi(undefined, {
			version: 1,
			existing: { id: "rule-7", contract: paymaster, functions: "all" },
		});
		await run();
		expect(
			fetch.mock.calls.filter(([, init]) => init?.method === "PATCH"),
		).toHaveLength(0);
		expect(process.exit).not.toHaveBeenCalled();
	});

	it("changes the functions of a contract's existing rule on a rerun when they differ", async () => {
		vi.stubEnv("CHAIN_ID", "84532");
		const fetch = mockApi(undefined, {
			version: 1,
			existing: {
				id: "rule-7",
				contract: paymaster,
				functions: ["0xa9059cbb"],
			},
		});
		await run();
		const patches = fetch.mock.calls.filter(
			([, init]) => init?.method === "PATCH",
		);
		expect(patches).toHaveLength(1);
		expect(patches[0][0]).toBe(
			"https://wallet.example.test/v1/admin/sponsorship/rules/rule-7?chainId=84532",
		);
		expect(JSON.parse(String(patches[0][1]?.body))).toEqual({
			functions: "all",
		});
		expect(process.exit).not.toHaveBeenCalled();
	});

	it("fails a chain whose rule the API refuses, and names the contract", async () => {
		mockApi((call, stage) =>
			stage === "rule" && on(84532, call)
				? new Response(
						JSON.stringify({
							error: "rule-limit-reached",
							message: "the tenant is at its limit of rules",
						}),
						{ status: 409 },
					)
				: undefined,
		);
		await expect(run()).rejects.toThrow("exit 1");
		expect(console.error).toHaveBeenCalledWith(
			`  ✗ example@84532: POST /v1/admin/sponsorship/rules for ${paymaster} returned 409 the tenant is at its limit of rules`,
		);
		expect(console.log).toHaveBeenCalledWith(
			expect.stringContaining("example@11155111: sponsorship rules installed"),
		);
	});

	it("fails a chain whose settings another writer changed in between (412)", async () => {
		mockApi((call, stage) =>
			stage === "PUT" && on(84532, call)
				? new Response(
						JSON.stringify({
							error: "version-mismatch",
							message:
								"the settings are at version 2; read them again and retry",
							currentVersion: 2,
						}),
						{ status: 412 },
					)
				: undefined,
		);
		await expect(run()).rejects.toThrow("exit 1");
		expect(console.error).toHaveBeenCalledWith(
			"  ✗ example@84532: PUT /v1/admin/sponsorship returned 412 the settings are at version 2; read them again and retry",
		);
	});

	it("refuses an input that lists a contract twice, before any network request", async () => {
		vi.stubEnv(
			"SPONSORSHIP_CONFIG",
			JSON.stringify({
				...settings,
				allowlist: [
					{ contract: paymaster, functions: "all" },
					{ contract: paymaster, functions: ["0xa9059cbb"] },
				],
			}),
		);
		const fetch = mockApi();
		await expect(run()).rejects.toThrow("exit 1");
		expect(console.error).toHaveBeenCalledWith(
			expect.stringContaining(`lists ${paymaster} twice`),
		);
		expect(fetch).not.toHaveBeenCalled();
	});

	it.each(["version read", "PUT", "rule", "read-back", "balance"] as const)(
		"continues with the next chain after a %s transport failure",
		async (failing) => {
			mockApi((call, stage) => {
				if (stage === failing && on(84532, call))
					throw new TypeError("network unreachable");
				return undefined;
			});
			await expect(run()).rejects.toThrow("exit 1");
			expect(console.error).toHaveBeenCalledWith(
				expect.stringContaining(
					"example@84532: request or response failed: network unreachable",
				),
			);
			expect(console.log).toHaveBeenCalledWith(
				expect.stringContaining(
					"example@11155111: sponsorship rules installed",
				),
			);
			expect(console.error).toHaveBeenCalledWith(
				expect.stringContaining("1 of 2 chain(s)"),
			);
		},
	);

	it.each([
		["<html>Bad gateway</html>", "<html>Bad gateway</html>"],
		["service unavailable", "service unavailable"],
		['{"message":"tenant unavailable"}', "tenant unavailable"],
		["", ""],
	])(
		"preserves the status and message of HTTP error body %s",
		async (body, message) => {
			mockApi((call, stage) =>
				stage === "PUT" && on(84532, call)
					? new Response(body, { status: 502 })
					: undefined,
			);
			await expect(run()).rejects.toThrow("exit 1");
			expect(console.error).toHaveBeenCalledWith(
				`  ✗ example@84532: PUT /v1/admin/sponsorship returned 502 ${message}`,
			);
			expect(console.log).toHaveBeenCalledWith(
				expect.stringContaining(
					"example@11155111: sponsorship rules installed",
				),
			);
		},
	);

	it("times out a stalled chain and still processes the next chain", async () => {
		const timeout = AbortSignal.timeout.bind(AbortSignal);
		vi.spyOn(AbortSignal, "timeout").mockImplementation(() => timeout(20));
		mockApi((call, stage) =>
			stage === "PUT" && on(84532, call)
				? new Promise<Response>((_resolve, reject) => {
						const signal = call.init?.signal;
						assert(signal, "the request has no abort signal");
						signal.addEventListener("abort", () => reject(signal.reason), {
							once: true,
						});
					})
				: undefined,
		);
		await expect(run()).rejects.toThrow("exit 1");
		expect(AbortSignal.timeout).toHaveBeenCalledWith(10_000);
		expect(console.error).toHaveBeenCalledWith(
			expect.stringContaining("example@84532: request or response failed:"),
		);
		expect(console.log).toHaveBeenCalledWith(
			expect.stringContaining("example@11155111: sponsorship rules installed"),
		);
	});

	it("retries a readiness transport failure before provisioning", async () => {
		const fetch = mockApi();
		fetch.mockRejectedValueOnce(new TypeError("connection refused"));
		await run();
		expect(fetch.mock.calls.slice(0, 2).map(([url]) => url)).toEqual([
			"https://wallet.example.test/readyz",
			"https://wallet.example.test/readyz",
		]);
		expect(process.exit).not.toHaveBeenCalled();
	});
});
