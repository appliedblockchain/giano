import { afterEach, describe, expect, it, vi } from "vitest";
import type { WalletRuntime } from "../../src/runtimes";
import { pendingOf } from "../helpers";
import { ACCOUNT, harness } from "../support/host-harness";

describe("the name an application gives for its user (openspec app-passkey-names)", () => {
	const FLAG = "giano:passkey-on-device";
	afterEach(() => localStorage.removeItem(FLAG));

	const BRAND = "Portafino";
	const NAMED = [{ passkeyUserName: "maria@example.com" }];
	const FULL = "Portafino · maria@example.com";

	/** Everything the provider got with its one connect: the request, and any second argument. */
	const connectCall = (runtime: WalletRuntime) =>
		vi
			.mocked(runtime.provider.request)
			.mock.calls.find(
				([args]) =>
					(args as { method: string }).method === "eth_requestAccounts",
			);

	it.each([
		// device state, decision, whether the screen shows the name, whether the provider gets it
		["default", "primary", true, true],
		["default", "alternative", true, false],
		["held-passkey", "primary", true, false],
		["held-passkey", "alternative", true, true],
		["session", "primary", false, false],
		["session", "alternative", false, false],
	] as const)(
		"%s, %s: shown %s, passed to the provider %s",
		async (state, decision, shown, passed) => {
			if (state === "held-passkey") localStorage.setItem(FLAG, "1");
			const { handler, requests, context, runtime } = harness(31337, {
				appPasskeyBrand: BRAND,
				session: state === "session" ? "tok" : null,
			});
			const call = handler("eth_requestAccounts", NAMED, context);
			expect(pendingOf(requests, "connect").offer.primary).toBe(state);
			expect(pendingOf(requests, "connect").offer.newPasskeyName).toBe(
				shown ? FULL : undefined,
			);
			if (decision === "primary") pendingOf(requests).approve();
			else pendingOf(requests, "connect").approveAlternative?.();
			await call;
			expect(connectCall(runtime)?.slice(1)).toEqual(
				passed ? [{ passkeyName: FULL }] : [],
			);
		},
	);

	it("is ignored when the wallet did not enable it", async () => {
		const { handler, requests, context, runtime } = harness();
		const call = handler("eth_requestAccounts", NAMED, context);
		expect(pendingOf(requests, "connect").offer).not.toHaveProperty(
			"newPasskeyName",
		);
		pendingOf(requests).approve();
		await call;
		expect(connectCall(runtime)).toHaveLength(1);
	});

	it.each([
		["no params", undefined],
		["no name", [{}]],
		["121 characters", [{ passkeyUserName: "a".repeat(121) }]],
		["a zero-width space", [{ passkeyUserName: "Ma\u200Bria" }]],
		["not a string", [{ passkeyUserName: ["Maria"] }]],
		["an address", [{ passkeyUserName: ACCOUNT }]],
	])("continues the connect without a name: %s", async (_, params) => {
		const { handler, requests, context, runtime } = harness(31337, {
			appPasskeyBrand: BRAND,
		});
		const call = handler("eth_requestAccounts", params, context);
		expect(pendingOf(requests, "connect").offer).not.toHaveProperty(
			"newPasskeyName",
		);
		pendingOf(requests).approve();
		await expect(call).resolves.toEqual(["0xabc"]);
		expect(connectCall(runtime)).toHaveLength(1);
	});

	it("never forwards the application's own params", async () => {
		const { handler, requests, context, runtime } = harness(31337, {
			appPasskeyBrand: BRAND,
		});
		const call = handler(
			"eth_requestAccounts",
			[{ ...NAMED[0], passkeyName: "Other Bank", connectChoice: "existing" }],
			context,
		);
		pendingOf(requests).approve();
		await call;
		expect(connectCall(runtime)).toEqual([
			{ method: "eth_requestAccounts", params: [{ connectChoice: "new" }] },
			{ passkeyName: FULL },
		]);
	});
});
