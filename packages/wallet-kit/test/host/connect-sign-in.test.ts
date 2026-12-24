import { afterEach, describe, expect, it } from "vitest";
import { pendingOf } from "../helpers";
import { harness } from "../support/host-harness";

describe("how a connect signs in", () => {
	const FLAG = "giano:passkey-on-device";
	afterEach(() => localStorage.removeItem(FLAG));

	/** The connect choice each eth_requestAccounts call carried to the provider. */
	const choicesSent = (calls: { method: string; params?: unknown }[]) =>
		calls
			.filter((call) => call.method === "eth_requestAccounts")
			.map(
				(call) =>
					(call.params as [{ connectChoice: string | null }])[0].connectChoice,
			);

	it("continues a session, and sends no choice", async () => {
		const { handler, requests, context, calls } = harness(31337, {
			session: "tok",
		});
		const call = handler("eth_requestAccounts", [], context);
		expect(pendingOf(requests, "connect").offer).toEqual({
			primary: "session",
			alternative: "other-passkey",
		});
		pendingOf(requests).approve();
		await call;
		expect(choicesSent(calls)).toEqual([null]);
	});

	it("under a session, offers another passkey and sends other-passkey when chosen (QA-1 bug 6)", async () => {
		const { handler, requests, context, calls } = harness(31337, {
			session: "tok",
		});
		const call = handler("eth_requestAccounts", [], context);
		expect(pendingOf(requests, "connect").approveAlternative).toBeDefined();
		pendingOf(requests, "connect").approveAlternative?.();
		await call;
		expect(choicesSent(calls)).toEqual(["other-passkey"]);
	});

	it("under a session, a device holding a passkey sends existing, for when the stored token is no longer valid", async () => {
		localStorage.setItem(FLAG, "1");
		const { handler, requests, context, calls } = harness(31337, {
			session: "tok",
		});
		const call = handler("eth_requestAccounts", [], context);
		expect(pendingOf(requests, "connect").offer).toEqual({
			primary: "session",
			alternative: "other-passkey",
		});
		pendingOf(requests).approve();
		await call;
		expect(choicesSent(calls)).toEqual(["existing"]);
	});

	it("on a device known to hold a passkey, signs in with whichever one the browser offers", async () => {
		localStorage.setItem(FLAG, "1");
		const { handler, requests, context, calls } = harness();
		const call = handler("eth_requestAccounts", [], context);
		expect(pendingOf(requests, "connect").offer).toEqual({
			primary: "held-passkey",
			alternative: "new-wallet",
		});
		pendingOf(requests).approve();
		await call;
		expect(choicesSent(calls)).toEqual(["existing"]);
	});

	it("on such a device, the alternative creates a new wallet", async () => {
		localStorage.setItem(FLAG, "1");
		const { handler, requests, context, calls } = harness();
		const call = handler("eth_requestAccounts", [], context);
		pendingOf(requests, "connect").approveAlternative?.();
		await call;
		expect(choicesSent(calls)).toEqual(["new"]);
	});

	it("on a device that never signed in here, keeps the default and offers a held passkey as the alternative", async () => {
		const { handler, requests, context, calls } = harness();
		const call = handler("eth_requestAccounts", [], context);
		expect(pendingOf(requests, "connect").offer).toEqual({
			primary: "default",
			alternative: "held-passkey",
		});
		pendingOf(requests, "connect").approveAlternative?.();
		await call;
		expect(choicesSent(calls)).toEqual(["existing"]);
	});

	it("on a device that never signed in here, the primary action creates a new wallet", async () => {
		const { handler, requests, context, calls } = harness();
		const call = handler("eth_requestAccounts", [], context);
		pendingOf(requests).approve();
		await call;
		expect(choicesSent(calls)).toEqual(["new"]);
	});

	it("sends the choice with the connect alone, never as state other requests could read", async () => {
		localStorage.setItem(FLAG, "1");
		const { handler, requests, context, calls } = harness();
		const call = handler("eth_requestAccounts", [], context);
		pendingOf(requests).approve();
		await call;
		expect(choicesSent(calls)).toEqual(["existing"]);
		// No other call to the provider names a choice.
		for (const { method, params } of calls) {
			if (method === "eth_requestAccounts") continue;
			expect(JSON.stringify(params ?? null)).not.toContain("connectChoice");
		}
	});

	it("never lets the application choose: its own params are replaced", async () => {
		const { handler, requests, context, calls } = harness();
		const call = handler(
			"eth_requestAccounts",
			[{ connectChoice: "existing" }],
			context,
		);
		pendingOf(requests).approve();
		await call;
		expect(choicesSent(calls)).toEqual(["new"]);
	});

	it("offers no connect choice on other consent screens", async () => {
		const { handler, requests, context, calls } = harness();
		const call = handler("personal_sign", ["0x68690a", "0xabc"], context);
		await Promise.resolve();
		expect(pendingOf(requests, "sign")).not.toHaveProperty("offer");
		expect(pendingOf(requests, "sign")).not.toHaveProperty(
			"approveAlternative",
		);
		pendingOf(requests).approve();
		await call;
		expect(choicesSent(calls)).toEqual([]);
	});
});
