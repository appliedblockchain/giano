import { describe, expect, it, vi } from "vitest";
import { createHostInvites } from "../../src/host/wallet-api-adapters";
import { pendingOf } from "../helpers";
import { harness } from "../support/host-harness";

describe("giano_inviteMember (openspec member-invites)", () => {
	const TOKEN = "test-invite-token-xxxxxxxxxxxxxxxxxxxxxxxxx";
	const invitesWith = (enabled: boolean) => ({
		policy: vi.fn(async () => ({ enabled })),
		open: vi.fn(async () => ({
			inviteToken: TOKEN,
			expiresAt: "2026-01-08T00:00:00Z",
		})),
		walletOrigin: () => "https://wallet.example",
	});

	it("asks the signed-in admin, then returns only the invite link and its expiry", async () => {
		const invites = invitesWith(true);
		const { handler, requests, context } = harness(31337, {
			session: "token",
			invites,
		});
		const call = handler(
			"giano_inviteMember",
			[{ label: "  Maria (maria@example.com) " }],
			context,
		);
		await vi.waitFor(() => expect(requests.current?.kind).toBe("invite"));
		expect(pendingOf(requests, "invite").label).toBe(
			"Maria (maria@example.com)",
		);
		expect(invites.open).not.toHaveBeenCalled();
		pendingOf(requests, "invite").approve();
		await expect(call).resolves.toEqual({
			inviteUrl: `https://wallet.example/#invite=${TOKEN}`,
			expiresAt: "2026-01-08T00:00:00Z",
		});
		expect(invites.open).toHaveBeenCalledWith(
			expect.anything(),
			"Maria (maria@example.com)",
		);
	});

	it("refuses with 4200 before any screen when the tenant has invites off", async () => {
		const { handler, requests, context } = harness(31337, {
			session: "token",
			invites: invitesWith(false),
		});
		await expect(
			handler("giano_inviteMember", [{ label: "Maria" }], context),
		).rejects.toMatchObject({
			code: 4200,
			data: { reason: "invites-not-enabled" },
		});
		expect(requests.current).toBeNull();
	});

	it("answers 4001 when the admin rejects, and opens nothing", async () => {
		const invites = invitesWith(true);
		const { handler, requests, context } = harness(31337, {
			session: "token",
			invites,
		});
		const call = handler("giano_inviteMember", [{ label: "Maria" }], context);
		await vi.waitFor(() => expect(requests.current?.kind).toBe("invite"));
		pendingOf(requests, "invite").reject();
		await expect(call).rejects.toMatchObject({ code: 4001 });
		expect(invites.open).not.toHaveBeenCalled();
	});

	it("refuses a bad label, an unconnected origin, and a signed-out wallet", async () => {
		const ok = harness(31337, { session: "token", invites: invitesWith(true) });
		for (const params of [
			[],
			[{}],
			[{ label: "" }],
			[{ label: "x".repeat(121) }],
			[{ label: "a\u0007" }],
			[{ label: "a\u0085" }], // C1, as wallet-api refuses
			[{ label: "Maria \u202Egnp.exe" }], // right-to-left override
			[{ label: "a\u2028b" }], // line separator
		]) {
			await expect(
				ok.handler("giano_inviteMember", params, ok.context),
			).rejects.toMatchObject({ code: -32602 });
		}
		const stranger = harness(31337, {
			session: "token",
			connected: false,
			invites: invitesWith(true),
		});
		await expect(
			stranger.handler(
				"giano_inviteMember",
				[{ label: "Maria" }],
				stranger.context,
			),
		).rejects.toMatchObject({ code: 4100 });
		const signedOut = harness(31337, {
			session: null,
			invites: invitesWith(true),
		});
		await expect(
			signedOut.handler(
				"giano_inviteMember",
				[{ label: "Maria" }],
				signedOut.context,
			),
		).rejects.toMatchObject({ code: 4100 });
	});

	it("refuses before any screen on an opaque origin, where no link can be given", async () => {
		const invites = { ...invitesWith(true), walletOrigin: () => "null" };
		const { handler, requests, context } = harness(31337, {
			session: "token",
			invites,
		});
		await expect(
			handler("giano_inviteMember", [{ label: "Maria" }], context),
		).rejects.toMatchObject({ code: 4200 });
		expect(requests.current).toBeNull();
		expect(invites.open).not.toHaveBeenCalled();
	});

	it("points invite links at the configured wallet origin, and at the page's origin without one (KIT-7)", () => {
		expect(globalThis.location.origin).not.toBe("https://wallet.example");
		expect(
			createHostInvites("/api", "https://wallet.example").walletOrigin(),
		).toBe("https://wallet.example");
		expect(createHostInvites("/api").walletOrigin()).toBe(
			globalThis.location.origin,
		);
	});
});
