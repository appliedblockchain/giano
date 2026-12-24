import {
	type MemberInvite,
	type MemberInviteState,
	ownerFingerprint,
} from "@appliedblockchain/giano-wallet-core";
import type { Hex } from "viem";
import { describe, expect, it, type vi } from "vitest";
import {
	INVITE_APPROVAL_WARNING,
	INVITE_APPROVAL_WARNING_NO_FINGERPRINT,
	type ManagementFlow,
} from "../../src/management/controller";
import {
	bytesA,
	bytesB,
	flowIs,
	harness,
	keyB,
	settle,
	WALLET,
} from "../support/management-harness";

describe("member invites (openspec member-invites)", () => {
	const filledInvite: MemberInvite = {
		id: "invite-1",
		kind: "invite",
		label: "Maria (maria@example.com)",
		status: "filled",
		createdAt: "2026-01-01T00:00:00Z",
		expiresAt: "2026-01-08T00:00:00Z",
		filledAt: "2026-01-02T00:00:00Z",
		publicKey: keyB,
		addedFrom: { device: "Mac", browser: "Firefox" },
		provider: "iCloud Keychain",
	};

	it("carries the owner bytes of a filled invite's passkey, and none while the invite is open", async () => {
		const open: MemberInvite = {
			...filledInvite,
			id: "invite-2",
			status: "open",
			filledAt: null,
			publicKey: null,
		};
		const { controller } = harness({
			invitesEnabled: true,
			invites: [filledInvite, open],
		});
		await controller.load();
		expect(
			controller.state.pendingInvites.map((invite) => invite.ownerBytes),
		).toEqual([bytesB, null]);
	});

	it("lists the waiting invites with their fingerprint, only when the tenant allows invites", async () => {
		const off = harness({ invites: [filledInvite] });
		await off.controller.load();
		expect(off.controller.state.pendingInvites).toEqual([]);
		expect(off.api.listInvites).not.toHaveBeenCalled();

		const on = harness({ invitesEnabled: true, invites: [filledInvite] });
		await on.controller.load();
		expect(on.controller.state.memberInvites).toEqual({
			enabled: true,
			ttlSeconds: 604800,
		});
		expect(on.controller.state.pendingInvites).toEqual([
			expect.objectContaining({
				id: "invite-1",
				status: "filled",
				fingerprint: ownerFingerprint(bytesB),
				provider: "iCloud Keychain",
			}),
		]);
	});

	it("says whether the invites could be read, so an unread list is not shown as an empty one", async () => {
		const off = harness();
		expect(off.controller.state.pendingInvitesKnown).toBe(false);
		await off.controller.load();
		expect(off.controller.state.pendingInvitesKnown).toBe(true);

		const on = harness({ invitesEnabled: true, invites: [filledInvite] });
		const list = on.api.listInvites as ReturnType<typeof vi.fn>;
		list.mockRejectedValueOnce(new Error("503"));
		await on.controller.load();
		expect(on.controller.state.pendingInvites).toEqual([]);
		expect(on.controller.state.pendingInvitesKnown).toBe(false);

		await on.controller.load();
		expect(on.controller.state.pendingInvites).toHaveLength(1);
		expect(on.controller.state.pendingInvitesKnown).toBe(true);

		// A later read that fails keeps the rows, and says that they may be old.
		list.mockRejectedValueOnce(new Error("503"));
		await on.controller.load();
		expect(on.controller.state.pendingInvites).toHaveLength(1);
		expect(on.controller.state.pendingInvitesKnown).toBe(false);
	});

	it.each(["me", "listCredentials"] as const)(
		"says that the invites may be old when a reload fails before reading them (%s)",
		async (call) => {
			const h = harness({ invitesEnabled: true, invites: [filledInvite] });
			await h.controller.load();
			expect(h.controller.state.pendingInvitesKnown).toBe(true);

			(h.api[call] as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
				new Error("503"),
			);
			await h.controller.load();
			expect(h.controller.state.error).toBe("503");
			expect(h.controller.state.pendingInvites).toHaveLength(1);
			expect(h.controller.state.pendingInvitesKnown).toBe(false);

			await h.controller.load();
			expect(h.controller.state.pendingInvitesKnown).toBe(true);
		},
	);

	it("returns the invite link on the wallet origin", async () => {
		const h = harness({ invitesEnabled: true });
		await h.controller.load();
		const created = await h.controller.createInvite(
			"Maria (maria@example.com)",
		);
		expect(h.api.openInvite).toHaveBeenCalledWith("Maria (maria@example.com)");
		expect(created.inviteUrl).toBe(
			"https://wallet.example/#invite=test-invite-token-xxxxxxxxxxxxxxxxxxxxxxxxx",
		);
	});

	it("approves with the warning and the fingerprint, writing the chain before the registry binds", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
		});
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		const confirm = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "invite"; step: "confirm" }
		>;
		expect(confirm.fingerprint).toBe(ownerFingerprint(bytesB));
		expect(confirm.warning).toMatch(/full control/);
		confirm.approve();
		await settle(flowIs(h, "invite", "done"));
		expect(h.events.indexOf("registry:bind")).toBeGreaterThan(
			h.events.indexOf("receipt:31337"),
		);
		expect(h.api.completePendingAddition).toHaveBeenCalledWith("invite-1", {
			chainIds: [31337],
			name: undefined,
		});
		expect(h.depositPasskey).not.toHaveBeenCalled();
		expect((h.controller.state.flow as { ok: boolean }).ok).toBe(true);
	});

	it.each([
		[{}, true], // a wallet-api from before the option
		[{ fingerprintCheck: true }, true],
		[{ fingerprintCheck: false }, false],
	])(
		"asks the admin to compare the fingerprint unless the tenant skips it: %j",
		async (tenant, checked) => {
			const h = harness({
				invitesEnabled: true,
				invites: [filledInvite],
				fingerprintCheck: { tenant, member: true },
			});
			await h.controller.load();
			h.controller.startApproveInvite("invite-1");
			await settle(flowIs(h, "invite", "confirm"));
			const confirm = h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "invite"; step: "confirm" }
			>;
			expect(confirm.fingerprintCheck).toBe(checked);
			// Full control is said either way; the fingerprint only when it is shown.
			expect(confirm.warning).toMatch(/full control/);
			expect(/fingerprint/.test(confirm.warning)).toBe(checked);
		},
	);

	it("still needs the admin's passkey on-chain when the tenant skips the fingerprint check", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
			fingerprintCheck: { tenant: { fingerprintCheck: false }, member: false },
		});
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "invite"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "invite", "done"));
		expect(h.events.indexOf("receipt:31337")).toBeGreaterThan(-1);
		expect(h.events.indexOf("registry:bind")).toBeGreaterThan(
			h.events.indexOf("receipt:31337"),
		);
	});

	it.each([
		[true, false],
		[false, true],
	])(
		"opens the review with the setting of now, as the member's screen has it: %s at load, then %s",
		async (atLoad, now) => {
			const fingerprintCheck = {
				tenant: { fingerprintCheck: atLoad },
				member: atLoad,
			};
			const h = harness({
				invitesEnabled: true,
				invites: [filledInvite],
				fingerprintCheck,
			});
			await h.controller.load();
			fingerprintCheck.tenant.fingerprintCheck = now;
			h.controller.startApproveInvite("invite-1");
			// Nothing to compare, or to approve, until the setting is known.
			expect(h.controller.state.flow).toEqual({
				type: "invite",
				step: "preparing",
				dismiss: expect.any(Function),
			});
			await settle(flowIs(h, "invite", "confirm"));
			expect(h.controller.state.flow).toMatchObject({
				fingerprintCheck: now,
				warning: now
					? INVITE_APPROVAL_WARNING
					: INVITE_APPROVAL_WARNING_NO_FINGERPRINT,
			});
		},
	);

	it("asks for the comparison when the setting cannot be read as the review opens", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			fingerprintCheck: { tenant: { fingerprintCheck: false }, member: false },
		});
		await h.controller.load();
		(h.api.me as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
			new Error("offline"),
		);
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		expect(h.controller.state.flow).toMatchObject({
			fingerprint: ownerFingerprint(bytesB),
			fingerprintCheck: true,
			warning: INVITE_APPROVAL_WARNING,
		});
	});

	it("does not open the review after the admin left while the setting was read", async () => {
		const h = harness({ invitesEnabled: true, invites: [filledInvite] });
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		h.controller.state.flow?.dismiss();
		await new Promise((resolve) => setTimeout(resolve, 20));
		expect(h.controller.state.flow).toBeNull();
	});

	it("asks for the comparison before signing when the check was turned on after the review opened", async () => {
		const fingerprintCheck = {
			tenant: { fingerprintCheck: false },
			member: false,
		};
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
			fingerprintCheck,
		});
		type Confirm = Extract<ManagementFlow, { type: "invite"; step: "confirm" }>;
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		const stale = h.controller.state.flow as Confirm;
		expect(stale.fingerprintCheck).toBe(false);
		// The review stays open while a platform admin turns the check on.
		fingerprintCheck.tenant.fingerprintCheck = true;
		stale.approve();
		await settle(flowIs(h, "invite", "confirm"));
		const review = h.controller.state.flow as Confirm;
		expect(review).toMatchObject({
			fingerprint: ownerFingerprint(bytesB),
			fingerprintCheck: true,
			warning: INVITE_APPROVAL_WARNING,
		});
		// A late press on the first review does not approve the second.
		stale.approve();
		expect(h.controller.state.flow).toBe(review);
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);

		review.approve();
		await settle(flowIs(h, "invite", "done"));
		expect(h.api.completePendingAddition).toHaveBeenCalledTimes(1);
	});

	it("adds nothing when the check was skipped and the setting cannot be read again", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
			fingerprintCheck: { tenant: { fingerprintCheck: false }, member: false },
		});
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		(h.api.me as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
			new Error("offline"),
		);
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "invite"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "invite", "error"));
		expect(h.controller.state.flow).toMatchObject({
			message: expect.stringMatching(/nothing was added/),
		});
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);
		expect(h.api.completePendingAddition).not.toHaveBeenCalled();
	});

	it("tells the member's screen whether to show the fingerprint, and follows a change while they wait", async () => {
		clearDevice();
		const fingerprintCheck = { tenant: {}, member: false };
		const h = harness({
			session: null,
			inviteStates: ["open", "waiting"],
			fingerprintCheck,
		});
		h.controller.joinFromInvite(TOKEN);
		await settle(flowIs(h, "join", "ready"));
		(
			h.controller.state.flow as Extract<ManagementFlow, { step: "ready" }>
		).start();
		await settle(flowIs(h, "join", "waiting"));
		expect(h.controller.state.flow).toMatchObject({ fingerprintCheck: false });

		// A platform admin turns the check on: the admin is now asked to compare, so the member needs it.
		fingerprintCheck.member = true;
		await settle(
			() =>
				(h.controller.state.flow as { fingerprintCheck?: boolean })
					.fingerprintCheck === true,
		);
		expect(h.controller.state.flow).toMatchObject({
			step: "waiting",
			fingerprint: ownerFingerprint(bytesB),
		});
		h.controller.state.flow?.dismiss();

		// Opened again on this device, the link says the same.
		fingerprintCheck.member = false;
		const back = harness({
			session: null,
			inviteStates: ["waiting"],
			fingerprintCheck,
		});
		back.controller.joinFromInvite(TOKEN);
		await settle(flowIs(back, "join", "waiting"));
		expect(back.controller.state.flow).toMatchObject({
			fingerprintCheck: false,
		});
		back.controller.state.flow?.dismiss();
	});

	it("keeps the fingerprint comparison when adding a device, whatever the invites skip", async () => {
		const h = harness({
			invitesEnabled: true,
			chains: { 31337: { deployed: true, owners: [bytesA] } },
			fingerprintCheck: { tenant: { fingerprintCheck: false }, member: false },
		});
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "filled",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: keyB,
		});
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		expect(h.controller.state.flow).toMatchObject({
			fingerprint: ownerFingerprint(bytesB),
		});
	});

	it("approves when the first chain refuses but another sponsors, as the add flows do", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: true, owners: [bytesA] },
			},
			preflights: {
				31337: {
					state: "refused",
					reason: "sponsorship-disabled",
					message: "this tenant is not registered on the paymaster",
					ruleResults: [{ rule: "paymaster-tenant", passed: false }],
				},
			},
		});
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "invite"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "invite", "done"));
		expect(h.events).toContain("receipt:31338");
		expect(h.api.completePendingAddition).toHaveBeenCalledWith("invite-1", {
			chainIds: [31338],
			name: undefined,
		});
	});

	it("declines a waiting invite, and cancels an open one", async () => {
		const h = harness({ invitesEnabled: true, invites: [filledInvite] });
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "invite"; step: "confirm" }
			>
		).decline();
		await settle(flowIs(h, "invite", "declined"));
		expect(h.api.declinePendingAddition).toHaveBeenCalledWith(
			"invite-1",
			"fingerprint-mismatch",
		);
		h.controller.state.flow?.dismiss();
		expect(await h.controller.cancelInvite("invite-2")).toBe(true);
		expect(h.api.declinePendingAddition).toHaveBeenLastCalledWith(
			"invite-2",
			"cancelled",
		);
	});

	it("joins from a token with no session, waits for the admin, and marks the device once approved", async () => {
		localStorage.removeItem("giano:passkey-on-device");
		// The admin approves only when the test says so, so the waiting step can be seen.
		const states: MemberInviteState[] = ["open", "waiting"];
		const h = harness({ session: null, inviteStates: states });
		h.controller.joinFromInvite("test-invite-token-xxxxxxxxxxxxxxxxxxxxxxxxx");
		await settle(flowIs(h, "join", "ready"));
		expect(h.depositPasskey).not.toHaveBeenCalled();
		(
			h.controller.state.flow as Extract<ManagementFlow, { step: "ready" }>
		).start();
		await settle(flowIs(h, "join", "waiting"));
		expect(h.depositPasskey.mock.calls[0][0]).toMatchObject({
			inviteToken: "test-invite-token-xxxxxxxxxxxxxxxxxxxxxxxxx",
		});
		// The passkey is named after the label the admin gave, never after the wallet's address.
		const userName = h.depositPasskey.mock.calls[0][0].userName as (
			wallet: Hex | undefined,
			label: string | null,
		) => string;
		expect(userName(WALLET, "Maria (maria@example.com)")).toBe(
			"Test Wallet · Maria (maria@example.com)",
		);
		expect(userName(WALLET, null)).toBe("Test Wallet");
		expect(h.controller.state.flow).toMatchObject({
			fingerprint: ownerFingerprint(bytesB),
			label: "Maria (maria@example.com)",
		});
		states.splice(0, states.length, "approved");
		await settle(flowIs(h, "join", "approved"));
		expect(h.controller.state.flow).toMatchObject({ onThisDevice: true });
		expect(localStorage.getItem("giano:passkey-on-device")).toBe("1");
		localStorage.removeItem("giano:passkey-on-device");
	});

	const TOKEN = "test-invite-token-xxxxxxxxxxxxxxxxxxxxxxxxx";
	const clearDevice = () => {
		localStorage.removeItem("giano:passkey-on-device");
		localStorage.removeItem("giano:invite-joins");
		localStorage.removeItem("giano:passkey-joining-until");
	};

	it("tells a device that did not set up the passkey that the link was already used", async () => {
		clearDevice();
		const h = harness({ session: null, inviteStates: ["waiting"] });
		h.controller.joinFromInvite(TOKEN);
		await settle(flowIs(h, "join", "error"));
		expect(h.controller.state.flow).toMatchObject({
			code: "invite-already-used",
			message: expect.stringMatching(
				/tell your account's admin not to approve it/,
			),
		});
		expect(h.api.inviteStatus).toHaveBeenCalledTimes(1); // no polling
	});

	it("lets the device that set up the passkey come back to it days later, and marks it once approved", async () => {
		clearDevice();
		const first = harness({ session: null, inviteStates: ["open", "waiting"] });
		first.controller.joinFromInvite(TOKEN);
		await settle(flowIs(first, "join", "ready"));
		(
			first.controller.state.flow as Extract<ManagementFlow, { step: "ready" }>
		).start();
		await settle(flowIs(first, "join", "waiting"));
		// Marked as joining at once: an approval days later still finds the device marked.
		expect(localStorage.getItem("giano:passkey-on-device")).toBe("1");
		first.controller.state.flow?.dismiss();

		// The member reopens the link: waiting, with the fingerprint of the passkey set up here.
		const back = harness({ session: null, inviteStates: ["waiting"] });
		back.controller.joinFromInvite(TOKEN);
		await settle(flowIs(back, "join", "waiting"));
		expect(back.controller.state.flow).toMatchObject({
			fingerprint: ownerFingerprint(bytesB),
		});
		back.controller.state.flow?.dismiss();

		// Approved while away: reopening says so and marks this device.
		localStorage.removeItem("giano:passkey-on-device");
		const later = harness({ session: null, inviteStates: ["approved"] });
		later.controller.joinFromInvite(TOKEN);
		await settle(flowIs(later, "join", "approved"));
		expect(later.controller.state.flow).toMatchObject({ onThisDevice: true });
		expect(localStorage.getItem("giano:passkey-on-device")).toBe("1");
		clearDevice();
	});

	it("never marks a device that only watched an invite be approved", async () => {
		clearDevice();
		const h = harness({ session: null, inviteStates: ["approved"] });
		h.controller.joinFromInvite(TOKEN);
		await settle(flowIs(h, "join", "approved"));
		expect(h.controller.state.flow).toMatchObject({ onThisDevice: false });
		expect(localStorage.getItem("giano:passkey-on-device")).toBeNull();
	});

	it("stops waiting when the invite is unknown, instead of polling for ever", async () => {
		clearDevice();
		const h = harness({ session: null, inviteStates: ["open"] });
		h.controller.joinFromInvite(TOKEN);
		await settle(flowIs(h, "join", "ready"));
		(
			h.controller.state.flow as Extract<ManagementFlow, { step: "ready" }>
		).start();
		await settle(flowIs(h, "join", "waiting"));
		(h.api.inviteStatus as ReturnType<typeof vi.fn>).mockRejectedValue(
			Object.assign(new Error("no such invite"), {
				code: "pending-unknown",
				status: 404,
			}),
		);
		await settle(flowIs(h, "join", "error"));
		const calls = (h.api.inviteStatus as ReturnType<typeof vi.fn>).mock.calls
			.length;
		await new Promise((resolve) => setTimeout(resolve, 100));
		expect(
			(h.api.inviteStatus as ReturnType<typeof vi.fn>).mock.calls.length,
		).toBe(calls);
		clearDevice();
	});

	it("approves once however many times Approve is pressed", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
		});
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		const confirm = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "invite"; step: "confirm" }
		>;
		confirm.approve();
		expect(h.controller.state.flow).toMatchObject({ step: "preparing" });
		confirm.approve();
		await settle(flowIs(h, "invite", "done"));
		expect(h.events.filter((event) => event.startsWith("send:"))).toHaveLength(
			1,
		);
		expect(h.api.completePendingAddition).toHaveBeenCalledTimes(1);
	});

	it("writes nothing on-chain when Back follows Approve", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
		});
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		const confirm = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "invite"; step: "confirm" }
		>;
		confirm.approve();
		confirm.dismiss();
		await new Promise((resolve) => setTimeout(resolve, 50));
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);
		expect(h.api.completePendingAddition).not.toHaveBeenCalled();
	});

	it("ignores Decline once Approve was pressed: Decline works only from the confirm screen", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
		});
		await h.controller.load();
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		const confirm = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "invite"; step: "confirm" }
		>;
		confirm.approve();
		confirm.decline();
		await settle(flowIs(h, "invite", "done"));
		expect(h.api.declinePendingAddition).not.toHaveBeenCalled();
		expect(h.api.completePendingAddition).toHaveBeenCalledTimes(1);
	});

	it("shows who the invite is for when the member opens the link again", async () => {
		clearDevice();
		try {
			const first = harness({
				session: null,
				inviteStates: ["open", "waiting"],
			});
			first.controller.joinFromInvite(TOKEN);
			await settle(flowIs(first, "join", "ready"));
			(
				first.controller.state.flow as Extract<
					ManagementFlow,
					{ step: "ready" }
				>
			).start();
			await settle(flowIs(first, "join", "waiting"));
			first.controller.state.flow?.dismiss();
			const back = harness({ session: null, inviteStates: ["waiting"] });
			back.controller.joinFromInvite(TOKEN);
			await settle(flowIs(back, "join", "waiting"));
			expect(back.controller.state.flow).toMatchObject({
				label: "Maria (maria@example.com)",
				fingerprint: ownerFingerprint(bytesB),
			});
		} finally {
			clearDevice();
		}
	});

	it("offers a retry only where one can help", async () => {
		const cases: [Error, boolean][] = [
			[
				Object.assign(new Error("expired"), {
					code: "pending-expired",
					status: 410,
				}),
				false,
			],
			[
				Object.assign(new Error("declined"), {
					code: "pending-declined",
					status: 409,
				}),
				false,
			],
			[
				Object.assign(new Error("used"), {
					code: "pending-already-filled",
					status: 409,
				}),
				false,
			],
			[Object.assign(new Error("busy"), { code: "429", status: 429 }), true],
			[new TypeError("Failed to fetch"), true],
		];
		for (const [error, retry] of cases) {
			const h = harness({ session: null });
			(h.api.inviteStatus as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
				error,
			);
			h.controller.joinFromInvite(TOKEN);
			await settle(flowIs(h, "join", "error"));
			const step = h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "join"; step: "error" }
			>;
			expect(step.retry !== undefined, step.code).toBe(retry);
		}
	});

	it("offers no retry for a final answer about the link", async () => {
		const h = harness({ session: null });
		h.controller.joinFromInvite("too-short.");
		expect(
			(
				h.controller.state.flow as Extract<
					ManagementFlow,
					{ type: "join"; step: "error" }
				>
			).retry,
		).toBeUndefined();
	});

	it("signs nothing for an invite cancelled, declined or expired since it was listed", async () => {
		const h = harness({
			invitesEnabled: true,
			invites: [filledInvite],
			chains: { 31337: { deployed: true, owners: [bytesA] } },
		});
		await h.controller.load();
		(
			h.api.getPendingAddition as ReturnType<typeof vi.fn>
		).mockResolvedValueOnce({
			id: "invite-1",
			status: "declined",
			expiresAt: filledInvite.expiresAt,
			publicKey: keyB,
		});
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "invite"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "invite", "error"));
		expect(
			(h.controller.state.flow as Extract<ManagementFlow, { step: "error" }>)
				.message,
		).toMatch(/changed since it was listed/);
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);
	});

	it("says a decline that failed did not happen, since the invite can still be approved", async () => {
		const h = harness({ invitesEnabled: true, invites: [filledInvite] });
		await h.controller.load();
		(
			h.api.declinePendingAddition as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(new Error("network"));
		h.controller.startApproveInvite("invite-1");
		await settle(flowIs(h, "invite", "confirm"));
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "invite"; step: "confirm" }
			>
		).decline();
		await settle(flowIs(h, "invite", "error"));
		expect(
			(h.controller.state.flow as Extract<ManagementFlow, { step: "error" }>)
				.message,
		).toMatch(/could not be declined/);
	});

	it("keeps the invite list shown when a refresh fails", async () => {
		const h = harness({ invitesEnabled: true, invites: [filledInvite] });
		await h.controller.load();
		expect(h.controller.state.pendingInvites).toHaveLength(1);
		(h.api.listInvites as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
			new Error("503"),
		);
		await h.controller.load();
		expect(h.controller.state.pendingInvites).toHaveLength(1);
	});

	it("says a broken link is not valid, without asking wallet-api", async () => {
		const h = harness({ session: null });
		h.controller.joinFromInvite("too-short.");
		expect(h.controller.state.flow).toMatchObject({
			step: "error",
			code: "invite-invalid",
		});
		expect(h.api.inviteStatus).not.toHaveBeenCalled();
	});

	it("names a join failure so a wallet can tell a final answer from one worth retrying", async () => {
		const cases: [unknown, string][] = [
			[
				Object.assign(new Error("declined"), {
					code: "pending-declined",
					status: 409,
				}),
				"pending-declined",
			],
			[
				Object.assign(new Error("slow down"), { code: "429", status: 429 }),
				"rate-limited",
			],
			[
				Object.assign(new Error("boom"), { code: "502", status: 502 }),
				"unavailable",
			],
			[new TypeError("Failed to fetch"), "network"],
		];
		for (const [error, code] of cases) {
			const h = harness({ session: null });
			(h.api.inviteStatus as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
				error,
			);
			h.controller.joinFromInvite(TOKEN);
			await settle(flowIs(h, "join", "error"));
			expect(h.controller.state.flow).toMatchObject({ code });
		}
		// A cancelled passkey prompt.
		const h = harness({ session: null, inviteStates: ["open"] });
		h.depositPasskey.mockRejectedValueOnce(
			Object.assign(new Error("cancelled"), { name: "NotAllowedError" }),
		);
		h.controller.joinFromInvite(TOKEN);
		await settle(flowIs(h, "join", "ready"));
		(
			h.controller.state.flow as Extract<ManagementFlow, { step: "ready" }>
		).start();
		await settle(flowIs(h, "join", "error"));
		expect(h.controller.state.flow).toMatchObject({ code: "cancelled" });
	});

	it("opens no invite on an opaque origin, where there is no link to give", async () => {
		const h = harness({ invitesEnabled: true, walletOrigin: "null" });
		await h.controller.load();
		await expect(h.controller.createInvite("Maria")).rejects.toThrow(
			/own origin/,
		);
		expect(h.api.openInvite).not.toHaveBeenCalled();
	});

	it("says an invite expired or was declined without creating a passkey", async () => {
		for (const state of ["expired", "declined"] as const) {
			const h = harness({ session: null, inviteStates: [state] });
			h.controller.joinFromInvite(
				"test-invite-token-xxxxxxxxxxxxxxxxxxxxxxxxx",
			);
			await settle(flowIs(h, "join", state));
			expect(h.depositPasskey).not.toHaveBeenCalled();
		}
	});
});
