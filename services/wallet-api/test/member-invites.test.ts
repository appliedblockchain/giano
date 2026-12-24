import { createHash } from "node:crypto";
import { eq } from "drizzle-orm";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
	pendingAdditions,
	tenants,
	walletManagementLog,
} from "../src/db/schema.js";
import {
	ownerKeyOf,
	startTestStack,
	stopTestStack,
	TENANT_A,
	TENANT_B,
	type TestContext,
} from "./setup.js";
import {
	createAuthenticator,
	makeAuthenticationResponse,
	makeRegistrationResponse,
	type TestAuthenticator,
} from "./webauthn-fixtures.js";

/**
 * Member invites, security level 1 for adding a passkey (openspec member-invites). An admin's
 * session opens an invite; a member who holds only the token sets up a passkey that stays inert;
 * only the admin's on-chain approval, confirmed by reading the chain, binds it.
 */

const MAX_INVITES = 2;
let ctx: TestContext;

beforeAll(async () => {
	ctx = await startTestStack({
		PENDING_INVITE_MAX_OPEN_PER_USER: String(MAX_INVITES),
	});
}, 120_000);

afterAll(async () => {
	if (ctx) await stopTestStack(ctx);
});

const ORIGIN = TENANT_A.walletOrigin;
let users = 0;

async function setInvites(value: unknown) {
	await ctx.db
		.update(tenants)
		.set({ memberInvites: value as { enabled: boolean } })
		.where(eq(tenants.slug, TENANT_A.slug));
}

beforeEach(async () => {
	await setInvites({ enabled: true, ttlSeconds: 604800 });
});

type Registered = {
	walletAddress: string;
	credentialId: string;
	session: { token: string };
};

async function registerAdmin(): Promise<
	Registered & { externalUserId: string }
> {
	const externalUserId = `invite-admin-${++users}`;
	const auth = createAuthenticator();
	const options = await ctx.app.inject({
		method: "POST",
		url: "/v1/webauthn/options",
		headers: { origin: ORIGIN },
		payload: { externalUserId, kind: "registration" },
	});
	const res = await ctx.app.inject({
		method: "POST",
		url: "/v1/webauthn/registration/verify",
		headers: { origin: ORIGIN },
		payload: {
			externalUserId,
			response: makeRegistrationResponse(auth, {
				challenge: (options.json() as { challenge: string }).challenge,
				origin: ORIGIN,
				rpId: TENANT_A.rpId,
			}),
		},
	});
	expect(res.statusCode).toBe(200);
	return { ...(res.json() as Registered), externalUserId };
}

const authed = (token: string) => ({
	origin: ORIGIN,
	authorization: `Bearer ${token}`,
});

const openInvite = (
	token: string,
	label: unknown = "Maria (maria@example.com)",
) =>
	ctx.app.inject({
		method: "POST",
		url: "/v1/wallet/pending-additions",
		headers: authed(token),
		payload: { kind: "invite", label },
	});

async function invite(token: string) {
	const res = await openInvite(token);
	expect(res.statusCode, res.body).toBe(200);
	return res.json() as {
		id: string;
		kind: string;
		claimCode: string | null;
		inviteToken: string;
		expiresAt: string;
	};
}

const claim = (inviteToken: string, origin = ORIGIN) =>
	ctx.app.inject({
		method: "POST",
		url: "/v1/wallet/pending-additions/claim",
		headers: { origin },
		payload: { inviteToken },
	});

async function join(inviteToken: string, auth: TestAuthenticator) {
	const claimed = await claim(inviteToken);
	expect(claimed.statusCode, claimed.body).toBe(200);
	const { challenge } = claimed.json() as { challenge: string };
	return ctx.app.inject({
		method: "POST",
		url: "/v1/wallet/pending-additions/claim/fill",
		headers: {
			origin: ORIGIN,
			"user-agent": "Mozilla/5.0 (Macintosh) Firefox/130.0",
		},
		payload: {
			inviteToken,
			response: makeRegistrationResponse(auth, {
				challenge,
				origin: ORIGIN,
				rpId: TENANT_A.rpId,
			}),
		},
	});
}

const status = async (inviteToken: string) => {
	const res = await ctx.app.inject({
		method: "POST",
		url: "/v1/wallet/pending-additions/invite/status",
		headers: { origin: ORIGIN },
		payload: { inviteToken },
	});
	return (res.json() as { status: string }).status;
};

const keyHex = (auth: TestAuthenticator) => ({
	x: `0x${auth.publicKeyX.toString("hex")}`,
	y: `0x${auth.publicKeyY.toString("hex")}`,
});

describe("the tenant switch", () => {
	it("refuses an invite when member invites are off", async () => {
		await setInvites({ enabled: false });
		const admin = await registerAdmin();
		const res = await openInvite(admin.session.token);
		expect(res.statusCode).toBe(403);
		expect((res.json() as { error: string }).error).toBe("invites-not-enabled");
	});

	it("tells the session's wallet what the tenant allows", async () => {
		const admin = await registerAdmin();
		const me = await ctx.app.inject({
			method: "GET",
			url: "/v1/me",
			headers: authed(admin.session.token),
		});
		expect(
			(me.json() as { tenant: { memberInvites: unknown } }).tenant
				.memberInvites,
		).toEqual({ enabled: true, ttlSeconds: 604800, fingerprintCheck: true });
	});

	it.each([
		// A tenant stored before the option exists has the check on.
		[{ enabled: true, ttlSeconds: 604800 }, true],
		[{ enabled: true, ttlSeconds: 604800, fingerprintCheck: true }, true],
		[{ enabled: true, ttlSeconds: 604800, fingerprintCheck: false }, false],
	])(
		"tells the admin's wallet and the member's screen whether to show the fingerprint: %j",
		async (stored, fingerprintCheck) => {
			await setInvites(stored);
			const admin = await registerAdmin();
			const me = await ctx.app.inject({
				method: "GET",
				url: "/v1/me",
				headers: authed(admin.session.token),
			});
			expect(me.json()).toMatchObject({
				tenant: { memberInvites: { fingerprintCheck } },
			});
			const { inviteToken } = await invite(admin.session.token);
			const res = await ctx.app.inject({
				method: "POST",
				url: "/v1/wallet/pending-additions/invite/status",
				headers: { origin: ORIGIN },
				payload: { inviteToken },
			});
			expect(res.json()).toEqual({ status: "open", fingerprintCheck });
		},
	);

	it("still opens a level-0 device slot with no body", async () => {
		const admin = await registerAdmin();
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/wallet/pending-additions",
			headers: authed(admin.session.token),
		});
		expect(res.statusCode).toBe(200);
		expect(res.json()).toMatchObject({ kind: "device" });
		expect((res.json() as { claimCode: string }).claimCode).toMatch(
			/^[0-9A-Z]{8}$/,
		);
	});
});

describe("an invite from start to approval", () => {
	it("binds the member's passkey only after the admin's on-chain approval", async () => {
		const admin = await registerAdmin();
		const created = await invite(admin.session.token);
		expect(created.kind).toBe("invite");
		expect(created.claimCode).toBeNull();

		// The member holds only the token. The claim names the wallet and the label, nothing else.
		const claimed = await claim(created.inviteToken);
		expect(claimed.json()).toMatchObject({
			walletAddress: admin.walletAddress,
			label: "Maria (maria@example.com)",
		});

		const member = createAuthenticator();
		const filled = await join(created.inviteToken, member);
		expect(filled.statusCode, filled.body).toBe(200);
		// Inert: no session, and not a credential of anyone yet.
		expect(filled.json()).not.toHaveProperty("session");
		const before = await ctx.app.inject({
			method: "GET",
			url: "/v1/me/credentials",
			headers: authed(admin.session.token),
		});
		expect(
			(before.json() as { credentials: unknown[] }).credentials,
		).toHaveLength(1);
		expect(await status(created.inviteToken)).toBe("waiting");

		// The admin's wallet lists it with where it was set up and its key.
		const list = await ctx.app.inject({
			method: "GET",
			url: "/v1/wallet/pending-additions?kind=invite",
			headers: authed(admin.session.token),
		});
		const [listed] = (
			list.json() as { invites: Array<Record<string, unknown>> }
		).invites;
		expect(listed).toMatchObject({
			id: created.id,
			status: "filled",
			label: "Maria (maria@example.com)",
			publicKey: keyHex(member),
			addedFrom: { browser: "Firefox" },
		});

		// Completion before the chain carries the owner is refused.
		const early = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${created.id}/complete`,
			headers: authed(admin.session.token),
			payload: { chainIds: [31337] },
		});
		expect(early.statusCode).toBe(409);
		expect((early.json() as { error: string }).error).toBe(
			"not-an-owner-on-chain",
		);

		// The admin approves on-chain; completion binds the passkey, named after the label.
		ctx.chainState.contracts.add(admin.walletAddress.toLowerCase());
		ctx.chainState.ownerKeys.add(
			ownerKeyOf(keyHex(member).x, keyHex(member).y),
		);
		const completed = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${created.id}/complete`,
			headers: authed(admin.session.token),
			payload: { chainIds: [31337] },
		});
		expect(completed.statusCode, completed.body).toBe(200);
		expect(await status(created.inviteToken)).toBe("approved");
		const after = await ctx.app.inject({
			method: "GET",
			url: "/v1/me/credentials",
			headers: authed(admin.session.token),
		});
		const names = (
			after.json() as { credentials: Array<{ name: string | null }> }
		).credentials.map((c) => c.name);
		expect(names).toContain("Maria (maria@example.com)");

		// The member signs in with the discoverable flow, as the wallet's user.
		const options = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: { origin: ORIGIN },
			// The member's browser knows no user of this wallet: it signs in with whichever passkey it holds.
			payload: {
				externalUserId: "member-browser",
				kind: "authentication",
				discoverable: true,
			},
		});
		const signedIn = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/authentication/verify",
			headers: { origin: ORIGIN },
			payload: {
				response: makeAuthenticationResponse(member, {
					challenge: (options.json() as { challenge: string }).challenge,
					origin: ORIGIN,
					rpId: TENANT_A.rpId,
				}),
			},
		});
		expect(signedIn.statusCode, signedIn.body).toBe(200);
		expect((signedIn.json() as Registered).walletAddress).toBe(
			admin.walletAddress,
		);
	});
});

describe("the token", () => {
	it("is stored only as its hash, and never written to the audit log", async () => {
		const admin = await registerAdmin();
		const created = await invite(admin.session.token);
		const [row] = await ctx.db
			.select()
			.from(pendingAdditions)
			.where(eq(pendingAdditions.id, created.id));
		expect(row.inviteTokenHash).toBe(
			createHash("sha256").update(created.inviteToken).digest("hex"),
		);
		expect(JSON.stringify(row)).not.toContain(created.inviteToken);
		await join(created.inviteToken, createAuthenticator());
		const log = await ctx.db.select().from(walletManagementLog);
		expect(JSON.stringify(log)).not.toContain(created.inviteToken);
		const opened = log.find(
			(entry) =>
				entry.action === "pending-opened" &&
				(entry.detail as { pendingAdditionId?: string }).pendingAdditionId ===
					created.id,
		);
		expect(opened?.detail).toMatchObject({
			kind: "invite",
			label: "Maria (maria@example.com)",
		});
	});

	it("means nothing on another tenant's origin", async () => {
		const admin = await registerAdmin();
		const created = await invite(admin.session.token);
		const res = await claim(created.inviteToken, TENANT_B.walletOrigin);
		expect(res.statusCode).toBe(404);
		expect((res.json() as { error: string }).error).toBe("invite-unknown");
	});

	it("is spent by the first passkey", async () => {
		const admin = await registerAdmin();
		const created = await invite(admin.session.token);
		expect(
			(await join(created.inviteToken, createAuthenticator())).statusCode,
		).toBe(200);
		const second = await claim(created.inviteToken);
		expect(second.statusCode).toBe(409);
		expect((second.json() as { error: string }).error).toBe(
			"pending-already-filled",
		);
	});

	it("cannot be redeemed at registration", async () => {
		const admin = await registerAdmin();
		const created = await invite(admin.session.token);
		const claimed = await claim(created.inviteToken);
		const { challenge } = claimed.json() as { challenge: string };
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: ORIGIN },
			payload: {
				externalUserId: admin.externalUserId,
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge,
					origin: ORIGIN,
					rpId: TENANT_A.rpId,
				}),
			},
		});
		expect(res.statusCode).toBeGreaterThanOrEqual(400);
		expect(res.json()).not.toHaveProperty("session");
	});
});

describe("lifetime and closing", () => {
	it("restarts the deadline when the member's passkey arrives", async () => {
		const admin = await registerAdmin();
		const created = await invite(admin.session.token);
		// The member arrives a minute before the invite would expire.
		await ctx.db
			.update(pendingAdditions)
			.set({ expiresAt: new Date(Date.now() + 60_000) })
			.where(eq(pendingAdditions.id, created.id));
		await join(created.inviteToken, createAuthenticator());
		const [row] = await ctx.db
			.select()
			.from(pendingAdditions)
			.where(eq(pendingAdditions.id, created.id));
		expect(row.expiresAt.getTime()).toBeGreaterThan(
			Date.now() + 604800_000 - 60_000,
		);
	});

	it("refuses an expired invite with a reason the member can act on", async () => {
		const admin = await registerAdmin();
		const created = await invite(admin.session.token);
		await ctx.db
			.update(pendingAdditions)
			.set({ expiresAt: new Date(Date.now() - 1_000) })
			.where(eq(pendingAdditions.id, created.id));
		const res = await claim(created.inviteToken);
		expect(res.statusCode).toBe(410);
		expect(await status(created.inviteToken)).toBe("expired");
	});

	it("refuses an invite the admin cancelled", async () => {
		const admin = await registerAdmin();
		const created = await invite(admin.session.token);
		const cancelled = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${created.id}/decline`,
			headers: authed(admin.session.token),
			payload: { reason: "cancelled" },
		});
		expect(cancelled.statusCode).toBe(200);
		const res = await claim(created.inviteToken);
		expect(res.statusCode).toBe(409);
		expect((res.json() as { error: string }).error).toBe("pending-declined");
		expect(await status(created.inviteToken)).toBe("declined");
	});
});

describe("limits and input", () => {
	it("caps the invites open or waiting per user, apart from device slots", async () => {
		const admin = await registerAdmin();
		for (let n = 0; n < MAX_INVITES; n++) await invite(admin.session.token);
		const over = await openInvite(admin.session.token);
		expect(over.statusCode).toBe(429);
		// A level-0 slot still opens: the caps are separate.
		const device = await ctx.app.inject({
			method: "POST",
			url: "/v1/wallet/pending-additions",
			headers: authed(admin.session.token),
		});
		expect(device.statusCode).toBe(200);
	});

	it("refuses an empty, long, control, bidi or separator label", async () => {
		const admin = await registerAdmin();
		for (const label of [
			"  ",
			"x".repeat(121),
			"Maria\u0007",
			"Maria\u0085", // C1
			"Maria \u202Egnp.exe", // right-to-left override
			"Maria\u2028Bob", // line separator
		]) {
			const res = await openInvite(admin.session.token, label);
			expect(res.statusCode).toBe(400);
			expect((res.json() as { error: string }).error).toBe("invalid-label");
		}
	});
});

describe("limits under load", () => {
	it("holds the cap when invites are opened in parallel", async () => {
		const admin = await registerAdmin();
		const results = await Promise.all(
			Array.from({ length: MAX_INVITES + 3 }, () =>
				openInvite(admin.session.token),
			),
		);
		const codes = results.map((res) => res.statusCode);
		expect(codes.filter((code) => code === 200)).toHaveLength(MAX_INVITES);
		expect(codes.filter((code) => code === 429)).toHaveLength(3);
	});
});

describe("invites turned off", () => {
	it("refuses an invite opened before, at every step the member or admin could take", async () => {
		const admin = await registerAdmin();
		const openOne = await invite(admin.session.token);
		const filledOne = await invite(admin.session.token);
		expect(
			(await join(filledOne.inviteToken, createAuthenticator())).statusCode,
		).toBe(200);
		const [filledBefore] = await ctx.db
			.select({ expiresAt: pendingAdditions.expiresAt })
			.from(pendingAdditions)
			.where(eq(pendingAdditions.id, filledOne.id));

		await setInvites({ enabled: false, ttlSeconds: 604800 });

		const refused = async (res: {
			statusCode: number;
			json: () => unknown;
		}) => {
			expect(res.statusCode).toBe(403);
			expect((res.json() as { error: string }).error).toBe(
				"invites-not-enabled",
			);
		};
		await refused(await claim(openOne.inviteToken));
		await refused(
			await ctx.app.inject({
				method: "POST",
				url: "/v1/wallet/pending-additions/claim/fill",
				headers: { origin: ORIGIN },
				payload: {
					inviteToken: openOne.inviteToken,
					response: makeRegistrationResponse(createAuthenticator(), {
						challenge: "unused",
						origin: ORIGIN,
						rpId: TENANT_A.rpId,
					}),
				},
			}),
		);
		await refused(
			await ctx.app.inject({
				method: "POST",
				url: "/v1/wallet/pending-additions/invite/status",
				headers: { origin: ORIGIN },
				payload: { inviteToken: filledOne.inviteToken },
			}),
		);
		// The admin's wallet lists none and cannot read one to approve it.
		const list = await ctx.app.inject({
			method: "GET",
			url: "/v1/wallet/pending-additions?kind=invite",
			headers: authed(admin.session.token),
		});
		expect((list.json() as { invites: unknown[] }).invites).toEqual([]);
		await refused(
			await ctx.app.inject({
				method: "GET",
				url: `/v1/wallet/pending-additions/${filledOne.id}`,
				headers: authed(admin.session.token),
			}),
		);
		// Nothing restarted the deadline.
		const [filledAfter] = await ctx.db
			.select({ expiresAt: pendingAdditions.expiresAt })
			.from(pendingAdditions)
			.where(eq(pendingAdditions.id, filledOne.id));
		expect(filledAfter.expiresAt).toEqual(filledBefore.expiresAt);

		// On again, the invites that did not expire work as before.
		await setInvites({ enabled: true, ttlSeconds: 604800 });
		expect((await claim(openOne.inviteToken)).statusCode).toBe(200);
	});

	it("still binds an invite the admin approved on-chain before invites were turned off", async () => {
		const admin = await registerAdmin();
		const created = await invite(admin.session.token);
		const member = createAuthenticator();
		await join(created.inviteToken, member);
		const key = keyHex(member);
		ctx.chainState.contracts.add(admin.walletAddress.toLowerCase());
		ctx.chainState.ownerKeys.add(ownerKeyOf(key.x, key.y));
		await setInvites({ enabled: false, ttlSeconds: 604800 });
		const completed = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${created.id}/complete`,
			headers: authed(admin.session.token),
			payload: { chainIds: [31337] },
		});
		expect(completed.statusCode, completed.body).toBe(200);
	});
});

describe("evicting whoever held the admin's session", () => {
	const inviteState = async (id: string) =>
		(
			await ctx.db
				.select({ status: pendingAdditions.status })
				.from(pendingAdditions)
				.where(eq(pendingAdditions.id, id))
		)[0].status;
	const cancelledFor = async (id: string) =>
		(
			await ctx.db
				.select({
					detail: walletManagementLog.detail,
					action: walletManagementLog.action,
				})
				.from(walletManagementLog)
				.where(eq(walletManagementLog.action, "pending-cancelled"))
		).filter(
			(row) =>
				(row.detail as { pendingAdditionId?: string }).pendingAdditionId === id,
		);

	it("closes the user's invites on sign out everywhere", async () => {
		const admin = await registerAdmin();
		const open = await invite(admin.session.token);
		const filled = await invite(admin.session.token);
		await join(filled.inviteToken, createAuthenticator());
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/sessions/logout-all",
			headers: authed(admin.session.token),
		});
		expect(res.statusCode).toBe(200);
		expect(await inviteState(open.id)).toBe("declined");
		expect(await inviteState(filled.id)).toBe("declined");
		expect(await cancelledFor(open.id)).toEqual([
			expect.objectContaining({
				detail: expect.objectContaining({ reason: "sessions-revoked" }),
			}),
		]);
		expect((await claim(open.inviteToken)).statusCode).toBe(409);
	});

	it("closes them when the tenant's admin revokes the user's sessions, and leaves other users' invites", async () => {
		const admin = await registerAdmin();
		const other = await registerAdmin();
		const mine = await invite(admin.session.token);
		const theirs = await invite(other.session.token);
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/admin/sessions/revoke",
			headers: { authorization: `Bearer ${TENANT_A.adminKey}` },
			payload: {
				walletAddress: admin.walletAddress.toUpperCase().replace("0X", "0x"),
			},
		});
		expect(res.statusCode, res.body).toBe(200);
		expect(await inviteState(mine.id)).toBe("declined");
		expect(await inviteState(theirs.id)).toBe("open");
	});

	it("closes them when the admin removes a passkey from the wallet", async () => {
		const admin = await registerAdmin();
		// A second passkey, joined through an invite and approved.
		const joined = await invite(admin.session.token);
		const member = createAuthenticator();
		await join(joined.inviteToken, member);
		const key = keyHex(member);
		ctx.chainState.contracts.add(admin.walletAddress.toLowerCase());
		ctx.chainState.ownerKeys.add(ownerKeyOf(key.x, key.y));
		const completed = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${joined.id}/complete`,
			headers: authed(admin.session.token),
			payload: { chainIds: [31337] },
		});
		const { credentialId } = completed.json() as { credentialId: string };
		const pending = await invite(admin.session.token);

		// Removed on-chain, then in the registry.
		ctx.chainState.ownerKeys.delete(ownerKeyOf(key.x, key.y));
		const removed = await ctx.app.inject({
			method: "POST",
			url: `/v1/me/credentials/${encodeURIComponent(credentialId)}/removed`,
			headers: authed(admin.session.token),
		});
		expect(removed.statusCode, removed.body).toBe(200);
		expect(await inviteState(pending.id)).toBe("declined");
		expect(await cancelledFor(pending.id)).toEqual([
			expect.objectContaining({
				detail: expect.objectContaining({ reason: "credential-removed" }),
			}),
		]);
	});
});

describe("what the member is told", () => {
	it("points the member to the wallet's admin, who alone can act", async () => {
		const admin = await registerAdmin();
		const expired = await invite(admin.session.token);
		await ctx.db
			.update(pendingAdditions)
			.set({ expiresAt: new Date(Date.now() - 1_000) })
			.where(eq(pendingAdditions.id, expired.id));
		expect((await claim(expired.inviteToken)).json()).toMatchObject({
			error: "pending-expired",
			message: expect.stringMatching(/ask the wallet's admin for a new one/),
		});

		const used = await invite(admin.session.token);
		await join(used.inviteToken, createAuthenticator());
		expect((await claim(used.inviteToken)).json()).toMatchObject({
			error: "pending-already-filled",
			message: expect.stringMatching(
				/tell the wallet's admin not to approve it/,
			),
		});
	});
});
