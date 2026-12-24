import { and, eq, sql } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { tenants, users } from "../src/db/schema.js";
import { createChallengeService } from "../src/services/challenges.js";
import { ceremonyHelpers } from "./helpers/ceremony.js";
import {
	startTestStack,
	stopTestStack,
	TENANT_A,
	TENANT_B,
	TEST_ORIGIN,
	TEST_RP_ID,
	type TestContext,
} from "./setup.js";
import {
	createAuthenticator,
	FLAG_UP,
	makeRegistrationResponse,
	type TestAuthenticator,
} from "./webauthn-fixtures.js";

let ctx: TestContext;

beforeAll(async () => {
	ctx = await startTestStack();
}, 120_000);

afterAll(async () => {
	if (ctx) await stopTestStack(ctx);
});

const { getOptions, register, removeCredentials } = ceremonyHelpers(() => ctx);

describe("registration ceremony", () => {
	it("registers a passkey, computes the wallet address and issues a session", async () => {
		const body = await register("user-1", createAuthenticator());
		expect(body.verified).toBe(true);
		expect(body.walletAddress).toMatch(/^0x[0-9a-fA-F]{40}$/);
		expect(body.session.token).toBeTruthy();

		// session gates /v1/me
		const me = await ctx.app.inject({
			method: "GET",
			url: "/v1/me",
			headers: { authorization: `Bearer ${body.session.token}` },
		});
		expect(me.statusCode).toBe(200);
		expect((me.json() as { externalUserId: string }).externalUserId).toBe(
			"user-1",
		);
	});

	it("rejects ceremony calls without a resolvable tenant Origin", async () => {
		const noOrigin = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			payload: { externalUserId: "x" },
		});
		expect(noOrigin.statusCode).toBe(403);
		expect((noOrigin.json() as { error: string }).error).toBe("unknown-tenant");

		const unknownOrigin = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: { origin: "https://not-a-tenant.example.com" },
			payload: { externalUserId: "x" },
		});
		expect(unknownOrigin.statusCode).toBe(403);
	});

	it("rejects challenge replay", async () => {
		const auth = createAuthenticator();
		const options = await getOptions("user-replay", "registration");
		const payload = {
			externalUserId: "user-replay",
			response: makeRegistrationResponse(auth, {
				challenge: options.challenge,
				origin: TEST_ORIGIN,
				rpId: TEST_RP_ID,
			}),
		};
		const headers = { origin: TEST_ORIGIN };
		expect(
			(
				await ctx.app.inject({
					method: "POST",
					url: "/v1/webauthn/registration/verify",
					headers,
					payload,
				})
			).statusCode,
		).toBe(200);

		// same challenge again — different credential, same clientData challenge
		const replayed = {
			externalUserId: "user-replay-2",
			response: makeRegistrationResponse(createAuthenticator(), {
				challenge: options.challenge,
				origin: TEST_ORIGIN,
				rpId: TEST_RP_ID,
			}),
		};
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers,
			payload: replayed,
		});
		expect(res.statusCode).toBe(400);
		expect((res.json() as { error: string }).error).toBe("bad-challenge");
	});

	it("rejects expired challenges", async () => {
		const options = await getOptions("user-expired", "registration");
		await ctx.db.execute(
			sql`UPDATE challenges SET expires_at = now() - interval '1 minute' WHERE challenge = ${options.challenge}`,
		);
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TEST_ORIGIN },
			payload: {
				externalUserId: "user-expired",
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge: options.challenge,
					origin: TEST_ORIGIN,
					rpId: TEST_RP_ID,
				}),
			},
		});
		expect(res.statusCode).toBe(400);
		expect((res.json() as { error: string }).error).toBe("bad-challenge");
	});

	it("rejects a response from the wrong origin", async () => {
		const options = await getOptions("user-origin", "registration");
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TEST_ORIGIN },
			payload: {
				externalUserId: "user-origin",
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge: options.challenge,
					origin: "https://evil.test",
					rpId: TEST_RP_ID,
				}),
			},
		});
		expect(res.statusCode).toBe(400);
		expect((res.json() as { error: string }).error).toBe("verification-failed");
	});

	it("rejects a response bound to the wrong RP ID", async () => {
		const options = await getOptions("user-rpid", "registration");
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TEST_ORIGIN },
			payload: {
				externalUserId: "user-rpid",
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge: options.challenge,
					origin: TEST_ORIGIN,
					rpId: "evil.test",
				}),
			},
		});
		expect(res.statusCode).toBe(400);
		expect((res.json() as { error: string }).error).toBe("verification-failed");
	});

	it("rejects a response without user verification (UP only)", async () => {
		const options = await getOptions("user-no-uv", "registration");
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TEST_ORIGIN },
			payload: {
				externalUserId: "user-no-uv",
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge: options.challenge,
					origin: TEST_ORIGIN,
					rpId: TEST_RP_ID,
					flags: FLAG_UP,
				}),
			},
		});
		expect(res.statusCode).toBe(400);
		expect((res.json() as { error: string }).error).toBe("verification-failed");
		// Nothing was registered: the user still has no credential.
		expect((await getOptions("user-no-uv")).credentialIds).toEqual([]);
	});

	it("rejects a challenge bound to a different user (challenge-user-mismatch)", async () => {
		// 'mismatch-user' exists with no active passkey on closed tenant B, so a registration
		// challenge for them is user-bound
		await register(
			"mismatch-user",
			createAuthenticator(),
			TENANT_B,
			TENANT_B.adminKey,
		);
		await removeCredentials("mismatch-user", TENANT_B);
		const options = await getOptions(
			"mismatch-user",
			"registration",
			TENANT_B,
			TENANT_B.adminKey,
		);
		expect(options.userExists).toBe(true);
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TENANT_B.walletOrigin },
			payload: {
				externalUserId: "someone-else-entirely",
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge: options.challenge,
					origin: TENANT_B.walletOrigin,
					rpId: TENANT_B.rpId,
				}),
			},
		});
		expect(res.statusCode).toBe(400);
		expect((res.json() as { error: string }).error).toBe(
			"challenge-user-mismatch",
		);
	});

	it("rejects a challenge issued for a new id when the body names an existing user", async () => {
		const victim = await register("victim-unbound", createAuthenticator());
		// 'attacker-fresh-id' does not exist, so this challenge has no bound user
		const options = await getOptions("attacker-fresh-id", "registration");
		expect(options.userExists).toBe(false);
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TEST_ORIGIN },
			payload: {
				externalUserId: "victim-unbound",
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge: options.challenge,
					origin: TEST_ORIGIN,
					rpId: TEST_RP_ID,
				}),
			},
		});
		expect(res.statusCode).toBe(400);
		// The message pins the G1 check: without it, the insert conflict further down throws the
		// same code with "challenge no longer matches this user".
		expect(res.json()).toMatchObject({
			error: "challenge-user-mismatch",
			message: "challenge was issued for a different user",
		});
		// The victim still has only their own credential, and no user was created for the fresh id.
		expect((await getOptions("victim-unbound")).credentialIds).toEqual([
			victim.credentialId,
		]);
		expect((await getOptions("attacker-fresh-id")).userExists).toBe(false);
	});

	it("rejects a challenge issued for a new id when the body names an existing user (closed registration)", async () => {
		const adminKey = TENANT_B.adminKey;
		const victim = await register(
			"victim-unbound-closed",
			createAuthenticator(),
			TENANT_B,
			adminKey,
		);
		// 'attacker-fresh-id-closed' does not exist, so this challenge has no bound user
		const options = await getOptions(
			"attacker-fresh-id-closed",
			"registration",
			TENANT_B,
			adminKey,
		);
		expect(options.userExists).toBe(false);
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TENANT_B.walletOrigin },
			payload: {
				externalUserId: "victim-unbound-closed",
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge: options.challenge,
					origin: TENANT_B.walletOrigin,
					rpId: TENANT_B.rpId,
				}),
			},
		});
		expect(res.statusCode).toBe(400);
		expect(res.json()).toMatchObject({
			error: "challenge-user-mismatch",
			message: "challenge was issued for a different user",
		});
		expect(
			(await getOptions("victim-unbound-closed", undefined, TENANT_B, adminKey))
				.credentialIds,
		).toEqual([victim.credentialId]);
		expect(
			(
				await getOptions(
					"attacker-fresh-id-closed",
					undefined,
					TENANT_B,
					adminKey,
				)
			).userExists,
		).toBe(false);
	});

	it("rejects a challenge issued for a new id when the body names an existing user whose passkeys were all removed (closed registration)", async () => {
		const adminKey = TENANT_B.adminKey;
		await register(
			"victim-unbound-removed",
			createAuthenticator(),
			TENANT_B,
			adminKey,
		);
		// With no active passkey, a closed tenant lets the user register again (registrationRefusal
		// returns null). The challenge binding is the first check that stops a challenge issued for
		// another id, and the message assertion pins that check: the create-only insert further
		// down would also refuse it, with the same code and a different message.
		await removeCredentials("victim-unbound-removed", TENANT_B);
		const options = await getOptions(
			"attacker-fresh-id-removed",
			"registration",
			TENANT_B,
			adminKey,
		);
		expect(options.userExists).toBe(false);
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TENANT_B.walletOrigin },
			payload: {
				externalUserId: "victim-unbound-removed",
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge: options.challenge,
					origin: TENANT_B.walletOrigin,
					rpId: TENANT_B.rpId,
				}),
			},
		});
		expect(res.statusCode).toBe(400);
		expect(res.json()).toMatchObject({
			error: "challenge-user-mismatch",
			message: "challenge was issued for a different user",
		});
		expect(
			(
				await getOptions(
					"victim-unbound-removed",
					undefined,
					TENANT_B,
					adminKey,
				)
			).credentialIds,
		).toEqual([]);
		expect(
			(
				await getOptions(
					"attacker-fresh-id-removed",
					undefined,
					TENANT_B,
					adminKey,
				)
			).userExists,
		).toBe(false);
	});

	it("refuses a claim challenge at registration (closed registration)", async () => {
		const victim = await register(
			"claim-redeem-victim-closed",
			createAuthenticator(),
			TENANT_B,
			TENANT_B.adminKey,
		);
		const slot = await ctx.app.inject({
			method: "POST",
			url: "/v1/wallet/pending-additions",
			headers: {
				origin: TENANT_B.walletOrigin,
				authorization: `Bearer ${victim.session.token}`,
			},
		});
		expect(slot.statusCode).toBe(200);
		const { claimCode } = slot.json() as { claimCode: string };
		const claimed = await ctx.app.inject({
			method: "POST",
			url: "/v1/wallet/pending-additions/claim",
			headers: { origin: TENANT_B.walletOrigin },
			payload: { claimCode },
		});
		expect(claimed.statusCode).toBe(200);
		const { challenge } = claimed.json() as { challenge: string };

		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TENANT_B.walletOrigin },
			payload: {
				externalUserId: "claim-redeem-victim-closed",
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge,
					origin: TENANT_B.walletOrigin,
					rpId: TENANT_B.rpId,
				}),
			},
		});
		expect(res.statusCode).toBe(400);
		expect((res.json() as { error: string }).error).toBe("bad-challenge");
		expect(
			(
				await getOptions(
					"claim-redeem-victim-closed",
					undefined,
					TENANT_B,
					TENANT_B.adminKey,
				)
			).credentialIds,
		).toEqual([victim.credentialId]);
		// The refusal must not burn the challenge: if it were consumed before the kind check,
		// anyone who saw it could break the victim's pending addition.
		const filled = await ctx.app.inject({
			method: "POST",
			url: "/v1/wallet/pending-additions/claim/fill",
			headers: { origin: TENANT_B.walletOrigin },
			payload: {
				claimCode,
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge,
					origin: TENANT_B.walletOrigin,
					rpId: TENANT_B.rpId,
				}),
			},
		});
		expect(filled.statusCode).toBe(200);
	});

	it("refuses a challenge issued for a new id once that user has registered", async () => {
		// Two challenges issued while 'race-user' did not exist: both are unbound.
		const first = await getOptions("race-user", "registration");
		const second = await getOptions("race-user", "registration");
		const verify = (challenge: string) =>
			ctx.app.inject({
				method: "POST",
				url: "/v1/webauthn/registration/verify",
				headers: { origin: TEST_ORIGIN },
				payload: {
					externalUserId: "race-user",
					response: makeRegistrationResponse(createAuthenticator(), {
						challenge,
						origin: TEST_ORIGIN,
						rpId: TEST_RP_ID,
					}),
				},
			});
		const created = await verify(first.challenge);
		expect(created.statusCode).toBe(200);
		const res = await verify(second.challenge);
		expect(res.statusCode).toBe(400);
		expect((res.json() as { error: string }).error).toBe(
			"challenge-user-mismatch",
		);
		expect((await getOptions("race-user")).credentialIds).toEqual([
			(created.json() as { credentialId: string }).credentialId,
		]);
	});

	it("refuses registration options for a user who already holds an active passkey", async () => {
		const victim = await register("victim-bound", createAuthenticator());
		// Tenant A has open registration: this call carries no credential of any kind.
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: { origin: TEST_ORIGIN },
			payload: { externalUserId: "victim-bound", kind: "registration" },
		});
		expect(res.statusCode).toBe(409);
		expect((res.json() as { error: string }).error).toBe("already-registered");
		// 'auto' still resolves to sign-in for that user.
		const auto = await getOptions("victim-bound");
		expect(auto.kind).toBe("authentication");
		expect(auto.credentialIds).toEqual([victim.credentialId]);
	});

	it("refuses to register another user's public key, which would scope a session to their wallet", async () => {
		const victimKey = createAuthenticator();
		const victim = await register("key-victim", victimKey);
		// The attacker knows only the victim's public key: a fresh credential id, the same x,y.
		const forged: TestAuthenticator = {
			...createAuthenticator(),
			publicKeyX: victimKey.publicKeyX,
			publicKeyY: victimKey.publicKeyY,
		};
		const options = await getOptions("key-attacker", "registration");
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TEST_ORIGIN },
			payload: {
				externalUserId: "key-attacker",
				response: makeRegistrationResponse(forged, {
					challenge: options.challenge,
					origin: TEST_ORIGIN,
					rpId: TEST_RP_ID,
				}),
			},
		});
		expect(res.statusCode).toBe(409);
		expect((res.json() as { error: string }).error).toBe(
			"key-already-registered",
		);
		const rows = await ctx.db.execute(sql`
			SELECT 1 FROM credentials WHERE wallet_address = ${victim.walletAddress}`);
		expect(rows.rows).toHaveLength(1);
	});

	it("on a closed tenant, refuses to add a passkey to a user who holds an active one, and lets a user with none register", async () => {
		const options = () =>
			getOptions(
				"re-register-user",
				"registration",
				TENANT_B,
				TENANT_B.adminKey,
			);
		await register(
			"re-register-user",
			createAuthenticator(),
			TENANT_B,
			TENANT_B.adminKey,
		);
		await removeCredentials("re-register-user", TENANT_B);
		// Both challenges are bound to the user, issued while they had no active passkey.
		const first = await options();
		const second = await options();
		const verify = (challenge: string) =>
			ctx.app.inject({
				method: "POST",
				url: "/v1/webauthn/registration/verify",
				headers: { origin: TENANT_B.walletOrigin },
				payload: {
					externalUserId: "re-register-user",
					response: makeRegistrationResponse(createAuthenticator(), {
						challenge,
						origin: TENANT_B.walletOrigin,
						rpId: TENANT_B.rpId,
					}),
				},
			});
		const created = await verify(first.challenge);
		expect(created.statusCode).toBe(200);
		const res = await verify(second.challenge);
		expect(res.statusCode).toBe(409);
		expect((res.json() as { error: string }).error).toBe("already-registered");
		expect(
			(
				await getOptions(
					"re-register-user",
					undefined,
					TENANT_B,
					TENANT_B.adminKey,
				)
			).credentialIds,
		).toEqual([(created.json() as { credentialId: string }).credentialId]);
	});

	it("registers only one of two concurrent registrations for the same user", async () => {
		const options = (kind?: string) =>
			getOptions("concurrent-user", kind, TENANT_B, TENANT_B.adminKey);
		await register(
			"concurrent-user",
			createAuthenticator(),
			TENANT_B,
			TENANT_B.adminKey,
		);
		await removeCredentials("concurrent-user", TENANT_B);
		const challenges = await Promise.all([
			options("registration"),
			options("registration"),
		]);
		const results = await Promise.all(
			challenges.map(({ challenge }) =>
				ctx.app.inject({
					method: "POST",
					url: "/v1/webauthn/registration/verify",
					headers: { origin: TENANT_B.walletOrigin },
					payload: {
						externalUserId: "concurrent-user",
						response: makeRegistrationResponse(createAuthenticator(), {
							challenge,
							origin: TENANT_B.walletOrigin,
							rpId: TENANT_B.rpId,
						}),
					},
				}),
			),
		);
		expect(results.map((r) => r.statusCode).sort()).toEqual([200, 409]);
		expect((await options()).credentialIds).toHaveLength(1);
	});

	it("on an open tenant, refuses registration for a user whose passkeys were all removed", async () => {
		await register("removed-open-user", createAuthenticator());
		await removeCredentials("removed-open-user");
		// Tenant A has open registration: neither an explicit request nor 'auto' gets a challenge.
		for (const kind of ["registration", "auto"]) {
			const res = await ctx.app.inject({
				method: "POST",
				url: "/v1/webauthn/options",
				headers: { origin: TEST_ORIGIN },
				payload: { externalUserId: "removed-open-user", kind },
			});
			expect(res.statusCode).toBe(409);
			expect((res.json() as { error: string }).error).toBe(
				"already-registered",
			);
		}
		// registration/verify refuses too, even with a challenge bound to the user that /options
		// would not issue (for example, one issued before the tenant opened registration).
		const tenantA = await ctx.db.query.tenants.findFirst({
			where: eq(tenants.slug, TENANT_A.slug),
		});
		if (!tenantA) throw new Error("tenant A is missing");
		const user = await ctx.db.query.users.findFirst({
			where: and(
				eq(users.tenantId, tenantA.id),
				eq(users.externalId, "removed-open-user"),
			),
		});
		if (!user) throw new Error("removed-open-user was not registered");
		const challenge = await createChallengeService(ctx.db, 300).issue(
			"registration",
			user.id,
			user.tenantId,
			"removed-open-user",
		);
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TEST_ORIGIN },
			payload: {
				externalUserId: "removed-open-user",
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge,
					origin: TEST_ORIGIN,
					rpId: TEST_RP_ID,
				}),
			},
		});
		expect(res.statusCode).toBe(409);
		expect((res.json() as { error: string }).error).toBe("already-registered");
		const active = await ctx.db.execute(sql`
			SELECT 1 FROM credentials WHERE user_id = ${user.id} AND removed_at IS NULL`);
		expect(active.rows).toHaveLength(0);
	});

	it("refuses to register a removed owner's key again under a new externalUserId", async () => {
		const auth = createAuthenticator();
		await register("removed-key-owner", auth);
		await removeCredentials("removed-key-owner");
		// Tenant A has open registration: a fresh id gets a challenge with only the Origin.
		const options = await getOptions("removed-key-new-id", "registration");
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TEST_ORIGIN },
			payload: {
				externalUserId: "removed-key-new-id",
				// the removed owner's key under a new credential id, as a hand-built 'none' attestation allows
				response: makeRegistrationResponse(
					{ ...auth, credentialId: Buffer.alloc(32, 0x29) },
					{
						challenge: options.challenge,
						origin: TEST_ORIGIN,
						rpId: TEST_RP_ID,
					},
				),
			},
		});
		expect(res.statusCode).toBe(409);
		expect((res.json() as { error: string }).error).toBe(
			"key-already-registered",
		);
		expect((await getOptions("removed-key-new-id")).userExists).toBe(false);
	});

	it("refuses a key removed on another tenant with the generic verification failure, which says nothing about that tenant", async () => {
		const auth = createAuthenticator();
		await register("removed-elsewhere-owner", auth);
		await removeCredentials("removed-elsewhere-owner");
		const options = await getOptions(
			"removed-elsewhere-new-id",
			"registration",
			TENANT_B,
			TENANT_B.adminKey,
		);
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TENANT_B.walletOrigin },
			payload: {
				externalUserId: "removed-elsewhere-new-id",
				response: makeRegistrationResponse(
					{ ...auth, credentialId: Buffer.alloc(32, 0x2a) },
					{
						challenge: options.challenge,
						origin: TENANT_B.walletOrigin,
						rpId: TENANT_B.rpId,
					},
				),
			},
		});
		expect(res.statusCode).toBe(400);
		expect(res.json()).toMatchObject({
			error: "verification-failed",
			message: "registration response could not be verified",
		});
	});

	it("requires the tenant's own admin key for options when open_registration is false", async () => {
		// tenant B runs with closed registration on the shared stack — no second app needed
		const anonymous = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: { origin: TENANT_B.walletOrigin },
			payload: { externalUserId: "x" },
		});
		expect(anonymous.statusCode).toBe(401);

		const admin = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: {
				origin: TENANT_B.walletOrigin,
				authorization: `Bearer ${TENANT_B.adminKey}`,
			},
			payload: { externalUserId: "x" },
		});
		expect(admin.statusCode).toBe(200);
	});
});
