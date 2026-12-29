import assert from "node:assert";
import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import { and, eq, like, sql } from "drizzle-orm";
import { encodeFunctionData } from "viem";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { buildApp } from "../src/app.js";
import {
	chainRelayPolicy,
	tenants,
	useropLog,
	users,
} from "../src/db/schema.js";
import { createChallengeService } from "../src/services/challenges.js";
import {
	loadTenantFixtures,
	parseTenantFixtures,
} from "../src/services/tenant-fixtures.js";
import {
	ADMIN_KEY,
	createMockBundlerFetch,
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
	makeAuthenticationResponse,
	makeRegistrationResponse,
	type TestAuthenticator,
} from "./webauthn-fixtures.js";

let ctx: TestContext;

beforeAll(async () => {
	// a small receipt budget keeps the per-IP limit test short
	ctx = await startTestStack({ USEROP_RECEIPT_RATE_LIMIT_PER_MINUTE: "5" });
}, 120_000);

afterAll(async () => {
	if (ctx) await stopTestStack(ctx);
});

type Tenant = typeof TENANT_A;

/** Ceremony calls carry the tenant's Origin header — that is what resolves the tenant. */
const getOptions = async (
	externalUserId: string,
	kind?: string,
	tenant: Tenant = TENANT_A,
	adminKey?: string,
) => {
	const res = await ctx.app.inject({
		method: "POST",
		url: "/v1/webauthn/options",
		headers: {
			origin: tenant.walletOrigin,
			...(adminKey ? { authorization: `Bearer ${adminKey}` } : {}),
		},
		payload: { externalUserId, ...(kind ? { kind } : {}) },
	});
	expect(res.statusCode).toBe(200);
	return res.json() as {
		kind: string;
		challenge: string;
		credentialIds: string[];
		userExists: boolean;
	};
};

/**
 * What wallet-api holds for a user of tenant A, as the tenant's backend is told with its admin key.
 * Without the key the answer says nothing about the user (open registration). `authentication`
 * never refuses, whatever the user's state.
 */
const knownUser = (externalUserId: string) =>
	getOptions(externalUserId, "authentication", TENANT_A, TENANT_A.adminKey);

const register = async (
	externalUserId: string,
	auth: TestAuthenticator,
	tenant: Tenant = TENANT_A,
	adminKey?: string,
) => {
	const options = await getOptions(
		externalUserId,
		"registration",
		tenant,
		adminKey,
	);
	const res = await ctx.app.inject({
		method: "POST",
		url: "/v1/webauthn/registration/verify",
		headers: { origin: tenant.walletOrigin },
		payload: {
			externalUserId,
			response: makeRegistrationResponse(auth, {
				challenge: options.challenge,
				origin: tenant.walletOrigin,
				rpId: tenant.rpId,
			}),
		},
	});
	expect(res.statusCode).toBe(200);
	return res.json() as {
		verified: boolean;
		walletAddress: string;
		credentialId: string;
		session: { token: string };
	};
};

/** Marks every passkey of a tenant user as removed, as the registry does once the chain confirms it. */
const removeCredentials = async (
	externalUserId: string,
	tenant: Tenant = TENANT_A,
) => {
	await ctx.db.execute(sql`
		UPDATE credentials SET removed_at = now()
		 WHERE user_id = (SELECT u.id FROM users u JOIN tenants t ON t.id = u.tenant_id
		                   WHERE t.slug = ${tenant.slug} AND u.external_id = ${externalUserId})`);
};

describe("health", () => {
	it("healthz and readyz are green", async () => {
		expect(
			(await ctx.app.inject({ method: "GET", url: "/healthz" })).statusCode,
		).toBe(200);
		const ready = await ctx.app.inject({ method: "GET", url: "/readyz" });
		expect(ready.statusCode).toBe(200);
		// `sponsorship: 'disabled'` is deliberate rather than absent: a deployment that does not
		// sponsor should say so, because silence would be indistinguishable from a broken signer.
		expect(ready.json()).toEqual({ status: "ready", sponsorship: "disabled" });
	});
});

describe("admin + well-known", () => {
	it("rejects ROR admin calls without the admin key", async () => {
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/admin/ror-origins",
			payload: { origin: "https://dapp.example.com" },
		});
		expect(res.statusCode).toBe(401);
	});

	it("manages Related Origins and serves them on /.well-known/webauthn by Host", async () => {
		const created = await ctx.app.inject({
			method: "POST",
			url: "/v1/admin/ror-origins",
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
			payload: { origin: "https://dapp.example.com" },
		});
		expect(created.statusCode).toBe(201);

		// resolved by Host header → tenant A (rp_id 'localhost')
		const wellKnown = await ctx.app.inject({
			method: "GET",
			url: "/.well-known/webauthn",
			headers: { host: "localhost:4000" },
		});
		expect(wellKnown.statusCode).toBe(200);
		expect(wellKnown.json()).toEqual({ origins: ["https://dapp.example.com"] });

		const deleted = await ctx.app.inject({
			method: "DELETE",
			url: `/v1/admin/ror-origins/${(created.json() as { id: string }).id}`,
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
		});
		expect(deleted.statusCode).toBe(204);
	});

	it("serves 404 for a Host that is no tenant rp_id", async () => {
		const res = await ctx.app.inject({
			method: "GET",
			url: "/.well-known/webauthn",
			headers: { host: "unknown.example.com" },
		});
		expect(res.statusCode).toBe(404);
	});
});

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
		expect(await knownUser("user-no-uv")).toMatchObject({
			userExists: false,
			credentialIds: [],
		});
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
		expect((await knownUser("victim-unbound")).credentialIds).toEqual([
			victim.credentialId,
		]);
		expect((await knownUser("attacker-fresh-id")).userExists).toBe(false);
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
		// With open registration this is where a registration for an existing user is refused:
		// /options said nothing about the user to a caller without the admin key.
		const res = await verify(second.challenge);
		expect(res.statusCode).toBe(409);
		expect((res.json() as { error: string }).error).toBe("already-registered");
		expect((await knownUser("race-user")).credentialIds).toEqual([
			(created.json() as { credentialId: string }).credentialId,
		]);
	});

	it("refuses registration for a user who already holds an active passkey: at /options for the tenant's backend, at verify for anyone else", async () => {
		const victim = await register("victim-bound", createAuthenticator());
		// The tenant's backend (admin key) is refused at /options, before any passkey is created.
		const vouched = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: {
				origin: TEST_ORIGIN,
				authorization: `Bearer ${TENANT_A.adminKey}`,
			},
			payload: { externalUserId: "victim-bound", kind: "registration" },
		});
		expect(vouched.statusCode).toBe(409);
		expect((vouched.json() as { error: string }).error).toBe(
			"already-registered",
		);
		// For it, 'auto' still resolves to sign-in for that user.
		const auto = await getOptions(
			"victim-bound",
			undefined,
			TENANT_A,
			TENANT_A.adminKey,
		);
		expect(auto.kind).toBe("authentication");
		expect(auto.credentialIds).toEqual([victim.credentialId]);

		// Tenant A has open registration: a call with no admin key gets a challenge, as it would
		// for an id nobody uses, and the registration is refused once it is presented.
		for (const kind of ["registration", "auto"]) {
			const options = await getOptions("victim-bound", kind);
			expect(options).toMatchObject({
				kind: "registration",
				userExists: false,
				credentialIds: [],
			});
			const res = await ctx.app.inject({
				method: "POST",
				url: "/v1/webauthn/registration/verify",
				headers: { origin: TEST_ORIGIN },
				payload: {
					externalUserId: "victim-bound",
					response: makeRegistrationResponse(createAuthenticator(), {
						challenge: options.challenge,
						origin: TEST_ORIGIN,
						rpId: TEST_RP_ID,
					}),
				},
			});
			expect(res.statusCode).toBe(409);
			expect((res.json() as { error: string }).error).toBe(
				"already-registered",
			);
		}
		expect((await knownUser("victim-bound")).credentialIds).toEqual([
			victim.credentialId,
		]);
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
		// Tenant A has open registration. For the tenant's backend (admin key), neither an explicit
		// request nor 'auto' gets a challenge.
		for (const kind of ["registration", "auto"]) {
			const res = await ctx.app.inject({
				method: "POST",
				url: "/v1/webauthn/options",
				headers: {
					origin: TEST_ORIGIN,
					authorization: `Bearer ${TENANT_A.adminKey}`,
				},
				payload: { externalUserId: "removed-open-user", kind },
			});
			expect(res.statusCode).toBe(409);
			expect((res.json() as { error: string }).error).toBe(
				"already-registered",
			);
		}
		// A caller without the key gets a challenge, as for any id, and is refused when it
		// presents the registration.
		for (const kind of ["registration", "auto"]) {
			const options = await getOptions("removed-open-user", kind);
			expect(options.kind).toBe("registration");
			const res = await ctx.app.inject({
				method: "POST",
				url: "/v1/webauthn/registration/verify",
				headers: { origin: TEST_ORIGIN },
				payload: {
					externalUserId: "removed-open-user",
					response: makeRegistrationResponse(createAuthenticator(), {
						challenge: options.challenge,
						origin: TEST_ORIGIN,
						rpId: TEST_RP_ID,
					}),
				},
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
		expect((await knownUser("removed-key-new-id")).userExists).toBe(false);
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

	// Registration proves no possession of the key: with "none" attestation the client chooses it.
	// On an open tenant nobody vouches for the request either, so a forged registration carrying
	// another tenant's wallet key would get a session whose walletAddress is that wallet.
	it("refuses, on an open tenant, a key bound on another tenant: generic failure, no user, credential or session", async () => {
		const victim = createAuthenticator();
		const onB = await register(
			"forged-victim",
			victim,
			TENANT_B,
			TENANT_B.adminKey,
		);
		const countRows = async () => {
			const [row] = (
				await ctx.db.execute(sql`
					SELECT (SELECT count(*) FROM credentials)::int AS credentials,
					       (SELECT count(*) FROM sessions)::int AS sessions,
					       (SELECT count(*) FROM users)::int AS users`)
			).rows as { credentials: number; sessions: number; users: number }[];
			return row;
		};
		const rejections = async () => {
			const metrics = (await ctx.app.inject({ method: "GET", url: "/metrics" }))
				.body;
			const line = metrics
				.split("\n")
				.find(
					(entry) =>
						entry.startsWith("giano_cross_tenant_rejections_total{") &&
						entry.includes('kind="registration"') &&
						entry.includes(`tenant="${TENANT_A.slug}"`),
				);
			return line ? Number(line.split(" ").pop()) : 0;
		};
		const before = await countRows();
		const rejectedBefore = await rejections();

		// The attacker knows the victim's public key (it is on chain as the wallet's owner) and
		// forges a registration around it, with a credential id of their own, on open tenant A.
		const options = await getOptions("forged-attacker", "registration");
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TENANT_A.walletOrigin },
			payload: {
				externalUserId: "forged-attacker",
				response: makeRegistrationResponse(
					{ ...victim, credentialId: Buffer.alloc(32, 0x3b) },
					{
						challenge: options.challenge,
						origin: TENANT_A.walletOrigin,
						rpId: TENANT_A.rpId,
					},
				),
			},
		});
		// The same answer as an attestation that does not verify: nothing about tenant B.
		expect(res.statusCode).toBe(400);
		expect(res.json()).toEqual({
			error: "verification-failed",
			message: "registration response could not be verified",
		});
		expect(res.body).not.toContain(onB.walletAddress);
		expect(await countRows()).toEqual(before);
		expect((await getOptions("forged-attacker")).userExists).toBe(false);
		expect(await rejections()).toBe(rejectedBefore + 1);

		// A new key, as a genuine WebAuthn create() always gives, registers as before.
		const honest = await register("forged-attacker", createAuthenticator());
		expect(honest.walletAddress).not.toBe(onB.walletAddress);
	});

	it("still lets a closed tenant, whose backend vouches with its admin key, register a key bound on another tenant", async () => {
		const auth = createAuthenticator();
		const onA = await register("vouched-both-tenants", auth);
		const onB = await register(
			"vouched-both-tenants",
			auth,
			TENANT_B,
			TENANT_B.adminKey,
		);
		expect(onB.walletAddress).toBe(onA.walletAddress);
		expect(onB.session.token).toBeTruthy();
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

describe("authentication ceremony", () => {
	it("signs in with an existing passkey and issues a fresh session", async () => {
		const auth = createAuthenticator();
		const registered = await register("user-auth", auth);

		// The tenant's backend is told the user's passkeys, and 'auto' means sign-in for it.
		const vouched = await getOptions(
			"user-auth",
			undefined,
			TENANT_A,
			TENANT_A.adminKey,
		);
		expect(vouched.kind).toBe("authentication");
		expect(vouched.credentialIds).toContain(
			auth.credentialId.toString("base64url"),
		);
		// The wallet itself (no admin key) asks for a sign-in challenge, which names no passkey.
		const options = await getOptions("user-auth", "authentication");
		expect(options).toMatchObject({
			kind: "authentication",
			userExists: false,
			credentialIds: [],
		});

		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/authentication/verify",
			headers: { origin: TEST_ORIGIN },
			payload: {
				response: makeAuthenticationResponse(auth, {
					challenge: options.challenge,
					origin: TEST_ORIGIN,
					rpId: TEST_RP_ID,
				}),
			},
		});
		expect(res.statusCode).toBe(200);
		const body = res.json() as {
			externalUserId: string;
			walletAddress: string;
			session: { token: string };
		};
		expect(body.externalUserId).toBe("user-auth");
		expect(body.walletAddress).toBe(registered.walletAddress);

		const logout = await ctx.app.inject({
			method: "POST",
			url: "/v1/sessions/logout",
			headers: { authorization: `Bearer ${body.session.token}` },
		});
		expect(logout.statusCode).toBe(200);
		const afterLogout = await ctx.app.inject({
			method: "GET",
			url: "/v1/me",
			headers: { authorization: `Bearer ${body.session.token}` },
		});
		expect(afterLogout.statusCode).toBe(401);
	});

	it("rejects an assertion without user verification (UP only) and issues no session", async () => {
		const auth = createAuthenticator();
		await register("user-auth-no-uv", auth);
		const options = await getOptions("user-auth-no-uv", "authentication");

		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/authentication/verify",
			headers: { origin: TEST_ORIGIN },
			payload: {
				response: makeAuthenticationResponse(auth, {
					challenge: options.challenge,
					origin: TEST_ORIGIN,
					rpId: TEST_RP_ID,
					flags: FLAG_UP,
				}),
			},
		});
		expect(res.statusCode).toBe(400);
		const body = res.json() as { error: string; session?: unknown };
		expect(body.error).toBe("verification-failed");
		expect(body.session).toBeUndefined();
	});

	it("rejects an assertion whose challenge was never issued", async () => {
		const auth = createAuthenticator();
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/authentication/verify",
			headers: { origin: TEST_ORIGIN },
			payload: {
				response: makeAuthenticationResponse(auth, {
					challenge: "bm90LWEtcmVhbC1jaGFsbGVuZ2U",
					origin: TEST_ORIGIN,
					rpId: TEST_RP_ID,
				}),
			},
		});
		expect(res.statusCode).toBe(400);
	});
});

describe("ceremony options say nothing about a user to a caller without the admin key (open registration)", () => {
	const KINDS = [
		{ kind: "auto" },
		{ kind: "registration" },
		{ kind: "authentication" },
		{ kind: "authentication", discoverable: true },
		// No kind at all: the default, 'auto'.
		{},
	];
	const ask = (
		externalUserId: string,
		payload: Record<string, unknown>,
		headers: Record<string, string> = {},
	) =>
		ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: { origin: TEST_ORIGIN, ...headers },
			payload: { externalUserId, ...payload },
		});
	/** The challenge is random by design: everything else must match byte for byte. */
	const withoutChallenge = (body: string) => {
		const { challenge, ...rest } = JSON.parse(body) as { challenge: string };
		expect(challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
		return JSON.stringify(rest);
	};
	const challengeRow = async (challenge: string) => {
		const rows = await ctx.db.execute(sql`
			SELECT kind, user_id, external_id FROM challenges WHERE challenge = ${challenge}`);
		return rows.rows[0] as {
			kind: string;
			user_id: string | null;
			external_id: string | null;
		};
	};

	beforeAll(async () => {
		// A user with one passkey, one with two, and one whose passkeys were all removed.
		await register("enum-known", createAuthenticator());
		await register("enum-removed", createAuthenticator());
		await removeCredentials("enum-removed");
	});

	it("answers a known, a removed and an unknown id alike, for every kind", async () => {
		for (const payload of KINDS) {
			const answers = await Promise.all(
				["enum-known", "enum-removed", "enum-nobody"].map((id) =>
					ask(id, payload),
				),
			);
			for (const answer of answers) expect(answer.statusCode).toBe(200);
			const [known, removed, unknown] = answers.map((answer) =>
				withoutChallenge(answer.body),
			);
			expect(known).toBe(unknown);
			expect(removed).toBe(unknown);
			expect(JSON.parse(unknown)).toEqual({
				kind:
					payload.kind === "authentication" ? "authentication" : "registration",
				rpId: TEST_RP_ID,
				userExists: false,
				credentialIds: [],
			});
			// The same response headers too, apart from what counts requests.
			const names = (answer: (typeof answers)[number]) =>
				Object.keys(answer.headers)
					.filter((name) => !name.startsWith("x-ratelimit"))
					.sort();
			expect(names(answers[0])).toEqual(names(answers[2]));
			expect(answers[0].headers["content-length"]).toBe(
				answers[2].headers["content-length"],
			);
		}
	});

	it("stores the same challenge for a known and an unknown id: bound to no user row", async () => {
		for (const payload of KINDS) {
			const rows = [];
			for (const id of ["enum-known", "enum-nobody"]) {
				const answer = await ask(id, payload);
				rows.push(
					await challengeRow(
						(answer.json() as { challenge: string }).challenge,
					),
				);
			}
			const [known, unknown] = rows;
			expect(known.user_id).toBeNull();
			expect(unknown.user_id).toBeNull();
			expect(known.kind).toBe(unknown.kind);
			// A registration challenge is bound to the id it was asked for, a sign-in one to nothing.
			expect(known.external_id).toBe(
				known.kind === "registration" ? "enum-known" : null,
			);
			expect(unknown.external_id).toBe(
				unknown.kind === "registration" ? "enum-nobody" : null,
			);
		}
	});

	it("reads no user and no credential to answer", async () => {
		const select = vi.spyOn(ctx.db, "select");
		const findUser = vi.spyOn(ctx.db.query.users, "findFirst");
		try {
			for (const payload of KINDS) {
				for (const id of ["enum-known", "enum-nobody"]) {
					expect((await ask(id, payload)).statusCode).toBe(200);
				}
			}
			expect(findUser).not.toHaveBeenCalled();
			expect(select).not.toHaveBeenCalled();
			// The spies do see the lookup, when the tenant's backend asks.
			await ask(
				"enum-known",
				{ kind: "authentication" },
				{ authorization: `Bearer ${TENANT_A.adminKey}` },
			);
			expect(findUser).toHaveBeenCalled();
			expect(select).toHaveBeenCalled();
		} finally {
			select.mockRestore();
			findUser.mockRestore();
		}
	});

	it("treats another tenant's admin key, and a key nobody issued, as no key", async () => {
		for (const authorization of [
			`Bearer ${TENANT_B.adminKey}`,
			"Bearer not-a-key",
		]) {
			for (const payload of KINDS) {
				const [known, unknown] = await Promise.all(
					["enum-known", "enum-nobody"].map((id) =>
						ask(id, payload, { authorization }),
					),
				);
				expect(known.statusCode).toBe(200);
				expect(withoutChallenge(known.body)).toBe(
					withoutChallenge(unknown.body),
				);
				expect(
					(known.json() as { credentialIds: string[] }).credentialIds,
				).toEqual([]);
			}
		}
	});

	it("still tells the tenant's own backend, which asks with the admin key", async () => {
		const vouched = { authorization: `Bearer ${TENANT_A.adminKey}` };
		const known = await ask("enum-known", {}, vouched);
		expect(known.statusCode).toBe(200);
		const body = known.json() as {
			kind: string;
			challenge: string;
			userExists: boolean;
			credentialIds: string[];
		};
		expect(body.kind).toBe("authentication");
		expect(body.userExists).toBe(true);
		expect(body.credentialIds).toHaveLength(1);
		// Its challenge is bound to the user, as before.
		expect((await challengeRow(body.challenge)).user_id).not.toBeNull();

		const unknown = await ask("enum-nobody", {}, vouched);
		expect(unknown.json()).toMatchObject({
			kind: "registration",
			userExists: false,
			credentialIds: [],
		});
		expect(
			(await ask("enum-known", { kind: "registration" }, vouched)).statusCode,
		).toBe(409);
		// A user whose passkeys were all removed exists, with none to offer.
		expect(
			(await ask("enum-removed", { kind: "authentication" }, vouched)).json(),
		).toMatchObject({ userExists: true, credentialIds: [] });
	});

	it("registers a new id, and signs a known user in, with the answers it gives", async () => {
		const auth = createAuthenticator();
		// 'auto' is a registration challenge for anyone: an id nobody uses registers with it.
		const options = (await ask("enum-new", {})).json() as { challenge: string };
		const registered = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TEST_ORIGIN },
			payload: {
				externalUserId: "enum-new",
				response: makeRegistrationResponse(auth, {
					challenge: options.challenge,
					origin: TEST_ORIGIN,
					rpId: TEST_RP_ID,
				}),
			},
		});
		expect(registered.statusCode).toBe(200);
		// The sign-in challenge is bound to no user: asked for under any id, the passkey answers
		// it and names its own user.
		const signIn = (
			await ask("some-other-id", { kind: "authentication" })
		).json() as { challenge: string };
		const verified = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/authentication/verify",
			headers: { origin: TEST_ORIGIN },
			payload: {
				response: makeAuthenticationResponse(auth, {
					challenge: signIn.challenge,
					origin: TEST_ORIGIN,
					rpId: TEST_RP_ID,
				}),
			},
		});
		expect(verified.statusCode).toBe(200);
		expect((verified.json() as { externalUserId: string }).externalUserId).toBe(
			"enum-new",
		);
	});

	it("a registration challenge cannot be used to sign in, nor a sign-in challenge to register", async () => {
		const auth = createAuthenticator();
		await register("enum-kinds", auth);
		const registration = (await ask("enum-kinds", {})).json() as {
			challenge: string;
		};
		const signIn = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/authentication/verify",
			headers: { origin: TEST_ORIGIN },
			payload: {
				response: makeAuthenticationResponse(auth, {
					challenge: registration.challenge,
					origin: TEST_ORIGIN,
					rpId: TEST_RP_ID,
				}),
			},
		});
		expect(signIn.statusCode).toBe(400);
		expect((signIn.json() as { error: string }).error).toBe("bad-challenge");

		const authentication = (
			await ask("enum-kinds-2", { kind: "authentication" })
		).json() as { challenge: string };
		const register_ = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TEST_ORIGIN },
			payload: {
				externalUserId: "enum-kinds-2",
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge: authentication.challenge,
					origin: TEST_ORIGIN,
					rpId: TEST_RP_ID,
				}),
			},
		});
		expect(register_.statusCode).toBe(400);
		expect((register_.json() as { error: string }).error).toBe("bad-challenge");
	});
});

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

	const statusOf = async (hash: string) => {
		const res = await app.inject({
			method: "GET",
			url: `/v1/userops/${hash}`,
			headers: { authorization: `Bearer ${sessionToken}` },
		});
		expect(res.statusCode).toBe(200);
		return (res.json() as { status: string }).status;
	};

	it("REST: answers 504 with the hash to poll, and does not record the op as failed", async () => {
		onChain = false;
		const op = makeOp(0x100);
		const res = await app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: op },
		});
		expect(res.statusCode).toBe(504);
		const body = res.json() as {
			error: string;
			message: string;
			userOperationHash: string;
		};
		expect(body).toMatchObject({ error: "send-outcome-unknown" });
		expect(body.message).toContain("may still be included");
		expect(body.userOperationHash).toMatch(/^0x[0-9a-f]{64}$/);

		// Not on chain yet: still unconfirmed, never failed.
		expect(await statusOf(body.userOperationHash)).toBe("accepted");

		// Sending the same op again reaches the bundler again. While it still holds the send, the
		// outcome stays unknown: never a `duplicate: true` that no bundler confirmed.
		const sendsBefore = sends;
		const again = await app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: op },
		});
		expect(again.statusCode).toBe(504);
		expect(again.json()).toMatchObject({
			error: "send-outcome-unknown",
			userOperationHash: body.userOperationHash,
		});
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
			const res = await app.inject({
				method: "POST",
				url: "/v1/userops",
				headers: { authorization: `Bearer ${sessionToken}` },
				payload: { userOperation: makeOp(0x1a0) },
			});
			expect(res.statusCode).toBe(504);
			const { userOperationHash } = res.json() as { userOperationHash: string };
			expect(await statusOf(userOperationHash)).toBe("accepted");

			// Mined: eth_getUserOperationByHash still answers null, the receipt does not.
			onChain = true;
			expect(await statusOf(userOperationHash)).toBe("submitted");
		} finally {
			onChain = false;
			calldataHidden = false;
		}
	});

	it("resends an unconfirmed op the bundler lost, and answers duplicate once it accepts it", async () => {
		onChain = false;
		sendAnswer = "hold";
		const op = makeOp(0x102);
		const first = await app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: op },
		});
		expect(first.statusCode).toBe(504);
		const { userOperationHash } = first.json() as { userOperationHash: string };

		// The bundler restarted and lost its queue; it now accepts the resend.
		sendAnswer = "accept";
		const sendsBefore = sends;
		const again = await app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: op },
		});
		sendAnswer = "hold";
		expect(again.statusCode).toBe(200);
		expect(again.json()).toEqual({ userOperationHash, duplicate: true });
		expect(sends).toBe(sendsBefore + 1);
		expect(await statusOf(userOperationHash)).toBe("submitted");

		// Once the bundler has accepted it, a further resend is the plain duplicate, with no send.
		const third = await app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: op },
		});
		expect(third.statusCode).toBe(200);
		expect(third.json()).toEqual({ userOperationHash, duplicate: true });
		expect(sends).toBe(sendsBefore + 1);
	});

	it("keeps an unconfirmed op accepted when the bundler refuses its resend", async () => {
		onChain = false;
		sendAnswer = "hold";
		const op = makeOp(0x103);
		const first = await app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: op },
		});
		expect(first.statusCode).toBe(504);
		const { userOperationHash } = first.json() as { userOperationHash: string };

		// The first send may still land, so a refused resend says nothing about it.
		sendAnswer = "refuse";
		const again = await app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: op },
		});
		sendAnswer = "hold";
		expect(again.statusCode).toBe(502);
		expect(again.json()).toMatchObject({ error: "bundler", code: -32602 });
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
			const post = () =>
				raceApp.inject({
					method: "POST",
					url: "/v1/userops",
					headers: { authorization: `Bearer ${sessionToken}` },
					payload: { userOperation: op },
				});
			const first = post();
			await vi.waitFor(() => expect(firstSend.answer).toBeDefined());

			const resend = await post();
			expect(resend.statusCode).toBe(200);
			const { userOperationHash, duplicate } = resend.json() as {
				userOperationHash: string;
				duplicate?: boolean;
			};
			expect(duplicate).toBe(true);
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
			expect((await first).statusCode).toBe(502);
			expect(await statusOf(userOperationHash)).toBe("submitted");
		} finally {
			await raceApp.close();
		}
	});

	it("treats a dropped connection on send as an unknown outcome, not a failure", async () => {
		onChain = false;
		sendAnswer = "drop";
		const op = makeOp(0x105);
		const res = await app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: op },
		});
		sendAnswer = "hold";
		// The connection may have dropped after the bundler took the operation.
		expect(res.statusCode).toBe(504);
		const body = res.json() as { error: string; userOperationHash: string };
		expect(body.error).toBe("send-outcome-unknown");
		expect(await statusOf(body.userOperationHash)).toBe("accepted");

		// So a resend still reaches the bundler, and settles it once the bundler accepts it.
		sendAnswer = "accept";
		const again = await app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: op },
		});
		sendAnswer = "hold";
		expect(again.statusCode).toBe(200);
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

/**
 * The JSON-RPC bundler facade (POST /v1/bundler/:chainId): what a wallet origin points its
 * bundler client at instead of a bundler. Same pipeline as the REST relay behind a second
 * door, so every assertion here is about the two doors being the same door.
 */
describe("bundler relay (JSON-RPC)", () => {
	const ENTRY_POINT = "0x433709009B8330FDa32311DF1C2AFA402eD8D009";
	const target = "0x4444444444444444444444444444444444444444";
	let sessionToken: string;
	let walletAddress: string;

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

	type RpcResult = {
		jsonrpc: "2.0";
		id: number;
		result?: unknown;
		error?: { code: number; message: string; data?: Record<string, unknown> };
	};
	const rpc = async (
		method: string,
		params: unknown[] = [],
		url = "/v1/bundler/31337",
		token = sessionToken,
	) => {
		const res = await ctx.app.inject({
			method: "POST",
			url,
			headers: token ? { authorization: `Bearer ${token}` } : {},
			payload: { jsonrpc: "2.0", id: 7, method, params },
		});
		return { status: res.statusCode, body: res.json() as RpcResult };
	};

	beforeAll(async () => {
		const registered = await register(
			"bundler-relay-user",
			createAuthenticator(),
		);
		sessionToken = registered.session.token;
		walletAddress = registered.walletAddress;
	});

	it("requires a session", async () => {
		const { status } = await rpc("eth_chainId", [], "/v1/bundler/31337", "");
		expect(status).toBe(401);
	});

	it("answers eth_chainId and eth_supportedEntryPoints from configuration, without a bundler round trip", async () => {
		const before = ctx.bundlerCalls.length;
		expect((await rpc("eth_chainId")).body).toEqual({
			jsonrpc: "2.0",
			id: 7,
			result: "0x7a69",
		});
		expect((await rpc("eth_supportedEntryPoints")).body.result).toEqual([
			ENTRY_POINT,
		]);
		expect(ctx.bundlerCalls.length).toBe(before);
	});

	it("resolves the sole chain when the path names none (MC-53), and refuses an unserved one", async () => {
		expect((await rpc("eth_chainId", [], "/v1/bundler")).body.result).toBe(
			"0x7a69",
		);
		const { status, body } = await rpc("eth_chainId", [], "/v1/bundler/999");
		expect(status).toBe(400);
		expect(body).toMatchObject({ error: "unsupported-chain" });
	});

	it("forwards eth_estimateUserOperationGas for the session wallet, against the SERVER EntryPoint", async () => {
		const { status, body } = await rpc("eth_estimateUserOperationGas", [
			{ sender: walletAddress, nonce: "0x1", callData: "0x" },
			ENTRY_POINT,
		]);
		expect(status).toBe(200);
		expect(body.result).toMatchObject({ callGasLimit: "0x30000" });
		const estimate = ctx.bundlerCalls
			.filter((c) => c.method === "eth_estimateUserOperationGas")
			.at(-1);
		assert(estimate, "expected an eth_estimateUserOperationGas call");
		expect(estimate.params[1]).toBe(ENTRY_POINT);
		expect((estimate.params[0] as { sender: string }).sender).toBe(
			walletAddress,
		);
	});

	it("refuses to estimate for a wallet the session does not own", async () => {
		const before = ctx.bundlerCalls.length;
		const { body } = await rpc("eth_estimateUserOperationGas", [
			{
				sender: "0x9999999999999999999999999999999999999999",
				nonce: "0x1",
				callData: "0x",
			},
			ENTRY_POINT,
		]);
		expect(body.error).toMatchObject({
			code: -32020,
			data: { reason: "sender-binding" },
		});
		expect(ctx.bundlerCalls.length).toBe(before);
	});

	it("refuses a foreign EntryPoint and a state override", async () => {
		const foreign = await rpc("eth_estimateUserOperationGas", [
			{ sender: walletAddress, nonce: "0x1", callData: "0x" },
			"0x9999999999999999999999999999999999999999",
		]);
		expect(foreign.body.error?.code).toBe(-32010);
		const withOverride = await rpc("eth_estimateUserOperationGas", [
			{ sender: walletAddress, nonce: "0x1", callData: "0x" },
			ENTRY_POINT,
			{ [target]: { balance: "0x1" } },
		]);
		expect(withOverride.body.error?.code).toBe(-32602);
	});

	it("eth_sendUserOperation goes through the relay pipeline: server hash, audit row, bundler submission", async () => {
		const { status, body } = await rpc("eth_sendUserOperation", [
			makeOp(1),
			ENTRY_POINT,
		]);
		expect(status).toBe(200);
		expect(body.result).toMatch(/^0x[0-9a-f]{64}$/);

		const send = ctx.bundlerCalls
			.filter((c) => c.method === "eth_sendUserOperation")
			.at(-1);
		assert(send, "expected an eth_sendUserOperation call");
		expect(send.params[1]).toBe(ENTRY_POINT);

		// the same audit trail the REST door writes, under the same server-computed hash
		const row = await ctx.app.inject({
			method: "GET",
			url: `/v1/userops/${body.result}`,
			headers: { authorization: `Bearer ${sessionToken}` },
		});
		expect(row.statusCode).toBe(200);
		expect((row.json() as { status: string }).status).toBe("submitted");
	});

	it("is idempotent across both doors: the REST relay sees the JSON-RPC submission as its own duplicate", async () => {
		const op = makeOp(2);
		const first = await rpc("eth_sendUserOperation", [op, ENTRY_POINT]);
		const again = await rpc("eth_sendUserOperation", [op, ENTRY_POINT]);
		expect(again.body.result).toBe(first.body.result);

		const rest = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: { userOperation: op },
		});
		expect(rest.statusCode).toBe(200);
		expect(rest.json()).toEqual({
			userOperationHash: first.body.result,
			duplicate: true,
		});
	});

	it("applies the same policy as the REST relay, with the rule results in error.data", async () => {
		const { body } = await rpc("eth_sendUserOperation", [
			makeOp(3, { sender: "0x9999999999999999999999999999999999999999" }),
			ENTRY_POINT,
		]);
		expect(body.error?.code).toBe(-32020);
		expect(body.error?.message).toContain("sender-binding");
		const policy = body.error?.data?.policy as {
			rule: string;
			passed: boolean;
		}[];
		const senderBinding = policy.find((r) => r.rule === "sender-binding");
		assert(senderBinding, "expected a sender-binding rule result");
		expect(senderBinding.passed).toBe(false);

		const overCap = await rpc("eth_sendUserOperation", [
			makeOp(4, { callGasLimit: "0x4c4b4000" }),
			ENTRY_POINT,
		]);
		expect(overCap.body.error?.message).toContain("call-gas-cap");
	});

	it("never submits against an EntryPoint named by the request", async () => {
		const before = ctx.bundlerCalls.filter(
			(c) => c.method === "eth_sendUserOperation",
		).length;
		const { body } = await rpc("eth_sendUserOperation", [
			makeOp(5),
			"0x9999999999999999999999999999999999999999",
		]);
		expect(body.error?.code).toBe(-32010);
		expect(
			ctx.bundlerCalls.filter((c) => c.method === "eth_sendUserOperation")
				.length,
		).toBe(before);
	});

	it("forwards receipt and by-hash lookups, and validates their parameters", async () => {
		const hash = `0x${"cd".repeat(32)}`;
		expect((await rpc("eth_getUserOperationReceipt", [hash])).body).toEqual({
			jsonrpc: "2.0",
			id: 7,
			result: null,
		});
		expect(ctx.bundlerCalls.at(-1)).toMatchObject({
			method: "eth_getUserOperationReceipt",
			params: [hash],
		});
		expect(
			(await rpc("eth_getUserOperationByHash", [hash])).body.result,
		).toBeNull();
		expect(
			(await rpc("eth_getUserOperationReceipt", ["not-a-hash"])).body.error
				?.code,
		).toBe(-32602);
	});

	it("relays nothing it was not built for", async () => {
		const { body } = await rpc("eth_sendRawTransaction", ["0x00"]);
		expect(body.error?.code).toBe(-32601);
		expect(
			(await rpc("pimlico_getUserOperationGasPrice")).body.error?.code,
		).toBe(-32601);
	});

	it('counts a method it does not serve as method="other", never under the caller\'s text', async () => {
		const probe = `probe_${"x".repeat(50)}`;
		expect((await rpc(probe)).body.error?.code).toBe(-32601);
		expect((await rpc("eth_chainId")).body.result).toBe("0x7a69");

		const metrics = (await ctx.app.inject({ method: "GET", url: "/metrics" }))
			.body;
		expect(metrics).not.toContain("probe_");
		expect(metrics).toMatch(
			/giano_bundler_relay_requests_total\{(?=[^}]*method="other")(?=[^}]*outcome="method-not-found")[^}]*\} [1-9]/,
		);
		expect(metrics).toMatch(
			/giano_bundler_relay_requests_total\{(?=[^}]*method="eth_chainId")(?=[^}]*outcome="ok")[^}]*\} [1-9]/,
		);
	});

	it("refuses a method name over 64 characters with 400, without echoing it", async () => {
		const method = `longprobe_${"x".repeat(55)}`;
		const res = await rpc(method);
		expect(res.status).toBe(400);
		expect(JSON.stringify(res.body)).not.toContain("longprobe_");
	});
});

/**
 * The chain RPC read relay (POST /v1/rpc/:chainId): tenant-bound by Origin, read-only by
 * allowlist, so a wallet origin needs no node URL and a keyed provider URL stays server-side.
 */
describe("rpc relay (JSON-RPC reads)", () => {
	type RpcResult = {
		jsonrpc: "2.0";
		id: number;
		result?: unknown;
		error?: { code: number; message: string };
	};
	// `null` = send no Origin at all (an explicit `undefined` would just select the default).
	const rpc = async (
		method: string,
		params: unknown[] = [],
		url = "/v1/rpc/31337",
		origin: string | null = TENANT_A.walletOrigin,
	) => {
		const res = await ctx.app.inject({
			method: "POST",
			url,
			headers: origin ? { origin } : {},
			payload: { jsonrpc: "2.0", id: 3, method, params },
		});
		return { status: res.statusCode, body: res.json() as RpcResult };
	};

	it("requires a registered tenant Origin — no session needed, reads happen before sign-in", async () => {
		expect((await rpc("eth_chainId", [], "/v1/rpc/31337", null)).status).toBe(
			403,
		);
		expect(
			(await rpc("eth_chainId", [], "/v1/rpc/31337", "http://evil.example"))
				.status,
		).toBe(403);
		expect((await rpc("eth_chainId")).body).toEqual({
			jsonrpc: "2.0",
			id: 3,
			result: "0x7a69",
		});
	});

	it("forwards read methods to the chain node verbatim", async () => {
		const call = await rpc("eth_call", [
			{ to: "0x2222222222222222222222222222222222222222", data: "0x1234" },
			"latest",
		]);
		expect(call.status).toBe(200);
		expect(call.body.result).toMatch(/^0x[0-9a-f]{64}$/); // the mock node's abi-encoded address answer
		expect(
			(
				await rpc("eth_getCode", [
					"0x2222222222222222222222222222222222222222",
					"latest",
				])
			).body.result,
		).toBe("0x");
	});

	it("refuses anything outside the read allowlist", async () => {
		for (const method of [
			"eth_sendRawTransaction",
			"eth_sendTransaction",
			"debug_traceCall",
			"anvil_setBalance",
			"eth_sendUserOperation",
		]) {
			expect((await rpc(method, [])).body.error?.code).toBe(-32601);
		}
	});

	it('counts a refused method as method="other", so caller text never becomes a metric series', async () => {
		// Each distinct label value is a series prom-client keeps for the life of the process, and a
		// refusal takes no rate-limit slot: a caller-chosen label would let anyone grow the heap.
		const probes = Array.from(
			{ length: 5 },
			(_, i) => `probe${i}_${"x".repeat(50)}`,
		);
		for (const method of probes) {
			expect((await rpc(method)).body.error?.code).toBe(-32601);
		}
		expect(
			(await rpc("eth_getCode", [`0x${"22".repeat(20)}`, "latest"])).body.error,
		).toBeUndefined();

		const metrics = (await ctx.app.inject({ method: "GET", url: "/metrics" }))
			.body;
		expect(metrics).not.toMatch(/probe\d_/);
		expect(metrics).toMatch(
			/giano_rpc_relay_requests_total\{(?=[^}]*method="other")(?=[^}]*outcome="method-not-found")[^}]*\} [1-9]/,
		);
		expect(metrics).toMatch(
			/giano_rpc_relay_requests_total\{(?=[^}]*method="eth_getCode")(?=[^}]*outcome="ok")[^}]*\} [1-9]/,
		);
	});

	it("refuses a method name over 64 characters with 400, without echoing it", async () => {
		const { status, body } = await rpc(`longprobe_${"x".repeat(55)}`);
		expect(status).toBe(400);
		expect(JSON.stringify(body)).not.toContain("longprobe_");
	});

	it("refuses a body over 256 KiB with 413, before it is parsed", async () => {
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/rpc/31337",
			headers: { origin: TENANT_A.walletOrigin },
			payload: {
				jsonrpc: "2.0",
				id: 3,
				method: "eth_call",
				params: [{ data: `0x${"00".repeat(128 * 1024)}` }, "latest"],
			},
		});
		expect(res.statusCode).toBe(413);
	});

	it("bounds eth_getLogs to RPC_RELAY_MAX_LOG_BLOCKS", async () => {
		const logs = (filter: Record<string, unknown>) =>
			rpc("eth_getLogs", [
				{ address: "0x2222222222222222222222222222222222222222", ...filter },
			]);
		for (const filter of [
			{ fromBlock: "0x0", toBlock: `0x${(9_999).toString(16)}` }, // exactly the limit
			{ blockHash: `0x${"ab".repeat(32)}` },
		]) {
			const { body } = await logs(filter);
			expect(body.error, JSON.stringify(filter)).toBeUndefined();
		}
		for (const filter of [
			{ fromBlock: "earliest", toBlock: "latest" },
			{ fromBlock: "0x0" },
			{ fromBlock: "0x0", toBlock: `0x${(10_000).toString(16)}` },
		]) {
			const { body } = await logs(filter);
			expect(body.error, JSON.stringify(filter)).toMatchObject({
				code: -32602,
			});
			expect(body.error?.message).toContain("10000 blocks");
		}
	});

	it("resolves the sole chain when the path names none, and refuses an unserved one", async () => {
		expect((await rpc("eth_chainId", [], "/v1/rpc")).body.result).toBe(
			"0x7a69",
		);
		const { status, body } = await rpc("eth_chainId", [], "/v1/rpc/999");
		expect(status).toBe(400);
		expect(body).toMatchObject({ error: "unsupported-chain" });
	});

	it("serves eth_getStorageAt at a hex block on the chain-less path: the block is not a chain", async () => {
		// The block sits at params[2] as a hex quantity. Read as a chain id it was refused as
		// unsupported-chain (or, with several chains, routed to whichever chain had that id).
		for (const block of ["0x10", "0x7a6a"]) {
			const { status, body } = await rpc(
				"eth_getStorageAt",
				["0x2222222222222222222222222222222222222222", "0x0", block],
				"/v1/rpc",
			);
			expect(status, block).toBe(200);
			expect(body.error, block).toBeUndefined();
			expect(body.result, block).toBe("0x0"); // the mock node's answer
		}
	});
});

/**
 * The tenant-isolation negative matrix. Each case pins one way isolation could leak
 * (specs/DEVELOPER-GUIDE.md §1); none of them may pass without the fix it exists for.
 */
describe("tenant isolation", () => {
	const scrapeMetrics = async () => {
		const res = await ctx.app.inject({ method: "GET", url: "/metrics" });
		expect(res.statusCode).toBe(200);
		return res.body;
	};

	it("V1: the same externalUserId on two tenants yields two users and two wallets", async () => {
		const onA = await register(
			"shared-user-1",
			createAuthenticator(),
			TENANT_A,
		);
		const onB = await register(
			"shared-user-1",
			createAuthenticator(),
			TENANT_B,
			TENANT_B.adminKey,
		);

		const rows = (
			await ctx.db.execute(
				sql`SELECT count(*)::int AS count FROM users WHERE external_id = 'shared-user-1'`,
			)
		).rows as [{ count: number }];
		expect(rows[0].count).toBe(2); // pre-fix: onConflictDoUpdate silently merged them into one
		expect(onB.walletAddress).not.toBe(onA.walletAddress);
		expect(onB.credentialId).not.toBe(onA.credentialId);
	});

	it("V2: tenant A's credential replayed on tenant B is rejected by OUR tenant check (not rpIdHash)", async () => {
		const auth = createAuthenticator();
		await register("v2-victim", auth, TENANT_A);

		// build an assertion that would pass B's WebAuthn checks (B's origin and RP ID),
		// so the only thing standing is the server-side tenant scoping
		const options = await getOptions(
			"v2-attacker",
			"authentication",
			TENANT_B,
			TENANT_B.adminKey,
		);
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/authentication/verify",
			headers: { origin: TENANT_B.walletOrigin },
			payload: {
				response: makeAuthenticationResponse(auth, {
					challenge: options.challenge,
					origin: TENANT_B.walletOrigin,
					rpId: TENANT_B.rpId,
				}),
			},
		});
		expect(res.statusCode).toBe(400);
		expect((res.json() as { error: string }).error).toBe("unknown-credential");

		// the alertable counter proves the rejection came from the tenant guard
		const metrics = await scrapeMetrics();
		expect(metrics).toMatch(
			/giano_cross_tenant_rejections_total\{(?=[^}]*kind="credential")(?=[^}]*tenant="beta")[^}]*\} [1-9]/,
		);
	});

	it("V2b: another tenant holding the same credential id cannot block a legitimate sign-in", async () => {
		// credential ids are unique per tenant only, and the client chooses them under "none"
		// attestation. The attacker registers first, so a global lookup by id would find the
		// attacker's row before the victim's and refuse the victim's sign-in.
		const victim = createAuthenticator();
		const attacker = {
			...createAuthenticator(),
			credentialId: Buffer.from(victim.credentialId),
		};
		await register("v2b-attacker", attacker, TENANT_B, TENANT_B.adminKey);
		const registered = await register("v2b-victim", victim, TENANT_A);

		const options = await getOptions("v2b-victim", "authentication", TENANT_A);
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/authentication/verify",
			headers: { origin: TENANT_A.walletOrigin },
			payload: {
				response: makeAuthenticationResponse(victim, {
					challenge: options.challenge,
					origin: TENANT_A.walletOrigin,
					rpId: TENANT_A.rpId,
				}),
			},
		});
		expect(res.statusCode).toBe(200);
		const body = res.json() as {
			externalUserId: string;
			walletAddress: string;
		};
		expect(body.externalUserId).toBe("v2b-victim");
		expect(body.walletAddress).toBe(registered.walletAddress);
	});

	it("V3: a challenge issued on tenant A cannot be consumed on tenant B", async () => {
		const options = await getOptions("v3-user", "registration", TENANT_A);
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TENANT_B.walletOrigin },
			payload: {
				externalUserId: "v3-user",
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge: options.challenge,
					origin: TENANT_B.walletOrigin,
					rpId: TENANT_B.rpId,
				}),
			},
		});
		expect(res.statusCode).toBe(400);
		expect((res.json() as { error: string }).error).toBe("bad-challenge");

		const metrics = await scrapeMetrics();
		expect(metrics).toMatch(
			/giano_cross_tenant_rejections_total\{(?=[^}]*kind="challenge")(?=[^}]*tenant="beta")[^}]*\} [1-9]/,
		);
	});

	it("V4: tenant A's admin key does not authorize tenant B's options, and discloses nothing", async () => {
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: {
				origin: TENANT_B.walletOrigin,
				authorization: `Bearer ${TENANT_A.adminKey}`,
			},
			payload: { externalUserId: "shared-user-1" },
		});
		expect(res.statusCode).toBe(401);
		expect(res.body).not.toContain("credentialIds");
	});

	it("V5: tenant A's session token is rejected when presented from tenant B's origin", async () => {
		const registered = await register(
			"v5-user",
			createAuthenticator(),
			TENANT_A,
		);

		const meOnB = await ctx.app.inject({
			method: "GET",
			url: "/v1/me",
			headers: {
				authorization: `Bearer ${registered.session.token}`,
				origin: TENANT_B.walletOrigin,
			},
		});
		expect(meOnB.statusCode).toBe(401);

		// same token is fine on its own tenant (and with no Origin — server-to-server)
		const meOnA = await ctx.app.inject({
			method: "GET",
			url: "/v1/me",
			headers: {
				authorization: `Bearer ${registered.session.token}`,
				origin: TENANT_A.walletOrigin,
			},
		});
		expect(meOnA.statusCode).toBe(200);
	});

	it("V6: one tenant's admin key cannot delete another tenant's ROR origin", async () => {
		const created = await ctx.app.inject({
			method: "POST",
			url: "/v1/admin/ror-origins",
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
			payload: { origin: "https://v6.example.com" },
		});
		expect(created.statusCode).toBe(201);
		const id = (created.json() as { id: string }).id;

		const foreignDelete = await ctx.app.inject({
			method: "DELETE",
			url: `/v1/admin/ror-origins/${id}`,
			headers: { authorization: `Bearer ${TENANT_B.adminKey}` },
		});
		expect(foreignDelete.statusCode).toBe(404); // indistinguishable from missing

		const ownDelete = await ctx.app.inject({
			method: "DELETE",
			url: `/v1/admin/ror-origins/${id}`,
			headers: { authorization: `Bearer ${ADMIN_KEY}` },
		});
		expect(ownDelete.statusCode).toBe(204);
	});

	it("V7: /.well-known/webauthn is Host-scoped — each tenant sees only its own origins", async () => {
		const seedRor = async (adminKey: string, origin: string) => {
			const res = await ctx.app.inject({
				method: "POST",
				url: "/v1/admin/ror-origins",
				headers: { authorization: `Bearer ${adminKey}` },
				payload: { origin },
			});
			expect(res.statusCode).toBe(201);
		};
		await seedRor(TENANT_A.adminKey, "https://ror-alpha.example.com");
		await seedRor(TENANT_B.adminKey, "https://ror-beta.example.com");

		const onA = await ctx.app.inject({
			method: "GET",
			url: "/.well-known/webauthn",
			headers: { host: "localhost:4000" },
		});
		const originsA = (onA.json() as { origins: string[] }).origins;
		expect(originsA).toContain("https://ror-alpha.example.com");
		expect(originsA).not.toContain("https://ror-beta.example.com");

		const onB = await ctx.app.inject({
			method: "GET",
			url: "/.well-known/webauthn",
			headers: { host: "wallet-b.localhost:4100" },
		});
		const originsB = (onB.json() as { origins: string[] }).origins;
		expect(originsB).toContain("https://ror-beta.example.com");
		expect(originsB).not.toContain("https://ror-alpha.example.com");
	});

	it("V9: a duplicate userop hash from another tenant never leaks `duplicate: true`", async () => {
		// the SAME authenticator (same P-256 key) on both tenants — the one legitimate way
		// to construct one wallet address, hence one userop hash, across two tenants
		const auth = createAuthenticator();
		const onA = await register("v9-user", auth, TENANT_A);
		const onB = await register("v9-user", auth, TENANT_B, TENANT_B.adminKey);
		expect(onB.walletAddress).toBe(onA.walletAddress); // address derivation is tenant-agnostic by construction

		const op = {
			sender: onA.walletAddress,
			nonce: "0x99",
			callData: encodeFunctionData({
				abi: gianoSmartWalletAbi,
				functionName: "execute",
				args: ["0x3333333333333333333333333333333333333333", 0n, "0x"],
			}),
			callGasLimit: "0x30000",
			verificationGasLimit: "0x30000",
			preVerificationGas: "0x10000",
			maxFeePerGas: "0x3b9aca00",
			maxPriorityFeePerGas: "0x3b9aca00",
			signature: "0x1234",
		};

		const first = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${onA.session.token}` },
			payload: { userOperation: op },
		});
		expect(first.statusCode).toBe(200);

		// byte-identical op via tenant B's session: same hash, different tenant → generic 409
		const fromB = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${onB.session.token}` },
			payload: { userOperation: op },
		});
		expect(fromB.statusCode).toBe(409);
		expect(fromB.body).not.toContain('duplicate": true');

		// while the original submitter still gets the idempotent answer
		const fromAAgain = await ctx.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${onA.session.token}` },
			payload: { userOperation: op },
		});
		expect(fromAAgain.statusCode).toBe(200);
		expect((fromAAgain.json() as { duplicate?: boolean }).duplicate).toBe(true);
	});

	it("V11 (write path): a fixture naming an existing tenant never rewrites its rp_id", async () => {
		const mutated = parseTenantFixtures(
			JSON.stringify([
				{
					slug: TENANT_A.slug,
					walletOrigin: "http://other.localhost:5000",
					rpName: "Mutated",
					openRegistration: true,
				},
			]),
		);
		expect(await loadTenantFixtures(ctx.db, mutated)).toEqual({
			created: [],
			existing: [TENANT_A.slug],
		});
		const [row] = (
			await ctx.db.execute(
				sql`SELECT rp_id, rp_name FROM tenants WHERE slug = ${TENANT_A.slug}`,
			)
		).rows;
		expect(row).toEqual({ rp_id: TENANT_A.rpId, rp_name: TENANT_A.rpName });
	});
});

/**
 * The submission window is per tenant, so every user of a tenant shares it. Without a window per
 * user inside it, one session could spend it and every other user of the tenant would get 429.
 */
describe("the per-user submission window", () => {
	const PER_USER = 2;
	const PER_TENANT = 5;
	const ENTRY_POINT = "0x433709009B8330FDa32311DF1C2AFA402eD8D009";
	let limited: TestContext;

	beforeAll(async () => {
		limited = await startTestStack({
			USEROP_RATE_LIMIT_PER_USER_PER_MINUTE: String(PER_USER),
			USEROP_RATE_LIMIT_PER_MINUTE: String(PER_TENANT),
		});
	}, 120_000);
	afterAll(async () => {
		if (limited) await stopTestStack(limited);
	});

	type User = { token: string; walletAddress: string; nonce: number };
	const user = async (externalUserId: string): Promise<User> => {
		const options = await limited.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: { origin: TENANT_A.walletOrigin },
			payload: { externalUserId, kind: "registration" },
		});
		const verified = await limited.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: TENANT_A.walletOrigin },
			payload: {
				externalUserId,
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge: (options.json() as { challenge: string }).challenge,
					origin: TENANT_A.walletOrigin,
					rpId: TENANT_A.rpId,
				}),
			},
		});
		expect(verified.statusCode).toBe(200);
		const body = verified.json() as {
			walletAddress: string;
			session: { token: string };
		};
		return {
			token: body.session.token,
			walletAddress: body.walletAddress,
			nonce: 0,
		};
	};
	const nextOp = (from: User) => ({
		sender: from.walletAddress,
		nonce: `0x${(++from.nonce).toString(16)}`,
		callData: encodeFunctionData({
			abi: gianoSmartWalletAbi,
			functionName: "execute",
			args: ["0x3333333333333333333333333333333333333333", 0n, "0x"],
		}),
		callGasLimit: "0x30000",
		verificationGasLimit: "0x30000",
		preVerificationGas: "0x10000",
		maxFeePerGas: "0x3b9aca00",
		maxPriorityFeePerGas: "0x3b9aca00",
		signature: "0x1234",
	});
	/** POST /v1/userops: "sent", or the 429 body's message. */
	const submit = async (from: User) => {
		const res = await limited.app.inject({
			method: "POST",
			url: "/v1/userops",
			headers: { authorization: `Bearer ${from.token}` },
			payload: { userOperation: nextOp(from) },
		});
		if (res.statusCode === 200) return "sent";
		expect(res.statusCode).toBe(429);
		const body = res.json() as { error: string; message: string };
		expect(body.error).toBe("rate-limited");
		return body.message;
	};
	/** eth_sendUserOperation on the bundler relay: "sent", or the -32021 error's message. */
	const send = async (from: User) => {
		const res = await limited.app.inject({
			method: "POST",
			url: "/v1/bundler/31337",
			headers: { authorization: `Bearer ${from.token}` },
			payload: {
				jsonrpc: "2.0",
				id: 7,
				method: "eth_sendUserOperation",
				params: [nextOp(from), ENTRY_POINT],
			},
		});
		const body = res.json() as {
			result?: string;
			error?: { code: number; message: string };
		};
		if (body.result) return "sent";
		expect(body.error?.code).toBe(-32021);
		return body.error?.message;
	};

	it("refuses a user past their own window on both doors, without touching another user's, under the tenant's ceiling", async () => {
		const perUser = `relay limit of ${PER_USER}/minute per user exceeded`;
		const perTenant = `tenant relay limit of ${PER_TENANT}/minute exceeded`;
		const flooder = await user("relay-limit-flooder");
		const second = await user("relay-limit-second");
		const third = await user("relay-limit-third");

		// One window whichever door the operation arrives through.
		expect([
			await submit(flooder),
			await send(flooder),
			await submit(flooder),
			await send(flooder),
			await submit(flooder),
		]).toEqual(["sent", "sent", perUser, perUser, perUser]);

		// Another user of the same tenant has a whole window of their own.
		expect([
			await submit(second),
			await send(second),
			await submit(second),
		]).toEqual(["sent", "sent", perUser]);

		// The four refused submissions took nothing from the tenant's window: 4 of its 5 slots are
		// spent, so the third user gets one. Then the tenant's ceiling refuses, as it always did.
		expect([await submit(third), await send(third)]).toEqual([
			"sent",
			perTenant,
		]);
	});
});
