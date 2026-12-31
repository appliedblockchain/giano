import assert from "node:assert";
import { eq, sql } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
	credentials,
	pendingAdditions,
	users,
	walletManagementLog,
} from "../src/db/schema.js";
import {
	generateClaimCode,
	normaliseClaimCode,
} from "../src/routes/wallet-management.js";
import { createChallengeService } from "../src/services/challenges.js";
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
	FLAG_BE,
	FLAG_BS,
	FLAG_UP,
	FLAG_UV,
	makeAuthenticationResponse,
	makeRegistrationResponse,
	type TestAuthenticator,
} from "./webauthn-fixtures.js";

/**
 * The wallet-management API: credential names (WM-07/WM-08), the pending-addition
 * lifecycle (WM-18…WM-23), wallet-scoped binding (WM-15/WM-16), wallet-scoped sessions
 * (WM-33), removal (WM-30/WM-31) and the audit trail (WM-50…WM-52).
 *
 * The mock chain's owner-set state (ctx.chainState) plays the account contract's part:
 * the endpoints must refuse to update the registry unless the chain confirms the change.
 */

let ctx: TestContext;

beforeAll(async () => {
	ctx = await startTestStack();
}, 120_000);

afterAll(async () => {
	if (ctx) await stopTestStack(ctx);
});

const ORIGIN = TENANT_A.walletOrigin;

type Session = { token: string };
type Registered = {
	walletAddress: string;
	credentialId: string;
	session: Session;
};

/**
 * Ceremony options for tenant A, which has open registration. With `vouched`, as the tenant's
 * backend asks, with its admin key: only then does the answer name the user's credentials.
 */
const getOptions = async (
	externalUserId: string,
	kind: string,
	vouched = false,
) => {
	const res = await ctx.app.inject({
		method: "POST",
		url: "/v1/webauthn/options",
		headers: {
			origin: ORIGIN,
			...(vouched ? { authorization: `Bearer ${TENANT_A.adminKey}` } : {}),
		},
		payload: { externalUserId, kind },
	});
	expect(res.statusCode).toBe(200);
	return res.json() as { challenge: string; credentialIds: string[] };
};

const register = async (
	externalUserId: string,
	auth: TestAuthenticator,
	credentialName?: string,
	storage: { flags?: number; aaguid?: string } = {},
): Promise<Registered> => {
	const options = await getOptions(externalUserId, "registration");
	const res = await ctx.app.inject({
		method: "POST",
		url: "/v1/webauthn/registration/verify",
		headers: { origin: ORIGIN },
		payload: {
			externalUserId,
			...(credentialName ? { credentialName } : {}),
			response: makeRegistrationResponse(auth, {
				challenge: options.challenge,
				origin: ORIGIN,
				rpId: TENANT_A.rpId,
				...storage,
			}),
		},
	});
	expect(res.statusCode).toBe(200);
	return res.json() as Registered;
};

const authenticate = async (
	auth: TestAuthenticator,
	externalUserId: string,
	flags?: number,
) => {
	const options = await getOptions(externalUserId, "authentication");
	return ctx.app.inject({
		method: "POST",
		url: "/v1/webauthn/authentication/verify",
		headers: { origin: ORIGIN },
		payload: {
			response: makeAuthenticationResponse(auth, {
				challenge: options.challenge,
				origin: ORIGIN,
				rpId: TENANT_A.rpId,
				flags,
			}),
		},
	});
};

const authed = (token: string) => ({
	origin: ORIGIN,
	authorization: `Bearer ${token}`,
});

const listCredentials = async (token: string) => {
	const res = await ctx.app.inject({
		method: "GET",
		url: "/v1/me/credentials",
		headers: authed(token),
	});
	expect(res.statusCode).toBe(200);
	return (
		res.json() as {
			credentials: {
				credentialId: string;
				walletAddress: string;
				name: string | null;
				publicKeyX: string;
				publicKeyY: string;
				removedAt: string | null;
				storage: {
					provider: string | null;
					synced: boolean | null;
					deviceType: "singleDevice" | "multiDevice" | null;
					aaguid: string | null;
				};
				addedFrom: { device: string | null; browser: string | null };
			}[];
		}
	).credentials;
};

const openSlot = async (token: string) => {
	const res = await ctx.app.inject({
		method: "POST",
		url: "/v1/wallet/pending-additions",
		headers: authed(token),
	});
	expect(res.statusCode).toBe(200);
	return res.json() as { id: string; claimCode: string; expiresAt: string };
};

const claim = (claimCode: string) =>
	ctx.app.inject({
		method: "POST",
		url: "/v1/wallet/pending-additions/claim",
		headers: { origin: ORIGIN },
		payload: { claimCode },
	});

const fill = async (
	claimCode: string,
	auth: TestAuthenticator,
	flags?: number,
	aaguid?: string,
) => {
	const claimed = await claim(claimCode);
	expect(claimed.statusCode).toBe(200);
	const { challenge } = claimed.json() as { challenge: string };
	return ctx.app.inject({
		method: "POST",
		url: "/v1/wallet/pending-additions/claim/fill",
		headers: { origin: ORIGIN },
		payload: {
			claimCode,
			response: makeRegistrationResponse(auth, {
				challenge,
				origin: ORIGIN,
				rpId: TENANT_A.rpId,
				flags,
				aaguid,
			}),
		},
	});
};

const keyHex = (auth: TestAuthenticator) => ({
	x: `0x${auth.publicKeyX.toString("hex")}`,
	y: `0x${auth.publicKeyY.toString("hex")}`,
});

describe("credential names (WM-07, WM-08)", () => {
	it("persists the credentialName given at registration instead of discarding it", async () => {
		const { session } = await register(
			"names-user",
			createAuthenticator(),
			"My laptop",
		);
		const credentials = await listCredentials(session.token);
		expect(credentials).toHaveLength(1);
		expect(credentials[0].name).toBe("My laptop");
	});

	it("renames a credential and the name persists across sessions", async () => {
		const auth = createAuthenticator();
		const { session, credentialId } = await register("rename-user", auth);
		const renamed = await ctx.app.inject({
			method: "PATCH",
			url: `/v1/me/credentials/${encodeURIComponent(credentialId)}`,
			headers: authed(session.token),
			payload: { name: "The phone I still have" },
		});
		expect(renamed.statusCode).toBe(200);

		// a fresh session (a different device, later) sees the same name
		const second = await authenticate(auth, "rename-user");
		expect(second.statusCode).toBe(200);
		const { session: freshSession } = second.json() as Registered;
		const credentials = await listCredentials(freshSession.token);
		expect(credentials[0].name).toBe("The phone I still have");
	});
});

describe("where a passkey is stored (PS-1)", () => {
	const GOOGLE = "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4";
	const ONE_PASSWORD = "bada5566-a7aa-401f-bd96-45619a55120d";

	it("records the provider and the backup flags at registration, and lists them", async () => {
		const { session } = await register(
			"storage-synced",
			createAuthenticator(),
			undefined,
			{ aaguid: GOOGLE, flags: FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS },
		);
		const [credential] = await listCredentials(session.token);
		expect(credential.storage).toEqual({
			provider: "Google Password Manager",
			synced: true,
			deviceType: "multiDevice",
			aaguid: GOOGLE,
		});
	});

	it("names no provider for an AAGUID it does not know, or the all-zero one", async () => {
		const { session } = await register(
			"storage-unknown",
			createAuthenticator(),
		);
		const [credential] = await listCredentials(session.token);
		expect(credential.storage).toEqual({
			provider: null,
			synced: false,
			deviceType: "singleDevice",
			aaguid: "00000000-0000-0000-0000-000000000000",
		});
	});

	it("carries the storage of a passkey added from another device to its bound row", async () => {
		const deviceB = createAuthenticator();
		const a = await register("storage-handoff", createAuthenticator());
		const slot = await openSlot(a.session.token);
		const filled = await fill(
			slot.claimCode,
			deviceB,
			FLAG_UP | FLAG_UV | FLAG_BE,
			ONE_PASSWORD,
		);
		expect(filled.statusCode).toBe(200);
		const { publicKey } = filled.json() as {
			publicKey: { x: string; y: string };
		};
		ctx.chainState.contracts.add(a.walletAddress.toLowerCase());
		ctx.chainState.ownerKeys.add(ownerKeyOf(publicKey.x, publicKey.y));
		const completed = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/complete`,
			headers: authed(a.session.token),
			payload: { chainIds: [31337] },
		});
		expect(completed.statusCode).toBe(200);
		const { credentialId } = completed.json() as { credentialId: string };

		const added = (await listCredentials(a.session.token)).find(
			(credential) => credential.credentialId === credentialId,
		);
		expect(added?.storage).toEqual({
			provider: "1Password",
			synced: false,
			deviceType: "multiDevice",
			aaguid: ONE_PASSWORD,
		});
	});

	it("refreshes whether the passkey is synced at each sign-in, and keeps the provider", async () => {
		const auth = createAuthenticator();
		await register("storage-refresh", auth, undefined, { aaguid: GOOGLE });
		const signedIn = await authenticate(
			auth,
			"storage-refresh",
			FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS,
		);
		expect(signedIn.statusCode).toBe(200);
		const { session } = signedIn.json() as Registered;
		const [credential] = await listCredentials(session.token);
		expect(credential.storage).toEqual({
			provider: "Google Password Manager",
			synced: true,
			deviceType: "multiDevice",
			aaguid: GOOGLE,
		});
	});
});

describe("which device and browser a passkey was added from (PS-1)", () => {
	const MAC_CHROME =
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
	const IPHONE_SAFARI =
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1";

	it("records it at registration, and at the deposit from another device, and shows the second device to the first", async () => {
		const deviceA = createAuthenticator();
		const options = await getOptions("added-from-user", "registration");
		const registered = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: ORIGIN, "user-agent": MAC_CHROME },
			payload: {
				externalUserId: "added-from-user",
				response: makeRegistrationResponse(deviceA, {
					challenge: options.challenge,
					origin: ORIGIN,
					rpId: TENANT_A.rpId,
				}),
			},
		});
		expect(registered.statusCode).toBe(200);
		const a = registered.json() as Registered;
		expect((await listCredentials(a.session.token))[0].addedFrom).toEqual({
			device: "Mac",
			browser: "Chrome",
		});

		// Device B deposits from an iPhone.
		const deviceB = createAuthenticator();
		const slot = await openSlot(a.session.token);
		const claimed = await claim(slot.claimCode);
		const { challenge } = claimed.json() as { challenge: string };
		const filled = await ctx.app.inject({
			method: "POST",
			url: "/v1/wallet/pending-additions/claim/fill",
			headers: { origin: ORIGIN, "user-agent": IPHONE_SAFARI },
			payload: {
				claimCode: slot.claimCode,
				response: makeRegistrationResponse(deviceB, {
					challenge,
					origin: ORIGIN,
					rpId: TENANT_A.rpId,
				}),
			},
		});
		expect(filled.statusCode).toBe(200);
		const { publicKey } = filled.json() as {
			publicKey: { x: string; y: string };
		};

		// Device A's poll names the device the key came from, before it signs for it.
		const polled = await ctx.app.inject({
			method: "GET",
			url: `/v1/wallet/pending-additions/${slot.id}`,
			headers: authed(a.session.token),
		});
		expect((polled.json() as { addedFrom: unknown }).addedFrom).toEqual({
			device: "iPhone",
			browser: "Safari",
		});

		ctx.chainState.contracts.add(a.walletAddress.toLowerCase());
		ctx.chainState.ownerKeys.add(ownerKeyOf(publicKey.x, publicKey.y));
		const completed = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/complete`,
			headers: { ...authed(a.session.token), "user-agent": MAC_CHROME },
			payload: { chainIds: [31337] },
		});
		expect(completed.statusCode).toBe(200);
		const { credentialId } = completed.json() as { credentialId: string };
		// The bound row keeps the iPhone, not device A's browser that completed the binding.
		const added = (await listCredentials(a.session.token)).find(
			(credential) => credential.credentialId === credentialId,
		);
		expect(added?.addedFrom).toEqual({ device: "iPhone", browser: "Safari" });
	});
});

describe("signing in with whichever passkey the device holds", () => {
	const signInWith = async (
		auth: TestAuthenticator,
		storedExternalUserId: string,
		discoverable: boolean,
		vouched = false,
	) => {
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: {
				origin: ORIGIN,
				...(vouched ? { authorization: `Bearer ${TENANT_A.adminKey}` } : {}),
			},
			payload: {
				externalUserId: storedExternalUserId,
				kind: "authentication",
				discoverable,
			},
		});
		expect(res.statusCode).toBe(200);
		const options = res.json() as {
			challenge: string;
			credentialIds: string[];
			userExists: boolean;
		};
		const verified = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/authentication/verify",
			headers: { origin: ORIGIN },
			payload: {
				response: makeAuthenticationResponse(auth, {
					challenge: options.challenge,
					origin: ORIGIN,
					rpId: TENANT_A.rpId,
				}),
			},
		});
		return { options, verified };
	};

	it("lets a device whose stored user is someone else sign in with the passkey it holds, to that passkey's wallet", async () => {
		// The device last knew user 'stale-user'; the passkey it holds now belongs to 'joined-user'.
		await register("stale-user", createAuthenticator());
		const held = createAuthenticator();
		const joined = await register("joined-user", held);

		// A challenge bound to the stored user refuses the other user's passkey (C3). Only the
		// tenant's backend gets one: it asks with the admin key.
		const bound = await signInWith(held, "stale-user", false, true);
		expect(bound.verified.statusCode).toBe(400);
		expect((bound.verified.json() as { error: string }).error).toBe(
			"challenge-user-mismatch",
		);
		// Without the key the challenge is bound to no user, whatever user is named: wallet-api
		// looks none up, and the passkey names its own.
		const unbound = await signInWith(held, "stale-user", false);
		expect(unbound.options.credentialIds).toEqual([]);
		expect(unbound.options.userExists).toBe(false);
		expect(unbound.verified.statusCode).toBe(200);
		expect(unbound.verified.json()).toMatchObject({
			externalUserId: "joined-user",
			walletAddress: joined.walletAddress,
		});

		// ...a discoverable one lets the passkey name its own user and wallet.
		const { options, verified } = await signInWith(held, "stale-user", true);
		expect(options.credentialIds).toEqual([]);
		expect(options.userExists).toBe(false);
		expect(verified.statusCode).toBe(200);
		expect(verified.json()).toMatchObject({
			externalUserId: "joined-user",
			walletAddress: joined.walletAddress,
			credentialId: joined.credentialId,
		});
	});

	it("refuses a discoverable challenge for anything but sign-in", async () => {
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: { origin: ORIGIN },
			payload: {
				externalUserId: "anyone",
				kind: "registration",
				discoverable: true,
			},
		});
		expect(res.statusCode).toBe(400);
		expect((res.json() as { error: string }).error).toBe(
			"discoverable-needs-authentication",
		);
	});

	it("tells the claiming device which wallet it is joining", async () => {
		const a = await register("claim-wallet-user", createAuthenticator());
		const slot = await openSlot(a.session.token);
		const claimed = await claim(slot.claimCode);
		expect(claimed.statusCode).toBe(200);
		expect((claimed.json() as { walletAddress: string }).walletAddress).toBe(
			a.walletAddress,
		);
	});
});

describe("claim codes", () => {
	it("normalises confusable characters and separators", () => {
		expect(normaliseClaimCode("ab-3o Il9")).toBe("AB30119");
		expect(normaliseClaimCode(generateClaimCode())).toHaveLength(8);
	});
});

describe("pending-addition lifecycle (WM-18…WM-23)", () => {
	it("binds a deposited credential to the EXISTING wallet once the chain confirms (WM-12, WM-15)", async () => {
		const deviceA = createAuthenticator();
		const deviceB = createAuthenticator();
		const { walletAddress, session } = await register(
			"handoff-user",
			deviceA,
			"Device A",
		);

		const slot = await openSlot(session.token);
		const filled = await fill(slot.claimCode, deviceB);
		expect(filled.statusCode).toBe(200);
		const { publicKey } = filled.json() as {
			publicKey: { x: string; y: string };
		};
		expect(publicKey).toEqual(keyHex(deviceB));

		// device A polls and sees the deposited key — what it derives the fingerprint from (WM-20)
		const polled = await ctx.app.inject({
			method: "GET",
			url: `/v1/wallet/pending-additions/${slot.id}`,
			headers: authed(session.token),
		});
		expect(polled.statusCode).toBe(200);
		expect(
			(polled.json() as { status: string; publicKey: unknown }).status,
		).toBe("filled");
		expect((polled.json() as { publicKey: { x: string } }).publicKey.x).toBe(
			publicKey.x,
		);

		// before the chain carries the owner, binding is refused — the registry never claims
		// an owner the chain does not have
		const premature = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/complete`,
			headers: authed(session.token),
			payload: { chainIds: [31337], name: "Device B" },
		});
		expect(premature.statusCode).toBe(409);
		expect((premature.json() as { error: string }).error).toBe(
			"not-an-owner-on-chain",
		);

		// ...the chain now carries it (the userop confirmed)...
		ctx.chainState.contracts.add(walletAddress.toLowerCase());
		ctx.chainState.ownerKeys.add(ownerKeyOf(publicKey.x, publicKey.y));

		const completed = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/complete`,
			headers: authed(session.token),
			payload: { chainIds: [31337], name: "Device B" },
		});
		expect(completed.statusCode).toBe(200);

		// bound, never derived: the new credential's wallet is device A's wallet
		const credentials = await listCredentials(session.token);
		expect(credentials).toHaveLength(2);
		for (const credential of credentials)
			expect(credential.walletAddress).toBe(walletAddress);
		expect(credentials.map((credential) => credential.name).sort()).toEqual([
			"Device A",
			"Device B",
		]);

		// WM-33: the second credential opens a session scoped to the SAME wallet
		const signedIn = await authenticate(deviceB, "handoff-user");
		expect(signedIn.statusCode).toBe(200);
		expect((signedIn.json() as Registered).walletAddress).toBe(walletAddress);
		const me = await ctx.app.inject({
			method: "GET",
			url: "/v1/me",
			headers: authed((signedIn.json() as Registered).session.token),
		});
		expect((me.json() as { walletAddress: string }).walletAddress).toBe(
			walletAddress,
		);

		// consumed slots are single-use (WM-22)
		const again = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/complete`,
			headers: authed(session.token),
			payload: { chainIds: [31337] },
		});
		expect(again.statusCode).toBe(409);
		expect((again.json() as { error: string }).error).toBe("pending-consumed");
	});

	it("lists a user's credentials oldest first, however Postgres stores the rows", async () => {
		const deviceA = createAuthenticator();
		const deviceB = createAuthenticator();
		const a = await register("ordered-user", deviceA, "Device A");
		const slot = await openSlot(a.session.token);
		const filled = await fill(slot.claimCode, deviceB);
		const { publicKey } = filled.json() as {
			publicKey: { x: string; y: string };
		};
		ctx.chainState.contracts.add(a.walletAddress.toLowerCase());
		ctx.chainState.ownerKeys.add(ownerKeyOf(publicKey.x, publicKey.y));
		const completed = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/complete`,
			headers: authed(a.session.token),
			payload: { chainIds: [31337], name: "Device B" },
		});
		expect(completed.statusCode).toBe(200);
		const b = completed.json() as { credentialId: string };

		// Storage order is A, B. Give B the earlier creation time, so only an explicit order puts
		// it first: the list must follow the creation time, not where Postgres put the row (an
		// insert can reuse free space ahead of older rows).
		await ctx.db
			.update(credentials)
			.set({ createdAt: sql`now() - interval '1 hour'` })
			.where(eq(credentials.credentialId, b.credentialId));

		expect(
			(await getOptions("ordered-user", "authentication", true)).credentialIds,
		).toEqual([b.credentialId, a.credentialId]);
	});

	it("refuses a bind from a session scoped to another wallet (WM-16)", async () => {
		const { session } = await register("victim-user", createAuthenticator());
		const attacker = await register("attacker-user", createAuthenticator());

		const slot = await openSlot(session.token);
		// indistinguishable from an unknown slot: no oracle about other users' pending additions
		const foreignPoll = await ctx.app.inject({
			method: "GET",
			url: `/v1/wallet/pending-additions/${slot.id}`,
			headers: authed(attacker.session.token),
		});
		expect(foreignPoll.statusCode).toBe(404);
		const foreignComplete = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/complete`,
			headers: authed(attacker.session.token),
			payload: { chainIds: [31337] },
		});
		expect(foreignComplete.statusCode).toBe(404);
		expect((await listCredentials(attacker.session.token)).length).toBe(1);
	});

	it("records a cancel apart from a fingerprint mismatch, so only a mismatch is alertable (WM-52)", async () => {
		const { session } = await register("cancel-user", createAuthenticator());
		const slot = await openSlot(session.token);
		const cancelled = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/decline`,
			headers: authed(session.token),
			payload: { reason: "cancelled" },
		});
		expect(cancelled.statusCode).toBe(200);
		const rows = await ctx.db
			.select({ action: walletManagementLog.action })
			.from(walletManagementLog)
			.where(
				sql`${walletManagementLog.detail}->>'pendingAdditionId' = ${slot.id}`,
			);
		expect(rows.map((row) => row.action)).toContain("pending-cancelled");
		expect(rows.map((row) => row.action)).not.toContain("pending-declined");
	});

	it("binds a passkey whose slot expired while the owner change was confirming", async () => {
		const deviceB = createAuthenticator();
		const a = await register("late-bind-user", createAuthenticator());
		const slot = await openSlot(a.session.token);
		const filled = await fill(slot.claimCode, deviceB);
		const { publicKey } = filled.json() as {
			publicKey: { x: string; y: string };
		};
		// Signing on every chain took longer than the slot lives.
		await ctx.db
			.update(pendingAdditions)
			.set({ expiresAt: sql`now() - interval '1 minute'` })
			.where(eq(pendingAdditions.id, slot.id));
		ctx.chainState.contracts.add(a.walletAddress.toLowerCase());
		ctx.chainState.ownerKeys.add(ownerKeyOf(publicKey.x, publicKey.y));

		const completed = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/complete`,
			headers: authed(a.session.token),
			payload: { chainIds: [31337] },
		});
		expect(completed.statusCode).toBe(200);
		// The new device can sign in to the wallet.
		const signedIn = await authenticate(deviceB, "late-bind-user");
		expect(signedIn.statusCode).toBe(200);
		expect((signedIn.json() as Registered).walletAddress).toBe(a.walletAddress);
	});

	it("binds a slot once when two binds race, and refuses the other with a reason", async () => {
		const deviceB = createAuthenticator();
		const a = await register("race-bind-user", createAuthenticator());
		const slot = await openSlot(a.session.token);
		const filled = await fill(slot.claimCode, deviceB);
		const { publicKey } = filled.json() as {
			publicKey: { x: string; y: string };
		};
		ctx.chainState.contracts.add(a.walletAddress.toLowerCase());
		ctx.chainState.ownerKeys.add(ownerKeyOf(publicKey.x, publicKey.y));

		const complete = () =>
			ctx.app.inject({
				method: "POST",
				url: `/v1/wallet/pending-additions/${slot.id}/complete`,
				headers: authed(a.session.token),
				payload: { chainIds: [31337] },
			});
		// Both pass the status check while the chain is read; only one may bind.
		ctx.chainState.ownerReadDelayMs = 200;
		const results = await Promise.all([complete(), complete()]).finally(() => {
			ctx.chainState.ownerReadDelayMs = undefined;
		});
		expect(results.map((result) => result.statusCode).sort()).toEqual([
			200, 409,
		]);
		const refused = results.filter((result) => result.statusCode === 409);
		expect(refused.map((result) => result.json().error)).toEqual([
			"pending-consumed",
		]);
		expect(await listCredentials(a.session.token)).toHaveLength(2);
	});

	it("refuses a bind when a decline lands while the chain is read, and records only the decline", async () => {
		const deviceB = createAuthenticator();
		const a = await register("race-decline-user", createAuthenticator());
		const slot = await openSlot(a.session.token);
		const filled = await fill(slot.claimCode, deviceB);
		const { publicKey } = filled.json() as {
			publicKey: { x: string; y: string };
		};
		ctx.chainState.contracts.add(a.walletAddress.toLowerCase());
		ctx.chainState.ownerKeys.add(ownerKeyOf(publicKey.x, publicKey.y));

		// The bind passes its status check, then waits on the chain; the decline lands meanwhile.
		ctx.chainState.ownerReadDelayMs = 200;
		const completing = ctx.app
			.inject({
				method: "POST",
				url: `/v1/wallet/pending-additions/${slot.id}/complete`,
				headers: authed(a.session.token),
				payload: { chainIds: [31337] },
			})
			.finally(() => {
				ctx.chainState.ownerReadDelayMs = undefined;
			});
		await new Promise((resolve) => setTimeout(resolve, 50));
		const declined = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/decline`,
			headers: authed(a.session.token),
			payload: { reason: "fingerprint-mismatch" },
		});
		expect(declined.statusCode).toBe(200);
		const completed = await completing;
		expect(completed.statusCode).toBe(409);
		expect((completed.json() as { error: string }).error).toBe(
			"pending-declined",
		);

		const [row] = await ctx.db
			.select({ status: pendingAdditions.status })
			.from(pendingAdditions)
			.where(eq(pendingAdditions.id, slot.id));
		expect(row.status).toBe("declined");
		expect(await listCredentials(a.session.token)).toHaveLength(1);
		const actions = (
			await ctx.db
				.select({ action: walletManagementLog.action })
				.from(walletManagementLog)
				.where(
					sql`${walletManagementLog.detail}->>'pendingAdditionId' = ${slot.id}`,
				)
		).map((entry) => entry.action);
		expect(actions).toContain("pending-declined");
		expect(actions).not.toContain("pending-consumed");
	});

	it("refuses a decline of a slot that is already bound", async () => {
		const deviceB = createAuthenticator();
		const a = await register("decline-after-bind-user", createAuthenticator());
		const slot = await openSlot(a.session.token);
		const filled = await fill(slot.claimCode, deviceB);
		const { publicKey } = filled.json() as {
			publicKey: { x: string; y: string };
		};
		ctx.chainState.contracts.add(a.walletAddress.toLowerCase());
		ctx.chainState.ownerKeys.add(ownerKeyOf(publicKey.x, publicKey.y));
		const completed = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/complete`,
			headers: authed(a.session.token),
			payload: { chainIds: [31337] },
		});
		expect(completed.statusCode).toBe(200);
		const declined = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/decline`,
			headers: authed(a.session.token),
			payload: { reason: "cancelled" },
		});
		expect(declined.statusCode).toBe(409);
		expect((declined.json() as { error: string }).error).toBe(
			"pending-consumed",
		);
	});

	const listUnsaved = async (
		token: string,
		publicKeys: { x: string; y: string }[],
	) =>
		(
			(
				await ctx.app.inject({
					method: "POST",
					url: "/v1/wallet/pending-additions/unsaved",
					headers: authed(token),
					payload: { publicKeys },
				})
			).json() as {
				additions: { id: string; publicKey: { x: string; y: string } }[];
			}
		).additions;

	it("lists a deposited key that was never bound, so it can be saved later, and drops it once bound", async () => {
		const deviceB = createAuthenticator();
		const a = await register("unsaved-user", createAuthenticator());
		const slot = await openSlot(a.session.token);
		const filled = await fill(slot.claimCode, deviceB);
		const { publicKey } = filled.json() as {
			publicKey: { x: string; y: string };
		};
		// Saving failed and the slot expired since: it is still listed, and still bindable.
		await ctx.db
			.update(pendingAdditions)
			.set({ expiresAt: sql`now() - interval '1 minute'` })
			.where(eq(pendingAdditions.id, slot.id));
		expect(await listUnsaved(a.session.token, [publicKey])).toEqual([
			expect.objectContaining({ id: slot.id, publicKey }),
		]);
		// Matched whatever the case of the hex.
		expect(
			await listUnsaved(a.session.token, [
				{ x: publicKey.x.toUpperCase().replace("0X", "0x"), y: publicKey.y },
			]),
		).toHaveLength(1);
		// Another user never sees it, even naming its key.
		const other = await register("unsaved-other", createAuthenticator());
		expect(await listUnsaved(other.session.token, [publicKey])).toEqual([]);

		ctx.chainState.contracts.add(a.walletAddress.toLowerCase());
		ctx.chainState.ownerKeys.add(ownerKeyOf(publicKey.x, publicKey.y));
		const completed = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/complete`,
			headers: authed(a.session.token),
			payload: { chainIds: [31337] },
		});
		expect(completed.statusCode).toBe(200);
		expect(await listUnsaved(a.session.token, [publicKey])).toEqual([]);
	});

	it("lists only the keys asked for, so abandoned attempts never crowd out the one on-chain", async () => {
		const a = await register("unsaved-many-user", createAuthenticator());
		const wanted = createAuthenticator();
		const wantedSlot = await openSlot(a.session.token);
		const wantedKey = (
			(await fill(wantedSlot.claimCode, wanted)).json() as {
				publicKey: { x: string; y: string };
			}
		).publicKey;
		// Abandoned attempts: filled, never signed for, never bound.
		for (let attempt = 0; attempt < 3; attempt++) {
			const abandoned = await openSlot(a.session.token);
			await fill(abandoned.claimCode, createAuthenticator());
		}
		expect(await listUnsaved(a.session.token, [wantedKey])).toEqual([
			expect.objectContaining({ id: wantedSlot.id }),
		]);
		expect(await listUnsaved(a.session.token, [])).toEqual([]);
	});

	it("does not list a declined slot as unsaved", async () => {
		const a = await register("unsaved-declined-user", createAuthenticator());
		const slot = await openSlot(a.session.token);
		const { publicKey } = (
			await fill(slot.claimCode, createAuthenticator())
		).json() as {
			publicKey: { x: string; y: string };
		};
		await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/decline`,
			headers: authed(a.session.token),
			payload: { reason: "fingerprint-mismatch" },
		});
		expect(await listUnsaved(a.session.token, [publicKey])).toEqual([]);
	});

	it("still refuses to bind an expired slot whose key the chain does not list", async () => {
		const a = await register("late-unsigned-user", createAuthenticator());
		const slot = await openSlot(a.session.token);
		await fill(slot.claimCode, createAuthenticator());
		await ctx.db
			.update(pendingAdditions)
			.set({ expiresAt: sql`now() - interval '1 minute'` })
			.where(eq(pendingAdditions.id, slot.id));
		const completed = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/complete`,
			headers: authed(a.session.token),
			payload: { chainIds: [31337] },
		});
		expect(completed.statusCode).toBe(409);
		expect((completed.json() as { error: string }).error).toBe(
			"not-an-owner-on-chain",
		);
	});

	it("refuses to deposit a passkey the tenant already registered, with a reason", async () => {
		const held = createAuthenticator();
		const a = await register("duplicate-user", held);
		const slot = await openSlot(a.session.token);
		// The same passkey again: binding it would fail on the unique key after device A signed.
		const filled = await fill(slot.claimCode, held);
		expect(filled.statusCode).toBe(409);
		expect((filled.json() as { error: string }).error).toBe(
			"credential-already-registered",
		);
	});

	it("refuses to deposit a key already deposited under another credential id, so it cannot shadow the genuine passkey", async () => {
		const deviceB = createAuthenticator();
		const a = await register("shadow-key-user", createAuthenticator());
		const genuine = await openSlot(a.session.token);
		expect((await fill(genuine.claimCode, deviceB)).statusCode).toBe(200);
		// The same public key under a fabricated credential id, deposited into a newer slot.
		const forged = {
			...deviceB,
			credentialId: createAuthenticator().credentialId,
		};
		const later = await openSlot(a.session.token);
		const filled = await fill(later.claimCode, forged);
		expect(filled.statusCode).toBe(409);
		expect((filled.json() as { error: string }).error).toBe(
			"credential-already-registered",
		);
		expect(await listUnsaved(a.session.token, [keyHex(deviceB)])).toEqual([
			expect.objectContaining({ id: genuine.id }),
		]);
	});

	it("deposits a key into one slot only when two fills carry it at once", async () => {
		const deviceB = createAuthenticator();
		const a = await register("racing-fill-user", createAuthenticator());
		const first = await openSlot(a.session.token);
		const second = await openSlot(a.session.token);
		const forged = {
			...deviceB,
			credentialId: createAuthenticator().credentialId,
		};
		const results = await Promise.all([
			fill(first.claimCode, deviceB),
			fill(second.claimCode, forged),
		]);
		expect(results.map((res) => res.statusCode).sort()).toEqual([200, 409]);
		const { x } = keyHex(deviceB);
		const deposits = await ctx.db.execute(sql`
			SELECT 1 FROM pending_additions WHERE lower(public_key_x) = ${x} AND credential_id IS NOT NULL`);
		expect(deposits.rows).toHaveLength(1);
	});

	it("refuses to register a key already deposited into a pending addition, so its bind cannot write a second row", async () => {
		const deviceB = createAuthenticator();
		const a = await register("deposit-then-register", createAuthenticator());
		const slot = await openSlot(a.session.token);
		const filled = await fill(slot.claimCode, deviceB);
		expect(filled.statusCode).toBe(200);
		// The deposited key under a new credential id and a new user, as a hand-built 'none' attestation allows.
		const options = await getOptions("deposit-thief", "registration");
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: ORIGIN },
			payload: {
				externalUserId: "deposit-thief",
				response: makeRegistrationResponse(
					{ ...deviceB, credentialId: createAuthenticator().credentialId },
					{ challenge: options.challenge, origin: ORIGIN, rpId: TENANT_A.rpId },
				),
			},
		});
		expect(res.statusCode).toBe(409);
		expect((res.json() as { error: string }).error).toBe(
			"key-already-registered",
		);
		// the genuine deposit still binds, as the only row for its key
		const { publicKey } = filled.json() as {
			publicKey: { x: string; y: string };
		};
		ctx.chainState.contracts.add(a.walletAddress.toLowerCase());
		ctx.chainState.ownerKeys.add(ownerKeyOf(publicKey.x, publicKey.y));
		const completed = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/complete`,
			headers: authed(a.session.token),
			payload: { chainIds: [31337] },
		});
		expect(completed.statusCode).toBe(200);
		const rows = await ctx.db.execute(sql`
			SELECT 1 FROM credentials WHERE lower(public_key_x) = ${keyHex(deviceB).x}`);
		expect(rows.rows).toHaveLength(1);
	});

	it("refuses to bind a deposited key that the tenant registered since the deposit", async () => {
		const deviceB = createAuthenticator();
		const a = await register("bind-recheck-user", createAuthenticator());
		const slot = await openSlot(a.session.token);
		const filled = await fill(slot.claimCode, deviceB);
		expect(filled.statusCode).toBe(200);
		// A row for the deposited key written after the deposit, by another user of the tenant.
		const other = await register("bind-recheck-other", createAuthenticator());
		const { x, y } = keyHex(deviceB);
		await ctx.db.execute(sql`
			UPDATE credentials SET public_key_x = ${x}, public_key_y = ${y}
			 WHERE credential_id = ${other.credentialId}`);
		const { publicKey } = filled.json() as {
			publicKey: { x: string; y: string };
		};
		ctx.chainState.contracts.add(a.walletAddress.toLowerCase());
		ctx.chainState.ownerKeys.add(ownerKeyOf(publicKey.x, publicKey.y));
		const completed = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/complete`,
			headers: authed(a.session.token),
			payload: { chainIds: [31337] },
		});
		expect(completed.statusCode).toBe(409);
		expect((completed.json() as { error: string }).error).toBe(
			"credential-already-registered",
		);
		const rows = await ctx.db.execute(sql`
			SELECT 1 FROM credentials WHERE lower(public_key_x) = ${x}`);
		expect(rows.rows).toHaveLength(1);
		const [row] = (
			await ctx.db.execute(sql`
				SELECT status FROM pending_additions WHERE id = ${slot.id}`)
		).rows as { status: string }[];
		expect(row.status).toBe("filled");
	});

	it("refuses an unknown, expired or declined slot with distinct actionable reasons (WM-22, WM-23, WM-52)", async () => {
		const { session, walletAddress } = await register(
			"expiry-user",
			createAuthenticator(),
		);

		const unknown = await claim("ZZZZZZZZ");
		expect(unknown.statusCode).toBe(404);
		expect((unknown.json() as { error: string }).error).toBe("pending-unknown");

		// expired: backdate the deadline — the claim must say "expired", not "unknown" and
		// not a generic failure
		const expiring = await openSlot(session.token);
		await ctx.db
			.update(pendingAdditions)
			.set({ expiresAt: sql`now() - interval '1 minute'` })
			.where(eq(pendingAdditions.id, expiring.id));
		const expired = await claim(expiring.claimCode);
		expect(expired.statusCode).toBe(410);
		expect((expired.json() as { error: string }).error).toBe("pending-expired");
		// WM-22: not resumable after expiry — completing is refused too
		const expiredComplete = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${expiring.id}/complete`,
			headers: authed(session.token),
			payload: { chainIds: [31337] },
		});
		expect(expiredComplete.statusCode).toBe(410);

		// declined fingerprint (WM-52): the slot dies and the decline is counted durably
		const declining = await openSlot(session.token);
		const filled = await fill(declining.claimCode, createAuthenticator());
		expect(filled.statusCode).toBe(200);
		const declined = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${declining.id}/decline`,
			headers: authed(session.token),
		});
		expect(declined.statusCode).toBe(200);
		const afterDecline = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${declining.id}/complete`,
			headers: authed(session.token),
			payload: { chainIds: [31337] },
		});
		expect(afterDecline.statusCode).toBe(409);
		expect((afterDecline.json() as { error: string }).error).toBe(
			"pending-declined",
		);

		const declineRows = await ctx.db
			.select()
			.from(walletManagementLog)
			.where(eq(walletManagementLog.walletAddress, walletAddress));
		expect(declineRows.some((row) => row.action === "pending-declined")).toBe(
			true,
		);
		expect(declineRows.some((row) => row.action === "pending-expired")).toBe(
			true,
		);
		expect(declineRows.some((row) => row.action === "pending-opened")).toBe(
			true,
		);
	});

	it("routes the claim within the tenant only — a foreign tenant origin cannot claim the code", async () => {
		const { session } = await register(
			"tenant-scope-user",
			createAuthenticator(),
		);
		const slot = await openSlot(session.token);
		const foreign = await ctx.app.inject({
			method: "POST",
			url: "/v1/wallet/pending-additions/claim",
			headers: { origin: TENANT_B.walletOrigin },
			payload: { claimCode: slot.claimCode },
		});
		expect(foreign.statusCode).toBe(404);
	});

	it("caps concurrently open slots per user (WM-19 rate limiting)", async () => {
		const { session } = await register("cap-user", createAuthenticator());
		for (let i = 0; i < ctx.config.PENDING_ADDITION_MAX_OPEN_PER_USER; i++) {
			await openSlot(session.token);
		}
		const overflow = await ctx.app.inject({
			method: "POST",
			url: "/v1/wallet/pending-additions",
			headers: authed(session.token),
		});
		expect(overflow.statusCode).toBe(429);
	});

	it("refuses a deposit without user verification and leaves the slot open for a verified one", async () => {
		const deviceB = createAuthenticator();
		const { session } = await register(
			"no-uv-fill-user",
			createAuthenticator(),
		);
		const slot = await openSlot(session.token);

		const refused = await fill(slot.claimCode, deviceB, FLAG_UP);
		expect(refused.statusCode).toBe(400);
		expect((refused.json() as { error: string }).error).toBe(
			"verification-failed",
		);

		expect((await fill(slot.claimCode, deviceB)).statusCode).toBe(200);
	});

	it("leaves a filled slot inert: no owner, no session, and a second fill is refused", async () => {
		const deviceB = createAuthenticator();
		const { session } = await register("inert-user", createAuthenticator());
		const slot = await openSlot(session.token);
		expect((await fill(slot.claimCode, deviceB)).statusCode).toBe(200);

		// nothing was added to the registry by the deposit alone
		expect((await listCredentials(session.token)).length).toBe(1);
		// and the deposited credential cannot authenticate — it is not registered anywhere
		const signIn = await authenticate(deviceB, "inert-user");
		expect(signIn.statusCode).toBe(400);

		// the code's routing job is done: a second claim (and so a second fill) is refused
		const reclaimed = await claim(slot.claimCode);
		expect(reclaimed.statusCode).toBe(409);
		expect((reclaimed.json() as { error: string }).error).toBe(
			"pending-already-filled",
		);
	});

	it("refuses a claim challenge at full registration: a claim code never yields a credential or a session", async () => {
		const { session } = await register(
			"claim-redeem-victim",
			createAuthenticator(),
		);
		const slot = await openSlot(session.token);
		const claimed = await claim(slot.claimCode);
		expect(claimed.statusCode).toBe(200);
		const { challenge } = claimed.json() as { challenge: string };

		const redeemed = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: ORIGIN },
			payload: {
				externalUserId: "claim-redeem-victim",
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge,
					origin: ORIGIN,
					rpId: TENANT_A.rpId,
				}),
			},
		});
		expect(redeemed.statusCode).toBe(400);
		expect((redeemed.json() as { error: string }).error).toBe("bad-challenge");
		expect((await listCredentials(session.token)).length).toBe(1);
		// The refusal must not burn the challenge: the same claim challenge still fills the slot.
		const filled = await ctx.app.inject({
			method: "POST",
			url: "/v1/wallet/pending-additions/claim/fill",
			headers: { origin: ORIGIN },
			payload: {
				claimCode: slot.claimCode,
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge,
					origin: ORIGIN,
					rpId: TENANT_A.rpId,
				}),
			},
		});
		expect(filled.statusCode).toBe(200);
	});

	it("refuses a registration challenge at fill and leaves the slot open for its own claim", async () => {
		const deviceB = createAuthenticator();
		const { session } = await register(
			"fill-redeem-user",
			createAuthenticator(),
		);
		const slot = await openSlot(session.token);
		// A registration challenge bound to the same user, not minted by the claim step. /options
		// refuses to issue one to a user who holds a passkey, so it is issued directly here.
		const user = await ctx.db.query.users.findFirst({
			where: eq(users.externalId, "fill-redeem-user"),
		});
		if (!user) throw new Error("fill-redeem-user was not registered");
		const challenge = await createChallengeService(ctx.db, 300).issue(
			"registration",
			user.id,
			user.tenantId,
			"fill-redeem-user",
		);

		const refused = await ctx.app.inject({
			method: "POST",
			url: "/v1/wallet/pending-additions/claim/fill",
			headers: { origin: ORIGIN },
			payload: {
				claimCode: slot.claimCode,
				response: makeRegistrationResponse(deviceB, {
					challenge,
					origin: ORIGIN,
					rpId: TENANT_A.rpId,
				}),
			},
		});
		expect(refused.statusCode).toBe(400);
		expect((refused.json() as { error: string }).error).toBe("bad-challenge");

		expect((await fill(slot.claimCode, deviceB)).statusCode).toBe(200);
	});
});

describe("removal (WM-29…WM-31)", () => {
	/** Registers a two-credential wallet by running the full handoff. */
	const twoCredentialWallet = async (label: string) => {
		const deviceA = createAuthenticator();
		const deviceB = createAuthenticator();
		const registered = await register(label, deviceA, "first");
		const slot = await openSlot(registered.session.token);
		const filled = await fill(slot.claimCode, deviceB);
		const { publicKey } = filled.json() as {
			publicKey: { x: string; y: string };
		};
		ctx.chainState.contracts.add(registered.walletAddress.toLowerCase());
		ctx.chainState.ownerKeys.add(ownerKeyOf(publicKey.x, publicKey.y));
		ctx.chainState.ownerKeys.add(
			ownerKeyOf(keyHex(deviceA).x, keyHex(deviceA).y),
		);
		const completed = await ctx.app.inject({
			method: "POST",
			url: `/v1/wallet/pending-additions/${slot.id}/complete`,
			headers: authed(registered.session.token),
			payload: { chainIds: [31337], name: "second" },
		});
		expect(completed.statusCode).toBe(200);
		const credentialIdB = (completed.json() as { credentialId: string })
			.credentialId;
		return {
			deviceA,
			deviceB,
			registered,
			credentialIdB,
			publicKeyB: publicKey,
		};
	};

	it("refuses to mark a credential removed while the chain still lists it (chain governs, WM-36)", async () => {
		const { registered, credentialIdB } =
			await twoCredentialWallet("removal-guard-user");
		const refused = await ctx.app.inject({
			method: "POST",
			url: `/v1/me/credentials/${encodeURIComponent(credentialIdB)}/removed`,
			headers: authed(registered.session.token),
		});
		expect(refused.statusCode).toBe(409);
		expect((refused.json() as { error: string }).error).toBe("still-an-owner");
	});

	it("marks a removed owner, revokes its sessions, and refuses it at authentication with a WM-31 reason", async () => {
		const { deviceB, registered, credentialIdB, publicKeyB } =
			await twoCredentialWallet("removal-user");

		// the removed device holds a live session — it must not survive the removal
		const removedDeviceSignIn = await authenticate(deviceB, "removal-user");
		expect(removedDeviceSignIn.statusCode).toBe(200);
		const removedDeviceToken = (removedDeviceSignIn.json() as Registered)
			.session.token;

		// the chain no longer lists the key (removeOwnerAtIndex confirmed)
		ctx.chainState.ownerKeys.delete(ownerKeyOf(publicKeyB.x, publicKeyB.y));

		const removed = await ctx.app.inject({
			method: "POST",
			url: `/v1/me/credentials/${encodeURIComponent(credentialIdB)}/removed`,
			headers: authed(registered.session.token),
		});
		expect(removed.statusCode).toBe(200);
		expect(
			(removed.json() as { removedCurrentSession: boolean })
				.removedCurrentSession,
		).toBe(false);

		// its sessions are gone now, not at natural expiry (WM-31)
		const staleSession = await ctx.app.inject({
			method: "GET",
			url: "/v1/me",
			headers: authed(removedDeviceToken),
		});
		expect(staleSession.statusCode).toBe(401);

		// authentication is refused with a reason that says WHY — not a generic failure
		const refusedSignIn = await authenticate(deviceB, "removal-user");
		expect(refusedSignIn.statusCode).toBe(403);
		expect((refusedSignIn.json() as { error: string }).error).toBe(
			"credential-removed",
		);

		// the registry still SHOWS the credential, marked removed (WM-04) — not silently dropped
		const credentials = await listCredentials(registered.session.token);
		const removedRow = credentials.find(
			(credential) => credential.credentialId === credentialIdB,
		);
		assert(removedRow, "expected the removed credential to still be listed");
		expect(removedRow.removedAt).not.toBeNull();

		// options for sign-in no longer offer the removed credential
		const options = await getOptions("removal-user", "authentication", true);
		expect(options.credentialIds).toHaveLength(1);
		expect(options.credentialIds).not.toContain(credentialIdB);
	});

	it("permits removing the credential the session is bound to, ending that session (WM-30)", async () => {
		const { deviceB, registered, credentialIdB, publicKeyB } =
			await twoCredentialWallet("self-removal-user");

		// device B signs in and removes ITSELF (decommissioning the device in hand)
		const signedIn = await authenticate(deviceB, "self-removal-user");
		const tokenB = (signedIn.json() as Registered).session.token;
		ctx.chainState.ownerKeys.delete(ownerKeyOf(publicKeyB.x, publicKeyB.y));

		const removed = await ctx.app.inject({
			method: "POST",
			url: `/v1/me/credentials/${encodeURIComponent(credentialIdB)}/removed`,
			headers: authed(tokenB),
		});
		expect(removed.statusCode).toBe(200);
		expect(
			(removed.json() as { removedCurrentSession: boolean })
				.removedCurrentSession,
		).toBe(true);

		// the calling session is revoked — signed-out state
		const afterwards = await ctx.app.inject({
			method: "GET",
			url: "/v1/me",
			headers: authed(tokenB),
		});
		expect(afterwards.statusCode).toBe(401);

		// the OTHER credential's session is untouched
		const survivor = await ctx.app.inject({
			method: "GET",
			url: "/v1/me",
			headers: authed(registered.session.token),
		});
		expect(survivor.statusCode).toBe(200);
	});
});

describe("audit (WM-50)", () => {
	it("records owner events for changes the registry has no row for (an EOA owner)", async () => {
		const { session, walletAddress } = await register(
			"audit-user",
			createAuthenticator(),
		);
		const logged = await ctx.app.inject({
			method: "POST",
			url: "/v1/wallet/owner-events",
			headers: authed(session.token),
			payload: {
				action: "owner-added",
				ownerKind: "address",
				owner: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
				chainIds: [31337],
			},
		});
		expect(logged.statusCode).toBe(200);
		const rows = await ctx.db
			.select()
			.from(walletManagementLog)
			.where(eq(walletManagementLog.walletAddress, walletAddress));
		expect(rows).toHaveLength(1);
		expect(rows[0].action).toBe("owner-added");
		expect((rows[0].detail as { ownerKind: string }).ownerKind).toBe("address");
	});
});
