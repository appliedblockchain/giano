import { and, eq, sql } from "drizzle-orm";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";
import {
	credentials,
	walletImports,
	walletManagementLog,
} from "../src/db/schema.js";
import { passkeyFingerprint } from "../src/routes/wallet-imports.js";
import { expireWalletImports } from "../src/services/housekeeping.js";
import {
	MOCK_ENTRY_POINT_V07,
	MOCK_ENTRY_POINT_V09,
	MOCK_LEGACY_IMPLEMENTATION,
	MOCK_NEXT_GEN_IMPLEMENTATION,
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
 * Wallet imports (openspec/changes/import-upgraded-legacy-wallets, capability wallet-import),
 * against the mock chain: ctx.chainState plays the account. A legacy account is a Giano proxy on
 * the legacy implementation and EntryPoint v0.7; the B2 batch moves it to the Next Gen
 * implementation and EntryPoint v0.9 and adds the deposited key as an owner. The same reads against
 * a real chain are in wallet-import-chain.test.ts.
 */

let ctx: TestContext;

beforeAll(async () => {
	ctx = await startTestStack();
}, 120_000);

afterAll(async () => {
	if (ctx) await stopTestStack(ctx);
});

beforeEach(() => {
	ctx.chainState.unreachable = false;
});

const WALLET_ORIGIN = TENANT_A.walletOrigin;
const RETURN_ORIGIN = "http://dapp-a.localhost:4000";
const CHAIN_ID = 31337;

let addressCounter = 0;
/** A fresh address for each account a test needs. */
const freshAddress = () =>
	`0x${(++addressCounter).toString(16).padStart(4, "0")}${"ab".repeat(18)}`;

/** Puts a first-generation account at a fresh address. */
const legacyAccount = () => {
	const address = freshAddress();
	ctx.chainState.proxies.set(address.toLowerCase(), {
		implementation: MOCK_LEGACY_IMPLEMENTATION,
		entryPoint: MOCK_ENTRY_POINT_V07,
	});
	return address;
};

/** What the B2 batch does on chain: upgrade to Next Gen and add the key as an owner. */
const runB2 = (
	address: string,
	key: { x: string; y: string } | null,
	upgrade = true,
) => {
	if (upgrade)
		ctx.chainState.proxies.set(address.toLowerCase(), {
			implementation: MOCK_NEXT_GEN_IMPLEMENTATION,
			entryPoint: MOCK_ENTRY_POINT_V09,
		});
	if (key) ctx.chainState.ownerKeys.add(ownerKeyOf(key.x, key.y));
};

const adminHeaders = (key = TENANT_A.adminKey) => ({
	authorization: `Bearer ${key}`,
});

const openImport = (
	body: Partial<{
		externalUserId: string;
		walletAddress: string;
		chainId: number;
		returnOrigin: string;
	}> & { walletAddress: string },
	key = TENANT_A.adminKey,
) =>
	ctx.app.inject({
		method: "POST",
		url: "/v1/admin/wallet-imports",
		headers: adminHeaders(key),
		payload: {
			externalUserId: `client-${addressCounter}-${Math.random()}`,
			chainId: CHAIN_ID,
			returnOrigin: RETURN_ORIGIN,
			...body,
		},
	});

type Opened = {
	id: string;
	claimCode: string;
	expiresAt: string;
	walletAddress: string;
};

const opened = async (walletAddress: string, externalUserId?: string) => {
	const res = await openImport({
		walletAddress,
		...(externalUserId ? { externalUserId } : {}),
	});
	expect(res.statusCode).toBe(201);
	return res.json() as Opened;
};

const claim = (claimCode: string, origin = WALLET_ORIGIN) =>
	ctx.app.inject({
		method: "POST",
		url: "/v1/wallet-imports/claim",
		headers: { origin },
		payload: { claimCode },
	});

const fill = async (
	claimCode: string,
	auth: TestAuthenticator,
	flags?: number,
) => {
	const claimed = await claim(claimCode);
	expect(claimed.statusCode).toBe(200);
	const { challenge } = claimed.json() as { challenge: string };
	return ctx.app.inject({
		method: "POST",
		url: "/v1/wallet-imports/claim/fill",
		headers: { origin: WALLET_ORIGIN },
		payload: {
			claimCode,
			response: makeRegistrationResponse(auth, {
				challenge,
				origin: WALLET_ORIGIN,
				rpId: TENANT_A.rpId,
				flags,
			}),
		},
	});
};

const read = (id: string, key = TENANT_A.adminKey) =>
	ctx.app.inject({
		method: "GET",
		url: `/v1/admin/wallet-imports/${id}`,
		headers: adminHeaders(key),
	});

const complete = (id: string, key = TENANT_A.adminKey) =>
	ctx.app.inject({
		method: "POST",
		url: `/v1/admin/wallet-imports/${id}/complete`,
		headers: adminHeaders(key),
		payload: {},
	});

const keyHex = (auth: TestAuthenticator) => ({
	x: `0x${auth.publicKeyX.toString("hex")}`,
	y: `0x${auth.publicKeyY.toString("hex")}`,
});

/** Signs in with a passkey through the ordinary ceremony and returns /v1/me. */
const signIn = async (auth: TestAuthenticator, externalUserId: string) => {
	const options = await ctx.app.inject({
		method: "POST",
		url: "/v1/webauthn/options",
		headers: { origin: WALLET_ORIGIN },
		payload: { externalUserId, kind: "authentication" },
	});
	expect(options.statusCode).toBe(200);
	const { challenge } = options.json() as { challenge: string };
	const verified = await ctx.app.inject({
		method: "POST",
		url: "/v1/webauthn/authentication/verify",
		headers: { origin: WALLET_ORIGIN },
		payload: {
			response: makeAuthenticationResponse(auth, {
				challenge,
				origin: WALLET_ORIGIN,
				rpId: TENANT_A.rpId,
			}),
		},
	});
	expect(verified.statusCode).toBe(200);
	const { session } = verified.json() as { session: { token: string } };
	const me = await ctx.app.inject({
		method: "GET",
		url: "/v1/me",
		headers: {
			origin: WALLET_ORIGIN,
			authorization: `Bearer ${session.token}`,
		},
	});
	expect(me.statusCode).toBe(200);
	return me.json() as { walletAddress: string; externalUserId: string };
};

/** A full import up to a filled slot: legacy account, slot, passkey deposited. */
const filledImport = async () => {
	const address = legacyAccount();
	const externalUserId = `client-user-${address.slice(2, 8)}`;
	const slot = await opened(address, externalUserId);
	const auth = createAuthenticator();
	const res = await fill(slot.claimCode, auth);
	expect(res.statusCode).toBe(200);
	return { address, externalUserId, slot, auth, key: keyHex(auth) };
};

const auditOf = async (slotId: string) =>
	ctx.db
		.select()
		.from(walletManagementLog)
		.where(sql`${walletManagementLog.detail}->>'walletImportId' = ${slotId}`)
		.orderBy(walletManagementLog.createdAt);

describe("fingerprint", () => {
	it("is the wallet-core ownerFingerprint of abi.encode(x, y)", () => {
		// Computed with packages/wallet-core/src/management/fingerprint.ts for the same key.
		expect(
			passkeyFingerprint(`0x${"11".repeat(32)}`, `0x${"22".repeat(32)}`),
		).toBe("7T9E-1PW8-TTQY-N7PW");
	});
});

describe("configuration", () => {
	const env = {
		NODE_ENV: "test",
		GIANO_DEPLOYMENT_CLASS: "development",
		GIANO_ENVIRONMENT: "test",
		DATABASE_URL: "postgres://unused",
		CHAIN_ID: "31337",
		RPC_URL: "http://127.0.0.1:1",
		BUNDLER_URL: "http://bundler.test",
		ENTRYPOINT_ADDRESS: MOCK_ENTRY_POINT_V09,
		FACTORY_ADDRESS: "0x2222222222222222222222222222222222222222",
	} as NodeJS.ProcessEnv;

	it("defaults to a 10-minute open slot and a 24-hour completion window", () => {
		const config = loadConfig(env);
		expect(config.WALLET_IMPORT_TTL_SECONDS).toBe(600);
		expect(config.WALLET_IMPORT_COMPLETE_WINDOW_SECONDS).toBe(86400);
	});

	it("refuses an open slot longer than 30 minutes or a window longer than 7 days", () => {
		expect(() =>
			loadConfig({ ...env, WALLET_IMPORT_TTL_SECONDS: "1801" }),
		).toThrow(/WALLET_IMPORT_TTL_SECONDS/);
		expect(() =>
			loadConfig({ ...env, WALLET_IMPORT_COMPLETE_WINDOW_SECONDS: "604801" }),
		).toThrow(/WALLET_IMPORT_COMPLETE_WINDOW_SECONDS/);
	});
});

describe("opening an import", () => {
	it("the tenant's backend opens a slot for a deployed Giano proxy", async () => {
		const address = legacyAccount();
		const res = await openImport({ walletAddress: address });
		expect(res.statusCode).toBe(201);
		const body = res.json() as Opened & { chainId: number };
		expect(body.claimCode).toMatch(/^[0-9A-Z]{8}$/);
		expect(body.chainId).toBe(CHAIN_ID);
		expect(body.walletAddress.toLowerCase()).toBe(address);
		expect(new Date(body.expiresAt).getTime() - Date.now()).toBeGreaterThan(
			590_000,
		);
	});

	it("refuses a request without an admin key", async () => {
		const address = legacyAccount();
		for (const headers of [{}, adminHeaders("no-such-key-anywhere")]) {
			const res = await ctx.app.inject({
				method: "POST",
				url: "/v1/admin/wallet-imports",
				headers,
				payload: {
					externalUserId: "u",
					walletAddress: address,
					chainId: CHAIN_ID,
					returnOrigin: RETURN_ORIGIN,
				},
			});
			expect(res.statusCode).toBe(401);
		}
		const [{ count }] = await ctx.db
			.select({ count: sql<number>`count(*)::int` })
			.from(walletImports)
			.where(sql`lower(${walletImports.walletAddress}) = ${address}`);
		expect(count).toBe(0);
	});

	it("refuses an address with no code", async () => {
		const res = await openImport({ walletAddress: freshAddress() });
		expect(res.statusCode).toBe(409);
		expect(res.json().error).toBe("import-not-deployed");
	});

	it("refuses a contract that is not a Giano proxy", async () => {
		const address = freshAddress();
		ctx.chainState.contracts.add(address);
		const res = await openImport({ walletAddress: address });
		expect(res.statusCode).toBe(409);
		expect(res.json().error).toBe("import-not-giano-proxy");
	});

	it("refuses a chain it does not serve, and a return origin the tenant does not allow", async () => {
		const address = legacyAccount();
		const chain = await openImport({ walletAddress: address, chainId: 999 });
		expect(chain.statusCode).toBe(422);
		expect(chain.json().error).toBe("unknown-chain");
		const origin = await openImport({
			walletAddress: address,
			returnOrigin: "http://evil.localhost",
		});
		expect(origin.statusCode).toBe(422);
		expect(origin.json().error).toBe("return-origin-not-allowed");
	});

	it("refuses an address a credential of the tenant is already bound to, and a user who has a passkey", async () => {
		const { address, externalUserId, slot, key } = await filledImport();
		runB2(address, key);
		expect((await complete(slot.id)).statusCode).toBe(200);

		const again = await openImport({ walletAddress: address });
		expect(again.statusCode).toBe(409);
		expect(again.json().error).toBe("import-already-bound");

		const user = await openImport({
			walletAddress: legacyAccount(),
			externalUserId,
		});
		expect(user.statusCode).toBe(409);
		expect(user.json().error).toBe("import-user-has-credential");
	});

	it("answers 503 when the chain cannot be read", async () => {
		const address = legacyAccount();
		ctx.chainState.unreachable = true;
		const res = await openImport({ walletAddress: address });
		expect(res.statusCode).toBe(503);
		expect(res.json().error).toBe("chain-unavailable");
	});
});

describe("claiming and filling", () => {
	it("a claim returns a challenge, the account and the return origin, and no session", async () => {
		const address = legacyAccount();
		const slot = await opened(address, "claim-user");
		const res = await claim(slot.claimCode);
		expect(res.statusCode).toBe(200);
		const body = res.json() as Record<string, unknown>;
		expect(body).toMatchObject({
			rpId: TENANT_A.rpId,
			externalUserId: "claim-user",
			chainId: CHAIN_ID,
			returnOrigin: RETURN_ORIGIN,
		});
		expect(String(body.walletAddress).toLowerCase()).toBe(address);
		expect(typeof body.challenge).toBe("string");
		expect(body).not.toHaveProperty("session");
	});

	it("an unknown code and another tenant's code look the same", async () => {
		const slot = await opened(legacyAccount());
		const unknown = await claim("ZZZZZZZZ");
		const foreign = await claim(slot.claimCode, TENANT_B.walletOrigin);
		expect(unknown.statusCode).toBe(404);
		expect(foreign.statusCode).toBe(404);
		expect(foreign.json()).toEqual(unknown.json());
	});

	it("ordinary registration refuses an import challenge", async () => {
		const slot = await opened(legacyAccount(), "registration-user");
		const { challenge } = (await claim(slot.claimCode)).json() as {
			challenge: string;
		};
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: WALLET_ORIGIN },
			payload: {
				externalUserId: "registration-user",
				response: makeRegistrationResponse(createAuthenticator(), {
					challenge,
					origin: WALLET_ORIGIN,
					rpId: TENANT_A.rpId,
				}),
			},
		});
		expect(res.statusCode).toBe(400);
		expect(res.json().error).toBe("bad-challenge");
	});

	it("a passkey without user verification is refused and the slot stays open", async () => {
		const slot = await opened(legacyAccount());
		const res = await fill(slot.claimCode, createAuthenticator(), FLAG_UP);
		expect(res.statusCode).toBe(400);
		expect(res.json().error).toBe("verification-failed");
		expect((await read(slot.id)).json().status).toBe("open");
	});

	it("a fill deposits the key inertly, once", async () => {
		const slot = await opened(legacyAccount());
		const auth = createAuthenticator();
		const res = await fill(slot.claimCode, auth);
		expect(res.statusCode).toBe(200);
		const key = keyHex(auth);
		expect(res.json().publicKey).toEqual({
			...key,
			fingerprint: passkeyFingerprint(
				key.x as `0x${string}`,
				key.y as `0x${string}`,
			),
		});
		const rows = await ctx.db
			.select()
			.from(credentials)
			.where(
				eq(credentials.credentialId, auth.credentialId.toString("base64url")),
			);
		expect(rows).toEqual([]);

		const second = await claim(slot.claimCode);
		expect(second.statusCode).toBe(409);
		expect(second.json().error).toBe("import-already-filled");
		const status = (await read(slot.id)).json();
		expect(status.status).toBe("filled");
		expect(status.publicKey).toEqual(res.json().publicKey);
	});
});

describe("reading a slot", () => {
	it("returns the key and the same fingerprint the wallet origin showed", async () => {
		const { slot, key } = await filledImport();
		const res = await read(slot.id);
		expect(res.statusCode).toBe(200);
		expect(res.json()).toMatchObject({
			status: "filled",
			publicKey: {
				...key,
				fingerprint: passkeyFingerprint(
					key.x as `0x${string}`,
					key.y as `0x${string}`,
				),
			},
		});
		expect(res.json().completableUntil).not.toBeNull();
	});

	it("another tenant's key cannot read or complete it", async () => {
		const { slot } = await filledImport();
		expect((await read(slot.id, TENANT_B.adminKey)).statusCode).toBe(404);
		expect((await complete(slot.id, TENANT_B.adminKey)).statusCode).toBe(404);
	});
});

describe("completing an import", () => {
	it("binds the passkey to the imported address only after the upgrade, and the user signs in to that address", async () => {
		const { address, externalUserId, slot, auth, key } = await filledImport();

		const early = await complete(slot.id);
		expect(early.statusCode).toBe(409);
		expect(early.json().error).toBe("import-not-upgraded");
		expect((await read(slot.id)).json().status).toBe("filled");

		runB2(address, null);
		const notOwner = await complete(slot.id);
		expect(notOwner.statusCode).toBe(409);
		expect(notOwner.json().error).toBe("import-key-not-owner");

		runB2(address, key, false);
		const done = await complete(slot.id);
		expect(done.statusCode).toBe(200);
		expect(done.json().walletAddress.toLowerCase()).toBe(address);

		const [credential] = await ctx.db
			.select()
			.from(credentials)
			.where(eq(credentials.credentialId, done.json().credentialId));
		expect(credential.walletAddress.toLowerCase()).toBe(address);
		expect(credential.rpId).toBe(TENANT_A.rpId);
		expect((await read(slot.id)).json().status).toBe("consumed");

		const me = await signIn(auth, externalUserId);
		expect(me.walletAddress.toLowerCase()).toBe(address);
		expect(me.externalUserId).toBe(externalUserId);
	});

	it("a retried completion answers with the same credential", async () => {
		const { address, slot, key } = await filledImport();
		runB2(address, key);
		const first = await complete(slot.id);
		const second = await complete(slot.id);
		expect(second.statusCode).toBe(200);
		expect(second.json()).toEqual(first.json());
		const rows = await ctx.db
			.select()
			.from(credentials)
			.where(eq(credentials.credentialId, first.json().credentialId));
		expect(rows).toHaveLength(1);
	});

	it("refuses an open slot", async () => {
		const slot = await opened(legacyAccount());
		const res = await complete(slot.id);
		expect(res.statusCode).toBe(409);
		expect(res.json().error).toBe("import-not-filled");
	});

	it("answers 503 and binds nothing when the chain cannot be read", async () => {
		const { address, slot, key } = await filledImport();
		runB2(address, key);
		ctx.chainState.unreachable = true;
		const res = await complete(slot.id);
		expect(res.statusCode).toBe(503);
		ctx.chainState.unreachable = false;
		expect((await read(slot.id)).json().status).toBe("filled");
	});

	it("refuses when the address was bound to someone else in the meantime", async () => {
		const address = legacyAccount();
		const first = await opened(address, "first-user");
		const second = await opened(address, "second-user");
		const firstAuth = createAuthenticator();
		const secondAuth = createAuthenticator();
		expect((await fill(first.claimCode, firstAuth)).statusCode).toBe(200);
		expect((await fill(second.claimCode, secondAuth)).statusCode).toBe(200);
		runB2(address, keyHex(firstAuth));
		runB2(address, keyHex(secondAuth), false);
		expect((await complete(first.id)).statusCode).toBe(200);
		const res = await complete(second.id);
		expect(res.statusCode).toBe(409);
		expect(res.json().error).toBe("import-already-bound");
	});

	it("every transition is audited, refusals with their reason", async () => {
		const { address, slot, key } = await filledImport();
		await complete(slot.id);
		runB2(address, key);
		await complete(slot.id);
		const entries = await auditOf(slot.id);
		expect(entries.map((e) => [e.action, e.outcome])).toEqual([
			["import-opened", "ok"],
			["import-filled", "ok"],
			["import-refused", "refused"],
			["import-completed", "ok"],
			["owner-added", "ok"],
		]);
		expect(entries[2].detail).toMatchObject({ reason: "import-not-upgraded" });
		expect(entries[3].detail).toMatchObject({ chainId: CHAIN_ID });
	});

	it("the completion entry stands on its own, without the wallet_imports row", async () => {
		const { address, externalUserId, slot, key } = await filledImport();
		runB2(address, key);
		const done = await complete(slot.id);
		expect(done.statusCode).toBe(200);
		const completed = (await auditOf(slot.id)).find(
			(e) => e.action === "import-completed",
		);
		if (!completed) throw new Error("no import-completed entry");
		expect(completed.walletAddress.toLowerCase()).toBe(address.toLowerCase());
		expect(completed.userId).not.toBeNull();
		const detail = completed.detail as Record<string, unknown>;
		expect(detail).toMatchObject({
			externalUserId,
			chainId: CHAIN_ID,
			credentialId: done.json().credentialId,
			fingerprint: passkeyFingerprint(
				key.x as `0x${string}`,
				key.y as `0x${string}`,
			),
		});
		expect(BigInt(String(detail.publicKeyX))).toBe(BigInt(key.x));
		expect(BigInt(String(detail.publicKeyY))).toBe(BigInt(key.y));
	});
});

describe("where the imported passkey is stored (PS-1)", () => {
	const GOOGLE = "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4";
	const IPHONE_SAFARI =
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1";

	it("is read at fill and copied to the credential at completion", async () => {
		const address = legacyAccount();
		const slot = await opened(address);
		const auth = createAuthenticator();
		const { challenge } = (await claim(slot.claimCode)).json() as {
			challenge: string;
		};
		const filled = await ctx.app.inject({
			method: "POST",
			url: "/v1/wallet-imports/claim/fill",
			headers: { origin: WALLET_ORIGIN, "user-agent": IPHONE_SAFARI },
			payload: {
				claimCode: slot.claimCode,
				response: makeRegistrationResponse(auth, {
					challenge,
					origin: WALLET_ORIGIN,
					rpId: TENANT_A.rpId,
					flags: FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS,
					aaguid: GOOGLE,
				}),
			},
		});
		expect(filled.statusCode).toBe(200);
		runB2(address, keyHex(auth));
		const done = await complete(slot.id);
		expect(done.statusCode).toBe(200);
		const [credential] = await ctx.db
			.select()
			.from(credentials)
			.where(eq(credentials.credentialId, done.json().credentialId));
		expect(credential).toMatchObject({
			aaguid: GOOGLE,
			deviceType: "multiDevice",
			backedUp: true,
			addedDevice: "iPhone",
			addedBrowser: "Safari",
		});
	});
});

describe("registration while an import is in progress", () => {
	const options = (externalUserId: string) =>
		ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: { origin: WALLET_ORIGIN },
			payload: { externalUserId, kind: "auto" },
		});

	const verifyRegistration = (
		externalUserId: string,
		challenge: string,
		auth = createAuthenticator(),
	) =>
		ctx.app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: WALLET_ORIGIN },
			payload: {
				externalUserId,
				response: makeRegistrationResponse(auth, {
					challenge,
					origin: WALLET_ORIGIN,
					rpId: TENANT_A.rpId,
				}),
			},
		});

	it("refuses registration options for a user with an open or filled import", async () => {
		const openSlot = await opened(legacyAccount(), "moving-open");
		const refused = await options("moving-open");
		expect(refused.statusCode).toBe(409);
		expect(refused.json().error).toBe("import-in-progress");

		const { externalUserId } = await filledImport();
		const filled = await options(externalUserId);
		expect(filled.statusCode).toBe(409);
		expect(filled.json().error).toBe("import-in-progress");
		expect((await read(openSlot.id)).json().status).toBe("open");
	});

	it("refuses a registration whose options came before the import, so the import still completes", async () => {
		const address = legacyAccount();
		const externalUserId = `moving-late-${address.slice(2, 8)}`;
		const early = await options(externalUserId);
		expect(early.statusCode).toBe(200);
		expect(early.json().kind).toBe("registration");

		const slot = await opened(address, externalUserId);
		const auth = createAuthenticator();
		expect((await fill(slot.claimCode, auth)).statusCode).toBe(200);
		const refused = await verifyRegistration(
			externalUserId,
			early.json().challenge,
		);
		expect(refused.statusCode).toBe(409);
		expect(refused.json().error).toBe("import-in-progress");

		runB2(address, keyHex(auth));
		expect((await complete(slot.id)).statusCode).toBe(200);
	});

	it("registers again once the import has expired unfilled", async () => {
		const slot = await opened(legacyAccount(), "moved-away");
		await ctx.db
			.update(walletImports)
			.set({ expiresAt: new Date(Date.now() - 1000) })
			.where(eq(walletImports.id, slot.id));
		const res = await options("moved-away");
		expect(res.statusCode).toBe(200);
		expect(res.json().kind).toBe("registration");
		expect(
			(await verifyRegistration("moved-away", res.json().challenge)).statusCode,
		).toBe(200);
	});
});

describe("expiry", () => {
	it("an open slot past its expiry is refused with 410", async () => {
		const slot = await opened(legacyAccount());
		await ctx.db
			.update(walletImports)
			.set({ expiresAt: new Date(Date.now() - 1000) })
			.where(eq(walletImports.id, slot.id));
		const res = await claim(slot.claimCode);
		expect(res.statusCode).toBe(410);
		expect(res.json().error).toBe("import-expired");
	});

	it("a filled slot completes within its window, even hours after the fill", async () => {
		const { address, slot, key } = await filledImport();
		await ctx.db
			.update(walletImports)
			.set({
				filledAt: new Date(Date.now() - 2 * 3600_000),
				expiresAt: new Date(Date.now() - 2 * 3600_000),
			})
			.where(eq(walletImports.id, slot.id));
		runB2(address, key);
		expect((await complete(slot.id)).statusCode).toBe(200);
	});

	it("a filled slot past its window stops claim and fill, but still completes once the chain shows the key as owner", async () => {
		const { address, externalUserId, slot, auth, key } = await filledImport();
		await ctx.db
			.update(walletImports)
			.set({ completableUntil: new Date(Date.now() - 1000) })
			.where(eq(walletImports.id, slot.id));
		expect((await read(slot.id)).json().status).toBe("expired");
		const reclaimed = await claim(slot.claimCode);
		expect(reclaimed.statusCode).toBe(410);
		expect(reclaimed.json().error).toBe("import-expired");

		// The chain check still decides, as within the window.
		const early = await complete(slot.id);
		expect(early.statusCode).toBe(409);
		expect(early.json().error).toBe("import-not-upgraded");

		runB2(address, key);
		const done = await complete(slot.id);
		expect(done.statusCode).toBe(200);
		expect(done.json().walletAddress.toLowerCase()).toBe(address);
		expect((await read(slot.id)).json().status).toBe("consumed");
		const completed = (await auditOf(slot.id)).find(
			(e) => e.action === "import-completed",
		);
		expect(completed?.detail).toMatchObject({ afterCompletionWindow: true });
		const me = await signIn(auth, externalUserId);
		expect(me.walletAddress.toLowerCase()).toBe(address);
	});

	it("a slot that expired before a passkey was deposited cannot be completed", async () => {
		const address = legacyAccount();
		const slot = await opened(address);
		await ctx.db
			.update(walletImports)
			.set({ expiresAt: new Date(Date.now() - 1000) })
			.where(eq(walletImports.id, slot.id));
		runB2(address, null);
		const res = await complete(slot.id);
		expect(res.statusCode).toBe(410);
		expect(res.json().error).toBe("import-expired");
	});

	it("housekeeping expires a filled slot past its window, which keeps its key and still completes", async () => {
		const { address, slot, key } = await filledImport();
		await ctx.db
			.update(walletImports)
			.set({ completableUntil: new Date(Date.now() - 1000) })
			.where(eq(walletImports.id, slot.id));
		expect(await expireWalletImports(ctx.db)).toBeGreaterThanOrEqual(1);
		const [row] = await ctx.db
			.select()
			.from(walletImports)
			.where(eq(walletImports.id, slot.id));
		expect(row.status).toBe("expired");
		expect(row.credentialId).not.toBeNull();
		runB2(address, key);
		expect((await complete(slot.id)).statusCode).toBe(200);
	});

	it("housekeeping expires and audits slots nobody touches again", async () => {
		const slot = await opened(legacyAccount());
		await ctx.db
			.update(walletImports)
			.set({ expiresAt: new Date(Date.now() - 1000) })
			.where(eq(walletImports.id, slot.id));
		expect(await expireWalletImports(ctx.db)).toBeGreaterThanOrEqual(1);
		const [row] = await ctx.db
			.select()
			.from(walletImports)
			.where(and(eq(walletImports.id, slot.id)));
		expect(row.status).toBe("expired");
		expect((await auditOf(slot.id)).map((e) => e.action)).toContain(
			"import-expired",
		);
	});
});
