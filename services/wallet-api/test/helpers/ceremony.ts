import { sql } from "drizzle-orm";
import { expect } from "vitest";
import { TENANT_A, type TestContext } from "../setup.js";
import {
	createAuthenticator,
	makeRegistrationResponse,
	type TestAuthenticator,
} from "../webauthn-fixtures.js";

/** A tenant as the test stack names it (TENANT_A, TENANT_B). */
export type TestTenant = typeof TENANT_A;

/** What POST /v1/webauthn/registration/verify answers. */
export type RegisteredUser = {
	verified: boolean;
	walletAddress: string;
	credentialId: string;
	session: { token: string };
};

/**
 * The passkey ceremonies every API test starts with, against the stack `getCtx` returns (read on
 * each call, so a file can build this before its `beforeAll` starts the stack).
 *
 * Ceremony calls carry the tenant's Origin header: that is what resolves the tenant.
 */
export function ceremonyHelpers(getCtx: () => Pick<TestContext, "app" | "db">) {
	/** Asks for a ceremony challenge. The answer must be a 200. */
	const getOptions = async (
		externalUserId: string,
		kind?: string,
		tenant: TestTenant = TENANT_A,
		adminKey?: string,
	) => {
		const res = await getCtx().app.inject({
			method: "POST",
			url: "/v1/webauthn/options",
			headers: {
				origin: tenant.walletOrigin,
				...(adminKey ? { authorization: `Bearer ${adminKey}` } : {}),
			},
			payload: { externalUserId, ...(kind ? { kind } : {}) },
		});
		expect(res.statusCode, res.body).toBe(200);
		return res.json() as {
			kind: string;
			challenge: string;
			credentialIds: string[];
			userExists: boolean;
		};
	};

	/** Registers a passkey for a user through the real ceremony. The answer must be a 200. */
	const register = async (
		externalUserId: string,
		auth: TestAuthenticator = createAuthenticator(),
		tenant: TestTenant = TENANT_A,
		adminKey?: string,
		extra: {
			credentialName?: string;
			/** Authenticator flags and AAGUID of the attestation (where the passkey is stored). */
			storage?: { flags?: number; aaguid?: string };
		} = {},
	): Promise<RegisteredUser> => {
		const options = await getOptions(
			externalUserId,
			"registration",
			tenant,
			adminKey,
		);
		const res = await getCtx().app.inject({
			method: "POST",
			url: "/v1/webauthn/registration/verify",
			headers: { origin: tenant.walletOrigin },
			payload: {
				externalUserId,
				...(extra.credentialName
					? { credentialName: extra.credentialName }
					: {}),
				response: makeRegistrationResponse(auth, {
					challenge: options.challenge,
					origin: tenant.walletOrigin,
					rpId: tenant.rpId,
					...extra.storage,
				}),
			},
		});
		expect(res.statusCode, res.body).toBe(200);
		return res.json() as RegisteredUser;
	};

	/** Marks every passkey of a tenant user as removed, as the registry does once the chain confirms it. */
	const removeCredentials = async (
		externalUserId: string,
		tenant: TestTenant = TENANT_A,
	) => {
		await getCtx().db.execute(sql`
		UPDATE credentials SET removed_at = now()
		 WHERE user_id = (SELECT u.id FROM users u JOIN tenants t ON t.id = u.tenant_id
		                   WHERE t.slug = ${tenant.slug} AND u.external_id = ${externalUserId})`);
	};

	return { getOptions, register, removeCredentials };
}
