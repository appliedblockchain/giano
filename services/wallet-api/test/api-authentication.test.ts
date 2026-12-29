import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ceremonyHelpers } from "./helpers/ceremony.js";
import {
	startTestStack,
	stopTestStack,
	TEST_ORIGIN,
	TEST_RP_ID,
	type TestContext,
} from "./setup.js";
import {
	createAuthenticator,
	FLAG_UP,
	makeAuthenticationResponse,
} from "./webauthn-fixtures.js";

let ctx: TestContext;

beforeAll(async () => {
	ctx = await startTestStack();
}, 120_000);

afterAll(async () => {
	if (ctx) await stopTestStack(ctx);
});

const { getOptions, register } = ceremonyHelpers(() => ctx);

describe("authentication ceremony", () => {
	it("signs in with an existing passkey and issues a fresh session", async () => {
		const auth = createAuthenticator();
		const registered = await register("user-auth", auth);

		const options = await getOptions("user-auth");
		expect(options.kind).toBe("authentication");
		expect(options.credentialIds).toContain(
			auth.credentialId.toString("base64url"),
		);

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
		const options = await getOptions("user-auth-no-uv");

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
