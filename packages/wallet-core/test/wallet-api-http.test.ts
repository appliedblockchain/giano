import { describe, expect, it, vi } from "vitest";
import {
	createWalletManagementApi,
	GianoError,
	SessionEndedError,
	SponsorshipRefusedError,
	WalletApiError,
	WalletManagementApiError,
} from "../src";
import {
	createWalletApiHttp,
	endSessionIfRefused,
	type WalletApiFailure,
} from "../src/wallet-api/http";

function json(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "content-type": "application/json" },
	});
}

class ClientError extends Error {
	constructor(readonly failure: WalletApiFailure) {
		super(failure.kind);
	}
}

function setup(
	fetchImpl: typeof fetch,
	initialToken: string | null = "token-1",
) {
	const state = { token: initialToken };
	const onUnauthorized = vi.fn((_token: string) => {
		state.token = null;
	});
	const http = createWalletApiHttp({
		baseUrl: "https://wallet.test/api/",
		fetch: fetchImpl,
		session: { getSessionToken: () => state.token, onUnauthorized },
		toError: (failure) => new ClientError(failure),
	});
	return { http, state, onUnauthorized };
}

const failureOf = async (promise: Promise<unknown>) => {
	const error = await promise.catch((caught: unknown) => caught);
	expect(error).toBeInstanceOf(ClientError);
	return (error as ClientError).failure;
};

describe("endSessionIfRefused", () => {
	it("ends the session and throws when the refused token is still the current one", () => {
		const onUnauthorized = vi.fn();
		expect(() =>
			endSessionIfRefused("a", { getSessionToken: () => "a", onUnauthorized }),
		).toThrow(SessionEndedError);
		expect(onUnauthorized).toHaveBeenCalledExactlyOnceWith("a");
	});

	it("returns, and ends nothing, when a sign-in has replaced the token", () => {
		const onUnauthorized = vi.fn();
		expect(() =>
			endSessionIfRefused("a", { getSessionToken: () => "b", onUnauthorized }),
		).not.toThrow();
		expect(onUnauthorized).not.toHaveBeenCalled();
	});

	it("throws without a way to end the session too", () => {
		expect(() =>
			endSessionIfRefused("a", { getSessionToken: () => "a" }),
		).toThrow(SessionEndedError);
	});
});

describe("createWalletApiHttp.request", () => {
	it("sends no token and no content-type for a bodyless request without auth", async () => {
		const fetchImpl = vi.fn(async () => json({ ok: true }));
		const { http } = setup(fetchImpl as never);
		expect(await http.request("/v1/open", { method: "POST" })).toEqual({
			ok: true,
		});
		expect(fetchImpl).toHaveBeenCalledWith("https://wallet.test/api/v1/open", {
			method: "POST",
			headers: {},
		});
	});

	it("declares JSON when there is a body, and carries the session with auth", async () => {
		const fetchImpl = vi.fn(async () => json({ ok: true }));
		const { http } = setup(fetchImpl as never);
		await http.request("/v1/me", {
			method: "POST",
			body: "{}",
			auth: true,
			headers: { "x-extra": "1" },
		});
		const [, init] = fetchImpl.mock.calls[0] as unknown as [
			string,
			RequestInit,
		];
		expect(init.headers).toEqual({
			"content-type": "application/json",
			"x-extra": "1",
			authorization: "Bearer token-1",
		});
	});

	it("fails with no-session, sending nothing, when auth is needed and nobody is signed in", async () => {
		const fetchImpl = vi.fn(async () => json({}));
		const { http } = setup(fetchImpl as never, null);
		expect(await failureOf(http.request("/v1/me", { auth: true }))).toEqual({
			kind: "no-session",
			path: "/v1/me",
			status: 401,
		});
		expect(fetchImpl).not.toHaveBeenCalled();
	});

	it("ends the session on a 401 for the current token", async () => {
		const { http, onUnauthorized, state } = setup(
			vi.fn(async () => json({ error: "unauthorized" }, 401)) as never,
		);
		await expect(http.request("/v1/me", { auth: true })).rejects.toThrow(
			SessionEndedError,
		);
		expect(onUnauthorized).toHaveBeenCalledExactlyOnceWith("token-1");
		expect(state.token).toBeNull();
	});

	it("reports session-replaced, and ends nothing, on a 401 for a token replaced in flight", async () => {
		const state = { token: "token-1" as string | null };
		const onUnauthorized = vi.fn();
		const http = createWalletApiHttp({
			baseUrl: "/api",
			fetch: (async () => {
				state.token = "token-2";
				return json({}, 401);
			}) as never,
			session: { getSessionToken: () => state.token, onUnauthorized },
			toError: (failure) => new ClientError(failure),
		});
		expect(await failureOf(http.request("/v1/me", { auth: true }))).toEqual({
			kind: "session-replaced",
			path: "/v1/me",
			status: 401,
		});
		expect(onUnauthorized).not.toHaveBeenCalled();
		expect(state.token).toBe("token-2");
	});

	it("treats a 401 without auth as any other failed answer", async () => {
		const { http, onUnauthorized } = setup(
			vi.fn(async () =>
				json({ error: "bad-grant", message: "no grant" }, 401),
			) as never,
		);
		expect(await failureOf(http.request("/v1/webauthn/options"))).toEqual({
			kind: "http",
			path: "/v1/webauthn/options",
			status: 401,
			error: "bad-grant",
			message: "no grant",
		});
		expect(onUnauthorized).not.toHaveBeenCalled();
	});

	it("reads error and message from a JSON error body, and neither from any other body", async () => {
		const withBody = setup(
			vi.fn(async () =>
				json({ error: "pending-expired", message: "too late" }, 410),
			) as never,
		);
		expect(await failureOf(withBody.http.request("/v1/x"))).toMatchObject({
			kind: "http",
			status: 410,
			error: "pending-expired",
			message: "too late",
		});
		for (const response of [
			new Response("<html>bad gateway</html>", { status: 502 }),
			new Response("null", { status: 502 }),
		]) {
			const plain = setup(vi.fn(async () => response) as never);
			expect(await failureOf(plain.http.request("/v1/x"))).toEqual({
				kind: "http",
				path: "/v1/x",
				status: 502,
				error: undefined,
				message: undefined,
			});
		}
	});

	it("rejects with what fetch threw when there was no answer", async () => {
		const failure = new TypeError("Failed to fetch");
		const { http } = setup(
			vi.fn(async () => {
				throw failure;
			}) as never,
		);
		await expect(http.request("/v1/x")).rejects.toBe(failure);
	});
});

describe("createWalletApiHttp.sendWithToken", () => {
	it("returns the answer as it is and never ends the session, even on a 401", async () => {
		const fetchImpl = vi.fn(async () => json({}, 401));
		const { http, onUnauthorized, state } = setup(fetchImpl as never);
		const response = await http.sendWithToken("/v1/me", "token-1");
		expect(response.status).toBe(401);
		expect(onUnauthorized).not.toHaveBeenCalled();
		expect(state.token).toBe("token-1");
		expect(fetchImpl).toHaveBeenCalledWith("https://wallet.test/api/v1/me", {
			headers: { authorization: "Bearer token-1" },
		});
	});

	it("carries the given token, which need not be the current one", async () => {
		const fetchImpl = vi.fn(async () => json({ ok: true }));
		const { http } = setup(fetchImpl as never);
		await http.sendWithToken("/v1/sessions/logout", "old-token", {
			method: "POST",
			keepalive: true,
		});
		expect(fetchImpl).toHaveBeenCalledWith(
			"https://wallet.test/api/v1/sessions/logout",
			{
				method: "POST",
				keepalive: true,
				headers: { authorization: "Bearer old-token" },
			},
		);
	});
});

describe("WalletApiError (SDK-3)", () => {
	it("carries a code, and the status when there was a response", () => {
		const answered = new WalletApiError("refused", {
			code: "pending-expired",
			status: 410,
		});
		expect(answered).toBeInstanceOf(GianoError);
		expect(answered).toMatchObject({
			name: "WalletApiError",
			message: "refused",
			code: "pending-expired",
			status: 410,
		});
		const unsent = new WalletApiError("no answer", { code: "no-session" });
		expect(unsent.status).toBeUndefined();
	});

	it("is the base of the management API's error and of a sponsorship refusal", () => {
		const management = new WalletManagementApiError("gone", "expired", 410);
		expect(management).toBeInstanceOf(WalletApiError);
		expect(management).toMatchObject({
			name: "WalletManagementApiError",
			code: "gone",
			message: "expired",
			status: 410,
		});
		const refusal = new SponsorshipRefusedError("no", {
			reason: "cost-exceeds-cap",
			code: -32006,
		});
		expect(refusal).toBeInstanceOf(WalletApiError);
		expect(refusal).toMatchObject({
			name: "SponsorshipRefusedError",
			code: -32006,
			reason: "cost-exceeds-cap",
			retryable: false,
		});
	});

	it("a refused current session is still a SessionEndedError, not a WalletApiError", async () => {
		const api = createWalletManagementApi({
			apiUrl: "https://wallet.test/api",
			getSessionToken: () => "tok",
			fetch: (async () => json({ error: "unauthorized" }, 401)) as never,
		});
		const error = await api
			.listCredentials()
			.catch((caught: unknown) => caught);
		expect(error).toBeInstanceOf(SessionEndedError);
		expect(error).not.toBeInstanceOf(WalletApiError);
	});

	it("the management API reports a missing session with the code no-session", async () => {
		const api = createWalletManagementApi({
			apiUrl: "https://wallet.test/api",
			getSessionToken: () => null,
			fetch: (async () => json({})) as never,
		});
		const error = await api
			.listCredentials()
			.catch((caught: unknown) => caught);
		expect(error).toBeInstanceOf(WalletApiError);
		expect(error).toMatchObject({ code: "no-session", status: 401 });
	});
});
