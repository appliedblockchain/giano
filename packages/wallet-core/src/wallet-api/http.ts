import { SessionEndedError } from "../provider-injection/wallet-api/session-ended-error";

/**
 * The HTTP rules every client of wallet-api in this package follows, in one place: where the
 * session token goes, what a 401 means, and how an error answer is read. Internal to the package.
 *
 * Each client keeps its own error types: this module describes a failure and the client's
 * `toError` turns it into the error that client has always thrown.
 */

/** Who holds the session: the current token, and the way to end it when wallet-api refuses it. */
export type WalletApiSession = {
	/** The current session token, or null when signed out. */
	getSessionToken: () => string | null | undefined;
	/**
	 * Ends the session because wallet-api refused `token` (401). Called only when `token` is still
	 * the current one.
	 */
	onUnauthorized?: (token: string) => void;
};

/**
 * The one rule for a 401 answer to a request that carried `token` (G5).
 *
 * - The token is still the current one: wallet-api refused the session (idle, expired, capped out
 *   or revoked) and no retry brings it back. The session ends and {@link SessionEndedError} is
 *   thrown.
 * - A sign-in replaced the token while the request was in flight: the refusal says nothing about
 *   the new session, which carries on. The function returns, and the caller reports a request to
 *   send again, in its own error type.
 */
export function endSessionIfRefused(
	token: string,
	session: WalletApiSession,
): void {
	if (session.getSessionToken() !== token) return;
	session.onUnauthorized?.(token);
	throw new SessionEndedError();
}

/** Why a request to wallet-api failed, before a client turns it into its own error. */
export type WalletApiFailure =
	/** The request needs a session and there is none. Nothing was sent. */
	| { kind: "no-session"; path: string; status: 401 }
	/** A 401 for a token that a sign-in has since replaced. */
	| { kind: "session-replaced"; path: string; status: 401 }
	/**
	 * Any other answer that is not a success. `error` and `message` are the fields of the JSON
	 * body, undefined when the body has none or is not JSON.
	 */
	| {
			kind: "http";
			path: string;
			status: number;
			error: string | undefined;
			message: string | undefined;
	  };

export type WalletApiRequestInit = RequestInit & {
	/** Send the session token, and treat a 401 as the session's refusal. */
	auth?: boolean;
};

export type WalletApiHttp = {
	/**
	 * A JSON request to `path` under the base URL. Resolves with the parsed body of a successful
	 * answer. Throws {@link SessionEndedError} when wallet-api refused the current session, and
	 * the client's own error (`toError`) for every other failure. A request that never got an
	 * answer rejects with what `fetch` threw.
	 */
	request: <T>(path: string, init?: WalletApiRequestInit) => Promise<T>;
	/**
	 * Sends a request that carries `token` and returns the answer as it is. Nothing is read from
	 * it and a 401 does NOT end the session: what the answer means is the caller's decision. For
	 * the calls whose 401 is not a refusal of the session in use: the session read inside a
	 * sign-in, and the revoke of a session that is being dropped anyway.
	 */
	sendWithToken: (
		path: string,
		token: string,
		init?: RequestInit,
	) => Promise<Response>;
};

export function createWalletApiHttp({
	baseUrl,
	fetch: fetchImpl,
	session,
	toError,
}: {
	/** Base URL of wallet-api. A trailing slash is dropped. */
	baseUrl: string;
	fetch: typeof fetch;
	session: WalletApiSession;
	/** The error this client throws for a failure. */
	toError: (failure: WalletApiFailure) => Error;
}): WalletApiHttp {
	const base = baseUrl.replace(/\/$/, "");

	async function request<T>(
		path: string,
		init: WalletApiRequestInit = {},
	): Promise<T> {
		// Only declare JSON when there IS a body: Fastify refuses an empty body that claims to be
		// JSON (400), and several of these endpoints are bodyless POSTs.
		const headers: Record<string, string> = {
			...(init.body !== undefined
				? { "content-type": "application/json" }
				: {}),
			...(init.headers as Record<string, string> | undefined),
		};
		const token = init.auth ? session.getSessionToken() : undefined;
		if (init.auth) {
			if (!token) throw toError({ kind: "no-session", path, status: 401 });
			headers.authorization = `Bearer ${token}`;
		}
		const response = await fetchImpl(`${base}${path}`, { ...init, headers });
		if (response.status === 401 && token) {
			endSessionIfRefused(token, session);
			throw toError({ kind: "session-replaced", path, status: 401 });
		}
		if (!response.ok) {
			let body: { message?: string; error?: string } | null | undefined;
			try {
				body = (await response.json()) as typeof body;
			} catch {
				// non-JSON error body
			}
			throw toError({
				kind: "http",
				path,
				status: response.status,
				error: body?.error,
				message: body?.message,
			});
		}
		return (await response.json()) as T;
	}

	const sendWithToken: WalletApiHttp["sendWithToken"] = (path, token, init) =>
		fetchImpl(`${base}${path}`, {
			...init,
			headers: { authorization: `Bearer ${token}` },
		});

	return { request, sendWithToken };
}
