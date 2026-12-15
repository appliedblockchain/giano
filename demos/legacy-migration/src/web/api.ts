import type { Hex } from "viem";
import type { AccountView, AppConfig, User } from "../shared/types";

async function call<T>(
	method: string,
	path: string,
	body?: unknown,
): Promise<T> {
	const response = await fetch(path, {
		method,
		headers: body === undefined ? {} : { "content-type": "application/json" },
		body: body === undefined ? undefined : JSON.stringify(body),
	});
	const json = (await response.json()) as T & { error?: string };
	if (!response.ok)
		throw new Error(json.error ?? `${path} failed (${response.status})`);
	return json;
}

/** The app's own backend (the client's backend, not Giano's). */
export const api = {
	config: () => call<AppConfig>("GET", "/api/config"),
	register: (body: {
		name: string;
		credentialId: string;
		x: Hex;
		y: Hex;
		createdWithUserVerification: boolean;
	}) => call<User>("POST", "/api/users", body),
	user: (userId: string) => call<User>("GET", `/api/users/${userId}`),
	lookup: (credentialId: string) =>
		call<User>("POST", "/api/users/lookup", { credentialId }),
	account: (userId: string) =>
		call<AccountView>("GET", `/api/users/${userId}/account`),
	openEscrow: (userId: string, amount: string) =>
		call<{ address: Hex; amount: string }>(
			"POST",
			`/api/users/${userId}/escrows`,
			{
				amount,
			},
		),
	startMove: (userId: string) =>
		call<{ id: string; claimCode: string; walletUrl: string }>(
			"POST",
			`/api/users/${userId}/migration`,
		),
	moveStatus: (userId: string) =>
		call<{
			status: string;
			publicKey: { x: Hex; y: Hex; fingerprint: string } | null;
		}>("GET", `/api/users/${userId}/migration`),
	completeMove: (userId: string) =>
		call<{ ok: true; credentialId: string; walletAddress: Hex }>(
			"POST",
			`/api/users/${userId}/migration/complete`,
		),
};
