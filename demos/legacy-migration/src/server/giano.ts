import type { Address, Hex } from "viem";
import { settings } from "./config";
import { HttpError } from "./store";

/**
 * Next Gen Giano as a tenant's backend uses it: wallet-api's tenant admin API, authenticated with
 * the tenant's admin key. The key never leaves this process.
 */
async function admin<T>(
	path: string,
	init: { method?: string; body?: unknown } = {},
): Promise<T> {
	const response = await fetch(`${settings.walletApiUrl}${path}`, {
		method: init.method ?? "GET",
		headers: {
			authorization: `Bearer ${settings.tenantAdminKey}`,
			...(init.body === undefined
				? {}
				: { "content-type": "application/json" }),
		},
		body: init.body === undefined ? undefined : JSON.stringify(init.body),
	});
	const text = await response.text();
	const body = text ? JSON.parse(text) : {};
	if (!response.ok)
		throw new HttpError(
			response.status,
			`Giano ${init.method ?? "GET"} ${path}: ${body.error ?? response.status} — ${body.message ?? text}`,
		);
	return body as T;
}

export type GianoImport = {
	id: string;
	status: "open" | "filled" | "consumed" | "expired";
	walletAddress: Address;
	chainId: number;
	publicKey: { x: Hex; y: Hex; fingerprint: string } | null;
};

export const giano = {
	openImport: (params: { externalUserId: string; walletAddress: Address }) =>
		admin<{ id: string; claimCode: string; expiresAt: string }>(
			"/v1/admin/wallet-imports",
			{
				method: "POST",
				body: {
					...params,
					chainId: settings.chainId,
					returnOrigin: settings.appOrigin,
				},
			},
		),

	readImport: (id: string) =>
		admin<GianoImport>(`/v1/admin/wallet-imports/${id}`),

	completeImport: (id: string) =>
		admin<{ ok: true; credentialId: string; walletAddress: Address }>(
			`/v1/admin/wallet-imports/${id}/complete`,
			{ method: "POST", body: { credentialName: "Escrow Market move" } },
		),

	/**
	 * Adds a contract to the tenant's sponsorship allowlist on this chain, so its users' Next Gen
	 * operations on it are sponsored. Each escrow is its own contract, so each one is added.
	 */
	async allowContract(contract: Address) {
		const { config } = await admin<{
			config: { allowlist?: { contract: string }[] } | null;
		}>(`/v1/admin/sponsorship?chainId=${settings.chainId}`);
		const allowlist = config?.allowlist ?? [];
		if (
			allowlist.some((e) => e.contract.toLowerCase() === contract.toLowerCase())
		)
			return false;
		await admin(`/v1/admin/sponsorship?chainId=${settings.chainId}`, {
			method: "PATCH",
			body: { allowlist: [...allowlist, { contract, functions: "all" }] },
		});
		return true;
	},
};
