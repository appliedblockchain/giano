import {
	ChainType,
	DEFAULT_RESIDENT_KEY_REQUIREMENT,
	DEFAULT_USER_VERIFICATION_REQUIREMENT,
	ownerFingerprint,
	parseP256PublicKey,
	publicKeyOwnerBytes,
} from "@appliedblockchain/giano-wallet-core";
import type { WalletConfig } from "@appliedblockchain/giano-wallet-kit";
import type { Hex } from "viem";
import { createWebAuthnCredential } from "viem/account-abstraction";

/**
 * The wallet origin's half of a wallet import: a tenant's page moves an existing account (such as
 * a first-generation Giano wallet upgraded in place) to Giano, and this page creates the passkey
 * that becomes an owner of that account.
 *
 * TEMPORARY. Wallet imports exist for one migration and are removed afterwards by deploying a
 * version of the Giano services without them (OpenSpec change `remove-wallet-import`). That is why
 * this lives in wallet-web, which is not published, and not in wallet-core or wallet-kit: removing it
 * changes no SDK's public API.
 *
 * The tenant's backend opened the import and gave the user a claim code. This page claims it,
 * creates the passkey with user verification, deposits it (inert), shows its fingerprint, and posts
 * the key to the page that opened it. The account's current owner then signs the owner addition and
 * the upgrade, and the tenant's backend completes the import. Nothing here signs in or grants
 * anything.
 */

/** What a claim tells the wallet origin about the import it is creating a passkey for. */
export type ClaimedWalletImport = {
	importId: string;
	rpId: string;
	challenge: string;
	externalUserId: string;
	walletAddress: Hex;
	chainId: number;
	/** The only origin the new key may be posted back to. */
	returnOrigin: string;
};

export type WalletImportApi = {
	claimWalletImport: (claimCode: string) => Promise<ClaimedWalletImport>;
	fillWalletImport: (
		claimCode: string,
		credential: Omit<PublicKeyCredential, "toJSON">,
	) => Promise<{
		ok: true;
		publicKey: { x: Hex; y: Hex; fingerprint: string };
	}>;
};

/** wallet-api refused an import request. `code` is the API's stable error code (`import-expired`, …). */
export class WalletImportApiError extends Error {
	constructor(
		readonly code: string,
		message: string,
		readonly status: number,
	) {
		super(message);
		this.name = "WalletImportApiError";
	}
}

/** wallet-api reported a different key for the deposited passkey than the one this device created. */
export class WalletImportKeyMismatchError extends Error {
	constructor() {
		super(
			"wallet-api reported a different key for the deposited passkey than the one this device created",
		);
		this.name = "WalletImportKeyMismatchError";
	}
}

/**
 * wallet-api's two wallet-origin import endpoints. Neither needs a session: the claim code only
 * routes the ceremony, and nothing they do grants anything.
 */
export function createWalletImportApi(options: {
	/** Base URL of the wallet-api (e.g. '/api' when proxied same-origin). */
	apiUrl: string;
	fetch?: typeof fetch;
}): WalletImportApi {
	const base = options.apiUrl.replace(/\/$/, "");
	const fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);

	async function post<T>(path: string, body: unknown): Promise<T> {
		const response = await fetchImpl(`${base}${path}`, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(body),
		});
		if (!response.ok) {
			let code = String(response.status);
			let message = `${path} failed with ${response.status}`;
			try {
				const parsed = (await response.json()) as {
					error?: string;
					message?: string;
				};
				code = parsed.error ?? code;
				message = parsed.message ?? message;
			} catch {
				// non-JSON error body
			}
			throw new WalletImportApiError(code, message, response.status);
		}
		return (await response.json()) as T;
	}

	return {
		claimWalletImport: (claimCode) =>
			post<ClaimedWalletImport>("/v1/wallet-imports/claim", { claimCode }),
		fillWalletImport: (claimCode, credential) =>
			post("/v1/wallet-imports/claim/fill", {
				claimCode,
				response: serializeRegistration(credential),
			}),
	};
}

export type DepositedWalletImport = {
	claimed: ClaimedWalletImport;
	/** The key as created on this device. wallet-api's copy must match it, or the deposit throws. */
	publicKey: { x: Hex; y: Hex };
	/** Computed from the key as created on this device: what the user compares with the tenant's page. */
	fingerprint: string;
};

/**
 * Claims the import, creates the passkey (user verification required, discoverable) and deposits
 * it. `onClaimed` runs before the passkey prompt, so the page can show which account the passkey
 * is for.
 */
export async function depositWalletImportPasskey(parameters: {
	config: WalletConfig;
	claimCode: string;
	onClaimed?: (claimed: ClaimedWalletImport) => void;
	/** For tests: the import endpoints. */
	api?: WalletImportApi;
}): Promise<DepositedWalletImport> {
	const { config, claimCode } = parameters;
	const api =
		parameters.api ?? createWalletImportApi({ apiUrl: config.walletApiUrl });
	const [chain] = config.chains;
	if (!chain) throw new Error("the wallet serves no chain");

	const claimed = await api.claimWalletImport(claimCode);
	parameters.onClaimed?.(claimed);
	const credential = await createWebAuthnCredential({
		challenge: fromBase64Url(claimed.challenge),
		rp: { id: claimed.rpId, name: config.branding.name },
		user: {
			// The factory is the same on every served chain (MC-19), so any chain's entry gives it.
			id: encodeUserHandle(
				crypto.randomUUID().replace(/-/g, ""),
				chain.factoryAddress,
			),
			name: config.branding.name,
		},
		authenticatorSelection: {
			userVerification: DEFAULT_USER_VERIFICATION_REQUIREMENT,
			residentKey: DEFAULT_RESIDENT_KEY_REQUIREMENT,
			requireResidentKey: DEFAULT_RESIDENT_KEY_REQUIREMENT === "required",
		},
	});
	// Parse before depositing: a malformed key fails here and never reaches the slot.
	const local = parseP256PublicKey(credential.publicKey);
	const filled = await api.fillWalletImport(claimCode, credential.raw);
	// The fingerprint the user compares is computed from the key this device created. wallet-api's
	// copy, which the tenant's page signs for, must be the same key.
	if (
		BigInt(filled.publicKey.x) !== BigInt(local.x) ||
		BigInt(filled.publicKey.y) !== BigInt(local.y)
	)
		throw new WalletImportKeyMismatchError();
	return {
		claimed,
		publicKey: local,
		fingerprint: ownerFingerprint(publicKeyOwnerBytes(local.x, local.y)),
	};
}

/** The message the import page posts to the tenant's page that opened it. */
export type WalletImportMessage = {
	type: "giano:wallet-import";
	walletAddress: Hex;
	chainId: number;
	x: Hex;
	y: Hex;
	fingerprint: string;
};

/**
 * Posts the deposited key to the window that opened the import page, addressed to the slot's
 * return origin. The opener's origin cannot be read across origins, so the browser enforces it:
 * with `targetOrigin` set, the message is delivered only if the opener is on the return origin at
 * that moment, and silently dropped otherwise. Returns whether there was an opener to post to.
 */
export function postWalletImportToOpener(
	opener: Pick<Window, "postMessage"> | null,
	deposited: DepositedWalletImport,
): boolean {
	if (!opener) return false;
	const message: WalletImportMessage = {
		type: "giano:wallet-import",
		walletAddress: deposited.claimed.walletAddress,
		chainId: deposited.claimed.chainId,
		x: deposited.publicKey.x,
		y: deposited.publicKey.y,
		fingerprint: deposited.fingerprint,
	};
	opener.postMessage(message, deposited.claimed.returnOrigin);
	return true;
}

// wallet-kit's keys for this browser's wallet identity (packages/wallet-kit/src/runtimes.ts).
const USER_ID_KEY = "giano:external-user-id";
const SESSION_KEY = "giano:session-token";

/**
 * Makes the import's user this browser's wallet identity and drops any session the browser held.
 * The new passkey belongs to that user, so connecting from the tenant's app after the move must
 * sign that user in rather than register a new wallet for the browser's previous identity.
 */
export function adoptWalletIdentity(
	externalUserId: string,
	storage: Pick<Storage, "setItem" | "removeItem"> = localStorage,
): void {
	storage.setItem(USER_ID_KEY, externalUserId);
	storage.removeItem(SESSION_KEY);
}

/**
 * The WebAuthn user handle every Giano passkey created against wallet-api carries:
 * id(16) ‖ factory(20) ‖ chainType(1) = 37 bytes, as wallet-core's wallet-api injection packs it.
 */
export function encodeUserHandle(
	id: string,
	factoryAddress: string,
): Uint8Array<ArrayBuffer> {
	const pad = (hex: string, bytes: number) =>
		hex.replace(/^0x/, "").padStart(bytes * 2, "0");
	const packed =
		pad(id, 16) + pad(factoryAddress, 20) + pad(ChainType.EVM.toString(16), 1);
	const out = new Uint8Array(packed.length / 2);
	for (let i = 0; i < out.length; i++)
		out[i] = Number.parseInt(packed.slice(i * 2, i * 2 + 2), 16);
	return out;
}

function toBase64Url(data: ArrayBuffer | Uint8Array): string {
	const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
	let binary = "";
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary)
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/={1,2}$/, "");
}

function fromBase64Url(value: string): Uint8Array<ArrayBuffer> {
	const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
	const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	return bytes;
}

/** The WebAuthn JSON wallet-api takes for a registration ceremony. */
export function serializeRegistration(
	credential: Omit<PublicKeyCredential, "toJSON">,
) {
	const response = credential.response as AuthenticatorAttestationResponse;
	return {
		id: credential.id,
		rawId: toBase64Url(credential.rawId),
		type: "public-key" as const,
		response: {
			clientDataJSON: toBase64Url(response.clientDataJSON),
			attestationObject: toBase64Url(response.attestationObject),
			transports:
				typeof response.getTransports === "function"
					? response.getTransports()
					: undefined,
		},
		clientExtensionResults:
			typeof credential.getClientExtensionResults === "function"
				? credential.getClientExtensionResults()
				: {},
		authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
	};
}
