import {
	ChainType,
	ownerFingerprint,
	publicKeyOwnerBytes,
} from "@appliedblockchain/giano-wallet-core";
import type { WalletConfig } from "@appliedblockchain/giano-wallet-kit";
import { bytesToHex, type Hex } from "viem";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
	adoptWalletIdentity,
	type ClaimedWalletImport,
	createWalletImportApi,
	type DepositedWalletImport,
	depositWalletImportPasskey,
	encodeUserHandle,
	postWalletImportToOpener,
	serializeRegistration,
	type WalletImportApi,
	WalletImportApiError,
	WalletImportKeyMismatchError,
} from "../src/import/wallet-import";

const FACTORY = "0x9c01925D07527A7920031196396A9c37421715A2";

// The passkey ceremony is stood in: a real P-256 key from WebCrypto, and a registration response
// with recognisable bytes. Each call records what it was asked for and the key it created.
const webauthn = vi.hoisted(() => ({
	options: undefined as unknown,
	publicKey: undefined as Hex | undefined,
}));
vi.mock("viem/account-abstraction", async (importOriginal) => ({
	...(await importOriginal<typeof import("viem/account-abstraction")>()),
	createWebAuthnCredential: async (options: unknown) => {
		webauthn.options = options;
		const pair = await crypto.subtle.generateKey(
			{ name: "ECDSA", namedCurve: "P-256" },
			true,
			["sign", "verify"],
		);
		const raw = new Uint8Array(
			await crypto.subtle.exportKey("raw", pair.publicKey),
		);
		webauthn.publicKey = bytesToHex(raw);
		return {
			id: "cred-1",
			publicKey: webauthn.publicKey,
			raw: {
				id: "cred-1",
				rawId: new Uint8Array([1, 2, 3]).buffer,
				type: "public-key",
				authenticatorAttachment: "platform",
				getClientExtensionResults: () => ({}),
				response: {
					clientDataJSON: new Uint8Array([4]).buffer,
					attestationObject: new Uint8Array([5]).buffer,
					getTransports: () => ["internal"],
				},
			},
		};
	},
}));

const config = {
	walletApiUrl: "/api",
	branding: { name: "Giano" },
	chains: [{ chainId: 31337, factoryAddress: FACTORY }],
} as unknown as WalletConfig;

const CLAIMED: ClaimedWalletImport = {
	importId: "import-1",
	rpId: "wallet.test",
	challenge: "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk",
	externalUserId: "client-alice",
	walletAddress: "0x00000000000000000000000000000000000000a1",
	chainId: 31337,
	returnOrigin: "http://escrow.localhost",
};

/** Import endpoints whose fill answers with `echo` of the key the device just created. */
function buildApi(echo?: (key: { x: Hex; y: Hex }) => { x: Hex; y: Hex }) {
	const claimWalletImport = vi.fn(async () => CLAIMED);
	const fillWalletImport = vi.fn(async () => {
		const own = webauthn.publicKey as Hex;
		const local = { x: `0x${own.slice(4, 68)}`, y: `0x${own.slice(68)}` } as {
			x: Hex;
			y: Hex;
		};
		const key = echo ? echo(local) : local;
		return {
			ok: true as const,
			publicKey: {
				...key,
				fingerprint: ownerFingerprint(publicKeyOwnerBytes(key.x, key.y)),
			},
		};
	});
	return {
		api: { claimWalletImport, fillWalletImport } as WalletImportApi,
		fillWalletImport,
	};
}

beforeEach(() => {
	webauthn.options = undefined;
	webauthn.publicKey = undefined;
});

describe("createWalletImportApi", () => {
	it("posts the claim to the import endpoint, with no session", async () => {
		const fetch = vi.fn(
			async () =>
				new Response(JSON.stringify(CLAIMED), {
					status: 200,
					headers: { "content-type": "application/json" },
				}),
		);
		const api = createWalletImportApi({ apiUrl: "/api/", fetch });
		expect(await api.claimWalletImport("ABCD1234")).toEqual(CLAIMED);
		const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
		expect(url).toBe("/api/v1/wallet-imports/claim");
		expect(init.method).toBe("POST");
		expect(JSON.parse(String(init.body))).toEqual({ claimCode: "ABCD1234" });
		expect(init.headers).not.toHaveProperty("authorization");
	});

	it("turns an error body into a WalletImportApiError carrying the code", async () => {
		const fetch = vi.fn(
			async () =>
				new Response(
					JSON.stringify({
						error: "import-expired",
						message: "this wallet import has expired",
					}),
					{ status: 410 },
				),
		);
		const api = createWalletImportApi({ apiUrl: "/api", fetch });
		const error = await api.claimWalletImport("ABCD1234").catch((e) => e);
		expect(error).toBeInstanceOf(WalletImportApiError);
		expect(error).toMatchObject({ code: "import-expired", status: 410 });
	});
});

describe("depositWalletImportPasskey", () => {
	it("claims, creates the passkey with user verification, deposits it, and returns its fingerprint", async () => {
		const { api, fillWalletImport } = buildApi();
		const onClaimed = vi.fn();
		const deposited = await depositWalletImportPasskey({
			config,
			claimCode: "ABCD1234",
			onClaimed,
			api,
		});
		expect(onClaimed).toHaveBeenCalledWith(CLAIMED);
		expect(fillWalletImport).toHaveBeenCalledOnce();
		expect(deposited.claimed).toEqual(CLAIMED);
		expect(deposited.fingerprint).toBe(
			ownerFingerprint(
				publicKeyOwnerBytes(deposited.publicKey.x, deposited.publicKey.y),
			),
		);
		const options = webauthn.options as {
			rp: { id: string };
			user: { id: Uint8Array; name: string };
			authenticatorSelection: { userVerification: string };
		};
		expect(options.authenticatorSelection.userVerification).toBe("required");
		expect(options.rp.id).toBe("wallet.test");
		expect(options.user.name).toBe("Giano");
		// id(16) ‖ factory(20) ‖ chainType(1), the layout of every Giano passkey's handle.
		expect(options.user.id).toHaveLength(37);
		expect(bytesToHex(options.user.id.slice(16, 36))).toBe(
			FACTORY.toLowerCase(),
		);
	});

	it("refuses when wallet-api reports a different key", async () => {
		const { api } = buildApi((key) => ({
			x: key.x,
			y: `0x${(BigInt(key.y) ^ 1n).toString(16).padStart(64, "0")}` as Hex,
		}));
		await expect(
			depositWalletImportPasskey({ config, claimCode: "ABCD1234", api }),
		).rejects.toBeInstanceOf(WalletImportKeyMismatchError);
	});
});

describe("postWalletImportToOpener", () => {
	const deposited: DepositedWalletImport = {
		claimed: CLAIMED,
		publicKey: { x: `0x${"11".repeat(32)}`, y: `0x${"22".repeat(32)}` },
		fingerprint: "7T9E-1PW8-TTQY-N7PW",
	};

	it("addresses the message to the import's return origin, so only that origin receives it", () => {
		const postMessage = vi.fn();
		expect(postWalletImportToOpener({ postMessage }, deposited)).toBe(true);
		expect(postMessage).toHaveBeenCalledWith(
			{
				type: "giano:wallet-import",
				walletAddress: CLAIMED.walletAddress,
				chainId: CLAIMED.chainId,
				x: deposited.publicKey.x,
				y: deposited.publicKey.y,
				fingerprint: deposited.fingerprint,
			},
			"http://escrow.localhost",
		);
	});

	it("posts nothing without an opener", () => {
		expect(postWalletImportToOpener(null, deposited)).toBe(false);
	});

	it("shows the same fingerprint wallet-api computes for the same key", () => {
		// wallet-api's vector (routes/wallet-imports.ts, passkeyFingerprint).
		expect(
			ownerFingerprint(
				publicKeyOwnerBytes(deposited.publicKey.x, deposited.publicKey.y),
			),
		).toBe("7T9E-1PW8-TTQY-N7PW");
	});
});

describe("adoptWalletIdentity", () => {
	it("makes the import's user this browser's identity and drops its session", () => {
		const storage = { setItem: vi.fn(), removeItem: vi.fn() };
		adoptWalletIdentity("client-alice", storage);
		expect(storage.setItem).toHaveBeenCalledWith(
			"giano:external-user-id",
			"client-alice",
		);
		expect(storage.removeItem).toHaveBeenCalledWith("giano:session-token");
	});
});

describe("encodeUserHandle and serializeRegistration", () => {
	it("packs id(16) ‖ factory(20) ‖ chainType(1)", () => {
		const handle = encodeUserHandle(
			"0123456789abcdef0123456789abcdef",
			FACTORY,
		);
		expect(handle).toHaveLength(37);
		expect(handle[0]).toBe(0x01);
		expect(handle[16]).toBe(0x9c);
		expect(handle[36]).toBe(ChainType.EVM);
	});

	it("encodes the registration response as base64url WebAuthn JSON", () => {
		const json = serializeRegistration({
			id: "cred-1",
			rawId: new Uint8Array([0xfb, 0xff]).buffer,
			type: "public-key",
			authenticatorAttachment: null,
			getClientExtensionResults: () => ({}),
			response: {
				clientDataJSON: new Uint8Array([1]).buffer,
				attestationObject: new Uint8Array([2]).buffer,
			},
		} as unknown as PublicKeyCredential);
		expect(json).toEqual({
			id: "cred-1",
			rawId: "-_8",
			type: "public-key",
			response: {
				clientDataJSON: "AQ",
				attestationObject: "Ag",
				transports: undefined,
			},
			clientExtensionResults: {},
			authenticatorAttachment: undefined,
		});
	});
});
