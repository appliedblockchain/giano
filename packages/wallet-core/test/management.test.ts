import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import { decodeFunctionData, encodeAbiParameters, keccak256, pad } from "viem";
import { describe, expect, it, vi } from "vitest";
import {
	addressOwnerBytes,
	classifyOwnerBytes,
	createWalletManagementApi,
	encodeAddOwnerAddress,
	encodeAddOwnerPublicKey,
	encodeRemoveOwnerAtIndex,
	type OwnerSet,
	ownerFingerprint,
	ownerSetsDiverge,
	publicKeyOwnerBytes,
	WalletManagementApiError,
} from "../src/management";
import { SessionEndedError } from "../src/provider-injection";

const X = pad("0x11", { size: 32 });
const Y = pad("0x22", { size: 32 });
const EOA = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266" as const;

describe("owner bytes", () => {
	it("encodes a public-key owner exactly as the contract does (abi.encode(x, y))", () => {
		expect(publicKeyOwnerBytes(X, Y)).toBe(
			encodeAbiParameters([{ type: "bytes32" }, { type: "bytes32" }], [X, Y]),
		);
	});

	it("classifies 64-byte owners as passkeys and 32-byte owners as addresses", () => {
		const passkey = classifyOwnerBytes(0, publicKeyOwnerBytes(X, Y));
		expect(passkey.kind).toBe("passkey");
		expect(passkey.publicKey).toEqual({ x: X, y: Y });

		const address = classifyOwnerBytes(1, addressOwnerBytes(EOA));
		expect(address.kind).toBe("address");
		expect(address.address?.toLowerCase()).toBe(EOA.toLowerCase());
	});
});

describe("fingerprint (WM-03, WM-20)", () => {
	it("is stable, short, and derived from the owner bytes alone", () => {
		const fingerprint = ownerFingerprint(publicKeyOwnerBytes(X, Y));
		expect(fingerprint).toMatch(/^[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$/);
		expect(ownerFingerprint(publicKeyOwnerBytes(X, Y))).toBe(fingerprint);
		// never contains the confusable characters
		expect(fingerprint).not.toMatch(/[ILOU]/);
	});

	it("encodes the first 80 bits of keccak256 of the owner bytes, so a matching key cannot be ground offline", () => {
		const ownerBytes = publicKeyOwnerBytes(X, Y);
		const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
		let decoded = 0n;
		for (const char of ownerFingerprint(ownerBytes).replaceAll("-", ""))
			decoded = (decoded << 5n) | BigInt(alphabet.indexOf(char));
		expect(decoded).toBe(BigInt(keccak256(ownerBytes)) >> 176n);
	});

	it("differs between two keys — a substituted key cannot share the displayed fingerprint", () => {
		const a = ownerFingerprint(publicKeyOwnerBytes(X, Y));
		const b = ownerFingerprint(publicKeyOwnerBytes(Y, X));
		expect(a).not.toBe(b);
	});
});

describe("management calldata (D4)", () => {
	it("encodes addOwnerPublicKey / addOwnerAddress / removeOwnerAtIndex against the wallet ABI", () => {
		const add = decodeFunctionData({
			abi: gianoSmartWalletAbi,
			data: encodeAddOwnerPublicKey(X, Y),
		});
		expect(add.functionName).toBe("addOwnerPublicKey");
		expect(add.args).toEqual([X, Y]);

		const addAddress = decodeFunctionData({
			abi: gianoSmartWalletAbi,
			data: encodeAddOwnerAddress(EOA),
		});
		expect(addAddress.functionName).toBe("addOwnerAddress");

		const remove = decodeFunctionData({
			abi: gianoSmartWalletAbi,
			data: encodeRemoveOwnerAtIndex(3, publicKeyOwnerBytes(X, Y)),
		});
		expect(remove.functionName).toBe("removeOwnerAtIndex");
		expect(remove.args?.[0]).toBe(3n);
	});
});

describe("divergence (WM-06)", () => {
	const set = (owners: `0x${string}`[], deployed = true): OwnerSet => ({
		deployed,
		owners: owners.map((ownerBytes, index) =>
			classifyOwnerBytes(index, ownerBytes),
		),
	});

	it("flags owner sets that differ between deployed chains, ignoring order and index", () => {
		const one = publicKeyOwnerBytes(X, Y);
		const two = addressOwnerBytes(EOA);
		expect(ownerSetsDiverge(set([one, two]), set([two, one]))).toBe(false);
		expect(ownerSetsDiverge(set([one]), set([one, two]))).toBe(true);
		// an undeployed chain has no set to diverge — deployment is lazy and per chain
		expect(ownerSetsDiverge(set([one]), set([], false))).toBe(false);
	});
});

describe("management API: a refused session (G5)", () => {
	const apiWith = (status: number, token: string | null = "tok") => {
		const onUnauthorized = vi.fn();
		const api = createWalletManagementApi({
			apiUrl: "https://wallet.test/api",
			getSessionToken: () => token,
			onUnauthorized,
			fetch: (async () =>
				new Response(JSON.stringify({ error: "x", message: "x" }), {
					status,
				})) as typeof fetch,
		});
		return { api, onUnauthorized };
	};

	it("a 401 to an authenticated call ends the session and throws SessionEndedError", async () => {
		const { api, onUnauthorized } = apiWith(401);
		await expect(api.listCredentials()).rejects.toBeInstanceOf(
			SessionEndedError,
		);
		expect(onUnauthorized).toHaveBeenCalledExactlyOnceWith("tok");
	});

	it("a 401 for a session a sign-in replaced in flight ends nothing, and says to try again", async () => {
		let token = "old";
		const onUnauthorized = vi.fn();
		const api = createWalletManagementApi({
			apiUrl: "https://wallet.test/api",
			getSessionToken: () => token,
			onUnauthorized,
			fetch: (async () => {
				token = "new";
				return new Response("{}", { status: 401 });
			}) as typeof fetch,
		});
		const error = (await api
			.listCredentials()
			.catch((e: unknown) => e)) as WalletManagementApiError;
		expect(error).toBeInstanceOf(WalletManagementApiError);
		expect(error.code).toBe("session-replaced");
		expect(onUnauthorized).not.toHaveBeenCalled();
	});

	it("other statuses keep the session", async () => {
		for (const status of [429, 503]) {
			const { api, onUnauthorized } = apiWith(status);
			await expect(api.listCredentials()).rejects.toBeInstanceOf(
				WalletManagementApiError,
			);
			expect(onUnauthorized).not.toHaveBeenCalled();
		}
	});

	it("a 401 to a call that carried no session does not end it", async () => {
		const { api, onUnauthorized } = apiWith(401);
		await expect(api.claimPendingAddition("code")).rejects.toBeInstanceOf(
			WalletManagementApiError,
		);
		expect(onUnauthorized).not.toHaveBeenCalled();
	});
});

describe("management API: member invites (openspec member-invites)", () => {
	/** A wallet-api that records each request and answers with `reply`. */
	function recording(reply: unknown) {
		const calls: Array<{ url: string; init: RequestInit }> = [];
		const api = createWalletManagementApi({
			apiUrl: "https://wallet.example/api",
			getSessionToken: () => "session-token",
			fetch: (async (url: string, init: RequestInit) => {
				calls.push({ url, init });
				return new Response(JSON.stringify(reply), { status: 200 });
			}) as unknown as typeof fetch,
		});
		return { api, calls };
	}

	it("opens an invite with the session and the label", async () => {
		const { api, calls } = recording({
			id: "i-1",
			kind: "invite",
			claimCode: null,
			inviteToken: "t".repeat(43),
			expiresAt: "2026-12-09T00:00:00.000Z",
		});
		const invite = await api.openInvite("Maria (maria@example.com)");
		expect(invite.inviteToken).toBe("t".repeat(43));
		expect(calls[0].url).toBe(
			"https://wallet.example/api/v1/wallet/pending-additions",
		);
		expect(JSON.parse(calls[0].init.body as string)).toEqual({
			kind: "invite",
			label: "Maria (maria@example.com)",
		});
		expect(
			(calls[0].init.headers as Record<string, string>).authorization,
		).toBe("Bearer session-token");
	});

	it.each([
		[{ status: "waiting", fingerprintCheck: false }, false],
		[{ status: "waiting", fingerprintCheck: true }, true],
		// A wallet-api from before the option: the check stays on.
		[{ status: "waiting" }, true],
	])(
		"reads whether to show the fingerprint from %j",
		async (answer, fingerprintCheck) => {
			const { api } = recording(answer);
			expect(await api.readInvite("secret-token-123456789")).toEqual({
				state: "waiting",
				fingerprintCheck,
			});
		},
	);

	it("lists invites and reads a status by token, the token in the body", async () => {
		const listed = recording({ invites: [{ id: "i-1" }] });
		expect(await listed.api.listInvites()).toEqual([{ id: "i-1" }]);
		expect(listed.calls[0].url).toContain(
			"/v1/wallet/pending-additions?kind=invite",
		);

		const state = recording({ status: "waiting" });
		expect(await state.api.inviteStatus("secret-token-123456789")).toBe(
			"waiting",
		);
		expect(state.calls[0].url).not.toContain("secret-token");
		expect(JSON.parse(state.calls[0].init.body as string)).toEqual({
			inviteToken: "secret-token-123456789",
		});
		// The member has no session: the status call carries none.
		expect(
			(state.calls[0].init.headers as Record<string, string>).authorization,
		).toBeUndefined();
	});

	it("claims by code as before, and by invite token", async () => {
		const byCode = recording({
			rpId: "r",
			challenge: "c",
			pendingAdditionId: "p",
		});
		await byCode.api.claimPendingAddition("ABCD1234");
		expect(JSON.parse(byCode.calls[0].init.body as string)).toEqual({
			claimCode: "ABCD1234",
		});
		const byToken = recording({
			rpId: "r",
			challenge: "c",
			pendingAdditionId: "p",
		});
		await byToken.api.claimPendingAddition({
			inviteToken: "secret-token-123456789",
		});
		expect(JSON.parse(byToken.calls[0].init.body as string)).toEqual({
			inviteToken: "secret-token-123456789",
		});
	});
});
