/**
 * A passkey carries the name it was created with: the injection's, or the one the wallet gives
 * with the connect (openspec app-passkey-names D5). The provider never renames it afterwards; a
 * wallet that lets the user name a new passkey does so itself (wallet-kit's `created` screen).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createGianoProvider } from "../src/provider";
import type { GianoProviderInjection } from "../src/provider-injection";
import {
	createMockInjection,
	providerChain,
	TEST_CHAIN_ID,
	WALLET_ADDRESS,
} from "./helpers";
import {
	type InstalledWebAuthnMock,
	installWebAuthnMock,
} from "./webauthn-mock";

const silentLogger = { debug: () => {}, warn: () => {}, error: () => {} };

let mock: InstalledWebAuthnMock;
let signalCurrentUserDetails: ReturnType<typeof vi.fn>;
beforeEach(() => {
	mock = installWebAuthnMock();
	signalCurrentUserDetails = vi.fn().mockResolvedValue(undefined);
	vi.stubGlobal("PublicKeyCredential", { signalCurrentUserDetails });
});
afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
	mock.uninstall();
});

describe("a new passkey keeps the name it was created with", () => {
	it("creates the passkey under the injection's name and never renames it", async () => {
		const create = vi.spyOn(navigator.credentials, "create");
		// A hook of an earlier release, which named the passkey after its wallet. It is not called.
		const getNameForWallet = vi.fn(() => "Brand · 0x1234");
		const provider = createGianoProvider({
			initialChainId: TEST_CHAIN_ID,
			chains: [providerChain()],
			injection: createMockInjection(mock.authenticator, {
				getNameForWallet,
			} as never),
			logger: silentLogger,
		});

		const [address] = await provider.request({ method: "eth_requestAccounts" });
		await new Promise((resolve) => setTimeout(resolve, 0));

		expect(address.toLowerCase()).toBe(WALLET_ADDRESS.toLowerCase());
		expect(create.mock.calls[0]?.[0]?.publicKey?.user.name).toBe(
			"Test Passkey",
		);
		expect(getNameForWallet).not.toHaveBeenCalled();
		expect(signalCurrentUserDetails).not.toHaveBeenCalled();
	});
});

describe("the name a wallet gives with a connect", () => {
	/** A provider with no account yet, and the name of each passkey it created. */
	function build(overrides: Partial<GianoProviderInjection> = {}) {
		const create = vi.spyOn(navigator.credentials, "create");
		const provider = () =>
			createGianoProvider({
				initialChainId: TEST_CHAIN_ID,
				chains: [providerChain()],
				injection: createMockInjection(mock.authenticator, overrides),
				logger: silentLogger,
			});
		const names = () =>
			create.mock.calls.map(([options]) => options?.publicKey?.user.name);
		return { provider, names };
	}
	const connectRequest = { method: "eth_requestAccounts" } as const;

	it("names the passkey", async () => {
		const { provider, names } = build();
		await provider().request(connectRequest, { passkeyName: "Brand · Maria" });
		expect(names()).toEqual(["Brand · Maria"]);
	});

	it.each([
		["no options", undefined],
		["no name", {}],
		["an empty name", { passkeyName: "" }],
		["a name that is not a string", { passkeyName: 42 }],
	])("falls back to the injection's name with %s", async (_, options) => {
		const { provider, names } = build();
		await provider().request(connectRequest, options as never);
		expect(names()).toEqual(["Test Passkey"]);
	});

	it("ignores a name in the params, which may be an application's own", async () => {
		const { provider, names } = build();
		await provider().request({
			...connectRequest,
			params: [{ passkeyName: "Other Bank", passkeyUserName: "Maria" }],
		});
		expect(names()).toEqual(["Test Passkey"]);
	});

	it("keeps the names of two concurrent connects apart", async () => {
		const { provider, names } = build();
		await Promise.all([
			provider().request(connectRequest, { passkeyName: "Brand · Maria" }),
			provider().request(connectRequest, { passkeyName: "Brand · Ana" }),
			provider().request(connectRequest),
		]);
		expect(names().sort()).toEqual([
			"Brand · Ana",
			"Brand · Maria",
			"Test Passkey",
		]);
	});

	it("is not replaced by another name afterwards", async () => {
		const { provider, names } = build();
		await provider().request(connectRequest, { passkeyName: "Brand · Maria" });
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(names()).toEqual(["Brand · Maria"]);
		expect(signalCurrentUserDetails).not.toHaveBeenCalled();
	});
});
