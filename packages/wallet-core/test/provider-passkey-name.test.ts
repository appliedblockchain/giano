/**
 * A first passkey is created before its wallet exists, so the provider renames it afterwards
 * through the WebAuthn Signal API, for that passkey's own user handle (openspec passkey-naming-ux D1).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createGianoProvider } from "../src/provider";
import type { GianoProviderInjection } from "../src/provider-injection";
import { toBase64Url } from "../src/provider-injection/wallet-api/serialization";
import {
	createMockBundler,
	createMockInjection,
	createMockTransport,
	FACTORY_ADDRESS,
	TEST_CHAIN_ID,
	testChain,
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

function connect(overrides: Partial<GianoProviderInjection> = {}) {
	const { transport } = createMockTransport({ code: "0xabcd" });
	const { bundler } = createMockBundler();
	const create = vi.spyOn(navigator.credentials, "create");
	const { gianoProvider } = createGianoProvider({
		initialChainId: TEST_CHAIN_ID,
		bundlers: { [TEST_CHAIN_ID]: bundler },
		chains: [testChain],
		transports: { [TEST_CHAIN_ID]: transport },
		injection: createMockInjection(mock.authenticator, overrides),
		factoryAddresses: { [TEST_CHAIN_ID]: FACTORY_ADDRESS },
		logger: silentLogger,
	});
	return {
		accounts: gianoProvider.request({ method: "eth_requestAccounts" }),
		userHandle: () => {
			const options = create.mock.calls[0]?.[0]?.publicKey;
			if (!options) throw new Error("no passkey was created");
			const id = options.user.id;
			return toBase64Url(
				id instanceof ArrayBuffer
					? id
					: new Uint8Array(id.buffer, id.byteOffset, id.byteLength),
			);
		},
	};
}

describe("naming a new passkey after its wallet", () => {
	it("signals the wallet's name for the new passkey's own user handle", async () => {
		const getNameForWallet = vi.fn((address: string) => `Brand · ${address}`);
		const { accounts, userHandle } = connect({ getNameForWallet });

		const [address] = await accounts;

		await vi.waitFor(() =>
			expect(signalCurrentUserDetails).toHaveBeenCalledTimes(1),
		);
		expect(address.toLowerCase()).toBe(WALLET_ADDRESS.toLowerCase());
		expect(getNameForWallet).toHaveBeenCalledWith(address);
		expect(signalCurrentUserDetails).toHaveBeenCalledWith({
			rpId: "localhost",
			userId: userHandle(),
			name: `Brand · ${address}`,
			displayName: `Brand · ${address}`,
		});
	});

	it("does not fail the connect when the browser refuses", async () => {
		signalCurrentUserDetails.mockRejectedValue(new Error("refused"));
		const { accounts } = connect({ getNameForWallet: () => "Brand" });

		await expect(accounts).resolves.toHaveLength(1);
	});

	it("does not fail the connect when naming the wallet throws", async () => {
		const { accounts } = connect({
			getNameForWallet: () => {
				throw new Error("no name");
			},
		});

		await expect(accounts).resolves.toHaveLength(1);
		expect(signalCurrentUserDetails).not.toHaveBeenCalled();
	});

	it("renames nothing when the injection gives no wallet name", async () => {
		const { accounts } = connect();

		await accounts;
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(signalCurrentUserDetails).not.toHaveBeenCalled();
	});
});
