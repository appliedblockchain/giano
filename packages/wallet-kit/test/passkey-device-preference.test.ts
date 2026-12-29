/**
 * The passkey device preference in a kit-built wallet: the runtimes hand it to the shared
 * injection and to every chain's provider, management signatures on every chain carry it,
 * enrollment never does, and nothing an application sends can change it or learn which
 * authenticator answered. Assertions read the options the browser's credentials API received.
 */
import {
	createGianoProvider,
	createWalletApiInjection,
	type GianoProviderInjection,
	type PasskeyDevicePreference,
} from "@appliedblockchain/giano-wallet-core";
import { custom, defineChain, getAddress, type Hex, pad, toHex } from "viem";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { WalletChainConfig, WalletConfig } from "../src/config";
import { resolveWalletConfig } from "../src/config";
import { createConnectionGrants } from "../src/grants";
import { createHostRequestHandler } from "../src/host";
import { applyOwnerChange } from "../src/management/apply-owner-change";
import { createRequestStore } from "../src/requests";
import {
	createWalletRuntimes,
	type SponsorshipPreflight,
	type WalletRuntime,
	type WalletRuntimes,
} from "../src/runtimes";
import { pendingOf } from "./helpers";

// Pass-through spies: the real functions run, and the test reads what the runtimes passed them.
vi.mock("@appliedblockchain/giano-wallet-core", async (importOriginal) => {
	const original =
		await importOriginal<
			typeof import("@appliedblockchain/giano-wallet-core")
		>();
	return {
		...original,
		createWalletApiInjection: vi.fn(original.createWalletApiInjection),
		createGianoProvider: vi.fn(original.createGianoProvider),
	};
});

const WALLET = "0x000000000000000000000000000000000000abcd" as const;
const FACTORY = "0x1111111111111111111111111111111111111111" as const;
const DAPP = "https://app.test";
const DAPP_CONTRACT = "0x2222222222222222222222222222222222222222" as const;
const MODES = ["prefer-mobile", "browser-default"] as const;
/** What a real authenticator reports about itself, which must never reach an application. */
const AUTHENTICATOR_ATTACHMENT = "cross-platform";
const CREDENTIAL_ID = "c2VjcmV0LWNyZWRlbnRpYWw";

const utf8 = (text: string) => new TextEncoder().encode(text).buffer;

/** A parseable assertion: ox reads it, nothing verifies it here. */
const fakeAssertion = () => ({
	id: CREDENTIAL_ID,
	rawId: new Uint8Array([1, 2, 3]).buffer,
	type: "public-key",
	authenticatorAttachment: AUTHENTICATOR_ATTACHMENT,
	getClientExtensionResults: () => ({}),
	response: {
		clientDataJSON: utf8(
			'{"type":"webauthn.get","challenge":"AA","origin":"https://wallet.test"}',
		),
		authenticatorData: new Uint8Array(37).buffer,
		// DER of r = 1, s = 1
		signature: new Uint8Array([0x30, 6, 2, 1, 1, 2, 1, 1]).buffer,
		userHandle: null,
	},
});

/** A registration answered with a real P-256 key, so ox can read the public key from it. */
const fakeAttestation = async () => {
	const keys = await crypto.subtle.generateKey(
		{ name: "ECDSA", namedCurve: "P-256" },
		true,
		["sign", "verify"],
	);
	const spki = await crypto.subtle.exportKey("spki", keys.publicKey);
	return {
		id: CREDENTIAL_ID,
		rawId: new Uint8Array([4, 5, 6]).buffer,
		type: "public-key",
		authenticatorAttachment: AUTHENTICATOR_ATTACHMENT,
		getClientExtensionResults: () => ({}),
		response: {
			clientDataJSON: utf8('{"type":"webauthn.create","challenge":"AA"}'),
			attestationObject: new ArrayBuffer(0),
			getPublicKey: () => spki,
			getTransports: () => ["hybrid"],
		},
	};
};

let credentials: {
	get: ReturnType<typeof vi.fn<(o: CredentialRequestOptions) => unknown>>;
	create: ReturnType<typeof vi.fn<(o: CredentialCreationOptions) => unknown>>;
};
beforeEach(() => {
	credentials = {
		get: vi.fn(async () => fakeAssertion()),
		create: vi.fn(async () => fakeAttestation()),
	};
	Object.defineProperty(globalThis.navigator, "credentials", {
		value: credentials,
		configurable: true,
	});
});
afterEach(() => {
	vi.unstubAllGlobals();
	localStorage.clear();
	vi.mocked(createWalletApiInjection).mockClear();
	vi.mocked(createGianoProvider).mockClear();
});

type AnyOptions = Record<string, unknown>;
const getOptions = (index: number) =>
	credentials.get.mock.calls[index]?.[0]?.publicKey as unknown as AnyOptions;
const createOptions = (index: number) =>
	credentials.create.mock.calls[index]?.[0]?.publicKey as unknown as AnyOptions;

function expectHint(options: AnyOptions, preference: PasskeyDevicePreference) {
	if (preference === "prefer-mobile") expect(options.hints).toEqual(["hybrid"]);
	else expect(options).not.toHaveProperty("hints");
}

const chainConfig = (chainId: number): WalletChainConfig => ({
	chainId,
	name: `Chain ${chainId}`,
	rpcUrl: `http://rpc-${chainId}.local`,
	bundlerUrl: `http://bundler-${chainId}.local`,
	factoryAddress: FACTORY,
	sponsorship: "off",
	paymasterServiceUrl: "/api/v1/paymaster",
});

const walletConfig = (
	passkeyDevicePreference?: PasskeyDevicePreference,
): WalletConfig => ({
	chains: [chainConfig(31337), chainConfig(31338)],
	walletApiUrl: "https://wallet.test/api",
	allowedDappOrigins: [DAPP],
	rpId: "wallet.test",
	branding: { name: "Test Wallet" },
	...(passkeyDevicePreference ? { passkeyDevicePreference } : {}),
});

describe("the runtimes carry the wallet's preference (2.2)", () => {
	it("hands the configured preference to the one shared injection and to every chain's provider", () => {
		for (const preference of MODES) {
			vi.mocked(createWalletApiInjection).mockClear();
			vi.mocked(createGianoProvider).mockClear();
			const runtimes = createWalletRuntimes(walletConfig(preference));
			runtimes.runtimeFor(31337);
			runtimes.runtimeFor(31338);

			expect(createWalletApiInjection).toHaveBeenCalledOnce();
			expect(
				vi.mocked(createWalletApiInjection).mock.calls[0][0],
			).toMatchObject({ passkeyDevicePreference: preference });
			const providers = vi
				.mocked(createGianoProvider)
				.mock.calls.map(([options]) => options);
			expect(providers.map((options) => options.initialChainId)).toEqual([
				31337, 31338,
			]);
			for (const options of providers)
				expect(options.passkeyDevicePreference).toBe(preference);
		}
	});

	it("leaves a config without the setting at the browser's default", () => {
		const runtimes = createWalletRuntimes(walletConfig());
		runtimes.runtimeFor(31337);
		expect(
			vi.mocked(createWalletApiInjection).mock.calls[0][0]
				.passkeyDevicePreference,
		).toBeUndefined();
		expect(
			vi.mocked(createGianoProvider).mock.calls[0][0].passkeyDevicePreference,
		).toBeUndefined();
	});

	it("tells the injection what this device remembers, and to register every new wallet under a fresh id", () => {
		// wallet-api says nothing about a user to a wallet with no registration grant: the
		// injection signs in or creates by this, and a new wallet never reuses the stored id.
		vi.mocked(createWalletApiInjection).mockClear();
		localStorage.removeItem("giano:passkey-on-device");
		createWalletRuntimes(walletConfig());
		const options = vi.mocked(createWalletApiInjection).mock.calls[0][0];
		expect(options.freshUserIdForNewWallet).toBe(true);
		expect(options.deviceHoldsPasskey?.()).toBe(false);
		localStorage.setItem("giano:passkey-on-device", "1");
		expect(options.deviceHoldsPasskey?.()).toBe(true);
		localStorage.removeItem("giano:passkey-on-device");
	});

	it("hints the shared injection's sign-in on a device whose session was restored", async () => {
		for (const preference of MODES) {
			credentials.get.mockClear();
			// A session persisted by an earlier visit: the runtimes pick it up as they start.
			localStorage.setItem("giano:session-token", "stored-session");
			const challenge = new Uint8Array(32).fill(3);
			const fetchImpl = vi.fn(async (input: RequestInfo | URL) =>
				String(input).endsWith("/v1/webauthn/options")
					? Response.json({ challenge: toBase64Url(challenge) })
					: Response.json({
							walletAddress: WALLET,
							externalUserId: "user",
							credentialId: CREDENTIAL_ID,
							session: { token: "new-session" },
						}),
			);
			vi.stubGlobal("fetch", fetchImpl);
			const runtimes = createWalletRuntimes(walletConfig(preference));
			const runtime = runtimes.runtimeFor(31338);
			expect(runtime.injection.getSessionToken()).toBe("stored-session");

			const signedIn = await runtime.injection.signInWithExistingPasskey();
			expect(signedIn).toEqual({
				walletAddress: WALLET,
				externalUserId: "user",
				credentialId: CREDENTIAL_ID,
			});
			expect(credentials.get).toHaveBeenCalledOnce();
			const options = getOptions(0);
			expectHint(options, preference);
			expect(options.userVerification).toBe("required");
			expect(new Uint8Array(options.challenge as Uint8Array)).toEqual(
				challenge,
			);
			expect(options).not.toHaveProperty("allowCredentials");
			// The other chain's runtime shares the same injection: one session, one preference.
			expect(runtimes.runtimeFor(31337).injection).toBe(runtime.injection);
		}
	});
});

const toBase64Url = (bytes: Uint8Array) =>
	btoa(String.fromCharCode(...bytes))
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/, "");

/**
 * The injection a wallet shares across chains (WK-03). The stored credential restores the
 * account without a prompt; operations are prepared and signed, then submitted through it.
 */
function sharedInjection(
	credentialId: BufferSource | null = new Uint8Array([1, 2, 3]),
) {
	const submitUserOperation = vi.fn(
		async (_signedUserOp: unknown, _chainId: number) =>
			`0x${"ab".repeat(32)}` as Hex,
	);
	const injection = {
		getNameForCredential: () => "Test Passkey",
		getCredentialInfo: async () => ({
			credentialId,
			challenge: new Uint8Array([9, 9, 9, 9]),
		}),
		onCredentialCreated: async () => null,
		encodeUserId: async () => new Uint8Array(37),
		decodeUserId: () => ({
			userId: "x",
			walletFactoryAddress: FACTORY,
			chainType: 0,
		}),
		onCredentialSignedIn: async () => true,
		getPublicKeyByCredentialId: async () => ({
			x: pad("0x0a", { size: 32 }),
			y: pad("0x1a", { size: 32 }),
		}),
		onCredentialKey: async () => {},
		submitUserOperation,
		// what the host reads from the wallet-api injection
		getSessionToken: () => "token",
		setConnectChoice: () => {},
		isWalletApiUrl: () => false,
	};
	return {
		injection: injection as unknown as GianoProviderInjection,
		submitUserOperation,
	};
}

/** A chain whose account is deployed: the factory names {@link WALLET}, every code read finds code. */
function chainTransport(chainId: number) {
	return custom(
		{
			request: async ({ method }: { method: string }) => {
				switch (method) {
					case "eth_chainId":
						return toHex(chainId);
					case "eth_getCode":
						return "0xabcd";
					case "eth_call":
						// the factory's getAddress: the counterfactual address of the account
						return pad(WALLET, { size: 32 });
					default:
						throw new Error(`test transport: unhandled ${method}`);
				}
			},
		},
		{ retryCount: 0 },
	);
}

const stubBundler = () =>
	({
		async prepareUserOperation(userOp: Record<string, unknown>) {
			return {
				account: userOp.account,
				sender: WALLET,
				nonce: 0n,
				callData: (userOp.callData as Hex) ?? "0x",
				callGasLimit: 100_000n,
				verificationGasLimit: 900_000n,
				preVerificationGas: 50_000n,
				maxFeePerGas: 1n,
				maxPriorityFeePerGas: 1n,
				signature: "0x",
			};
		},
		async waitForUserOperationReceipt() {
			return { success: true, receipt: {} };
		},
	}) as never;

/** A runtime around a REAL wallet-core provider, built the way the kit builds it. */
function realRuntime(
	chainId: number,
	preference: PasskeyDevicePreference,
	injection: GianoProviderInjection,
	preflight: SponsorshipPreflight = { state: "sponsored" },
): WalletRuntime {
	const chain = defineChain({
		id: chainId,
		name: `Chain ${chainId}`,
		nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
		rpcUrls: { default: { http: [`http://rpc-${chainId}.local`] } },
	});
	const { gianoProvider } = createGianoProvider({
		initialChainId: chainId,
		passkeyDevicePreference: preference,
		bundlers: { [chainId]: stubBundler() },
		chains: [chain],
		transports: { [chainId]: chainTransport(chainId) },
		injection,
		factoryAddresses: { [chainId]: FACTORY },
		estimateFeesPerGas: async () => ({
			maxFeePerGas: 1n,
			maxPriorityFeePerGas: 1n,
		}),
		logger: { debug: () => {}, warn: () => {}, error: () => {} },
	});
	return {
		chainId,
		chainName: `Chain ${chainId}`,
		factoryAddress: FACTORY,
		injection,
		provider: gianoProvider,
		isAccountDeployed: async () => true,
		checkSponsorship: vi.fn(async () => preflight),
	} as unknown as WalletRuntime;
}

function realRuntimes(
	preference: PasskeyDevicePreference,
	preflights: Record<number, SponsorshipPreflight> = {},
	credentialId?: BufferSource | null,
) {
	const { injection, submitUserOperation } = sharedInjection(credentialId);
	const byChain = new Map<number, WalletRuntime>(
		[31337, 31338].map((chainId) => [
			chainId,
			realRuntime(chainId, preference, injection, preflights[chainId]),
		]),
	);
	const runtimes: WalletRuntimes = {
		servedChainIds: [31337, 31338],
		runtimeFor: (chainId) => {
			const runtime = byChain.get(chainId);
			if (!runtime) throw new Error(`does not serve ${chainId}`);
			return runtime;
		},
		descriptorFor: (chainId) =>
			({ chainId, name: `Chain ${chainId}` }) as never,
	};
	return { runtimes, submitUserOperation };
}

describe("an owner change on several chains (2.2)", () => {
	const refused: SponsorshipPreflight = {
		state: "refused",
		reason: "sponsorship-disabled",
		message: "sponsorship is switched off for this tenant",
		ruleResults: [{ rule: "sponsorship-enabled", passed: false }],
	};
	const change = (runtimes: WalletRuntimes) =>
		applyOwnerChange({
			runtimes,
			walletAddress: WALLET,
			label: "test",
			buildData: async () => "0x1234",
			onProgress: () => undefined,
		});

	it("restores each chain's account with no prompt, then signs once per chain with the preference", async () => {
		for (const preference of MODES) {
			credentials.get.mockClear();
			const { runtimes, submitUserOperation } = realRuntimes(preference);
			const outcome = await change(runtimes);

			expect(outcome.ok).toBe(true);
			expect(outcome.appliedChainIds).toEqual([31337, 31338]);
			expect(submitUserOperation.mock.calls.map((call) => call[1])).toEqual([
				31337, 31338,
			]);
			// One signature per chain, and no ceremony for the restore or for the preference itself.
			expect(credentials.get).toHaveBeenCalledTimes(2);
			expect(credentials.create).not.toHaveBeenCalled();
			for (const index of [0, 1]) {
				expectHint(getOptions(index), preference);
				expect(getOptions(index).userVerification).toBe("required");
			}
		}
	});

	it("raises no prompt on a chain whose sponsorship refuses the change", async () => {
		const { runtimes, submitUserOperation } = realRuntimes("prefer-mobile", {
			31337: refused,
		});
		const outcome = await change(runtimes);

		expect(outcome.refusal).toEqual(refused);
		expect(outcome.appliedChainIds).toEqual([31338]);
		// Only the sponsored chain asked for the passkey.
		expect(credentials.get).toHaveBeenCalledOnce();
		expect(getOptions(0).hints).toEqual(["hybrid"]);
		expect(submitUserOperation).toHaveBeenCalledOnce();
	});

	it("asks for no passkey at all when every chain refuses", async () => {
		const { runtimes } = realRuntimes("prefer-mobile", {
			31337: refused,
			31338: refused,
		});
		const outcome = await change(runtimes);
		expect(outcome.appliedChainIds).toEqual([]);
		expect(credentials.get).not.toHaveBeenCalled();
	});
});

describe("an application cannot override the preference (2.3)", () => {
	/** A host in front of real providers; the dApp origin is connected unless `connected` is false. */
	function host(
		preference: PasskeyDevicePreference,
		{
			connected = true,
			credentialId,
		}: { connected?: boolean; credentialId?: BufferSource | null } = {},
	) {
		const { runtimes } = realRuntimes(preference, {}, credentialId);
		const requests = createRequestStore();
		const grants = createConnectionGrants(null);
		if (connected) grants.grant(DAPP);
		const sendEvent = vi.fn();
		const handler = createHostRequestHandler({
			runtimes,
			requests,
			grants,
			sendEvent,
		});
		const context = { dappOrigin: DAPP, chainId: 31337 };
		/** Sends a request and approves its consent screen. */
		const approved = async (method: string, params: unknown) => {
			const call = handler(method, params, context);
			await vi.waitFor(() => expect(requests.current).not.toBeNull());
			pendingOf(requests).approve();
			return call;
		};
		return { handler, approved, sendEvent, context };
	}

	/** Every field an application might use to try to steer the ceremony. */
	const override = (preference: PasskeyDevicePreference) => ({
		passkeyDevicePreference:
			preference === "prefer-mobile" ? "browser-default" : "prefer-mobile",
		hints: preference === "prefer-mobile" ? ["client-device"] : ["hybrid"],
		publicKey: { hints: ["security-key"] },
		authenticatorAttachment: "platform",
	});

	/** Nothing an application gets back may say which authenticator answered, or name the credential. */
	const expectNoAuthenticatorMetadata = (value: unknown) => {
		const text = JSON.stringify(value, (_key, v) =>
			typeof v === "bigint" ? v.toString() : v,
		);
		expect(text).not.toContain(AUTHENTICATOR_ATTACHMENT);
		expect(text).not.toContain(CREDENTIAL_ID);
		expect(text).not.toContain("hybrid");
		expect(text).not.toMatch(/authenticatorAttachment|transports|hints/);
	};

	it("registers with the wallet's preference whatever the connect request carries, and answers with the address alone", async () => {
		for (const preference of MODES) {
			credentials.create.mockClear();
			const { approved, sendEvent } = host(preference, {
				connected: false,
				credentialId: null,
			});
			const accounts = await approved("eth_requestAccounts", [
				override(preference),
			]);

			expect(accounts).toEqual([getAddress(WALLET)]);
			expect(credentials.create).toHaveBeenCalledOnce();
			expectHint(createOptions(0), preference);
			expect(createOptions(0).authenticatorSelection).not.toHaveProperty(
				"authenticatorAttachment",
			);
			expectNoAuthenticatorMetadata(accounts);
			expectNoAuthenticatorMetadata(sendEvent.mock.calls);
		}
	});

	it("signs with the wallet's preference whatever a signing request carries, and answers with the signature or hash alone", async () => {
		const typedData = {
			domain: { name: "X", version: "1", chainId: 31337 },
			types: { Msg: [{ name: "v", type: "string" }] },
			primaryType: "Msg",
			message: { v: "hi" },
		};
		for (const preference of MODES) {
			const { approved, sendEvent } = host(preference);
			const extra = override(preference);
			const requests: [string, unknown][] = [
				["personal_sign", ["0x6869", WALLET, extra]],
				["eth_signTypedData_v4", [WALLET, { ...typedData, ...extra }, extra]],
				[
					"eth_sendTransaction",
					[{ to: DAPP_CONTRACT, value: "0x0", data: "0x", ...extra }, extra],
				],
			];
			for (const [method, params] of requests) {
				credentials.get.mockClear();
				const result = await approved(method, params);

				expect(result, method).toMatch(/^0x[0-9a-f]+$/);
				expect(credentials.get, method).toHaveBeenCalledOnce();
				const options = getOptions(0);
				expectHint(options, preference);
				expect(options.userVerification, method).toBe("required");
				expect(options, method).not.toHaveProperty("authenticatorAttachment");
				expectNoAuthenticatorMetadata(result);
			}
			expectNoAuthenticatorMetadata(sendEvent.mock.calls);
		}
	});

	it("reads the preference from the wallet's own configuration, not from the page URL", () => {
		const chain = {
			chainId: 31337,
			rpcUrl: "http://rpc.local",
			bundlerUrl: "http://bundler.local",
			factoryAddress: FACTORY,
		};
		history.replaceState(
			null,
			"",
			"/?passkeyDevicePreference=prefer-mobile#passkeyDevicePreference=prefer-mobile&hints=hybrid",
		);
		try {
			expect(resolveWalletConfig({ raw: chain }).passkeyDevicePreference).toBe(
				"browser-default",
			);
			expect(
				resolveWalletConfig({
					raw: { ...chain, passkeyDevicePreference: "prefer-mobile" },
				}).passkeyDevicePreference,
			).toBe("prefer-mobile");
		} finally {
			history.replaceState(null, "", "/");
		}
	});
});
