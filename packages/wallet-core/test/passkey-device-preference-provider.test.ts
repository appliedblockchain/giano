/**
 * The passkey device preference as an integrator sees it: through `createGianoProvider`, the
 * wallet-api injection and the enrollment helper, never the decorator directly. Every assertion
 * reads the options the browser's credentials API received.
 */
import { type Hex, toHex } from "viem";
import {
	afterEach,
	beforeEach,
	describe,
	expect,
	it,
	type MockInstance,
	vi,
} from "vitest";
import {
	depositPasskeyIntoPendingAddition,
	encodeAddOwnerPublicKey,
	ownerFingerprint,
	publicKeyOwnerBytes,
	type WalletManagementApi,
} from "../src/management";
import type { PasskeyDevicePreference } from "../src/passkey-device-preference";
import { createGianoProvider, type GianoProvider } from "../src/provider";
import { createWalletApiInjection } from "../src/provider-injection";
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

const MODES = ["prefer-mobile", "browser-default"] as const;
/** The challenge {@link createMockInjection} hands out for every ceremony. */
const INJECTION_CHALLENGE = new Uint8Array([9, 8, 7, 6, 5, 4, 3, 2]);
const OTHER = "0x1111111111111111111111111111111111111111" as const;
const silentLogger = { debug: () => {}, warn: () => {}, error: () => {} };

let mock: InstalledWebAuthnMock;
let get: MockInstance<CredentialsContainer["get"]>;
let create: MockInstance<CredentialsContainer["create"]>;
beforeEach(() => {
	mock = installWebAuthnMock();
	// Spies that pass through to the real-crypto mock: they record what the browser was asked.
	get = vi.spyOn(navigator.credentials, "get");
	create = vi.spyOn(navigator.credentials, "create");
});
afterEach(() => {
	vi.restoreAllMocks();
	mock.uninstall();
});

const getOptions = (index: number) =>
	get.mock.calls[index]?.[0]?.publicKey as PublicKeyCredentialRequestOptions &
		Record<string, unknown>;
const createOptions = (index: number) =>
	create.mock.calls[index]?.[0]
		?.publicKey as PublicKeyCredentialCreationOptions & Record<string, unknown>;
const bytes = (source: BufferSource | undefined) =>
	source instanceof ArrayBuffer
		? new Uint8Array(source)
		: new Uint8Array(
				(source as ArrayBufferView).buffer,
				(source as ArrayBufferView).byteOffset,
				(source as ArrayBufferView).byteLength,
			);

/** The hint the preference adds in prefer-mobile mode, and the absence of any hint otherwise. */
function expectHint(
	options: Record<string, unknown>,
	preference: PasskeyDevicePreference,
) {
	if (preference === "prefer-mobile") expect(options.hints).toEqual(["hybrid"]);
	else expect(options).not.toHaveProperty("hints");
}

/** Registers a resident passkey straight on the authenticator: no credentials-API call is recorded. */
async function preRegister(): Promise<Uint8Array<ArrayBuffer>> {
	const created = await mock.authenticator.create({
		publicKey: {
			rp: { id: "localhost", name: "g" },
			user: { id: new Uint8Array([1]), name: "a", displayName: "a" },
			challenge: new Uint8Array([1]),
			pubKeyCredParams: [{ type: "public-key", alg: -7 }],
		},
	} as CredentialCreationOptions);
	return new Uint8Array(created.rawId);
}

type Build = {
	credentialId?: BufferSource | "user-pick" | null;
	onCredentialCreated?: () => Promise<Hex | null>;
	prepareUserOperation?: (op: Record<string, unknown>) => Promise<unknown>;
};

/**
 * A provider whose operations go through `submitUserOperation`, so each one is prepared AND
 * signed by the passkey, as the stock wallet-api injection does.
 */
function buildProvider(
	preference: PasskeyDevicePreference | undefined,
	build: Build = {},
) {
	const { transport } = createMockTransport({ code: "0xabcd" });
	const { bundler } = createMockBundler();
	if (build.prepareUserOperation)
		(
			bundler as unknown as {
				prepareUserOperation: Build["prepareUserOperation"];
			}
		).prepareUserOperation = build.prepareUserOperation;
	const submitUserOperation = vi.fn(async () => `0x${"ab".repeat(32)}` as Hex);
	const onCredentialSignedIn = vi.fn(async () => true as const);
	const injection = createMockInjection(mock.authenticator, {
		credentialId: build.credentialId as BufferSource | null,
		submitUserOperation,
		onCredentialSignedIn,
		...(build.onCredentialCreated
			? { onCredentialCreated: build.onCredentialCreated }
			: {}),
	});
	const { gianoProvider } = createGianoProvider({
		initialChainId: TEST_CHAIN_ID,
		bundlers: { [TEST_CHAIN_ID]: bundler },
		chains: [testChain],
		transports: { [TEST_CHAIN_ID]: transport },
		injection,
		factoryAddresses: { [TEST_CHAIN_ID]: FACTORY_ADDRESS },
		logger: silentLogger,
		...(preference === undefined
			? {}
			: { passkeyDevicePreference: preference }),
	});
	return { provider: gianoProvider, submitUserOperation, onCredentialSignedIn };
}

const sendTransaction = (provider: GianoProvider, data: Hex = "0x") =>
	provider.request({
		method: "eth_sendTransaction",
		params: [{ to: OTHER, value: "0x0", data }] as never,
	});

describe("registration and sign-in through createGianoProvider (1.2)", () => {
	it("hints the registration ceremony of eth_requestAccounts and keeps its challenge, RP, verification and attachment", async () => {
		const seen: Record<string, Record<string, unknown>> = {};
		for (const preference of MODES) {
			create.mockClear();
			get.mockClear();
			const { provider } = buildProvider(preference);
			const [address] = await provider.request({
				method: "eth_requestAccounts",
			});
			expect(address.toLowerCase()).toBe(WALLET_ADDRESS.toLowerCase());
			// One registration, and no sign-in ceremony on top of it.
			expect(create).toHaveBeenCalledTimes(1);
			expect(get).not.toHaveBeenCalled();
			const options = createOptions(0);
			expectHint(options, preference);
			expect(bytes(options.challenge)).toEqual(INJECTION_CHALLENGE);
			expect(options.rp.id).toBe("localhost");
			expect(options.authenticatorSelection).toMatchObject({
				userVerification: "required",
				residentKey: "required",
			});
			expect(options.authenticatorSelection).not.toHaveProperty(
				"authenticatorAttachment",
			);
			seen[preference] = options;
		}
		// The only difference between the modes is the hint (the user handle is random per wallet).
		const { hints, user: _preferredUser, ...preferred } = seen["prefer-mobile"];
		const { user: _defaultUser, ...fallback } = seen["browser-default"];
		expect(hints).toEqual(["hybrid"]);
		expect(preferred).toEqual(fallback);
	});

	it("omitting the preference behaves as browser-default", async () => {
		const { provider } = buildProvider(undefined);
		await provider.request({ method: "eth_requestAccounts" });
		expect(createOptions(0)).not.toHaveProperty("hints");
	});

	it("hints a selected-credential sign-in and keeps the challenge, verification and allowed credential", async () => {
		const seen: Record<string, Record<string, unknown>> = {};
		for (const preference of MODES) {
			const credentialId = await preRegister();
			get.mockClear();
			const { provider, onCredentialSignedIn } = buildProvider(preference, {
				credentialId,
			});
			await provider.request({ method: "eth_requestAccounts" });
			expect(get).toHaveBeenCalledTimes(1);
			expect(create).not.toHaveBeenCalled();
			expect(onCredentialSignedIn).toHaveBeenCalledOnce();
			const options = getOptions(0);
			expectHint(options, preference);
			expect(bytes(options.challenge)).toEqual(INJECTION_CHALLENGE);
			expect(options.userVerification).toBe("required");
			expect(options.allowCredentials).toEqual([
				{ type: "public-key", id: credentialId },
			]);
			// No transport narrowing: the preference never chooses the authenticator.
			expect(options.allowCredentials?.[0]).not.toHaveProperty("transports");
			seen[preference] = { ...options, allowCredentials: undefined };
		}
		const { hints, ...preferred } = seen["prefer-mobile"];
		expect(hints).toEqual(["hybrid"]);
		expect(preferred).toEqual(seen["browser-default"]);
	});

	it("hints a discoverable sign-in and lists no credential", async () => {
		for (const preference of MODES) {
			await preRegister();
			get.mockClear();
			const { provider } = buildProvider(preference, {
				credentialId: "user-pick",
			});
			await provider.request({ method: "eth_requestAccounts" });
			expect(get).toHaveBeenCalledTimes(1);
			const options = getOptions(0);
			expectHint(options, preference);
			expect(bytes(options.challenge)).toEqual(INJECTION_CHALLENGE);
			expect(options.userVerification).toBe("required");
			expect(options.allowCredentials).toBeUndefined();
			expect(options).not.toHaveProperty("rpId");
		}
	});

	it("hints the wallet-api injection's discoverable sign-in in prefer-mobile mode only", async () => {
		for (const preference of MODES) {
			await preRegister();
			get.mockClear();
			const challenge = new Uint8Array(32).fill(5);
			const fetchImpl = vi.fn(async (url: string) => {
				if (String(url).endsWith("/v1/webauthn/options"))
					return {
						ok: true,
						status: 200,
						json: async () => ({ challenge: toBase64Url(challenge) }),
					};
				return {
					ok: true,
					status: 200,
					json: async () => ({
						walletAddress: WALLET_ADDRESS,
						externalUserId: "u",
						credentialId: "c",
						session: { token: "t" },
					}),
				};
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "u",
				passkeyDevicePreference: preference,
				fetch: fetchImpl as never,
			});
			const signedIn = await injection.signInWithExistingPasskey();
			// What the caller learns is the account, the user and the credential id it already had —
			// nothing about which authenticator answered.
			expect(signedIn).toEqual({
				walletAddress: WALLET_ADDRESS,
				externalUserId: "u",
				credentialId: "c",
			});
			expect(get).toHaveBeenCalledTimes(1);
			const options = getOptions(0);
			expectHint(options, preference);
			expect(bytes(options.challenge)).toEqual(challenge);
			expect(options.userVerification).toBe("required");
			expect(options).not.toHaveProperty("allowCredentials");
		}
	});

	it("follows the cancellation path after one prompt, without retrying or falling back to registration", async () => {
		const cancelled = () => new DOMException("cancelled", "NotAllowedError");
		// sign-in
		const credentialId = await preRegister();
		get.mockImplementation(async () => {
			throw cancelled();
		});
		const signIn = buildProvider("prefer-mobile", { credentialId });
		await expect(
			signIn.provider.request({ method: "eth_requestAccounts" }),
		).rejects.toThrow("Invalid credential");
		expect(get).toHaveBeenCalledTimes(1);
		expect(getOptions(0).hints).toEqual(["hybrid"]);
		expect(create).not.toHaveBeenCalled();
		expect(signIn.onCredentialSignedIn).not.toHaveBeenCalled();
		expect(signIn.provider.getSmartAccount()).toBeNull();

		// registration
		create.mockImplementation(async () => {
			throw cancelled();
		});
		const register = buildProvider("prefer-mobile");
		await expect(
			register.provider.request({ method: "eth_requestAccounts" }),
		).rejects.toThrow();
		expect(create).toHaveBeenCalledTimes(1);
		expect(get).toHaveBeenCalledTimes(1);
		expect(register.provider.getSmartAccount()).toBeNull();

		// a signature on a restored account
		get.mockClear();
		const restored = buildProvider("prefer-mobile", { credentialId });
		await restored.provider.request({
			method: "giano_restoreAccount",
			params: [],
		});
		const address = (
			await restored.provider.request({ method: "eth_accounts" })
		)[0];
		await expect(
			restored.provider.request({
				method: "personal_sign",
				params: ["hi", address] as never,
			}),
		).rejects.toThrow();
		expect(get).toHaveBeenCalledTimes(1);
	});
});

describe("every signature through the provider (1.3)", () => {
	type Connect =
		| "register"
		| "register-handler-address"
		| "sign-in"
		| "restore";

	async function connected(preference: PasskeyDevicePreference, how: Connect) {
		const credentialId =
			how === "sign-in" || how === "restore" ? await preRegister() : null;
		const built = buildProvider(preference, {
			credentialId,
			...(how === "register-handler-address"
				? { onCredentialCreated: async () => WALLET_ADDRESS }
				: {}),
		});
		const [address] = (await built.provider.request({
			method:
				how === "restore" ? "giano_restoreAccount" : "eth_requestAccounts",
			params: [],
		} as never)) as string[];
		get.mockClear();
		create.mockClear();
		return { ...built, address: address as Hex };
	}

	it("restores a session without any passkey ceremony, in either mode", async () => {
		for (const preference of MODES) {
			const credentialId = await preRegister();
			get.mockClear();
			create.mockClear();
			const { provider } = buildProvider(preference, { credentialId });
			const [address] = await provider.request({
				method: "giano_restoreAccount",
				params: [],
			});
			expect(address.toLowerCase()).toBe(WALLET_ADDRESS.toLowerCase());
			expect(get).not.toHaveBeenCalled();
			expect(create).not.toHaveBeenCalled();
		}
	});

	it("carries the preference into the first signature of every kind of session", async () => {
		for (const preference of MODES)
			for (const how of [
				"register",
				"register-handler-address",
				"sign-in",
				"restore",
			] as const) {
				const { provider, submitUserOperation } = await connected(
					preference,
					how,
				);
				await sendTransaction(provider);
				expect(submitUserOperation).toHaveBeenCalledOnce();
				expect(get, `${preference} / ${how}`).toHaveBeenCalledTimes(1);
				expectHint(getOptions(0), preference);
				expect(getOptions(0).userVerification).toBe("required");
			}
	});

	it("hints transaction, message, typed-data, raw-operation, authenticated-read and owner-management signatures", async () => {
		const typedData = {
			domain: {
				name: "X",
				version: "1",
				chainId: TEST_CHAIN_ID,
				verifyingContract: WALLET_ADDRESS,
			},
			types: { Msg: [{ name: "v", type: "string" }] },
			primaryType: "Msg",
			message: { v: "hi" },
		};
		const byMode: Record<string, Record<string, Record<string, unknown>>> = {};
		for (const preference of MODES) {
			const { provider, address } = await connected(preference, "restore");
			// The passkey this session restored: the one registered last.
			const owner = mock.authenticator.list().at(-1);
			if (!owner) throw new Error("expected a registered passkey");
			const signatures: Record<string, () => Promise<unknown>> = {
				eth_sendTransaction: () => sendTransaction(provider),
				personal_sign: () =>
					provider.request({
						method: "personal_sign",
						params: ["hello", address] as never,
					}),
				eth_sign: () =>
					provider.request({
						method: "eth_sign",
						params: [address, `0x${"ab".repeat(32)}`] as never,
					}),
				eth_signTypedData_v4: () =>
					provider.request({
						method: "eth_signTypedData_v4",
						params: [address, JSON.stringify(typedData)] as never,
					}),
				giano_signUserOperation: async () => {
					const prepared = await provider.request({
						method: "giano_prepareUserOperation",
						params: [[{ to: OTHER, value: 0n, data: "0x" }]] as never,
					});
					// Preparing alone raises no prompt: only the signature does.
					expect(get).not.toHaveBeenCalled();
					return provider.request({
						method: "giano_signUserOperation",
						params: [prepared] as never,
					});
				},
				giano_signedCall: () =>
					provider.request({
						method: "giano_signedCall",
						params: [{ to: OTHER, data: "0xabcd" }] as never,
					}),
				// The wallet's self-call that authorises a new owner: an existing owner's signature.
				"owner-management": () =>
					provider.request({
						method: "eth_sendTransaction",
						params: [
							{
								to: address,
								value: "0x0",
								data: encodeAddOwnerPublicKey(
									toHex(owner.x, { size: 32 }),
									toHex(owner.y, { size: 32 }),
								),
							},
						] as never,
					}),
			};
			byMode[preference] = {};
			for (const [name, sign] of Object.entries(signatures)) {
				get.mockClear();
				await expect(sign(), name).resolves.toMatch(/^0x/);
				expect(get, name).toHaveBeenCalledTimes(1);
				const options = getOptions(0);
				expectHint(options, preference);
				expect(options.userVerification, name).toBe("required");
				// The signing credential stays the only one allowed, with no transport narrowing.
				expect(options.allowCredentials, name).toHaveLength(1);
				expect(bytes(options.allowCredentials?.[0].id as BufferSource)).toEqual(
					new Uint8Array(owner.rawId),
				);
				expect(options.allowCredentials?.[0], name).not.toHaveProperty(
					"transports",
				);
				expect(bytes(options.challenge).length, name).toBeGreaterThan(0);
				byMode[preference][name] = { ...options, challenge: undefined };
			}
		}
		// The hint is the only difference: same RP, verification and credential descriptor shape.
		for (const name of Object.keys(byMode["browser-default"])) {
			const {
				hints,
				allowCredentials: _a,
				...preferred
			} = byMode["prefer-mobile"][name];
			const { allowCredentials: _b, ...fallback } =
				byMode["browser-default"][name];
			expect(hints, name).toEqual(["hybrid"]);
			expect(preferred, name).toEqual(fallback);
		}
	});

	it("raises no prompt when sponsorship refuses the operation while it is prepared", async () => {
		const credentialId = await preRegister();
		const { provider, submitUserOperation } = buildProvider("prefer-mobile", {
			credentialId,
			prepareUserOperation: async () => {
				throw new Error("sponsorship refused: not allowlisted");
			},
		});
		await provider.request({ method: "giano_restoreAccount", params: [] });
		get.mockClear();
		await expect(sendTransaction(provider)).rejects.toThrow(
			/sponsorship refused/,
		);
		expect(get).not.toHaveBeenCalled();
		expect(create).not.toHaveBeenCalled();
		expect(submitUserOperation).not.toHaveBeenCalled();
	});
});

describe("enrollment stays on the intended device (1.4)", () => {
	/** A wallet-api that hands out a registration challenge and echoes the deposited key. */
	function managementApi() {
		const challenge = new Uint8Array(32).fill(7);
		const claimPendingAddition = vi.fn(async () => ({
			rpId: "localhost",
			challenge: toBase64Url(challenge),
			pendingAdditionId: "slot-1",
			walletAddress: WALLET_ADDRESS,
		}));
		const fillPendingAddition = vi.fn(
			async (_route: unknown, raw: { rawId: ArrayBuffer }) => ({
				ok: true as const,
				publicKey: mock.authenticator.getPublicKeyXY(raw.rawId),
			}),
		);
		const api = {
			claimPendingAddition,
			fillPendingAddition,
		} as unknown as WalletManagementApi;
		return { api, challenge, fillPendingAddition };
	}

	it("registers the new passkey without the hint on the same-device and claim paths, even beside a prefer-mobile provider, and the owner's authorisation is hinted", async () => {
		// The authorising device's provider prefers a phone; the enrollment must not inherit it.
		const credentialId = await preRegister();
		const { provider, address } = await (async () => {
			const built = buildProvider("prefer-mobile", { credentialId });
			const [restored] = await built.provider.request({
				method: "giano_restoreAccount",
				params: [],
			});
			return { ...built, address: restored as Hex };
		})();

		for (const route of [
			{ claimCode: "CLAIM-CODE" }, // same-device (WM-14) and a claim on the new device
			{ inviteToken: "INVITE-TOKEN" }, // a member invite's claim
		]) {
			create.mockClear();
			get.mockClear();
			const { api, challenge, fillPendingAddition } = managementApi();
			const deposited = await depositPasskeyIntoPendingAddition({
				api,
				...route,
				userId: new Uint8Array(32).fill(1),
				userName: "Giano",
			});
			expect(create).toHaveBeenCalledTimes(1);
			expect(get).not.toHaveBeenCalled();
			const options = createOptions(0);
			expect(options).not.toHaveProperty("hints");
			expect(bytes(options.challenge)).toEqual(challenge);
			expect(options.authenticatorSelection).toMatchObject({
				userVerification: "required",
				residentKey: "required",
			});
			expect(options.authenticatorSelection).not.toHaveProperty(
				"authenticatorAttachment",
			);
			expect(fillPendingAddition).toHaveBeenCalledOnce();
			// The fingerprint the user compares is still the one of the key this device created.
			expect(deposited.fingerprint).toBe(
				ownerFingerprint(
					publicKeyOwnerBytes(deposited.publicKey.x, deposited.publicKey.y),
				),
			);

			// The existing owner's signature that authorises the addition follows the preference.
			await provider.request({
				method: "eth_sendTransaction",
				params: [
					{
						to: address,
						value: "0x0",
						data: encodeAddOwnerPublicKey(
							deposited.publicKey.x,
							deposited.publicKey.y,
						),
					},
				] as never,
			});
			expect(create).toHaveBeenCalledTimes(1);
			expect(get).toHaveBeenCalledTimes(1);
			expect(getOptions(0).hints).toEqual(["hybrid"]);
		}
	});
});
