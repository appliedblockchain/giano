import { getAddress } from "viem";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	assertCredentialInfo,
	assertDecodedUserId,
	assertHex,
	assertHexAddress,
	assertHexHash,
	assertNonEmptyBufferSource,
	assertXYVector,
	createWalletApiInjection,
	DEFAULT_CREDENTIAL_MEDIATION_REQUIREMENT,
	DEFAULT_RESIDENT_KEY_REQUIREMENT,
	DEFAULT_USER_VERIFICATION_REQUIREMENT,
	type GianoProviderInjection,
	isBufferSource,
	isGianoProviderInjection,
	isNonEmptyBufferSource,
	isSessionEndedError,
	SessionEndedError,
} from "../src/provider-injection";
import { withValidation } from "../src/provider-injection/_with-validation";
import { assertBaseCredentialInfo } from "../src/provider-injection/types/credential-info/base-credential-info";
import { assertCredentialMediationRequirement } from "../src/provider-injection/types/credential-info/credential-mediation-requirement";
import { assertResidentKeyRequirement } from "../src/provider-injection/types/credential-info/resident-key-requirement";
import { assertUserVerificationRequirement } from "../src/provider-injection/types/credential-info/user-verification-requirement";
import {
	getHexAssertionLength,
	getHexAssertionLengthMessage,
} from "../src/provider-injection/types/hex/length";
import {
	fromBase64Url,
	serializeAuthenticationCredential,
	serializeRegistrationCredential,
	serializeUserOperation,
	toBase64Url,
} from "../src/provider-injection/wallet-api/serialization";
import { createMockInjection, FACTORY_ADDRESS } from "./helpers";
import {
	type InstalledWebAuthnMock,
	installWebAuthnMock,
	MockAuthenticator,
} from "./webauthn-mock";

const HEX32 = `0x${"ab".repeat(32)}` as const;
const ADDR = "0x000000000000000000000000000000000000abcd" as const;

// ---------------------------------------------------------------------------
// hex assertions
// ---------------------------------------------------------------------------

describe("hex assertions", () => {
	it("assertHex accepts valid hex and enforces length", () => {
		expect(() => assertHex("0xabcd")).not.toThrow();
		expect(() => assertHex(HEX32, { bytes: 32 })).not.toThrow();
		expect(() => assertHex("0xabcd", { digits: 4 })).not.toThrow();
		expect(() =>
			assertHex("0xabcd", { bytes: 32, descriptor: "thing" }),
		).toThrow(/thing must be a valid 32-byte hex/);
		expect(() => assertHex("nothex")).toThrow(/valid hex/);
		expect(() => assertHex(123)).toThrow();
	});

	it("assertHexAddress and assertHexHash enforce 20/32 bytes", () => {
		expect(() => assertHexAddress(ADDR)).not.toThrow();
		expect(() => assertHexAddress(HEX32)).toThrow();
		expect(() => assertHexHash(HEX32)).not.toThrow();
		expect(() => assertHexHash(ADDR)).toThrow();
	});

	it("getHexAssertionLength handles digits, bytes, none and bad input", () => {
		expect(getHexAssertionLength({ digits: 8 })).toEqual({
			digits: 8,
			originalUnit: "digit",
		});
		expect(getHexAssertionLength({ bytes: 4 })).toEqual({
			digits: 8,
			originalUnit: "byte",
		});
		expect(getHexAssertionLength({})).toBeUndefined();
		expect(() => getHexAssertionLength({ digits: "x" as never })).toThrow(
			/digits.*number/,
		);
		expect(() => getHexAssertionLength({ bytes: "x" as never })).toThrow(
			/bytes.*number/,
		);
	});

	it("getHexAssertionLengthMessage formats units", () => {
		expect(getHexAssertionLengthMessage(undefined)).toBe("hex");
		expect(
			getHexAssertionLengthMessage({ digits: 8, originalUnit: "digit" }),
		).toBe("8-digit hex");
		expect(
			getHexAssertionLengthMessage({ digits: 8, originalUnit: "byte" }),
		).toBe("4-byte hex");
	});
});

// ---------------------------------------------------------------------------
// buffer source
// ---------------------------------------------------------------------------

describe("BufferSource guards", () => {
	it("recognises typed arrays, ArrayBuffer and DataView", () => {
		expect(isBufferSource(new Uint8Array(1))).toBe(true);
		expect(isBufferSource(new ArrayBuffer(1))).toBe(true);
		expect(isBufferSource(new DataView(new ArrayBuffer(1)))).toBe(true);
		expect(isBufferSource(new Float64Array(1))).toBe(true);
		expect(isBufferSource("nope")).toBe(false);
	});

	it("distinguishes empty from non-empty", () => {
		expect(isNonEmptyBufferSource(new Uint8Array(0))).toBe(false);
		expect(isNonEmptyBufferSource(new Uint8Array(1))).toBe(true);
		expect(() =>
			assertNonEmptyBufferSource(new Uint8Array(0), {
				descriptor: "challenge",
			}),
		).toThrow(/challenge.*non-empty BufferSource/);
		expect(() => assertNonEmptyBufferSource("x")).toThrow(
			/non-empty BufferSource/,
		);
	});
});

// ---------------------------------------------------------------------------
// xy vector + decoded user id
// ---------------------------------------------------------------------------

describe("assertXYVector", () => {
	it("requires two 32-byte hex coordinates", () => {
		expect(() => assertXYVector({ x: HEX32, y: HEX32 })).not.toThrow();
		expect(() => assertXYVector(null)).toThrow(/must be an object/);
		expect(() => assertXYVector({ x: "0x00", y: HEX32 })).toThrow(
			/X-coordinate/,
		);
	});
});

describe("assertDecodedUserId", () => {
	// No chainId field: the handle is chain-independent by design (MC-78).
	const valid = { userId: "abc", walletFactoryAddress: ADDR, chainType: 0 };
	it("accepts a well-formed decoded id", () => {
		expect(() => assertDecodedUserId(valid)).not.toThrow();
	});
	it("rejects malformed ids", () => {
		expect(() => assertDecodedUserId(null)).toThrow(/must be an object/);
		expect(() => assertDecodedUserId({ ...valid, userId: "" })).toThrow(
			/userId/,
		);
		expect(() =>
			assertDecodedUserId({ ...valid, walletFactoryAddress: "0x00" }),
		).toThrow(/walletFactoryAddress/);
		expect(() => assertDecodedUserId({ ...valid, chainType: 99 })).toThrow(
			/chainType/,
		);
	});
});

// ---------------------------------------------------------------------------
// credential info requirements
// ---------------------------------------------------------------------------

describe("requirement literals", () => {
	it("validate mediation / resident-key / user-verification enums", () => {
		expect(() => assertCredentialMediationRequirement("silent")).not.toThrow();
		expect(() => assertCredentialMediationRequirement("bogus")).toThrow(
			/Credential Mediation/,
		);
		expect(() =>
			assertCredentialMediationRequirement("bogus", { descriptor: "m" }),
		).toThrow(/^m must be/);
		expect(() => assertResidentKeyRequirement("preferred")).not.toThrow();
		expect(() => assertResidentKeyRequirement("bogus")).toThrow(/Resident Key/);
		expect(() => assertUserVerificationRequirement("required")).not.toThrow();
		expect(() => assertUserVerificationRequirement("bogus")).toThrow(
			/User Verification/,
		);
		// Giano requires user verification end to end (G4): weaker requests are refused up front.
		expect(() => assertUserVerificationRequirement("preferred")).toThrow(
			/requires user verification/,
		);
		expect(() => assertUserVerificationRequirement("discouraged")).toThrow(
			/requires user verification/,
		);
	});

	it("exposes sane defaults", () => {
		expect(DEFAULT_CREDENTIAL_MEDIATION_REQUIREMENT).toBe("optional");
		// 'required', not 'preferred': silent account restore and discoverable sign-in depend
		// on every credential being discoverable (WK-20; commit ba729c8).
		expect(DEFAULT_RESIDENT_KEY_REQUIREMENT).toBe("required");
		expect(DEFAULT_USER_VERIFICATION_REQUIREMENT).toBe("required");
	});
});

describe("assertBaseCredentialInfo / assertCredentialInfo", () => {
	const challenge = new Uint8Array([1, 2, 3]);
	it("validates the base shape", () => {
		expect(() => assertBaseCredentialInfo({ challenge })).not.toThrow();
		expect(() =>
			assertBaseCredentialInfo({
				challenge,
				userVerification: "required",
				mediation: "silent",
			}),
		).not.toThrow();
		expect(() => assertBaseCredentialInfo(null)).toThrow(/must be an object/);
		expect(() =>
			assertBaseCredentialInfo({ challenge, userVerification: "bad" }),
		).toThrow();
		expect(() =>
			assertBaseCredentialInfo({ challenge, mediation: "bad" }),
		).toThrow();
		expect(() => assertBaseCredentialInfo({})).toThrow(/challenge/);
	});

	it("validates an optional smart account address", () => {
		const address = getAddress("0x5a0b54d5dc17e0aadc383d2db43b0a0d3e029c4c");
		// The same address with the case of its first letter flipped: a broken checksum.
		const firstLetter = address.slice(2).search(/[a-fA-F]/) + 2;
		const flipped = address[firstLetter];
		const badChecksum = `${address.slice(0, firstLetter)}${
			flipped === flipped.toLowerCase()
				? flipped.toUpperCase()
				: flipped.toLowerCase()
		}${address.slice(firstLetter + 1)}`;
		expect(() =>
			assertBaseCredentialInfo({ challenge, address }),
		).not.toThrow();
		expect(() =>
			assertBaseCredentialInfo({ challenge, address: address.toLowerCase() }),
		).not.toThrow();
		// A mixed-case address with a wrong EIP-55 checksum is a typo, not an address.
		expect(() =>
			assertBaseCredentialInfo({ challenge, address: badChecksum }),
		).toThrow(/address/);
		expect(() =>
			assertBaseCredentialInfo({ challenge, address: "0x1234" }),
		).toThrow(/address/);
		expect(() => assertBaseCredentialInfo({ challenge, address: 42 })).toThrow(
			/address/,
		);
	});

	it("accepts an address only for an existing credential", () => {
		const address = "0x5a0b54d5dc17e0aadc383d2db43b0a0d3e029c4c";
		expect(() =>
			assertCredentialInfo({
				challenge,
				credentialId: new Uint8Array([1]),
				address,
			}),
		).not.toThrow();
		expect(() =>
			assertCredentialInfo({ challenge, credentialId: "user-pick", address }),
		).not.toThrow();
		expect(() =>
			assertCredentialInfo({ challenge, credentialId: null, address }),
		).toThrow(/applies only to an existing credential/);
	});

	it("validates every credentialId variant", () => {
		expect(() =>
			assertCredentialInfo({ challenge, credentialId: null }),
		).not.toThrow();
		expect(() =>
			assertCredentialInfo({
				challenge,
				credentialId: null,
				residentKey: "required",
			}),
		).not.toThrow();
		expect(() =>
			assertCredentialInfo({
				challenge,
				credentialId: null,
				residentKey: "bad",
			}),
		).toThrow(/residentKey/);
		expect(() =>
			assertCredentialInfo({ challenge, credentialId: "user-pick" }),
		).not.toThrow();
		expect(() =>
			assertCredentialInfo({ challenge, credentialId: new Uint8Array([1]) }),
		).not.toThrow();
		expect(() =>
			assertCredentialInfo({
				challenge,
				credentialId: [new Uint8Array([1]), new Uint8Array([2])],
			}),
		).not.toThrow();
		expect(() => assertCredentialInfo({ challenge, credentialId: 42 })).toThrow(
			/credentialId/,
		);
		expect(() => assertCredentialInfo(null)).toThrow(/must be an object/);
	});
});

// ---------------------------------------------------------------------------
// injection guard + withValidation
// ---------------------------------------------------------------------------

describe("isGianoProviderInjection", () => {
	let mock: InstalledWebAuthnMock;
	beforeEach(() => (mock = installWebAuthnMock()));
	afterEach(() => mock.uninstall());

	it("accepts a complete injection and rejects incomplete ones", () => {
		const injection = createMockInjection(mock.authenticator);
		expect(isGianoProviderInjection(injection)).toBe(true);
		expect(isGianoProviderInjection(null)).toBe(false);
		expect(
			isGianoProviderInjection({ ...injection, encodeUserId: undefined }),
		).toBe(false);
		// submitUserOperation is optional
		expect(
			isGianoProviderInjection({
				...injection,
				submitUserOperation: undefined,
			}),
		).toBe(true);
		expect(
			isGianoProviderInjection({ ...injection, submitUserOperation: "x" }),
		).toBe(false);
	});
});

describe("withValidation", () => {
	let mock: InstalledWebAuthnMock;
	beforeEach(() => (mock = installWebAuthnMock()));
	afterEach(() => mock.uninstall());

	it("throws on an invalid implementation", () => {
		expect(() => withValidation({} as never)).toThrow(
			/Invalid Giano provider injection/,
		);
	});

	it("leaves optional undefined hooks undefined and wraps the rest", async () => {
		const injection = createMockInjection(mock.authenticator); // no submitUserOperation
		const wrapped = withValidation(injection);
		expect(wrapped.submitUserOperation).toBeUndefined();
		expect(await wrapped.getNameForCredential()).toBe("Test Passkey");
		expect(wrapped.implementation).toBe(injection);
	});

	it("enforces each hook contract on the wrapped result", async () => {
		const base = createMockInjection(mock.authenticator);
		// withValidation's inferred type collapses hook signatures; cast back to the interface.
		const wrapped = withValidation({
			...base,
			getNameForCredential: () => "",
			onCredentialCreated: async () => "0xnotanaddress" as never,
			onCredentialSignedIn: async () => "yes" as never,
			submitUserOperation: async () => "0xshort" as never,
		}) as unknown as GianoProviderInjection;
		await expect(wrapped.getNameForCredential()).rejects.toThrow(
			/non-empty string/,
		);
		await expect(
			wrapped.onCredentialCreated("n", new Uint8Array([1]), {} as never),
		).rejects.toThrow(/wallet address/);
		await expect(wrapped.onCredentialSignedIn({} as never)).rejects.toThrow(
			/signed-in wallet address/,
		);
		if (!wrapped.submitUserOperation)
			throw new Error("the wrapped injection has no submitUserOperation");
		await expect(wrapped.submitUserOperation({} as never, 1)).rejects.toThrow(
			/User operation hash/,
		);
	});

	it("passes valid hook returns through, including a null onCredentialCreated and onCredentialKey", async () => {
		const wrapped = withValidation(
			createMockInjection(mock.authenticator),
		) as unknown as GianoProviderInjection;
		expect(
			await wrapped.onCredentialCreated("n", new Uint8Array([1]), {} as never),
		).toBeNull();
		expect(
			await wrapped.onCredentialKey(new Uint8Array([1]).buffer, {
				x: HEX32,
				y: HEX32,
			}),
		).toBeUndefined();
		expect(await wrapped.decodeUserId(new Uint8Array([1]))).toMatchObject({
			chainType: 0,
		});
	});
});

// ---------------------------------------------------------------------------
// wallet-api serialization
// ---------------------------------------------------------------------------

describe("base64url", () => {
	it("round-trips arbitrary bytes without padding", () => {
		const bytes = new Uint8Array([0, 1, 2, 250, 255, 128, 64]);
		const encoded = toBase64Url(bytes);
		expect(encoded).not.toMatch(/[+/=]/);
		expect([...fromBase64Url(encoded)]).toEqual([...bytes]);
	});

	it.each([0, 1, 2, 3, 4, 5, 32, 65])(
		"round-trips %i bytes, covering each padding length",
		(length) => {
			const bytes = Uint8Array.from({ length }, (_, i) => (i * 37 + 251) % 256);
			const encoded = toBase64Url(bytes);
			expect(encoded).toMatch(/^[A-Za-z0-9_-]*$/);
			expect([...fromBase64Url(encoded)]).toEqual([...bytes]);
		},
	);

	it("uses the URL-safe alphabet", () => {
		expect(toBase64Url(Uint8Array.of(0xfb, 0xff))).toBe("-_8");
	});
});

describe("credential serialization (real mock credentials)", () => {
	it("serializes a registration credential to WebAuthn JSON", async () => {
		const authenticator = new MockAuthenticator();
		const credential = await authenticator.create({
			publicKey: {
				rp: { id: "localhost", name: "g" },
				user: { id: new Uint8Array([1]), name: "a", displayName: "a" },
				challenge: new Uint8Array([1, 2]),
				pubKeyCredParams: [],
			},
		} as CredentialCreationOptions);
		const json = serializeRegistrationCredential(credential);
		expect(json.type).toBe("public-key");
		expect(json.response.attestationObject).toMatch(/^[A-Za-z0-9_-]+$/);
		expect(json.response.transports).toEqual(["internal"]);
		expect(json.authenticatorAttachment).toBe("platform");
	});

	it("serializes an authentication credential to WebAuthn JSON", async () => {
		const authenticator = new MockAuthenticator();
		const created = await authenticator.create({
			publicKey: {
				rp: { id: "localhost", name: "g" },
				user: { id: new Uint8Array([1]), name: "a", displayName: "a" },
				challenge: new Uint8Array([1]),
				pubKeyCredParams: [],
			},
		} as CredentialCreationOptions);
		const assertion = await authenticator.get({
			publicKey: {
				challenge: new Uint8Array([2]),
				allowCredentials: [{ type: "public-key", id: created.rawId }],
			},
		} as CredentialRequestOptions);
		const json = serializeAuthenticationCredential(assertion);
		expect(json.response.authenticatorData).toMatch(/^[A-Za-z0-9_-]+$/);
		expect(json.response.signature).toMatch(/^[A-Za-z0-9_-]+$/);
		expect(json.response.userHandle).toBeTypeOf("string");
	});

	it("serializes a user operation to hex quantities and includes factory/paymaster only when present", () => {
		const base = {
			sender: ADDR,
			nonce: 1n,
			callData: "0xabcd",
			callGasLimit: 100n,
			verificationGasLimit: 200n,
			preVerificationGas: 300n,
			maxFeePerGas: 400n,
			maxPriorityFeePerGas: 500n,
			signature: "0xsig",
		};
		const plain = serializeUserOperation({ ...base });
		expect(plain.nonce).toBe("0x1");
		expect(plain.callGasLimit).toBe("0x64");
		expect("factory" in plain).toBe(false);
		expect("paymaster" in plain).toBe(false);

		const full = serializeUserOperation({
			...base,
			factory: ADDR,
			factoryData: "0xdead",
			paymaster: ADDR,
			paymasterData: "0xbeef",
			paymasterVerificationGasLimit: 10n,
			paymasterPostOpGasLimit: 20n,
		});
		expect(full.factory).toBe(ADDR);
		expect(full.paymaster).toBe(ADDR);
		expect(full.paymasterVerificationGasLimit).toBe("0xa");
	});
});

// ---------------------------------------------------------------------------
// createWalletApiInjection
// ---------------------------------------------------------------------------

describe("createWalletApiInjection", () => {
	const makeFetch = (routes: Record<string, unknown>) =>
		vi.fn(async (url: string) => {
			const path = url.split("?")[0];
			const key = Object.keys(routes).find((route) => path.endsWith(route));
			if (key === undefined)
				return {
					ok: false,
					status: 404,
					json: async () => ({ message: "not found" }),
				} as Response;
			return {
				ok: true,
				status: 200,
				json: async () => routes[key],
			} as Response;
		});

	it("exposes session helpers and defaults", () => {
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api/",
			externalUserId: "u1",
		});
		expect(injection.getSessionToken()).toBeNull();
		expect(injection.getNameForCredential()).toBe("Giano Passkey");
	});

	it("gets credential info, registers, signs in, fetches keys and submits userops", async () => {
		const authenticator = new MockAuthenticator();
		const created = await authenticator.create({
			publicKey: {
				rp: { id: "localhost", name: "g" },
				user: { id: new Uint8Array([1]), name: "a", displayName: "a" },
				challenge: new Uint8Array([1]),
				pubKeyCredParams: [],
			},
		} as CredentialCreationOptions);
		const { x, y } = authenticator.getPublicKeyXY(created.rawId);
		const credIdParam = encodeURIComponent(
			toBase64Url(new Uint8Array(created.rawId)),
		);

		const onSessionChanged = vi.fn();
		const fetchImpl = makeFetch({
			"/v1/webauthn/options": {
				kind: "authentication",
				challenge: toBase64Url(new Uint8Array([9, 9, 9])),
				credentialIds: [toBase64Url(new Uint8Array([7, 7]))],
			},
			"/v1/webauthn/registration/verify": {
				walletAddress: ADDR,
				session: { token: "tok-reg" },
			},
			"/v1/webauthn/authentication/verify": {
				verified: true,
				session: { token: "tok-auth" },
			},
			[`/v1/me/credentials/${credIdParam}/public-key`]: { x, y },
			"/v1/userops": { userOperationHash: HEX32 },
		});

		const grant = vi.fn(async () => ({ "x-grant": "yes" }));
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "user-1",
			getRegistrationGrant: grant,
			onSessionChanged,
			fetch: fetchImpl as never,
		});

		const info = await injection.getCredentialInfo();
		expect(info.credentialId).toBeInstanceOf(Uint8Array);
		expect(grant).toHaveBeenCalled();

		expect(
			await injection.onCredentialCreated(
				"n",
				new Uint8Array([1]),
				created as never,
			),
		).toBeNull();
		expect(injection.getSessionToken()).toBe("tok-reg");
		expect(onSessionChanged).toHaveBeenCalledWith("tok-reg");

		const assertion = await authenticator.get({
			publicKey: {
				challenge: new Uint8Array([3]),
				allowCredentials: [{ type: "public-key", id: created.rawId }],
			},
		} as CredentialRequestOptions);
		expect(await injection.onCredentialSignedIn(assertion)).toBe(true);
		expect(injection.getSessionToken()).toBe("tok-auth");

		const key = await injection.getPublicKeyByCredentialId(created.rawId);
		expect(key).toEqual({ x, y });

		if (!injection.submitUserOperation)
			throw new Error("the injection has no submitUserOperation");
		const hash = await injection.submitUserOperation(
			{
				sender: ADDR,
				nonce: 0n,
				callData: "0x",
				callGasLimit: 1n,
				verificationGasLimit: 1n,
				preVerificationGas: 1n,
				maxFeePerGas: 1n,
				maxPriorityFeePerGas: 1n,
				signature: "0x",
			} as never,
			1,
		);
		expect(hash).toBe(HEX32);

		await injection.onCredentialKey(created.rawId, { x, y }); // no-op, server already stored the key
	});

	it("round-trips encodeUserId / decodeUserId — the handle carries no chain id (MC-78)", async () => {
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
		});
		const encoded = await injection.encodeUserId(
			"11223344556677889900aabbccddeeff",
			FACTORY_ADDRESS,
			0,
		);
		// id(16) + factory(20) + chainType(1): every field is chain-independent by design
		expect((encoded as Uint8Array).byteLength).toBe(37);
		const decoded = await injection.decodeUserId(encoded);
		expect(decoded.walletFactoryAddress.toLowerCase()).toBe(
			FACTORY_ADDRESS.toLowerCase(),
		);
		expect(decoded.chainType).toBe(0);
		expect("chainId" in decoded).toBe(false);
	});

	it("throws a helpful error when the API responds non-ok", async () => {
		const fetchImpl = vi.fn(
			async () =>
				({
					ok: false,
					status: 500,
					json: async () => ({ error: "boom" }),
				}) as Response,
		);
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			fetch: fetchImpl as never,
		});
		await expect(injection.getCredentialInfo()).rejects.toThrow(
			/wallet-api .* failed: boom/,
		);
	});

	it("carries the HTTP status next to the service's code, also when the body is not JSON", async () => {
		const failWith = (status: number, json: () => Promise<unknown>) =>
			createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "u",
				fetch: (async () => ({ ok: false, status, json })) as never,
			})
				.getCredentialInfo()
				.catch((error: unknown) => error);

		expect(
			await failWith(500, async () => ({ error: "internal" })),
		).toMatchObject({
			message: "wallet-api /v1/webauthn/options failed: internal",
			code: "internal",
			status: 500,
		});
		expect(
			await failWith(502, async () => {
				throw new SyntaxError("not JSON");
			}),
		).toMatchObject({
			message: "wallet-api /v1/webauthn/options failed: 502",
			code: undefined,
			status: 502,
		});
	});

	it("requires a session for authenticated calls and clears it on logout", async () => {
		const fetchImpl = vi.fn(
			async () =>
				({ ok: true, status: 200, json: async () => ({}) }) as Response,
		);
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			fetch: fetchImpl as never,
		});
		await expect(
			injection.getPublicKeyByCredentialId(new ArrayBuffer(2)),
		).rejects.toThrow(/requires a session/);

		const withSession = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			sessionToken: "tok",
			fetch: fetchImpl as never,
		});
		expect(withSession.getSessionToken()).toBe("tok");
		await withSession.logout();
		expect(withSession.getSessionToken()).toBeNull();
	});

	describe("the session ends when wallet-api refuses it (G5)", () => {
		const respond = (status: number) =>
			vi.fn(
				async () =>
					({
						ok: status < 400,
						status,
						json: async () => ({ error: "x", message: "x" }),
					}) as Response,
			);
		const make = (fetchImpl: ReturnType<typeof respond>) => {
			const onSessionChanged = vi.fn();
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "u",
				sessionToken: "tok",
				onSessionChanged,
				fetch: fetchImpl as never,
			});
			const ended = vi.fn();
			injection.onSessionEnded(ended);
			return { injection, onSessionChanged, ended };
		};

		it("a 401 to an authenticated call clears the token, tells the host and throws SessionEndedError", async () => {
			const { injection, onSessionChanged, ended } = make(respond(401));
			const error = await injection
				.getPublicKeyByCredentialId(new ArrayBuffer(2))
				.catch((e: unknown) => e);
			expect(error).toBeInstanceOf(SessionEndedError);
			expect(isSessionEndedError(new Error("wrapped", { cause: error }))).toBe(
				true,
			);
			expect(injection.getSessionToken()).toBeNull();
			expect(onSessionChanged).toHaveBeenCalledWith(null);
			expect(ended).toHaveBeenCalledWith("unauthorized");
		});

		it("keeps the session on other errors", async () => {
			for (const status of [429, 503]) {
				const { injection, ended } = make(respond(status));
				await expect(
					injection.getPublicKeyByCredentialId(new ArrayBuffer(2)),
				).rejects.not.toBeInstanceOf(SessionEndedError);
				expect(injection.getSessionToken()).toBe("tok");
				expect(ended).not.toHaveBeenCalled();
			}
		});

		it("a 401 to a call that carried no session does not end it", async () => {
			const { injection, ended } = make(respond(401));
			// The ceremony options call carries no session.
			await expect(injection.signInWithExistingPasskey()).rejects.toThrow(
				/failed: x/,
			);
			expect(injection.getSessionToken()).toBe("tok");
			expect(ended).not.toHaveBeenCalled();
		});

		it("onUnauthorized ends the session once, for the other clients", () => {
			const { injection, ended } = make(respond(200));
			injection.onUnauthorized();
			injection.onUnauthorized();
			expect(injection.getSessionToken()).toBeNull();
			expect(ended).toHaveBeenCalledTimes(1);
		});

		it("a late 401 for a token a sign-in has since replaced ends nothing", () => {
			const { injection, ended } = make(respond(200));
			injection.onUnauthorized("an-older-token");
			expect(injection.getSessionToken()).toBe("tok");
			expect(ended).not.toHaveBeenCalled();
			injection.onUnauthorized("tok");
			expect(ended).toHaveBeenCalledExactlyOnceWith("unauthorized");
		});

		it("tells wallet-api's URLs from everyone else's, a relative apiUrl included", () => {
			const { injection } = make(respond(200));
			expect(
				injection.isWalletApiUrl("https://wallet.test/api/v1/bundler/1"),
			).toBe(true);
			expect(injection.isWalletApiUrl("https://wallet.test/apiary")).toBe(
				false,
			);
			expect(injection.isWalletApiUrl("https://bundler.example/rpc")).toBe(
				false,
			);
			expect(injection.isWalletApiUrl("not a url ::")).toBe(false);
			const relative = createWalletApiInjection({
				apiUrl: "/api",
				externalUserId: "u",
			});
			expect(relative.isWalletApiUrl("/api/v1/paymaster")).toBe(true);
			expect(relative.isWalletApiUrl("https://paymaster.example/rpc")).toBe(
				false,
			);
		});

		it("sessionFetch carries the token to wallet-api alone, and only wallet-api's 401 ends the session", async () => {
			const fetchImpl = respond(401);
			const { injection, ended } = make(fetchImpl);
			const auth = (n: number) =>
				new Headers(
					((fetchImpl.mock.calls[n] as unknown[])[1] as RequestInit).headers,
				).get("authorization");

			await injection.sessionFetch("https://bundler.example/rpc", {
				method: "POST",
			});
			expect(auth(0)).toBeNull();
			expect(ended).not.toHaveBeenCalled();

			const response = await injection.sessionFetch(
				"https://wallet.test/api/v1/bundler/1",
				{ method: "POST", headers: { "content-type": "application/json" } },
			);
			expect(response.status).toBe(401);
			expect(auth(1)).toBe("Bearer tok");
			expect(ended).toHaveBeenCalledExactlyOnceWith("unauthorized");
		});

		it("logoutAll signs out everywhere and ends the session here", async () => {
			const fetchImpl = respond(200);
			const { injection, ended } = make(fetchImpl);
			expect(await injection.logoutAll()).toBe(true);
			expect(fetchImpl).toHaveBeenCalledWith(
				"https://wallet.test/api/v1/sessions/logout-all",
				expect.objectContaining({
					method: "POST",
					headers: expect.objectContaining({ authorization: "Bearer tok" }),
				}),
			);
			expect(injection.getSessionToken()).toBeNull();
			expect(ended).toHaveBeenCalledWith("logout-all");
		});

		it("getSignOutHandle reads the session's handle, and none without a session or from an older wallet-api", async () => {
			const fetchImpl = vi.fn(async () => Response.json({ handle: "h-1" }));
			const { injection } = make(fetchImpl as never);
			await expect(injection.getSignOutHandle()).resolves.toBe("h-1");
			expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
				"https://wallet.test/api/v1/sessions/sign-out-handle",
				expect.objectContaining({
					method: "POST",
					headers: { authorization: "Bearer tok" },
				}),
			);
			await injection.logout();
			fetchImpl.mockClear();
			await expect(injection.getSignOutHandle()).resolves.toBeNull();
			expect(fetchImpl).not.toHaveBeenCalled();

			const older = make(respond(404));
			await expect(older.injection.getSignOutHandle()).resolves.toBeNull();
			expect(older.ended).not.toHaveBeenCalled();
		});

		it("getSignOutHandle tells a failed read from a session with no handle", async () => {
			const refused = make(respond(401));
			await expect(refused.injection.getSignOutHandle()).resolves.toBeNull();
			const down = make(respond(503));
			await expect(down.injection.getSignOutHandle()).rejects.toMatchObject({
				status: 503,
			});
			expect(down.ended).not.toHaveBeenCalled();
		});

		it("sends the bodyless sign-out calls without a JSON content type, which wallet-api would refuse", async () => {
			for (const call of ["logout", "logoutAll"] as const) {
				const fetchImpl = respond(200);
				const { injection } = make(fetchImpl);
				await injection[call]();
				const init = (fetchImpl.mock.calls[0] as unknown[])[1] as RequestInit;
				expect(init.body).toBeUndefined();
				expect(
					(init.headers as Record<string, string>)["content-type"],
				).toBeUndefined();
			}
		});

		it("logout ends a session wallet-api already revoked as a logout, not as a refused session (WM-30)", async () => {
			// Removing the passkey in use revokes its session before the wallet logs out.
			const fetchImpl = respond(401);
			const { injection, ended } = make(fetchImpl);
			await injection.logout();
			expect(fetchImpl).toHaveBeenCalledWith(
				"https://wallet.test/api/v1/sessions/logout",
				expect.objectContaining({
					method: "POST",
					headers: expect.objectContaining({ authorization: "Bearer tok" }),
				}),
			);
			expect(injection.getSessionToken()).toBeNull();
			expect(ended).toHaveBeenCalledExactlyOnceWith("logout");
		});

		it("logout starts the revoke before the session ends here, and keeps it alive past an unload", async () => {
			const fetchImpl = respond(200);
			const { injection } = make(fetchImpl);
			// A listener that navigates away on logout would cancel a request started after it.
			let revokeStartedFirst = false;
			injection.onSessionEnded(() => {
				revokeStartedFirst = fetchImpl.mock.calls.length > 0;
			});
			await injection.logout();
			expect(revokeStartedFirst).toBe(true);
			expect(fetchImpl).toHaveBeenCalledWith(
				"https://wallet.test/api/v1/sessions/logout",
				expect.objectContaining({ keepalive: true }),
			);
		});

		it("logoutAll still ends the session here when wallet-api cannot be reached", async () => {
			const fetchImpl = vi.fn(async () => {
				throw new TypeError("Failed to fetch");
			});
			const { injection, ended } = make(fetchImpl as never);
			expect(await injection.logoutAll()).toBe(false);
			expect(injection.getSessionToken()).toBeNull();
			expect(ended).toHaveBeenCalledWith("logout-all");
		});
	});
});

// ---------------------------------------------------------------------------
// Several credentials for one user (one per device): which one this device signs with
// ---------------------------------------------------------------------------

describe("createWalletApiInjection with several credentials per user", () => {
	let mock: InstalledWebAuthnMock;
	beforeEach(() => (mock = installWebAuthnMock()));
	afterEach(() => mock.uninstall());

	const DEVICE_A = toBase64Url(new Uint8Array([0xa1, 0xa1]));
	const DEVICE_B = toBase64Url(new Uint8Array([0xb2, 0xb2]));
	const WALLET = getAddress("0x00000000000000000000000000000000000a11e7");

	type Route = { status?: number; body: unknown };

	/** A wallet-api double whose routes may answer with any status. Records each path asked for. */
	function walletApi(
		routes: Record<string, Route | ((body: Record<string, unknown>) => Route)>,
	) {
		const paths: string[] = [];
		/** Each request's path and JSON body, in order. */
		const requests: { path: string; body: Record<string, unknown> }[] = [];
		const fetchImpl = vi.fn(async (url: string, init?: RequestInit) => {
			const path = url.split("?")[0];
			paths.push(path.replace("https://wallet.test/api", ""));
			requests.push({
				path: path.replace("https://wallet.test/api", ""),
				body: typeof init?.body === "string" ? JSON.parse(init.body) : {},
			});
			const key = Object.keys(routes).find((route) => path.endsWith(route));
			const found = key === undefined ? undefined : routes[key];
			const route =
				typeof found === "function"
					? found(requests.at(-1)?.body ?? {})
					: found;
			const status = route ? (route.status ?? 200) : 404;
			return {
				ok: status >= 200 && status < 300,
				status,
				json: async () => route?.body ?? { message: "not found" },
			} as Response;
		});
		return { fetchImpl, paths, requests };
	}

	const options = (credentialIds: string[]) => ({
		body: {
			kind: "authentication",
			challenge: toBase64Url(new Uint8Array([9, 9])),
			credentialIds,
		},
	});

	it("uses the session's own credential and wallet, even when another device's credential is listed first", async () => {
		const { fetchImpl } = walletApi({
			"/v1/webauthn/options": options([DEVICE_A, DEVICE_B]),
			"/v1/me": {
				body: {
					externalUserId: "u",
					walletAddress: WALLET,
					credentialId: DEVICE_B,
				},
			},
		});
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			sessionToken: "tok-b",
			fetch: fetchImpl as never,
		});

		const info = await injection.getCredentialInfo();

		expect([...(info.credentialId as Uint8Array)]).toEqual([0xb2, 0xb2]);
		expect(info.address).toBe(WALLET);
	});

	it("with a session, lets the authenticator choose when the user asks for another passkey (QA-1 bug 6)", async () => {
		const { fetchImpl, requests } = walletApi({
			"/v1/webauthn/options": options([DEVICE_A]),
			"/v1/me": {
				body: {
					externalUserId: "u",
					walletAddress: WALLET,
					credentialId: DEVICE_B,
				},
			},
		});
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			sessionToken: "tok-b",
			fetch: fetchImpl as never,
		});

		const info = await injection.getCredentialInfo({
			connectChoice: "other-passkey",
		});

		expect(info.credentialId).toBe("user-pick");
		expect(info.address).toBeUndefined();
		expect(
			requests.find((request) => request.path === "/v1/webauthn/options")?.body,
		).toMatchObject({ discoverable: true });
	});

	it("uses the session's credential and wallet even when the options list does not name it", async () => {
		// The list is fetched for this device's external user id, which can differ from the
		// session's user. The session still decides: the list's one id would derive another account.
		const { fetchImpl } = walletApi({
			"/v1/webauthn/options": options([DEVICE_A]),
			"/v1/me": {
				body: {
					externalUserId: "other",
					walletAddress: WALLET,
					credentialId: DEVICE_B,
				},
			},
		});
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			sessionToken: "tok-b",
			fetch: fetchImpl as never,
		});

		const info = await injection.getCredentialInfo();

		expect([...(info.credentialId as Uint8Array)]).toEqual([0xb2, 0xb2]);
		expect(info.address).toBe(WALLET);
	});

	it("offers every credential when there is no session, and names no wallet", async () => {
		const { fetchImpl, paths } = walletApi({
			"/v1/webauthn/options": options([DEVICE_A, DEVICE_B]),
		});
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			fetch: fetchImpl as never,
		});

		const info = await injection.getCredentialInfo();

		expect(Array.isArray(info.credentialId)).toBe(true);
		expect((info.credentialId as Uint8Array[]).map((id) => [...id])).toEqual([
			[0xa1, 0xa1],
			[0xb2, 0xb2],
		]);
		expect(info.address).toBeUndefined();
		expect(paths).not.toContain("/v1/me");
	});

	it("treats a session wallet-api refuses as no session, without announcing its end mid-sign-in", async () => {
		const { fetchImpl } = walletApi({
			"/v1/webauthn/options": options([DEVICE_A, DEVICE_B]),
			"/v1/me": { status: 401, body: { error: "unauthorized" } },
		});
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			sessionToken: "tok-ended",
			fetch: fetchImpl as never,
		});
		const ended = vi.fn();
		injection.onSessionEnded(ended);

		const info = await injection.getCredentialInfo();

		expect(Array.isArray(info.credentialId)).toBe(true);
		expect(info.address).toBeUndefined();
		// The sign-in this serves replaces the token; no "session ended" notice in the middle of it.
		expect(ended).not.toHaveBeenCalled();
	});

	it("lets the authenticator choose, rather than block sign-in, when the session cannot be read", async () => {
		const { fetchImpl, requests } = walletApi({
			"/v1/webauthn/options": options([DEVICE_A, DEVICE_B]),
			"/v1/me": { status: 503, body: { error: "unavailable" } },
		});
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			sessionToken: "tok",
			fetch: fetchImpl as never,
		});
		const ended = vi.fn();
		injection.onSessionEnded(ended);

		const info = await injection.getCredentialInfo();

		// Discoverable: the sign-in names the wallet. A silent restore gets no account from this.
		expect(info.credentialId).toBe("user-pick");
		expect(info.address).toBeUndefined();
		expect(
			requests.find((request) => request.path === "/v1/webauthn/options")?.body,
		).toMatchObject({ discoverable: true });
		expect(ended).not.toHaveBeenCalled();
		expect(injection.getSessionToken()).toBe("tok");
	});

	it("still creates a new wallet when the user chose to, even if the session cannot be read", async () => {
		const { fetchImpl } = walletApi({
			"/v1/webauthn/options": {
				body: {
					kind: "registration",
					challenge: toBase64Url(new Uint8Array([9])),
					userExists: false,
					credentialIds: [],
				},
			},
			"/v1/me": { status: 503, body: { error: "unavailable" } },
		});
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			sessionToken: "tok",
			fetch: fetchImpl as never,
		});
		injection.setConnectChoice("new");
		expect((await injection.getCredentialInfo()).credentialId).toBeNull();
	});

	it("returns the wallet the sign-in bound the credential to", async () => {
		const { fetchImpl } = walletApi({
			"/v1/webauthn/authentication/verify": {
				body: {
					verified: true,
					walletAddress: WALLET,
					externalUserId: "u",
					credentialId: DEVICE_B,
					session: { token: "tok-b" },
				},
			},
		});
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			fetch: fetchImpl as never,
		});

		const signedIn = await injection.onCredentialSignedIn({
			id: DEVICE_B,
			rawId: new Uint8Array([0xb2, 0xb2]).buffer,
			type: "public-key",
			response: {
				clientDataJSON: new Uint8Array([1]).buffer,
				authenticatorData: new Uint8Array([1]).buffer,
				signature: new Uint8Array([1]).buffer,
				userHandle: null,
			},
			getClientExtensionResults: () => ({}),
		} as never);

		expect(signedIn).toBe(WALLET);
		expect(injection.getSessionToken()).toBe("tok-b");
	});

	it("accepts a wallet address from onCredentialSignedIn through validation", async () => {
		const base = createMockInjection(mock.authenticator);
		const wrapped = withValidation({
			...base,
			onCredentialSignedIn: async () => WALLET,
		}) as unknown as GianoProviderInjection;
		expect(await wrapped.onCredentialSignedIn({} as never)).toBe(WALLET);

		const numeric = withValidation({
			...base,
			onCredentialSignedIn: async () => 1 as never,
		}) as unknown as GianoProviderInjection;
		await expect(numeric.onCredentialSignedIn({} as never)).rejects.toThrow(
			/must return a boolean or a wallet address/,
		);
	});

	it("registers without a label: the picker name is not the passkey's name", async () => {
		const created = await mock.authenticator.create({
			publicKey: {
				rp: { id: "localhost", name: "g" },
				user: { id: new Uint8Array([3]), name: "c", displayName: "c" },
				challenge: new Uint8Array([1]),
				pubKeyCredParams: [],
			},
		} as CredentialCreationOptions);
		const { fetchImpl, requests } = walletApi({
			"/v1/webauthn/registration/verify": {
				body: { walletAddress: WALLET, session: { token: "tok" } },
			},
		});
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			fetch: fetchImpl as never,
		});

		await injection.onCredentialCreated(
			"Giano · 2026-11-27",
			new Uint8Array([1]),
			created as never,
		);

		const body = requests.find(
			(request) => request.path === "/v1/webauthn/registration/verify",
		)?.body;
		expect(body?.externalUserId).toBe("u");
		expect(body).not.toHaveProperty("credentialName");
	});

	it("reports a registered passkey and its wallet to onCredentialRegistered", async () => {
		const created = await mock.authenticator.create({
			publicKey: {
				rp: { id: "localhost", name: "g" },
				user: { id: new Uint8Array([4]), name: "c", displayName: "c" },
				challenge: new Uint8Array([1]),
				pubKeyCredParams: [],
			},
		} as CredentialCreationOptions);
		const { fetchImpl } = walletApi({
			"/v1/webauthn/registration/verify": {
				body: {
					walletAddress: WALLET,
					credentialId: "cred-1",
					session: { token: "tok" },
				},
			},
		});
		const registered: unknown[] = [];
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			fetch: fetchImpl as never,
			onCredentialRegistered: (info) => {
				registered.push(info);
				throw new Error("a listener's failure");
			},
		});

		await expect(
			injection.onCredentialCreated(
				"Giano",
				new Uint8Array([1]),
				created as never,
			),
		).resolves.toBeNull();

		expect(registered).toEqual([
			{ credentialId: "cred-1", walletAddress: WALLET },
		]);
		expect(injection.getSessionToken()).toBe("tok");
	});

	it("names a passkey after its wallet only when walletName is given", () => {
		const { fetchImpl } = walletApi({});
		const without = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			fetch: fetchImpl as never,
		});
		expect(without.getNameForWallet).toBeUndefined();

		const named = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "u",
			fetch: fetchImpl as never,
			walletName: (address) => `Brand · ${address.slice(0, 6)}`,
		});
		expect(named.getNameForWallet?.(WALLET)).toBe(
			`Brand · ${WALLET.slice(0, 6)}`,
		);
	});

	describe("the connect choice", () => {
		const optionsBodies = (
			requests: { path: string; body: Record<string, unknown> }[],
		) =>
			requests
				.filter((request) => request.path === "/v1/webauthn/options")
				.map((request) => request.body);

		it("'existing' offers every passkey this device holds, with a challenge bound to no user", async () => {
			const { fetchImpl, requests } = walletApi({
				"/v1/webauthn/options": options([]),
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "stale",
				fetch: fetchImpl as never,
			});
			injection.setConnectChoice("existing");

			const info = await injection.getCredentialInfo();

			expect(info.credentialId).toBe("user-pick");
			expect(info.address).toBeUndefined();
			expect(optionsBodies(requests)).toEqual([
				{
					externalUserId: "stale",
					kind: "authentication",
					discoverable: true,
				},
			]);
		});

		it("'new' creates under a fresh external user id when the stored one already has a wallet", async () => {
			const { fetchImpl, requests } = walletApi({
				"/v1/webauthn/options": {
					body: {
						kind: "authentication",
						challenge: toBase64Url(new Uint8Array([9])),
						userExists: true,
						credentialIds: [DEVICE_A],
					},
				},
			});
			const onExternalUserIdChanged = vi.fn();
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "has-a-wallet",
				onExternalUserIdChanged,
				fetch: fetchImpl as never,
			});
			const info = await injection.getCredentialInfo({ connectChoice: "new" });

			expect(info.credentialId).toBeNull();
			const [, registration] = optionsBodies(requests);
			const fresh = registration.externalUserId as string;
			expect(fresh).not.toBe("has-a-wallet");
			expect(fresh).toMatch(/^[0-9a-f]{32}$/);
			expect(optionsBodies(requests)).toEqual([
				{ externalUserId: "has-a-wallet" },
				{ externalUserId: fresh, kind: "registration" },
			]);
			// Not adopted before the passkey exists: a cancelled prompt must leave the stored id.
			expect(injection.getExternalUserId()).toBe("has-a-wallet");
			expect(onExternalUserIdChanged).not.toHaveBeenCalled();
		});

		it("'new' adopts the fresh user id only once the passkey is registered", async () => {
			const { fetchImpl, requests } = walletApi({
				"/v1/webauthn/options": {
					body: {
						kind: "authentication",
						challenge: toBase64Url(new Uint8Array([9])),
						userExists: true,
						credentialIds: [DEVICE_A],
					},
				},
				"/v1/webauthn/registration/verify": {
					body: { walletAddress: WALLET, session: { token: "tok-new" } },
				},
			});
			const onExternalUserIdChanged = vi.fn();
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "has-a-wallet",
				onExternalUserIdChanged,
				fetch: fetchImpl as never,
			});
			await injection.getCredentialInfo({ connectChoice: "new" });
			const fresh = optionsBodies(requests)[1].externalUserId as string;

			const authenticator = new MockAuthenticator();
			const created = await authenticator.create({
				publicKey: {
					rp: { id: "localhost", name: "g" },
					user: { id: new Uint8Array([1]), name: "a", displayName: "a" },
					challenge: new Uint8Array([9]),
					pubKeyCredParams: [],
				},
			} as CredentialCreationOptions);
			await injection.onCredentialCreated(
				"n",
				new Uint8Array([9]),
				created as never,
			);

			const verify = requests.find(
				(request) => request.path === "/v1/webauthn/registration/verify",
			);
			expect(verify?.body.externalUserId).toBe(fresh);
			expect(injection.getExternalUserId()).toBe(fresh);
			expect(onExternalUserIdChanged).toHaveBeenCalledWith(fresh);
		});

		it("'new' keeps its fresh user id when another request reads credential info meanwhile", async () => {
			const { fetchImpl, requests } = walletApi({
				"/v1/webauthn/options": {
					body: {
						kind: "authentication",
						challenge: toBase64Url(new Uint8Array([9])),
						userExists: true,
						credentialIds: [DEVICE_A],
					},
				},
				"/v1/webauthn/registration/verify": {
					body: { walletAddress: WALLET, session: { token: "tok-new" } },
				},
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "has-a-wallet",
				fetch: fetchImpl as never,
			});
			const info = await injection.getCredentialInfo({ connectChoice: "new" });
			const fresh = optionsBodies(requests)[1].externalUserId as string;
			// A silent restore on another chain, while the passkey prompt is open.
			await injection.getCredentialInfo();

			const authenticator = new MockAuthenticator();
			const created = await authenticator.create({
				publicKey: {
					rp: { id: "localhost", name: "g" },
					user: { id: new Uint8Array([1]), name: "a", displayName: "a" },
					challenge: new Uint8Array([9]),
					pubKeyCredParams: [],
				},
			} as CredentialCreationOptions);
			await injection.onCredentialCreated(
				"n",
				info.challenge,
				created as never,
			);
			const verify = requests.find(
				(request) => request.path === "/v1/webauthn/registration/verify",
			);
			expect(verify?.body.externalUserId).toBe(fresh);
			expect(injection.getExternalUserId()).toBe(fresh);
		});

		it("a cancelled 'new' leaves the next connect on the stored user", async () => {
			const { fetchImpl, requests } = walletApi({
				"/v1/webauthn/options": options([DEVICE_A]),
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "has-a-wallet",
				fetch: fetchImpl as never,
			});
			// The user chose a new wallet, then cancelled the prompt: no registration followed.
			await injection.getCredentialInfo({ connectChoice: "new" });
			const info = await injection.getCredentialInfo();
			expect([...(info.credentialId as Uint8Array)]).toEqual([0xa1, 0xa1]);
			expect(optionsBodies(requests).at(-1)).toEqual({
				externalUserId: "has-a-wallet",
			});
		});

		it("reports a passkey wallet-api does not know, and still fails the sign-in", async () => {
			const { fetchImpl } = walletApi({
				"/v1/webauthn/authentication/verify": {
					status: 401,
					body: {
						error: "unknown-credential",
						message: "this passkey is not registered",
					},
				},
			});
			const onUnknownCredential = vi.fn();
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "u",
				onUnknownCredential,
				fetch: fetchImpl as never,
			});
			const authenticator = new MockAuthenticator();
			const created = await authenticator.create({
				publicKey: {
					rp: { id: "localhost", name: "g" },
					user: { id: new Uint8Array([1]), name: "a", displayName: "a" },
					challenge: new Uint8Array([1]),
					pubKeyCredParams: [],
				},
			} as CredentialCreationOptions);
			const assertion = await authenticator.get({
				publicKey: {
					challenge: new Uint8Array([3]),
					allowCredentials: [{ type: "public-key", id: created.rawId }],
				},
			} as CredentialRequestOptions);
			await expect(
				injection.onCredentialSignedIn(assertion as never),
			).rejects.toMatchObject({ code: "unknown-credential" });
			expect(onUnknownCredential).toHaveBeenCalledOnce();
		});

		it("a choice passed with the call wins over the deprecated shared one", async () => {
			const { fetchImpl } = walletApi({
				"/v1/webauthn/options": options([DEVICE_A]),
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "u",
				fetch: fetchImpl as never,
			});
			injection.setConnectChoice("existing");
			const info = await injection.getCredentialInfo({ connectChoice: null });
			expect([...(info.credentialId as Uint8Array)]).toEqual([0xa1, 0xa1]);
		});

		it("'new' keeps the stored external user id when it has no wallet yet", async () => {
			const { fetchImpl } = walletApi({
				"/v1/webauthn/options": {
					body: {
						kind: "registration",
						challenge: toBase64Url(new Uint8Array([9])),
						userExists: false,
						credentialIds: [],
					},
				},
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "fresh-device",
				fetch: fetchImpl as never,
			});
			injection.setConnectChoice("new");

			expect((await injection.getCredentialInfo()).credentialId).toBeNull();
			expect(injection.getExternalUserId()).toBe("fresh-device");
		});

		it("'new' passed with the call creates a wallet under a fresh user, whoever is signed in", async () => {
			const { fetchImpl, paths, requests } = walletApi({
				"/v1/webauthn/options": {
					body: {
						kind: "authentication",
						challenge: toBase64Url(new Uint8Array([9])),
						userExists: true,
						credentialIds: [DEVICE_B],
					},
				},
				"/v1/me": {
					body: {
						externalUserId: "someone",
						walletAddress: WALLET,
						credentialId: DEVICE_B,
					},
				},
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "someone",
				sessionToken: "tok-b",
				fetch: fetchImpl as never,
			});

			const info = await injection.getCredentialInfo({ connectChoice: "new" });

			expect(info.credentialId).toBeNull();
			expect(info.address).toBeUndefined();
			expect(paths).not.toContain("/v1/me");
			// The session says this device's user exists: the fresh id is asked for at once, with
			// no question to wallet-api about the stored one.
			const [registration, ...more] = optionsBodies(requests);
			expect(more).toEqual([]);
			expect(registration.kind).toBe("registration");
			expect(registration.externalUserId).not.toBe("someone");
			// Nothing is replaced before the passkey is registered.
			expect(injection.getSessionToken()).toBe("tok-b");
			expect(injection.getExternalUserId()).toBe("someone");
		});

		it("a session still decides over a shared choice, with a challenge bound to no user", async () => {
			const { fetchImpl, requests } = walletApi({
				"/v1/webauthn/options": options([]),
				"/v1/me": {
					body: {
						externalUserId: "other",
						walletAddress: WALLET,
						credentialId: DEVICE_B,
					},
				},
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "stale",
				sessionToken: "tok-b",
				fetch: fetchImpl as never,
			});
			injection.setConnectChoice("new");

			const info = await injection.getCredentialInfo();

			expect([...(info.credentialId as Uint8Array)]).toEqual([0xb2, 0xb2]);
			expect(info.address).toBe(WALLET);
			expect(optionsBodies(requests)).toEqual([
				{
					externalUserId: "stale",
					kind: "authentication",
					discoverable: true,
				},
			]);
		});

		it("clearing the choice restores the default: the stored user's credentials", async () => {
			const { fetchImpl } = walletApi({
				"/v1/webauthn/options": options([DEVICE_A]),
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "u",
				fetch: fetchImpl as never,
			});
			injection.setConnectChoice("existing");
			injection.setConnectChoice(null);

			const info = await injection.getCredentialInfo();

			expect([...(info.credentialId as Uint8Array)]).toEqual([0xa1, 0xa1]);
		});
	});

	describe("against a wallet-api that says nothing about the user (no registration grant)", () => {
		const optionsBodies = (
			requests: { path: string; body: Record<string, unknown> }[],
		) =>
			requests
				.filter((request) => request.path === "/v1/webauthn/options")
				.map((request) => request.body);

		/**
		 * wallet-api's answer to a caller it is not vouched for: the same for every external user id.
		 * `auto` and `registration` give a registration challenge, `authentication` one bound to no
		 * user, and no answer names a credential or says the user exists.
		 */
		const uniformOptions = (body: Record<string, unknown>): Route => ({
			body: {
				kind:
					body.kind === "authentication" ? "authentication" : "registration",
				challenge: toBase64Url(
					new Uint8Array(body.kind === "authentication" ? [4, 4] : [5, 5]),
				),
				rpId: "wallet.test",
				userExists: false,
				credentialIds: [],
			},
		});
		const created = async (challenge: Uint8Array) =>
			new MockAuthenticator().create({
				publicKey: {
					rp: { id: "localhost", name: "g" },
					user: { id: new Uint8Array([1]), name: "a", displayName: "a" },
					challenge,
					pubKeyCredParams: [],
				},
			} as CredentialCreationOptions);

		it("no choice on a device with no sign of a passkey creates a wallet under the stored id", async () => {
			const { fetchImpl, requests } = walletApi({
				"/v1/webauthn/options": uniformOptions,
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "first-time",
				fetch: fetchImpl as never,
			});

			const info = await injection.getCredentialInfo();

			expect(info.credentialId).toBeNull();
			expect([...(info.challenge as Uint8Array)]).toEqual([5, 5]);
			expect(optionsBodies(requests)).toEqual([
				{ externalUserId: "first-time" },
			]);
		});

		it("no choice on a device known to hold a passkey signs in with it, and never creates", async () => {
			const { fetchImpl, requests } = walletApi({
				"/v1/webauthn/options": uniformOptions,
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "returning",
				deviceHoldsPasskey: () => true,
				fetch: fetchImpl as never,
			});

			const info = await injection.getCredentialInfo();

			expect(info.credentialId).toBe("user-pick");
			// The sign-in challenge, not the registration one the first answer carried.
			expect([...(info.challenge as Uint8Array)]).toEqual([4, 4]);
			expect(optionsBodies(requests).at(-1)).toEqual({
				externalUserId: "returning",
				kind: "authentication",
				discoverable: true,
			});
		});

		it("no choice with a stored session wallet-api refuses signs in, and never creates", async () => {
			const { fetchImpl } = walletApi({
				"/v1/webauthn/options": uniformOptions,
				"/v1/me": { status: 401, body: { error: "unauthorized" } },
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "returning",
				sessionToken: "expired",
				fetch: fetchImpl as never,
			});

			const info = await injection.getCredentialInfo();

			expect(info.credentialId).toBe("user-pick");
			expect([...(info.challenge as Uint8Array)]).toEqual([4, 4]);
		});

		it("a deviceHoldsPasskey that throws counts as no passkey", async () => {
			const { fetchImpl } = walletApi({
				"/v1/webauthn/options": uniformOptions,
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "u",
				deviceHoldsPasskey: () => {
					throw new Error("storage blocked");
				},
				fetch: fetchImpl as never,
			});
			expect((await injection.getCredentialInfo()).credentialId).toBeNull();
		});

		it("'new' on a device with no sign of a passkey registers under the stored id", async () => {
			const { fetchImpl, requests } = walletApi({
				"/v1/webauthn/options": uniformOptions,
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "app-user-7",
				fetch: fetchImpl as never,
			});

			const info = await injection.getCredentialInfo({ connectChoice: "new" });

			expect(info.credentialId).toBeNull();
			expect(optionsBodies(requests)).toEqual([
				{ externalUserId: "app-user-7" },
			]);
		});

		it("'new' on a device known to hold a passkey registers under a fresh id, without asking about the stored one", async () => {
			const { fetchImpl, requests } = walletApi({
				"/v1/webauthn/options": uniformOptions,
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "has-a-wallet",
				deviceHoldsPasskey: () => true,
				fetch: fetchImpl as never,
			});

			const info = await injection.getCredentialInfo({ connectChoice: "new" });

			expect(info.credentialId).toBeNull();
			const bodies = optionsBodies(requests);
			expect(bodies).toHaveLength(1);
			expect(bodies[0].kind).toBe("registration");
			expect(bodies[0].externalUserId).toMatch(/^[0-9a-f]{32}$/);
			expect(injection.getExternalUserId()).toBe("has-a-wallet");
		});

		it("freshUserIdForNewWallet registers every new wallet under a fresh id, with or without a choice", async () => {
			for (const connectChoice of ["new", null] as const) {
				const { fetchImpl, requests } = walletApi({
					"/v1/webauthn/options": uniformOptions,
					"/v1/webauthn/registration/verify": {
						body: { walletAddress: WALLET, session: { token: "tok-new" } },
					},
				});
				const onExternalUserIdChanged = vi.fn();
				const injection = createWalletApiInjection({
					apiUrl: "https://wallet.test/api",
					externalUserId: "device-random",
					freshUserIdForNewWallet: true,
					onExternalUserIdChanged,
					fetch: fetchImpl as never,
				});

				const info = await injection.getCredentialInfo({ connectChoice });

				expect(info.credentialId).toBeNull();
				const fresh = optionsBodies(requests).at(-1)?.externalUserId as string;
				expect(fresh).toMatch(/^[0-9a-f]{32}$/);
				expect(optionsBodies(requests).at(-1)?.kind).toBe("registration");
				// Adopted only once the passkey is registered.
				expect(injection.getExternalUserId()).toBe("device-random");
				await injection.onCredentialCreated(
					"n",
					info.challenge,
					(await created(info.challenge as Uint8Array)) as never,
				);
				expect(
					requests.find(
						(request) => request.path === "/v1/webauthn/registration/verify",
					)?.body.externalUserId,
				).toBe(fresh);
				expect(onExternalUserIdChanged).toHaveBeenCalledWith(fresh);
			}
		});

		it("a registration refused because the user exists drops the orphan passkey, and the next connect signs in", async () => {
			const { fetchImpl, requests } = walletApi({
				"/v1/webauthn/options": uniformOptions,
				"/v1/webauthn/registration/verify": {
					status: 409,
					body: { error: "already-registered", message: "this user exists" },
				},
			});
			const signalUnknownCredential = vi.fn(async () => undefined);
			vi.stubGlobal("PublicKeyCredential", { signalUnknownCredential });
			try {
				const injection = createWalletApiInjection({
					apiUrl: "https://wallet.test/api",
					externalUserId: "app-user-7",
					fetch: fetchImpl as never,
				});
				// A new device of a user wallet-api knows: nothing says so, so a wallet is created.
				const info = await injection.getCredentialInfo();
				expect(info.credentialId).toBeNull();
				const credential = await created(info.challenge as Uint8Array);

				await expect(
					injection.onCredentialCreated(
						"n",
						info.challenge,
						credential as never,
					),
				).rejects.toMatchObject({ code: "already-registered", status: 409 });

				expect(signalUnknownCredential).toHaveBeenCalledWith({
					rpId: "wallet.test",
					credentialId: credential.id,
				});
				expect(injection.getSessionToken()).toBeNull();
				// Now the device knows the user exists: sign in, or a fresh id for a new wallet.
				expect((await injection.getCredentialInfo()).credentialId).toBe(
					"user-pick",
				);
				await injection.getCredentialInfo({ connectChoice: "new" });
				expect(optionsBodies(requests).at(-1)?.externalUserId).not.toBe(
					"app-user-7",
				);
			} finally {
				vi.unstubAllGlobals();
			}
		});

		it("a registration refused for another reason leaves the passkey alone", async () => {
			const { fetchImpl } = walletApi({
				"/v1/webauthn/options": uniformOptions,
				"/v1/webauthn/registration/verify": {
					status: 409,
					body: { error: "key-already-registered", message: "registered" },
				},
			});
			const signalUnknownCredential = vi.fn(async () => undefined);
			vi.stubGlobal("PublicKeyCredential", { signalUnknownCredential });
			try {
				const injection = createWalletApiInjection({
					apiUrl: "https://wallet.test/api",
					externalUserId: "u",
					fetch: fetchImpl as never,
				});
				const info = await injection.getCredentialInfo();
				await expect(
					injection.onCredentialCreated(
						"n",
						info.challenge,
						(await created(info.challenge as Uint8Array)) as never,
					),
				).rejects.toMatchObject({ code: "key-already-registered" });
				expect(signalUnknownCredential).not.toHaveBeenCalled();
				expect((await injection.getCredentialInfo()).credentialId).toBeNull();
			} finally {
				vi.unstubAllGlobals();
			}
		});

		it("'existing', 'other-passkey' and a session ask only for a challenge bound to no user", async () => {
			const { fetchImpl, requests } = walletApi({
				"/v1/webauthn/options": uniformOptions,
				"/v1/me": {
					body: {
						externalUserId: "u",
						walletAddress: WALLET,
						credentialId: DEVICE_B,
					},
				},
			});
			const signedOut = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "u",
				fetch: fetchImpl as never,
			});
			expect(
				(await signedOut.getCredentialInfo({ connectChoice: "existing" }))
					.credentialId,
			).toBe("user-pick");
			expect(
				(await signedOut.getCredentialInfo({ connectChoice: "other-passkey" }))
					.credentialId,
			).toBe("user-pick");
			const signedIn = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "u",
				sessionToken: "tok-b",
				fetch: fetchImpl as never,
			});
			const info = await signedIn.getCredentialInfo();
			expect([...(info.credentialId as Uint8Array)]).toEqual([0xb2, 0xb2]);
			expect(info.address).toBe(WALLET);
			for (const body of optionsBodies(requests)) {
				expect(body).toEqual({
					externalUserId: "u",
					kind: "authentication",
					discoverable: true,
				});
			}
		});

		it("an answer with neither field (a server that dropped them) is read as naming no credential", async () => {
			const { fetchImpl } = walletApi({
				"/v1/webauthn/options": {
					body: {
						kind: "registration",
						challenge: toBase64Url(new Uint8Array([5])),
					},
				},
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "u",
				fetch: fetchImpl as never,
			});
			expect((await injection.getCredentialInfo()).credentialId).toBeNull();
			expect(
				(await injection.getCredentialInfo({ connectChoice: "new" }))
					.credentialId,
			).toBeNull();
		});
	});

	describe("against a wallet-api that names the user's passkeys (a registration grant, or an older wallet-api)", () => {
		it("no choice offers the credentials it lists, whatever the device remembers", async () => {
			const { fetchImpl, requests } = walletApi({
				"/v1/webauthn/options": options([DEVICE_A, DEVICE_B]),
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "u",
				deviceHoldsPasskey: () => true,
				getRegistrationGrant: () => ({ authorization: "Bearer grant" }),
				fetch: fetchImpl as never,
			});

			const info = await injection.getCredentialInfo();

			expect((info.credentialId as Uint8Array[]).map((id) => [...id])).toEqual([
				[0xa1, 0xa1],
				[0xb2, 0xb2],
			]);
			expect(requests).toHaveLength(1);
		});

		it("with a registration grant, its answer decides alone: what the device remembers is not read", async () => {
			const { fetchImpl, requests } = walletApi({
				"/v1/webauthn/options": {
					body: {
						kind: "registration",
						challenge: toBase64Url(new Uint8Array([5])),
						userExists: false,
						credentialIds: [],
					},
				},
			});
			const deviceHoldsPasskey = vi.fn(() => true);
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "app-user-9",
				deviceHoldsPasskey,
				getRegistrationGrant: () => ({ authorization: "Bearer grant" }),
				fetch: fetchImpl as never,
			});

			// wallet-api says this user has no wallet: one is created, under the id the backend
			// vouched for, with or without the choice.
			expect((await injection.getCredentialInfo()).credentialId).toBeNull();
			expect(
				(await injection.getCredentialInfo({ connectChoice: "new" }))
					.credentialId,
			).toBeNull();
			expect(requests.map((request) => request.body)).toEqual([
				{ externalUserId: "app-user-9" },
				{ externalUserId: "app-user-9" },
			]);
			expect(deviceHoldsPasskey).not.toHaveBeenCalled();
		});

		it("no choice creates a wallet when it says the user has no passkey and the device knows of none", async () => {
			const { fetchImpl } = walletApi({
				"/v1/webauthn/options": {
					body: {
						kind: "registration",
						challenge: toBase64Url(new Uint8Array([5])),
						userExists: false,
						credentialIds: [],
					},
				},
			});
			const injection = createWalletApiInjection({
				apiUrl: "https://wallet.test/api",
				externalUserId: "u",
				fetch: fetchImpl as never,
			});
			expect((await injection.getCredentialInfo()).credentialId).toBeNull();
		});
	});

	it("signs in on the wallet origin with a challenge bound to no user", async () => {
		const { fetchImpl, requests } = walletApi({
			"/v1/webauthn/options": options([]),
		});
		const injection = createWalletApiInjection({
			apiUrl: "https://wallet.test/api",
			externalUserId: "stale",
			fetch: fetchImpl as never,
		});
		// The passkey prompt itself is the browser's; stop at it.
		const get = vi.spyOn(navigator.credentials, "get").mockResolvedValue(null);

		await expect(injection.signInWithExistingPasskey()).rejects.toThrow(
			/no passkey was selected/,
		);

		expect(requests[0].body).toEqual({
			externalUserId: "stale",
			kind: "authentication",
			discoverable: true,
		});
		expect(
			(get.mock.calls[0][0] as CredentialRequestOptions).publicKey
				?.allowCredentials,
		).toBeUndefined();
	});
});
