import {
	gianoSmartWalletAbi,
	gianoSmartWalletFactoryAbi,
} from "@appliedblockchain/giano-contracts";
import * as Signature from "ox/Signature";
import type * as WebAuthnP256 from "ox/WebAuthnP256";
import type {
	Address,
	Assign,
	Hash,
	Hex,
	LocalAccount,
	OneOf,
	Prettify,
	TypedData,
	TypedDataDefinition,
} from "viem";
import {
	BaseError,
	decodeFunctionData,
	encodeAbiParameters,
	encodeFunctionData,
	encodePacked,
	getAbiItem,
	hashMessage,
	hashTypedData,
	keccak256,
	pad,
	parseSignature,
	size,
	stringToHex,
	toFunctionSelector,
	toHex,
} from "viem";
import type {
	SmartAccount,
	SmartAccountImplementation,
	UserOperation,
	WebAuthnAccount,
} from "viem/account-abstraction";
import { getUserOperationHash, toSmartAccount } from "viem/account-abstraction";
import { getBlock, readContract } from "viem/actions";
import {
	GianoEntryPointAbi,
	GianoEntryPointAddress,
	GianoEntryPointVersion,
} from "../giano-entry-point";

export type ToGianoSmartAccountParameters = {
	address?: Address | undefined;
	client: GianoSmartAccountImplementation["client"];
	owners: readonly (Address | OneOf<LocalAccount | WebAuthnAccount>)[];
	nonce?: bigint | undefined;
	factoryAddress: Address;
};

export type ToGianoSmartAccountReturnType = Prettify<
	SmartAccount<GianoSmartAccountImplementation>
>;

export type SignStaticCallPermissionParameters = {
	/** The contract the wallet calls. */
	target: Address;
	/** The calldata the wallet sends to `target`. */
	data: Hex;
	/**
	 * Unix time (seconds) the permission starts. Defaults to the latest block timestamp minus
	 * {@link STATIC_CALL_SIGNED_AT_BACKDATE_SECONDS}. The contract rejects a `signedAt` later
	 * than `block.timestamp`, so the local clock is not used, and the margin covers an RPC node
	 * that runs the call one or two blocks behind the node that gave the timestamp.
	 */
	signedAt?: number | undefined;
};

/** Seconds subtracted from the latest block timestamp for a default `signedAt`. */
export const STATIC_CALL_SIGNED_AT_BACKDATE_SECONDS = 30;

export type GianoSmartAccountImplementation = Assign<
	SmartAccountImplementation<
		typeof GianoEntryPointAbi,
		GianoEntryPointVersion,
		{ abi: typeof abi; factory: { abi: typeof factoryAbi; address: Address } }
	>,
	{
		decodeCalls: NonNullable<SmartAccountImplementation["decodeCalls"]>;
		sign: NonNullable<SmartAccountImplementation["sign"]>;
		signStaticCallPermission(
			parameters: SignStaticCallPermissionParameters,
		): Promise<{ signature: Hex; signedAt: number }>;
	}
>;

/**
 * @description Create a Giano Smart Account.
 *
 * @param parameters - {@link ToGianoSmartAccountParameters}
 * @returns Giano Smart Account. {@link ToGianoSmartAccountReturnType}
 *
 * @example
 * import { toGianoSmartAccount } from 'viem/account-abstraction'
 * import { privateKeyToAccount } from 'viem/accounts'
 * import { client } from './client.js'
 *
 * const account = toGianoSmartAccount({
 *   client,
 *   owners: [privateKeyToAccount('0x...')],
 * })
 */
export async function toGianoSmartAccount(
	parameters: ToGianoSmartAccountParameters,
): Promise<ToGianoSmartAccountReturnType> {
	const { client, owners, nonce = 0n, factoryAddress } = parameters;

	let address = parameters.address;

	const entryPoint = {
		abi: GianoEntryPointAbi,
		address: GianoEntryPointAddress,
		version: GianoEntryPointVersion,
	} as const;
	const factory = {
		abi: factoryAbi,
		address: factoryAddress,
	} as const;

	const owners_bytes = owners.map((owner) => {
		if (typeof owner === "string") return pad(owner);
		if (owner.type === "webAuthn") return owner.publicKey;
		if (owner.type === "local") return pad(owner.address);
		throw new BaseError("invalid owner type");
	});

	const owner = (() => {
		const owner = owners[0];
		if (typeof owner === "string")
			return { address: owner, type: "address" } as const;
		return owner;
	})();

	const ownerBytes = owners_bytes[0];

	// Signatures are bound to a chain id, so signing needs a client with a chain.
	const requireChainId = (): number => {
		if (!client.chain)
			throw new BaseError("the account's client has no chain to sign for");
		return client.chain.id;
	};

	async function signStaticCallPermission(
		this: SmartAccount<GianoSmartAccountImplementation>,
		{
			target,
			data,
			signedAt: requestedSignedAt,
		}: SignStaticCallPermissionParameters,
	) {
		const signedAt =
			requestedSignedAt ??
			Number((await getBlock(client)).timestamp) -
				STATIC_CALL_SIGNED_AT_BACKDATE_SECONDS;
		const hash = staticCallHash({ target, data, signedAt });
		const signature = await this.sign({ hash });

		return {
			signature,
			signedAt,
		};
	}

	return toSmartAccount({
		client,
		entryPoint,

		async decodeCalls(data) {
			const result = decodeFunctionData({
				abi,
				data,
			});

			if (result.functionName === "execute")
				return [
					{ to: result.args[0], value: result.args[1], data: result.args[2] },
				];
			if (result.functionName === "executeBatch")
				return result.args[0].map((arg) => ({
					to: arg.target,
					value: arg.value,
					data: arg.data,
				}));
			throw new BaseError(
				`unable to decode calls for "${result.functionName}"`,
			);
		},

		async encodeCalls(calls) {
			if (calls.length === 1)
				return encodeFunctionData({
					abi,
					functionName: "execute",
					args: [calls[0].to, calls[0].value ?? 0n, calls[0].data ?? "0x"],
				});
			return encodeFunctionData({
				abi,
				functionName: "executeBatch",
				args: [
					calls.map((call) => ({
						data: call.data ?? "0x",
						target: call.to,
						value: call.value ?? 0n,
					})),
				],
			});
		},

		async getAddress() {
			address ??= await readContract(client, {
				...factory,
				functionName: "getAddress",
				args: [owners_bytes, nonce],
			});
			return address;
		},

		async getFactoryArgs() {
			const factoryData = encodeFunctionData({
				abi: factory.abi,
				functionName: "createAccount",
				args: [owners_bytes, nonce],
			});
			return { factory: factory.address, factoryData };
		},

		async getStubSignature() {
			if (owner.type === "webAuthn")
				return "0x0000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000c0000000000000000000000000000000000000000000000000000000000000012000000000000000000000000000000000000000000000000000000000000000170000000000000000000000000000000000000000000000000000000000000001949fc7c88032b9fcb5f6efc7a7b8c63668eae9871b765e23123bb473ff57aa831a7c0d9276168ebcc29f2875a0239cffdf2a9cd1c2007c5c77c071db9264df1d000000000000000000000000000000000000000000000000000000000000002549960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d97630500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008a7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a2273496a396e6164474850596759334b7156384f7a4a666c726275504b474f716d59576f4d57516869467773222c226f726967696e223a2268747470733a2f2f7369676e2e636f696e626173652e636f6d222c2263726f73734f726967696e223a66616c73657d00000000000000000000000000000000000000000000";
			return wrapSignature({
				ownerBytes,
				signature:
					"0xfffffffffffffffffffffffffffffff0000000000000000000000000000000007aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1c",
			});
		},

		async sign(parameters) {
			const address = await this.getAddress();

			const typedData = toReplaySafeTypedData({
				address,
				chainId: requireChainId(),
				hash: parameters.hash,
			});

			if (owner.type === "address") throw new Error("owner cannot sign");
			const signature = await signTypedData({ owner, typedData });

			return wrapSignature({
				ownerBytes,
				signature,
			});
		},

		async signMessage(parameters) {
			const { message } = parameters;
			const address = await this.getAddress();

			const typedData = toReplaySafeTypedData({
				address,
				chainId: requireChainId(),
				hash: hashMessage(message),
			});

			if (owner.type === "address") throw new Error("owner cannot sign");
			const signature = await signTypedData({ owner, typedData });

			return wrapSignature({
				ownerBytes,
				signature,
			});
		},

		async signTypedData(parameters) {
			const { domain, types, primaryType, message } =
				parameters as TypedDataDefinition<TypedData, string>;
			const address = await this.getAddress();

			const typedData = toReplaySafeTypedData({
				address,
				chainId: requireChainId(),
				hash: hashTypedData({
					domain,
					message,
					primaryType,
					types,
				}),
			});

			if (owner.type === "address") throw new Error("owner cannot sign");
			const signature = await signTypedData({ owner, typedData });

			return wrapSignature({
				ownerBytes,
				signature,
			});
		},

		async signUserOperation(parameters) {
			const { chainId = requireChainId(), ...userOperation } = parameters;

			const address = await this.getAddress();
			const hash = getUserOperationHash({
				chainId,
				entryPointAddress: entryPoint.address,
				entryPointVersion: entryPoint.version,
				userOperation: {
					...(userOperation as unknown as UserOperation),
					sender: address,
				},
			});

			if (owner.type === "address") throw new Error("owner cannot sign");
			const signature = await sign({ hash, owner });

			return wrapSignature({
				ownerBytes,
				signature,
			});
		},
		signStaticCallPermission,
		userOperation: {
			async estimateGas(userOperation) {
				if (owner.type !== "webAuthn") return;

				// Accounts with WebAuthn owner require a minimum verification gas limit of 800,000.
				return {
					verificationGasLimit: BigInt(
						Math.max(Number(userOperation.verificationGasLimit ?? 0n), 800_000),
					),
				};
			},
		},

		extend: { abi, factory, signStaticCallPermission },
	});
}

export type GianoSmartAccount = Awaited<ReturnType<typeof toGianoSmartAccount>>;

const SIGNED_STATIC_CALL_SELECTOR = toFunctionSelector(
	getAbiItem({ abi: gianoSmartWalletAbi, name: "signedStaticCall" }),
);

/**
 * The hash an owner signs to authorise one `signedStaticCall`. It matches
 * `AuthenticatedStaticCaller.staticCallHash`: it covers the target and the calldata, so the
 * signature authorises exactly one read. The wallet wraps it in `replaySafeHash` before it
 * checks the signature, and `sign` does the same.
 */
export function staticCallHash({
	target,
	data,
	signedAt,
}: {
	target: Address;
	data: Hex;
	signedAt: number | bigint;
}): Hash {
	return keccak256(
		encodeAbiParameters(
			[
				{ type: "bytes4" },
				{ type: "uint256" },
				{ type: "address" },
				{ type: "bytes32" },
			],
			[SIGNED_STATIC_CALL_SELECTOR, BigInt(signedAt), target, keccak256(data)],
		),
	);
}

/////////////////////////////////////////////////////////////////////////////////////////////
// Utilities
/////////////////////////////////////////////////////////////////////////////////////////////

/** @internal */
export async function signTypedData({
	typedData,
	owner,
}: {
	typedData: TypedDataDefinition;
	owner: OneOf<LocalAccount | WebAuthnAccount>;
}): Promise<Hex> {
	if (owner.type === "local" && owner.signTypedData)
		return owner.signTypedData(typedData);

	const hash = hashTypedData(typedData);
	return sign({ hash, owner });
}

/** @internal */
export async function sign({
	hash,
	owner,
}: {
	hash: Hash;
	owner: OneOf<LocalAccount | WebAuthnAccount>;
}): Promise<Hex> {
	// WebAuthn Account (Passkey)
	if (owner.type === "webAuthn") {
		const { signature, webauthn, raw } = await owner.sign({
			hash,
		});
		return toWebAuthnSignature({ signature, webauthn, raw });
	}

	if (owner.sign) return owner.sign({ hash });

	throw new BaseError("`owner` does not support raw sign.");
}

/** The EIP-712 envelope the wallet signs instead of a raw hash (ERC1271.sol `replaySafeHash`). */
export type ReplaySafeTypedData = {
	readonly domain: {
		readonly chainId: number;
		readonly name: "Giano Smart Wallet";
		readonly verifyingContract: Address;
		readonly version: "1";
	};
	readonly types: {
		readonly GianoSmartWalletMessage: readonly [
			{ readonly name: "hash"; readonly type: "bytes32" },
		];
	};
	readonly primaryType: "GianoSmartWalletMessage";
	readonly message: { readonly hash: Hash };
};

/** @internal */
export function toReplaySafeTypedData({
	address,
	chainId,
	hash,
}: {
	address: Address;
	chainId: number;
	hash: Hash;
}): ReplaySafeTypedData {
	return {
		domain: {
			chainId,
			name: "Giano Smart Wallet",
			verifyingContract: address,
			version: "1",
		},
		types: {
			GianoSmartWalletMessage: [
				{
					name: "hash",
					type: "bytes32",
				},
			],
		},
		primaryType: "GianoSmartWalletMessage",
		message: {
			hash,
		},
	} as const;
}

/** The P-256 group order. */
const P256_N =
	0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

/**
 * Decodes an authenticator's DER `SEQUENCE { INTEGER r, INTEGER s }` into `r` and a low-s `s`
 * (webauthn-sol rejects `s > n/2`).
 *
 * viem's `WebAuthnAccount.sign` already returns a parsed `signature`, but it comes from ox's
 * `parseAsn1Signature`, which assumes `r` is 32 or 33 bytes. DER integers are minimal, so an `r`
 * with a leading zero byte — about one signature in 256 — is 31 bytes or fewer, and ox then reads
 * `s`'s INTEGER tag into `r`: the account rejects the result (AA24 / `InvalidSignature()`).
 *
 * @internal
 */
export function parseDerSignature(der: Uint8Array): { r: bigint; s: bigint } {
	// A P-256 signature is at most 72 bytes, so every length here is short-form.
	if (der.length < 8 || der[0] !== 0x30 || der[1] !== der.length - 2) {
		throw new BaseError("Malformed WebAuthn signature: not a DER sequence.");
	}
	let cursor = 2;
	const readInteger = () => {
		const length = der[cursor + 1];
		if (
			der[cursor] !== 0x02 ||
			length === undefined ||
			length < 1 ||
			length > 33 ||
			cursor + 2 + length > der.length
		) {
			throw new BaseError(
				"Malformed WebAuthn signature: expected a DER integer.",
			);
		}
		const value = BigInt(toHex(der.subarray(cursor + 2, cursor + 2 + length)));
		cursor += 2 + length;
		if (value === 0n || value >= P256_N)
			throw new BaseError(
				"Malformed WebAuthn signature: integer out of range.",
			);
		return value;
	};
	const r = readInteger();
	const s = readInteger();
	if (cursor !== der.length)
		throw new BaseError("Malformed WebAuthn signature: trailing bytes.");
	return { r, s: s > P256_N / 2n ? P256_N - s : s };
}

/** `r` and `s` of a 64-byte signature; ox 1 returns them as 32-byte hex strings. */
function fromSignatureHex(signature: Hex): { r: bigint; s: bigint } {
	const { r, s } = Signature.fromHex(signature);
	return { r: BigInt(r), s: BigInt(s) };
}

/**
 * ABI-encodes a passkey signature as webauthn-sol's `WebAuthnAuth`. When the authenticator's
 * assertion (`raw`) is available, `r` and `s` are decoded from its DER bytes rather than taken from
 * `signature` — see {@link parseDerSignature} for why.
 *
 * @internal
 */
export function toWebAuthnSignature({
	webauthn,
	signature,
	raw,
}: {
	webauthn: Awaited<ReturnType<WebAuthnAccount["sign"]>>["webauthn"];
	signature: Hex;
	raw?: WebAuthnP256.sign.ReturnType["raw"] | undefined;
}): Hex {
	const der = (raw?.response as AuthenticatorAssertionResponse | undefined)
		?.signature;
	const { r, s } = der
		? parseDerSignature(new Uint8Array(der))
		: fromSignatureHex(signature);
	return encodeAbiParameters(
		[
			{
				components: [
					{
						name: "authenticatorData",
						type: "bytes",
					},
					{ name: "clientDataJSON", type: "bytes" },
					{ name: "challengeIndex", type: "uint256" },
					{ name: "typeIndex", type: "uint256" },
					{
						name: "r",
						type: "uint256",
					},
					{
						name: "s",
						type: "uint256",
					},
				],
				type: "tuple",
			},
		],
		[
			{
				authenticatorData: webauthn.authenticatorData,
				clientDataJSON: stringToHex(webauthn.clientDataJSON),
				challengeIndex: BigInt(
					webauthn.challengeIndex ??
						webauthn.clientDataJSON.indexOf('"challenge"'),
				),
				typeIndex: BigInt(
					webauthn.typeIndex ?? webauthn.clientDataJSON.indexOf('"type"'),
				),
				r,
				s,
			},
		],
	);
}

/** @internal */
export function wrapSignature(parameters: {
	ownerBytes: Hex;
	signature: Hex;
}): Hex {
	const { ownerBytes } = parameters;
	const signatureData = (() => {
		if (size(parameters.signature) !== 65) return parameters.signature;
		const signature = parseSignature(parameters.signature);
		return encodePacked(
			["bytes32", "bytes32", "uint8"],
			[signature.r, signature.s, signature.yParity === 0 ? 27 : 28],
		);
	})();
	return encodeAbiParameters(
		[
			{
				components: [
					{
						name: "ownerBytes",
						type: "bytes",
					},
					{
						name: "signatureData",
						type: "bytes",
					},
				],
				type: "tuple",
			},
		],
		[
			{
				ownerBytes,
				signatureData,
			},
		],
	);
}

/////////////////////////////////////////////////////////////////////////////////////////////
// Constants
/////////////////////////////////////////////////////////////////////////////////////////////

const abi: typeof gianoSmartWalletAbi = gianoSmartWalletAbi;

const factoryAbi: typeof gianoSmartWalletFactoryAbi =
	gianoSmartWalletFactoryAbi;
