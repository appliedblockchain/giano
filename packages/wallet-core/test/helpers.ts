import {
	gianoSmartWalletAbi,
	gianoSmartWalletFactoryAbi,
} from "@appliedblockchain/giano-contracts";
import {
	type Address,
	type Chain,
	createPublicClient,
	custom,
	decodeFunctionData,
	encodeFunctionResult,
	getAbiItem,
	type Hex,
	type PublicClient,
	toFunctionSelector,
} from "viem";
import type { WebAuthnAccount } from "viem/account-abstraction";
import {
	type BundlerClientConfig,
	createBundlerClient,
	toWebAuthnAccount,
} from "viem/account-abstraction";
import {
	type ToGianoSmartAccountReturnType,
	toGianoSmartAccount,
} from "../src/account";
import type { GianoProviderChain } from "../src/provider";
import type { GianoProviderInjection } from "../src/provider-injection";
import type { MockAuthenticator } from "./webauthn-mock";

export const TEST_CHAIN_ID = 31337;
export const FACTORY_ADDRESS =
	"0x00000000000000000000000000000000f00d5678" as Address;
export const WALLET_ADDRESS =
	"0x000000000000000000000000000000000000abcd" as Address;

export const testChain: Chain = {
	id: TEST_CHAIN_ID,
	name: "giano-test",
	nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
	rpcUrls: { default: { http: ["http://localhost:8545"] } },
};

const selectorOf = (abi: readonly unknown[], name: string): Hex =>
	toFunctionSelector(getAbiItem({ abi, name } as never) as never);

const FACTORY_GET_ADDRESS = selectorOf(
	gianoSmartWalletFactoryAbi,
	"getAddress",
);
const WALLET_SIGNATURE_LIFETIME = selectorOf(
	gianoSmartWalletAbi,
	"getSignatureLifetime",
);
const ENTRY_POINT_GET_NONCE = "0x35567e1a";
const WALLET_SIGNED_STATIC_CALL = selectorOf(
	gianoSmartWalletAbi,
	"signedStaticCall",
);
const WALLET_IS_OWNER_BYTES = selectorOf(gianoSmartWalletAbi, "isOwnerBytes");

export type MockClientOptions = {
	/** Address the factory's `getAddress` returns (the counterfactual wallet address). */
	walletAddress?: Address;
	/**
	 * Bytecode returned by `eth_getCode`. A function receives the 0-based call index so a
	 * test can flip "not deployed" → "deployed" across polls.
	 */
	code?: Hex | ((callIndex: number) => Hex);
	/** Value returned by `getSignatureLifetime` (seconds). */
	signatureLifetime?: bigint;
	/** Raw bytes returned by `signedStaticCall`. */
	staticCallResult?: Hex;
	/**
	 * Revert data for a `signedStaticCall`, by 0-based call index. Return undefined to answer
	 * with `staticCallResult` instead.
	 */
	staticCallRevert?: (
		callIndex: number,
	) => Hex | undefined | Promise<Hex | undefined>;
	/**
	 * Answers `isOwnerBytes` on the wallet at `wallet`. Defaults to "not an owner", so a test that
	 * connects to an explicit address must say which passkeys own it.
	 */
	isOwner?: (wallet: Address, ownerBytes: Hex) => boolean;
	/** Timestamp (seconds) of the latest block, returned by `eth_getBlockByNumber`. */
	blockTimestamp?: bigint;
	/** Observe every JSON-RPC request the client makes. A returned promise delays the answer. */
	onRequest?: (method: string, params: unknown) => void | Promise<void>;
};

/**
 * A hand-rolled viem transport that answers the exact `eth_call`/`eth_getCode`
 * requests the Giano account + provider make, with correctly ABI-encoded
 * results, so no real chain is needed.
 */
export function createMockTransport(options: MockClientOptions = {}) {
	const {
		walletAddress = WALLET_ADDRESS,
		code = "0x",
		signatureLifetime = 3600n,
		staticCallResult = "0x",
		staticCallRevert,
		blockTimestamp = 1_800_000_000n,
		isOwner = () => false,
		onRequest,
	} = options;

	let getCodeCalls = 0;
	let staticCalls = 0;

	const request = async ({
		method,
		params,
	}: {
		method: string;
		params: unknown;
	}): Promise<unknown> => {
		await onRequest?.(method, params);
		switch (method) {
			case "eth_chainId":
				return `0x${TEST_CHAIN_ID.toString(16)}`;
			case "eth_gasPrice":
				return "0x3b9aca00"; // 1 gwei
			// Answered as a real RPC does: viem 2.58 estimates the priority fee alongside the block read,
			// and without this it falls back to eth_gasPrice itself.
			case "eth_maxPriorityFeePerGas":
				return "0x3b9aca00"; // 1 gwei
			case "eth_getBlockByNumber":
				return {
					number: "0x1",
					hash: `0x${"11".repeat(32)}`,
					parentHash: `0x${"00".repeat(32)}`,
					timestamp: `0x${blockTimestamp.toString(16)}`,
					transactions: [],
				};
			case "eth_getCode": {
				const value = typeof code === "function" ? code(getCodeCalls) : code;
				getCodeCalls += 1;
				return value;
			}
			case "eth_call": {
				const { data, to } = (params as [{ data: Hex; to: Address }])[0];
				const selector = data.slice(0, 10) as Hex;
				if (selector === FACTORY_GET_ADDRESS)
					return encodeFunctionResult({
						abi: gianoSmartWalletFactoryAbi,
						functionName: "getAddress",
						result: walletAddress,
					});
				if (selector === WALLET_SIGNATURE_LIFETIME)
					return encodeFunctionResult({
						abi: gianoSmartWalletAbi,
						functionName: "getSignatureLifetime",
						result: signatureLifetime,
					});
				if (selector === WALLET_IS_OWNER_BYTES) {
					const { args } = decodeFunctionData({
						abi: gianoSmartWalletAbi,
						data,
					});
					return encodeFunctionResult({
						abi: gianoSmartWalletAbi,
						functionName: "isOwnerBytes",
						result: isOwner(to, (args as readonly [Hex])[0]),
					});
				}
				if (selector === WALLET_SIGNED_STATIC_CALL) {
					const callIndex = staticCalls;
					staticCalls += 1;
					const revertData = await staticCallRevert?.(callIndex);
					// the shape a node returns for a reverted eth_call
					if (revertData)
						throw { code: 3, message: "execution reverted", data: revertData };
					return encodeFunctionResult({
						abi: gianoSmartWalletAbi,
						functionName: "signedStaticCall",
						result: staticCallResult,
					});
				}
				// The EntryPoint's getNonce(address,uint192), which viem reads when it prepares an
				// operation: a fresh account, nonce 0.
				if (selector === ENTRY_POINT_GET_NONCE) return `0x${"00".repeat(32)}`;
				return "0x";
			}
			default:
				throw new Error(`mock transport: unhandled method ${method}`);
		}
	};

	return {
		transport: custom({ request }, { retryCount: 0 }),
		getCodeCallCount: () => getCodeCalls,
	};
}

/**
 * A viem PublicClient backed by {@link createMockTransport}.
 */
export function createMockClient(options: MockClientOptions = {}): {
	client: PublicClient<ReturnType<typeof custom>, Chain>;
	getCodeCallCount: () => number;
} {
	const { transport, getCodeCallCount } = createMockTransport(options);
	const client = createPublicClient({
		chain: testChain,
		transport,
		pollingInterval: 5,
	});
	return { client, getCodeCallCount };
}

export type MockBundlerOptions = {
	userOpHash?: Hex;
	onSend?: (userOp: unknown) => void;
	receiptSuccess?: boolean;
	/**
	 * Whether the client estimates fees itself, as one created with viem's
	 * `userOperation.estimateFeesPerGas` does. True by default: `createGianoProvider` refuses a
	 * chain whose bundler does not, unless the provider is given `estimateFeesPerGas`.
	 */
	estimatesFees?: boolean;
};

/** The fees the mock bundler's own estimate answers. */
export const MOCK_BUNDLER_FEES = {
	maxFeePerGas: 2_000_000_000n,
	maxPriorityFeePerGas: 1_000_000_000n,
} as const;

/** A minimal ERC-4337 bundler client stub covering the calls the provider makes. */
export function createMockBundler(options: MockBundlerOptions = {}) {
	const {
		userOpHash = `0x${"11".repeat(32)}` as Hex,
		onSend,
		receiptSuccess = true,
		estimatesFees = true,
	} = options;
	const gas = {
		callGasLimit: 100_000n,
		verificationGasLimit: 900_000n,
		preVerificationGas: 50_000n,
	};
	const sent: unknown[] = [];

	const bundler = {
		...(estimatesFees
			? { userOperation: { estimateFeesPerGas: async () => MOCK_BUNDLER_FEES } }
			: {}),
		async request({
			method,
			params,
		}: {
			method: string;
			params: [unknown, unknown];
		}) {
			if (method !== "eth_sendUserOperation")
				throw new Error(`mock bundler: unhandled method ${method}`);
			sent.push(params[0]);
			onSend?.(params[0]);
			return userOpHash;
		},
		async sendUserOperation(userOp: unknown) {
			sent.push(userOp);
			onSend?.(userOp);
			return userOpHash;
		},
		async estimateUserOperationGas() {
			return gas;
		},
		async prepareUserOperation(userOp: Record<string, unknown>) {
			// As viem does: calls are encoded by the account, so two or more become executeBatch.
			const account = userOp.account as
				| { encodeCalls?: (calls: unknown) => Promise<Hex> }
				| undefined;
			const encoded =
				userOp.calls && account?.encodeCalls
					? await account.encodeCalls(userOp.calls)
					: undefined;
			return {
				account: userOp.account,
				sender: (userOp.sender as Address) ?? WALLET_ADDRESS,
				nonce: 0n,
				callData: (userOp.callData as Hex) ?? encoded ?? "0x",
				...gas,
				maxFeePerGas: (userOp.maxFeePerGas as bigint) ?? 0n,
				maxPriorityFeePerGas: (userOp.maxPriorityFeePerGas as bigint) ?? 0n,
				signature: "0x" as Hex,
			};
		},
		async waitForUserOperationReceipt() {
			return {
				receipt: { transactionHash: `0x${"22".repeat(32)}` },
				success: receiptSuccess,
			} as never;
		},
	};

	return { bundler: bundler as never, sentUserOps: sent };
}

/**
 * A real viem bundler client over a recording transport, for the tests that need what viem itself
 * does with an operation (prepare once, sign once, send). `sentUserOps` holds the operations as
 * they went out in `eth_sendUserOperation`.
 */
export function createRpcBundler(
	options: {
		userOpHash?: Hex;
		/** viem's paymaster hooks, which run while the operation is prepared. */
		paymaster?: BundlerClientConfig["paymaster"];
	} = {},
) {
	const userOpHash = options.userOpHash ?? (`0x${"11".repeat(32)}` as Hex);
	const sentUserOps: Record<string, unknown>[] = [];
	const methods: string[] = [];
	const bundler = createBundlerClient({
		chain: testChain,
		transport: custom(
			{
				async request({
					method,
					params,
				}: {
					method: string;
					params: [Record<string, unknown>, unknown];
				}) {
					methods.push(method);
					if (method === "eth_estimateUserOperationGas") {
						return {
							callGasLimit: "0x186a0",
							verificationGasLimit: "0xdbba0",
							preVerificationGas: "0xc350",
						};
					}
					if (method === "eth_sendUserOperation") {
						sentUserOps.push(params[0]);
						return userOpHash;
					}
					throw new Error(`rpc bundler: unhandled method ${method}`);
				},
			},
			{ retryCount: 0 },
		),
		userOperation: { estimateFeesPerGas: async () => MOCK_BUNDLER_FEES },
		...(options.paymaster ? { paymaster: options.paymaster } : {}),
	});
	return { bundler, sentUserOps, methods };
}

/** Builds a WebAuthn owner (real-crypto keypair) via the mock authenticator, ready for toGianoSmartAccount. */
export async function createWebAuthnOwner(
	authenticator: MockAuthenticator,
): Promise<{ owner: WebAuthnAccount; rawId: ArrayBuffer }> {
	const created = await authenticator.create({
		publicKey: {
			rp: { id: "localhost", name: "giano" },
			user: {
				id: new Uint8Array([1, 2, 3, 4]),
				name: "test",
				displayName: "test",
			},
			challenge: new Uint8Array([1, 2, 3, 4]),
			pubKeyCredParams: [{ type: "public-key", alg: -7 }],
		},
	} as CredentialCreationOptions);
	const { x, y } = authenticator.getPublicKeyXY(created.rawId);
	const owner = toWebAuthnAccount({
		credential: { id: created.id, publicKey: `0x${x.slice(2)}${y.slice(2)}` },
	});
	return { owner, rawId: created.rawId };
}

/** Builds a Giano smart account with a real-crypto WebAuthn owner against the mock client. */
export async function createTestGianoAccount(
	authenticator: MockAuthenticator,
	clientOptions: MockClientOptions = {},
): Promise<{
	account: ToGianoSmartAccountReturnType;
	client: PublicClient<ReturnType<typeof custom>, Chain>;
}> {
	const { client } = createMockClient(clientOptions);
	const { owner } = await createWebAuthnOwner(authenticator);
	const account = await toGianoSmartAccount({
		client,
		owners: [owner],
		factoryAddress: FACTORY_ADDRESS,
	});
	return { account, client };
}

/** One entry of `createGianoProvider`'s `chains`, for the test chain unless overridden. */
export function providerChain(
	overrides: Partial<GianoProviderChain> = {},
): GianoProviderChain {
	return {
		chain: testChain,
		transport: createMockTransport({ code: "0xabcd" }).transport,
		bundler: createMockBundler().bundler,
		factoryAddress: FACTORY_ADDRESS,
		...overrides,
	};
}

/**
 * A reference `GianoProviderInjection` backed by the WebAuthn mock authenticator:
 * public keys come from the real mock keypairs, so sign-in/registration are genuine.
 */
export function createMockInjection(
	authenticator: MockAuthenticator,
	overrides: Partial<GianoProviderInjection> & {
		credentialId?: BufferSource | null;
	} = {},
): GianoProviderInjection {
	const challenge = new Uint8Array([9, 8, 7, 6, 5, 4, 3, 2]);
	return {
		getNameForCredential: () => "Test Passkey",
		getCredentialInfo: async () => ({
			credentialId: overrides.credentialId ?? null,
			challenge,
		}),
		onCredentialCreated: async () => {},
		encodeUserId: (id: string) => new TextEncoder().encode(id.padEnd(37, "0")),
		onCredentialSignedIn: async () => true,
		getPublicKeyByCredentialId: async (rawId: ArrayBuffer) =>
			authenticator.getPublicKeyXY(rawId),
		...overrides,
	};
}
