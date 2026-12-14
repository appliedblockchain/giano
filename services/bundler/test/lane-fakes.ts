import type {
	EcdsaSignature,
	KeyProvider,
} from "@appliedblockchain/giano-evm-hsm/core";
import { MockKeyProvider } from "@appliedblockchain/giano-evm-hsm/mock";
import { type Logger, pino } from "pino";
import {
	type Address,
	bytesToHex,
	type Hex,
	keccak256,
	type PublicClient,
	parseTransaction,
	recoverTransactionAddress,
	serializeTransaction,
	type TransactionSerializable,
} from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import type { UserOp } from "../src/userop.js";

/**
 * Fakes for the executor-lane tests (OpenSpec `hsm-signing-keys`, design D5): a KMS key that can stop
 * answering or refuse to sign, and a node that records the raw transactions it receives and mines them
 * only when told.
 */

export const keyRef = (n: number) =>
	`arn:aws:kms:eu-west-2:123456789012:key/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;

/**
 * A KMS key over a real in-memory key: `ok` signs, `down` fails every call (an AWS SDK or network
 * error), `hang` never answers (a missed deadline), `refuse-sign` answers `GetPublicKey` but refuses
 * `Sign` (a missing `kms:Sign` grant), and `garbage` returns a signature that is not this key's (an
 * error outside the KMS call).
 */
export class FakeKmsKey implements KeyProvider {
	mode: "ok" | "down" | "hang" | "refuse-sign" | "garbage" = "ok";
	readonly privateKey: Hex;
	readonly address: Address;
	/** Every digest sent to `Sign`, as hex. */
	readonly digests: Hex[] = [];
	publicKeyCalls = 0;
	private readonly inner: MockKeyProvider;

	constructor(privateKey: Hex = generatePrivateKey()) {
		this.privateKey = privateKey;
		this.address = privateKeyToAccount(privateKey).address;
		this.inner = new MockKeyProvider({ privateKey });
	}

	async getPublicKey(): Promise<Uint8Array> {
		this.publicKeyCalls++;
		if (this.mode === "down")
			throw new Error("getaddrinfo ENOTFOUND kms.eu-west-2.amazonaws.com");
		if (this.mode === "hang") return new Promise(() => {});
		return this.inner.getPublicKey();
	}

	async sign(digest: Uint8Array): Promise<EcdsaSignature> {
		this.digests.push(bytesToHex(digest));
		if (this.mode === "down")
			throw new Error("getaddrinfo ENOTFOUND kms.eu-west-2.amazonaws.com");
		if (this.mode === "refuse-sign")
			throw Object.assign(new Error("not authorized to perform: kms:Sign"), {
				name: "AccessDeniedException",
			});
		if (this.mode === "hang") return new Promise(() => {});
		if (this.mode === "garbage") return { r: 1n, s: 1n };
		return this.inner.sign(digest);
	}
}

export type SentTransaction = {
	from: Address;
	nonce: number;
	hash: Hex;
	to: Address | undefined;
	maxFeePerGas: bigint | undefined;
	serialized: Hex;
	/** The 32-byte hash the sender signed. */
	signingHash: Hex;
};

const USER_OPERATION_EVENT =
	"0x49628fd1471006c1482da88028e9ce4dbb080b815c9b0344d39e5a8e6ec1419f";

/**
 * A node that accepts every raw transaction, recovers its sender, and mines nothing until `mine` is
 * called. A mined handleOps transaction carries the UserOperationEvent of the operation it names.
 */
export type FakeNode = {
	client: PublicClient;
	sent: SentTransaction[];
	/** Mines one sent transaction: its sender's nonce moves on, and its receipt appears. */
	mine(transaction: SentTransaction, userOpHash?: Hex): void;
};

export function fakeNode(entryPoint: Address): FakeNode {
	const sent: SentTransaction[] = [];
	/** Each address's mined nonce count. */
	const minedNonces = new Map<Address, number>();
	const receipts = new Map<Hex, unknown>();

	const pendingNonce = (address: Address) => {
		const mined = minedNonces.get(address) ?? 0;
		const highest = sent
			.filter((tx) => tx.from === address)
			.reduce((max, tx) => Math.max(max, tx.nonce + 1), mined);
		return highest;
	};

	const client = {
		getBlock: async () => ({ baseFeePerGas: 1n }),
		estimateGas: async () => 100_000n,
		getGasPrice: async () => 1_000_000_000n,
		getBalance: async () => 10n ** 18n,
		getTransactionCount: async ({
			address,
			blockTag,
		}: {
			address: Address;
			blockTag?: string;
		}) =>
			blockTag === "pending"
				? pendingNonce(address)
				: (minedNonces.get(address) ?? 0),
		request: async ({
			method,
			params,
		}: {
			method: string;
			params: unknown[];
		}) => {
			if (method === "eth_sendRawTransaction") {
				const serialized = params[0] as Hex;
				const parsed = parseTransaction(serialized);
				const from = await recoverTransactionAddress({
					serializedTransaction: serialized as never,
				});
				const { r, s, v, yParity, ...unsigned } = parsed;
				const hash = keccak256(serialized);
				sent.push({
					from,
					nonce: parsed.nonce ?? 0,
					hash,
					to: parsed.to ?? undefined,
					maxFeePerGas: parsed.maxFeePerGas ?? parsed.gasPrice,
					serialized,
					signingHash: keccak256(
						serializeTransaction(unsigned as TransactionSerializable),
					),
				});
				return hash;
			}
			if (method === "eth_getTransactionReceipt")
				return receipts.get(params[0] as Hex) ?? null;
			throw new Error(`fake node: ${method} is not faked`);
		},
	} as unknown as PublicClient;

	return {
		client,
		sent,
		mine(transaction: SentTransaction, userOpHash?: Hex) {
			minedNonces.set(transaction.from, transaction.nonce + 1);
			receipts.set(transaction.hash, {
				blockNumber: "0x1",
				logs:
					userOpHash === undefined
						? []
						: [
								{
									address: entryPoint,
									topics: [USER_OPERATION_EVENT, userOpHash],
								},
							],
			});
		},
	};
}

/** A valid-looking operation the submitter's prechecks accept. Each `nonce` gives another hash. */
export const userOp = (nonce: bigint, sender?: Address): UserOp => ({
	sender: sender ?? "0xd6120f4d7a2b48735effc7ea0731cb18b3a25a98",
	nonce,
	callData: "0x",
	callGasLimit: 50_000n,
	verificationGasLimit: 100_000n,
	preVerificationGas: 1_000_000n,
	maxFeePerGas: 2_000_000_000n,
	maxPriorityFeePerGas: 1_000_000_000n,
	signature: "0x",
});

/** A logger that keeps every entry, for the assertions on what was logged at error level. */
export function recordingLogger(): {
	log: Logger;
	entries: Array<Record<string, unknown> & { level: number; msg: string }>;
} {
	const entries: Array<
		Record<string, unknown> & { level: number; msg: string }
	> = [];
	const log = pino(
		{ level: "trace" },
		{
			write(line: string) {
				entries.push(JSON.parse(line));
			},
		},
	);
	return { log, entries };
}

export const until = async (
	condition: () => boolean,
	what: string,
	timeoutMs = 5_000,
) => {
	const start = Date.now();
	while (!condition()) {
		if (Date.now() - start > timeoutMs)
			throw new Error(`timed out waiting for ${what}`);
		await new Promise((resolve) => setTimeout(resolve, 5));
	}
};
