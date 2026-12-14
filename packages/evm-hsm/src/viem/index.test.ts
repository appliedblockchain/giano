import {
	bytesToHex,
	hexToBytes,
	parseGwei,
	parseTransaction,
	recoverTransactionAddress,
	type TransactionSerializable,
	verifyMessage,
} from "viem";
import { privateKeyToAccount, sign } from "viem/accounts";
import { describe, expect, it } from "vitest";
import {
	type EcdsaSignature,
	HsmSigner,
	type KeyProvider,
} from "../core/index.js";

import { toViemAccount } from "./index.js";

const privateKeyOne =
	"0x0000000000000000000000000000000000000000000000000000000000000001";
const addressForKeyOne = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";

/** In-memory {@link KeyProvider} backed by a viem private key, for testing. */
class LocalKeyProvider implements KeyProvider {
	private readonly account = privateKeyToAccount(privateKeyOne);
	async getPublicKey(): Promise<Uint8Array> {
		return hexToBytes(this.account.publicKey);
	}
	async sign(digest: Uint8Array): Promise<EcdsaSignature> {
		const sig = await sign({
			hash: bytesToHex(digest),
			privateKey: privateKeyOne,
		});
		return { r: BigInt(sig.r), s: BigInt(sig.s) };
	}
}

describe("toViemAccount", () => {
	it("exposes the derived address", async () => {
		const account = await toViemAccount(new HsmSigner(new LocalKeyProvider()));
		expect(account.address).toBe(addressForKeyOne);
	});

	it("signs a message that viem verifies back to the address", async () => {
		const account = await toViemAccount(new HsmSigner(new LocalKeyProvider()));
		const signature = await account.signMessage({ message: "gm" });
		await expect(
			verifyMessage({ address: addressForKeyOne, message: "gm", signature }),
		).resolves.toBe(true);
	});

	// A transaction round trip: the same signed bytes as a private-key account, the sender recovered
	// from them, and the fields decoded back. Signing is deterministic (RFC 6979) and both normalise s
	// to the lower half, so the bytes must match exactly.
	// Lower case: a decoded transaction gives its address in lower case.
	const recipient = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8";
	const transactions: Record<string, TransactionSerializable> = {
		"a legacy transaction (EIP-155)": {
			type: "legacy",
			chainId: 84532,
			nonce: 7,
			to: recipient,
			value: 1_000_000_000_000_000n,
			gas: 21_000n,
			gasPrice: parseGwei("2"),
		},
		"an EIP-1559 transaction": {
			type: "eip1559",
			chainId: 84532,
			nonce: 8,
			to: recipient,
			value: 2n,
			data: "0xdeadbeef",
			gas: 50_000n,
			maxFeePerGas: parseGwei("3"),
			maxPriorityFeePerGas: parseGwei("1"),
		},
	};

	for (const [name, transaction] of Object.entries(transactions)) {
		it(`signs ${name} as a private-key account does`, async () => {
			const account = await toViemAccount(
				new HsmSigner(new LocalKeyProvider()),
			);
			const signed = await account.signTransaction(transaction);
			await expect(
				privateKeyToAccount(privateKeyOne).signTransaction(transaction),
			).resolves.toBe(signed);
			await expect(
				recoverTransactionAddress({ serializedTransaction: signed as never }),
			).resolves.toBe(addressForKeyOne);
			expect(parseTransaction(signed)).toMatchObject(transaction);
		});
	}
});
