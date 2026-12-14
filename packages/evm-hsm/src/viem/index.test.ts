import { bytesToHex, hexToBytes, verifyMessage } from "viem";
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
});
