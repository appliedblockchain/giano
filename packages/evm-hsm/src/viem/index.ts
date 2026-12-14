import {
	type Hex,
	hashMessage,
	hashTypedData,
	hexToBytes,
	keccak256,
	serializeSignature,
	serializeTransaction,
} from "viem";
import { type LocalAccount, toAccount } from "viem/accounts";
import { HsmSigner, type KeyProvider, type Signature } from "../core/index.js";

async function signHash(hsm: HsmSigner, hash: Hex): Promise<Signature> {
	return hsm.sign(hexToBytes(hash));
}

/**
 * Wraps an {@link HsmSigner} as a viem `LocalAccount`. The account resolves its
 * address eagerly (viem requires it synchronously), so this factory is async.
 */
export async function toViemAccount(hsm: HsmSigner): Promise<LocalAccount> {
	const address = await hsm.getAddress();

	return toAccount({
		address,

		async sign({ hash }) {
			return serializeSignature(await signHash(hsm, hash));
		},

		async signMessage({ message }) {
			return serializeSignature(await signHash(hsm, hashMessage(message)));
		},

		async signTypedData(typedData) {
			return serializeSignature(await signHash(hsm, hashTypedData(typedData)));
		},

		async signTransaction(transaction, options) {
			const serializer = options?.serializer ?? serializeTransaction;
			const unsigned = await serializer(transaction);
			const signature = await signHash(hsm, keccak256(unsigned));
			return serializer(transaction, {
				r: signature.r,
				s: signature.s,
				v: signature.v,
				yParity: signature.yParity,
			});
		},
	});
}

/**
 * Convenience: build a viem `LocalAccount` directly from a {@link KeyProvider}.
 */
export async function keyProviderToViemAccount(
	provider: KeyProvider,
): Promise<LocalAccount> {
	return toViemAccount(new HsmSigner(provider));
}
