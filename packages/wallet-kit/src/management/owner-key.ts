import {
	type OwnerSet,
	publicKeyOwnerBytes,
} from "@appliedblockchain/giano-wallet-core";
import type { Hex } from "viem";

/**
 * Owners are matched by their owner bytes (WM-02), whatever the case of the hex: these are the one
 * spelling of that comparison.
 */

/** The key an owner is looked up by: its owner bytes, lower-cased. */
export const ownerKey = (ownerBytes: Hex): string => ownerBytes.toLowerCase();

/** {@link ownerKey} of the passkey with this public key. */
export const passkeyOwnerKey = (x: Hex, y: Hex): string =>
	ownerKey(publicKeyOwnerBytes(x, y));

/** True when the two owner bytes are the same owner. */
export const sameOwner = (a: Hex, b: Hex): boolean =>
	ownerKey(a) === ownerKey(b);

/** True when the set lists this Ethereum account as an owner. */
export const listsAddressOwner = (set: OwnerSet, address: string): boolean =>
	set.owners.some(
		(owner) =>
			owner.kind === "address" &&
			owner.address?.toLowerCase() === address.toLowerCase(),
	);
