import {
	type OwnerSet,
	publicKeyOwnerBytes,
} from "@appliedblockchain/giano-wallet-core";
import { type Hex, pad } from "viem";
import { describe, expect, it } from "vitest";
import {
	listsAddressOwner,
	ownerKey,
	passkeyOwnerKey,
	sameOwner,
} from "../../src/management/owner-key";

const x = pad("0xAB", { size: 32 }) as Hex;
const y = pad("0xCD", { size: 32 }) as Hex;

describe("matching owners by their owner bytes (WM-02)", () => {
	it("keys an owner by its bytes, whatever the case of the hex", () => {
		expect(ownerKey("0xABCDEF")).toBe("0xabcdef");
		expect(passkeyOwnerKey(x, y)).toBe(publicKeyOwnerBytes(x, y).toLowerCase());
		expect(passkeyOwnerKey(x.toUpperCase().replace("0X", "0x") as Hex, y)).toBe(
			passkeyOwnerKey(x, y),
		);
	});

	it("says two spellings of the same bytes are the same owner", () => {
		expect(sameOwner("0xABCDEF", "0xabcdef")).toBe(true);
		expect(sameOwner("0xabcdef", "0xabcdee")).toBe(false);
	});

	it("finds an Ethereum account among a set's owners, never a passkey", () => {
		const address = "0x52908400098527886E0F7030069857D2E4169EE7";
		const set = {
			deployed: true,
			owners: [
				{ kind: "passkey", ownerBytes: publicKeyOwnerBytes(x, y) },
				{ kind: "address", address, ownerBytes: pad(address, { size: 32 }) },
			],
		} as unknown as OwnerSet;
		expect(listsAddressOwner(set, address.toLowerCase())).toBe(true);
		expect(
			listsAddressOwner(set, "0x1111111111111111111111111111111111111111"),
		).toBe(false);
	});
});
