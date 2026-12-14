import { verifyMessage as verifyViemMessage } from "viem";
import { describe, expect, it } from "vitest";
import { createMockSigner, MockKeyProvider } from "./index.js";
import { createMockViemAccount } from "./viem.js";

const privateKeyOne =
	"0x0000000000000000000000000000000000000000000000000000000000000001";
const addressForKeyOne = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";

describe("MockKeyProvider", () => {
	it("derives the known address for a fixed private key", async () => {
		const signer = createMockSigner({ privateKey: privateKeyOne });
		await expect(signer.getAddress()).resolves.toBe(addressForKeyOne);
	});

	it("round-trips the private key as hex", () => {
		const provider = new MockKeyProvider({ privateKey: privateKeyOne });
		expect(provider.privateKeyHex).toBe(privateKeyOne);
	});

	it("generates a random, valid key when none is provided", async () => {
		const a = new MockKeyProvider();
		const b = new MockKeyProvider();
		expect(a.privateKeyHex).not.toBe(b.privateKeyHex);
		const address = await createMockSigner({
			privateKey: a.privateKey,
		}).getAddress();
		expect(address).toMatch(/^0x[0-9a-fA-F]{40}$/);
	});

	it("rejects an invalid private key length", () => {
		expect(() => new MockKeyProvider({ privateKey: "0x1234" })).toThrow();
	});
});

describe("mock viem account", () => {
	it("produces a signature viem verifies back to the address", async () => {
		const account = await createMockViemAccount({ privateKey: privateKeyOne });
		expect(account.address).toBe(addressForKeyOne);
		const signature = await account.signMessage({ message: "gm" });
		await expect(
			verifyViemMessage({
				address: addressForKeyOne,
				message: "gm",
				signature,
			}),
		).resolves.toBe(true);
	});
});
