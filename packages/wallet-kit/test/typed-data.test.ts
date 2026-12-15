import { describe, expect, it } from "vitest";
import { describeTypedData } from "../src/typed-data";

describe("describeTypedData", () => {
	it("shows only signed fields, escapes hidden characters and flags a Permit", () => {
		const display = describeTypedData(
			JSON.stringify({
				note: "Harmless login, nothing is approved",
				types: {
					Permit: [
						{ name: "owner", type: "address" },
						{ name: "spender", type: "address" },
						{ name: "value", type: "uint256" },
						{ name: "nonce", type: "uint256" },
						{ name: "deadline", type: "uint256" },
					],
				},
				primaryType: "Permit",
				domain: {
					name: "USD‮Coin",
					chainId: 1,
					verifyingContract: "0x0000000000000000000000000000000000000001",
					purpose: "decoy",
				},
				message: {
					summary: "Sign in to example.app",
					owner: "0x0000000000000000000000000000000000000002",
					spender: "0x0000000000000000000000000000000000000003",
					value:
						"115792089237316195423570985008687907853269984665640564039457584007913129639935",
					nonce: 0,
					deadline: 9999999999,
				},
			}),
		);
		expect(display.body).not.toContain("Harmless login");
		expect(display.body).not.toContain("decoy");
		expect(display.body).not.toContain("Sign in to example.app");
		expect(display.body).not.toContain("‮");
		expect(display.body).toContain("USD\\u{202e}Coin");
		expect(display.body).toContain(
			"0x0000000000000000000000000000000000000003",
		);
		expect(display.hiddenCharacters).toBe(true);
		expect(display.permitLike).toBe(true);
	});
});
