import { getTypesForEIP712Domain } from "viem";
import { describe, expect, it } from "vitest";
import { describeTypedData } from "../src/typed-data";

const mail = (contents: unknown, type = "string") => ({
	types: { Mail: [{ name: "contents", type }] },
	primaryType: "Mail",
	domain: { name: "Example" },
	message: { contents },
});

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

	it("shows the domain fields the signer hashes when types has no EIP712Domain", () => {
		const domain = {
			name: "USD Coin",
			version: "",
			chainId: "1",
			salt: undefined,
			purpose: "decoy",
		};
		const display = describeTypedData({
			types: { Mail: [{ name: "contents", type: "string" }] },
			primaryType: "Mail",
			domain,
			message: { contents: "hello" },
		});
		const shown = JSON.parse(display.body).domain;
		expect(Object.keys(shown)).toEqual(
			getTypesForEIP712Domain({ domain: domain as never }).map((f) => f.name),
		);
		expect(display.body).not.toContain("decoy");
	});

	it.each([
		["an object in a string field", mail({ note: "Harmless login" })],
		["an array in a string field", mail(["Harmless login"])],
		["a number in a string field", mail(5)],
		["an object in a uint256 field", mail({ note: "1" }, "uint256")],
		["a string in an array field", mail("Harmless login", "string[]")],
		[
			"a string in a struct field",
			{
				types: {
					Mail: [{ name: "from", type: "Person" }],
					Person: [{ name: "length", type: "uint256" }],
				},
				primaryType: "Mail",
				domain: { name: "Example" },
				message: { from: "Harmless login" },
			},
		],
	])(
		"refuses %s, whose signed value is not what would be shown",
		(_, typedData) => {
			expect(() => describeTypedData(typedData)).toThrow();
		},
	);

	it("shows numbers, booleans and strings in atomic fields", () => {
		const display = describeTypedData({
			types: {
				Order: [
					{ name: "amount", type: "uint256" },
					{ name: "open", type: "bool" },
					{ name: "memo", type: "string" },
					{ name: "tags", type: "string[]" },
				],
			},
			primaryType: "Order",
			domain: { name: "Example" },
			message: { amount: 5, open: true, memo: "hi", tags: ["a", "b"] },
		});
		expect(JSON.parse(display.body).message).toEqual({
			amount: 5,
			open: true,
			memo: "hi",
			tags: ["a", "b"],
		});
	});
});

describe("describeTypedData type declarations", () => {
	const tagged = (type: string) => ({
		types: { Tag: [{ name: "value", type }] },
		primaryType: "Tag",
		domain: { name: "Example" },
		message: {
			value:
				"0x0000000000000000000000000000000000000000000000000000000000000001",
		},
	});

	it("shows the field types, so one value under two types signs and looks different", () => {
		const asString = describeTypedData(tagged("string"));
		const asBytes = describeTypedData(tagged("bytes32"));
		expect(asString.body).not.toEqual(asBytes.body);
		expect(JSON.parse(asBytes.body).types.Tag).toEqual([
			{ name: "value", type: "bytes32" },
		]);
	});

	it("shows the struct types the message reaches, and not the unused ones", () => {
		const display = describeTypedData({
			types: {
				Mail: [{ name: "to", type: "Person[]" }],
				Person: [{ name: "wallet", type: "address" }],
				Unused: [{ name: "decoy", type: "string" }],
			},
			primaryType: "Mail",
			domain: { name: "Example" },
			message: {
				to: [{ wallet: "0x0000000000000000000000000000000000000002" }],
			},
		});
		const { types } = JSON.parse(display.body);
		expect(Object.keys(types)).toEqual(["EIP712Domain", "Mail", "Person"]);
		expect(types.EIP712Domain).toEqual([{ name: "name", type: "string" }]);
		expect(display.body).not.toContain("decoy");
	});

	it("flags a hidden character in a nested struct's name", () => {
		const display = describeTypedData({
			types: {
				Mail: [{ name: "from", type: "Pe‮rson" }],
				"Pe‮rson": [{ name: "wallet", type: "address" }],
			},
			primaryType: "Mail",
			domain: { name: "Example" },
			message: {
				from: { wallet: "0x0000000000000000000000000000000000000002" },
			},
		});
		expect(display.hiddenCharacters).toBe(true);
		expect(display.body).toContain("Pe\\u{202e}rson");
	});
});
