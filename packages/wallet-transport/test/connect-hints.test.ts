import { describe, expect, it } from "vitest";
import { connectPromptOf, loginHintOf } from "../src/connect-hints";

const ADDRESS = "0xAbCdEf0123456789aBcDeF0123456789abcdef01";

describe("loginHintOf", () => {
	it("accepts a wallet address in any letter case", () => {
		expect(loginHintOf(ADDRESS)).toBe(ADDRESS);
		expect(loginHintOf(ADDRESS.toLowerCase())).toBe(ADDRESS.toLowerCase());
	});

	it.each([
		["an email", "maria@example.com"],
		["a short address", ADDRESS.slice(0, -1)],
		["a long address", `${ADDRESS}0`],
		["surrounding spaces", ` ${ADDRESS} `],
		["a trailing line break", `${ADDRESS}\n`],
		["nothing", undefined],
		["null", null],
		["an object", { address: ADDRESS }],
		["a list", [ADDRESS]],
	])("is null for %s", (_, value) => {
		expect(loginHintOf(value)).toBeNull();
	});
});

describe("connectPromptOf", () => {
	it("accepts the two prompts", () => {
		expect(connectPromptOf("select_account")).toBe("select_account");
		expect(connectPromptOf("create")).toBe("create");
	});

	it.each(["none", "login", "CREATE", "create select_account", "", null, 1])(
		"is null for %j",
		(value) => {
			expect(connectPromptOf(value)).toBeNull();
		},
	);
});
