import { describe, expect, it } from "vitest";
import { displayNameOf } from "../src";

describe("displayNameOf", () => {
	it.each([
		["one character", "a", "a"],
		["120 characters", "a".repeat(120), "a".repeat(120)],
		["spaces around the text", "  Maria  ", "Maria"],
		["120 characters after trimming", ` ${"a".repeat(120)} `, "a".repeat(120)],
		["accents", "José Muñoz", "José Muñoz"],
		["an email", "maria@example.com", "maria@example.com"],
	])("accepts %s", (_, value, name) => {
		expect(displayNameOf(value)).toBe(name);
	});

	it.each([
		["121 characters", "a".repeat(121)],
		["an empty string", ""],
		["only spaces", "   "],
		["a control character", "Ma\u0007ria"],
		["a line break", "Ma\nria"],
		["a right-to-left override", "Ma\u202Eria"],
		["a zero-width space", "Ma\u200Bria"],
		["a line separator", "Ma\u2028ria"],
		["a paragraph separator", "Ma\u2029ria"],
		["undefined", undefined],
		["null", null],
		["a number", 42],
		["an object", { name: "Maria" }],
	])("refuses %s", (_, value) => {
		expect(displayNameOf(value)).toBeNull();
	});
});
