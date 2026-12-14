import { describe, expect, it } from "vitest";

import { readTlv } from "./der.js";

describe("readTlv", () => {
	it("reads a short-form length TLV", () => {
		// SEQUENCE (0x30), length 3, three content bytes.
		const buffer = Uint8Array.of(0x30, 0x03, 0xaa, 0xbb, 0xcc);
		const tlv = readTlv(buffer, 0);
		expect(tlv.tag).toBe(0x30);
		expect(tlv.valueStart).toBe(2);
		expect(tlv.end).toBe(5);
	});

	it("reads a long-form length with one length byte (0x81)", () => {
		// BIT STRING (0x03), long-form: 0x81 says "one length byte follows", value 130.
		const buffer = new Uint8Array(2 + 1 + 130);
		buffer[0] = 0x03;
		buffer[1] = 0x81;
		buffer[2] = 130;
		const tlv = readTlv(buffer, 0);
		expect(tlv.tag).toBe(0x03);
		expect(tlv.valueStart).toBe(3);
		expect(tlv.end).toBe(3 + 130);
	});

	it("reads a long-form length with two length bytes (0x82)", () => {
		// 0x82 says "two length bytes follow"; 0x01 0x00 => 256.
		const buffer = new Uint8Array(4 + 256);
		buffer[0] = 0x30;
		buffer[1] = 0x82;
		buffer[2] = 0x01;
		buffer[3] = 0x00;
		const tlv = readTlv(buffer, 0);
		expect(tlv.tag).toBe(0x30);
		expect(tlv.valueStart).toBe(4);
		expect(tlv.end).toBe(4 + 256);
	});

	it("reads a TLV starting at a non-zero offset", () => {
		// Two consecutive short-form TLVs: INTEGER(1 byte), then INTEGER(2 bytes).
		const buffer = Uint8Array.of(0x02, 0x01, 0x07, 0x02, 0x02, 0xde, 0xad);
		const first = readTlv(buffer, 0);
		expect(first.end).toBe(3);

		const second = readTlv(buffer, first.end);
		expect(second.tag).toBe(0x02);
		expect(second.valueStart).toBe(5);
		expect(second.end).toBe(7);
	});
});
