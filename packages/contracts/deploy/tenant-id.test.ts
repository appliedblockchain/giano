import assert from "node:assert/strict";
import { test } from "node:test";
import {
	isTenantIdHex,
	isTenantUuid,
	toTenantId,
	toTenantUuid,
} from "../tenant-id";

const UUID = "0191f3a2-7b1c-7d4e-9a55-3c2f1e0d9b8a";
const BYTES16 = "0x0191f3a27b1c7d4e9a553c2f1e0d9b8a";

test("a UUID, with or without dashes, in any case and padded, becomes the contract's bytes16", () => {
	assert.equal(toTenantId(UUID), BYTES16);
	assert.equal(toTenantId(UUID.replaceAll("-", "")), BYTES16);
	assert.equal(toTenantId(`  ${UUID.toUpperCase()}  `), BYTES16);
	assert.equal(toTenantId(BYTES16.toUpperCase().replace("0X", "0x")), BYTES16);
});

test("anything else is refused, quoting what was given", () => {
	for (const value of ["", "acme", "0xdead", `${BYTES16}00`, `0x${UUID}`])
		assert.throws(() => toTenantId(value), {
			message: `"${value}" is not a tenant id: expected a UUID or a 16-byte hex string (0x + 32 hex characters)`,
		});
});

test("bytes16 renders as the UUID it came from, and nothing else renders", () => {
	assert.equal(toTenantUuid(BYTES16), UUID);
	assert.equal(toTenantUuid(toTenantId(UUID)), UUID);
	assert.throws(() => toTenantUuid("0xdead"), {
		message:
			'"0xdead" is not a 16-byte hex string, so it cannot be rendered as a UUID',
	});
});

test("the two spellings are told apart", () => {
	assert.equal(isTenantUuid(UUID), true);
	assert.equal(isTenantUuid(BYTES16), false);
	assert.equal(isTenantUuid(UUID.replaceAll("-", "")), false);
	assert.equal(isTenantIdHex(BYTES16), true);
	assert.equal(isTenantIdHex(UUID), false);
});
