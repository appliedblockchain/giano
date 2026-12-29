/**
 * scripts/format.ts keeps what the doctor and provision:paymaster printed and accepted when they
 * read the chain through ethers. Each expectation here is that library's behaviour, written down
 * when the tools moved to viem.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import {
	type BaseError,
	ContractFunctionExecutionError,
	ContractFunctionRevertedError,
	encodeErrorResult,
	HttpRequestError,
} from "viem";
import { gianoPaymasterAbi } from "../generated";
import {
	accountFromKey,
	errorLine,
	formatEther,
	getAddress,
	isAddress,
	parseEther,
} from "../scripts/format";

const ADDRESS = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const KEY =
	"0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

test("formatEther prints a whole amount with one decimal", () => {
	assert.equal(formatEther(0n), "0.0");
	assert.equal(formatEther(10n ** 18n), "1.0");
	assert.equal(formatEther(50n * 10n ** 18n), "50.0");
	assert.equal(formatEther(5n * 10n ** 17n), "0.5");
	assert.equal(formatEther(1n), "0.000000000000000001");
	assert.equal(formatEther(10n ** 18n + 1n), "1.000000000000000001");
	assert.equal(formatEther(-(10n ** 18n)), "-1.0");
});

test("parseEther refuses an empty value, a bare point, text and more than 18 decimals", () => {
	assert.equal(parseEther("1"), 10n ** 18n);
	assert.equal(parseEther("0.1"), 10n ** 17n);
	assert.equal(parseEther(".5"), 5n * 10n ** 17n);
	assert.equal(parseEther("1."), 10n ** 18n);
	assert.equal(parseEther("0.000000000000000001"), 1n);
	for (const value of [
		"",
		".",
		"abc",
		"1e3",
		"1,5",
		" 1",
		"1 ",
		"0x10",
		"1.2.3",
	])
		assert.throws(() => parseEther(value), /invalid ETH amount/, value);
	assert.throws(() => parseEther("0.0000000000000000001"), /too many decimals/);
});

test("an address is taken with or without 0x, in one case, or in mixed case with a valid checksum", () => {
	for (const value of [
		ADDRESS,
		ADDRESS.toLowerCase(),
		ADDRESS.slice(2),
		`0x${ADDRESS.slice(2).toUpperCase()}`,
	]) {
		assert.ok(isAddress(value), value);
		assert.equal(getAddress(value), ADDRESS);
	}
	for (const value of [
		`${ADDRESS.slice(0, -1)}c`, // mixed case, wrong checksum
		"0x12",
		`${ADDRESS}00`,
		`0X${ADDRESS.slice(2)}`,
		"",
		" ",
		`${ADDRESS} `,
	]) {
		assert.ok(!isAddress(value), value);
		assert.throws(() => getAddress(value), /invalid address/);
	}
	assert.ok(!isAddress(undefined));
	assert.ok(!isAddress(1));
});

test("a key is taken with or without 0x, and its error never shows the value", () => {
	assert.equal(accountFromKey(KEY).address, ADDRESS);
	assert.equal(accountFromKey(KEY.slice(2)).address, ADDRESS);
	for (const value of [
		`${KEY} `,
		"0x1234",
		KEY.slice(0, -2),
		`${KEY.slice(0, -1)}z`,
		`0x${"00".repeat(32)}`,
	])
		assert.throws(
			() => accountFromKey(value),
			(error: Error) => {
				assert.equal(
					error.message,
					"invalid private key (the value is not shown)",
				);
				return true;
			},
			value,
		);
});

test("errorLine is one line: no URL, no request body, and the contract's own error when there is one", () => {
	assert.equal(errorLine(new Error("plain message")), "plain message");
	assert.equal(errorLine("text"), "text");

	const transport = new HttpRequestError({
		url: "https://rpc.example.test/write-token-0123456789",
		body: { method: "eth_call" },
		details: "fetch failed",
	});
	const line = errorLine(transport);
	assert.equal(line, "HTTP request failed: fetch failed");
	// What the network said is under the fetch error: that is the part an operator can act on.
	const refused = new HttpRequestError({
		url: "https://rpc.example.test/write-token-0123456789",
		cause: new TypeError("fetch failed", {
			cause: new Error("connect ECONNREFUSED 127.0.0.1:1"),
		}),
	});
	assert.equal(
		errorLine(refused),
		"HTTP request failed: connect ECONNREFUSED 127.0.0.1:1",
	);
	assert.doesNotMatch(line, /write-token|\n/);

	const data = encodeErrorResult({
		abi: gianoPaymasterAbi,
		errorName: "AccessControlUnauthorizedAccount",
		args: [ADDRESS, `0x${"11".repeat(32)}`],
	});
	const reverted = new ContractFunctionExecutionError(
		new ContractFunctionRevertedError({
			abi: gianoPaymasterAbi,
			data,
			functionName: "grantRole",
		}) as unknown as BaseError,
		{
			abi: gianoPaymasterAbi,
			functionName: "grantRole",
			args: [`0x${"11".repeat(32)}`, ADDRESS],
		},
	);
	const revertLine = errorLine(reverted);
	assert.doesNotMatch(revertLine, /\n/);
	assert.match(revertLine, /grantRole/);
	assert.match(revertLine, /AccessControlUnauthorizedAccount\(/);
	assert.match(revertLine, new RegExp(ADDRESS));
});
