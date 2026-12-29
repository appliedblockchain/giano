import { describe, expect, it } from "vitest";
import {
	serializeUserOperationFields,
	toHexChainId,
	toHexQuantity,
} from "../src/encoding";

const SENDER = "0x2222222222222222222222222222222222222222";

describe("toHexQuantity", () => {
	it("writes bigints, numbers and numeric strings as minimal hex", () => {
		expect(toHexQuantity(0n)).toBe("0x0");
		expect(toHexQuantity(255n)).toBe("0xff");
		expect(toHexQuantity(100)).toBe("0x64");
		expect(toHexQuantity("0x1f")).toBe("0x1f");
		expect(toHexQuantity("31")).toBe("0x1f");
	});

	it("keeps undefined as undefined, never 0x0", () => {
		expect(toHexQuantity(undefined)).toBeUndefined();
	});
});

describe("toHexChainId", () => {
	it("writes the chain id as hex without padding", () => {
		expect(toHexChainId(1)).toBe("0x1");
		expect(toHexChainId(31337)).toBe("0x7a69");
		expect(toHexChainId(380929)).toBe("0x5d001");
	});
});

describe("serializeUserOperationFields", () => {
	const gas = {
		callGasLimit: 100n,
		verificationGasLimit: 200n,
		preVerificationGas: 300n,
		maxFeePerGas: 400n,
		maxPriorityFeePerGas: 500n,
	};

	it("signed: keeps every gas key, the signature, and the field order of the wire format", () => {
		const serialized = serializeUserOperationFields(
			{ sender: SENDER, nonce: 1n, callData: "0xabcd", signature: "0x51" },
			{ signed: true },
		);
		expect(Object.keys(serialized)).toEqual([
			"sender",
			"nonce",
			"callData",
			"callGasLimit",
			"verificationGasLimit",
			"preVerificationGas",
			"maxFeePerGas",
			"maxPriorityFeePerGas",
			"signature",
		]);
		expect(serialized.callGasLimit).toBeUndefined();
		expect(serialized.nonce).toBe("0x1");
	});

	it("signed: adds the factory and paymaster fields only when present, and drops unknown fields", () => {
		const serialized = serializeUserOperationFields(
			{
				sender: SENDER,
				nonce: 1n,
				callData: "0xabcd",
				...gas,
				signature: "0x51",
				factory: "0xfac",
				factoryData: "0x01",
				paymaster: "0xpay",
				paymasterData: "0x02",
				paymasterVerificationGasLimit: 600n,
				paymasterPostOpGasLimit: "0x2bc",
				account: { address: SENDER },
			} as never,
			{ signed: true },
		);
		expect(serialized).toStrictEqual({
			sender: SENDER,
			nonce: "0x1",
			callData: "0xabcd",
			callGasLimit: "0x64",
			verificationGasLimit: "0xc8",
			preVerificationGas: "0x12c",
			maxFeePerGas: "0x190",
			maxPriorityFeePerGas: "0x1f4",
			signature: "0x51",
			factory: "0xfac",
			factoryData: "0x01",
			paymaster: "0xpay",
			paymasterData: "0x02",
			paymasterVerificationGasLimit: "0x258",
			paymasterPostOpGasLimit: "0x2bc",
		});
	});

	it("unsigned: leaves out unknown gas fields, the signature and the paymaster fields", () => {
		const serialized = serializeUserOperationFields(
			{
				sender: SENDER,
				nonce: 7n,
				callData: "0xdeadbeef",
				callGasLimit: 200_000n,
				maxFeePerGas: 2_000_000_000n,
				signature: "0x51",
				paymaster: "0xpay",
				paymasterData: "0x02",
			},
			{ signed: false },
		);
		expect(serialized).toStrictEqual({
			sender: SENDER,
			nonce: "0x7",
			callData: "0xdeadbeef",
			callGasLimit: "0x30d40",
			maxFeePerGas: "0x77359400",
		});
	});

	it("unsigned: keeps the factory pair when the account is not deployed", () => {
		const serialized = serializeUserOperationFields(
			{
				sender: SENDER,
				nonce: 0n,
				callData: "0x",
				factory: "0xfac",
				factoryData: "0x01",
			},
			{ signed: false },
		);
		expect(Object.keys(serialized)).toEqual([
			"sender",
			"nonce",
			"callData",
			"factory",
			"factoryData",
		]);
	});
});
