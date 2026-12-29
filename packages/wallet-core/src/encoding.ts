import type { Hex } from "viem";

/**
 * The JSON-RPC hex encodings this package writes on the wire, in one place: a quantity, a chain id
 * and a user operation. Internal to the package.
 */

/** A JSON-RPC hex quantity. `undefined` stays `undefined`: it must not become `"0x0"`. */
export function toHexQuantity(
	value: bigint | number | string | undefined,
): Hex | undefined {
	return value === undefined
		? undefined
		: (`0x${BigInt(value).toString(16)}` as Hex);
}

/** A chain id in the hex form EIP-1193 and ERC-7677 use (`0x1` for 1). */
export function toHexChainId(chainId: number): Hex {
	return `0x${chainId.toString(16)}`;
}

/** The fields of a user operation the serialiser reads. Quantities may still be bigints. */
export type UserOperationFields = {
	sender: string;
	nonce?: bigint | string;
	callData: Hex;
	callGasLimit?: bigint | string;
	verificationGasLimit?: bigint | string;
	preVerificationGas?: bigint | string;
	maxFeePerGas?: bigint | string;
	maxPriorityFeePerGas?: bigint | string;
	signature?: Hex;
	factory?: string;
	factoryData?: Hex;
	paymaster?: string;
	paymasterVerificationGasLimit?: bigint | string;
	paymasterPostOpGasLimit?: bigint | string;
	paymasterData?: Hex;
};

const GAS_FIELDS = [
	"callGasLimit",
	"verificationGasLimit",
	"preVerificationGas",
	"maxFeePerGas",
	"maxPriorityFeePerGas",
] as const;

/**
 * Converts a viem user operation (bigint fields) into the JSON-RPC hex encoding. Fields that are not
 * part of a user operation are dropped.
 *
 * - `signed: true` is the operation as it is submitted: every gas field has its key (a missing one
 *   is `undefined`), the signature is included, and so are the paymaster fields when there is a
 *   paymaster.
 * - `signed: false` is the operation as it is sent to a paymaster service before signing: a gas
 *   field that is not known yet is left out, and there is no signature and no paymaster field.
 */
export function serializeUserOperationFields(
	op: UserOperationFields,
	options: { signed: boolean },
): Record<string, unknown> {
	const serialized: Record<string, unknown> = {
		sender: op.sender,
		nonce: toHexQuantity(op.nonce),
		callData: op.callData,
	};
	for (const key of GAS_FIELDS) {
		const quantity = toHexQuantity(op[key]);
		if (options.signed || quantity !== undefined) serialized[key] = quantity;
	}
	if (options.signed) serialized.signature = op.signature;
	if (op.factory) {
		serialized.factory = op.factory;
		serialized.factoryData = op.factoryData;
	}
	if (options.signed && op.paymaster) {
		serialized.paymaster = op.paymaster;
		serialized.paymasterData = op.paymasterData;
		serialized.paymasterVerificationGasLimit = toHexQuantity(
			op.paymasterVerificationGasLimit,
		);
		serialized.paymasterPostOpGasLimit = toHexQuantity(
			op.paymasterPostOpGasLimit,
		);
	}
	return serialized;
}
