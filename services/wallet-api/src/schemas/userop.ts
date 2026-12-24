import type { Address, Hex } from "viem";
import { z } from "zod";
import { ADDRESS_RE } from "../http/schemas.js";

/**
 * Hex primitives of the JSON-RPC encoding. The patterns are part of the published API, and they are
 * the bundler's own (services/bundler/src/userop.ts): data is whole bytes, a quantity fits 256 bits.
 * So an operation the bundler would refuse for its encoding is refused here, before any policy
 * check and before anything is forwarded.
 */
export const hexDataSchema = z
	.string()
	.regex(
		/^0x([0-9a-fA-F]{2})*$/,
		"expected 0x-prefixed hex of whole bytes",
	) as z.ZodType<Hex>;
export const hexQuantitySchema = z
	.string()
	.regex(
		/^0x[0-9a-fA-F]{1,64}$/,
		"expected a 0x-prefixed hex quantity of at most 64 digits",
	) as z.ZodType<Hex>;
export const addressSchema = z.string().regex(ADDRESS_RE) as z.ZodType<Address>;
export const hash32Schema = z
	.string()
	.regex(/^0x[0-9a-fA-F]{64}$/) as z.ZodType<Hex>;

/**
 * EntryPoint v0.9 treats initCode whose first two bytes are 0x7702 as an EIP-7702 authorization
 * rather than a factory call. Giano accounts are factory-deployed, so such a factory is refused.
 */
const factoryAddress = addressSchema.refine(
	(value) => !value.toLowerCase().startsWith("0x7702"),
	"EIP-7702 operations are not supported (factory starts with 0x7702)",
) as z.ZodType<Address>;

/**
 * The operation before it is signed: as a wallet hands it to a paymaster service
 * (`pm_getPaymasterStubData` is called during estimation, before some gas fields are known) and as
 * it looks during `eth_estimateUserOperationGas`, where the gas fields are what is being asked for
 * and the paymaster fields carry a stub. Unknown keys are dropped rather than forwarded.
 */
export const estimateUserOpSchema = z
	.object({
		sender: addressSchema,
		nonce: hexQuantitySchema,
		callData: hexDataSchema,
		callGasLimit: hexQuantitySchema.optional(),
		verificationGasLimit: hexQuantitySchema.optional(),
		preVerificationGas: hexQuantitySchema.optional(),
		maxFeePerGas: hexQuantitySchema.optional(),
		maxPriorityFeePerGas: hexQuantitySchema.optional(),
		factory: addressSchema.optional(),
		factoryData: hexDataSchema.optional(),
		paymaster: addressSchema.optional(),
		paymasterVerificationGasLimit: hexQuantitySchema.optional(),
		paymasterPostOpGasLimit: hexQuantitySchema.optional(),
		paymasterData: hexDataSchema.optional(),
		signature: hexDataSchema.optional(),
	})
	.strip();

export type EstimateUserOp = z.infer<typeof estimateUserOpSchema>;

/**
 * EntryPoint v0.9 user operation in JSON-RPC (hex) encoding. The EntryPoint address
 * is NEVER taken from the request — the server submits against its configured one.
 * (The old demo trusted `signedUserOp.account.entryPoint.address` — that hole is closed.)
 */
export const rpcUserOpSchema = z
	.object({
		sender: addressSchema,
		// Giano uses factory-deployed passkey accounts and its existing sponsorship envelope.
		authorization: z.never().optional(),
		eip7702Auth: z.never().optional(),
		paymasterSignature: z.never().optional(),
		nonce: hexQuantitySchema,
		callData: hexDataSchema,
		callGasLimit: hexQuantitySchema,
		verificationGasLimit: hexQuantitySchema,
		preVerificationGas: hexQuantitySchema,
		maxFeePerGas: hexQuantitySchema,
		maxPriorityFeePerGas: hexQuantitySchema,
		signature: hexDataSchema,
		factory: factoryAddress.optional(),
		factoryData: hexDataSchema.optional(),
		paymaster: addressSchema.optional(),
		paymasterVerificationGasLimit: hexQuantitySchema.optional(),
		paymasterPostOpGasLimit: hexQuantitySchema.optional(),
		paymasterData: hexDataSchema.optional(),
	})
	.strip();

export type RpcUserOp = z.infer<typeof rpcUserOpSchema>;
