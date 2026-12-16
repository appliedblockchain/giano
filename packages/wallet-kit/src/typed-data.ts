import { getTypesForEIP712Domain, type TypedDataDomain } from "viem";
import { HIDDEN_CHARACTER } from "./personal-message";

/** How a consent screen shows an eth_signTypedData_v4 payload. */
export type TypedDataDisplay = {
	/**
	 * The signed fields only: primaryType, the domain fields and the message fields declared
	 * in `types`, in declared order. Keys the hash does not cover are dropped. Hidden
	 * characters are shown as `\u{...}` escapes.
	 */
	body: string;
	/** True when a signed name or value held a hidden or reordering character. */
	hiddenCharacters: boolean;
	/** True when the struct grants a spender an allowance (EIP-2612 Permit, DAI, Permit2). */
	permitLike: boolean;
};

type Field = { name: string; type: string };
type Types = Record<string, Field[] | undefined>;

const HIDDEN_CHARACTERS = new RegExp(HIDDEN_CHARACTER.source, "gu");

/**
 * The value as `type` encodes it: struct values keep only their declared fields. Throws on a
 * value whose shape the type cannot encode as shown (an object in a `string` field hashes as
 * empty bytes, for example), since what would be shown is not what is signed.
 */
function signedValue(types: Types, type: string, value: unknown): unknown {
	if (value === undefined || value === null) return value;
	const bracket = type.lastIndexOf("[");
	if (type.endsWith("]") && bracket > 0) {
		if (!Array.isArray(value))
			throw new Error(`Typed data field of type ${type} is not an array`);
		const element = type.slice(0, bracket);
		return value.map((item) => signedValue(types, element, item));
	}
	const fields = types[type];
	if (Array.isArray(fields)) {
		if (typeof value !== "object")
			throw new Error(`Typed data field of type ${type} is not a struct`);
		const record = value as Record<string, unknown>;
		return Object.fromEntries(
			fields.map((field) => [
				field.name,
				signedValue(types, field.type, record[field.name]),
			]),
		);
	}
	// viem hashes a `string` field as the bytes of `toHex(value)`, which for a number or a
	// boolean is not the text shown, so a `string` field must hold a string.
	const atomic =
		type === "string"
			? typeof value === "string"
			: ["string", "number", "bigint", "boolean"].includes(typeof value);
	if (!atomic)
		throw new Error(`Typed data field of type ${type} holds a ${typeof value}`);
	return value;
}

/**
 * The parts of an EIP-712 payload that the signature covers, ready to show. Throws when the
 * payload has no declared primary type, since it cannot be signed either.
 */
export function describeTypedData(typedData: unknown): TypedDataDisplay {
	const parsed = (
		typeof typedData === "string" ? JSON.parse(typedData) : typedData
	) as {
		types?: unknown;
		primaryType?: unknown;
		domain?: unknown;
		message?: unknown;
	};
	const declared = (
		typeof parsed?.types === "object" && parsed.types !== null
			? parsed.types
			: {}
	) as Types;
	const primaryType = parsed?.primaryType;
	if (
		typeof primaryType !== "string" ||
		(primaryType !== "EIP712Domain" && !Array.isArray(declared[primaryType]))
	)
		throw new Error("Typed data has no declared primary type");
	const domain = (
		typeof parsed.domain === "object" && parsed.domain !== null
			? parsed.domain
			: {}
	) as Record<string, unknown>;
	const types: Types = {
		// the domain fields the signer hashes when `types` does not declare EIP712Domain,
		// taken from viem itself so the screen and the signature cannot disagree
		EIP712Domain: getTypesForEIP712Domain({
			domain: domain as TypedDataDomain,
		}) as Field[],
		...declared,
	};
	const shown: Record<string, unknown> = {
		primaryType,
		domain: signedValue(types, "EIP712Domain", domain),
	};
	if (primaryType !== "EIP712Domain")
		shown.message = signedValue(types, primaryType, parsed.message ?? {});
	const json = JSON.stringify(
		shown,
		(_, value) => (typeof value === "bigint" ? value.toString() : value),
		2,
	);
	const primaryFields = types[primaryType] ?? [];
	return {
		body: json.replace(
			HIDDEN_CHARACTERS,
			(char) => `\\u{${(char.codePointAt(0) ?? 0).toString(16)}}`,
		),
		hiddenCharacters: HIDDEN_CHARACTER.test(json),
		permitLike:
			/permit/i.test(primaryType) ||
			primaryFields.some((field) => field.name === "spender"),
	};
}
