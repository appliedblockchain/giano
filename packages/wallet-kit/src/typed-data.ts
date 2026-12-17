import { getTypesForEIP712Domain, type TypedDataDomain } from "viem";
import { HIDDEN_CHARACTER } from "./personal-message";

/** How a consent screen shows an eth_signTypedData_v4 payload. */
export type TypedDataDisplay = {
	/**
	 * What the hash covers only: primaryType, the declarations of the types the domain and the
	 * message reach, the domain fields and the message fields declared in `types`, in declared
	 * order. Unused types and keys the hash does not cover are dropped. Hidden characters are
	 * shown as `\u{...}` escapes.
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

/** A field's struct type without its array suffixes: `Mail[][]` → `Mail`. */
const baseType = (type: string): string => {
	// A scan from the end, not a regex: `(\[\d*\])+$` backtracks polynomially on a long
	// `[][]…` string, and the type string comes from the payload.
	let end = type.length;
	while (end > 0 && type[end - 1] === "]") {
		const open = type.lastIndexOf("[", end - 1);
		if (open < 0 || !/^\d*$/.test(type.slice(open + 1, end - 1))) break;
		end = open;
	}
	return type.slice(0, end);
};

/**
 * The declarations of the struct types `roots` reach, roots first, each once. EIP-712 hashes
 * these type strings into every struct hash, so the same value under another field type (a hex
 * string in a `string` field or in a `bytes32` one) is another signature and must look different.
 */
function reachableTypes(
	types: Types,
	roots: string[],
): Record<string, Field[]> {
	const reached: Record<string, Field[]> = {};
	const pending = [...roots];
	for (let next = pending.shift(); next !== undefined; next = pending.shift()) {
		const fields = types[next];
		if (!Array.isArray(fields) || next in reached) continue;
		reached[next] = fields.map(({ name, type }) => ({ name, type }));
		for (const field of fields) pending.push(baseType(field.type));
	}
	return reached;
}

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
		types: reachableTypes(
			types,
			primaryType === "EIP712Domain"
				? ["EIP712Domain"]
				: ["EIP712Domain", primaryType],
		),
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
