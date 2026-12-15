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

/** The value as `type` encodes it: struct values keep only their declared fields. */
function signedValue(types: Types, type: string, value: unknown): unknown {
	const bracket = type.lastIndexOf("[");
	if (type.endsWith("]") && bracket > 0) {
		const element = type.slice(0, bracket);
		return Array.isArray(value)
			? value.map((item) => signedValue(types, element, item))
			: value;
	}
	const fields = types[type];
	if (!Array.isArray(fields) || typeof value !== "object" || value === null)
		return value;
	const record = value as Record<string, unknown>;
	return Object.fromEntries(
		fields.map((field) => [
			field.name,
			signedValue(types, field.type, record[field.name]),
		]),
	);
}

/** The domain fields viem hashes when `types` does not declare EIP712Domain. */
function defaultDomainFields(domain: Record<string, unknown>): Field[] {
	return [
		{ name: "name", type: "string" },
		{ name: "version", type: "string" },
		{ name: "chainId", type: "uint256" },
		{ name: "verifyingContract", type: "address" },
		{ name: "salt", type: "bytes32" },
	].filter((field) => domain[field.name] != null);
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
		EIP712Domain: defaultDomainFields(domain),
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
