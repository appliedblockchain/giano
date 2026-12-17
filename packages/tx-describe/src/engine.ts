/**
 * The one module that touches `@ethereum-sourcify/clear-signing`.
 *
 * Spike outcome (2026-09-24, v0.2.2, design D2): passes the bar. `format()` accepts an
 * in-memory `DescriptorResolver` and performs no network access on that path; missing
 * descriptors, unmatched selectors and undecodable calldata come back as distinct warning
 * codes with a raw fallback; native amounts take the currency from `resolveChainInfo`; token
 * amounts take symbol and decimals from `resolveToken`. The engine ships no validator, so
 * validation is Giano's (`validate.ts`). Nothing outside this file may import the engine, so
 * that swapping it — or replacing it with an in-house ERC-7730 subset — touches one module.
 */
import {
	type Descriptor,
	type DisplayField,
	type DisplayModel,
	format,
	isFieldGroup,
} from "@ethereum-sourcify/clear-signing";
import {
	canonicalSignature,
	checksumAddress,
	functionSelector,
	isAddress,
	isSelector,
	isTokenDecimals,
	shortAddress,
	splitTopLevel,
} from "./signature";
import type {
	DescriptionField,
	DescriptionWarning,
	NativeCurrency,
	TokenResolver,
} from "./types";

export type EngineInput = {
	chainId: number;
	to: string;
	data: string;
	value: bigint;
	descriptor: Descriptor;
	nativeCurrency: NativeCurrency;
	resolveToken?: TokenResolver;
};

export type EngineResult =
	| {
			ok: true;
			intent: string;
			fields: DescriptionField[];
			metadata?: { contractName?: string; owner?: string };
			warnings: DescriptionWarning[];
	  }
	| { ok: false; reason: "no-mapping" | "decode-failed"; message: string };

const DECODE_CODES = new Set([
	"INVALID_CALLDATA_HEX",
	"CALLDATA_TOO_SHORT",
	"CALLDATA_DECODE_ERROR",
	"ARGUMENT_TYPE_MISMATCH",
]);
const NO_MAPPING_CODES = new Set([
	"NO_DESCRIPTOR",
	"NO_FORMAT_MATCH",
	"DEPLOYMENT_MISMATCH",
	"DESCRIPTOR_FETCH_ERROR",
	"INVALID_DESCRIPTOR",
]);

/** Formats one call against one descriptor already known to bind `(chainId, to)`. */
export async function formatCall(input: EngineInput): Promise<EngineResult> {
	const address = input.to.toLowerCase();
	const path = "mapping.json";
	const descriptor = withSignatureKeys(input.descriptor);
	const nonCanonical = nonCanonicalArgument(descriptor, input.data);
	if (nonCanonical)
		return { ok: false, reason: "decode-failed", message: nonCanonical };
	const model: DisplayModel = await format(
		{
			chainId: input.chainId,
			to: address,
			data: input.data,
			value: input.value,
		},
		{
			descriptorResolverOptions: {
				type: "custom",
				resolver: {
					index: {
						calldataIndex: { [`eip155:${input.chainId}:${address}`]: path },
						typedDataIndex: {},
					},
					fetchDescriptor: async (requested) => {
						if (requested !== path)
							throw new Error(
								`descriptor includes are not supported (${requested})`,
							);
						return descriptor;
					},
				},
			},
			externalDataProvider: {
				// Addresses are shown short and checksummed; the full value travels in `rawAddress`.
				resolveLocalName: async (addr) =>
					isAddress(addr)
						? { name: shortAddress(addr), typeMatch: true }
						: null,
				resolveToken: async (chainId, token) => {
					if (!input.resolveToken) return null;
					try {
						const info = await input.resolveToken(chainId, token);
						// Invalid decimals count as unresolved: the amount is shown unscaled.
						return info && isTokenDecimals(info.decimals)
							? {
									name: info.name ?? info.symbol,
									symbol: info.symbol,
									decimals: info.decimals,
								}
							: null;
					} catch {
						return null;
					}
				},
				resolveChainInfo: async () => ({
					name: `chain ${input.chainId}`,
					nativeCurrency: {
						name: input.nativeCurrency.name ?? input.nativeCurrency.symbol,
						symbol: input.nativeCurrency.symbol,
						decimals: input.nativeCurrency.decimals,
					},
				}),
			},
		},
	);

	const codes = (model.warnings ?? []).map((w) => w.code);
	if (
		model.rawCalldataFallback ||
		(!model.intent && !model.interpolatedIntent)
	) {
		const message =
			model.warnings?.map((w) => w.message).join("; ") ||
			"the engine produced no description";
		if (codes.some((c) => DECODE_CODES.has(c)))
			return { ok: false, reason: "decode-failed", message };
		if (codes.some((c) => NO_MAPPING_CODES.has(c)))
			return { ok: false, reason: "no-mapping", message };
		return { ok: false, reason: "decode-failed", message };
	}

	const warnings: DescriptionWarning[] = [];
	const fields: DescriptionField[] = [];
	for (const item of model.fields ?? []) {
		const leaves: DisplayField[] = isFieldGroup(item) ? item.fields : [item];
		for (const leaf of leaves) fields.push(toField(leaf, warnings));
	}

	for (const warning of model.warnings ?? []) {
		if (warning.code === "INTERPOLATION_ERROR")
			warnings.push({ code: "interpolation-failed", message: warning.message });
		else
			warnings.push({
				code: "engine",
				message: `${warning.code}: ${warning.message}`,
			});
	}

	let intent: string;
	if (model.interpolatedIntent != null) intent = model.interpolatedIntent;
	else if (model.intent) intent = intentText(model.intent);
	else throw new Error("the engine produced no intent");
	return { ok: true, intent, fields, metadata: pickMetadata(model), warnings };
}

type AbiInput = { name?: string; type: string; components?: AbiInput[] };
type AbiFn = { type: string; name?: string; inputs?: AbiInput[] };

/**
 * The engine decodes calldata from the *types in the format key*, so it only understands
 * signature keys. ERC-7730 also allows a raw selector as the key; those are rewritten here to
 * the signature of the ABI function with that selector, parameter names included, so a
 * selector-keyed format can still address its fields by name.
 */
function withSignatureKeys(descriptor: Descriptor): Descriptor {
	const formats = descriptor.display?.formats;
	if (!formats || !Object.keys(formats).some(isSelector)) return descriptor;
	const abi =
		(descriptor.context?.contract as { abi?: AbiFn[] } | undefined)?.abi ?? [];
	const bySelector = new Map<string, string>();
	for (const fn of abi) {
		if (fn.type !== "function" || !fn.name) continue;
		const typed = `${fn.name}(${(fn.inputs ?? []).map(typeOf).join(",")})`;
		const named = `${fn.name}(${(fn.inputs ?? []).map((p, i) => `${typeOf(p)} ${p.name || `arg${i}`}`).join(", ")})`;
		try {
			bySelector.set(functionSelector(typed), named);
		} catch {
			// an ABI item the selector helper cannot canonicalise is simply not addressable by selector
		}
	}
	const rewritten: Record<string, unknown> = {};
	for (const [key, spec] of Object.entries(formats)) {
		rewritten[
			isSelector(key) ? (bySelector.get(key.toLowerCase()) ?? key) : key
		] = spec;
	}
	return {
		...descriptor,
		display: {
			...descriptor.display,
			formats: rewritten as Descriptor["display"] extends { formats?: infer F }
				? F
				: never,
		},
	};
}

function typeOf(p: AbiInput): string {
	if (p.type.startsWith("tuple"))
		return `(${(p.components ?? []).map(typeOf).join(",")})${p.type.slice("tuple".length)}`;
	return p.type;
}

type AbiType = {
	base: string;
	components?: AbiType[];
	dims: (number | null)[];
};

/**
 * The engine reads words loosely (a bool is its last byte, a uint8 the whole word) while a
 * contract may read the same word differently, so a non-canonical word could be shown as a
 * value the contract does not act on. Such calldata is refused: returns a message for the
 * first static word that is not canonically ABI-encoded for the matched format key, or null.
 */
function nonCanonicalArgument(
	descriptor: Descriptor,
	data: string,
): string | null {
	const selector = data.slice(0, 10).toLowerCase();
	for (const key of Object.keys(descriptor.display?.formats ?? {})) {
		try {
			if (functionSelector(key) !== selector) continue;
			const signature = canonicalSignature(key);
			const types = splitTopLevel(
				signature.slice(signature.indexOf("(") + 1, -1),
			).map(parseType);
			const args = data.slice(10).toLowerCase();
			// Offsets may point at the same data again, so a few kilobytes could make the walk
			// visit the same words millions of times. A canonical encoding visits each word once
			// per nesting level, so anything past that is refused instead of walked.
			const budget = {
				visits:
					(Math.floor(args.length / 64) + 1) *
					(Math.max(0, ...types.map(depthOf)) + 2),
			};
			const problem = checkComponents(types, args, 0, budget);
			if (problem) return problem;
		} catch {
			// a key that cannot be parsed is left to the engine, which reports it
		}
	}
	return null;
}

function parseType(text: string): AbiType {
	const t = text.trim();
	let base: string;
	let suffix: string;
	let components: AbiType[] | undefined;
	if (t.startsWith("(")) {
		const close = t.lastIndexOf(")");
		components = splitTopLevel(t.slice(1, close)).map(parseType);
		base = "tuple";
		suffix = t.slice(close + 1);
	} else {
		const match = t.match(/^([a-z][a-z0-9]*)((?:\[\d*\])*)$/);
		if (!match) throw new Error(`not a solidity type: ${t}`);
		base = match[1];
		suffix = match[2];
	}
	const dims = [...suffix.matchAll(/\[(\d*)\]/g)].map((m) =>
		m[1] === "" ? null : Number(m[1]),
	);
	return { base, components, dims };
}

const elementOf = (t: AbiType): AbiType => ({
	...t,
	dims: t.dims.slice(0, -1),
});

function isDynamic(t: AbiType): boolean {
	if (t.dims.length)
		return t.dims[t.dims.length - 1] === null || isDynamic(elementOf(t));
	if (t.components) return t.components.some(isDynamic);
	return t.base === "bytes" || t.base === "string";
}

function headSize(t: AbiType): number {
	if (t.dims.length)
		return (t.dims[t.dims.length - 1] ?? 0) * headSize(elementOf(t));
	if (t.components) return t.components.reduce((s, c) => s + headSize(c), 0);
	return 32;
}

/** The 32-byte word at a byte offset of the argument data, or undefined past its end. */
function wordAt(args: string, offset: number): bigint | undefined {
	if (offset * 2 + 64 > args.length) return undefined;
	return BigInt(`0x${args.slice(offset * 2, offset * 2 + 64)}`);
}

/** How deeply a type nests arrays and tuples: 0 for an elementary type. */
function depthOf(t: AbiType): number {
	return (
		t.dims.length +
		(t.components ? 1 + Math.max(0, ...t.components.map(depthOf)) : 0)
	);
}

/** What is left of the walk's visits; once spent, the calldata is refused as not canonical. */
type Budget = { visits: number };

function checkComponents(
	types: AbiType[],
	args: string,
	base: number,
	budget: Budget,
): string | null {
	let cursor = base;
	for (const t of types) {
		let problem: string | null = null;
		if (isDynamic(t)) {
			const rel = wordAt(args, cursor);
			if (rel === undefined) return null;
			const offset = BigInt(base) + rel;
			if (offset < BigInt(args.length / 2))
				problem = checkValue(t, args, Number(offset), budget);
			// An offset past the calldata is left to the engine to reject, but it still costs a
			// visit: otherwise an outer array of such offsets could be walked again and again for
			// free through an aliased middle array.
			else problem = spend(budget);
			cursor += 32;
		} else {
			problem = checkValue(t, args, cursor, budget);
			cursor += headSize(t);
		}
		if (problem) return problem;
	}
	return null;
}

/** Takes one visit from the budget; the refusal once it is spent, null otherwise. */
function spend(budget: Budget): string | null {
	budget.visits -= 1;
	return budget.visits < 0
		? "the calldata's offsets point at the same data more often than a canonical ABI encoding does"
		: null;
}

function checkValue(
	t: AbiType,
	args: string,
	offset: number,
	budget: Budget,
): string | null {
	const exhausted = spend(budget);
	if (exhausted) return exhausted;
	if (t.dims.length) {
		const size = t.dims[t.dims.length - 1];
		const count = size === null ? wordAt(args, offset) : BigInt(size);
		const start = size === null ? offset + 32 : offset;
		// a count the calldata cannot hold is left to the engine to reject
		if (count === undefined || count * 32n > BigInt(args.length / 2))
			return null;
		return checkComponents(
			Array<AbiType>(Number(count)).fill(elementOf(t)),
			args,
			start,
			budget,
		);
	}
	if (t.components) return checkComponents(t.components, args, offset, budget);
	if (t.base === "bytes" || t.base === "string") return null;
	const word = wordAt(args, offset);
	if (word === undefined || isCanonicalWord(t.base, word)) return null;
	return `the ${t.base} argument at calldata byte ${4 + offset} is not canonically ABI-encoded`;
}

function isCanonicalWord(base: string, word: bigint): boolean {
	if (base === "bool") return word <= 1n;
	if (base === "address") return word >> 160n === 0n;
	const uint = base.match(/^uint(\d*)$/);
	if (uint) return word >> BigInt(uint[1] || 256) === 0n;
	const int = base.match(/^int(\d*)$/);
	if (int) {
		const bits = BigInt(int[1] || 256);
		const signed = word >> 255n ? word - (1n << 256n) : word;
		return signed >= -(1n << (bits - 1n)) && signed < 1n << (bits - 1n);
	}
	const fixed = base.match(/^bytes(\d+)$/);
	if (fixed) return word % (1n << BigInt(8 * (32 - Number(fixed[1])))) === 0n;
	return true;
}

function intentText(intent: string | Record<string, string>): string {
	if (typeof intent === "string") return intent;
	return Object.entries(intent)
		.map(([k, v]) => `${k}: ${v}`)
		.join(" · ");
}

function pickMetadata(
	model: DisplayModel,
): { contractName?: string; owner?: string } | undefined {
	const { contractName, owner } = model.metadata ?? {};
	if (!contractName && !owner) return undefined;
	return {
		...(contractName ? { contractName } : {}),
		...(owner ? { owner } : {}),
	};
}

function toField(
	leaf: DisplayField,
	warnings: DescriptionWarning[],
): DescriptionField {
	const label = leaf.separator ? `${leaf.separator} ${leaf.label}` : leaf.label;

	if (leaf.fieldType === "address") {
		const full =
			leaf.rawAddress && isAddress(leaf.rawAddress)
				? checksumAddress(leaf.rawAddress)
				: isAddress(leaf.value)
					? checksumAddress(leaf.value)
					: undefined;
		return {
			label,
			value: full ? shortAddress(full) : leaf.value,
			kind: "address",
			...(full ? { address: full } : {}),
		};
	}

	if (leaf.format === "tokenAmount") {
		const token =
			leaf.tokenAddress && isAddress(leaf.tokenAddress)
				? checksumAddress(leaf.tokenAddress)
				: undefined;
		if (leaf.warning?.code === "UNKNOWN_TOKEN") {
			warnings.push({
				code: "token-unresolved",
				message: `the token at ${token ?? leaf.tokenAddress ?? "an unknown address"} could not be resolved; "${label}" is shown unscaled`,
			});
			return {
				label,
				value: token
					? `${leaf.value} (token ${shortAddress(token)})`
					: leaf.value,
				kind: "token-amount",
				...(token ? { address: token } : {}),
			};
		}
		return {
			label,
			value: leaf.value,
			kind: "token-amount",
			...(token ? { address: token } : {}),
		};
	}

	if (leaf.format === "amount")
		return { label, value: leaf.value, kind: "amount" };

	if (leaf.warning && leaf.warning.code !== "UNKNOWN_ADDRESS") {
		warnings.push({
			code: "engine",
			message: `${label}: ${leaf.warning.message}`,
		});
	}
	return { label, value: leaf.value, kind: "text" };
}
