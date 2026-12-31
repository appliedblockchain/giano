import {
	describeTransaction as describeWithLibrary,
	type Mapping,
	type TokenInfo,
	type TransactionDescription,
} from "@appliedblockchain/giano-tx-describe";
import { erc20Abi, type PublicClient } from "viem";
import type { WalletChainConfig } from "./config";
import { HIDDEN_CHARACTER } from "./personal-message";
import type { TransactionRequest } from "./runtimes";

/**
 * The kit's half of transaction descriptions: everything the library refuses to do itself.
 *
 * The library is pure (R1 of the ticket) — it neither fetches the tenant's mappings nor reads a
 * token's decimals. The runtime does both here, bounded and cached, and hands the results in. It
 * lives in the kit rather than in wallet-web so that a bring-your-own origin gets the same
 * description from the same call (WK-30), and so that neither UI ever talks to wallet-api about
 * mappings directly.
 *
 * Nothing on this path may reject. A mapping fetch that fails leaves the built-ins; a token read
 * that fails leaves an unscaled amount; both are reported as warnings on the description.
 */

export type CreateTransactionDescriberOptions = {
	chainId: number;
	/** Base URL of the wallet-api ('/api' when proxied same-origin). */
	walletApiUrl: string;
	publicClient: Pick<PublicClient, "readContract">;
	nativeCurrency: WalletChainConfig["nativeCurrency"];
	/** Defaults to the global fetch, resolved at call time so a test can stub it. */
	fetch?: typeof fetch;
	/** How long a fetched mapping set is reused. Default 60 s, matching the service's Cache-Control. */
	mappingsTtlMs?: number;
	/** Ceiling on the mapping fetch and on each token read. Default 3 s. */
	timeoutMs?: number;
	now?: () => number;
};

type MappingsCache = { mappings: Mapping[]; fetchedAt: number };

const MAPPINGS_UNAVAILABLE = "mappings-unavailable" as const;

/** The single and the batch form of a description, over one mapping cache. */
export type TransactionDescriber = {
	describeTransaction: (
		tx: TransactionRequest,
	) => Promise<TransactionDescription>;
	/**
	 * One description per call, in the order given, each as `describeTransaction` would describe
	 * that call alone. The mapping set is resolved once for the whole batch. Never rejects.
	 */
	describeCalls: (
		calls: readonly TransactionRequest[],
	) => Promise<TransactionDescription[]>;
};

/**
 * Both forms over ONE cache of mappings and token metadata, so a batch and a single transaction
 * reviewed on the same runtime share what was fetched.
 */
export function createDescriber(
	options: CreateTransactionDescriberOptions,
): TransactionDescriber {
	const ttl = options.mappingsTtlMs ?? 60_000;
	const timeoutMs = options.timeoutMs ?? 3_000;
	const now = options.now ?? (() => Date.now());
	const fetchImpl = () => options.fetch ?? globalThis.fetch.bind(globalThis);

	let cache: MappingsCache | null = null;
	let inflight: Promise<Mapping[]> | null = null;
	const tokens = new Map<string, { info: TokenInfo | null; at: number }>();
	/** Metadata reads in progress, per token: the calls of a batch that name one token share them. */
	const tokenReads = new Map<string, Promise<TokenInfo | null>>();

	const fetchMappings = async (): Promise<Mapping[]> => {
		const url = `${options.walletApiUrl}/v1/tx-mappings?chainId=${options.chainId}`;
		const response = await withTimeout(
			fetchImpl()(url, { cache: "no-store" }),
			timeoutMs,
			"mapping fetch",
		);
		if (!response.ok)
			throw new Error(`mapping fetch failed: ${response.status}`);
		const body = (await response.json()) as { mappings?: unknown };
		return Array.isArray(body.mappings) ? (body.mappings as Mapping[]) : [];
	};

	/** Fresh cache → reuse; otherwise fetch (once, shared); on failure → stale cache or built-ins only. */
	const loadMappings = async (): Promise<{
		mappings: Mapping[];
		unavailable: boolean;
	}> => {
		if (cache && now() - cache.fetchedAt < ttl)
			return { mappings: cache.mappings, unavailable: false };
		inflight ??= fetchMappings().finally(() => {
			inflight = null;
		});
		try {
			const mappings = await inflight;
			cache = { mappings, fetchedAt: now() };
			return { mappings, unavailable: false };
		} catch {
			// A stale set is still the tenant's own words; built-ins alone are the last resort.
			if (cache) return { mappings: cache.mappings, unavailable: false };
			return { mappings: [], unavailable: true };
		}
	};

	const resolveToken = async (
		_chainId: number,
		address: string,
	): Promise<TokenInfo | null> => {
		const key = address.toLowerCase();
		const cached = tokens.get(key);
		if (cached && now() - cached.at < ttl) return cached.info;
		let read = tokenReads.get(key);
		if (!read) {
			read = readToken(address).then((info) => {
				tokens.set(key, { info, at: now() });
				return info;
			});
			tokenReads.set(key, read);
			// Never rejects: readToken answers null on any failure.
			void read.finally(() => tokenReads.delete(key));
		}
		return read;
	};

	/** A token's symbol and decimals, read from the chain, or null when they cannot be read. */
	const readToken = async (address: string): Promise<TokenInfo | null> => {
		let info: TokenInfo | null = null;
		try {
			const token = address as `0x${string}`;
			const [symbol, decimals] = await withTimeout(
				Promise.all([
					options.publicClient.readContract({
						address: token,
						abi: erc20Abi,
						functionName: "symbol",
					}),
					options.publicClient.readContract({
						address: token,
						abi: erc20Abi,
						functionName: "decimals",
					}),
				]),
				timeoutMs,
				"token metadata read",
			);
			if (isDisplayableSymbol(symbol) && Number.isInteger(decimals)) {
				info = { symbol, decimals: Number(decimals) };
			}
		} catch {
			info = null;
		}
		return info;
	};

	/** One call against a mapping set that is already loaded. */
	const describeWith = async (
		tx: TransactionRequest,
		{ mappings, unavailable }: { mappings: Mapping[]; unavailable: boolean },
	): Promise<TransactionDescription> => {
		const description = await describeWithLibrary(
			{ chainId: options.chainId, to: tx.to, value: tx.value, data: tx.data },
			{ mappings, nativeCurrency: options.nativeCurrency, resolveToken },
		);
		if (unavailable) {
			description.warnings.unshift({
				code: MAPPINGS_UNAVAILABLE,
				message:
					"the application's transaction mappings could not be loaded; only generic descriptions are available",
			});
		}
		return description;
	};

	return {
		async describeTransaction(tx) {
			return describeWith(tx, await loadMappings());
		},
		async describeCalls(calls) {
			// Loaded once for the batch, whatever its size, then every call is described as
			// describeTransaction would describe it alone.
			const loaded = await loadMappings();
			return Promise.all(
				calls.map((call) =>
					// One call that cannot be described must not cost the user the others' descriptions.
					describeWith(call, loaded).catch((error: unknown) =>
						undescribed(call, error),
					),
				),
			);
		},
	};
}

/**
 * What the screen needs to know about one transaction request: the same operation the per-chain
 * runtime offers as `describeTransaction`.
 */
export function createTransactionDescriber(
	options: CreateTransactionDescriberOptions,
): (tx: TransactionRequest) => Promise<TransactionDescription> {
	return createDescriber(options).describeTransaction;
}

/** The description of a call whose description failed: unknown, with the raw request. */
function undescribed(
	tx: TransactionRequest,
	error: unknown,
): TransactionDescription {
	return {
		kind: "unknown",
		reason: "decode-failed",
		selector: tx.data && tx.data.length >= 10 ? tx.data.slice(0, 10) : null,
		contract: tx.to ?? null,
		warnings: [
			{
				code: "engine",
				message: error instanceof Error ? error.message : "description failed",
			},
		],
		raw: {
			to: tx.to ?? null,
			value:
				typeof tx.value === "bigint"
					? `0x${tx.value.toString(16)}`
					: (tx.value ?? "0x0"),
			data: tx.data ?? "0x",
		},
	};
}

function withTimeout<T>(
	promise: Promise<T>,
	ms: number,
	what: string,
): Promise<T> {
	return new Promise<T>((resolve, reject) => {
		const timer = setTimeout(
			() => reject(new Error(`${what} timed out after ${ms}ms`)),
			ms,
		);
		promise.then(
			(value) => {
				clearTimeout(timer);
				resolve(value);
			},
			(error) => {
				clearTimeout(timer);
				reject(error);
			},
		);
	});
}

/** The longest token symbol the review screen shows as a name. */
const MAX_TOKEN_SYMBOL_LENGTH = 32;

/**
 * Whether what a token contract answers for `symbol()` can be shown as its name. Any contract can
 * answer anything, and the symbol goes into the sentence the user reads before approving: one with
 * a space or a line break could add words to it ("USDC to your own account. Then"), one with a
 * hidden or reordering character could look like another, and a very long one could push the rest
 * off the screen. Such a token is shown as unresolved instead: the raw amount and the token's
 * address. This cannot stop a contract from calling itself "USDC"; the screen shows the token's
 * address beside the amount for that.
 */
function isDisplayableSymbol(symbol: unknown): symbol is string {
	return (
		typeof symbol === "string" &&
		symbol.length > 0 &&
		[...symbol].length <= MAX_TOKEN_SYMBOL_LENGTH &&
		!/\s/u.test(symbol) &&
		!HIDDEN_CHARACTER.test(symbol)
	);
}
