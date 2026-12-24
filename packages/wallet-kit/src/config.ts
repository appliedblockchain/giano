import {
	defaultChainName,
	gianoAddresses,
} from "@appliedblockchain/giano-contracts";
import {
	type PasskeyDevicePreference,
	resolvePasskeyDevicePreference,
} from "@appliedblockchain/giano-wallet-core";

/** One chain this wallet origin serves — everything needed to serve it (MC-40). */
export type WalletChainConfig = {
	chainId: number;
	/** Human-readable — consent screens name the chain, never a bare id (MC-80, MC-81). */
	name: string;
	/**
	 * Chain reads. Defaults to wallet-api's read relay, `${walletApiUrl}/v1/rpc/${chainId}`, so the
	 * node URL (and any API key in it) stays server-side. Set explicitly only to dial a node directly.
	 */
	rpcUrl: string;
	/**
	 * Bundler JSON-RPC. Defaults to wallet-api's bundler relay, `${walletApiUrl}/v1/bundler/${chainId}`:
	 * session-bound, submissions through the policy check. Set explicitly only to dial a bundler directly.
	 */
	bundlerUrl: string;
	factoryAddress: `0x${string}`;
	/**
	 * How gas is sponsored on this chain:
	 *   'service'        — the production paymaster, through the ERC-7677 sponsorship service
	 *   'test-paymaster' — the permissive paymaster (local development and tests only)
	 *   'off'            — no sponsorship; the wallet behaves exactly as the unsponsored path does
	 */
	sponsorship: "service" | "test-paymaster" | "off";
	/** ERC-7677 sponsorship service; defaults to `${walletApiUrl}/v1/paymaster`. */
	paymasterServiceUrl: string;
	/** Permissive testing paymaster. Only ever used when `sponsorship` is 'test-paymaster'. */
	testPaymasterAddress?: `0x${string}`;
	/**
	 * What `value` is denominated in on this chain — named on the review screen so a transfer on
	 * a non-ETH chain is never labelled "ETH". `resolveWalletConfig` always fills it (ETH, 18 decimals
	 * by default); a config built by hand may leave it out and gets the same default.
	 */
	nativeCurrency?: { symbol: string; decimals: number; name?: string };
};

export type WalletConfig = {
	passkeyDevicePreference?: PasskeyDevicePreference;
	/** The closed list of chains this wallet origin serves (MC-39). Never empty. */
	chains: WalletChainConfig[];
	/** Base URL of the wallet-api; '/api' when proxied same-origin. */
	walletApiUrl: string;
	/**
	 * dApp origins allowed to connect; empty = NONE (fail closed). Use ["*"] for local dev only.
	 * `loadWalletConfig` takes it from wallet-api's `/v1/tenant-config`, never from the file.
	 */
	allowedDappOrigins: string[];
	/** The WebAuthn relying-party id — the wallet origin's hostname. From `/v1/tenant-config`. */
	rpId: string;
	/** From `/v1/tenant-config`. */
	branding: { name: string; logoUrl?: string };
};

/** One entry of a raw config's `chains` list. Only `chainId` is required. */
export type RawChainEntry = {
	chainId?: number;
	name?: string;
	rpcUrl?: string;
	bundlerUrl?: string;
	factoryAddress?: `0x${string}`;
	sponsorship?: unknown;
	paymasterServiceUrl?: string;
	testPaymasterAddress?: `0x${string}`;
	nativeCurrency?: unknown;
};

/**
 * Raw config: the `chains` list and what applies to all of them. A wallet that serves one chain
 * lists one. It holds no tenant settings: the dApp allowlist, the RP ID and the branding come from
 * wallet-api.
 */
export type RawWalletConfig = {
	passkeyDevicePreference?: PasskeyDevicePreference;
	/** Required, with at least one entry. */
	chains?: RawChainEntry[];
	walletApiUrl?: string;
	allowTestPaymaster?: boolean;
};

export type ResolveWalletConfigOptions = {
	raw: RawWalletConfig;
	/**
	 * Whether this is a production build. The kit cannot know (it is bundler-agnostic), so the
	 * host says — the stock wallet passes `import.meta.env.PROD`. When true, selecting the
	 * permissive test paymaster is a fatal configuration error unless the raw config opts in
	 * with `allowTestPaymaster: true` (WK-05, R-29).
	 */
	production?: boolean;
	/** The rpId to fill in; defaults to the current hostname. */
	defaultRpId?: string;
};

/**
 * Validates and normalises a raw wallet configuration (WK-06): failures are fatal and name
 * the chain and the field (MC-42). The chains come from the `chains` list only. The former
 * single-chain shape, with a chain's fields at the top level, is refused with the fields it names:
 * it is never read as a chain, and never merged into the list.
 *
 * The tenant settings get their defaults: no dApp, `defaultRpId` or the current hostname, and
 * the brand name "Giano". `loadWalletConfig` replaces them with the tenant's.
 */
export function resolveWalletConfig({
	raw,
	production = false,
	defaultRpId,
}: ResolveWalletConfigOptions): WalletConfig {
	if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
		throw new Error(
			'wallet config: expected an object with a `chains` list, as { "chains": [{ "chainId": 1 }] }',
		);
	}
	const flat = FORMER_CHAIN_FIELDS.filter(
		(field) => (raw as Record<string, unknown>)[field] !== undefined,
	);
	if (flat.length > 0) {
		throw new Error(
			`wallet config: ${flat.map((field) => `\`${field}\``).join(", ")} at the top level ${flat.length === 1 ? "is" : "are"} no longer read. ` +
				'The single-chain shape was removed: put each chain in the `chains` list, as { "chains": [{ "chainId": 1 }] }',
		);
	}
	const rawChains = raw.chains;
	if (!Array.isArray(rawChains)) {
		throw new Error(
			'wallet config: `chains` is required: the list of chains this wallet serves, as { "chains": [{ "chainId": 1 }] }',
		);
	}
	if (rawChains.length === 0) {
		throw new Error("wallet config: `chains` must list at least one chain");
	}

	const walletApiUrl = raw.walletApiUrl || "/api";
	const seenIds = new Set<number>();
	const chains = rawChains.map((entry) =>
		resolveChain(entry, raw, walletApiUrl, seenIds, production),
	);

	return {
		chains,
		passkeyDevicePreference: resolvePasskeyDevicePreference(
			raw.passkeyDevicePreference,
		),
		walletApiUrl,
		allowedDappOrigins: [],
		rpId: defaultRpId || globalThis.location?.hostname || "",
		branding: { name: "Giano" },
	};
}

/**
 * The fields of a chain entry. The removed single-chain shape had them at the top level of the
 * config, where finding one now is an error.
 */
const FORMER_CHAIN_FIELDS = [
	"chainId",
	"name",
	"rpcUrl",
	"bundlerUrl",
	"factoryAddress",
	"sponsorship",
	"paymasterServiceUrl",
	"testPaymasterAddress",
	"nativeCurrency",
] as const satisfies readonly (keyof RawChainEntry)[];

/** Validates one chain entry; failures are fatal and name the chain and the field (MC-42). */
function resolveChain(
	entry: RawChainEntry,
	raw: RawWalletConfig,
	walletApiUrl: string,
	seenIds: Set<number>,
	production: boolean,
): WalletChainConfig {
	if (typeof entry !== "object" || entry === null || !entry.chainId) {
		throw new Error("wallet config: every chain must set chainId");
	}
	if (seenIds.has(entry.chainId)) {
		throw new Error(`wallet config: duplicate chainId ${entry.chainId}`);
	}
	seenIds.add(entry.chainId);

	const registry = gianoAddresses[entry.chainId];
	const factoryAddress = entry.factoryAddress || registry?.factory;
	if (!factoryAddress) {
		throw new Error(
			`wallet config: factoryAddress required — chain ${entry.chainId} is not in the contracts registry`,
		);
	}
	const testPaymasterAddress =
		entry.testPaymasterAddress || registry?.testPaymaster;
	const sponsorship = resolveSponsorshipMode(entry, testPaymasterAddress);

	// R-29 layer 3, applied PER CHAIN: the permissive paymaster approves everything; one
	// misconfigured chain in a list is exactly the case the guard exists for. A production
	// build that quietly picked it up would sponsor without rules, without a balance and
	// without a fee. Refusing to load is the only behaviour that cannot be mistaken for
	// working (WK-05).
	if (
		sponsorship === "test-paymaster" &&
		production &&
		!raw.allowTestPaymaster
	) {
		throw new Error(
			`wallet config selects the permissive test paymaster for chain ${entry.chainId} in a production build. ` +
				'Set sponsorship to "service" or "off", or set allowTestPaymaster: true if this really is a demo build.',
		);
	}
	if (sponsorship === "test-paymaster" && !testPaymasterAddress) {
		throw new Error(
			`wallet config: chain ${entry.chainId} selects 'test-paymaster' but no testPaymasterAddress is configured`,
		);
	}

	return {
		chainId: entry.chainId,
		// A configuration with no name takes giano-contracts' known name, else "chain <id>".
		name: entry.name || defaultChainName(entry.chainId),
		rpcUrl: entry.rpcUrl || `${walletApiUrl}/v1/rpc/${entry.chainId}`,
		bundlerUrl:
			entry.bundlerUrl || `${walletApiUrl}/v1/bundler/${entry.chainId}`,
		factoryAddress,
		sponsorship,
		paymasterServiceUrl:
			entry.paymasterServiceUrl || `${walletApiUrl}/v1/paymaster`,
		testPaymasterAddress,
		nativeCurrency: resolveNativeCurrency(entry),
	};
}

const DEFAULT_NATIVE_CURRENCY = { symbol: "ETH", decimals: 18, name: "Ether" };

/** Absent means ETH; present must be well-formed, because a wrong symbol or decimals misstates every amount shown. */
function resolveNativeCurrency(
	entry: RawChainEntry,
): WalletChainConfig["nativeCurrency"] {
	const raw = entry.nativeCurrency;
	if (raw === undefined || raw === null) return DEFAULT_NATIVE_CURRENCY;
	const candidate = raw as {
		symbol?: unknown;
		decimals?: unknown;
		name?: unknown;
	};
	if (
		typeof raw !== "object" ||
		typeof candidate.symbol !== "string" ||
		candidate.symbol.trim() === "" ||
		typeof candidate.decimals !== "number" ||
		!Number.isInteger(candidate.decimals) ||
		candidate.decimals < 0 ||
		candidate.decimals > 36
	) {
		throw new Error(
			`wallet config: chain ${entry.chainId} nativeCurrency must be { symbol: string, decimals: integer 0..36 }`,
		);
	}
	return {
		symbol: candidate.symbol.trim(),
		decimals: candidate.decimals,
		...(typeof candidate.name === "string" && candidate.name.trim()
			? { name: candidate.name.trim() }
			: {}),
	};
}

/**
 * An explicit `sponsorship` wins. Absent one, a configured test paymaster means the dev path and
 * anything else means the service — so an existing devnet config keeps working, and a deployment
 * that has neither falls back cleanly to the unsponsored path rather than to an error (R-09).
 */
function resolveSponsorshipMode(
	entry: RawChainEntry,
	testPaymasterAddress?: string,
): WalletChainConfig["sponsorship"] {
	if (
		entry.sponsorship === "service" ||
		entry.sponsorship === "test-paymaster" ||
		entry.sponsorship === "off"
	) {
		return entry.sponsorship;
	}
	if (entry.sponsorship !== undefined) {
		throw new Error(
			`wallet config: sponsorship must be 'service', 'test-paymaster' or 'off' (got: ${String(entry.sponsorship)})`,
		);
	}
	return testPaymasterAddress ? "test-paymaster" : "service";
}

export type LoadWalletConfigOptions = {
	/** Where the config lives; defaults to the stock `/config.json` (WK-07: a convenience, not a requirement). */
	url?: string;
	production?: boolean;
	fetch?: typeof fetch;
};

/** The part of a `WalletConfig` that `/v1/tenant-config` returns. */
export type TenantWalletConfig = Pick<
	WalletConfig,
	"allowedDappOrigins" | "branding" | "rpId"
>;

const loaded = new Map<string, WalletConfig>();

/**
 * Convenience loader for the stock wallet (WK-07): fetches `/config.json`, validates it (a
 * `{ "chains": [...] }` document; see `resolveWalletConfig` for what is refused), then
 * reads the tenant's dApp allowlist, branding and rpId from wallet-api's `/v1/tenant-config`,
 * resolved by the page's host. Caches per URL. A tenant whose config lives elsewhere constructs
 * a `WalletConfig` directly, or calls `resolveWalletConfig` on its own raw shape.
 *
 * When the tenant config does not load (a 404 because the host is no tenant, a network error,
 * more than 5 seconds, another status, a body of another shape), the wallet keeps the defaults
 * of `resolveWalletConfig`: it accepts no dApp. wallet-api refuses every ceremony on such a host
 * anyway. wallet-api resolves the tenant by the request's Host, so a `walletApiUrl` on another
 * host always gets a 404. Only a load that got the tenant config is cached, so the next call
 * asks wallet-api again.
 */
export async function loadWalletConfig(
	options: LoadWalletConfigOptions = {},
): Promise<WalletConfig> {
	const url = options.url ?? "/config.json";
	const cached = loaded.get(url);
	if (cached) return cached;
	const fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
	const response = await fetchImpl(url, { cache: "no-store" });
	if (!response.ok)
		throw new Error(`failed to load ${url}: ${response.status}`);
	const raw = (await response.json()) as RawWalletConfig;
	const fileConfig = resolveWalletConfig({
		raw,
		production: options.production,
	});
	const tenant = await loadTenantConfig(fileConfig.walletApiUrl, fetchImpl);
	const config = { ...fileConfig, ...tenant };
	if (tenant) loaded.set(url, config);
	return config;
}

const TENANT_CONFIG_TIMEOUT_MS = 5_000;

async function loadTenantConfig(
	walletApiUrl: string,
	fetchImpl: typeof fetch,
): Promise<TenantWalletConfig | null> {
	const url = `${walletApiUrl}/v1/tenant-config`;
	// A wallet-api that does not answer must not keep the wallet from loading.
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), TENANT_CONFIG_TIMEOUT_MS);
	try {
		const response = await fetchImpl(url, {
			cache: "no-store",
			signal: controller.signal,
		});
		if (response.status === 404) throw new Error("this host is no tenant");
		if (!response.ok) throw new Error(`status ${response.status}`);
		const tenant = parseTenantConfig(await response.json());
		if (!tenant) throw new Error("unexpected response");
		return tenant;
	} catch (error) {
		console.warn(
			`[giano-wallet-kit] ${url} failed (${error instanceof Error ? error.message : String(error)}); the wallet accepts no dApp until it loads again`,
		);
		return null;
	} finally {
		clearTimeout(timer);
	}
}

function parseTenantConfig(body: unknown): TenantWalletConfig | null {
	if (typeof body !== "object" || body === null) return null;
	const { rpId, allowedDappOrigins, branding } = body as Record<
		string,
		unknown
	>;
	if (typeof rpId !== "string" || !rpId) return null;
	if (
		!Array.isArray(allowedDappOrigins) ||
		!allowedDappOrigins.every((origin) => typeof origin === "string")
	) {
		return null;
	}
	if (typeof branding !== "object" || branding === null) return null;
	const { name, logoUrl } = branding as Record<string, unknown>;
	if (typeof name !== "string" || !name) return null;
	if (logoUrl !== undefined && typeof logoUrl !== "string") return null;
	return {
		rpId,
		allowedDappOrigins,
		branding: logoUrl ? { name, logoUrl } : { name },
	};
}
