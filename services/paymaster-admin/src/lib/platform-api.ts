/**
 * A thin client over wallet-api's platform tier (specs/PLATFORM-ADMIN-SPECS.md §7), reached
 * through this console's own `/api` proxy — same origin, and the proxy drops the Origin header the
 * platform admin routes refuse.
 *
 * Types are written by hand against `services/wallet-api/openapi/openapi.json`, which CI keeps
 * honest on the API side; there are few enough routes that a generator would be more machinery
 * than it saves (§11.1). A refused call never throws: it comes back as a typed {@link ApiError}
 * carrying the API's own code and detail, because every refusal here has something specific to
 * show — the field an issue is on, the tenant that holds an origin, the balance blocking a delete.
 * The one exception is 401, which means the session is gone and is raised as
 * {@link PlatformUnauthorized} so the session layer can drop it wherever it happens.
 */

export type TenantStatus = "active" | "suspended" | "deleted";

export type PlatformTenant = {
	id: string;
	slug: string;
	status: TenantStatus;
	version: number;
	walletOrigin: string;
	rpId: string;
	rpName: string;
	expectedOrigins: string[];
	allowedDappOrigins: string[];
	corsOrigins: string[];
	openRegistration: boolean;
	policy: Record<string, unknown>;
	branding: Record<string, unknown>;
	/**
	 * Security level 1 for adding a passkey (openspec member-invites). Absent from a wallet-api that
	 * predates it, which means off.
	 */
	memberInvites?: {
		enabled: boolean;
		ttlSeconds: number;
		/** Absent from a wallet-api that predates the option, which means the check is on. */
		fingerprintCheck?: boolean;
	};
	createdAt: string;
	updatedAt: string;
	statusChangedAt: string | null;
};

export type TenantSummary = PlatformTenant & { users: number };

export type AdminKeyInfo = {
	id: string;
	label: string | null;
	hashPrefix: string;
	createdBy: string;
	createdAt: string;
};
export type IssuedAdminKey = { id: string; label: string; key: string };

export type TenantDetail = {
	tenant: PlatformTenant;
	adminKeys: AdminKeyInfo[];
	users: number;
	credentials: number;
	lastUseropAt: string | null;
	ledger: {
		chainId: number;
		balanceWei: string;
		deficitWei: string;
		lastSyncedBlock: string | null;
	}[];
};

export type HistoryEntry = {
	id: string;
	action: string;
	actor: string;
	platformAdminSessionId: string | null;
	before: Record<string, unknown> | null;
	after: Record<string, unknown> | null;
	detail: Record<string, unknown> | null;
	createdAt: string;
};

export type SignedInAdmin = {
	token: string;
	expiresAt: string;
	admin: { id: string; address: string };
};

/** What a create sends. Origins are lists; the API validates every field and every invariant. */
export type TenantCreateInput = {
	slug: string;
	walletOrigin: string;
	rpName: string;
	expectedOrigins?: string[];
	allowedDappOrigins?: string[];
	corsOrigins?: string[];
	openRegistration?: boolean;
	adminKeys?: { label: string }[];
	policy?: Record<string, unknown>;
	branding?: Record<string, unknown>;
	id?: string;
};

export type TenantPatchInput = Partial<
	Pick<
		PlatformTenant,
		| "rpName"
		| "expectedOrigins"
		| "allowedDappOrigins"
		| "corsOrigins"
		| "openRegistration"
		| "policy"
		| "branding"
	> & {
		/** Only the fields named change: wallet-api merges them onto the stored value. */
		memberInvites: Partial<NonNullable<PlatformTenant["memberInvites"]>>;
	}
>;

/** A refusal, exactly as the API stated it: `error` is its code, the rest is its detail. */
export type ApiError = {
	status: number;
	error: string;
	message: string;
	/** Present on a 400: one per violated field, `path` a JSON pointer such as `/expectedOrigins`. */
	issues?: { path: string; message: string }[];
	[detail: string]: unknown;
};

export type ApiResult<T> =
	| { ok: true; value: T }
	| { ok: false; error: ApiError };

/** The session is gone — expired, revoked, or its platform admin removed. Never a reason to retry. */
export class PlatformUnauthorized extends Error {
	constructor() {
		super("platform admin session ended");
		this.name = "PlatformUnauthorized";
	}
}

const BASE = "/api/v1/platform";

async function request<T>(
	method: string,
	path: string,
	{
		token,
		body,
		headers = {},
	}: { token?: string; body?: unknown; headers?: Record<string, string> } = {},
): Promise<ApiResult<T>> {
	const response = await fetch(`${BASE}${path}`, {
		method,
		headers: {
			...(body === undefined ? {} : { "content-type": "application/json" }),
			...(token ? { authorization: `Bearer ${token}` } : {}),
			...headers,
		},
		body: body === undefined ? undefined : JSON.stringify(body),
		cache: "no-store",
	});
	if (response.status === 401 && token) throw new PlatformUnauthorized();
	if (response.status === 204) return { ok: true, value: undefined as T };
	const text = await response.text();
	const json = text ? (JSON.parse(text) as unknown) : undefined;
	if (response.ok) return { ok: true, value: json as T };
	const refusal = (
		json && typeof json === "object" ? json : {}
	) as Partial<ApiError>;
	return {
		ok: false,
		error: {
			...refusal,
			status: response.status,
			error: refusal.error ?? "request",
			message: refusal.message ?? `${response.status} ${response.statusText}`,
		},
	};
}

const slugPath = (slug: string) => `/tenants/${encodeURIComponent(slug)}`;

/**
 * One page of a history, newest first, as every paged wallet-api endpoint answers it: `nextCursor`
 * is the cursor of the next older page, or null on the last one.
 */
export type HistoryPage<E> = { entries: E[]; nextCursor: string | null };

/** The query string that asks for the page after `cursor`; empty for the first page. */
const cursorQuery = (cursor: string | undefined) =>
	cursor ? `?cursor=${encodeURIComponent(cursor)}` : "";

/** Sign-in: not authenticated, so a 401 here is an answer ("not a platform admin"), not a lost session. */
export const platformAuth = {
	challenge: (address: string, chainId: number) =>
		request<{ message: string }>("POST", "/auth/challenge", {
			body: { address, chainId },
		}),
	verify: (message: string, signature: string) =>
		request<SignedInAdmin>("POST", "/auth/verify", {
			body: { message, signature },
		}),
	logout: (token: string) => request<void>("POST", "/auth/logout", { token }),
};

/** Every authenticated platform admin route the console uses, bound to one session token. */
export function platformApi(token: string) {
	const call = <T>(
		method: string,
		path: string,
		body?: unknown,
		headers?: Record<string, string>,
	) => request<T>(method, path, { token, body, headers });
	return {
		list: (status?: TenantStatus) =>
			call<{ tenants: TenantSummary[] }>(
				"GET",
				`/tenants${status ? `?status=${status}` : ""}`,
			),
		detail: (slug: string) => call<TenantDetail>("GET", slugPath(slug)),
		create: (input: TenantCreateInput) =>
			call<{ tenant: PlatformTenant; adminKeys: IssuedAdminKey[] }>(
				"POST",
				"/tenants",
				input,
			),
		update: (slug: string, version: number, patch: TenantPatchInput) =>
			call<PlatformTenant>("PATCH", slugPath(slug), patch, {
				"if-match": `"${version}"`,
			}),
		suspend: (slug: string, reason: string) =>
			call<PlatformTenant>("POST", `${slugPath(slug)}/suspend`, { reason }),
		resume: (slug: string) =>
			call<PlatformTenant>("POST", `${slugPath(slug)}/resume`),
		remove: (slug: string) => call<void>("DELETE", slugPath(slug)),
		issueKey: (slug: string, label: string) =>
			call<IssuedAdminKey>("POST", `${slugPath(slug)}/admin-keys`, { label }),
		revokeKey: (slug: string, keyId: string) =>
			call<void>(
				"DELETE",
				`${slugPath(slug)}/admin-keys/${encodeURIComponent(keyId)}`,
			),
		/** A page of the tenant's history, newest first; `cursor` is the `nextCursor` of the page before. */
		history: (slug: string, cursor?: string) =>
			call<HistoryPage<HistoryEntry>>(
				"GET",
				`${slugPath(slug)}/history${cursorQuery(cursor)}`,
			),
		admins: () => call<{ admins: PlatformAdminRow[] }>("GET", "/admins"),
		addAdmin: (id: string, address: string) =>
			call<PlatformAdminRow>("POST", "/admins", { id, address }),
		removeAdmin: (id: string) =>
			call<void>("DELETE", `/admins/${encodeURIComponent(id)}`),
		platformAdminHistory: (cursor?: string) =>
			call<HistoryPage<PlatformAdminHistoryEntry>>(
				"GET",
				`/admins/history${cursorQuery(cursor)}`,
			),
		chains: () => call<ChainsStatus>("GET", "/chains"),
		chainPolicies: () =>
			call<{ chains: ChainPolicyView[] }>("GET", "/chain-policies"),
		/** Replaces the chain's stored relay policy; `version` is the one it was read at (0 if none). */
		replaceChainPolicy: (
			chainId: number,
			version: number,
			policy: Record<string, unknown>,
		) =>
			call<ChainPolicyView>(
				"PUT",
				`/chain-policies/${encodeURIComponent(chainId)}`,
				policy,
				{ "if-match": `"${version}"` },
			),
		chainPolicyHistory: (chainId: number, cursor?: string) =>
			call<HistoryPage<ChainPolicyHistoryEntry>>(
				"GET",
				`/chain-policies/${encodeURIComponent(chainId)}/history${cursorQuery(cursor)}`,
			),
		/** The active sponsorship signer, its health, registration and previous signer (openspec hsm-signing-keys). */
		sponsorshipSigner: () =>
			call<SponsorshipSignerView>("GET", "/sponsorship-signer"),
		/** Runs a switch's checks on a key and stores nothing: its address, the probe and its registration. */
		checkSponsorshipSigner: (input: SponsorshipSignerInput) =>
			call<SponsorshipSignerCheck>("POST", "/sponsorship-signer/check", input),
		/** Switches the signer; `version` is the one the view was read at (0 when none is stored). */
		switchSponsorshipSigner: (version: number, input: SponsorshipSignerInput) =>
			call<SponsorshipSignerSwitched>("PUT", "/sponsorship-signer", input, {
				"if-match": `"${version}"`,
			}),
		sponsorshipSignerHistory: (cursor?: string) =>
			call<HistoryPage<SponsorshipSignerHistoryEntry>>(
				"GET",
				`/sponsorship-signer/history${cursorQuery(cursor)}`,
			),
		drift: () =>
			call<{ chains: (ChainDrift | ChainDriftError)[] }>("GET", "/drift"),
		usage: (chainId: number) =>
			call<Usage>("GET", `/usage?chainId=${encodeURIComponent(chainId)}`),
		adminSessions: (id: string) =>
			call<{ sessions: PlatformAdminSession[] }>(
				"GET",
				`/admins/${encodeURIComponent(id)}/sessions`,
			),
		/** Ends one of your own sessions; it is refused from its next request. */
		endSession: (sessionId: string) =>
			call<void>("DELETE", `/sessions/${encodeURIComponent(sessionId)}`),
	};
}

export type PlatformApi = ReturnType<typeof platformApi>;

/** A platform admin, as GET /v1/platform/admins lists them. */
export type PlatformAdminRow = {
	id: string;
	address: string;
	addedBy: string;
	createdAt: string;
	/** B6: absent from a wallet-api that predates it (D11); `null` for an admin never signed in. */
	lastSignInAt?: string | null;
	/** B6: sessions neither expired nor revoked. Absent from a wallet-api that predates it. */
	activeSessions?: number;
};

/** One of the bundler's executor keys on a chain (B7): it signs and pays for each handleOps. */
export type BundlerExecutor = {
	address: string;
	balanceWei: string;
	/** Its lane holds a transaction in flight. */
	busy: boolean;
	/** When the lane took the transaction it holds; null while idle, absent from an older wallet-api. */
	busySince?: string | null;
	/** How long the lane has held its transaction, by the bundler's clock; null while idle or from an older bundler. */
	heldSeconds?: number | null;
	latestNonce: number;
	pendingNonce: number;
};

/** One chain's usage, as GET /v1/platform/usage reports it (B4). */
export type Usage = {
	chainId: number;
	since: string;
	until: string;
	/** This deployment's tenants only. */
	total: UsageFigures;
	tenants: (UsageFigures & { tenantId: string; slug: string })[];
	/**
	 * Settlements for a tenant id this deployment does not know: on a shared paymaster, another
	 * deployment's. Not in `total`. Absent from a wallet-api that predates it.
	 */
	unknownTenant?: UsageFigures;
};

export type UsageFigures = {
	decisions: {
		allowed: number;
		refused: number;
		/** Whose to fix: the tenant's rules or funds, the platform, or other. */
		refusedBy: {
			rules: number;
			funds: number;
			platform: number;
			other: number;
		};
		byReason: Record<string, number>;
	};
	settled: number;
	reverted: number;
	gasWei: string;
	feeWei: string;
	overheadWei: string;
};

/** One chain's drift, as GET /v1/platform/drift reports it (B5). */
export type ChainDrift = {
	chainId: number;
	checkedAt: string;
	entries: DriftEntry[];
	/** Tenants not compared: not yet synced, or the chain unreadable at the ledger's block. */
	unchecked: string[];
};

/** A chain wallet-api could not compute drift for; the console then compares for itself. */
export type ChainDriftError = {
	chainId: number;
	error: string;
	message: string;
};

export type DriftEntry =
	| {
			kind: "unknown-tenant";
			tenantId: string;
			enabledOnChain: boolean;
			balanceWei: string;
	  }
	| {
			kind: "enabled-state";
			tenantId: string;
			slug: string;
			registryStatus: string;
			enabledOnChain: boolean;
	  }
	| {
			/** The chain holds a balance or deficit for a registry tenant; the ledger has no row. */
			kind: "no-ledger";
			tenantId: string;
			slug: string;
			chain: { balanceWei: string; deficitWei: string };
	  }
	| {
			kind: "ledger-balance";
			tenantId: string;
			slug: string;
			atBlock: string;
			ledger: { balanceWei: string; deficitWei: string };
			chain: { balanceWei: string; deficitWei: string };
	  }
	| {
			kind: "withdraw-address";
			tenantId: string;
			slug: string;
			atBlock: string;
			ledger: string;
			chain: string;
	  };

/** A relay policy field's value: a decimal string for a cap, `"any"` or addresses for an allowlist. */
export type ChainPolicyValue = string | string[] | null;

/**
 * One field of a chain's relay policy (GET /v1/platform/chain-policies): what applies and why.
 * `override` is GIANO_CHAINS or an env var (`overriddenBy`) and cannot be edited here; `fallback` is
 * undecided outside production; `undecided` is undecided in production, and refuses the chain.
 */
export type ChainPolicyFieldView = {
	effective: ChainPolicyValue;
	source: "override" | "stored" | "fallback" | "undecided";
	overriddenBy: string | null;
	stored: ChainPolicyValue;
	/** Why `effective` differs from the source's value (the chain's own paymaster added); null when it does not. */
	note: string | null;
};

/** A served chain's relay policy, as wallet-api resolves it (openspec chain-relay-policy-console). */
export type ChainPolicyView = {
	chainId: number;
	name: string;
	/** Send it back in If-Match; 0 when the chain has no stored row. */
	version: number;
	stored: Record<string, unknown> | null;
	updatedAt: string | null;
	updatedBy: string | null;
	fields: Record<string, ChainPolicyFieldView>;
	/** Why every operation on the chain is refused; empty when none is. */
	problems: string[];
	/** Why the chain's operations that carry a paymaster are refused; empty when none is. */
	paymasterProblems: string[];
};

export type ChainPolicyHistoryEntry = {
	id: string;
	action: "seed" | "update" | string;
	actor: string;
	platformAdminSessionId: string | null;
	before: Record<string, unknown> | null;
	after: Record<string, unknown>;
	createdAt: string;
};

/** GET /v1/platform/chains (B3): what only wallet-api can see about each chain it serves. */
export type ChainsStatus = {
	signer: "ok" | "unavailable" | "disabled";
	/** wallet-api's TENANT_DELETE_MAX_LEDGER_LAG_BLOCKS. Absent from a wallet-api that predates it. */
	maxLedgerLagBlocks?: number;
	chains: ChainStatus[];
};

export type ChainStatus = {
	chainId: number;
	name: string;
	registryStatus: "ready" | "unavailable";
	verification: {
		checkedAt: string;
		/** By kind only: a failure's detail can hold a node URL, so wallet-api sends none. */
		failures: { kind: string }[];
	} | null;
	lastProbe: { at: string; ok: boolean; detail?: string } | null;
	node: {
		reachable: boolean;
		headBlock: string | null;
		headAgeSeconds: number | null;
	};
	bundler: {
		reachable: boolean;
		entryPointSupported: boolean | null;
		/** B7: null where the bundler does not report its executors. */
		gasPriceWei?: string | null;
		executors?: BundlerExecutor[] | null;
		/** Why the executors are null: the bundler lacks the method, or it or its node did not answer. */
		executorsUnknown?: "unsupported" | "unavailable" | null;
		/** How long a lane may hold one transaction before the bundler has given up on it. */
		laneStuckAfterSeconds?: number | null;
	};
	paymaster: {
		address: string;
		depositWei: string | null;
		treasuryWei: string | null;
		stakeWei: string | null;
		invariantSlackWei: string | null;
		lastSyncedBlock: string | null;
		watcherLagBlocks: number | null;
		checkedAt: string | null;
	} | null;
};

/** One of an admin's sessions, as GET /v1/platform/admins/:id/sessions lists them (B6). */
export type PlatformAdminSession = {
	id: string;
	createdAt: string;
	expiresAt: string;
	revokedAt: string | null;
	chainId: number;
	/** The browser that signed in; null for another admin's session. */
	userAgent: string | null;
	/** The session this console is signed in with. */
	current: boolean;
};
export type PlatformAdminHistoryEntry = {
	id: string;
	adminId: string;
	address: string;
	action: "bootstrap" | "add" | "remove";
	actor: string;
	createdAt: string;
};

/** What a sponsorship signer switch or check sends: a KMS key by its key ARN, or wallet-api's local key. */
export type SponsorshipSignerInput =
	| { kind: "hsm"; keyRef: string }
	| { kind: "local" };

/** A signer as the history records it: `keyRef` is the KMS key ARN, null for `local`. */
export type SponsorshipSignerSnapshot = {
	kind: "local" | "hsm";
	keyRef: string | null;
	address: string;
};

/** Each sponsoring chain's paymaster, and whether an address is a signer there; null when unknown. */
export type SponsorshipSignerChain = {
	chainId: number;
	name: string;
	paymaster: string;
	registered: boolean | null;
};

/**
 * GET /v1/platform/sponsorship-signer (openspec hsm-signing-keys, design D5). The active signer is the
 * stored one, or with none stored the environment's; null when there is neither, and `signerMissing`
 * then says why.
 */
export type SponsorshipSignerView = {
	/** wallet-api runs in a TEE, so its environment chooses the signer: a switch is refused. */
	environmentChoosesSigner: boolean;
	/** Send it back in If-Match; 0 when no signer is stored. */
	version: number;
	signer:
		| (SponsorshipSignerSnapshot & {
				source: "stored" | "environment";
				updatedAt: string | null;
				updatedBy: string | null;
		  })
		| null;
	/**
	 * Why `signer` is null: the environment names no signer, or KMS does not give the address of the key
	 * it names. Null when a signer is active.
	 */
	signerMissing: "not-configured" | "environment-key-unavailable" | null;
	health: "ok" | "unavailable";
	chains: SponsorshipSignerChain[];
	local: { available: boolean; address: string | null };
	/** The signer the last switch replaced, and when its address can leave the paymasters. */
	previous:
		| (SponsorshipSignerSnapshot & {
				switchedAt: string;
				removableAfter: string;
		  })
		| null;
};

/** A switch's answer: the new view, with the chains that did not answer the signer-set check. */
export type SponsorshipSignerSwitched = SponsorshipSignerView & {
	unconfirmedChains: number[];
};

/** POST /v1/platform/sponsorship-signer/check: the key's address, the signing probe and each chain. */
export type SponsorshipSignerCheck = {
	kind: "local" | "hsm";
	keyRef: string | null;
	address: string | null;
	probe: { passed: boolean; message: string | null };
	chains: SponsorshipSignerChain[];
};

export type SponsorshipSignerHistoryEntry = {
	id: string;
	action: "update" | string;
	actor: string;
	platformAdminSessionId: string | null;
	/** Null on a first switch when the environment named no signer. */
	before: SponsorshipSignerSnapshot | null;
	after: SponsorshipSignerSnapshot;
	createdAt: string;
};
