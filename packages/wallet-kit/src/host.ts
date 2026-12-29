import {
	type ConnectChoice,
	checkSendCallsRequest,
	checkUserOperationBounds,
	createWalletManagementApi,
	isSessionEndedError,
	MAX_BATCH_CALLS,
	needsUserOperationBounds,
	type RegistryCredential,
	SEND_CALLS_VERSION,
	SendCallsRequestError,
	userOperationBoundsUnavailable,
	userOperationCost,
} from "@appliedblockchain/giano-wallet-core";
import {
	type ConnectPrompt,
	connectPromptOf,
	displayNameOf,
	invalidParamsReason,
	loginHintOf,
	NOT_AN_OWNER_REASON,
	NOT_CONNECTED_REASON,
	RPC_ERRORS,
	type RpcError,
	TransportHost,
	TransportRpcError,
} from "@appliedblockchain/giano-wallet-transport";
import type { WalletConfig } from "./config";
import { type ConnectionGrants, createConnectionGrants } from "./grants";
import { inviteUrl } from "./invites";
import { hasPasskeyOnDevice, passkeyName } from "./passkey-on-device";
import {
	createPrepareThrottle,
	PREPARE_LIMIT,
	PREPARE_WINDOW_MS,
	type PrepareThrottle,
} from "./prepare-throttle";
import {
	type AccountMismatchNotice,
	type ConnectOffer,
	type ConsentDecision,
	createRequestStore,
	type PasskeyCreatedNotice,
	type RefusalNotice,
	type RequestCall,
	type RequestOperation,
	type RequestStore,
	type SignedInAccount,
	toRpcError,
} from "./requests";
import type {
	NewPasskeyRegistration,
	WalletRuntime,
	WalletRuntimes,
} from "./runtimes";
import {
	checkSelfCall,
	OPERATION_METHODS,
	userOperationCalls,
} from "./self-calls";
import { describeTypedData } from "./typed-data";

const CONSENT_METHODS = new Set([
	"eth_sendTransaction",
	"wallet_sendCalls",
	"personal_sign",
	"eth_sign",
	"eth_signTypedData_v4",
	"eth_signUserOperation",
	"signed_eth_call",
]);
/** Methods whose consent is a 'transaction' request, carrying its calls. */
const TRANSACTION_METHODS = new Set([
	"eth_sendTransaction",
	"wallet_sendCalls",
]);
/** Methods that use the account, and so need the origin's connection grant (WK-34). */
const ACCOUNT_METHODS = new Set([
	...CONSENT_METHODS,
	"eth_prepareUserOperation",
	"eth_sendSignedUserOperation",
]);
/**
 * Provider methods the host calls for itself and never accepts from an application (WK-34):
 * `giano_restoreAccount` rebuilds the account with no prompt, so a dApp that could call it would
 * learn the address without connecting; `giano_clearAccount` is the wallet's own bookkeeping.
 */
const INTERNAL_METHODS = new Set([
	"giano_restoreAccount",
	"giano_clearAccount",
]);
/** JSON-RPC "limit exceeded" (EIP-1474): the origin made too many requests of a kind; retry later. */
const LIMIT_EXCEEDED = -32005;
/** Provider events relayed to the dApp. */
const RELAYED_EVENTS = [
	"accountsChanged",
	"chainChanged",
	"disconnect",
] as const;

export type WalletHost = {
	/** Attach transport listeners and announce readiness to the opener. */
	start: () => void;
	stop: () => void;
	/** The single-slot pending-request queue, as subscribable state (WK-10). */
	requests: RequestStore;
	/** The pinned dApp origin, or null before the handshake. */
	readonly dappOrigin: string | null;
};

export type CreateWalletHostOptions = {
	runtimes: WalletRuntimes;
	config: WalletConfig;
	walletVersion: string;
	/**
	 * Shows a 'created' screen after a connect that created a new wallet, before the application
	 * hears back, so the user can name the new passkey (openspec passkey-naming-ux). Off by default:
	 * a wallet UI that does not render the 'created' kind connects as before.
	 */
	nameNewPasskeys?: boolean;
	/**
	 * Accepts the name an application gives for its user (the connector's `passkeyUserName`): a
	 * passkey the connect creates is named `<brand> · <name>` (openspec app-passkey-names). Off by
	 * default: enable it only when the wallet's connect screen shows `connect.newPasskeyName`, so the
	 * user sees the name before the passkey is created.
	 */
	appPasskeyNames?: boolean;
	/**
	 * Helps the user connect the right account (openspec account-selection-on-connect): the connect
	 * request says which account is signed in and always offers another passkey and a new account, the
	 * application's `loginHint` and `prompt` decide what comes first, and a connect that gives another
	 * account than the expected one shows an 'account-mismatch' screen before the application hears
	 * back. Off by default: enable it only when the wallet's UI renders `connect.selection`,
	 * `approveNewAccount` and the 'account-mismatch' kind.
	 */
	accountSelection?: boolean;
	/**
	 * Serves `giano_reviewPendingMembers` (openspec pending-members-screen): an application opens the
	 * member invites waiting for approval, without the rest of the management view. Off by default, and
	 * the method is then unsupported: enable it only when the wallet's UI renders the
	 * 'pending-members' kind.
	 */
	pendingMembers?: boolean;
};

type RequestContext = {
	dappOrigin: string;
	chainId: number;
	announceError?: (error: RpcError) => void;
};

/** The `data.reason` of the 4200 a wallet answers `giano_inviteMember` with when invites are off. */
export const INVITES_NOT_ENABLED_REASON: string = "invites-not-enabled";

/** The `data.reason` of the -32005 an origin gets when it prepares user operations too often. */
export const PREPARE_LIMIT_REASON: string = "prepare-limit";

/** What the host needs of wallet-api to answer `giano_inviteMember` (openspec member-invites). */
export type HostInvites = {
	/** The tenant's member-invite switch, as the session sees it; null from an older wallet-api. */
	policy: (runtime: WalletRuntime) => Promise<{ enabled: boolean } | null>;
	/** Opens an invite bound to the session's wallet. */
	open: (
		runtime: WalletRuntime,
		label: string,
	) => Promise<{ inviteToken: string; expiresAt: string }>;
	/** The origin invite links point at: the wallet origin. */
	walletOrigin: () => string;
};

/** The default {@link HostInvites}: wallet-api's management API with each runtime's session. */
export function createHostInvites(walletApiUrl: string): HostInvites {
	const apiFor = (runtime: WalletRuntime) =>
		createWalletManagementApi({
			apiUrl: walletApiUrl,
			getSessionToken: () => runtime.injection.getSessionToken(),
			onUnauthorized: (token) => runtime.injection.onUnauthorized(token),
		});
	return {
		policy: async (runtime) =>
			(await apiFor(runtime).me()).tenant?.memberInvites ?? null,
		open: (runtime, label) => apiFor(runtime).openInvite(label),
		walletOrigin: () => globalThis.location.origin,
	};
}

/** What the host needs of wallet-api to say which account is signed in. */
export type HostAccounts = {
	/**
	 * The session's account; "signed-out" when wallet-api refuses the session, and null when the
	 * account cannot be read in time. Never rejects, and never ends the session.
	 */
	current: (
		runtime: WalletRuntime,
	) => Promise<SignedInAccount | "signed-out" | null>;
};

/** How long a connect waits for the signed-in account before its screen shows without it. */
export const ACCOUNT_READ_TIMEOUT_MS = 5_000;

/** The default {@link HostAccounts}: wallet-api's `/v1/me` and registry with the runtime's session. */
export function createHostAccounts(
	walletApiUrl: string,
	readTimeoutMs: number = ACCOUNT_READ_TIMEOUT_MS,
): HostAccounts {
	return {
		current: async (runtime) => {
			// No onUnauthorized: a refused session is about to be replaced by this connect's sign-in, and
			// ending it here would announce "your session ended" in the middle of it.
			const api = createWalletManagementApi({
				apiUrl: walletApiUrl,
				getSessionToken: () => runtime.injection.getSessionToken(),
			});
			const credentials = withinTime(api.listCredentials(), readTimeoutMs);
			// Awaited only once the address is known; its failure is the missing name's, not the account's.
			credentials.catch(() => undefined);
			try {
				const me = await withinTime(api.me(), readTimeoutMs);
				if (!me) return null;
				const rows = await credentials.catch(() => null);
				return {
					address: me.walletAddress,
					credential:
						rows?.find((row) => row.credentialId === me.credentialId) ?? null,
				};
			} catch (error) {
				return isSessionEndedError(error) ? "signed-out" : null;
			}
		},
	};
}

/**
 * Whether wallet-api refuses the runtime's session, for a wallet without account selection. False
 * when it did not say in time. Never rejects, and never ends the session (see createHostAccounts).
 */
export type HostSessionRefused = (runtime: WalletRuntime) => Promise<boolean>;

/** The default {@link HostSessionRefused}: wallet-api's `/v1/me` with the runtime's session. */
export function createHostSessionRefused(
	walletApiUrl: string,
	readTimeoutMs: number = ACCOUNT_READ_TIMEOUT_MS,
): HostSessionRefused {
	return async (runtime) => {
		const api = createWalletManagementApi({
			apiUrl: walletApiUrl,
			getSessionToken: () => runtime.injection.getSessionToken(),
		});
		try {
			await withinTime(api.me(), readTimeoutMs);
			return false;
		} catch (error) {
			return isSessionEndedError(error);
		}
	};
}

/** The promise's value, or null when it takes longer than `timeoutMs`. */
async function withinTime<T>(
	promise: Promise<T>,
	timeoutMs: number,
): Promise<T | null> {
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		return await Promise.race([
			promise,
			new Promise<null>((resolve) => {
				timer = setTimeout(() => resolve(null), timeoutMs);
			}),
		]);
	} finally {
		clearTimeout(timer);
	}
}

/** What the host needs of wallet-api for the 'created' screen (openspec passkey-naming-ux). */
export type HostNewPasskeys = {
	/**
	 * The new passkey's registry row; null when it cannot be read in time. Never rejects, and the
	 * default gives up after {@link NEW_PASSKEY_READ_TIMEOUT_MS}.
	 */
	credential: (
		runtime: WalletRuntime,
		credentialId: string,
	) => Promise<RegistryCredential | null>;
	/** Names the passkey; resolves to whether it was saved. Never rejects. */
	rename: (
		runtime: WalletRuntime,
		credentialId: string,
		name: string,
	) => Promise<boolean>;
};

/** How long the 'created' screen waits for the new passkey's registry row by default. */
export const NEW_PASSKEY_READ_TIMEOUT_MS = 5_000;

/** The default {@link HostNewPasskeys}: wallet-api's registry with each runtime's session. */
export function createHostNewPasskeys(
	walletApiUrl: string,
	/** How long the 'created' screen waits for the registry row before it shows without it. */
	credentialReadTimeoutMs: number = NEW_PASSKEY_READ_TIMEOUT_MS,
): HostNewPasskeys {
	const apiFor = (runtime: WalletRuntime) =>
		createWalletManagementApi({
			apiUrl: walletApiUrl,
			getSessionToken: () => runtime.injection.getSessionToken(),
			onUnauthorized: (token) => runtime.injection.onUnauthorized(token),
		});
	return {
		credential: async (runtime, credentialId) => {
			// Display only, so a slow or stalled wallet-api never holds the screen back: past the
			// deadline the screen shows without where the passkey is stored.
			try {
				const rows = await withinTime(
					apiFor(runtime).listCredentials(),
					credentialReadTimeoutMs,
				);
				return rows?.find((row) => row.credentialId === credentialId) ?? null;
			} catch {
				return null;
			}
		},
		rename: async (runtime, credentialId, name) => {
			try {
				await apiFor(runtime).renameCredential(credentialId, name);
				return true;
			} catch {
				return false;
			}
		},
	};
}

/**
 * The label of a `giano_inviteMember` request: `[{ label }]`, a valid display name (see
 * displayNameOf). Display only. Null when the params are anything else.
 */
function inviteLabelOf(params: unknown): string | null {
	if (!Array.isArray(params) || params.length !== 1) return null;
	const [first] = params as unknown[];
	if (typeof first !== "object" || first === null) return null;
	return displayNameOf((first as { label?: unknown }).label);
}

/**
 * The name an application gives for its user with a connect: `[{ passkeyUserName }]`. Undefined when
 * there is none or it is not a valid display name, because an invalid name never fails a connect.
 */
function passkeyUserNameOf(params: unknown): string | undefined {
	if (!Array.isArray(params)) return undefined;
	const [first] = params as unknown[];
	if (typeof first !== "object" || first === null) return undefined;
	const { passkeyUserName } = first as { passkeyUserName?: unknown };
	return displayNameOf(passkeyUserName) ?? undefined;
}

/** How an application guides a connect (openspec account-selection-on-connect). */
type ConnectHints = {
	loginHint: `0x${string}` | null;
	prompt: ConnectPrompt | null;
};

/**
 * The `loginHint` and `prompt` of a connect's params, `[{ loginHint, prompt }]`. An invalid value
 * counts as none and never fails the connect. With `prompt: "create"` the hint is dropped: a new
 * account can never be the one expected.
 */
function connectHintsOf(params: unknown): ConnectHints {
	const first = Array.isArray(params) ? (params as unknown[])[0] : undefined;
	if (typeof first !== "object" || first === null)
		return { loginHint: null, prompt: null };
	const given = first as { loginHint?: unknown; prompt?: unknown };
	const prompt = connectPromptOf(given.prompt);
	return {
		loginHint: prompt === "create" ? null : loginHintOf(given.loginHint),
		prompt,
	};
}

const sameAddress = (a: string, b: string): boolean =>
	a.toLowerCase() === b.toLowerCase();

/**
 * The transport-facing request handler, factored out of the host so the consent semantics are
 * testable without a live postMessage transport. Not part of the kit's public surface.
 */
export function createHostRequestHandler({
	runtimes,
	requests,
	grants,
	sendEvent,
	invites,
	newPasskeys,
	appPasskeyBrand,
	accounts,
	sessionRefused: isSessionRefused,
	pendingMembers = false,
	prepareThrottle = createPrepareThrottle(null),
}: {
	runtimes: WalletRuntimes;
	requests: RequestStore;
	grants: ConnectionGrants;
	/** Delivers a provider event to the dApp. */
	sendEvent?: (event: string, data: unknown) => void;
	/** wallet-api for `giano_inviteMember`; without it, the method is unsupported. */
	invites?: HostInvites;
	/** wallet-api for the 'created' screen; without it, a connect that creates a wallet shows none. */
	newPasskeys?: HostNewPasskeys;
	/** The brand put before an application's name for its user; without it, such names are ignored. */
	appPasskeyBrand?: string;
	/** wallet-api for account selection; without it, applications' `loginHint` and `prompt` are ignored. */
	accounts?: HostAccounts;
	/**
	 * Without account selection, checks the stored session before a connect offers to continue it.
	 * Without this either, any stored session is offered. Not used with `accounts`, which tells.
	 */
	sessionRefused?: HostSessionRefused;
	/** True to serve `giano_reviewPendingMembers`; without it, the method is unsupported. */
	pendingMembers?: boolean;
	/**
	 * Limits how often an origin prepares user operations. Kept in this handler's memory by
	 * default; the host passes one kept in the wallet origin's storage, shared by every popup.
	 */
	prepareThrottle?: PrepareThrottle;
}) {
	// The origin this popup serves. The transport pins one origin per session, so the last
	// request's origin is the origin every relayed event goes to.
	let sessionOrigin: string | null = null;

	/**
	 * One connect at a time, from its provider call to the end of its 'created' screen. Approving a
	 * consent frees the screen before the provider finishes, so a second connect could otherwise
	 * start meanwhile and clear or take the first one's new passkey (runtimes.takeRegistration).
	 */
	let connectChain: Promise<void> = Promise.resolve();
	const acquireConnect = async (): Promise<() => void> => {
		const previous = connectChain;
		let release: () => void = () => {};
		connectChain = new Promise<void>((resolve) => {
			release = resolve;
		});
		await previous;
		return release;
	};

	/**
	 * True while a connect reads who is signed in, before its screen. The screen is already the
	 * connect's: another request is refused, as it is once the connect screen shows, and cannot take
	 * the screen and make the connect fail.
	 */
	let openingConnect = false;
	const refuseWhileConnectOpens = () => {
		if (!openingConnect) return;
		throw new TransportRpcError(
			RPC_ERRORS.INTERNAL,
			"another request is already pending",
		);
	};

	/** Resolves once the request on screen ends. Another one can take the screen first: check again. */
	const screenEnds = (): Promise<void> =>
		new Promise((resolve) => {
			// Called at once with the request on screen, then at each change.
			const unsubscribe = requests.subscribe((pending) => {
				if (pending) return;
				unsubscribe();
				resolve();
			});
		});

	/**
	 * The 'created' screen, shown after a connect that created a wallet and before the application
	 * hears back (the popup closes once it does). Naming is optional and never fails the connect. The
	 * step offers no way into the management view: the application's request is still waiting, and
	 * adding a device there can outlast the request's timeout, so a backup passkey is added later,
	 * from Manage.
	 */
	const showNewPasskey = async (
		runtime: WalletRuntime,
		dappOrigin: string,
		method: string,
		registered: NewPasskeyRegistration,
	): Promise<void> => {
		if (!newPasskeys) return;
		const notice: PasskeyCreatedNotice = {
			walletAddress: registered.walletAddress,
			credentialId: registered.credentialId,
			credential: await newPasskeys.credential(
				runtime,
				registered.credentialId,
			),
			rename: (name) =>
				newPasskeys.rename(runtime, registered.credentialId, name),
		};
		const screen = {
			method,
			dappOrigin,
			chainId: runtime.chainId,
			chainName: runtime.chainName,
			runtime,
		};
		await requests
			.requestConsent({ kind: "created", params: notice, ...screen })
			.catch(() => undefined);
	};

	/**
	 * The 'account-mismatch' screen: the account just signed in with is not the one the application
	 * expects. Resolves with the user's answer: "primary" tries another passkey, "alternative"
	 * connects this account anyway. Rejects (4001) when they cancel. The connect no longer holds the
	 * screen, and the user has already signed in, so this waits for another request's screen to end
	 * instead of failing the connect.
	 */
	const askAboutAccount = async (
		runtime: WalletRuntime,
		accounts: HostAccounts,
		dappOrigin: string,
		method: string,
		{ expected, address }: { expected: `0x${string}`; address: `0x${string}` },
	): Promise<ConsentDecision> => {
		const current = await accounts.current(runtime);
		const notice: AccountMismatchNotice = {
			expected,
			account:
				current &&
				current !== "signed-out" &&
				sameAddress(current.address, address)
					? current
					: { address, credential: null },
		};
		// No await between the last check and taking the screen.
		while (requests.current) await screenEnds();
		return requests.requestConsent({
			kind: "account-mismatch",
			method,
			params: notice,
			dappOrigin,
			chainId: runtime.chainId,
			chainName: runtime.chainName,
			runtime,
		});
	};

	// WK-34: accountsChanged carries the address, so it reaches the dApp only while the origin
	// holds a grant. The check runs when the event fires, not when the relay is wired: the
	// management view can sign in (and emit the address) for an origin that never connected.
	// A first connect emits before its grant is recorded, so that event is dropped too; the
	// dApp learns the accounts from the eth_requestAccounts result. So is the event of a connect
	// whose account is still to be compared with the expected one: the user may yet refuse it.
	let checkingAccount = false;
	const relay = (event: string, data: unknown) => {
		if (
			event === "accountsChanged" &&
			(checkingAccount ||
				!(sessionOrigin !== null && grants.has(sessionOrigin)))
		) {
			return;
		}
		sendEvent?.(event, data);
	};

	// Event relay is wired per runtime, once, when a session first touches that chain.
	const wiredChains = new Set<number>();
	const runtimeForSession = (chainId: number): WalletRuntime => {
		const runtime = runtimes.runtimeFor(chainId);
		if (!wiredChains.has(chainId)) {
			wiredChains.add(chainId);
			for (const event of RELAYED_EVENTS) {
				runtime.provider.on(event, (data: unknown) => relay(event, data));
			}
		}
		return runtime;
	};

	// WK-34: refuses an account method from an origin with no grant. The 4100 carries a marker
	// that sets it apart from the others (a refused self-call, an ended session): only this one
	// makes the connector drop its cached connection.
	const requireGrant = (dappOrigin: string) => {
		if (grants.has(dappOrigin)) return;
		throw new TransportRpcError(
			RPC_ERRORS.UNAUTHORIZED,
			"This application is not connected to the wallet; request eth_requestAccounts first",
			{ reason: NOT_CONNECTED_REASON },
		);
	};

	return async (
		method: string,
		params: unknown,
		context: RequestContext,
	): Promise<unknown> => {
		sessionOrigin = context.dappOrigin;

		// MC-14/WK-11: chain switching is refused explicitly with EIP-1193 4200 — never silently
		// ignored, never answered by the read path, never appearing to succeed. A dApp that
		// wants another chain constructs a provider for it (D1).
		if (
			method === "wallet_switchEthereumChain" ||
			method === "wallet_addEthereumChain"
		) {
			throw new TransportRpcError(
				RPC_ERRORS.UNSUPPORTED_METHOD,
				"Giano binds one chain per session; connect a provider constructed for the target chain",
			);
		}

		if (INTERNAL_METHODS.has(method)) {
			throw new TransportRpcError(
				RPC_ERRORS.UNSUPPORTED_METHOD,
				`${method} is not available to applications`,
			);
		}

		// WK-34: the account is visible and usable only to an origin the user connected. These
		// checks run BEFORE the runtime is touched: a silent restore emits accountsChanged, and the
		// event relay would hand the address to the very origin being refused.
		if (method === "eth_accounts" && !grants.has(context.dappOrigin)) {
			return [];
		}
		if (ACCOUNT_METHODS.has(method)) requireGrant(context.dappOrigin);
		// A malformed transaction or signed call is refused before consent: no screen can explain a
		// `to` that is not an address or `data` that is not hex, and offering one would make it look
		// like an outage or an unknown contract rather than a broken request.
		const invalid = invalidParamsReason(method, params);
		if (invalid) {
			throw new TransportRpcError(RPC_ERRORS.INVALID_PARAMS, invalid);
		}
		if (method === "wallet_revokePermissions") {
			try {
				grants.revoke(context.dappOrigin);
			} catch {
				// Never report a revoke the storage did not keep (WK-34).
				throw new TransportRpcError(
					RPC_ERRORS.INTERNAL,
					"The wallet could not save the revocation; try again",
				);
			}
		}

		const runtime = runtimeForSession(context.chainId);

		// openspec app-sign-out: the connected application gets the value that ends this session, to use
		// on its own sign-out. It can do nothing else, so the user is not asked. Null when signed out.
		if (method === "giano_getSignOutHandle") {
			requireGrant(context.dappOrigin);
			try {
				return await runtime.injection.getSignOutHandle();
			} catch (error) {
				// Not null: the application would take it for a wallet that has none, and never ask again.
				throw toRpcError(error, runtime.injection.isWalletApiUrl);
			}
		}

		// WM-54/WM-55: opening the management view, or only its pending members (openspec
		// pending-members-screen). Neither accepts parameters (WM-39: nothing pre-filled, nothing
		// preselected) and both return nothing (WM-40: no owner set, no names, no invites, no outcome
		// go back to the dApp). Neither needs a grant or a session: the view signs the user in.
		if (
			method === "giano_openWalletManagement" ||
			method === "giano_reviewPendingMembers"
		) {
			const reviewing = method === "giano_reviewPendingMembers";
			if (reviewing && !pendingMembers) {
				throw new TransportRpcError(
					RPC_ERRORS.UNSUPPORTED_METHOD,
					"this wallet has no screen for pending members; use giano_openWalletManagement",
				);
			}
			const params_ = params as unknown[] | undefined;
			if (
				params_ !== undefined &&
				params_ !== null &&
				!(Array.isArray(params_) && params_.length === 0)
			) {
				throw new TransportRpcError(
					RPC_ERRORS.UNSUPPORTED_METHOD,
					"the management interface accepts no parameters from the application",
				);
			}
			refuseWhileConnectOpens();
			await requests.requestConsent({
				kind: reviewing ? "pending-members" : "manage",
				method,
				params: undefined,
				dappOrigin: context.dappOrigin,
				chainId: runtime.chainId,
				chainName: runtime.chainName,
				runtime,
			});
			return null;
		}

		// openspec member-invites: the signed-in admin invites a member from the application. A
		// request of its own, not the management interface (which still takes nothing and returns
		// nothing, WM-39/WM-40): the application gives a display-only label and gets back the link
		// to deliver — never owners, names or whether the invite is later approved.
		if (method === "giano_inviteMember") {
			requireGrant(context.dappOrigin);
			const label = inviteLabelOf(params);
			if (label === null) {
				throw new TransportRpcError(
					RPC_ERRORS.INVALID_PARAMS,
					"giano_inviteMember takes [{ label }]: 1 to 120 characters with no control or formatting characters",
				);
			}
			if (!invites) {
				throw new TransportRpcError(
					RPC_ERRORS.UNSUPPORTED_METHOD,
					"this wallet does not support member invites",
					{ reason: INVITES_NOT_ENABLED_REASON },
				);
			}
			if (!runtime.injection.getSessionToken()) {
				throw new TransportRpcError(
					RPC_ERRORS.UNAUTHORIZED,
					"Sign in to the wallet before inviting a member",
				);
			}
			let policy: { enabled: boolean } | null;
			try {
				policy = await invites.policy(runtime);
			} catch (error) {
				throw toRpcError(error, runtime.injection.isWalletApiUrl);
			}
			// Refused before any screen: a tenant without invites never asks the admin anything.
			if (!policy?.enabled) {
				throw new TransportRpcError(
					RPC_ERRORS.UNSUPPORTED_METHOD,
					"member invites are not enabled for this wallet",
					{ reason: INVITES_NOT_ENABLED_REASON },
				);
			}
			// No link can be given from an opaque origin: refused before the admin is asked, and before
			// an invite opens whose token would be lost.
			const origin = invites.walletOrigin();
			if (!origin || origin === "null") {
				throw new TransportRpcError(
					RPC_ERRORS.UNSUPPORTED_METHOD,
					"member invites need the wallet's own origin",
					{ reason: INVITES_NOT_ENABLED_REASON },
				);
			}
			refuseWhileConnectOpens();
			await requests.requestConsent({
				kind: "invite",
				method,
				params: { label },
				dappOrigin: context.dappOrigin,
				chainId: runtime.chainId,
				chainName: runtime.chainName,
				runtime,
			});
			requireGrant(context.dappOrigin);
			try {
				const opened = await invites.open(runtime, label);
				return {
					inviteUrl: inviteUrl(origin, opened.inviteToken),
					expiresAt: opened.expiresAt,
				};
			} catch (error) {
				if ((error as { code?: string }).code === INVITES_NOT_ENABLED_REASON) {
					throw new TransportRpcError(
						RPC_ERRORS.UNSUPPORTED_METHOD,
						"member invites are not enabled for this wallet",
						{ reason: INVITES_NOT_ENABLED_REASON },
					);
				}
				throw toRpcError(error, runtime.injection.isWalletApiUrl);
			}
		}

		const needsConsent =
			method === "eth_requestAccounts" || CONSENT_METHODS.has(method);
		// WK-12: a signing/tx request from a connected origin can land on a freshly (re)opened
		// popup whose in-memory account was lost when the previous popup closed. Silently
		// rebuild it from the persisted session before asking for consent — no extra passkey
		// prompt; the single ceremony still happens when the operation is actually signed. If
		// it can't be restored, the request fails with a disconnect error (from the self-call
		// check below for an operation, from the provider otherwise) and the dApp must
		// reconnect via eth_requestAccounts.
		if (ACCOUNT_METHODS.has(method) && !runtime.provider.getSmartAccount()) {
			await runtime.provider
				.request({ method: "giano_restoreAccount" } as never)
				.catch(() => undefined);
		}
		// Another popup can revoke the origin while the restore runs. Checked again here, so the
		// user is never asked to approve a request from an origin that is no longer connected.
		// For a method with no consent, nothing awaits between this check and the provider call.
		if (ACCOUNT_METHODS.has(method)) requireGrant(context.dappOrigin);
		// A dApp must never get the account to call one of its own functions: that is how owners
		// are added or removed and how the account is upgraded. Refused before consent, so the
		// user is never shown an Approve button for one, and checked again after consent, because
		// the account can change while the user decides.
		// A batch is checked first (EIP-5792: version, chain, sender, size, contract creation, id,
		// required capabilities), so a malformed one gets its own error code, and the user is never
		// shown an approve control for a request the provider would refuse.
		const batch =
			method === "wallet_sendCalls" ? checkBatch(runtime, params) : undefined;
		const checked = assertNoSelfCall(runtime, method, params);
		if (checked) pinSender(method, params, checked);
		// Preparing needs no consent, and each call makes the sponsorship service sign an
		// authorisation and hold a reservation for the account. A connected origin gets a bounded
		// number of them, so it cannot use up the account's reservations, or the tenant's balance,
		// by asking in a loop. Counted only for a request that passed the checks above.
		if (method === "eth_prepareUserOperation" && checked) {
			const retryAfterMs = prepareThrottle.take(context.dappOrigin, checked);
			if (retryAfterMs !== null) {
				throw new TransportRpcError(
					LIMIT_EXCEEDED,
					`eth_prepareUserOperation: this application prepared ${PREPARE_LIMIT} user operations in the last ${PREPARE_WINDOW_MS / 60_000} minutes; try again in ${Math.ceil(retryAfterMs / 1000)} seconds`,
					{ reason: PREPARE_LIMIT_REASON, retryAfterMs },
				);
			}
		}
		// What a consent shows: one call for eth_sendTransaction, every call of a batch, and the
		// calls a user operation to sign makes, decoded from its callData. The signature goes back
		// to the application, which can submit it, so the user must see those calls, not raw JSON.
		const calls: readonly RequestCall[] | undefined =
			batch ??
			(method === "eth_sendTransaction"
				? transactionCalls(params)
				: method === "eth_signUserOperation"
					? signedOperationCalls(params)
					: undefined);
		// Typed data no screen can show is refused before consent: the wallet's screen refuses to
		// sign it anyway, and a wallet with its own screen must never be handed one to improvise on.
		if (method === "eth_signTypedData_v4") assertTypedDataShowable(params);
		// What the operation can cost and who pays, shown beside its calls. Whoever bundles a signed
		// operation is paid its fee, so one the account pays for is refused here, before consent,
		// when its fee is far above the chain's, and when the chain cannot be read to tell.
		let operation: RequestOperation | undefined;
		if (method === "eth_signUserOperation") {
			operation = await signedOperationCost(runtime, params);
			// The chain was read meanwhile: the origin can have been revoked.
			requireGrant(context.dappOrigin);
		}
		// How a connect signs in, decided before the screen so it can label its buttons.
		const hints = connectHintsOf(accounts ? params : undefined);
		let connect: ConnectOffer | undefined;
		let sessionRefused = false;
		if (needsConsent) refuseWhileConnectOpens();
		if (method === "eth_requestAccounts") {
			let signedIn = !!runtime.injection.getSessionToken();
			let account: SignedInAccount | null = null;
			if (signedIn && (accounts || isSessionRefused)) {
				openingConnect = true;
				let current: Awaited<ReturnType<HostAccounts["current"]>> = null;
				try {
					if (accounts) current = await accounts.current(runtime);
					else if (await isSessionRefused?.(runtime)) current = "signed-out";
				} finally {
					openingConnect = false;
				}
				// A session wallet-api refuses is no session: the screen must not offer to continue it. An
				// application's signOut() leaves one here every time.
				if (current === "signed-out") {
					signedIn = false;
					sessionRefused = true;
				} else account = current;
			}
			const offer = connectOfferFor(signedIn);
			connect = withNewPasskeyName(
				accounts ? withSelection(offer, account, hints) : offer,
				appPasskeyBrand,
				params,
			);
		}
		let decision: ConsentDecision = "primary";
		if (needsConsent) {
			decision = await requests.requestConsent({
				kind:
					method === "eth_requestAccounts"
						? "connect"
						: TRANSACTION_METHODS.has(method)
							? "transaction"
							: "sign",
				method,
				params,
				...(calls ? { calls } : {}),
				...(operation ? { operation } : {}),
				dappOrigin: context.dappOrigin,
				// The chain is material to the decision the user is making, so every consent
				// screen names it (MC-80) — by name, not by number (MC-81).
				chainId: runtime.chainId,
				chainName: runtime.chainName,
				runtime,
				...(connect ? { connect } : {}),
			});
		}
		// Acquired before the grant is checked again below, so no await separates that check from
		// the provider call.
		const releaseConnect =
			method === "eth_requestAccounts" ? await acquireConnect() : null;
		try {
			let forwarded = params;
			if (needsConsent) {
				// The origin can be revoked while the user decides. Checked again with no await before
				// the provider call. A revoke that arrives while the provider itself awaits (during the
				// passkey ceremony) is not seen: the request has already started.
				if (ACCOUNT_METHODS.has(method)) requireGrant(context.dappOrigin);
				const account = assertNoSelfCall(runtime, method, params);
				if (account) forwarded = pinSender(method, params, account);
				// The provider gets the calls the user was shown, bound to the account they were
				// checked against before consent: the one the user reviewed them for and the
				// sponsorship pre-flight asked about. Checked again here, so an account change while
				// the user decided is refused (4100) even when the application gave no `from`, and the
				// provider refuses it too if the account changes after this check.
				// Capabilities are not passed on: the optional ones are ignored.
				if (batch && checked) {
					forwarded = pinBatch(batch, runtime.chainId, checked);
					checkBatch(runtime, forwarded);
				}
			}
			/**
			 * One sign-in of a connect. The user's choice travels with this connect alone, as its params:
			 * no other request on the injection (another chain's connect, a silent restore) can read or
			 * change it meanwhile. The application's own params for eth_requestAccounts are replaced, never
			 * passed on, so an application cannot choose for the user.
			 */
			const signIn = (connectChoice: ConnectChoice | null) => {
				// Only a registration made by this sign-in counts as the connect's new passkey.
				runtimes.takeRegistration?.();
				const request = {
					method: "eth_requestAccounts" as const,
					params: [{ connectChoice }],
				};
				// The name is outside the params, which an application could write in a wallet without this
				// host. Only for the action that creates a wallet, whose name the user saw.
				const passkeyName =
					connectChoice === "new" ? connect?.newPasskeyName : undefined;
				return passkeyName !== undefined
					? runtime.provider.request(request, { passkeyName })
					: runtime.provider.request(request);
			};
			let result: unknown;
			try {
				if (connect) {
					// Held from the sign-in to the user's answer about its account (see relay).
					checkingAccount = hints.loginHint !== null;
					const choice = connectChoiceFor(connect, decision);
					// The provider can still hold the refused session's account, which it would give for
					// "existing" with no passkey prompt. The user chose to sign in, so it is replaced.
					result = await signIn(
						sessionRefused && choice === "existing" ? "other-passkey" : choice,
					);
				} else {
					result = await runtime.provider.request({
						method,
						params: forwarded,
					} as never);
				}
				if (connect && accounts && hints.loginHint) {
					// The user was already told, and chose to continue with the signed-in account.
					const accepted =
						decision === "primary" && connect.selection?.differentAccount
							? connect.selection.account?.address
							: undefined;
					for (;;) {
						const [address] = result as `0x${string}`[];
						if (
							!address ||
							sameAddress(address, hints.loginHint) ||
							(accepted && sameAddress(address, accepted))
						)
							break;
						// The browser lists every passkey of this site, so the user can pick another account's.
						// They hear it here, before the application does, and decide.
						const answer = await askAboutAccount(
							runtime,
							accounts,
							context.dappOrigin,
							method,
							{ expected: hints.loginHint, address },
						);
						if (answer === "alternative") break;
						result = await signIn("other-passkey");
					}
				}
			} catch (error) {
				const rpcError = toRpcError(error, runtime.injection.isWalletApiUrl);
				// The user approved and signed in, and the wallet still cannot connect: the passkey is not
				// an owner on this chain. The popup closes as soon as the application hears back, so the
				// user is told why first, on the wallet's own screen, and the application then gets the
				// typed refusal to record.
				if (
					method === "eth_requestAccounts" &&
					(rpcError.data as { reason?: unknown } | undefined)?.reason ===
						NOT_AN_OWNER_REASON
				) {
					const notice: RefusalNotice = {
						reason: NOT_AN_OWNER_REASON,
						message: rpcError.message,
					};
					// If the user closes the window instead of pressing Close, or leaves it open until the
					// request times out, the application still gets this refusal, not a transport error.
					context.announceError?.({
						code: rpcError.code,
						message: rpcError.message,
						data: rpcError.data,
					});
					await requests
						.requestConsent({
							kind: "refusal",
							method,
							params: notice,
							dappOrigin: context.dappOrigin,
							chainId: runtime.chainId,
							chainName: runtime.chainName,
							runtime,
						})
						.catch(() => undefined);
				}
				throw rpcError;
			}
			// The grant is recorded only once the user approved AND the account was established: a
			// cancelled passkey ceremony after the approval connects nothing.
			if (
				method === "eth_requestAccounts" &&
				Array.isArray(result) &&
				result.length > 0
			) {
				try {
					grants.grant(context.dappOrigin);
				} catch {
					// Never report a connection the storage did not keep (WK-34).
					throw new TransportRpcError(
						RPC_ERRORS.INTERNAL,
						"The wallet could not save the connection; try again",
					);
				}
				const registered = runtimes.takeRegistration?.() ?? null;
				if (registered && newPasskeys) {
					await showNewPasskey(runtime, context.dappOrigin, method, registered);
				}
			}
			return result;
		} finally {
			if (releaseConnect) checkingAccount = false;
			releaseConnect?.();
		}
	};
}

/**
 * Refuses an operation request that would make the account call itself, or that cannot be
 * checked. A value-only transfer to self carries no calldata and stays allowed. The management
 * view builds its self-calls and calls the provider directly, so it does not pass through here.
 *
 * Returns the address of the account it checked against, for an operation method.
 *
 * Synchronous on purpose: the caller runs the provider request right after it, with no await
 * in between, so the request starts against the account that was checked.
 */
function assertNoSelfCall(
	runtime: WalletRuntime,
	method: string,
	params: unknown,
): string | undefined {
	if (!OPERATION_METHODS.has(method)) return undefined;
	const account = runtime.provider.getSmartAccount();
	// Without an account there is nothing to check against, so the request is refused here.
	// The provider would refuse it too; this is the error toRpcError gives for that case.
	if (!account) {
		throw new TransportRpcError(
			RPC_ERRORS.DISCONNECTED,
			"Wallet session expired — reconnect",
		);
	}
	const selfCall = checkSelfCall(method, params, account.address);
	if (selfCall === "self-call") {
		throw new TransportRpcError(
			RPC_ERRORS.UNAUTHORIZED,
			"an application cannot make the wallet call itself; use giano_openWalletManagement to let the user manage the wallet",
		);
	}
	if (selfCall === "unreadable") {
		throw new TransportRpcError(
			RPC_ERRORS.UNAUTHORIZED,
			"the request cannot be checked: params must be an array, the transaction or user operation must be an object, `to` and `data` must be hex strings, and a user operation's callData must be an execute or executeBatch call",
		);
	}
	return account.address;
}

/**
 * Checks a wallet_sendCalls request against the session's chain and the connected account, and
 * returns its calls. A refusal carries the EIP-5792 code (5710 wrong chain, 5740 more calls than
 * the limit, 5700 required capability, 4100 wrong sender, -32602 anything malformed, an empty
 * batch included).
 */
function checkBatch(runtime: WalletRuntime, params: unknown): RequestCall[] {
	const account = runtime.provider.getSmartAccount();
	// The same answer as assertNoSelfCall gives: without an account, `from` cannot be checked.
	if (!account) {
		throw new TransportRpcError(
			RPC_ERRORS.DISCONNECTED,
			"Wallet session expired — reconnect",
		);
	}
	try {
		return checkSendCallsRequest(params, {
			chainId: runtime.chainId,
			account: account.address,
		});
	} catch (error) {
		if (error instanceof SendCallsRequestError) {
			throw new TransportRpcError(error.code, error.message);
		}
		throw error;
	}
}

/**
 * The wallet_sendCalls request the provider gets after approval: the calls the consent screen
 * showed and the pre-flight asked about, and nothing else of the application's request. `from`
 * is the account the calls were checked against, so the provider refuses the batch if it holds
 * another account by the time it submits.
 */
function pinBatch(
	calls: readonly RequestCall[],
	chainId: number,
	account: string,
): unknown {
	return [
		{
			version: SEND_CALLS_VERSION,
			chainId: `0x${chainId.toString(16)}`,
			from: account,
			atomicRequired: true,
			calls,
		},
	];
}

/**
 * The one call of an eth_sendTransaction request, normalised for the consent screen.
 * assertNoSelfCall has already required an array whose first entry is an object, with `to` and
 * `data` absent or strings. A `value` that is not a number, or is negative, is refused (-32602)
 * before consent: the provider cannot submit such a request, so the user is never asked to
 * approve a review of it.
 */
function transactionCalls(params: unknown): RequestCall[] {
	const [transaction] = params as [Record<string, unknown>];
	const { to, value, data } = transaction;
	let amount = 0n;
	if (value !== undefined) {
		try {
			amount = BigInt(value as string | number | bigint);
		} catch {
			throw new TransportRpcError(
				-32602,
				"eth_sendTransaction: `value` is not a number",
			);
		}
		// BigInt(-1) and BigInt("-1") do not throw, and `0x-1` is not a quantity the provider can
		// encode, so a negative amount is refused here too.
		if (amount < 0n) {
			throw new TransportRpcError(
				-32602,
				"eth_sendTransaction: `value` is negative",
			);
		}
	}
	return [
		{
			...(typeof to === "string" && to !== ""
				? { to: to as `0x${string}` }
				: {}),
			value: `0x${amount.toString(16)}`,
			data:
				typeof data === "string" && data !== ""
					? (data as `0x${string}`)
					: "0x",
		},
	];
}

/**
 * The calls of a user operation to sign, for its consent screen. Refused (-32602) before consent
 * when it makes more calls than a wallet_sendCalls batch may: the screen describes and shows
 * every call, so an unbounded batch would cost a metadata read and a card per call before the
 * user could even reject it.
 */
function signedOperationCalls(params: unknown): RequestCall[] {
	const calls = userOperationCalls(params);
	if (calls.length > MAX_BATCH_CALLS) {
		throw new TransportRpcError(
			RPC_ERRORS.INVALID_PARAMS,
			`eth_signUserOperation: a user operation takes at most ${MAX_BATCH_CALLS} calls, got ${calls.length}`,
		);
	}
	return calls;
}

/**
 * Refuses (-32602) an eth_signTypedData_v4 request whose typed data cannot be shown as what the
 * signature covers: unparseable JSON, no declared primary type, or a value its declared type
 * cannot encode as shown. Typed data sent as an object, BigInts included, is as valid as a string.
 */
function assertTypedDataShowable(params: unknown): void {
	try {
		if (!Array.isArray(params)) throw new Error("params must be an array");
		describeTypedData(params[1]);
	} catch {
		throw new TransportRpcError(
			RPC_ERRORS.INVALID_PARAMS,
			"eth_signTypedData_v4: the typed data is malformed and cannot be shown, so it cannot be signed",
		);
	}
}

/**
 * The fee a user operation to sign can cost and who pays it, for its consent screen. Refused
 * before consent: -32602 when a gas or fee field is malformed, or when the account pays and the
 * fee is far above the chain's (see wallet-core's checkUserOperationBounds); -32603 when the
 * account pays and the chain could not be read to check, because an unchecked fee is never offered
 * for signature. The provider checks again when it signs.
 */
async function signedOperationCost(
	runtime: WalletRuntime,
	params: unknown,
): Promise<RequestOperation> {
	try {
		// assertNoSelfCall has already required an array whose first entry is an object.
		const cost = userOperationCost((params as unknown[])[0]);
		if (needsUserOperationBounds(cost)) {
			let chain: { maxFeePerGas: bigint; blockGasLimit: bigint };
			try {
				const [maxFeePerGas, block] = await Promise.all([
					networkFee(runtime),
					runtime.publicClient.getBlock(),
				]);
				chain = { maxFeePerGas, blockGasLimit: block.gasLimit };
				if (
					typeof chain.maxFeePerGas !== "bigint" ||
					typeof chain.blockGasLimit !== "bigint"
				)
					throw new Error("the chain gave no fee or block gas limit");
			} catch (error) {
				throw userOperationBoundsUnavailable(error);
			}
			checkUserOperationBounds(cost, chain);
		}
		return {
			maxCostWei: cost.maxCostWei,
			payer: cost.payer,
			...(cost.paymaster ? { paymaster: cost.paymaster } : {}),
			...(cost.factory ? { factory: cost.factory } : {}),
		};
	} catch (error) {
		throw toRpcError(error, runtime.injection.isWalletApiUrl);
	}
}

/** The chain's current `maxFeePerGas`, as the runtime prices the operations it prepares. */
async function networkFee(runtime: WalletRuntime): Promise<bigint> {
	try {
		return (await runtime.publicClient.estimateFeesPerGas()).maxFeePerGas;
	} catch {
		// A chain without EIP-1559 fees: the legacy gas price.
		return runtime.publicClient.getGasPrice();
	}
}

/**
 * Binds a user operation to be signed to the account it was checked against. The provider
 * awaits before it signs, and it signs with whatever account it holds by then. It also refuses
 * a `sender` that is not that account. So with `sender` set to the checked account, a change of
 * account inside the provider makes it refuse the request instead of signing an unchecked one.
 *
 * A `sender` that is not the checked account is refused here, before consent. A missing one is
 * filled in. Other methods are returned unchanged: eth_sendSignedUserOperation already requires
 * `sender`, and the others build the operation from the account itself.
 */
function pinSender(method: string, params: unknown, account: string): unknown {
	if (method !== "eth_signUserOperation") return params;
	// assertNoSelfCall has already required an array whose first entry is an object.
	const [operation, ...rest] = params as [
		Record<string, unknown>,
		...unknown[],
	];
	const { sender } = operation;
	if (
		sender !== undefined &&
		(typeof sender !== "string" ||
			sender.toLowerCase() !== account.toLowerCase())
	) {
		throw new TransportRpcError(
			RPC_ERRORS.UNAUTHORIZED,
			"the user operation's sender is not the connected account",
		);
	}
	return [{ ...operation, sender: account }, ...rest];
}

/**
 * Wires the popup transport to the Giano provider with a consent gate (WK-08):
 * - eth_requestAccounts → a 'connect' request; approval records the origin's connection grant, after
 *   an 'account-mismatch' request when the account is not the application's `loginHint`
 * - eth_sendTransaction → a 'transaction' request, carrying its one call
 * - wallet_sendCalls → checked (EIP-5792), then a 'transaction' request carrying every call
 * - personal_sign / eth_sign / eth_signTypedData_v4 → a 'sign' request
 * - giano_openWalletManagement → a 'manage' request (resolves when the view closes)
 * - giano_reviewPendingMembers → a 'pending-members' request, when the wallet has that screen
 * - giano_inviteMember → an 'invite' request; approval opens a member invite and returns its link
 * - eth_prepareUserOperation → no consent, at most PREPARE_LIMIT per origin and account in five
 *   minutes, then -32005
 * - account methods from an origin with no grant → 4100; eth_accounts → [] (WK-34)
 * - giano_restoreAccount → refused; the host alone calls it (WK-34)
 * - accountsChanged → relayed only to an origin with a grant (WK-34)
 * - everything else (read paths) forwards straight to the provider
 * All signing and credential work happens HERE, on the wallet origin — the dApp only
 * ever sees postMessage RPC. The host is headless: it never renders consent, it awaits
 * the decision the UI raises through approve()/reject() (D7, WK-09).
 *
 * The chain is negotiated once per transport session, in the handshake (S1): every request
 * on the session is served by that chain's runtime, resolved lazily on first use (MC-44),
 * and there is no path by which a request reaches a different chain's runtime.
 */
export function createWalletHost({
	runtimes,
	config,
	walletVersion,
	nameNewPasskeys = false,
	appPasskeyNames = false,
	accountSelection = false,
	pendingMembers = false,
}: CreateWalletHostOptions): WalletHost {
	const requests = createRequestStore();

	let transport: TransportHost;
	const onRequest = createHostRequestHandler({
		runtimes,
		requests,
		grants: createConnectionGrants(),
		sendEvent: (event, data) => transport.sendEvent(event, data),
		invites: createHostInvites(config.walletApiUrl),
		...(nameNewPasskeys
			? { newPasskeys: createHostNewPasskeys(config.walletApiUrl) }
			: {}),
		...(appPasskeyNames ? { appPasskeyBrand: config.branding.name } : {}),
		...(accountSelection
			? { accounts: createHostAccounts(config.walletApiUrl) }
			: { sessionRefused: createHostSessionRefused(config.walletApiUrl) }),
		pendingMembers,
		// In the wallet origin's storage, beside the grants: reopening the popup does not reset it.
		prepareThrottle: createPrepareThrottle(),
	});

	transport = new TransportHost({
		walletVersion,
		allowedOrigins: config.allowedDappOrigins,
		// The closed list the handshake negotiates against (MC-03): a dApp naming a chain
		// outside it is refused before any request — or passkey ceremony (MC-85) — happens.
		servedChainIds: [...runtimes.servedChainIds],
		onRequest,
	});

	return {
		start: () => transport.start(),
		stop: () => transport.stop(),
		requests,
		get dappOrigin() {
			return transport.dappOrigin;
		},
	};
}

/**
 * What a connect offers (see {@link ConnectOffer}): continue a session, sign in with a passkey this
 * device is known to hold, or the default for a device that has never signed in here.
 */
function connectOfferFor(signedIn: boolean): ConnectOffer {
	if (signedIn) {
		return { primary: "session", alternative: "other-passkey" };
	}
	if (hasPasskeyOnDevice()) {
		return { primary: "held-passkey", alternative: "new-wallet" };
	}
	return { primary: "default", alternative: "held-passkey" };
}

/**
 * The offer with what guides the user to the right account: who is signed in, and which action comes
 * first. An application's hints change the order, the emphasis and the messages, never the actions.
 */
function withSelection(
	offer: ConnectOffer,
	account: SignedInAccount | null,
	{ loginHint, prompt }: ConnectHints,
): ConnectOffer {
	const differentAccount =
		account !== null &&
		loginHint !== null &&
		!sameAddress(account.address, loginHint);
	return {
		...offer,
		selection: {
			account,
			differentAccount,
			prompt,
			lead: leadingAction(offer, prompt, differentAccount),
		},
	};
}

function leadingAction(
	offer: ConnectOffer,
	prompt: ConnectPrompt | null,
	differentAccount: boolean,
): ConsentDecision | null {
	if (offer.primary !== "session") {
		// Signing in leads, because a returning user on a new device should not be pushed into a second
		// account, unless the application knows that the user is new.
		const [signIn, create] = (
			offer.primary === "held-passkey"
				? ["primary", "alternative"]
				: ["alternative", "primary"]
		) satisfies ConsentDecision[];
		return prompt === "create" ? create : signIn;
	}
	if (prompt === "create") return "new-account";
	// "Use another passkey": the account signed in is not the one expected.
	if (differentAccount) return "alternative";
	return prompt === "select_account" ? null : "primary";
}

/**
 * The offer with the full name of a new passkey, when the wallet accepts applications' names, the
 * application gave a valid one, and one of the offer's actions creates a wallet.
 */
function withNewPasskeyName(
	offer: ConnectOffer,
	brand: string | undefined,
	params: unknown,
): ConnectOffer {
	if (brand === undefined) return offer;
	const creates =
		connectChoiceFor(offer, "primary") === "new" ||
		connectChoiceFor(offer, "alternative") === "new" ||
		// With a session, account selection adds the action that creates an account.
		(offer.primary === "session" && offer.selection !== undefined);
	if (!creates) return offer;
	const newPasskeyName = passkeyName(brand, passkeyUserNameOf(params));
	return newPasskeyName === brand ? offer : { ...offer, newPasskeyName };
}

/** The injection's connect choice for the button the user pressed. */
function connectChoiceFor(
	offer: ConnectOffer,
	decision: ConsentDecision,
): ConnectChoice | null {
	if (decision === "new-account") return "new";
	// A session decides on its own when it is valid, before "existing" or no choice. A stored token
	// wallet-api no longer accepts falls back to the choice: then a device known to hold a passkey
	// signs in with it. With no choice the injection signs in too: a stored token is itself a sign
	// that this device held a passkey, so it never creates a wallet from "continue".
	if (offer.primary === "session") {
		if (decision === "alternative") return "other-passkey";
		return hasPasskeyOnDevice() ? "existing" : null;
	}
	if (offer.primary === "held-passkey") {
		return decision === "primary" ? "existing" : "new";
	}
	// A device that never signed in here: the primary action is labelled "Create a new account", so it
	// creates one. With no choice, the injection decides from what the device remembers and from
	// what wallet-api tells it about the stored user, which is not what the user pressed.
	return decision === "primary" ? "new" : "existing";
}
