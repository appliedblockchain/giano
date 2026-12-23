import {
	type ConnectChoice,
	checkSendCallsRequest,
	createWalletManagementApi,
	MAX_BATCH_CALLS,
	type RegistryCredential,
	SEND_CALLS_VERSION,
	SendCallsRequestError,
} from "@appliedblockchain/giano-wallet-core";
import {
	displayNameOf,
	invalidParamsReason,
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
	type ConnectOffer,
	type ConsentDecision,
	createRequestStore,
	type PasskeyCreatedNotice,
	type RefusalNotice,
	type RequestCall,
	type RequestStore,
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
};

type RequestContext = {
	dappOrigin: string;
	chainId: number;
	announceError?: (error: RpcError) => void;
};

/** The `data.reason` of the 4200 a wallet answers `giano_inviteMember` with when invites are off. */
export const INVITES_NOT_ENABLED_REASON: string = "invites-not-enabled";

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
			let timer: ReturnType<typeof setTimeout> | undefined;
			try {
				const rows = await Promise.race([
					apiFor(runtime).listCredentials(),
					new Promise<null>((resolve) => {
						timer = setTimeout(() => resolve(null), credentialReadTimeoutMs);
					}),
				]);
				return rows?.find((row) => row.credentialId === credentialId) ?? null;
			} catch {
				return null;
			} finally {
				clearTimeout(timer);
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

	// WK-34: accountsChanged carries the address, so it reaches the dApp only while the origin
	// holds a grant. The check runs when the event fires, not when the relay is wired: the
	// management view can sign in (and emit the address) for an origin that never connected.
	// A first connect emits before its grant is recorded, so that event is dropped too; the
	// dApp learns the accounts from the eth_requestAccounts result.
	const relay = (event: string, data: unknown) => {
		if (
			event === "accountsChanged" &&
			!(sessionOrigin !== null && grants.has(sessionOrigin))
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

		// WM-54/WM-55: the application's ONE management affordance — open the view. It
		// accepts no parameters (WM-39: nothing pre-filled, nothing preselected) and
		// returns nothing (WM-40: no owner set, no names, no outcome go back to the dApp).
		if (method === "giano_openWalletManagement") {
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
			await requests.requestConsent({
				kind: "manage",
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
		// How a connect signs in, decided before the screen so it can label its buttons.
		const connect =
			method === "eth_requestAccounts"
				? withNewPasskeyName(connectOfferFor(runtime), appPasskeyBrand, params)
				: undefined;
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
			// The user's choice travels with this connect alone, as its params: no other request on the
			// injection (another chain's connect, a silent restore) can read or change it meanwhile. The
			// application's own params for eth_requestAccounts are replaced, never passed on, so an
			// application cannot choose for the user.
			let newPasskeyName: string | undefined;
			if (method === "eth_requestAccounts") {
				const connectChoice = connect
					? connectChoiceFor(connect, decision)
					: null;
				forwarded = [{ connectChoice }];
				// Outside the params, which an application could write in a wallet without this host.
				// Only for the action that creates a wallet, whose name the user saw.
				if (connectChoice === "new") newPasskeyName = connect?.newPasskeyName;
				// Only a registration made by this connect counts as its new passkey.
				runtimes.takeRegistration?.();
			}
			let result: unknown;
			try {
				result = await (newPasskeyName !== undefined
					? runtime.provider.request(
							{ method: "eth_requestAccounts", params: forwarded },
							{ passkeyName: newPasskeyName },
						)
					: runtime.provider.request({ method, params: forwarded } as never));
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
 * - eth_requestAccounts → a 'connect' request; approval records the origin's connection grant
 * - eth_sendTransaction → a 'transaction' request, carrying its one call
 * - wallet_sendCalls → checked (EIP-5792), then a 'transaction' request carrying every call
 * - personal_sign / eth_sign / eth_signTypedData_v4 → a 'sign' request
 * - giano_openWalletManagement → a 'manage' request (resolves when the view closes)
 * - giano_inviteMember → an 'invite' request; approval opens a member invite and returns its link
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
function connectOfferFor(runtime: WalletRuntime): ConnectOffer {
	if (runtime.injection.getSessionToken()) {
		return { primary: "session", alternative: "other-passkey" };
	}
	if (hasPasskeyOnDevice()) {
		return { primary: "held-passkey", alternative: "new-wallet" };
	}
	return { primary: "default", alternative: "held-passkey" };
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
		connectChoiceFor(offer, "alternative") === "new";
	if (!creates) return offer;
	const newPasskeyName = passkeyName(brand, passkeyUserNameOf(params));
	return newPasskeyName === brand ? offer : { ...offer, newPasskeyName };
}

/** The injection's connect choice for the button the user pressed. */
function connectChoiceFor(
	offer: ConnectOffer,
	decision: ConsentDecision,
): ConnectChoice | null {
	// A session decides on its own when it is valid, before the choice is read. A stored token
	// wallet-api no longer accepts falls back to the choice: then a device known to hold a passkey
	// signs in with it, rather than with the stored user's credentials.
	if (offer.primary === "session") {
		if (decision === "alternative") return "other-passkey";
		return hasPasskeyOnDevice() ? "existing" : null;
	}
	if (offer.primary === "held-passkey") {
		return decision === "primary" ? "existing" : "new";
	}
	// A device that never signed in here: the primary action is labelled "Create a new account", so it
	// creates one. With no choice, the injection would sign in with the stored user's passkeys when
	// that user has some (a device whose mark was forgotten), not what the user pressed.
	return decision === "primary" ? "new" : "existing";
}
