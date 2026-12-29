import {
	type ConnectPrompt,
	invalidParamsReason,
	isNotConnectedError,
	PopupManager,
	RPC_ERRORS,
	TransportClient,
	TransportError,
	TransportRpcError,
	WALLET_METHOD_ALIASES,
	WALLET_POPUP_METHODS,
} from "@appliedblockchain/giano-wallet-transport";
import type { Chain, EIP1193Parameters, Transport } from "viem";
import { createPublicClient, http } from "viem";
import { SDK_VERSION } from "../version";
import { createConnectOptions } from "./connect-options";
import { getCallsStatus, getCapabilities } from "./eip5792";
import { toHexChainId } from "./encoding";
import { waitForUserOpReceipt } from "./receipt";
import { createSessionCache } from "./session-cache";
import { createWalletViews } from "./wallet-views";

export {
	GIANO_CAPABILITIES,
	type GianoCallsReceipt,
	type GianoCallsStatus,
} from "./eip5792";

export type CreateGianoWalletProviderParams = {
	/** URL of the wallet-web deployment (e.g. https://wallet.clientapp.com). */
	walletUrl: string;
	chain: Chain;
	/** Read-path transport (eth_call & co. are answered dApp-side, no popup). */
	transport?: Transport;
	/** Path prefix under the wallet origin that proxies to the wallet-api (nginx default). */
	walletApiPath?: string;
	/** Persistence for session resume; defaults to localStorage. */
	storage?: Pick<Storage, "getItem" | "setItem" | "removeItem">;
	/**
	 * Who the user is, in words they recognise, such as their email: a passkey the connect creates is
	 * named `<wallet brand> · <passkeyUserName>` in the user's password manager. The wallet shows the
	 * full name before the user creates the passkey, and Giano does not store it. A function is read
	 * at each connect, for an application that creates the provider before it knows the user; it must
	 * be synchronous.
	 *
	 * 1 to 120 characters after trimming, with no control, formatting or line separator characters.
	 * An invalid name is left out with a console warning, and the connect continues: the passkey is
	 * then named after the wallet's brand alone.
	 */
	passkeyUserName?: string | (() => string | undefined);
	/**
	 * The account the application expects, as OpenID Connect's `login_hint`: the wallet address it has
	 * for its user. The wallet tells the user when another account is signed in, or when they pick
	 * another account's passkey. A function is read at each connect, and must be synchronous.
	 *
	 * It guides the user and decides nothing: they can still connect another account, so check the
	 * returned address. A value that is not an address is left out with a console warning.
	 */
	loginHint?: string | (() => string | undefined);
	/**
	 * What the wallet starts with, as OpenID Connect's `prompt`: `create` for a user who signs up, so
	 * creating an account comes first even when someone else is signed in to the wallet, and
	 * `select_account` to let the user choose an account. With `create`, `loginHint` is ignored. A
	 * function is read at each connect, and must be synchronous. Any other value is left out with a
	 * console warning.
	 */
	prompt?: ConnectPrompt | (() => ConnectPrompt | undefined);
};

export type GianoWalletProvider = {
	request: <T = unknown>(
		args: EIP1193Parameters | { method: string; params?: unknown },
	) => Promise<T>;
	on: (
		event: string,
		listener: (payload: unknown) => void,
	) => GianoWalletProvider;
	removeListener: (
		event: string,
		listener: (payload: unknown) => void,
	) => GianoWalletProvider;
	/** True once a wallet session is cached (answers eth_accounts without a popup). */
	isConnected: () => boolean;
	/**
	 * Disconnects this application only: the user stays signed in to the wallet. For the
	 * application's own sign-out on a browser other people may use, see {@link signOut}.
	 */
	disconnect: () => void;
	/**
	 * Signs the user out of the wallet as well as this application (openspec app-sign-out), for the
	 * application's own sign-out. The next person to connect in this browser is asked to sign in.
	 * Opens no popup, so it also works without a user gesture, such as on an inactivity timeout, and
	 * the request survives a navigation started right after the call.
	 *
	 * - It ends the wallet session this application connected with, on this browser. The user's other
	 *   devices stay signed in.
	 * - Applications that share the wallet share that session, so it ends for all of them.
	 * - Providers for other chains keep their cached account: call {@link disconnect} on each.
	 *
	 * The application is always disconnected, at once. `ended` is true when the wallet session this
	 * application connected with is over, also if it had already ended. It is false when that could
	 * not be confirmed: the wallet service did not answer, the wallet does not support this, or the
	 * user may have signed in again in a wallet window that closed before the connector could check.
	 * The user may then still be signed in to the wallet. After a failed request, calling it again
	 * tries again. Never rejects.
	 */
	signOut: () => Promise<{ ended: boolean }>;
	/**
	 * Opens the wallet-management interface in the wallet popup (WM-54). Call from a user
	 * gesture. Takes NO parameters and resolves with NO data by design (WM-39, WM-40): the
	 * application cannot pre-fill anything, preselect a credential, or learn the owner set —
	 * its entire power is showing the user their own wallet's management screen. Resolves
	 * when the user closes the view; rejects with 4001 if they dismiss it. Called again while the
	 * view is open, it brings the view to the front and settles with it.
	 */
	openWalletManagement: () => Promise<void>;
	/**
	 * Opens the member invites waiting for the user's approval, without the rest of the management
	 * screen (openspec pending-members-screen): the one member who is waiting, a list of several, or a
	 * note that no one is. Call from a user gesture. A user who is signed out signs in first. Like
	 * {@link openWalletManagement}, it takes no parameters and resolves with no data: the application
	 * does not learn who is waiting or what the user decided.
	 *
	 * Rejects with 4001 when the user closes the window, and 4200 when the wallet has no such screen.
	 * The application can then offer the management interface, but from a new click: this call has
	 * used the user gesture, so a popup opened from its `catch` is usually blocked. Called again while
	 * the screen is open, it brings the screen to the front and settles with it.
	 */
	reviewPendingMembers: () => Promise<void>;
	/**
	 * Asks the wallet's signed-in admin to invite a member (openspec member-invites). Call from a
	 * user gesture. `label` is display text the admin and, later, the wallet show, such as
	 * "Maria (maria@example.com)". Resolves with the link to send the member: the token in it is
	 * the only thing that identifies the invite, so send it to the member only and never log it.
	 * Resolves with nothing else: not the owners, and not whether the invite is later approved.
	 *
	 * Rejects with 4200 (`data.reason: "invites-not-enabled"`) when the wallet's tenant does not
	 * allow member invites, 4001 when the admin declines, 4100 when the application is not
	 * connected or the wallet is signed out, and -32602 when `label` is not 1 to 120 characters of
	 * text without control or formatting characters.
	 */
	inviteMember: (params: {
		label: string;
	}) => Promise<{ inviteUrl: string; expiresAt: string }>;
	/**
	 * The chain this provider is bound to, fixed for its life (MC-01). Once connected, this
	 * is also the chain the wallet origin GRANTED — the SDK asserts the two are equal and
	 * fails loudly on any disagreement (MC-06).
	 */
	chainId: number;
	/** Chains the wallet origin advertised on the last connect; empty before connecting. */
	readonly supportedChainIds: readonly number[];
};

/** Methods that always go to the wallet popup (user action / signing / credentials). */
const WALLET_METHODS = WALLET_POPUP_METHODS;

/** Requests during which the user can sign in, and so replace the wallet's session. */
const SIGN_IN_METHODS = new Set([
	"eth_requestAccounts",
	"giano_openWalletManagement",
	"giano_reviewPendingMembers",
]);

/** How long a connect waits for the wallet's sign-out handle before it does without it. */
const SIGN_OUT_HANDLE_TIMEOUT_MS = 5_000;
/**
 * Put before a stored sign-out handle that may belong to an earlier session than the wallet's. No
 * handle contains it (they are base64url). On its own: the wallet may have a handle, not read yet.
 */
const IN_DOUBT = "?";
/** How long {@link GianoWalletProvider.signOut} waits for the wallet service. */
const SIGN_OUT_TIMEOUT_MS = 10_000;

/**
 * The thin Giano SDK provider: all wallet trust (passkeys, signing, consent) lives on
 * the wallet origin; the dApp bundle contains no WebAuthn, credential or bundler code.
 *
 * - reads (`eth_call`, `eth_chainId`, …) are answered locally over `transport`
 * - `eth_accounts` answers from the cached session without opening a popup
 * - wallet methods open the popup transport (call from a user gesture), `wallet_sendCalls`
 *   (EIP-5792) among them
 * - `wallet_getCapabilities` and `wallet_getCallsStatus` are answered here, with no popup: the
 *   status comes from the wallet-api's public receipt endpoint, read once per call
 * - `waitForUserOperationReceipt` polls the wallet-api's public receipt endpoint —
 *   dApps never need a bundler URL
 */
export function createGianoWalletProvider(
	params: CreateGianoWalletProviderParams,
): GianoWalletProvider {
	const { walletUrl, chain, walletApiPath = "/api" } = params;
	const walletOrigin = new URL(walletUrl).origin;
	const storage =
		params.storage ??
		(typeof localStorage !== "undefined" ? localStorage : undefined);

	const publicClient = createPublicClient({
		chain,
		transport: params.transport ?? http(chain.rpcUrls.default.http[0]),
	});

	const listeners = new Map<string, Set<(payload: unknown) => void>>();
	const emit = (event: string, payload: unknown) =>
		listeners.get(event)?.forEach((listener) => {
			listener(payload);
		});

	const session = createSessionCache({
		storage,
		walletOrigin,
		chainId: chain.id,
	});
	const readSession = session.read;
	const writeSession = session.write;

	// The value that ends the wallet session on signOut(). One per wallet origin, not per chain: every
	// chain's provider shares the wallet's session. Kept apart from the cached session, because it
	// must outlive a disconnect() and a failed signOut() for the next signOut() to use it. Null from a
	// wallet that has none to give; see IN_DOUBT for one that may be out of date.
	const signOutKey = `giano:sdk:sign-out:${walletOrigin}`;
	let signOutInMemory: string | null = null;
	const readSignOutHandle = (): string | null => {
		try {
			return storage ? storage.getItem(signOutKey) : signOutInMemory;
		} catch {
			return null;
		}
	};
	const writeSignOutHandle = (handle: string | null) => {
		signOutInMemory = handle;
		try {
			if (handle) storage?.setItem(signOutKey, handle);
			else storage?.removeItem(signOutKey);
		} catch {
			// Storage is full or blocked: signOut() then reports that it could not end the session.
		}
	};

	// The chain the dApp already declares to the SDK goes onto the wire with the handshake
	// (MC-02, MC-12): the wallet origin grants it or refuses the connection outright with the
	// chains it does serve. The transport client itself asserts granted === requested (MC-06).
	const popupManager = new PopupManager({ url: walletUrl });
	const transportClient = new TransportClient({
		walletUrl,
		chainId: chain.id,
		// This package's own version, always: there is no option to send another.
		sdkVersion: SDK_VERSION,
		popupManager,
	});

	transportClient.on("accountsChanged", (accounts) => {
		const session = readSession();
		if (session && Array.isArray(accounts))
			writeSession({ ...session, accounts: accounts as string[] });
		// The wallet may have a new session for the same user. Also how a handle that could not be read
		// at the connect is read by a later popup. Not for a wallet that said it has none.
		if (
			Array.isArray(accounts) &&
			accounts.length > 0 &&
			readSignOutHandle() !== null
		) {
			void requestSignOutHandle().then((handle) => {
				if (handle !== undefined) writeSignOutHandle(handle);
			});
		}
		emit("accountsChanged", accounts);
	});
	transportClient.on("chainChanged", (chainId) =>
		emit("chainChanged", chainId),
	);

	/**
	 * Asks the open popup for the session's sign-out handle. Null when the wallet has none for this
	 * application: it is an older one, or another user has signed in. Undefined when the question had
	 * no answer: the popup is closed, or the request failed. Never opens a popup, and never rejects: a
	 * connect must not fail for it.
	 */
	const requestSignOutHandle = async (): Promise<string | null | undefined> => {
		if (!transportClient.isConnected) return undefined;
		try {
			const handle = await transportClient.request<unknown>(
				"giano_getSignOutHandle",
				undefined,
				{ timeoutMs: SIGN_OUT_HANDLE_TIMEOUT_MS },
			);
			return typeof handle === "string" && handle !== "" ? handle : null;
		} catch (error) {
			const refused =
				isNotConnectedError(error) ||
				(error instanceof TransportRpcError &&
					error.code === RPC_ERRORS.UNSUPPORTED_METHOD);
			return refused ? null : undefined;
		}
	};

	/** Drops the cached session and notifies the dApp that a fresh connect is required. */
	const clearSession = (error: unknown) => {
		// A listener that throws must not keep the rest from running.
		try {
			writeSession(null);
		} finally {
			try {
				emit("accountsChanged", []);
			} finally {
				emit("disconnect", error);
			}
		}
	};

	transportClient.on("disconnect", (error) => {
		// A transient popup close is NOT a session end: the wallet keeps its session and the
		// next wallet request silently restores the account (see giano_restoreAccount), so we
		// keep the cached session and stay quiet. Only a genuine end (explicit disconnect or
		// the wallet closing the session) drops the cache.
		if (error instanceof TransportError && error.code === "POPUP_CLOSED")
			return;
		clearSession(error);
	});

	/** How many requests the wallet has not answered yet: all of them share one popup. */
	let unanswered = 0;
	/** How many of them the user can sign in during (SIGN_IN_METHODS). */
	let signInRequests = 0;
	/** How many times the application disconnected, for a connect to see that it did meanwhile. */
	let disconnects = 0;

	/**
	 * Runs a request during which the user can sign in, once its popup is open. The stored handle is in
	 * doubt from the start, because the request can fail, or its popup close, after the wallet's session
	 * was replaced. The wallet settles the doubt while the popup is still open, however the request ends.
	 */
	const followingSession = async <T>(run: () => Promise<T>): Promise<T> => {
		signInRequests += 1;
		const stored = readSignOutHandle();
		if (!stored?.startsWith(IN_DOUBT))
			writeSignOutHandle(`${IN_DOUBT}${stored ?? ""}`);
		try {
			return await run();
		} finally {
			const handle = await requestSignOutHandle();
			signInRequests -= 1;
			// With another one still open, the session can change again: that one asks when it ends.
			if (handle !== undefined && signInRequests === 0)
				writeSignOutHandle(handle);
		}
	};

	const requestViaWallet = async <T>(
		method: string,
		requestParams: unknown,
		options?: { timeoutMs?: number | null },
	): Promise<T> => {
		unanswered += 1;
		try {
			return await sendToWallet<T>(method, requestParams, options);
		} finally {
			unanswered -= 1;
		}
	};

	const sendToWallet = async <T>(
		method: string,
		requestParams: unknown,
		options?: { timeoutMs?: number | null },
	): Promise<T> => {
		if (!transportClient.isConnected) {
			await transportClient.connect();
		}
		const send = () =>
			transportClient.request<T>(method, requestParams, options);
		// A view opened with a wallet that has no handle to give has nothing to keep up to date.
		const follows =
			method === "eth_requestAccounts" ||
			(SIGN_IN_METHODS.has(method) && readSignOutHandle() !== null);
		try {
			return await (follows ? followingSession(send) : send());
		} catch (error) {
			// The wallet couldn't restore the account (e.g. the persisted session expired), or
			// it holds no connection grant for this origin (WK-34): our cached session is stale,
			// so drop it and surface a clean disconnect. The dApp should reconnect via
			// eth_requestAccounts. Any other 4100 (a refused self-call, an ended wallet session)
			// is a refusal of this one request, so the dApp stays connected.
			if (
				(error instanceof TransportRpcError &&
					error.code === RPC_ERRORS.DISCONNECTED) ||
				isNotConnectedError(error)
			) {
				clearSession(error);
			}
			throw error;
		}
	};

	const receiptSource = { walletOrigin, walletApiPath };

	const withConnectOptions = createConnectOptions(params);

	const openView = createWalletViews({
		requestViaWallet,
		focusPopup: () => popupManager.current?.focus(),
		dismissPopup: () => transportClient.dismissPopup(),
		unanswered: () => unanswered,
	});

	const provider: GianoWalletProvider = {
		chainId: chain.id,
		get supportedChainIds() {
			return transportClient.supportedChainIds;
		},
		isConnected: () => readSession() !== null,

		openWalletManagement: () => openView("giano_openWalletManagement"),
		reviewPendingMembers: () => openView("giano_reviewPendingMembers"),

		inviteMember: async ({ label }) => {
			try {
				return await requestViaWallet<{ inviteUrl: string; expiresAt: string }>(
					"giano_inviteMember",
					[{ label }],
				);
			} finally {
				transportClient.dismissPopup();
			}
		},

		disconnect: () => {
			// When the transport is live, its teardown fires the 'disconnect' handler above,
			// which clears the session and emits. Only emit here for the not-connected case so
			// an explicit disconnect() still notifies the dApp exactly once.
			disconnects += 1;
			const wasConnected = transportClient.isConnected;
			transportClient.disconnect();
			if (!wasConnected) {
				clearSession({
					code: RPC_ERRORS.DISCONNECTED,
					message: "disconnected",
				});
			}
		},

		signOut: async () => {
			const stored = readSignOutHandle();
			const inDoubt = stored?.startsWith(IN_DOUBT) ?? false;
			const handle = inDoubt ? stored?.slice(IN_DOUBT.length) : stored;
			// Started before the disconnect, whose listeners may leave the page. A form POST with no
			// credentials needs no CORS preflight, and keepalive lets it finish after the page is gone.
			const revoked = handle
				? fetch(`${walletOrigin}${walletApiPath}/v1/sessions/revoke`, {
						method: "POST",
						body: new URLSearchParams({ token: handle }),
						credentials: "omit",
						keepalive: true,
						signal: AbortSignal.timeout(SIGN_OUT_TIMEOUT_MS),
					}).then(
						(response) => response.ok,
						() => false,
					)
				: Promise.resolve(false);
			try {
				provider.disconnect();
			} catch (error) {
				// From a listener of the application, or its storage: the sign-out goes on.
				console.error("[giano] an error while disconnecting", error);
			}
			// A handle in doubt is sent too, but its session may not be the one the wallet has now.
			const ended = (await revoked) && !inDoubt;
			// Kept after a failure, for another try. A connect made meanwhile has stored its own.
			if (ended && readSignOutHandle() === stored) writeSignOutHandle(null);
			return { ended };
		},

		request: async <T>(args: {
			method: string;
			params?: unknown;
		}): Promise<T> => {
			const { method, params: requestParams } = args;

			switch (method) {
				case "eth_accounts": {
					return (readSession()?.accounts ?? []) as T;
				}
				case "eth_chainId": {
					// Always the granted chain (MC-07) — which the connect path asserted equals
					// `chain.id`, so the read path and the write path cannot disagree.
					return (readSession()?.chainId ?? toHexChainId(chain.id)) as T;
				}
				case "wallet_switchEthereumChain":
				case "wallet_addEthereumChain": {
					// MC-14: refused explicitly with EIP-1193 4200, never silently ignored and never
					// answered by the read path (today these fell through to the HTTP RPC transport,
					// which cannot honour them, so the failure was obscure and endpoint-dependent).
					throw new TransportRpcError(
						RPC_ERRORS.UNSUPPORTED_METHOD,
						"Giano binds one chain per provider instance; construct another provider for another chain",
					);
				}
				case "eth_requestAccounts": {
					const disconnectsBefore = disconnects;
					try {
						const accounts = await requestViaWallet<string[]>(
							method,
							withConnectOptions(requestParams),
						);
						const chainId = await requestViaWallet<string>(
							"eth_chainId",
							undefined,
						).catch(() => toHexChainId(chain.id));
						// The application signed out or disconnected after the user approved.
						if (disconnects !== disconnectsBefore) {
							throw new TransportError(
								"DISCONNECTED",
								"the application disconnected before the connect finished",
							);
						}
						writeSession({ accounts, chainId });
						emit("connect", { chainId });
						emit("accountsChanged", accounts);
						return accounts as T;
					} finally {
						// Ephemeral popup: close it once the connect ceremony resolves. Later actions
						// re-open a fresh popup and the wallet silently restores the account.
						transportClient.dismissPopup();
					}
				}
				// The wallet's own views, opened as by the functions above: no timeout, nothing returned.
				case "giano_openWalletManagement":
				case "giano_reviewPendingMembers": {
					await openView(method, requestParams);
					return null as T;
				}
				case "wallet_revokePermissions": {
					provider.disconnect();
					return null as T;
				}
				case "giano_waitForUserOperationReceipt": {
					const [hash] = requestParams as [string];
					return waitForUserOpReceipt(receiptSource, hash) as Promise<T>;
				}
				// EIP-5792. Answered here: neither opens the popup, and neither may fall through to
				// the read path, where the chain's RPC node would answer "method not found".
				case "wallet_getCapabilities": {
					return getCapabilities(requestParams, chain.id) as T;
				}
				case "wallet_getCallsStatus": {
					return getCallsStatus(
						requestParams,
						receiptSource,
						chain.id,
					) as Promise<T>;
				}
				case "wallet_showCallsStatus": {
					throw new TransportRpcError(
						RPC_ERRORS.UNSUPPORTED_METHOD,
						"Giano has no status screen for a batch; read it with wallet_getCallsStatus",
					);
				}
				default: {
					if (WALLET_METHODS.has(method)) {
						// A malformed request is refused here, before a popup opens for it.
						const invalid = invalidParamsReason(method, requestParams);
						if (invalid) {
							throw new TransportRpcError(RPC_ERRORS.INVALID_PARAMS, invalid);
						}
						try {
							return await requestViaWallet<T>(method, requestParams);
						} finally {
							// Ephemeral popup: close it once this signing/transaction request settles.
							transportClient.dismissPopup();
						}
					}
					// B7: the names Giano's own methods had before the `giano_` namespace. The connector
					// sends the new names only, so it says which one to call instead of passing the old
					// name to the chain's node, which would answer "method not found".
					if (Object.hasOwn(WALLET_METHOD_ALIASES, method)) {
						throw new TransportRpcError(
							RPC_ERRORS.UNSUPPORTED_METHOD,
							`${method} was renamed: call ${WALLET_METHOD_ALIASES[method]}`,
						);
					}
					// A `giano_*` method this connector does not know (a newer wallet's, a wallet-internal
					// one, or a misspelling) is Giano's, never the chain's: it does not go to the node.
					if (method.startsWith("giano_")) {
						throw new TransportRpcError(
							RPC_ERRORS.UNSUPPORTED_METHOD,
							`${method} is not supported by this connector`,
						);
					}
					// read path: answered dApp-side without touching the popup
					return publicClient.request({
						method,
						params: requestParams,
					} as never) as Promise<T>;
				}
			}
		},

		on: (event, listener) => {
			let eventListeners = listeners.get(event);
			if (!eventListeners) {
				eventListeners = new Set();
				listeners.set(event, eventListeners);
			}
			eventListeners.add(listener);
			return provider;
		},

		removeListener: (event, listener) => {
			listeners.get(event)?.delete(listener);
			return provider;
		},
	};

	return provider;
}
