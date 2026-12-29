import {
	type ConnectPrompt,
	connectPromptOf,
	displayNameOf,
	invalidParamsReason,
	isNotConnectedError,
	loginHintOf,
	PopupManager,
	RPC_ERRORS,
	TransportClient,
	TransportError,
	TransportRpcError,
} from "@appliedblockchain/giano-wallet-transport";
import type { Chain, EIP1193Parameters, Transport } from "viem";
import { createPublicClient, http } from "viem";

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
	sdkVersion?: string;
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
	 *
	 * Local, and opens no popup: the wallet still lists this application as connected. To have the
	 * wallet forget the connection as well, request `wallet_revokePermissions` from a user gesture
	 * (wagmi's `disconnect` does): it briefly opens the wallet popup, and then disconnects as this
	 * function does, whether or not the wallet could be reached.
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

/**
 * What Giano reports for its own chain (EIP-5792): a batch sent with `wallet_sendCalls` is one
 * user operation, so its calls all execute or none does. No other capability is reported.
 */
export const GIANO_CAPABILITIES: {
	readonly atomic: { readonly status: "supported" };
} = { atomic: { status: "supported" } };

/** EIP-5792 "unknown bundle id": the id is not one `wallet_sendCalls` returns. */
const UNKNOWN_BUNDLE_ID = 5730;

/** One receipt of `wallet_getCallsStatus` (EIP-5792). */
export type GianoCallsReceipt = {
	logs: { address: string; data: string; topics: string[] }[];
	/** `0x1` when the user operation succeeded, `0x0` when it reverted. */
	status: "0x1" | "0x0";
	blockHash: string;
	blockNumber: string;
	gasUsed: string;
	/** The bundle transaction that included the user operation. */
	transactionHash: string;
};

/** What `wallet_getCallsStatus` answers (EIP-5792 2.0.0). */
export type GianoCallsStatus = {
	version: "2.0.0";
	/** The batch id: the user operation's hash. */
	id: string;
	/** The provider's chain, as hex. */
	chainId: string;
	/** Always true: a batch is one user operation. */
	atomic: true;
	/** 100 while there is no receipt, 200 when the operation succeeded, 500 when it reverted. */
	status: 100 | 200 | 500;
	receipts: GianoCallsReceipt[];
};

/** A JSON-RPC quantity, whether the bundler wrote it as hex or as a number. */
const quantity = (value: unknown): string =>
	typeof value === "number" || typeof value === "bigint"
		? `0x${value.toString(16)}`
		: String(value);

/**
 * The EIP-5792 status of a batch, from its user operation's receipt (ERC-4337
 * `eth_getUserOperationReceipt`), or from null when there is none yet.
 *
 * The operation's own `success` decides, not the bundle transaction's status: an operation that
 * reverts sits inside a bundle transaction that succeeded. The receipt carries the bundle
 * transaction's hash, block and gas used, and the operation's own logs, not the whole bundle's.
 */
function toCallsStatus(
	id: string,
	chainId: string,
	receipt: unknown,
): GianoCallsStatus {
	const base = { version: "2.0.0", id, chainId, atomic: true } as const;
	if (typeof receipt !== "object" || receipt === null) {
		return { ...base, status: 100, receipts: [] };
	}
	const operation = receipt as {
		success?: unknown;
		logs?: unknown;
		receipt?: Record<string, unknown>;
	};
	const succeeded = operation.success === true;
	const bundle = operation.receipt ?? {};
	const logs = Array.isArray(operation.logs) ? operation.logs : [];
	return {
		...base,
		status: succeeded ? 200 : 500,
		receipts: [
			{
				logs: logs.map((log: Record<string, unknown>) => ({
					address: String(log.address),
					data: String(log.data),
					topics: Array.isArray(log.topics) ? log.topics.map(String) : [],
				})),
				status: succeeded ? "0x1" : "0x0",
				blockHash: String(bundle.blockHash),
				blockNumber: quantity(bundle.blockNumber),
				gasUsed: quantity(bundle.gasUsed),
				transactionHash: String(bundle.transactionHash),
			},
		],
	};
}

/** Methods that always go to the wallet popup (user action / signing / credentials). */
const WALLET_METHODS = new Set([
	"eth_requestAccounts",
	"eth_sendTransaction",
	// EIP-5792: a batch of calls, reviewed on one screen and sent as one user operation.
	"wallet_sendCalls",
	"personal_sign",
	"eth_sign",
	"eth_signTypedData_v4",
	"eth_prepareUserOperation",
	"eth_signUserOperation",
	"eth_sendSignedUserOperation",
	"signed_eth_call",
	// Opens the management view on the wallet origin (WM-54). Follows the giano_ namespace
	// convention (WM-55): no standard EIP-1193 method changes shape.
	"giano_openWalletManagement",
	// The same with only the member invites waiting for approval (openspec pending-members-screen).
	"giano_reviewPendingMembers",
	// The signed-in admin invites a member (openspec member-invites): a label in, the link out.
	"giano_inviteMember",
]);

/** Requests during which the user can sign in, and so replace the wallet's session. */
const SIGN_IN_METHODS = new Set([
	"eth_requestAccounts",
	"giano_openWalletManagement",
	"giano_reviewPendingMembers",
]);

/** Pre-namespacing cache key — migrated to the per-wallet key on first read. */
const LEGACY_STORAGE_KEY = "giano:sdk:session";

type CachedSession = { accounts: string[]; chainId: string };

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
 * How long `wallet_revokePermissions` waits for the wallet to forget the connection, from the
 * opening of its popup to its answer, before the application is disconnected without it.
 */
const REVOKE_TIMEOUT_MS = 10_000;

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
	const {
		walletUrl,
		chain,
		sdkVersion = "1.0.0",
		walletApiPath = "/api",
	} = params;
	const walletOrigin = new URL(walletUrl).origin;
	// Namespaced per wallet origin + chain: one dApp origin may legitimately address two
	// wallet origins (two tenants), and an unnamespaced key would cross-answer eth_accounts.
	const storageKey = `giano:sdk:session:${walletOrigin}:${chain.id}`;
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

	const readSession = (): CachedSession | null => {
		try {
			let raw = storage?.getItem(storageKey);
			if (!raw) {
				// one-time migration from the pre-namespacing key
				const legacy = storage?.getItem(LEGACY_STORAGE_KEY);
				if (legacy) {
					storage?.setItem(storageKey, legacy);
					storage?.removeItem(LEGACY_STORAGE_KEY);
					raw = legacy;
				}
			}
			return raw ? (JSON.parse(raw) as CachedSession) : null;
		} catch {
			return null;
		}
	};
	const writeSession = (session: CachedSession | null) => {
		if (!storage) return;
		if (session) storage.setItem(storageKey, JSON.stringify(session));
		else storage.removeItem(storageKey);
	};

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
		sdkVersion,
		popupManager,
	});

	/**
	 * The `wallet_revokePermissions` in progress, if one is. While it runs, the wallet's own events
	 * about the end of the connection are not passed on: the application hears of the disconnect
	 * once, when the request is over.
	 */
	let revocation: Promise<void> | null = null;

	transportClient.on("accountsChanged", (accounts) => {
		if (revocation) return;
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
		// The session goes at once, also for a disconnect() or signOut() called meanwhile.
		if (revocation) return writeSession(null);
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

	/**
	 * `wallet_revokePermissions`: asks the wallet to forget this application's connection (WK-34),
	 * then disconnects the application. The first part is best effort, and the second always
	 * happens: a blocked popup, a wallet that does not answer in time and a wallet's error are
	 * warned about and nothing more. Never rejects, because wagmi keeps a connection whose
	 * disconnect rejected.
	 *
	 * The wallet is asked only when this provider has a connected account. Without one there is
	 * nothing this provider was granted, and a disconnect that changes nothing must not open a
	 * window. The popup opens with no await before it, so a call from a click is not blocked.
	 *
	 * The user stays signed in to the wallet (openspec app-sign-out).
	 */
	const revoke = (requestParams: unknown): Promise<void> => {
		// A second call while one runs joins it: one request to the wallet, one notice.
		if (revocation) return revocation;
		const running = askWalletToForget(requestParams).then(() => {
			try {
				disconnects += 1;
				// Closes the popup. Still quiet: the one notice is the clearSession below.
				transportClient.disconnect();
			} catch (error) {
				console.error("[giano] an error while disconnecting", error);
			}
			revocation = null;
			try {
				clearSession({
					code: RPC_ERRORS.DISCONNECTED,
					message: "disconnected",
				});
			} catch (error) {
				// From a listener of the application, or its storage: the session is dropped first.
				console.error("[giano] an error while disconnecting", error);
			}
		});
		revocation = running;
		return running;
	};

	/** The wallet's part of {@link revoke}. Never rejects. */
	const askWalletToForget = async (requestParams: unknown): Promise<void> => {
		if ((readSession()?.accounts?.length ?? 0) === 0) return;
		let deadline: ReturnType<typeof setTimeout> | undefined;
		try {
			const forwarded = requestViaWallet<unknown>(
				"wallet_revokePermissions",
				requestParams,
				{ timeoutMs: REVOKE_TIMEOUT_MS },
			);
			// One limit for the whole exchange: the handshake has its own, longer one. When this one
			// ends first, the disconnect that follows ends the request, hence the catch on it.
			forwarded.catch(() => {});
			await Promise.race([
				forwarded,
				new Promise<never>((_, reject) => {
					deadline = setTimeout(
						() =>
							reject(
								new TransportError(
									"REQUEST_TIMEOUT",
									`no response for wallet_revokePermissions within ${REVOKE_TIMEOUT_MS}ms`,
								),
							),
						REVOKE_TIMEOUT_MS,
					);
				}),
			]);
		} catch (error) {
			console.warn(
				"[giano] the wallet did not confirm that it forgot this application, which is disconnected all the same. The wallet may still list it as connected until the user connects and disconnects again.",
				error,
			);
		} finally {
			clearTimeout(deadline);
		}
	};

	const waitForUserOperationReceipt = async ([hash]: [
		string,
	]): Promise<unknown> => {
		const url = `${walletOrigin}${walletApiPath}/v1/userops/${hash}/receipt`;
		const deadline = Date.now() + 120_000;
		while (Date.now() < deadline) {
			const response = await fetch(url);
			if (response.ok) {
				const { receipt } = (await response.json()) as { receipt: unknown };
				if (receipt) return receipt;
			}
			await new Promise((resolve) => setTimeout(resolve, 2_000));
		}
		throw new TransportError(
			"REQUEST_TIMEOUT",
			`no receipt for ${hash} within 120s`,
		);
	};

	type ConnectOptionName = "passkeyUserName" | "loginHint" | "prompt";

	/**
	 * A value the application gave for a connect, checked: undefined when it gave none or an invalid
	 * one, because a bad value never fails a connect. The warning never prints the value, which may
	 * contain personal data.
	 */
	const checkedValue = <T>(
		name: ConnectOptionName,
		given: unknown,
		check: (value: unknown) => T | null,
		rule: string,
	): T | undefined => {
		if (given === undefined) return undefined;
		const value = check(given);
		if (value !== null) return value;
		// An async function's promise is not a value and is not awaited. Its rejection is dropped:
		// unhandled, the browser would print the error.
		Promise.resolve(given).catch(() => {});
		console.warn(`[giano] ${name} is ignored: it must be ${rule}`);
		return undefined;
	};

	/**
	 * One of the provider's connect options, read and checked (see checkedValue). A function's error
	 * is not printed either.
	 */
	const connectOption = <T>(
		name: ConnectOptionName,
		check: (value: unknown) => T | null,
		rule: string,
	): T | undefined => {
		const option = params[name];
		let given: unknown;
		try {
			given = typeof option === "function" ? option() : option;
		} catch {
			console.warn(
				`[giano] ${name} threw an error; the connect continues without it`,
			);
			return undefined;
		}
		return checkedValue(name, given, check, rule);
	};

	/**
	 * The connect's params with the provider's options. A `loginHint` or `prompt` given with the
	 * request itself wins over the option, so one button can ask for an account of its own. One that
	 * is undefined or invalid is left out, and the option applies.
	 */
	const withConnectOptions = (requestParams: unknown): unknown => {
		const passkeyUserName = connectOption(
			"passkeyUserName",
			displayNameOf,
			"a string of 1 to 120 characters with no control or formatting characters",
		);
		const [first, ...rest] = Array.isArray(requestParams) ? requestParams : [];
		const ofRequest: Record<string, unknown> =
			typeof first === "object" && first !== null ? first : {};
		const choose = <T>(
			name: "loginHint" | "prompt",
			check: (value: unknown) => T | null,
			rule: string,
		): T | undefined =>
			checkedValue(name, ofRequest[name], check, rule) ??
			connectOption(name, check, rule);
		const loginHint = choose("loginHint", loginHintOf, "a wallet address");
		const prompt = choose(
			"prompt",
			connectPromptOf,
			'"select_account" or "create"',
		);
		if (
			passkeyUserName === undefined &&
			loginHint === undefined &&
			prompt === undefined &&
			!("loginHint" in ofRequest) &&
			!("prompt" in ofRequest)
		)
			return requestParams;
		const { loginHint: _hint, prompt: _prompt, ...others } = ofRequest;
		return [
			{
				...others,
				...(loginHint !== undefined ? { loginHint } : {}),
				...(prompt !== undefined ? { prompt } : {}),
				...(passkeyUserName !== undefined ? { passkeyUserName } : {}),
			},
			...rest,
		];
	};

	const hexChainId = `0x${chain.id.toString(16)}`;

	/**
	 * EIP-5792 `wallet_getCapabilities([address, chainIds?])`: a constant, keyed by this provider's
	 * chain. With `chainIds`, only the chains asked about are answered, so a question about another
	 * chain alone gets an empty answer. It needs no session and never opens the popup.
	 */
	const getCapabilities = (
		requestParams: unknown,
	): Record<string, typeof GIANO_CAPABILITIES> => {
		const chainIds = Array.isArray(requestParams)
			? requestParams[1]
			: undefined;
		if (
			Array.isArray(chainIds) &&
			!chainIds.some((id) => {
				try {
					return BigInt(id as string) === BigInt(chain.id);
				} catch {
					return false;
				}
			})
		) {
			return {};
		}
		return { [hexChainId]: GIANO_CAPABILITIES };
	};

	/**
	 * EIP-5792 `wallet_getCallsStatus([id])`. The id is the user operation's hash, so the status is
	 * read from the same public receipt route `waitForUserOperationReceipt` polls: one fetch per
	 * call, no polling here (the application, or viem's `waitForCallsStatus`, decides how often).
	 *
	 * The route answers "no receipt" both for an operation that is not included yet and for a hash
	 * this deployment never relayed, so an id that looks like a hash but is not ours reads as
	 * pending. Only an id that cannot be a hash is refused as unknown (5730).
	 *
	 * The answer's `chainId` is the batch's own chain, as the route reports it, which may differ
	 * from this provider's when the batch went through another chain's provider.
	 */
	const getCallsStatus = async (
		requestParams: unknown,
	): Promise<GianoCallsStatus> => {
		const id = Array.isArray(requestParams) ? requestParams[0] : undefined;
		if (typeof id !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(id)) {
			throw new TransportRpcError(
				UNKNOWN_BUNDLE_ID,
				"wallet_getCallsStatus: unknown batch id; pass the id wallet_sendCalls returned",
			);
		}
		const url = `${walletOrigin}${walletApiPath}/v1/userops/${id}/receipt`;
		let response: Response;
		try {
			response = await fetch(url);
		} catch (cause) {
			throw new TransportRpcError(
				RPC_ERRORS.INTERNAL,
				`wallet_getCallsStatus: the wallet service could not be reached: ${cause instanceof Error ? cause.message : String(cause)}`,
			);
		}
		// Not "pending": a failed read says nothing about the batch, and the caller may retry.
		if (!response.ok) {
			throw new TransportRpcError(
				RPC_ERRORS.INTERNAL,
				`wallet_getCallsStatus: the wallet service answered HTTP ${response.status}`,
			);
		}
		const { receipt, chainId } = (await response.json()) as {
			receipt: unknown;
			chainId?: unknown;
		};
		// The batch's own chain, which the route reads from the operation's logged row: a batch
		// sent through another chain's provider is reported on that chain, not relabelled as this
		// one. A wallet-api older than this field sends none, and the provider's chain is assumed.
		const batchChainId =
			typeof chainId === "number" &&
			Number.isSafeInteger(chainId) &&
			chainId > 0
				? `0x${chainId.toString(16)}`
				: hexChainId;
		return toCallsStatus(id, batchChainId, receipt);
	};

	/** The wallet's view that is open now, if one is. */
	let openedView: { method: string; closed: Promise<void> } | null = null;

	/**
	 * Opens one of the wallet's own views. Result-discarding (WM-40), and parameterless (WM-39): the
	 * wallet refuses any parameters a `request` came with. No timeout: the user may spend as long as
	 * they need in the view (adding a device alone can take the whole lifetime of its pairing code),
	 * and a timeout here reported a failure for changes that went through. Closing the popup still
	 * ends the request, as the user's rejection (4001).
	 *
	 * Asked for again while it is open, as when its popup is hidden behind the application, the view
	 * comes to the front and both calls settle with it. A second request would be refused.
	 */
	const openView = (method: string, requestParams?: unknown): Promise<void> => {
		const plain =
			requestParams === undefined ||
			requestParams === null ||
			(Array.isArray(requestParams) && requestParams.length === 0);
		if (plain && openedView?.method === method) {
			popupManager.current?.focus();
			return openedView.closed;
		}
		const view = { method, closed: Promise.resolve() };
		if (plain && openedView === null) openedView = view;
		view.closed = (async () => {
			try {
				await requestViaWallet<void>(method, requestParams, {
					timeoutMs: null,
				});
			} catch (error) {
				if (error instanceof TransportError && error.code === "POPUP_CLOSED") {
					throw new TransportRpcError(
						RPC_ERRORS.USER_REJECTED,
						"the user closed the wallet window",
					);
				}
				throw error;
			} finally {
				if (openedView === view) openedView = null;
				// The popup is shared: a view refused because the user is busy with another request
				// must not close the popup they are working in.
				if (unanswered === 0) transportClient.dismissPopup();
			}
		})();
		return view.closed;
	};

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
					return (readSession()?.chainId ?? `0x${chain.id.toString(16)}`) as T;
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
						).catch(() => `0x${chain.id.toString(16)}`);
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
					await revoke(requestParams);
					return null as T;
				}
				case "waitForUserOperationReceipt": {
					return waitForUserOperationReceipt(
						requestParams as [string],
					) as Promise<T>;
				}
				// EIP-5792. Answered here: neither opens the popup, and neither may fall through to
				// the read path, where the chain's RPC node would answer "method not found".
				case "wallet_getCapabilities": {
					return getCapabilities(requestParams) as T;
				}
				case "wallet_getCallsStatus": {
					return getCallsStatus(requestParams) as Promise<T>;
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
