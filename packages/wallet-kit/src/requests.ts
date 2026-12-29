import {
	GianoAccountOwnerError,
	isSessionEndedError,
	type RegistryCredential,
	SendCallsRequestError,
	UserOperationRequestError,
} from "@appliedblockchain/giano-wallet-core";
import {
	type ConnectPrompt,
	NOT_AN_OWNER_REASON,
	RPC_ERRORS,
	TransportRpcError,
} from "@appliedblockchain/giano-wallet-transport";
import { isPasskeyPromptCancelled } from "./passkey-cancelled";
import type { WalletRuntime } from "./runtimes";

/**
 * One call of a 'transaction' request, normalised: `value` is a hex quantity and `data` is hex
 * bytes, both always present. `to` is absent only for an `eth_sendTransaction` that would create
 * a contract.
 */
export type RequestCall = {
	to?: `0x${string}`;
	value: `0x${string}`;
	data: `0x${string}`;
};

/**
 * What signing a user operation can cost, for its consent screen: read from the gas and fee fields
 * the signature covers. Whoever bundles the operation is paid its fee, and the application gets
 * the signature, so the screen must show this beside the calls.
 */
export type RequestOperation = {
	/** The most the payer can be charged, in wei of the chain's native currency. */
	maxCostWei: bigint;
	/** Who is charged: the account itself, or the paymaster the operation names. */
	payer: "account" | "paymaster";
	/** The paymaster that pays, when `payer` is "paymaster". */
	paymaster?: `0x${string}`;
	/** Set when the operation deploys the account through this factory. */
	factory?: `0x${string}`;
};

/** A dApp request awaiting user consent in the popup UI. */
export type PendingRequest = {
	/**
	 * 'manage' opens the wallet-management view (WM-54); it resolves when the user closes it.
	 * 'invite' asks the signed-in admin to invite a member (giano_inviteMember, openspec
	 * member-invites); its params are `{ label }`, display text from the application.
	 * 'refusal' is not a request for consent: it tells the user why the wallet refused a request
	 * they already approved, before the application hears of it. Its params are a
	 * {@link RefusalNotice}; approve and reject both just close it.
	 * 'created' is not a request for consent either: a connect created a new wallet, and the user may
	 * name its passkey before the application hears back (openspec passkey-naming-ux). Its params
	 * are a {@link PasskeyCreatedNotice}; approve and reject both just close it. It has no
	 * alternative: it never opens the management view while the application's connect waits.
	 * 'pending-members' shows the member invites waiting for this user's approval
	 * (giano_reviewPendingMembers, openspec pending-members-screen); like 'manage', approve closes it.
	 * 'account-mismatch' follows a connect whose account is not the one the application expected
	 * (openspec account-selection-on-connect), before the application hears back. Its params are an
	 * {@link AccountMismatchNotice}; approve tries another passkey, approveAlternative connects the
	 * account anyway, and reject cancels the connect.
	 */
	kind:
		| "connect"
		| "transaction"
		| "sign"
		| "manage"
		| "invite"
		| "refusal"
		| "created"
		| "account-mismatch"
		| "pending-members";
	method: string;
	/** The request's parameters, as the application sent them. */
	params: unknown;
	/**
	 * For 'transaction', and for the 'sign' of an `eth_signUserOperation`: the calls the request
	 * makes, in order. One entry for `eth_sendTransaction`, every call of the batch for
	 * `wallet_sendCalls`, and the calls of a user operation's execute / executeBatch callData. A
	 * view renders this one shape for every method: a single transaction is a batch of one. An
	 * approved `wallet_sendCalls` is submitted with exactly these calls.
	 */
	calls?: readonly RequestCall[];
	/**
	 * For the 'sign' of an `eth_signUserOperation`: the network fee the operation can cost and who
	 * pays it. The host has already refused an operation the account pays for whose fee is far
	 * above the chain's; a view still shows this, because the user is the one who can tell whether
	 * the amount is expected.
	 */
	operation?: RequestOperation;
	dappOrigin: string;
	/** The chain this session negotiated — named on every consent screen (MC-80, MC-81). */
	chainId: number;
	chainName: string;
	/** The per-chain runtime serving this session (sponsorship pre-flight and all). */
	runtime: WalletRuntime;
	/**
	 * For 'connect' only: what approving signs in with when there is no session, and the other
	 * choice the screen may offer. See {@link ConnectOffer}.
	 */
	connect?: ConnectOffer;
	approve: () => void;
	/** For a 'connect' whose offer has an alternative: approves with that choice instead. */
	approveAlternative?: () => void;
	/**
	 * For a 'connect' with a session, only with the host option `accountSelection`: creates a new
	 * account, separate from the one signed in. Without a session, creating one is already the
	 * primary or the alternative action.
	 */
	approveNewAccount?: () => void;
	reject: () => void;
	/**
	 * Answers the dApp that the wallet session ended (EIP-1193 4100), not that the user refused
	 * (4001): wallet-api refused the session while the request was on screen (G5).
	 */
	sessionEnded: () => void;
};

/**
 * How a connect signs in, so the screen can label its buttons.
 * - `session`: this device is signed in; approving continues with the session's passkey. The
 *   alternative signs in with another passkey the device holds (one of another wallet, say), which
 *   replaces the session.
 * - `held-passkey`: this device is known to hold a passkey; approving signs in with whichever one the
 *   browser offers (any user, any wallet it belongs to). The alternative creates a new wallet.
 * - `default`: nothing is known; approving signs in with this device's stored user's passkeys, or
 *   creates a wallet when it has none. The alternative signs in with a passkey the device holds.
 */
export type ConnectOffer = (
	| { primary: "session"; alternative: "other-passkey" }
	| { primary: "held-passkey"; alternative: "new-wallet" }
	| { primary: "default"; alternative: "held-passkey" }
) & {
	/**
	 * The full name a new passkey gets, `<brand> · <name>`, when the application gave a valid name for
	 * its user and one of the two actions creates a wallet. Only with the host option
	 * `appPasskeyNames`: a wallet that enables it must show this name before the user chooses.
	 */
	newPasskeyName?: string;
	/**
	 * How the screen helps the user reach the right account. Only with the host option
	 * `accountSelection`. It never restricts the actions: every one of them stays available.
	 */
	selection?: AccountSelection;
};

/** The account a device is signed in with, as a user recognises it. Display only. */
export type SignedInAccount = {
	address: `0x${string}`;
	/** The passkey's registry row, for its name; null when it could not be read. */
	credential: RegistryCredential | null;
};

/**
 * What the connect screen shows beside its actions (openspec account-selection-on-connect), from the
 * session and from what the application asked for.
 */
export type AccountSelection = {
	/** The account signed in; null without a session, or when it could not be read. */
	account: SignedInAccount | null;
	/** True when the application expects another account than the one signed in. */
	differentAccount: boolean;
	/** What the application asked for, when it did: a chooser, or a new account. */
	prompt: ConnectPrompt | null;
	/** The action to show first and emphasise; null to give all of them the same weight. */
	lead: ConsentDecision | null;
};

/** A connect gave another account than the application expected, for the 'account-mismatch' screen. */
export type AccountMismatchNotice = {
	/** The address the application expects (its `loginHint`). */
	expected: `0x${string}`;
	/** The account the user signed in with or created. */
	account: SignedInAccount;
};

/**
 * Why the wallet refused a request the user approved, for the 'refusal' screen.
 * - `not-an-owner-on-chain`: the passkey the user signed in with is not an owner of the wallet on
 *   this chain (added on another chain while the wallet was not deployed here).
 */
export type RefusalNotice = {
	reason: typeof NOT_AN_OWNER_REASON;
	message: string;
};

/**
 * A connect created a new wallet: what the 'created' screen shows and does. Every field about the
 * passkey's storage and origin is display only.
 */
export type PasskeyCreatedNotice = {
	walletAddress: `0x${string}`;
	/** The new passkey's registry id. */
	credentialId: string;
	/** The registry row, for where the passkey is stored; null when it could not be read. */
	credential: RegistryCredential | null;
	/**
	 * Names the passkey in the registry (the same rename as the management view). Resolves to
	 * whether it was saved; never rejects.
	 */
	rename: (name: string) => Promise<boolean>;
};

/** Which button the user pressed on a consent screen. */
export type ConsentDecision = "primary" | "alternative" | "new-account";

type Listener = (pending: PendingRequest | null) => void;

/**
 * Single-slot consent queue (WK-10): the popup shows one request at a time; approval runs the
 * request through the Giano provider, rejection answers 4001 without touching it. A second
 * request while one is pending is refused rather than queued silently.
 */
export function createRequestStore() {
	let current: PendingRequest | null = null;
	const listeners = new Set<Listener>();

	const notify = () => {
		for (const listener of listeners) listener(current);
	};

	return {
		get current(): PendingRequest | null {
			return current;
		},
		subscribe(listener: Listener): () => void {
			listeners.add(listener);
			listener(current);
			return () => listeners.delete(listener);
		},
		/** Resolves with the user's decision; the caller performs the actual request. */
		requestConsent(
			input: Omit<
				PendingRequest,
				| "approve"
				| "approveAlternative"
				| "approveNewAccount"
				| "reject"
				| "sessionEnded"
			>,
		): Promise<ConsentDecision> {
			if (current) {
				return Promise.reject(
					new TransportRpcError(
						RPC_ERRORS.INTERNAL,
						"another request is already pending",
					),
				);
			}
			return new Promise<ConsentDecision>((resolve, reject) => {
				const decide = (decision: ConsentDecision) => {
					current = null;
					notify();
					resolve(decision);
				};
				const hasAlternative =
					input.connect !== undefined || input.kind === "account-mismatch";
				const hasNewAccount =
					input.connect?.primary === "session" &&
					input.connect.selection !== undefined;
				current = {
					...input,
					approve: () => decide("primary"),
					...(hasAlternative
						? { approveAlternative: () => decide("alternative") }
						: {}),
					...(hasNewAccount
						? { approveNewAccount: () => decide("new-account") }
						: {}),
					reject: () => {
						current = null;
						notify();
						// A refusal is EIP-1193 4001, always (WK-09).
						reject(
							new TransportRpcError(
								RPC_ERRORS.USER_REJECTED,
								"User rejected the request",
							),
						);
					},
					sessionEnded: () => {
						current = null;
						notify();
						reject(
							new TransportRpcError(
								RPC_ERRORS.UNAUTHORIZED,
								"Wallet session ended — sign in again",
							),
						);
					},
				};
				notify();
			});
		},
	};
}

export type RequestStore = ReturnType<typeof createRequestStore>;

/**
 * True when wallet-api refused the session somewhere under `error`: wallet-core's
 * SessionEndedError, or an HTTP 401 that viem reports from the bundler transport (as a status
 * and a URL, rather than rethrowing what the transport saw), when that URL is wallet-api's. A
 * 401 from anywhere else (a bundler dialled directly, refusing a missing API key) is that
 * service's error, not the end of the session.
 */
function isSessionRefusal(
	error: unknown,
	isWalletApiUrl: (url: string) => boolean,
): boolean {
	if (isSessionEndedError(error)) return true;
	let current: unknown = error;
	for (let depth = 0; current && depth < 10; depth++) {
		const { status, url } = current as { status?: unknown; url?: unknown };
		if (status === 401 && typeof url === "string" && isWalletApiUrl(url))
			return true;
		current = (current as { cause?: unknown }).cause;
	}
	return false;
}

/**
 * Maps WebAuthn/user-abort failures to 4001, a refused session to 4100, and everything else
 * to an internal RPC error. `isWalletApiUrl` (the injection's) tells wallet-api's own 401s
 * from anyone else's; without it, only a SessionEndedError reads as a refused session.
 */
export function toRpcError(
	error: unknown,
	isWalletApiUrl: (url: string) => boolean = () => false,
): TransportRpcError {
	if (error instanceof TransportRpcError) return error;
	// A wallet_sendCalls request the provider refused: its EIP-5792 code is the answer.
	if (error instanceof SendCallsRequestError) {
		return new TransportRpcError(error.code, error.message);
	}
	// A user operation to sign that the provider refused (malformed, or a fee out of bounds).
	if (error instanceof UserOperationRequestError) {
		return new TransportRpcError(error.code, error.message);
	}
	// G5: the session ended (idle, expired or revoked). 4100, not 4001: the user did not refuse
	// anything, and the dApp should send them back through connect.
	if (isSessionRefusal(error, isWalletApiUrl)) {
		return new TransportRpcError(
			RPC_ERRORS.UNAUTHORIZED,
			"Wallet session ended — sign in again",
		);
	}
	const name = (error as { name?: string })?.name;
	const message = error instanceof Error ? error.message : "request failed";
	// The passkey is not an owner of the wallet on this chain. Not a session to restore and not
	// an outage: a typed refusal the application can tell its user about.
	if (
		error instanceof GianoAccountOwnerError ||
		name === "GianoAccountOwnerError"
	) {
		return new TransportRpcError(RPC_ERRORS.UNAUTHORIZED, message, {
			reason: NOT_AN_OWNER_REASON,
		});
	}
	if (isPasskeyPromptCancelled(error)) {
		return new TransportRpcError(
			RPC_ERRORS.USER_REJECTED,
			"User cancelled the passkey ceremony",
		);
	}
	// The account couldn't be (re)established — the popup was reopened and the persisted
	// session is gone/expired. Surface a clean EIP-1193 disconnect so the dApp reconnects.
	if (/not connected/i.test(message)) {
		return new TransportRpcError(
			RPC_ERRORS.DISCONNECTED,
			"Wallet session expired — reconnect",
		);
	}
	return new TransportRpcError(RPC_ERRORS.INTERNAL, message);
}
