import {
	GianoAccountOwnerError,
	GianoNotConnectedError,
	GianoUnsupportedMethodError,
	isSessionEndedError,
	type RegistryCredential,
	SendCallsRequestError,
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
 * The kinds of request a wallet UI can render, one screen each. A UI gives `createWalletHost` the
 * ones it renders (`screens`), and the host raises a pending request for those only.
 * - `connect`: the application asks to connect (`eth_requestAccounts`).
 * - `transaction`: a request that carries calls to review (`eth_sendTransaction`, `wallet_sendCalls`).
 * - `sign`: any other request the user must approve (a message, typed data, a user operation).
 * - `manage`: the wallet-management view (WM-54).
 * - `invite`: the signed-in admin invites a member (`giano_inviteMember`, openspec member-invites).
 * - `refusal`: tells the user why the wallet refused a connect they approved, before the
 *   application hears of it.
 * - `created`: a connect created a new wallet, and the user may name its passkey before the
 *   application hears back (openspec passkey-naming-ux).
 * - `account-mismatch`: a connect gave another account than the application expected (openspec
 *   account-selection-on-connect).
 * - `pending-members`: the member invites waiting for this user's approval
 *   (`giano_reviewPendingMembers`, openspec pending-members-screen).
 */
export const SCREEN_KINDS = [
	"connect",
	"transaction",
	"sign",
	"manage",
	"invite",
	"refusal",
	"created",
	"account-mismatch",
	"pending-members",
] as const;

/** One of {@link SCREEN_KINDS}. */
export type ScreenKind = (typeof SCREEN_KINDS)[number];

/** What every pending request carries, whatever its kind. */
export type PendingRequestBase = {
	method: string;
	dappOrigin: string;
	/** The chain this session negotiated — named on every consent screen (MC-80, MC-81). */
	chainId: number;
	chainName: string;
	/** The per-chain runtime serving this session (sponsorship pre-flight and all). */
	runtime: WalletRuntime;
};

/** Approving and refusing, the two answers of a request for consent. */
type ConsentActions = {
	approve: () => void;
	/** Answers the application EIP-1193 4001, always (WK-09). */
	reject: () => void;
};

/** The one action of a request that asks nothing: it ends when the user closes it. */
type NoticeActions = {
	close: () => void;
};

/** The application asks to connect. */
export type PendingConnect = PendingRequestBase &
	ConsentActions & {
		kind: "connect";
		/** What approving signs in with when there is no session, and the other choices. */
		offer: ConnectOffer;
		/** Approves with the offer's alternative instead. */
		approveAlternative?: () => void;
		/**
		 * With a session, on a host that declared the `account-mismatch` screen: creates a new
		 * account, separate from the one signed in. Without a session, creating one is already the
		 * primary or the alternative action.
		 */
		approveNewAccount?: () => void;
	};

/**
 * A connect gave another account than the application expected, before the application hears
 * back: `approve` tries another passkey, `approveAlternative` connects the account anyway, and
 * `reject` cancels the connect.
 */
export type PendingAccountMismatch = PendingRequestBase &
	ConsentActions & {
		kind: "account-mismatch";
		notice: AccountMismatchNotice;
		approveAlternative: () => void;
	};

/** A request that makes calls. An approved `wallet_sendCalls` is submitted with exactly these calls. */
export type PendingTransaction = PendingRequestBase &
	ConsentActions & {
		kind: "transaction";
		/**
		 * The calls the request makes, in order: one for `eth_sendTransaction`, every call of the
		 * batch for `wallet_sendCalls`. A view renders this one shape for every method: a single
		 * transaction is a batch of one.
		 */
		calls: readonly RequestCall[];
		/** The request's parameters, as the application sent them. */
		params: unknown;
		/**
		 * Answers the application that the wallet session ended (EIP-1193 4100), not that the user
		 * refused (4001): wallet-api refused the session while the request was on screen (G5).
		 */
		sessionEnded: () => void;
	};

/** A request for a signature. */
export type PendingSign = PendingRequestBase &
	ConsentActions & {
		kind: "sign";
		/** The request's parameters, as the application sent them. */
		params: unknown;
		/**
		 * For a `giano_signUserOperation`: the calls of the operation's execute / executeBatch
		 * callData. The signature goes back to the application, which can submit it, so the user
		 * must see these, not raw JSON.
		 */
		calls?: readonly RequestCall[];
	};

/** The signed-in admin is asked to invite a member. */
export type PendingInvite = PendingRequestBase &
	ConsentActions & {
		kind: "invite";
		/** Display text from the application: who the invite is for. */
		label: string;
	};

/** Why the wallet refused a connect the user approved. */
export type PendingRefusal = PendingRequestBase &
	NoticeActions & {
		kind: "refusal";
		notice: RefusalNotice;
	};

/** A connect created a new wallet; the user may name its passkey. */
export type PendingCreated = PendingRequestBase &
	NoticeActions & {
		kind: "created";
		notice: PasskeyCreatedNotice;
	};

/** The wallet-management view. The application's request resolves when the user closes it. */
export type PendingManage = PendingRequestBase &
	NoticeActions & {
		kind: "manage";
	};

/** The member invites waiting for approval. Like `manage`, it resolves when the user closes it. */
export type PendingMembersReview = PendingRequestBase &
	NoticeActions & {
		kind: "pending-members";
	};

/**
 * A request of the application awaiting the user in the wallet UI: a union on `kind`. Each member
 * carries its own payload under a typed field, and only the actions it has: a request for consent
 * has `approve` and `reject`, a notice has `close`.
 */
export type PendingRequest =
	| PendingConnect
	| PendingAccountMismatch
	| PendingTransaction
	| PendingSign
	| PendingInvite
	| PendingRefusal
	| PendingCreated
	| PendingManage
	| PendingMembersReview;

/** The member of {@link PendingRequest} of one kind. */
export type PendingRequestOf<K extends ScreenKind> = Extract<
	PendingRequest,
	{ kind: K }
>;

/** A pending request without its actions: what the host gives the store. */
export type ConsentInput = {
	[K in ScreenKind]: Omit<
		PendingRequestOf<K>,
		| "approve"
		| "approveAlternative"
		| "approveNewAccount"
		| "reject"
		| "sessionEnded"
		| "close"
	>;
}[ScreenKind];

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
	 * How the screen helps the user reach the right account. Only on a host that declared the
	 * `account-mismatch` screen. It never restricts the actions: every one of them stays available.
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
		/**
		 * Puts a request on screen and resolves with the user's decision; the caller performs the
		 * actual request. A notice resolves once it is closed. Each kind gets its own actions and no
		 * other.
		 */
		requestConsent(input: ConsentInput): Promise<ConsentDecision> {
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
				const refuse = (code: number, message: string) => {
					current = null;
					notify();
					reject(new TransportRpcError(code, message));
				};
				const consent = {
					approve: () => decide("primary"),
					// A refusal is EIP-1193 4001, always (WK-09).
					reject: () =>
						refuse(RPC_ERRORS.USER_REJECTED, "User rejected the request"),
				};
				const approveAlternative = () => decide("alternative");
				switch (input.kind) {
					case "connect":
						current = {
							...input,
							...consent,
							approveAlternative,
							...(input.offer.primary === "session" &&
							input.offer.selection !== undefined
								? { approveNewAccount: () => decide("new-account") }
								: {}),
						};
						break;
					case "account-mismatch":
						current = { ...input, ...consent, approveAlternative };
						break;
					case "transaction":
						current = {
							...input,
							...consent,
							sessionEnded: () =>
								refuse(
									RPC_ERRORS.UNAUTHORIZED,
									"Wallet session ended — sign in again",
								),
						};
						break;
					case "sign":
					case "invite":
						current = { ...input, ...consent };
						break;
					default:
						current = { ...input, close: () => decide("primary") };
				}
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
	// A method the provider does not serve: neither one of its own nor a chain read it forwards.
	if (
		error instanceof GianoUnsupportedMethodError ||
		name === "GianoUnsupportedMethodError"
	) {
		return new TransportRpcError(RPC_ERRORS.UNSUPPORTED_METHOD, message);
	}
	// The provider's typed error decides, by class, or by name when a second copy of wallet-core in
	// the bundle made it. Never by what the message says.
	if (
		error instanceof GianoNotConnectedError ||
		name === "GianoNotConnectedError"
	) {
		return new TransportRpcError(
			RPC_ERRORS.DISCONNECTED,
			"Wallet session expired — reconnect",
		);
	}
	return new TransportRpcError(RPC_ERRORS.INTERNAL, message);
}
