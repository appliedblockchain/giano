/**
 * The RPC methods a Giano wallet treats specially, in one table. Every list of method names on
 * either side of the popup (the dApp-side provider's "goes to the wallet" list, the wallet host's
 * consent, account and internal lists) is derived from it, so a method is described once.
 *
 * A method that is not in the table is not a wallet method: the dApp-side provider sends it to the
 * chain's RPC node, and the wallet host passes it to its provider without consent.
 */
export type WalletMethodTraits = {
	/**
	 * The dApp-side provider sends it to the wallet popup (a user action, a signature or
	 * credentials) and never to the RPC node.
	 */
	popup: boolean;
	/**
	 * The consent screen the wallet shows before it runs: `transaction` for a request that carries
	 * calls to review, `signature` for any other request the user must approve, and null for none
	 * of its own. `eth_requestAccounts` has its own connect screen and is null here.
	 */
	consent: "transaction" | "signature" | null;
	/** It uses the account, so the calling origin needs a connection grant. */
	account: boolean;
	/** Through it an application gets an operation of the user's account built, signed or sent. */
	operation: boolean;
	/** The wallet host calls it for itself and never accepts it from an application. */
	internal: boolean;
};

/** The name of a method in {@link WALLET_METHOD_TABLE}. */
export type WalletMethodName =
	| "eth_requestAccounts"
	| "eth_sendTransaction"
	| "wallet_sendCalls"
	| "personal_sign"
	| "eth_sign"
	| "eth_signTypedData_v4"
	| "eth_prepareUserOperation"
	| "eth_signUserOperation"
	| "eth_sendSignedUserOperation"
	| "signed_eth_call"
	| "giano_openWalletManagement"
	| "giano_reviewPendingMembers"
	| "giano_inviteMember"
	| "giano_restoreAccount"
	| "giano_clearAccount";

const NONE: WalletMethodTraits = {
	popup: false,
	consent: null,
	account: false,
	operation: false,
	internal: false,
};

export const WALLET_METHOD_TABLE: Readonly<
	Record<WalletMethodName, WalletMethodTraits>
> = {
	eth_requestAccounts: { ...NONE, popup: true },
	eth_sendTransaction: {
		...NONE,
		popup: true,
		consent: "transaction",
		account: true,
		operation: true,
	},
	// EIP-5792: a batch of calls, reviewed on one screen and sent as one user operation.
	wallet_sendCalls: {
		...NONE,
		popup: true,
		consent: "transaction",
		account: true,
		operation: true,
	},
	personal_sign: { ...NONE, popup: true, consent: "signature", account: true },
	eth_sign: { ...NONE, popup: true, consent: "signature", account: true },
	eth_signTypedData_v4: {
		...NONE,
		popup: true,
		consent: "signature",
		account: true,
	},
	eth_prepareUserOperation: {
		...NONE,
		popup: true,
		account: true,
		operation: true,
	},
	eth_signUserOperation: {
		...NONE,
		popup: true,
		consent: "signature",
		account: true,
		operation: true,
	},
	eth_sendSignedUserOperation: {
		...NONE,
		popup: true,
		account: true,
		operation: true,
	},
	signed_eth_call: {
		...NONE,
		popup: true,
		consent: "signature",
		account: true,
	},
	// Opens the management view on the wallet origin (WM-54). Follows the giano_ namespace
	// convention (WM-55): no standard EIP-1193 method changes shape.
	giano_openWalletManagement: { ...NONE, popup: true },
	// The same with only the member invites waiting for approval (openspec pending-members-screen).
	giano_reviewPendingMembers: { ...NONE, popup: true },
	// The signed-in admin invites a member (openspec member-invites): a label in, the link out.
	giano_inviteMember: { ...NONE, popup: true },
	// Rebuilds the account with no prompt: an application that could call it would learn the
	// address without connecting (WK-34).
	giano_restoreAccount: { ...NONE, internal: true },
	// The wallet's own bookkeeping (WK-34).
	giano_clearAccount: { ...NONE, internal: true },
};

/** The methods of the table whose traits pass `predicate`, in the table's order. */
export function walletMethodsWhere(
	predicate: (traits: WalletMethodTraits) => boolean,
): ReadonlySet<string> {
	return new Set(
		(
			Object.entries(WALLET_METHOD_TABLE) as [
				WalletMethodName,
				WalletMethodTraits,
			][]
		)
			.filter(([, traits]) => predicate(traits))
			.map(([method]) => method),
	);
}

/** Methods that always go to the wallet popup (user action / signing / credentials). */
export const WALLET_POPUP_METHODS: ReadonlySet<string> = walletMethodsWhere(
	(traits) => traits.popup,
);
/** Methods the wallet asks the user's consent for on a screen of their own. */
export const WALLET_CONSENT_METHODS: ReadonlySet<string> = walletMethodsWhere(
	(traits) => traits.consent !== null,
);
/** Methods whose consent is a 'transaction' request, carrying its calls. */
export const WALLET_TRANSACTION_METHODS: ReadonlySet<string> =
	walletMethodsWhere((traits) => traits.consent === "transaction");
/** Methods that use the account, and so need the origin's connection grant (WK-34). */
export const WALLET_ACCOUNT_METHODS: ReadonlySet<string> = walletMethodsWhere(
	(traits) => traits.account,
);
/**
 * Methods through which a dApp gets an operation of the user's account built, signed or sent.
 */
export const WALLET_OPERATION_METHODS: ReadonlySet<string> = walletMethodsWhere(
	(traits) => traits.operation,
);
/**
 * Provider methods the wallet host calls for itself and never accepts from an application
 * (WK-34).
 */
export const WALLET_INTERNAL_METHODS: ReadonlySet<string> = walletMethodsWhere(
	(traits) => traits.internal,
);
