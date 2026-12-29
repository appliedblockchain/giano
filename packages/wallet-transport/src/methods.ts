/**
 * The RPC methods a Giano wallet treats specially, in one table. Every list of method names on
 * either side of the popup (the dApp-side provider's "goes to the wallet" list, the wallet host's
 * consent, account and internal lists) is derived from it, so a method is described once.
 *
 * Every method Giano adds to the standard wallet interface is named `giano_*` and has an entry
 * here. A method that is not in the table is not a wallet method. The dApp-side provider sends it
 * to the chain's RPC node. The wallet answers the few standard methods it serves itself, forwards
 * to the chain's node only the reads in {@link WALLET_CHAIN_READ_METHODS}, and refuses every other
 * name with 4200: an unknown name never reaches the node from the wallet.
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
	| "giano_prepareUserOperation"
	| "giano_signUserOperation"
	| "giano_sendSignedUserOperation"
	| "giano_signedCall"
	| "giano_waitForUserOperationReceipt"
	| "giano_getSignOutHandle"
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
	giano_prepareUserOperation: {
		...NONE,
		popup: true,
		account: true,
		operation: true,
	},
	giano_signUserOperation: {
		...NONE,
		popup: true,
		consent: "signature",
		account: true,
		operation: true,
	},
	giano_sendSignedUserOperation: {
		...NONE,
		popup: true,
		account: true,
		operation: true,
	},
	giano_signedCall: {
		...NONE,
		popup: true,
		consent: "signature",
		account: true,
	},
	// Waits for a user operation's receipt. The dApp-side provider answers it from wallet-api's
	// public receipt route; a wallet answers it from its bundler. No consent, account or popup.
	giano_waitForUserOperationReceipt: { ...NONE },
	// The session's sign-out handle (openspec app-sign-out). The dApp-side provider asks for it over
	// a popup that is already open, and never opens one for it; the wallet checks the grant itself.
	giano_getSignOutHandle: { ...NONE },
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

/**
 * The names Giano's custom methods had before they moved to the `giano_` namespace, each with the
 * name it has now. A wallet accepts the former names for this major release, so a dApp built on a
 * connector of the previous major keeps working against a newer wallet. The connector sends the new
 * names only.
 */
export const WALLET_METHOD_ALIASES: Readonly<Record<string, WalletMethodName>> =
	{
		signed_eth_call: "giano_signedCall",
		eth_prepareUserOperation: "giano_prepareUserOperation",
		eth_signUserOperation: "giano_signUserOperation",
		eth_sendSignedUserOperation: "giano_sendSignedUserOperation",
		waitForUserOperationReceipt: "giano_waitForUserOperationReceipt",
	};

/**
 * The name a wallet knows `method` by: the `giano_*` name of a former name, and `method` itself
 * otherwise. A wallet calls this on every incoming method name BEFORE any check, so a former name
 * gets the same grant, consent and parameter checks as the name it stands for.
 */
export function canonicalWalletMethod(method: string): string {
	// Own keys only: `constructor` and the like are not aliases.
	return Object.hasOwn(WALLET_METHOD_ALIASES, method)
		? WALLET_METHOD_ALIASES[method]
		: method;
}

/** Whether `method` is in {@link WALLET_METHOD_TABLE}, under its current name. */
export function isWalletMethod(method: string): method is WalletMethodName {
	return Object.hasOwn(WALLET_METHOD_TABLE, method);
}

/**
 * The read-only methods of the chain's node that a wallet forwards to it as they come: what viem's
 * public client and a wallet's own reads call, and nothing that spends or changes state. It is the
 * list wallet-api's read relay serves. A wallet forwards no other method to the node: a name it
 * does not know is refused with 4200.
 */
export const WALLET_CHAIN_READ_METHODS: ReadonlySet<string> = new Set([
	"eth_call",
	"eth_getCode",
	"eth_getBalance",
	"eth_getStorageAt",
	"eth_getTransactionCount",
	"eth_estimateGas",
	"eth_gasPrice",
	"eth_maxPriorityFeePerGas",
	"eth_feeHistory",
	"eth_blockNumber",
	"eth_getBlockByNumber",
	"eth_getBlockByHash",
	"eth_getTransactionByHash",
	"eth_getTransactionReceipt",
	"eth_getLogs",
	"net_version",
]);
