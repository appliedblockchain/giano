import {
	type RpcError,
	WALLET_ACCOUNT_METHODS,
	WALLET_CONSENT_METHODS,
	WALLET_INTERNAL_METHODS,
	WALLET_TRANSACTION_METHODS,
} from "@appliedblockchain/giano-wallet-transport";
import type { ConnectionGrants } from "../grants";
import type { RequestStore } from "../requests";
import type { WalletRuntime, WalletRuntimes } from "../runtimes";
import type {
	HostAccounts,
	HostInvites,
	HostNewPasskeys,
	HostSessionRefused,
} from "./wallet-api-adapters";

// The method lists come from the one table in wallet-transport (WALLET_METHOD_TABLE).
export const CONSENT_METHODS: ReadonlySet<string> = WALLET_CONSENT_METHODS;
/** Methods whose consent is a 'transaction' request, carrying its calls. */
export const TRANSACTION_METHODS: ReadonlySet<string> =
	WALLET_TRANSACTION_METHODS;
/** Methods that use the account, and so need the origin's connection grant (WK-34). */
export const ACCOUNT_METHODS: ReadonlySet<string> = WALLET_ACCOUNT_METHODS;
/**
 * Provider methods the host calls for itself and never accepts from an application (WK-34):
 * `giano_restoreAccount` rebuilds the account with no prompt, so a dApp that could call it would
 * learn the address without connecting; `giano_clearAccount` is the wallet's own bookkeeping.
 */
export const INTERNAL_METHODS: ReadonlySet<string> = WALLET_INTERNAL_METHODS;

/** What the transport gives with each request. */
export type RequestContext = {
	dappOrigin: string;
	chainId: number;
	announceError?: (error: RpcError) => void;
};

/**
 * What the handlers of one host share: what it was made with, the guards every family of methods
 * runs, and the two flags a connect holds. Made once per host by `createHostRequestHandler`.
 *
 * The guards are synchronous, and a handler calls them inline: several of them must run with no
 * `await` before the provider call that follows.
 */
export type HostContext = {
	readonly runtimes: WalletRuntimes;
	readonly requests: RequestStore;
	readonly grants: ConnectionGrants;
	/** wallet-api for `giano_inviteMember`; without it, the method is unsupported. */
	readonly invites?: HostInvites;
	/** wallet-api for the 'created' screen; without it, a connect that creates a wallet shows none. */
	readonly newPasskeys?: HostNewPasskeys;
	/** The brand put before an application's name for its user; without it, such names are ignored. */
	readonly appPasskeyBrand?: string;
	/** wallet-api for account selection; without it, applications' `loginHint` and `prompt` are ignored. */
	readonly accounts?: HostAccounts;
	/**
	 * Without account selection, checks the stored session before a connect offers to continue it.
	 * Without this either, any stored session is offered. Not used with `accounts`, which tells.
	 */
	readonly sessionRefused?: HostSessionRefused;
	/** True to serve `giano_reviewPendingMembers`; without it, the method is unsupported. */
	readonly pendingMembers: boolean;

	/**
	 * True while a connect reads who is signed in, before its screen. The screen is already the
	 * connect's: another request is refused, as it is once the connect screen shows, and cannot take
	 * the screen and make the connect fail.
	 */
	openingConnect: boolean;
	/**
	 * True from a connect's sign-in to the user's answer about its account, when the application
	 * expects one: `accountsChanged` is not relayed meanwhile (see the relay in `handler`).
	 */
	checkingAccount: boolean;

	/**
	 * WK-34: refuses an account method from an origin with no grant. The 4100 carries a marker
	 * that sets it apart from the others (a refused self-call, an ended session): only this one
	 * makes the connector drop its cached connection.
	 */
	readonly requireGrant: (dappOrigin: string) => void;
	/** Refuses a request that needs the screen while a connect is opening (see `openingConnect`). */
	readonly refuseWhileConnectOpens: () => void;
	/**
	 * One connect at a time, from its provider call to the end of its 'created' screen. Approving a
	 * consent frees the screen before the provider finishes, so a second connect could otherwise
	 * start meanwhile and clear or take the first one's new passkey (runtimes.takeRegistration).
	 * Resolves, once the connect before this one ended, with what releases this one.
	 */
	readonly acquireConnect: () => Promise<() => void>;
};

/**
 * Where a consent screen is shown from, as every request to the store ends: the application's
 * origin and the session's chain. The chain is material to the decision the user is making, so
 * every consent screen names it (MC-80) — by name, not by number (MC-81).
 */
export const screenOf = (
	runtime: WalletRuntime,
	dappOrigin: string,
): {
	dappOrigin: string;
	chainId: number;
	chainName: string;
	runtime: WalletRuntime;
} => ({
	dappOrigin,
	chainId: runtime.chainId,
	chainName: runtime.chainName,
	runtime,
});
