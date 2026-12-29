import { TransportHost } from "@appliedblockchain/giano-wallet-transport";
import type { WalletConfig } from "./config";
import { createConnectionGrants } from "./grants";
import { createHostRequestHandler } from "./host/handler";
import {
	createHostAccounts,
	createHostInvites,
	createHostNewPasskeys,
	createHostSessionRefused,
} from "./host/wallet-api-adapters";
import { createRequestStore, type RequestStore } from "./requests";
import type { WalletRuntimes } from "./runtimes";

// The host is split by concern under `host/`: the request handler and its guards (`handler`), one
// handler per family of methods (`handlers/`), what the host needs of wallet-api
// (`wallet-api-adapters`), and the pure reading of params and connect offers. This file is the
// host itself, and the one place the rest of the kit and its tests import the host from.
export { createHostRequestHandler } from "./host/handler";
export {
	ACCOUNT_READ_TIMEOUT_MS,
	createHostAccounts,
	createHostInvites,
	createHostNewPasskeys,
	createHostSessionRefused,
	type HostAccounts,
	type HostInvites,
	type HostNewPasskeys,
	type HostSessionRefused,
	INVITES_NOT_ENABLED_REASON,
	NEW_PASSKEY_READ_TIMEOUT_MS,
} from "./host/wallet-api-adapters";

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
