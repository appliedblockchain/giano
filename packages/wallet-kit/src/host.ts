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
import {
	createRequestStore,
	type RequestStore,
	SCREEN_KINDS,
	type ScreenKind,
} from "./requests";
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
	/** The wallet's own version, reported to the application in the handshake. */
	walletVersion: string;
	/**
	 * The request kinds this wallet UI renders (see {@link SCREEN_KINDS}). Required: the host raises
	 * a pending request for these kinds only, so a UI is never handed a request it would show as
	 * something else.
	 *
	 * A method whose screen is missing is refused with 4200: `eth_requestAccounts` without
	 * `connect`, a transaction without `transaction`, a signature without `sign`,
	 * `giano_openWalletManagement` without `manage`, `giano_inviteMember` without `invite`,
	 * `giano_reviewPendingMembers` without `pending-members`.
	 *
	 * A notice whose screen is missing is skipped:
	 * - without `created`, a connect that created a wallet returns with no naming step (openspec
	 *   passkey-naming-ux);
	 * - without `account-mismatch`, there is no account selection (openspec
	 *   account-selection-on-connect): an application's `loginHint` and `prompt` are ignored, and
	 *   the connect request carries no `offer.selection` and no `approveNewAccount`. Declare it
	 *   only when the connect screen renders those too;
	 * - without `refusal`, a refused connect is answered with its error directly.
	 */
	screens: readonly ScreenKind[];
	/**
	 * Accepts the name an application gives for its user (the connector's `passkeyUserName`): a
	 * passkey the connect creates is named `<brand> · <name>` (openspec app-passkey-names). Off by
	 * default: enable it only when the wallet's connect screen shows `offer.newPasskeyName`, so the
	 * user sees the name before the passkey is created.
	 */
	appPasskeyNames?: boolean;
	/**
	 * The wallet origin the links of `giano_inviteMember` point at. Defaults to this page's origin,
	 * which is the wallet origin when the host runs in the wallet's own page. Give the same value to
	 * the management controller.
	 */
	walletOrigin?: string;
};

/**
 * Checks the `screens` a wallet UI declared. Missing, or naming a kind the kit does not have, is
 * a mistake of the UI's code: it fails when the host is created, with the kinds in the message.
 */
function declaredScreens(screens: unknown): ReadonlySet<ScreenKind> {
	const kinds = SCREEN_KINDS.join(", ");
	if (!Array.isArray(screens)) {
		throw new Error(
			`createWalletHost: \`screens\` is required: the request kinds this wallet UI renders, from ${kinds}`,
		);
	}
	const known: ReadonlySet<unknown> = new Set(SCREEN_KINDS);
	const unknown = screens.filter((screen) => !known.has(screen));
	if (unknown.length > 0) {
		throw new Error(
			`createWalletHost: unknown screen ${unknown.map((screen) => JSON.stringify(screen)).join(", ")}; \`screens\` takes ${kinds}`,
		);
	}
	return new Set(screens as ScreenKind[]);
}

/**
 * Wires the popup transport to the Giano provider with a consent gate (WK-08):
 * - eth_requestAccounts → a 'connect' request; approval records the origin's connection grant, after
 *   an 'account-mismatch' request when the account is not the application's `loginHint`
 * - eth_sendTransaction → a 'transaction' request, carrying its one call
 * - wallet_sendCalls → checked (EIP-5792), then a 'transaction' request carrying every call
 * - personal_sign / eth_sign / eth_signTypedData_v4 → a 'sign' request
 * - giano_openWalletManagement → a 'manage' request (resolves when the view closes)
 * - giano_reviewPendingMembers → a 'pending-members' request
 * - a method whose screen the UI did not declare (`screens`) → refused with 4200
 * - giano_inviteMember → an 'invite' request; approval opens a member invite and returns its link
 * - account methods from an origin with no grant → 4100; eth_accounts → [] (WK-34)
 * - giano_restoreAccount → refused; the host alone calls it (WK-34)
 * - accountsChanged → relayed only to an origin with a grant (WK-34)
 * - everything else (read paths) forwards straight to the provider
 * All signing and credential work happens HERE, on the wallet origin — the dApp only
 * ever sees postMessage RPC. The host is headless: it never renders consent, it awaits
 * the decision the UI raises through the request's own actions: approve()/reject() for a
 * consent, close() for a notice (D7, WK-09).
 *
 * The chain is negotiated once per transport session, in the handshake (S1): every request
 * on the session is served by that chain's runtime, resolved lazily on first use (MC-44),
 * and there is no path by which a request reaches a different chain's runtime.
 */
export function createWalletHost({
	runtimes,
	config,
	walletVersion,
	screens: declared,
	appPasskeyNames = false,
	walletOrigin,
}: CreateWalletHostOptions): WalletHost {
	const screens = declaredScreens(declared);
	const requests = createRequestStore();

	let transport: TransportHost;
	const onRequest = createHostRequestHandler({
		runtimes,
		requests,
		grants: createConnectionGrants(),
		sendEvent: (event, data) => transport.sendEvent(event, data),
		screens,
		// What a screen reads from wallet-api is wired only with its screen.
		...(screens.has("invite")
			? { invites: createHostInvites(config.walletApiUrl, walletOrigin) }
			: {}),
		...(screens.has("created")
			? { newPasskeys: createHostNewPasskeys(config.walletApiUrl) }
			: {}),
		...(appPasskeyNames ? { appPasskeyBrand: config.branding.name } : {}),
		...(screens.has("account-mismatch")
			? { accounts: createHostAccounts(config.walletApiUrl) }
			: { sessionRefused: createHostSessionRefused(config.walletApiUrl) }),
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
