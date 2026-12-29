import {
	canonicalWalletMethod,
	invalidParamsReason,
	NOT_CONNECTED_REASON,
	RPC_ERRORS,
	TransportRpcError,
} from "@appliedblockchain/giano-wallet-transport";
import type { ConnectionGrants } from "../grants";
import { type RequestStore, SCREEN_KINDS, type ScreenKind } from "../requests";
import type { WalletRuntime, WalletRuntimes } from "../runtimes";
import {
	ACCOUNT_METHODS,
	type HostContext,
	INTERNAL_METHODS,
	isServedMethod,
	type RequestContext,
	screenOfMethod,
} from "./context";
import { handleConnect } from "./handlers/connect";
import { handleInvite } from "./handlers/invite";
import { handleManage } from "./handlers/manage";
import { handleOperation } from "./handlers/operation";
import { handleSignOutHandle } from "./handlers/sign-out";
import {
	type HostAccounts,
	type HostInvites,
	type HostNewPasskeys,
	type HostSessionRefused,
	INVITES_NOT_ENABLED_REASON,
} from "./wallet-api-adapters";

/** Provider events relayed to the dApp. */
const RELAYED_EVENTS = [
	"accountsChanged",
	"chainChanged",
	"disconnect",
] as const;

/** What an application is told (4200) when the wallet UI has no screen for its request. */
function noScreen(
	screen: ScreenKind,
	method: string,
): { message: string; data?: unknown } {
	switch (screen) {
		case "manage":
			return { message: "this wallet has no management screen" };
		case "pending-members":
			return {
				message:
					"this wallet has no screen for pending members; use giano_openWalletManagement",
			};
		case "invite":
			// The reason an application already reads for a wallet without invites.
			return {
				message: "this wallet does not support member invites",
				data: { reason: INVITES_NOT_ENABLED_REASON },
			};
		default:
			return {
				message: `${method} is not supported by this wallet: its UI has no '${screen}' screen`,
			};
	}
}

/** Answers one request of the application: what the transport calls for each. */
export type HostRequestHandler = (
	method: string,
	params: unknown,
	context: RequestContext,
) => Promise<unknown>;

/**
 * The transport-facing request handler, factored out of the host so the consent semantics are
 * testable without a live postMessage transport. Not part of the kit's public surface.
 *
 * It runs the guards every request passes, in order, then hands the request to the handler of its
 * family (`handlers/`): the sign-out handle, the management views, a member invite, the connect, or everything that
 * reaches the provider.
 */
export function createHostRequestHandler({
	runtimes,
	requests,
	grants,
	sendEvent,
	invites,
	newPasskeys,
	appPasskeyBrand,
	accounts,
	sessionRefused,
	screens: declaredScreens = SCREEN_KINDS,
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
	/** wallet-api for account selection; without it, applications' `loginHint` and `prompt` are ignored. */
	accounts?: HostAccounts;
	/**
	 * Without account selection, checks the stored session before a connect offers to continue it.
	 * Without this either, any stored session is offered. Not used with `accounts`, which tells.
	 */
	sessionRefused?: HostSessionRefused;
	/**
	 * The request kinds the wallet UI renders (see `createWalletHost`, which requires them). All of
	 * them when omitted, which only the kit's own tests do. A kind needs its screen AND what it
	 * reads from wallet-api: `created` needs `newPasskeys`, `account-mismatch` needs `accounts`,
	 * `invite` needs `invites`.
	 */
	screens?: Iterable<ScreenKind>;
}): HostRequestHandler {
	const screens: ReadonlySet<ScreenKind> = new Set(declaredScreens);
	// The origin this popup serves. The transport pins one origin per session, so the last
	// request's origin is the origin every relayed event goes to.
	let sessionOrigin: string | null = null;

	// One connect at a time (see HostContext.acquireConnect).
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

	const host: HostContext = {
		runtimes,
		requests,
		grants,
		invites,
		// A notice without its screen is skipped: the host then never reads what it would show.
		newPasskeys: screens.has("created") ? newPasskeys : undefined,
		appPasskeyBrand,
		accounts: screens.has("account-mismatch") ? accounts : undefined,
		sessionRefused,
		screens,
		openingConnect: false,
		checkingAccount: false,
		// WK-34: refuses an account method from an origin with no grant. The 4100 carries a marker
		// that sets it apart from the others (a refused self-call, an ended session): only this one
		// makes the connector drop its cached connection.
		requireGrant: (dappOrigin) => {
			if (grants.has(dappOrigin)) return;
			throw new TransportRpcError(
				RPC_ERRORS.UNAUTHORIZED,
				"This application is not connected to the wallet; request eth_requestAccounts first",
				{ reason: NOT_CONNECTED_REASON },
			);
		},
		refuseWhileConnectOpens: () => {
			if (!host.openingConnect) return;
			throw new TransportRpcError(
				RPC_ERRORS.INTERNAL,
				"another request is already pending",
			);
		},
		acquireConnect,
	};
	const { requireGrant } = host;

	// WK-34: accountsChanged carries the address, so it reaches the dApp only while the origin
	// holds a grant. The check runs when the event fires, not when the relay is wired: the
	// management view can sign in (and emit the address) for an origin that never connected.
	// A first connect emits before its grant is recorded, so that event is dropped too; the
	// dApp learns the accounts from the eth_requestAccounts result. So is the event of a connect
	// whose account is still to be compared with the expected one: the user may yet refuse it.
	const relay = (event: string, data: unknown) => {
		if (
			event === "accountsChanged" &&
			(host.checkingAccount ||
				!(sessionOrigin !== null && grants.has(sessionOrigin)))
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

	// Not an `async` function, on purpose: the promise it returns is the family handler's own, so
	// splitting the families out adds no step between a handler's last line and the answer. A guard
	// that throws answers with a rejected promise, as it would inside an `async` function.
	return (incomingMethod, params, context) => {
		try {
			sessionOrigin = context.dappOrigin;
			// B7: a former method name is the `giano_*` method it stands for, from here on. It is
			// replaced before any check, so it gets the same grant, consent and parameter checks, and
			// every screen and the provider see the one name.
			const method = canonicalWalletMethod(incomingMethod);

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
			// A name the wallet does not know is refused, and never passed on: before this it had no
			// grant or consent check and went to the chain's node as the application wrote it.
			if (!isServedMethod(method)) {
				throw new TransportRpcError(
					RPC_ERRORS.UNSUPPORTED_METHOD,
					`${method} is not supported by this wallet`,
				);
			}

			// B9: a method whose screen the wallet UI does not render is refused here, with the other
			// guards and before any of them can raise a request the UI would show as something else.
			// Synchronous: it adds no step between a check and the provider call.
			const screen = screenOfMethod(method);
			if (screen && !screens.has(screen)) {
				const { message, data } = noScreen(screen, method);
				throw new TransportRpcError(
					RPC_ERRORS.UNSUPPORTED_METHOD,
					message,
					data,
				);
			}

			// WK-34: the account is visible and usable only to an origin the user connected. These
			// checks run BEFORE the runtime is touched: a silent restore emits accountsChanged, and the
			// event relay would hand the address to the very origin being refused.
			if (method === "eth_accounts" && !grants.has(context.dappOrigin)) {
				return Promise.resolve([]);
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

			if (method === "giano_getSignOutHandle") {
				return handleSignOutHandle(host, runtime, method, params, context);
			}
			if (
				method === "giano_openWalletManagement" ||
				method === "giano_reviewPendingMembers"
			) {
				return handleManage(host, runtime, method, params, context);
			}
			if (method === "giano_inviteMember") {
				return handleInvite(host, runtime, method, params, context);
			}
			if (method === "eth_requestAccounts") {
				return handleConnect(host, runtime, method, params, context);
			}
			return handleOperation(host, runtime, method, params, context);
		} catch (error) {
			return Promise.reject(error);
		}
	};
}
