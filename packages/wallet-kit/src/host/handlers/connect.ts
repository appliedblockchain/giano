import type { ConnectChoice } from "@appliedblockchain/giano-wallet-core";
import {
	NOT_AN_OWNER_REASON,
	RPC_ERRORS,
	TransportRpcError,
} from "@appliedblockchain/giano-wallet-transport";
import {
	type AccountMismatchNotice,
	type ConsentDecision,
	type PasskeyCreatedNotice,
	type RefusalNotice,
	type SignedInAccount,
	toRpcError,
} from "../../requests";
import type { NewPasskeyRegistration, WalletRuntime } from "../../runtimes";
import {
	connectChoiceFor,
	connectOfferFor,
	withNewPasskeyName,
	withSelection,
} from "../connect-offer";
import { type HostContext, type RequestContext, screenOf } from "../context";
import { connectHintsOf, sameAddress } from "../params";
import type { HostAccounts } from "../wallet-api-adapters";

/** Resolves once the request on screen ends. Another one can take the screen first: check again. */
const screenEnds = (host: HostContext): Promise<void> =>
	new Promise((resolve) => {
		// Called at once with the request on screen, then at each change.
		const unsubscribe = host.requests.subscribe((pending) => {
			if (pending) return;
			unsubscribe();
			resolve();
		});
	});

/**
 * The 'created' screen, shown after a connect that created a wallet and before the application
 * hears back (the popup closes once it does). Naming is optional and never fails the connect. The
 * step offers no way into the management view: the application's request is still waiting, and
 * adding a device there can outlast the request's timeout, so a backup passkey is added later,
 * from Manage.
 */
const showNewPasskey = async (
	host: HostContext,
	runtime: WalletRuntime,
	dappOrigin: string,
	method: string,
	registered: NewPasskeyRegistration,
): Promise<void> => {
	const { newPasskeys, requests } = host;
	if (!newPasskeys) return;
	const notice: PasskeyCreatedNotice = {
		walletAddress: registered.walletAddress,
		credentialId: registered.credentialId,
		credential: await newPasskeys.credential(runtime, registered.credentialId),
		rename: (name) =>
			newPasskeys.rename(runtime, registered.credentialId, name),
	};
	await requests
		.requestConsent({
			kind: "created",
			notice,
			method,
			...screenOf(runtime, dappOrigin),
		})
		.catch(() => undefined);
};

/**
 * The 'account-mismatch' screen: the account just signed in with is not the one the application
 * expects. Resolves with the user's answer: "primary" tries another passkey, "alternative"
 * connects this account anyway. Rejects (4001) when they cancel. The connect no longer holds the
 * screen, and the user has already signed in, so this waits for another request's screen to end
 * instead of failing the connect.
 */
const askAboutAccount = async (
	host: HostContext,
	runtime: WalletRuntime,
	accounts: HostAccounts,
	dappOrigin: string,
	method: string,
	{ expected, address }: { expected: `0x${string}`; address: `0x${string}` },
): Promise<ConsentDecision> => {
	const { requests } = host;
	const current = await accounts.current(runtime);
	const notice: AccountMismatchNotice = {
		expected,
		account:
			current &&
			current !== "signed-out" &&
			sameAddress(current.address, address)
				? current
				: { address, credential: null },
	};
	// No await between the last check and taking the screen.
	while (requests.current) await screenEnds(host);
	return requests.requestConsent({
		kind: "account-mismatch",
		method,
		notice,
		...screenOf(runtime, dappOrigin),
	});
};

/**
 * `eth_requestAccounts`: the connect. The user chooses how to sign in on the connect screen, the
 * provider signs in, and the origin's grant is recorded once the account is established; with
 * account selection, an account other than the expected one is put to the user first, and a
 * connect that created a wallet ends on the 'created' screen.
 *
 * It needs no grant, and it is not an operation: the checks `handleOperation` makes do not apply
 * to it (the method table says so, and `test/host/dispatch.test.ts` holds the table to it).
 */
export async function handleConnect(
	host: HostContext,
	runtime: WalletRuntime,
	method: string,
	params: unknown,
	context: RequestContext,
): Promise<unknown> {
	const {
		runtimes,
		requests,
		grants,
		newPasskeys,
		appPasskeyBrand,
		accounts,
		sessionRefused: isSessionRefused,
		screens,
		refuseWhileConnectOpens,
		acquireConnect,
	} = host;
	// How a connect signs in, decided before the screen so it can label its buttons.
	const hints = connectHintsOf(accounts ? params : undefined);
	let sessionRefused = false;
	refuseWhileConnectOpens();
	let signedIn = !!runtime.injection.getSessionToken();
	let account: SignedInAccount | null = null;
	if (signedIn && (accounts || isSessionRefused)) {
		host.openingConnect = true;
		let current: Awaited<ReturnType<HostAccounts["current"]>> = null;
		try {
			if (accounts) current = await accounts.current(runtime);
			else if (await isSessionRefused?.(runtime)) current = "signed-out";
		} finally {
			host.openingConnect = false;
		}
		// A session wallet-api refuses is no session: the screen must not offer to continue it. An
		// application's signOut() leaves one here every time.
		if (current === "signed-out") {
			signedIn = false;
			sessionRefused = true;
		} else account = current;
	}
	const offer = connectOfferFor(signedIn);
	const connect = withNewPasskeyName(
		accounts ? withSelection(offer, account, hints) : offer,
		appPasskeyBrand,
		params,
	);
	const decision = await requests.requestConsent({
		kind: "connect",
		method,
		...screenOf(runtime, context.dappOrigin),
		offer: connect,
	});
	const releaseConnect = await acquireConnect();
	try {
		/**
		 * One sign-in of a connect. The user's choice travels with this connect alone, as its params:
		 * no other request on the injection (another chain's connect, a silent restore) can read or
		 * change it meanwhile. The application's own params for eth_requestAccounts are replaced, never
		 * passed on, so an application cannot choose for the user.
		 */
		const signIn = (connectChoice: ConnectChoice | null) => {
			// Only a registration made by this sign-in counts as the connect's new passkey.
			runtimes.takeRegistration?.();
			const request = {
				method: "eth_requestAccounts" as const,
				params: [{ connectChoice }],
			};
			// The name is outside the params, which an application could write in a wallet without this
			// host. Only for the action that creates a wallet, whose name the user saw.
			const passkeyName =
				connectChoice === "new" ? connect.newPasskeyName : undefined;
			return passkeyName !== undefined
				? runtime.provider.request(request, { passkeyName })
				: runtime.provider.request(request);
		};
		let result: unknown;
		try {
			// Held from the sign-in to the user's answer about its account (see relay).
			host.checkingAccount = hints.loginHint !== null;
			const choice = connectChoiceFor(connect, decision);
			// The provider can still hold the refused session's account, which it would give for
			// "existing" with no passkey prompt. The user chose to sign in, so it is replaced.
			result = await signIn(
				sessionRefused && choice === "existing" ? "other-passkey" : choice,
			);
			if (accounts && hints.loginHint) {
				// The user was already told, and chose to continue with the signed-in account.
				const accepted =
					decision === "primary" && connect.selection?.differentAccount
						? connect.selection.account?.address
						: undefined;
				for (;;) {
					const [address] = result as `0x${string}`[];
					if (
						!address ||
						sameAddress(address, hints.loginHint) ||
						(accepted && sameAddress(address, accepted))
					)
						break;
					// The browser lists every passkey of this site, so the user can pick another account's.
					// They hear it here, before the application does, and decide.
					const answer = await askAboutAccount(
						host,
						runtime,
						accounts,
						context.dappOrigin,
						method,
						{ expected: hints.loginHint, address },
					);
					if (answer === "alternative") break;
					result = await signIn("other-passkey");
				}
			}
		} catch (error) {
			const rpcError = toRpcError(error, runtime.injection.isWalletApiUrl);
			// The user approved and signed in, and the wallet still cannot connect: the passkey is not
			// an owner on this chain. The popup closes as soon as the application hears back, so the
			// user is told why first, on the wallet's own screen, and the application then gets the
			// typed refusal to record.
			// A wallet UI without the 'refusal' screen shows nothing: the application gets the
			// refusal directly.
			if (
				screens.has("refusal") &&
				(rpcError.data as { reason?: unknown } | undefined)?.reason ===
					NOT_AN_OWNER_REASON
			) {
				const notice: RefusalNotice = {
					reason: NOT_AN_OWNER_REASON,
					message: rpcError.message,
				};
				// If the user closes the window instead of pressing Close, or leaves it open until the
				// request times out, the application still gets this refusal, not a transport error.
				context.announceError?.({
					code: rpcError.code,
					message: rpcError.message,
					data: rpcError.data,
				});
				await requests
					.requestConsent({
						kind: "refusal",
						method,
						notice,
						...screenOf(runtime, context.dappOrigin),
					})
					.catch(() => undefined);
			}
			throw rpcError;
		}
		// The grant is recorded only once the user approved AND the account was established: a
		// cancelled passkey ceremony after the approval connects nothing.
		if (Array.isArray(result) && result.length > 0) {
			try {
				grants.grant(context.dappOrigin);
			} catch {
				// Never report a connection the storage did not keep (WK-34).
				throw new TransportRpcError(
					RPC_ERRORS.INTERNAL,
					"The wallet could not save the connection; try again",
				);
			}
			const registered = runtimes.takeRegistration?.() ?? null;
			if (registered && newPasskeys) {
				await showNewPasskey(
					host,
					runtime,
					context.dappOrigin,
					method,
					registered,
				);
			}
		}
		return result;
	} finally {
		host.checkingAccount = false;
		releaseConnect();
	}
}
