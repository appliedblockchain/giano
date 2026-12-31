import type { Hash, Hex } from "viem";
import {
	type PasskeyDevicePreference,
	resolvePasskeyDevicePreference,
	withPasskeyDevicePreference,
} from "../../passkey-device-preference";
import type { ChainType } from "../../provider";
import type { GianoProviderInjection } from "../injection";
import type { XYVector } from "../types";
import {
	fromBase64Url,
	serializeAuthenticationCredential,
	serializeRegistrationCredential,
	serializeUserOperation,
	toBase64Url,
} from "./serialization";
import {
	isSessionEndedError,
	SessionEndedError,
	type SessionEndReason,
} from "./session-ended-error";

export type CreateWalletApiInjectionOptions = {
	passkeyDevicePreference?: PasskeyDevicePreference;
	/** Base URL of the giano-wallet-api deployment, e.g. https://wallet.example.com/api */
	apiUrl: string;
	/** The client project's user id — the R6a binding point between app auth and credentials. */
	externalUserId: string;
	/**
	 * The name the authenticator shows for a new passkey in its picker (for example the brand). A
	 * function is called for each new passkey. It reaches the authenticator only: it is not
	 * sent to wallet-api, so the passkey has no label in wallet-api's registry until the user names
	 * it, and a wallet shows it by the device and browser it was added from until then.
	 */
	credentialName?: string | (() => string);
	/**
	 * The name a new passkey should carry in the browser's and the password manager's picker once its
	 * wallet is known, for example the brand and the shortened address. The provider asks the browser
	 * to rename the passkey after creating it, through the WebAuthn Signal API where offered. Like
	 * `credentialName`, it reaches the authenticator only, never wallet-api.
	 */
	walletName?: (walletAddress: Hex) => string;
	/**
	 * Called once wallet-api has registered a new passkey and its wallet, before the connect returns:
	 * the registry id of the credential and the wallet it is bound to. The wallet uses it to offer
	 * naming the passkey right away.
	 */
	onCredentialRegistered?: (registered: {
		credentialId: string;
		walletAddress: Hex;
	}) => void;
	/**
	 * Production hook: returns headers authorizing the ceremony-options call for this
	 * user (e.g. an admin-key-backed grant minted by the client project's backend).
	 * Not needed when the wallet-api runs with OPEN_REGISTRATION=true (demos).
	 */
	getRegistrationGrant?: () =>
		| Promise<Record<string, string>>
		| Record<string, string>;
	/** Called whenever a session token is issued or cleared — persist it if you want session resume. */
	onSessionChanged?: (token: string | null) => void;
	/**
	 * Called when authentication reveals the credential belongs to a DIFFERENT external user
	 * id than the one this injection was constructed with — which is what happens when a
	 * device signs in with a passkey created through a cross-device addition (WM-18): the
	 * device's own random id has never seen the credential, but the server knows whose it is.
	 * Persist the adopted id so later ceremonies and silent restores list the credential.
	 */
	onExternalUserIdChanged?: (externalUserId: string) => void;
	/**
	 * Called when wallet-api does not know the passkey a sign-in used (`unknown-credential`): for
	 * example one created on this device to join a wallet, whose addition the other device declined
	 * or let expire. The wallet uses it to stop offering that passkey as the device's own.
	 */
	onUnknownCredential?: () => void;
	/** Initial session token (e.g. restored from storage). */
	sessionToken?: string | null;
	/**
	 * Whether this device is known to hold a passkey of the user it stores (`externalUserId`): it
	 * registered one or signed in with one before. Persist that yourself (for example when
	 * `onSessionChanged` gives a token) and answer from it here. When your external user ids name
	 * your application's users, keep it per user.
	 *
	 * Read only without a `getRegistrationGrant`. wallet-api tells a caller with no registration
	 * grant nothing about an external user id: neither whether it has a wallet, nor its passkeys. So
	 * a connect with no choice and no session cannot learn from the server whether to sign in or to
	 * create a wallet, and decides from this: `true` signs in with whichever passkey the device
	 * holds, `false` creates a wallet. A `new` connect takes `true` to mean that the stored external
	 * user id is taken, and registers under a fresh one. Without this option the injection knows
	 * only what happened since it was created (an initial `sessionToken`, a sign-in, a
	 * registration), so a returning user who signed out and reloaded is treated as new, and their
	 * registration is refused (`already-registered`): give this, or pass a `connectChoice` from a
	 * screen where the user chooses.
	 */
	deviceHoldsPasskey?: () => boolean;
	/**
	 * Register every new wallet under a fresh random external user id, never the stored one. For a
	 * wallet whose external user ids are random and only namespace credentials (the passkey is the
	 * identity): a new wallet then never collides with a user that exists. Leave it unset when the
	 * external user id means something to your backend.
	 */
	freshUserIdForNewWallet?: boolean;
	fetch?: typeof fetch;
};

/**
 * How the next connect signs in. A valid session decides over `existing` and over no choice; `new`
 * and `other-passkey` replace it.
 * - `existing`: with any passkey this device holds for the wallet origin (a discoverable sign-in).
 *   The passkey names its own user and wallet, whatever user this device last knew.
 * - `new`: create a passkey and a new wallet, under a fresh external user id if the one this
 *   device holds already has a wallet, as far as the device or wallet-api can tell (see
 *   `deviceHoldsPasskey` and `freshUserIdForNewWallet`). Passed with the call (not through `setConnectChoice`), also
 *   when this device has a session: the new wallet's session replaces it once the passkey is
 *   registered.
 * - `other-passkey`: like `existing`, but also when this device has a session: the user chose a
 *   passkey other than the session's (a device holding passkeys of two wallets). The sign-in
 *   replaces the session.
 */
export type ConnectChoice = "existing" | "new" | "other-passkey";

export type WalletApiInjection = GianoProviderInjection & {
	/**
	 * @deprecated Pass the choice to the connect call instead: `eth_requestAccounts` with params
	 * `[{ connectChoice }]`, which reaches `getCredentialInfo({ connectChoice })`. A choice set here
	 * is one value shared by every request on the injection, so another request can read it while a
	 * connect runs. It still applies to a `getCredentialInfo` call that names no choice.
	 */
	setConnectChoice(choice: ConnectChoice | null): void;
	/** Current wallet-api session bearer token (null when signed out). */
	getSessionToken(): string | null;
	/** The external user id currently in force (may have been adopted at sign-in). */
	getExternalUserId(): string;
	logout(): Promise<void>;
	/**
	 * Signs out of every device (G5 R2): asks wallet-api to revoke every session of this user,
	 * then ends the session here whatever the answer. Resolves `false` when wallet-api could not
	 * confirm it, so the UI can say that other devices may still be signed in.
	 */
	logoutAll(): Promise<boolean>;
	/**
	 * The session's sign-out handle (openspec app-sign-out): a value that can end this one session
	 * and do nothing else, for the wallet to give to a connected application. Null when signed out,
	 * and when wallet-api has none to give: it is an older one, or it refuses the session. Rejects
	 * when wallet-api could not answer.
	 */
	getSignOutHandle(): Promise<string | null>;
	/**
	 * Ends the session because wallet-api refused it (401). The other clients that send the
	 * session on their own (management API, paymaster client, bundler transport) call this, so a
	 * refused session ends in one place whichever request found out. Given the token the refused
	 * request carried, it ends the session only if that is still the current one: a late 401 for
	 * a token a new sign-in has replaced ends nothing.
	 */
	onUnauthorized(token?: string): void;
	/**
	 * Whether `url` is this wallet-api's: the only place the session token is sent, and the only
	 * place whose 401 ends the session (G5). A bundler, paymaster service or RPC node configured
	 * elsewhere gets neither the token nor the power to sign the user out.
	 */
	isWalletApiUrl(url: string): boolean;
	/**
	 * A fetch that carries the session to wallet-api URLs and nothing else, and ends the session
	 * when wallet-api refuses the current token. For the clients that call wallet-api on their own
	 * (the bundler transport): one place decides where the token goes and what a 401 means.
	 */
	sessionFetch: typeof fetch;
	/** Subscribes to the session ending, for any reason. Returns the unsubscribe function. */
	onSessionEnded(listener: (reason: SessionEndReason) => void): () => void;
	/**
	 * Signs in with a DISCOVERABLE passkey — no allowCredentials, so the authenticator
	 * offers whatever resident credentials it holds for this RP. This is how a device that
	 * has never seen this wallet before (its credential was added through a cross-device
	 * pending addition) opens a session for it (WM-33): the server resolves the credential,
	 * scopes the session to its wallet, and this injection adopts the canonical external
	 * user id so ordinary flows work from then on.
	 */
	signInWithExistingPasskey(): Promise<{
		walletAddress: Hex;
		externalUserId: string;
		credentialId: string;
	}>;
};

/**
 * Asks the browser and the password manager to forget a passkey wallet-api refused to register,
 * through the WebAuthn Signal API where the browser offers it. Best effort: without it the passkey
 * stays on the device, signs in nowhere, and the user can delete it.
 */
function signalUnknownCredential(
	rpId: string | undefined,
	credentialId: string,
): void {
	if (!rpId) return;
	try {
		const signal = (
			globalThis as {
				PublicKeyCredential?: {
					signalUnknownCredential?: (options: {
						rpId: string;
						credentialId: string;
					}) => Promise<void>;
				};
			}
		).PublicKeyCredential?.signalUnknownCredential;
		void signal
			?.call(globalThis.PublicKeyCredential, { rpId, credentialId })
			?.catch(() => undefined);
	} catch {
		// Not offered, or refused: nothing else to do.
	}
}

/**
 * Reference implementation of the `GianoProviderInjection` seam backed by the
 * giano-wallet-api service: full server-side @simplewebauthn verification, DB-backed
 * credentials and sessions, and policied user-operation relay — replacing the demo's
 * in-memory, unauthenticated storage API.
 *
 * The seam already passes complete `PublicKeyCredential` objects, so this is a pure
 * client of the existing interface — no connector/provider changes required.
 */
export function createWalletApiInjection(
	options: CreateWalletApiInjectionOptions,
): WalletApiInjection {
	const {
		apiUrl,
		credentialName = "Giano Passkey",
		getRegistrationGrant,
		onSessionChanged,
		onExternalUserIdChanged,
		onUnknownCredential,
		deviceHoldsPasskey,
		freshUserIdForNewWallet = false,
		walletName,
		onCredentialRegistered,
		fetch: fetchImpl = globalThis.fetch.bind(globalThis),
	} = options;
	const preference = resolvePasskeyDevicePreference(
		options.passkeyDevicePreference,
	);
	const base = apiUrl.replace(/\/$/, "");

	let sessionToken: string | null = options.sessionToken ?? null;
	// Mutable: authentication may reveal the credential's canonical external user id (a
	// credential bound to this wallet on another device), which this injection then adopts.
	let externalUserId = options.externalUserId;

	// What this injection saw for itself: a session, so a sign-in or a registration on this device,
	// or wallet-api refusing a registration because the stored user exists.
	let knownHere = sessionToken !== null;
	/**
	 * Whether the user this device stores is a returning one, as far as the device can tell.
	 * wallet-api does not say it to a caller with no registration grant. With a grant it does, and
	 * its answer decides alone.
	 */
	const returning = (): boolean => {
		if (getRegistrationGrant) return false;
		if (knownHere) return true;
		try {
			return deviceHoldsPasskey?.() ?? false;
		} catch {
			return false;
		}
	};

	const setSession = (token: string | null) => {
		sessionToken = token;
		if (token !== null) knownHere = true;
		onSessionChanged?.(token);
	};

	const endedListeners = new Set<(reason: SessionEndReason) => void>();
	/** The one way a session ends here: the token goes from memory and storage, then listeners hear why. */
	const endSession = (reason: SessionEndReason) => {
		if (sessionToken === null) return;
		setSession(null);
		for (const listener of endedListeners) listener(reason);
	};

	/** A 401 for `token`: the session ends only if that token is still the one in use. */
	const unauthorized = (token?: string) => {
		if (token !== undefined && token !== sessionToken) return;
		endSession("unauthorized");
	};

	const isWalletApiUrl = (url: string): boolean => {
		try {
			// A relative apiUrl ('/api', proxied same-origin) resolves against the page.
			const origin = globalThis.location?.origin ?? "http://localhost";
			const root = new URL(`${base}/`, origin);
			const target = new URL(url, origin);
			return (
				target.origin === root.origin &&
				target.pathname.startsWith(root.pathname)
			);
		} catch {
			return false;
		}
	};

	const sessionFetch: typeof fetch = async (input, init) => {
		const url =
			typeof input === "string"
				? input
				: input instanceof URL
					? input.href
					: input.url;
		if (!isWalletApiUrl(url)) return fetchImpl(input, init);
		const sent = sessionToken;
		const headers = new Headers(init?.headers);
		if (sent) headers.set("authorization", `Bearer ${sent}`);
		const response = await fetchImpl(input, { ...init, headers });
		if (response.status === 401 && sent !== null) unauthorized(sent);
		return response;
	};

	const adoptExternalUserId = (id: string | undefined) => {
		if (id && id !== externalUserId) {
			externalUserId = id;
			onExternalUserIdChanged?.(id);
		}
	};

	async function api<T>(
		path: string,
		init: RequestInit & { auth?: boolean } = {},
	): Promise<T> {
		// Only declare JSON when there IS a body: Fastify refuses an empty body that claims to be
		// JSON (400), which is how the bodyless logout calls used to fail without anyone noticing.
		const headers: Record<string, string> = {
			...(init.body !== undefined
				? { "content-type": "application/json" }
				: {}),
			...(init.headers as Record<string, string> | undefined),
		};
		const sent = sessionToken;
		if (init.auth) {
			if (!sent)
				throw new Error(
					`wallet-api: ${path} requires a session — sign in first`,
				);
			headers.authorization = `Bearer ${sent}`;
		}
		const response = await fetchImpl(`${base}${path}`, { ...init, headers });
		if (response.status === 401 && init.auth) {
			// A sign-in replaced the session while this was in flight: the old token's refusal says
			// nothing about the new one, which carries on.
			if (sent !== sessionToken)
				throw new Error(
					`wallet-api: ${path} was sent with a session that has since been replaced; try again`,
				);
			// wallet-api refused the session: it is idle, expired, capped out or revoked, and no
			// retry brings it back. Drop it so the next request asks for a sign-in (G5).
			endSession("unauthorized");
			throw new SessionEndedError();
		}
		if (!response.ok) {
			let message = `${response.status}`;
			let code: string | undefined;
			try {
				const body = (await response.json()) as {
					message?: string;
					error?: string;
				};
				message = body.message ?? body.error ?? message;
				code = body.error;
			} catch {
				// non-JSON error body
			}
			// The machine-readable code rides on the error, for callers that act on one reason, and the
			// HTTP status, for those that tell an outage or a rate limit from a refusal.
			throw Object.assign(new Error(`wallet-api ${path} failed: ${message}`), {
				code,
				status: response.status,
			});
		}
		return (await response.json()) as T;
	}

	/**
	 * wallet-api's sign-in check. A passkey it does not know is reported to `onUnknownCredential`
	 * before the error goes on, whichever sign-in path asked.
	 */
	async function verifyAuthentication<T>(
		credential: PublicKeyCredential,
	): Promise<T> {
		try {
			return await api<T>("/v1/webauthn/authentication/verify", {
				method: "POST",
				body: JSON.stringify({
					response: serializeAuthenticationCredential(credential),
				}),
			});
		} catch (error) {
			if ((error as { code?: string }).code === "unknown-credential")
				onUnknownCredential?.();
			throw error;
		}
	}

	/**
	 * The credential and wallet of the current session. Null when there is no usable session: none,
	 * or wallet-api refuses it (401). "unknown" when wallet-api could not answer (a network error, a
	 * 5xx, a malformed answer).
	 *
	 * Read without ending the session on a 401: this runs inside a connect or a restore, where the
	 * user is signing in anyway and the new session replaces the old token. Ending it here would
	 * show "your session ended" in the middle of that sign-in. Any later call that carries the
	 * refused token still ends the session (G5).
	 */
	async function sessionAccount(): Promise<
		{ credentialId: string; walletAddress: Hex } | null | "unknown"
	> {
		const token = sessionToken;
		if (!token) return null;
		try {
			const response = await fetchImpl(`${base}/v1/me`, {
				headers: { authorization: `Bearer ${token}` },
			});
			if (response.status === 401) return null;
			if (!response.ok) return "unknown";
			const me = (await response.json()) as {
				credentialId?: unknown;
				walletAddress?: unknown;
			};
			return typeof me.credentialId === "string" &&
				typeof me.walletAddress === "string"
				? {
						credentialId: me.credentialId,
						walletAddress: me.walletAddress as Hex,
					}
				: "unknown";
		} catch {
			return "unknown";
		}
	}

	let connectChoice: ConnectChoice | null = null;
	/**
	 * The fresh external user id each "new wallet" connect registers under, keyed by the challenge it
	 * was issued with. It is adopted only once that passkey is registered (onCredentialCreated): a
	 * cancelled prompt must not leave the device with an id that has no wallet. Keyed by challenge,
	 * not one shared value, so another request meanwhile (a silent restore on another chain) cannot
	 * lose or change it.
	 */
	const pendingUserIds = new Map<string, string>();
	/** Enough for every prompt a user can have open; older entries belong to abandoned connects. */
	const MAX_PENDING_USER_IDS = 8;

	/**
	 * `userExists` and `credentialIds` say something only to a caller the tenant's backend vouches
	 * for (a registration grant), and on a wallet-api older than the one that stopped telling
	 * everyone else. Otherwise they are `false` and empty whoever the user is, or absent.
	 */
	type Options = {
		kind: string;
		challenge: string;
		rpId?: string;
		userExists?: boolean;
		credentialIds?: string[];
	};
	/** The RP ID each registration challenge was issued for, to name an orphaned passkey to the browser. */
	const registrationRpIds = new Map<string, string>();
	const ceremonyOptions = async (body: Record<string, unknown>) => {
		const grantHeaders = getRegistrationGrant
			? await getRegistrationGrant()
			: {};
		return api<Options>("/v1/webauthn/options", {
			method: "POST",
			headers: grantHeaders,
			body: JSON.stringify({ externalUserId, ...body }),
		});
	};
	/** A sign-in challenge bound to no user: whichever passkey answers names its own user. */
	const discoverableChallenge = async () =>
		fromBase64Url(
			(await ceremonyOptions({ kind: "authentication", discoverable: true }))
				.challenge,
		);

	/**
	 * A registration challenge for a fresh external user id. The id is kept apart until the passkey
	 * is registered, so a cancelled prompt leaves the stored id as it was.
	 */
	const freshRegistration = async () => {
		const fresh = globalThis.crypto.randomUUID().replace(/-/g, "");
		const result = await ceremonyOptions({
			kind: "registration",
			externalUserId: fresh,
		});
		pendingUserIds.set(result.challenge, fresh);
		if (pendingUserIds.size > MAX_PENDING_USER_IDS) {
			const [oldest] = pendingUserIds.keys();
			pendingUserIds.delete(oldest);
		}
		return registration(result);
	};
	const registration = (result: Options) => {
		if (result.rpId) {
			registrationRpIds.set(result.challenge, result.rpId);
			if (registrationRpIds.size > MAX_PENDING_USER_IDS) {
				const [oldest] = registrationRpIds.keys();
				registrationRpIds.delete(oldest);
			}
		}
		return {
			credentialId: null,
			challenge: fromBase64Url(result.challenge),
		};
	};

	return {
		setConnectChoice: (choice) => {
			connectChoice = choice;
		},
		getSessionToken: () => sessionToken,
		getExternalUserId: () => externalUserId,

		signInWithExistingPasskey: async () => {
			// Discoverable, and bound to no user: the passkey this device holds may belong to a user
			// other than the one it last knew (a passkey added from another device, WM-18).
			const options_ = await ceremonyOptions({
				kind: "authentication",
				discoverable: true,
			});
			// No allowCredentials: the authenticator surfaces its resident credentials for this
			// RP, which is the only way a device can use a credential the local storage has
			// never heard of. The single passkey prompt IS the ceremony.
			const credential = (await navigator.credentials.get(
				withPasskeyDevicePreference(
					{
						publicKey: {
							challenge: fromBase64Url(options_.challenge) as BufferSource,
							userVerification: "required" as const,
						},
					},
					preference,
				),
			)) as PublicKeyCredential | null;
			if (!credential) throw new Error("no passkey was selected");
			const result = await verifyAuthentication<{
				walletAddress: Hex;
				externalUserId: string;
				credentialId: string;
				session: { token: string };
			}>(credential);
			setSession(result.session.token);
			adoptExternalUserId(result.externalUserId);
			return {
				walletAddress: result.walletAddress,
				externalUserId: result.externalUserId,
				credentialId: result.credentialId,
			};
		},

		logout: async () => {
			const token = sessionToken;
			if (!token) return;
			// The revoke starts BEFORE the session ends here: a session-ended listener may navigate
			// away on "logout", which would cancel a request started after it and leave the token
			// valid on the server. keepalive lets the request finish even if the page unloads.
			// Its answer is ignored: a 401 means the session had already ended there (removing the
			// passkey in use revokes it, WM-30), which is no reason to report the logout as a session
			// wallet-api refused.
			const revoked = fetchImpl(`${base}/v1/sessions/logout`, {
				method: "POST",
				headers: { authorization: `Bearer ${token}` },
				keepalive: true,
			}).catch(() => undefined);
			endSession("logout");
			await revoked;
		},

		logoutAll: async () => {
			if (!sessionToken) return false;
			const confirmed = await api<{ ok: true }>("/v1/sessions/logout-all", {
				method: "POST",
				auth: true,
			}).then(
				() => true,
				() => false,
			);
			endSession("logout-all");
			return confirmed;
		},

		getSignOutHandle: async () => {
			if (!sessionToken) return null;
			return api<{ handle: string }>("/v1/sessions/sign-out-handle", {
				method: "POST",
				auth: true,
			}).then(
				({ handle }) => handle,
				(error) => {
					if (
						isSessionEndedError(error) ||
						(error as { status?: number }).status === 404
					)
						return null;
					throw error;
				},
			);
		},

		onUnauthorized: unauthorized,
		isWalletApiUrl,
		sessionFetch,

		onSessionEnded: (listener) => {
			endedListeners.add(listener);
			return () => endedListeners.delete(listener);
		},

		getNameForCredential: () =>
			typeof credentialName === "function" ? credentialName() : credentialName,

		...(walletName
			? { getNameForWallet: (walletAddress: Hex) => walletName(walletAddress) }
			: {}),

		getCredentialInfo: async (options) => {
			// This call's own choice; the deprecated shared one only when the caller named none.
			const choice =
				options?.connectChoice !== undefined
					? options.connectChoice
					: connectChoice;
			// A user can hold several credentials, one per device (WM-35), and this device holds only
			// some of them. With a session, the session names the credential this device signed in
			// with and the wallet it acts for, whatever external user id this device stores: falling
			// back to that user's list would connect to the address derived from someone else's key.
			// The challenge is discoverable for the same reason: one bound to the stored user would
			// refuse the session's credential when the two differ.
			// The user asked for another passkey than the session's: the browser lists every passkey
			// this device holds for the wallet origin, and the sign-in replaces the session.
			if (choice === "other-passkey") {
				return {
					credentialId: "user-pick" as const,
					challenge: await discoverableChallenge(),
				};
			}
			// A user who chose a new wallet gets one whoever is signed in: a new user in a browser where
			// someone else used the wallet must not end up in that person's wallet. Only for this call's
			// own choice: under the shared one, a silent restore would lose the session's account.
			const session =
				options?.connectChoice === "new" ? null : await sessionAccount();
			if (session !== null && session !== "unknown") {
				return {
					credentialId: fromBase64Url(session.credentialId),
					challenge: await discoverableChallenge(),
					address: session.walletAddress,
				};
			}

			// The session could not be read: rather than block every sign-in until the user logs out,
			// let the authenticator offer the passkeys it holds, and the sign-in name the wallet. A
			// silent restore cannot use this (it returns no account for "user-pick"), so it never
			// guesses a credential. A user who chose to create a new wallet goes on to create it.
			if (
				choice === "existing" ||
				(session === "unknown" && choice !== "new")
			) {
				// The authenticator offers every passkey it holds for the wallet origin, and the one
				// the user picks names its own wallet at sign-in (onCredentialSignedIn).
				return {
					credentialId: "user-pick" as const,
					challenge: await discoverableChallenge(),
				};
			}

			if (choice === "new") {
				// A new wallet needs a user of its own: wallet-api refuses a passkey added to an
				// existing user outside a pending addition, and with no registration grant it refuses
				// only once the passkey exists (registration/verify). So the stored id is not used
				// when the device knows it is taken.
				if (freshUserIdForNewWallet || returning()) return freshRegistration();
				const result = await ceremonyOptions({});
				// Said only to a vouched caller, and by an older wallet-api.
				if (result.userExists) return freshRegistration();
				return registration(
					result.kind === "registration"
						? result
						: await ceremonyOptions({ kind: "registration" }),
				);
			}

			// No choice made, and no session to name the wallet.
			const result = await ceremonyOptions({});
			// A vouched caller, or an older wallet-api, is told the stored user's credentials: offer
			// them all and let the authenticator present the ones it holds; the sign-in then names
			// the wallet (onCredentialSignedIn).
			const [only, ...others] = result.credentialIds ?? [];
			if (only) {
				return {
					credentialId:
						others.length === 0
							? fromBase64Url(only)
							: (result.credentialIds ?? []).map(fromBase64Url),
					challenge: fromBase64Url(result.challenge),
				};
			}
			// A sign-in challenge that names no credential: any passkey the device holds answers it.
			if (result.kind === "authentication") {
				return {
					credentialId: "user-pick" as const,
					challenge: fromBase64Url(result.challenge),
				};
			}
			// wallet-api named no credential: the user has none, or it does not say. A device known to
			// hold a passkey signs in with it, so a returning user is never given a second wallet. A
			// silent restore gets no account from this, as for any "user-pick".
			if (returning()) {
				return {
					credentialId: "user-pick" as const,
					challenge: await discoverableChallenge(),
				};
			}
			// Nothing says this user was here before: a new wallet.
			return freshUserIdForNewWallet
				? freshRegistration()
				: registration(result);
		},

		onCredentialCreated: async (_name, challenge, credential) => {
			// No credentialName: the name given to the authenticator is for its picker (the brand),
			// not a label for the user. Until the user names it, a wallet shows a passkey by the device
			// and browser it was added from, as it does for a passkey added from another device.
			// The user this passkey's own challenge was issued for, whatever ran in between.
			const challengeKey = toBase64Url(challenge as ArrayBuffer);
			const registeringAs = pendingUserIds.get(challengeKey) ?? externalUserId;
			const rpId = registrationRpIds.get(challengeKey);
			registrationRpIds.delete(challengeKey);
			const result = await api<{
				walletAddress: Hex;
				credentialId: string;
				session: { token: string };
			}>("/v1/webauthn/registration/verify", {
				method: "POST",
				body: JSON.stringify({
					externalUserId: registeringAs,
					response: serializeRegistrationCredential(credential),
				}),
			}).catch((error: unknown) => {
				if ((error as { code?: string }).code === "already-registered") {
					// The stored user exists, which wallet-api says to a caller with no registration
					// grant only here, once the passkey was created. Remember it, so the next connect
					// signs in, or creates under a fresh id, instead of failing the same way. The
					// passkey just created belongs to no wallet: ask the browser to drop it.
					if (registeringAs === externalUserId) knownHere = true;
					signalUnknownCredential(rpId, credential.id);
				}
				throw error;
			});
			// Registered: the new wallet's user is now this device's user.
			adoptExternalUserId(registeringAs);
			pendingUserIds.delete(challengeKey);
			setSession(result.session.token);
			try {
				onCredentialRegistered?.({
					credentialId: result.credentialId,
					walletAddress: result.walletAddress,
				});
			} catch {
				// A listener's failure is not the registration's: the passkey and wallet exist.
			}
			// Phase 2: no server-side wallet deployment — returning null lets the provider
			// keep the counterfactual first-userop factory/factoryData deployment path.
			return null;
		},

		onCredentialSignedIn: async (credential) => {
			const result = await verifyAuthentication<{
				verified: boolean;
				walletAddress?: Hex;
				externalUserId?: string;
				session: { token: string };
			}>(credential);
			setSession(result.session.token);
			adoptExternalUserId(result.externalUserId);
			if (!result.verified) return false;
			// The wallet the credential is bound to. A credential added from another device derives
			// a different, empty account, so the provider must not derive it (WM-15).
			return result.walletAddress ?? true;
		},

		snapshotSession: () => {
			const token = sessionToken;
			const userId = externalUserId;
			return () => {
				const replacement = sessionToken;
				if (replacement === token && externalUserId === userId) return;
				// The sign-in's own session names a wallet the provider never connected: revoke it
				// on the server too, so the token can't be reused, and put the previous one back.
				if (replacement !== null && replacement !== token) {
					void fetchImpl(`${base}/v1/sessions/logout`, {
						method: "POST",
						headers: { authorization: `Bearer ${replacement}` },
						keepalive: true,
					}).catch(() => undefined);
				}
				setSession(token);
				if (externalUserId !== userId) {
					externalUserId = userId;
					onExternalUserIdChanged?.(userId);
				}
			};
		},

		getPublicKeyByCredentialId: async (rawId): Promise<XYVector> => {
			const credentialId = encodeURIComponent(toBase64Url(rawId));
			const result = await api<{ x: Hex; y: Hex }>(
				`/v1/me/credentials/${credentialId}/public-key`,
				{ auth: true },
			);
			return { x: result.x, y: result.y };
		},

		onCredentialKey: async () => {
			// The server already derived and stored the public key during registration verify.
		},

		// Layout: id(16) ‖ factory(20) ‖ chainType(1) = 37 bytes. Deliberately NO chain id
		// (MC-78): the credential is valid on every served chain, and the handle is written
		// into the authenticator at registration and can never be rewritten — a chain stamped
		// in would be misleading by construction.
		encodeUserId: (
			id: string,
			factoryAddress: string,
			chainType: ChainType,
		) => {
			const strip = (hex: string) => hex.replace(/^0x/, "");
			const pad = (hex: string, bytes: number) =>
				strip(hex).padStart(bytes * 2, "0");
			const packed =
				pad(id, 16) + pad(factoryAddress, 20) + pad(chainType.toString(16), 1);
			const out = new Uint8Array(packed.length / 2);
			for (let i = 0; i < out.length; i++)
				out[i] = parseInt(packed.slice(i * 2, i * 2 + 2), 16);
			return out;
		},

		decodeUserId: (userId: BufferSource) => {
			const bytes =
				userId instanceof Uint8Array
					? userId
					: new Uint8Array(userId as ArrayBuffer);
			const hex = (slice: Uint8Array) =>
				Array.from(slice, (b) => b.toString(16).padStart(2, "0")).join("");
			const idHex = hex(bytes.slice(0, 16));
			return {
				userId: [
					idHex.slice(0, 8),
					idHex.slice(8, 12),
					idHex.slice(12, 16),
					idHex.slice(16, 20),
					idHex.slice(20),
				].join("-"),
				walletFactoryAddress: `0x${hex(bytes.slice(16, 36))}`,
				chainType: parseInt(hex(bytes.slice(36, 37)), 16) as ChainType,
			};
		},

		submitUserOperation: async (signedUserOp, chainId): Promise<Hash> => {
			const result = await api<{ userOperationHash: Hash }>("/v1/userops", {
				method: "POST",
				auth: true,
				// chainId names the chain the op was signed for; the backend validates it against
				// its closed registry and computes the hash from the RESOLVED chain (MC-51, MC-57).
				body: JSON.stringify({
					chainId,
					userOperation: serializeUserOperation(
						signedUserOp as unknown as Record<string, unknown>,
					),
				}),
			});
			return result.userOperationHash;
		},
	};
}
