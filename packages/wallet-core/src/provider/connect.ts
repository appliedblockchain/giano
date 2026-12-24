import { v4 as uuidv4 } from "uuid";
import { type Address, concatHex, type Hex, toHex } from "viem";
import type { SmartAccount } from "viem/account-abstraction";
import {
	createWebAuthnCredential,
	toWebAuthnAccount,
} from "viem/account-abstraction";
import type { GianoSmartAccountImplementation } from "../account";
import {
	connectGianoSmartAccount,
	GianoAccountOwnerError,
	signInWithWebAuthn,
	toGianoSmartAccount,
} from "../account";
import { ensureSmartAccountIsDeployed } from "../account/deployment";
import { toHexChainId } from "../encoding";
import type { GianoLogger } from "../logger";
import { parseP256PublicKey } from "../management/p256-public-key";
import {
	type PasskeyDevicePreference,
	passkeyCredentialCreate,
	type passkeyCredentialGet,
} from "../passkey-device-preference";
import {
	DEFAULT_RESIDENT_KEY_REQUIREMENT,
	DEFAULT_USER_VERIFICATION_REQUIREMENT,
	type GianoProviderInjection,
} from "../provider-injection";
import { toBase64Url } from "../provider-injection/wallet-api/serialization";
import { signalPasskeyName } from "../signal-passkey-name";
import { ChainType } from "./chain-type";
import type { ChainAccessors, ProviderState } from "./state";
import type { Emit } from "./types";

/**
 * The connect choice an `eth_requestAccounts` call carries: params `[{ connectChoice }]`, which the
 * wallet host sets from the user's button on the connect screen and never takes from an
 * application. Anything else is no choice.
 */
function connectChoiceOf(
	params: unknown,
): "existing" | "new" | "other-passkey" | null {
	if (!Array.isArray(params)) return null;
	const [first] = params as unknown[];
	if (typeof first !== "object" || first === null) return null;
	const { connectChoice } = first as { connectChoice?: unknown };
	return connectChoice === "existing" ||
		connectChoice === "new" ||
		connectChoice === "other-passkey"
		? connectChoice
		: null;
}

/**
 * The passkey name of {@link GianoConnectOptions}, or null when the wallet gave none. Read from the
 * second argument of `request` alone: a name in the params is an application's, and is ignored.
 */
function passkeyNameOf(options: unknown): string | null {
	if (typeof options !== "object" || options === null) return null;
	const { passkeyName } = options as { passkeyName?: unknown };
	return typeof passkeyName === "string" && passkeyName !== ""
		? passkeyName
		: null;
}
/**
 * The two ways a provider gets its account: the connect ceremony (`eth_requestAccounts`), which
 * signs in with a passkey or creates one, and the silent restore (`giano_restoreAccount`), which
 * rebuilds the account from the stored key with no prompt.
 */
export function createConnectMethods({
	state,
	injection,
	preference,
	getFn,
	logger,
	emit,
	clearStaticSignatures,
	sendTransaction,
	requireChain,
	requireClient,
	requireFactoryAddress,
}: {
	state: ProviderState;
	injection: GianoProviderInjection;
	preference: PasskeyDevicePreference;
	getFn: ReturnType<typeof passkeyCredentialGet>;
	logger: GianoLogger;
	emit: Emit;
	/** Drops the authenticated-read signatures cached for the account held before. */
	clearStaticSignatures: () => void;
	/** The provider's `eth_sendTransaction`, which deploys a new account. */
	sendTransaction: Parameters<typeof ensureSmartAccountIsDeployed>[2];
} & Pick<
	ChainAccessors,
	"requireChain" | "requireClient" | "requireFactoryAddress"
>) {
	/**
	 * Once a new passkey's wallet is known, asks the browser to show the passkey under the name the
	 * injection gives that wallet: a first passkey was created before its wallet existed. Best effort
	 * and not awaited, so a browser without the Signal API, or a refusal, never holds up or fails the
	 * connect. The handle is the new credential's own, so no other passkey is renamed.
	 */
	const renameNewPasskey = (userHandle: BufferSource, walletAddress: Hex) => {
		const nameFor = injection.getNameForWallet;
		// The relying party the credential was created for: ox's default, as no rp is passed.
		const rpId = (
			globalThis as { window?: { location?: { hostname?: string } } }
		).window?.location?.hostname;
		if (!nameFor || !rpId) return;
		const handle =
			userHandle instanceof ArrayBuffer
				? new Uint8Array(userHandle)
				: new Uint8Array(
						userHandle.buffer,
						userHandle.byteOffset,
						userHandle.byteLength,
					);
		void Promise.resolve()
			.then(() => nameFor.call(injection, walletAddress))
			.then((name) =>
				signalPasskeyName({ rpId, userId: toBase64Url(handle), name }),
			)
			.then(
				(accepted) =>
					logger.debug(
						accepted
							? "Asked the browser to rename the new passkey"
							: "The browser does not rename passkeys (no Signal API)",
					),
				(error) => logger.debug("Could not name the new passkey:", error),
			);
	};

	const restoreAccount = async (): Promise<Address[]> => {
		if (state.smartAccount) {
			return [await state.smartAccount.getAddress()];
		}
		try {
			const credentialInfo = await injection.getCredentialInfo();
			// Only a single stored credential can be restored silently; anything else
			// (none registered, an explicit user-pick, or an ambiguous list) needs the
			// full sign-in ceremony via eth_requestAccounts.
			const { credentialId } = credentialInfo;
			const rawId = Array.isArray(credentialId)
				? credentialId.length === 1
					? credentialId[0]
					: null
				: credentialId === null || credentialId === "user-pick"
					? null
					: credentialId;
			if (!rawId) {
				return [];
			}

			// Rebuild from the stored public key using the persisted wallet-api session.
			// No `navigator.credentials.get` here — the only passkey prompt happens later,
			// when a user operation or message is actually signed.
			const { x, y } = await injection.getPublicKeyByCredentialId(
				rawId as ArrayBuffer,
			);
			if (x === toHex(0, { size: 32 })) {
				// wallet-api has no public key for this credential (or the session is invalid)
				return [];
			}

			state.smartAccount = await connectGianoSmartAccount({
				client: requireClient(),
				owner: toWebAuthnAccount({
					getFn,
					credential: {
						id: toBase64Url(rawId as ArrayBuffer),
						publicKey: concatHex([x, y]),
					},
				}),
				factoryAddress: requireFactoryAddress(),
				address: credentialInfo.address,
			});

			const smartAccountAddress = await state.smartAccount.getAddress();
			emit("connect", { chainId: toHexChainId(requireChain().id) });
			emit("accountsChanged", [smartAccountAddress]);
			return [smartAccountAddress];
		} catch (error) {
			// A passkey that does not own the requested account is a wrong address from the
			// integrator, not a session that needs a sign-in, so it is reported, not swallowed.
			if (error instanceof GianoAccountOwnerError) {
				throw error;
			}
			// Best-effort: any failure (expired session, network, unknown credential) just
			// means "not restorable silently" — the caller should fall back to a sign-in.
			logger.warn("giano_restoreAccount: silent restore failed", error);
			state.smartAccount = null;
			return [];
		}
	};

	const requestAccounts = async (
		params?: unknown,
		options?: unknown,
	): Promise<Address[]> => {
		// The wallet host passes the user's connect choice with this one call (see
		// connectChoiceOf); a request with none gets the default.
		const connectChoice = connectChoiceOf(params);
		// The user chose another passkey, or a new wallet: the account held now is not the one to
		// connect, but it is replaced only once the new one connects or, for a new wallet, is
		// registered. A cancelled prompt or a failed sign-in leaves the session's account, and the
		// signatures cached for it, as they were.
		let replacing = false;
		if (state.smartAccount) {
			if (connectChoice !== "other-passkey" && connectChoice !== "new") {
				return [await state.smartAccount.getAddress()];
			}
			replacing = true;
		}
		const adopt = (account: SmartAccount<GianoSmartAccountImplementation>) => {
			// What was cached for the account held before belongs to it alone.
			if (replacing) clearStaticSignatures();
			state.smartAccount = account;
			return account;
		};

		const credentialInfo = await injection.getCredentialInfo({
			connectChoice,
		});

		if (credentialInfo.credentialId !== null) {
			// The sign-in replaces the session before the account connects. If the connect then
			// fails (a passkey that is not an owner on this chain), the session must go back to
			// the account still held, or it would name a wallet the provider never connected.
			const restoreSession = replacing
				? injection.snapshotSession?.()
				: undefined;
			let connected: SmartAccount<GianoSmartAccountImplementation>;
			try {
				const signedIn = await signInWithWebAuthn(
					credentialInfo,
					injection,
					preference,
				);
				if (!signedIn) {
					throw new Error("Invalid credential");
				}
				connected = adopt(
					await connectGianoSmartAccount({
						client: requireClient(),
						owner: signedIn.account,
						factoryAddress: requireFactoryAddress(),
						// The account the sign-in bound the credential to comes first: when several
						// credentials were offered, only the sign-in knows which one the user chose.
						address: signedIn.address ?? credentialInfo.address,
					}),
				);
			} catch (error) {
				restoreSession?.();
				throw error;
			}
			const smartAccountAddress = await connected.getAddress();

			emit("connect", { chainId: toHexChainId(requireChain().id) });
			emit("accountsChanged", [smartAccountAddress]);

			return [smartAccountAddress];
		}

		const givenName = passkeyNameOf(options);
		const credentialName =
			givenName ?? (await injection.getNameForCredential());
		const chainId = toHexChainId(requireChain().id);
		const residentKey =
			credentialInfo.residentKey ?? DEFAULT_RESIDENT_KEY_REQUIREMENT;
		const userVerification =
			credentialInfo.userVerification ?? DEFAULT_USER_VERIFICATION_REQUIREMENT;

		// The handle deliberately carries NO chain id (MC-78): the credential it names is valid on
		// every chain the deployment serves, and the handle can never be rewritten.
		const userHandle = await injection.encodeUserId(
			uuidv4().replace(/-/g, ""),
			requireFactoryAddress(),
			ChainType.EVM,
		);
		const credential = await createWebAuthnCredential({
			createFn: passkeyCredentialCreate(preference),
			user: { name: credentialName, id: userHandle },
			challenge: credentialInfo.challenge,
			authenticatorSelection: {
				userVerification,
				residentKey,
				requireResidentKey: residentKey === "required",
			},
		});

		// Validate the key before anything uses the credential: a rejected key must not reach
		// wallet-api (onCredentialCreated) or be cached as the connected account.
		const xyVector = parseP256PublicKey(credential.publicKey);

		const handlerCreatedAddress = await injection.onCredentialCreated(
			credentialName,
			credentialInfo.challenge,
			credential.raw,
		);
		// Registered: the session is now the new account's. The account held before goes first, so
		// that a failure below (its address is read over RPC) never leaves it held under a session
		// that is not its own. The next connect or restore then finds the new account.
		if (replacing) {
			state.smartAccount = null;
			clearStaticSignatures();
		}

		if (handlerCreatedAddress) {
			adopt(
				await toGianoSmartAccount({
					client: requireClient(),
					owners: [toWebAuthnAccount({ getFn, credential })],
					address: handlerCreatedAddress,
					factoryAddress: requireFactoryAddress(),
				}),
			);

			// A name the wallet gave is the one the user saw: it stays.
			if (givenName === null)
				renameNewPasskey(userHandle, handlerCreatedAddress);
			emit("connect", { chainId });
			emit("accountsChanged", [handlerCreatedAddress]);
			return [handlerCreatedAddress];
		}

		const created = adopt(
			await toGianoSmartAccount({
				client: requireClient(),
				owners: [toWebAuthnAccount({ getFn, credential })],
				factoryAddress: requireFactoryAddress(),
			}),
		);

		// NOTE: it is needed to deploy the smart account if we want to
		// use it for read calls or to receive funds right away, if not,
		// the account will be deployed on the first actual transaction
		try {
			await ensureSmartAccountIsDeployed(
				created,
				requireClient(),
				sendTransaction,
			);
		} catch (error) {
			logger.error("Failed to ensure smart account is deployed:", error);
		}

		// Always call the injection callback regardless of deployment status
		await injection.onCredentialKey(credential.raw.rawId, xyVector);

		const smartAccountAddress = await created.getAddress();
		if (givenName === null) renameNewPasskey(userHandle, smartAccountAddress);

		emit("connect", { chainId: toHexChainId(requireChain().id) });
		emit("accountsChanged", [smartAccountAddress]);
		return [smartAccountAddress];
	};

	return { requestAccounts, restoreAccount };
}
