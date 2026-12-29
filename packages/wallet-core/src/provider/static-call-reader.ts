import { BaseError, ContractFunctionRevertedError, type Hex } from "viem";
import { STATIC_CALL_SIGNED_AT_BACKDATE_SECONDS } from "../account";
import { isSmartAccountDeployed } from "../account/deployment";
import { GianoError } from "../giano-error";
import type { GianoLogger } from "../logger";
import type { ChainAccessors, ProviderState } from "./state";
import type {
	GianoProviderCustomMethods,
	ProviderRequestMethod,
} from "./types";

/**
 * Seconds before the contract's limit at which the provider renews an authenticated-read
 * signature. It covers the time the passkey prompt takes and a latest block that is a few
 * seconds old.
 */
const STATIC_SIGNATURE_RENEW_MARGIN_SECONDS = 60;

/** The `signedStaticCall` errors that mean the wallet rejected the signature itself. */
const STATIC_SIGNATURE_ERRORS = new Set([
	"StaticCallInvalidSignature",
	"StaticCallSignatureExpired",
	"StaticCallSignatureNotYetValid",
]);

/** True when the wallet rejected an authenticated-read signature, not the read itself. */
const isStaticSignatureRejection = (error: unknown): boolean => {
	if (!(error instanceof BaseError)) return false;
	const revert = error.walk(
		(cause) => cause instanceof ContractFunctionRevertedError,
	);
	return (
		revert instanceof ContractFunctionRevertedError &&
		STATIC_SIGNATURE_ERRORS.has(revert.data?.errorName ?? "")
	);
};

type StaticPermission = {
	signature: Hex;
	signedAt: number;
	/**
	 * Local time (ms) after which the provider signs again. It is measured on the local clock
	 * only, from the moment signing started, so a local clock that differs from the chain's
	 * does not move it.
	 */
	renewAtMs: number;
};

export type StaticCallReader = {
	/**
	 * Drops every cached and pending authenticated-read signature. Called whenever the account they
	 * were signed for stops being the connected one.
	 */
	clear: () => void;
	/** Forgets the signature lifetime read from the account: it is read again on the next read. */
	resetLifetime: () => void;
	/** The `giano_signedCall` method. */
	signedEthCall: ProviderRequestMethod<
		GianoProviderCustomMethods,
		"giano_signedCall"
	>;
};

/**
 * The authenticated reads of one provider (`giano_signedCall`) and the cache of the signatures they
 * are sent with. The cache belongs to the reader alone; the provider only clears it.
 */
export function createStaticCallReader({
	state,
	requireClient,
	logger,
}: {
	state: ProviderState;
	logger: GianoLogger;
} & Pick<ChainAccessors, "requireClient">): StaticCallReader {
	// Authenticated-read signatures, one per (account, target, calldata). Each signature covers
	// its own target and calldata, so a cached one can only repeat a read the user approved.
	const staticSignatures = new Map<string, StaticPermission>();
	// Signatures in progress, by the same key, so identical concurrent reads share one prompt.
	const pendingStaticSignatures = new Map<string, Promise<StaticPermission>>();
	// The browser allows one passkey prompt at a time, so signings run one after another.
	let staticSigningQueue: Promise<unknown> = Promise.resolve();
	// Bumped on every clear, so a signing that finishes after a disconnect or chain switch
	// does not write into the new session's cache.
	let staticSignatureGeneration = 0;
	let staticSignatureLifetime = 0n;
	const clearStaticSignatures = () => {
		staticSignatures.clear();
		pendingStaticSignatures.clear();
		staticSignatureGeneration += 1;
	};

	const signedEthCall: StaticCallReader["signedEthCall"] = async (params) => {
		// Check if state.smartAccount is available before proceeding with authenticated calls
		if (!state.smartAccount) {
			logger.warn("Smart account not available, falling back to regular call");
			return requireClient().request({ method: "eth_call", params });
		}

		// The session this read belongs to. A disconnect, a chain switch or a new account
		// ends it, and the read must not sign, cache or send anything after that.
		const account = state.smartAccount;
		const readClient = requireClient();
		const generation = staticSignatureGeneration;
		const isCurrent = () =>
			generation === staticSignatureGeneration &&
			state.smartAccount === account &&
			state.client === readClient;
		const assertCurrent = () => {
			if (!isCurrent())
				throw new GianoError(
					"giano_signedCall: the session changed during the read; send it again",
				);
		};

		// Check if the account is deployed before attempting authenticated calls
		const isDeployed = await isSmartAccountDeployed(readClient, account);
		// the fallback below sends the read too, so check the session before either path
		assertCurrent();
		if (!isDeployed) {
			logger.warn(
				"Smart account not deployed yet, falling back to regular call",
			);
			return readClient.request({ method: "eth_call", params });
		}

		const [transaction] = params;

		if (!transaction.to) {
			throw new GianoError("giano_signedCall: `transaction.to` is required");
		}
		if (!transaction.data) {
			throw new GianoError("giano_signedCall: `transaction.data` is required");
		}
		const target = transaction.to;
		const data = transaction.data;

		// if the lifetime of the static signature is not known, fetch and cache it
		let lifetime = staticSignatureLifetime;
		if (lifetime === 0n) {
			lifetime = await readClient.readContract({
				address: await account.getAddress(),
				abi: account.abi,
				functionName: "getSignatureLifetime",
			});
			assertCurrent();
			staticSignatureLifetime = lifetime;
		}
		const lifetimeSeconds = Number(lifetime);
		const key = [account.address, target, data]
			.map((part) => part.toLowerCase())
			.join(":");

		const signPermission = (): Promise<StaticPermission> => {
			assertCurrent();
			const pending = pendingStaticSignatures.get(key);
			if (pending) return pending;
			const sign = async (): Promise<StaticPermission> => {
				// a read queued behind another signing must not prompt for an ended session
				assertCurrent();
				const startedAtMs = Date.now();
				// The provider sets signedAt itself, so it can check the session again between
				// the block lookup and the passkey prompt.
				const { timestamp } = await readClient.getBlock();
				assertCurrent();
				const { signature, signedAt } = await account.signStaticCallPermission({
					target,
					data,
					signedAt: Number(timestamp) - STATIC_CALL_SIGNED_AT_BACKDATE_SECONDS,
				});
				// signedAt is back-dated, so the contract's limit is that much earlier.
				const usableSeconds =
					lifetimeSeconds -
					STATIC_CALL_SIGNED_AT_BACKDATE_SECONDS -
					STATIC_SIGNATURE_RENEW_MARGIN_SECONDS;
				return {
					signature,
					signedAt,
					renewAtMs: startedAtMs + usableSeconds * 1000,
				};
			};
			const signing = staticSigningQueue.then(sign, sign);
			staticSigningQueue = signing.catch(() => undefined);
			const tracked: Promise<StaticPermission> = signing
				.then((permission) => {
					if (isCurrent()) staticSignatures.set(key, permission);
					return permission;
				})
				.finally(() => {
					if (pendingStaticSignatures.get(key) === tracked)
						pendingStaticSignatures.delete(key);
				});
			pendingStaticSignatures.set(key, tracked);
			return tracked;
		};

		const readWith = (permission: StaticPermission) => {
			assertCurrent();
			return readClient.readContract({
				abi: account.abi,
				address: account.address,
				functionName: "signedStaticCall",
				args: [
					{
						target,
						data,
						signedAt: BigInt(permission.signedAt),
						signature: permission.signature,
					},
				],
			});
		};

		// The wallet rejected the signature: for example, the chain's time passed its limit,
		// or the signing owner was removed. Never send it again.
		const removeIfRejected = (
			error: unknown,
			permission: StaticPermission,
		): boolean => {
			if (!isStaticSignatureRejection(error)) return false;
			if (staticSignatures.get(key) === permission)
				staticSignatures.delete(key);
			return true;
		};

		const now = Date.now();
		const cached = staticSignatures.get(key);
		const reused = cached !== undefined && now < cached.renewAtMs;
		if (!reused) {
			for (const [cachedKey, entry] of staticSignatures) {
				if (now >= entry.renewAtMs) staticSignatures.delete(cachedKey);
			}
		}
		const permission = reused ? cached : await signPermission();

		try {
			return await readWith(permission);
		} catch (error) {
			// A new signature that failed would fail the same way if signed again.
			if (!removeIfRejected(error, permission) || !reused) throw error;
		}
		// The cached signature was rejected: sign once more and repeat the read. Another read
		// that used the same signature may have replaced it already; use that one instead.
		const latest = staticSignatures.get(key);
		const replacement =
			latest !== undefined &&
			latest !== permission &&
			Date.now() < latest.renewAtMs
				? latest
				: await signPermission();
		try {
			return await readWith(replacement);
		} catch (error) {
			removeIfRejected(error, replacement);
			throw error;
		}
	};

	return {
		clear: clearStaticSignatures,
		resetLifetime: () => {
			staticSignatureLifetime = 0n;
		},
		signedEthCall,
	};
}
