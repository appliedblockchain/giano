import {
	AwsKmsKeyProvider,
	type AwsKmsKeyProviderConfig,
} from "@appliedblockchain/giano-evm-hsm/aws";
import { HsmSigner } from "@appliedblockchain/giano-evm-hsm/core";
import {
	type Address,
	type Hex,
	hexToBytes,
	isAddressEqual,
	keccak256,
	recoverAddress,
	serializeSignature,
	stringToHex,
} from "viem";
import type { AppConfig } from "../config.js";
import { KMS_KEY_ARN_FORMAT, parseKmsKeyArn } from "./kms-key-arn.js";
import type { HsmSignerAdapter } from "./sponsorship-signer.js";

/**
 * The sponsorship signer's key in AWS KMS (OpenSpec `hsm-signing-keys`, design D2).
 *
 * A thin wrapper over the evm-hsm `HsmSigner`: KMS signs the 32-byte EIP-712 digest that
 * `createHsmSponsorshipSigner` builds, and the signer normalises `s` to the lower half of the curve
 * order and finds the recovery bit. The private key never leaves KMS. Credentials come from the AWS
 * SDK's default chain, which on ECS is the task role; the region comes from the key ARN.
 */

/** Every KMS call fails after this long, the SDK's retries included. */
export const KMS_CALL_DEADLINE_MS = 5_000;
/** `ping` reaches KMS at most once in this period; `/readyz` and the platform view call it often. */
export const KMS_PING_CACHE_MS = 5_000;

/**
 * The digest the readiness probe asks KMS to sign. It is the keccak256 of a fixed text, so it can never
 * be an EIP-712 digest (those hash a `0x1901` prefix) or a transaction signing hash: the probe signature
 * authorises nothing.
 */
export const KMS_PROBE_DIGEST: Hex = keccak256(
	stringToHex("giano kms signing probe"),
);

export class KmsDeadlineError extends Error {
	constructor(operation: string, keyRef: string, deadlineMs: number) {
		super(
			`KMS ${operation} for ${keyRef} did not answer within ${deadlineMs} ms`,
		);
		this.name = "KmsDeadlineError";
	}
}

export type KmsSignerAdapterOptions = {
	/** A KMS key ARN (`SPONSORSHIP_SIGNER_KEY_REF`). An alias ARN is refused. */
	keyRef: string;
	/** A pre-built `KMSClient`, for tests. By default one is built for the ARN's region. */
	client?: AwsKmsKeyProviderConfig["client"];
	deadlineMs?: number;
	pingCacheMs?: number;
	now?: () => number;
};

/** Rejects with a `KmsDeadlineError` when `promise` has not settled within `ms`. */
function withDeadline<T>(
	promise: Promise<T>,
	ms: number,
	operation: string,
	keyRef: string,
): Promise<T> {
	let timer: NodeJS.Timeout | undefined;
	const deadline = new Promise<never>((_, reject) => {
		timer = setTimeout(
			() => reject(new KmsDeadlineError(operation, keyRef, ms)),
			ms,
		);
		timer.unref();
	});
	return Promise.race([promise, deadline]).finally(() => clearTimeout(timer));
}

/** Builds the adapter. It makes no network call: the first KMS call is the first `getAddress`. */
export function createKmsSignerAdapter(
	options: KmsSignerAdapterOptions,
): HsmSignerAdapter {
	const { keyRef } = options;
	const deadlineMs = options.deadlineMs ?? KMS_CALL_DEADLINE_MS;
	const pingCacheMs = options.pingCacheMs ?? KMS_PING_CACHE_MS;
	const now = options.now ?? Date.now;

	const arn = parseKmsKeyArn(keyRef);
	if (!arn) {
		// Not echoed: a mistaken value could be a private key (as in `config.ts`).
		throw new Error(
			`the KMS signer needs a key ARN (${KMS_KEY_ARN_FORMAT}); the value given is not one`,
		);
	}
	const signer = new HsmSigner(
		new AwsKmsKeyProvider({
			keyId: keyRef,
			region: arn.region,
			// The SDK's own timeouts end a stalled request; the deadline below stops the caller waiting.
			clientConfig: {
				requestHandler: {
					connectionTimeout: deadlineMs,
					requestTimeout: deadlineMs,
				},
			},
			client: options.client,
		}),
	);

	let address: Address | undefined;
	async function getAddress(): Promise<Address> {
		// A key's address never changes, so it is cached after the first success.
		if (!address) {
			address = await withDeadline(
				signer.getAddress(),
				deadlineMs,
				"GetPublicKey",
				keyRef,
			);
		}
		return address;
	}

	async function signDigest(digest: Hex): Promise<Hex> {
		const signature = await withDeadline(
			signer.sign(hexToBytes(digest)),
			deadlineMs,
			"Sign",
			keyRef,
		);
		// 65 bytes, r ‖ s ‖ v with v = 27 + yParity: what `privateKeyToAccount().signTypedData` returns.
		return serializeSignature({
			r: signature.r,
			s: signature.s,
			yParity: signature.yParity,
		});
	}

	/**
	 * The signing probe: `Sign` on the probe digest, recovered to the key's address. `GetPublicKey` alone
	 * is not enough, because it can succeed while `kms:Sign` is refused, and readiness would then say
	 * "ok" while every sponsorship signature fails.
	 */
	async function probe(): Promise<void> {
		const expected = await getAddress();
		const signature = await signDigest(KMS_PROBE_DIGEST);
		const recovered = await recoverAddress({
			hash: KMS_PROBE_DIGEST,
			signature,
		});
		if (!isAddressEqual(recovered, expected)) {
			throw new Error(
				`the KMS key ${keyRef} signed for ${recovered}, not for its address ${expected}`,
			);
		}
	}

	// One probe at a time, and its result (success or failure) kept for `pingCacheMs` after it settles.
	let last: { result: Promise<void>; settledAt?: number } | undefined;
	function ping(): Promise<void> {
		if (
			last &&
			(last.settledAt === undefined || now() - last.settledAt < pingCacheMs)
		) {
			return last.result;
		}
		const entry: { result: Promise<void>; settledAt?: number } = {
			result: probe(),
		};
		entry.result.then(
			() => {
				entry.settledAt = now();
			},
			() => {
				entry.settledAt = now();
			},
		);
		last = entry;
		return entry.result;
	}

	return { keyId: keyRef, getAddress, signDigest, ping };
}

/**
 * The adapter the stock entry point passes to `buildApp`: a KMS adapter when sponsorship is on with
 * `SPONSORSHIP_SIGNER_KIND=hsm`, otherwise none. `loadConfig` has already checked the key ARN.
 */
export function sponsorshipSignerAdapterFor(
	config: Pick<
		AppConfig,
		| "SPONSORSHIP_ENABLED"
		| "SPONSORSHIP_SIGNER_KIND"
		| "SPONSORSHIP_SIGNER_KEY_REF"
	>,
	options: Omit<KmsSignerAdapterOptions, "keyRef"> = {},
): HsmSignerAdapter | undefined {
	if (!config.SPONSORSHIP_ENABLED || config.SPONSORSHIP_SIGNER_KIND !== "hsm")
		return undefined;
	return createKmsSignerAdapter({
		...options,
		keyRef: config.SPONSORSHIP_SIGNER_KEY_REF ?? "",
	});
}
