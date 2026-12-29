import { gianoAddresses } from "@appliedblockchain/giano-contracts";
import { z } from "zod";
import { KMS_KEY_ARN_FORMAT } from "../services/kms-key-arn.js";
import {
	parseSignerKeyRef,
	SIGNER_KEY_REF_FORMATS,
} from "../services/signer-key-ref.js";
import type { ChainEnv } from "./chains.js";
import {
	addIssue,
	addressSchema,
	envFlag,
	positiveInt,
} from "./env-helpers.js";

/** Gas sponsorship: its env vars and the rules across them (the signer's kind, the paymaster, the windows). */

/**
 * The largest SPONSORSHIP_VALIDITY_SECONDS any replica may run with. The platform signer view adds it
 * to a switch time, so the previous signer is not removed while an authorisation it signed is valid.
 */
export const SPONSORSHIP_VALIDITY_SECONDS_MAX = 1800;

/** The sponsorship env vars, in the order the env schema lists them. */
export const sponsorshipEnvFields = {
	// ── Gas sponsorship ─────────────────────────────────────────────────────────────
	//
	// The paymaster's own configuration — the fee, the overhead allowance, the penalty rate, the
	// signer set, the pause state and tenant registration — is deliberately NOT here. It is
	// on-chain state, changed through the contract's roles, which is what makes it auditable by
	// a tenant rather than something they have to take Giano's word for.

	/** Deployment-wide master switch. Off means the sponsorship routes 404 and nothing is signed. */
	SPONSORSHIP_ENABLED: envFlag(),
	/** The production sponsorship paymaster. Defaults from the contracts registry for known chains. */
	SPONSORSHIP_PAYMASTER_ADDRESS: addressSchema.optional(),
	/**
	 * Where this process itself runs, when that changes what a `local` key means. `tee`: wallet-api
	 * runs inside a measured trusted execution environment (a TDX confidential VM, for example), and
	 * the operator creates the key inside that VM and passes it to wallet-api there. The production
	 * refusal of a `local` key then does not apply. Unset (or empty): no such claim, and the refusal
	 * stands. Only GIANO_ENVIRONMENT=reference (a self-hosted install) accepts it: Giano's own
	 * environments keep the refusal.
	 *
	 * wallet-api does not create the key, and cannot check the claim. Only the operator of the TEE
	 * can make it true. Setting it on an ordinary host gives the key no protection at all.
	 */
	GIANO_KEY_CUSTODY: z
		.enum(["tee", ""])
		.optional()
		.transform((v) => (v ? v : undefined)),
	/**
	 * The environment's sponsorship signer. The format of the value gives its kind (openspec
	 * sponsorship-signer-self-hosted, design D2):
	 *
	 * `hsm`: the ARN of an AWS KMS `ECC_SECG_P256K1` key
	 * (`arn:<partition>:kms:<region>:<account>:key/<key id>`). KMS (a hardware-backed key service)
	 * makes each signature, and this process never sees the key. A key ARN, never an alias ARN: the
	 * key's address is cached for the life of the process, and an alias can be moved to another key
	 * while it runs. The region comes from the ARN, and the credentials from the runtime role (the ECS
	 * task role), never from static keys.
	 *
	 * `local`: a 32-byte hex private key, held in this process and never stored in the database. It is
	 * refused for a production deployment, because this key authorises spending against customer funds
	 * and an environment variable is the worst blast radius of the available options. The one exception
	 * is a self-hosted install in a TEE (GIANO_KEY_CUSTODY above).
	 *
	 * Unset or empty: outside a TEE, wallet-api starts and refuses sponsorship until a platform admin
	 * sets a key in the console, or this variable is set and wallet-api restarts. In a TEE it refuses to
	 * start.
	 *
	 * The active signer can be stored in the database (openspec hsm-signing-keys, design D3). This
	 * variable names the signer while none is stored; once a platform admin switches it, the stored
	 * signer decides, and a changed variable only logs a warning. A stored local signer still takes its
	 * key from here. In a TEE (GIANO_KEY_CUSTODY=tee), each replica always signs with the signer this
	 * variable names (openspec sponsorship-signer-self-hosted, design D1).
	 */
	SPONSORSHIP_SIGNER_KEY_REF: z.string().optional(),
	/**
	 * The platform's cap on a single wallet-management operation, in wei.
	 *
	 * Wallet management is sponsored whatever a tenant's allowlist says, so the tenant cannot be
	 * the only thing bounding it — this is the bound on the one spend path a tenant cannot close.
	 * Deliberately tight: adding a passkey is a small, predictable operation. A tenant may lower
	 * this figure for itself and never raise it.
	 */
	SPONSORSHIP_WALLET_MANAGEMENT_CAP_WEI: z.coerce
		.bigint()
		.positive()
		.default(2_000_000_000_000_000n),
	/**
	 * The most active sponsorship rules a tenant may have on one chain. A tenant that adds a rule
	 * for every contract it deploys stays under it by giving rules an expiry; one that never
	 * removes rules reaches it and has to clean up, which is what it is for.
	 */
	SPONSORSHIP_MAX_RULES_PER_CHAIN: positiveInt(1000),
	/** `validUntil` window. Minutes, not hours: an authorisation commits real money. */
	SPONSORSHIP_VALIDITY_SECONDS: z.coerce
		.number()
		.int()
		.positive()
		.max(SPONSORSHIP_VALIDITY_SECONDS_MAX)
		.default(180),
	/**
	 * Reservation lifetime. Must exceed the validity window, so an operation can never still be
	 * valid on-chain after its reservation has been swept back.
	 */
	SPONSORSHIP_RESERVATION_TTL_SECONDS: positiveInt(300),
	/** Per-tenant sponsorship request limit. Its own budget, so pre-flight traffic cannot hammer the signer. */
	SPONSORSHIP_RATE_LIMIT_PER_MINUTE: positiveInt(120),
	/**
	 * Stops issuance immediately without a restart — the first response to a suspected key
	 * compromise. `pause()` on the contract is the second, stronger lever, which stops even a
	 * leaked key from being useful.
	 */
	SPONSORSHIP_EMERGENCY_STOP: envFlag(),
};

/** What the sponsorship checks read from the parsed environment. */
export type SponsorshipEnv = z.output<
	z.ZodObject<typeof sponsorshipEnvFields>
> &
	Pick<ChainEnv, "GIANO_CHAINS" | "CHAIN_ID"> & {
		GIANO_ENVIRONMENT: string;
		GIANO_DEPLOYMENT_CLASS: "development" | "testnet" | "production";
	};

/** The cross-field checks on the signer's custody and, when sponsorship is on, on its configuration. */
export function checkSponsorshipEnv(
	env: SponsorshipEnv,
	ctx: z.RefinementCtx,
): void {
	// GIANO_KEY_CUSTODY=tee is for a self-hosted install only: the operator creates the key inside
	// a measured TEE and passes it to this process there. Refused elsewhere even with sponsorship
	// off, so the value cannot sit unnoticed in one of Giano's own environments.
	if (
		env.GIANO_KEY_CUSTODY === "tee" &&
		env.GIANO_ENVIRONMENT !== "reference"
	) {
		addIssue(
			ctx,
			"GIANO_KEY_CUSTODY",
			"applies only to GIANO_ENVIRONMENT=reference (a self-hosted install); Giano's own environments keep the production rule",
		);
	}
	if (env.SPONSORSHIP_ENABLED) {
		const anyPaymaster = env.GIANO_CHAINS
			? env.GIANO_CHAINS.some(
					(d) =>
						d.sponsorshipPaymaster ??
						gianoAddresses[d.chainId]?.sponsorshipPaymaster,
				)
			: Boolean(
					env.SPONSORSHIP_PAYMASTER_ADDRESS ??
						(env.CHAIN_ID !== undefined &&
							gianoAddresses[env.CHAIN_ID]?.sponsorshipPaymaster),
				);
		if (!anyPaymaster) {
			addIssue(
				ctx,
				"SPONSORSHIP_PAYMASTER_ADDRESS",
				"SPONSORSHIP_ENABLED=true but no configured chain resolves a sponsorship paymaster (sponsorshipPaymaster in GIANO_CHAINS, or the contracts registry)",
			);
		}
		const signerKey = parseSignerKeyRef(env.SPONSORSHIP_SIGNER_KEY_REF);
		// Outside a TEE, the key can be set later in the console: wallet-api starts with sponsorship
		// unavailable (openspec sponsorship-signer-self-hosted, design D3). In a TEE only the environment
		// can give the key.
		if (!signerKey && env.GIANO_KEY_CUSTODY === "tee") {
			addIssue(
				ctx,
				"SPONSORSHIP_SIGNER_KEY_REF",
				"required when SPONSORSHIP_ENABLED=true and GIANO_KEY_CUSTODY=tee: in a TEE, only the environment can give the key",
			);
		}
		if (signerKey === "invalid") {
			// Not echoed: a mistaken value could be a private key.
			addIssue(
				ctx,
				"SPONSORSHIP_SIGNER_KEY_REF",
				`must be ${SIGNER_KEY_REF_FORMATS}. ` +
					"An alias ARN is refused: a rotation changes the key ARN and never moves an alias",
			);
		} else if (
			// The key that authorises spending customer funds must not sit in this process where the
			// funds are real, and refusing to boot is the only enforcement that cannot be forgotten.
			//
			// Gated on the deployment's class rather than on NODE_ENV: development and testnet may hold
			// the key locally (on testnet the balances are worthless, and it is what lets the demo stack
			// provision itself without a credential), and both of those can run as a production build.
			//
			// GIANO_KEY_CUSTODY=tee is the one exception, for a self-hosted install only (checked above,
			// whether or not sponsorship is on).
			signerKey?.kind === "local" &&
			env.GIANO_DEPLOYMENT_CLASS === "production" &&
			env.GIANO_KEY_CUSTODY !== "tee"
		) {
			addIssue(
				ctx,
				"SPONSORSHIP_SIGNER_KEY_REF",
				`must be a KMS key ARN (${KMS_KEY_ARN_FORMAT}) when GIANO_DEPLOYMENT_CLASS=production — a local key ` +
					"authorising spend against customer funds has the worst blast radius of the available options " +
					"(a self-hosted install in a TEE may set GIANO_KEY_CUSTODY=tee)",
			);
		}
		if (
			env.SPONSORSHIP_RESERVATION_TTL_SECONDS <=
			env.SPONSORSHIP_VALIDITY_SECONDS
		) {
			addIssue(
				ctx,
				"SPONSORSHIP_RESERVATION_TTL_SECONDS",
				`must exceed SPONSORSHIP_VALIDITY_SECONDS (${env.SPONSORSHIP_VALIDITY_SECONDS}) — otherwise a reservation ` +
					"can be swept back while its authorisation is still valid on-chain, and the balance it was protecting " +
					"gets spent twice",
			);
		}
	}
}
