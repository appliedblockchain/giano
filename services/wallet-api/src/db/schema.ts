import { sql } from "drizzle-orm";
import {
	bigint,
	boolean,
	customType,
	index,
	integer,
	jsonb,
	numeric,
	pgTable,
	primaryKey,
	smallint,
	text,
	timestamp,
	unique,
	uniqueIndex,
	uuid,
} from "drizzle-orm/pg-core";

const bytea = customType<{ data: Buffer; driverData: Buffer }>({
	dataType: () => "bytea",
});

/** One row per tenant: tenant ≡ wallet origin ≡ RP ID (specs/DEVELOPER-GUIDE.md §1). */
export const tenants = pgTable(
	"tenants",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		slug: text("slug").notNull().unique(),
		walletOrigin: text("wallet_origin").notNull().unique(),
		/** IMMUTABLE: passkeys bind to it. The platform API never changes it. */
		rpId: text("rp_id").notNull().unique(),
		rpName: text("rp_name").notNull(),
		expectedOrigins: text("expected_origins").array().notNull(),
		allowedDappOrigins: text("allowed_dapp_origins")
			.array()
			.notNull()
			.default([]),
		corsOrigins: text("cors_origins").array().notNull().default([]),
		openRegistration: boolean("open_registration").notNull().default(false),
		/** Partial userop PolicyConfig overrides (bigints as decimal strings). */
		policy: jsonb("policy").notNull().default({}),
		branding: jsonb("branding").notNull().default({}),
		/**
		 * Security level 1 for adding a passkey (openspec member-invites). Set only by platform
		 * admins; off unless one turns it on.
		 */
		memberInvites: jsonb("member_invites")
			.$type<{
				enabled: boolean;
				ttlSeconds?: number;
				/** Absent means on (openspec invite-fingerprint-option). */
				fingerprintCheck?: boolean;
			}>()
			.notNull()
			.default({ enabled: false }),
		/** Only an active tenant resolves; deleted is a terminal tombstone (platform admin-tenant-lifecycle). */
		status: text("status", { enum: ["active", "suspended", "deleted"] })
			.notNull()
			.default("active"),
		/** Incremented by every write; the ETag for PATCH. */
		version: integer("version").notNull().default(1),
		statusChangedAt: timestamp("status_changed_at", { withTimezone: true }),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
		updatedAt: timestamp("updated_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
	},
	(t) => [index("tenants_status_idx").on(t.status)],
);

export const tenantAdminKeys = pgTable(
	"tenant_admin_keys",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id, { onDelete: "cascade" }),
		/** sha256 hex of the plaintext key; globally unique so key → tenant is unambiguous. */
		keyHash: text("key_hash").notNull().unique(),
		label: text("label"),
		/** 'platform-admin:<id>:<address>' | 'fixture' (local stacks) | 'seed' (written by the retired TENANTS_SEED) */
		createdBy: text("created_by").notNull().default("seed"),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
	},
	(t) => [index("tenant_admin_keys_tenant_id_idx").on(t.tenantId)],
);

// ── Platform admins ──────────────────────────────────────────────────────────────────
//
// Who is a platform admin is the `platform admins` table, seeded once per environment by the init step and
// managed by the platform admins from then on. The guard ignores a session whose address the table no
// longer holds, so removing a platform admin ends their sessions on the next request.

/** The platform admins. Written by the init step into an empty table, and by platform admins after that. */
export const platformAdmins = pgTable("platform_admins", {
	/** A label for logs and history, e.g. admin-oncall. */
	id: text("id").primaryKey(),
	/** lowercase */
	address: text("address").notNull().unique(),
	/** 'bootstrap:<environment>' | 'platform-admin:<id>:<address>' */
	addedBy: text("added_by").notNull(),
	createdAt: timestamp("created_at", { withTimezone: true })
		.notNull()
		.defaultNow(),
});

export const platformAdminHistoryActions = [
	"bootstrap",
	"add",
	"remove",
] as const;

/** Append-only record of every change to the platform admins. Outlives the platform admins it describes. */
export const platformAdminHistory = pgTable(
	"platform_admin_history",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		adminId: text("admin_id").notNull(),
		address: text("address").notNull(),
		action: text("action", { enum: platformAdminHistoryActions }).notNull(),
		actor: text("actor").notNull(),
		platformAdminSessionId: uuid("platform_admin_session_id").references(
			() => platformAdminSessions.id,
		),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
	},
	(t) => [index("platform_admin_history_created_idx").on(t.createdAt)],
);

/** EIP-4361 challenges. The exact issued text is kept so verify accepts nothing else. */
export const platformAdminChallenges = pgTable(
	"platform_admin_challenges",
	{
		nonce: text("nonce").primaryKey(),
		/** lowercase */
		address: text("address").notNull(),
		message: text("message").notNull(),
		expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
		usedAt: timestamp("used_at", { withTimezone: true }),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
	},
	(t) => [index("platform_admin_challenges_expires_idx").on(t.expiresAt)],
);

/** Kept after expiry: the record of who signed in when, referenced by tenant_history. */
export const platformAdminSessions = pgTable(
	"platform_admin_sessions",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		/** sha256 hex of the gps_ token. */
		tokenHash: text("token_hash").notNull().unique(),
		/** The platform admin's id at sign-in. */
		adminId: text("admin_id").notNull(),
		/** lowercase */
		address: text("address").notNull(),
		chainId: bigint("chain_id", { mode: "number" }).notNull(),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
		expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
		revokedAt: timestamp("revoked_at", { withTimezone: true }),
		ip: text("ip"),
		userAgent: text("user_agent"),
	},
	(t) => [index("platform_admin_sessions_expires_idx").on(t.expiresAt)],
);

export const tenantHistoryActions = [
	"create",
	"update",
	"suspend",
	"resume",
	"delete",
	"admin-key-issue",
	"admin-key-revoke",
	// written by the retired TENANTS_SEED and kept for the history it left; nothing writes them now
	"seed-apply",
	"seed-takeover",
	// written by the retired adopt endpoint and the one-time TENANTS_SEED retirement
	"adopt",
	// a tenant admin key or a platform admin revoked a user's sessions; the tenant is unchanged
	"user-sessions-revoke",
] as const;

/** Append-only record of every tenant write. Never carries key material. */
export const tenantHistory = pgTable(
	"tenant_history",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		// no cascade: tenants are never hard-deleted
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id),
		action: text("action", { enum: tenantHistoryActions }).notNull(),
		/** 'platform-admin:<id>:<address>' | 'tenant-admin-key:<keyId>' | 'fixture' | 'system:tenants-seed-retirement' | 'seed' (retired) */
		actor: text("actor").notNull(),
		platformAdminSessionId: uuid("platform_admin_session_id").references(
			() => platformAdminSessions.id,
		),
		before: jsonb("before"),
		after: jsonb("after"),
		detail: jsonb("detail"),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
	},
	(t) => [index("tenant_history_tenant_idx").on(t.tenantId, t.createdAt)],
);

export const users = pgTable(
	"users",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id),
		externalId: text("external_id").notNull(),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
	},
	// C1: per-tenant uniqueness — two tenants picking 'user-1' must be two distinct users
	(t) => [
		unique("users_tenant_id_external_id_key").on(t.tenantId, t.externalId),
	],
);

/**
 * Where a passkey is stored (PS-1), as its authenticator reported it. Display only: never an input to
 * authorisation or matching. NULL for a credential registered before these columns existed.
 */
const passkeyStorageColumns = () => ({
	/** The authenticator's AAGUID, which names the passkey provider. All zeros when it reports none. */
	aaguid: text("aaguid"),
	/** 'singleDevice': cannot leave its authenticator. 'multiDevice': can be synced. */
	deviceType: text("device_type", { enum: ["singleDevice", "multiDevice"] }),
	/** Whether the passkey is backed up (synced) now. A sign-in refreshes it. */
	backedUp: boolean("backed_up"),
	/** The device family the passkey was added from, from the request's User-Agent ("iPhone"). */
	addedDevice: text("added_device"),
	/** The browser the passkey was added from, from the request's User-Agent ("Safari"). */
	addedBrowser: text("added_browser"),
});

export const credentials = pgTable(
	"credentials",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id),
		userId: uuid("user_id")
			.notNull()
			.references(() => users.id, { onDelete: "cascade" }),
		credentialId: text("credential_id").notNull(),
		/** The RP ID the credential was registered under (defence in depth for C2). */
		rpId: text("rp_id").notNull(),
		cosePublicKey: bytea("cose_public_key").notNull(),
		publicKeyX: text("public_key_x").notNull(),
		publicKeyY: text("public_key_y").notNull(),
		counter: bigint("counter", { mode: "bigint" }).notNull().default(0n),
		transports: text("transports").array(),
		walletAddress: text("wallet_address").notNull(),
		/** User-set label (WM-07). Never an input to authorisation or matching (WM-11). */
		name: text("name"),
		...passkeyStorageColumns(),
		/**
		 * Set once the owner key was verified removed on-chain (WM-31). The row is kept so the
		 * interface can show the credential honestly as "no longer an owner" (WM-04); a removed
		 * credential can no longer authenticate or hold sessions.
		 */
		removedAt: timestamp("removed_at", { withTimezone: true }),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
	},
	(t) => [
		unique("credentials_tenant_id_credential_id_key").on(
			t.tenantId,
			t.credentialId,
		),
		index("credentials_credential_id_idx").on(t.credentialId),
		index("credentials_user_id_idx").on(t.userId),
		index("credentials_wallet_address_idx").on(t.walletAddress),
	],
);

export const challenges = pgTable(
	"challenges",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		// stays globally unique: 32 random bytes — tenant binding is enforced on consume()
		challenge: text("challenge").notNull().unique(),
		kind: text("kind", {
			enum: ["registration", "authentication", "pending-addition"],
		}).notNull(),
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id),
		userId: uuid("user_id").references(() => users.id, { onDelete: "cascade" }),
		// the external user id the challenge was requested for; set even before that user exists
		externalId: text("external_id"),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
		expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
		consumedAt: timestamp("consumed_at", { withTimezone: true }),
	},
	(t) => [index("challenges_expires_at_idx").on(t.expiresAt)],
);

export const sessions = pgTable(
	"sessions",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		// no tenant column: a session's tenant derives from its user's tenant_id
		// (users are created tenant-scoped and never move)
		userId: uuid("user_id")
			.notNull()
			.references(() => users.id, { onDelete: "cascade" }),
		credentialId: uuid("credential_id")
			.notNull()
			.references(() => credentials.id, { onDelete: "cascade" }),
		/**
		 * The wallet this session is scoped to (WM-33/D3), captured at issue time from the
		 * authenticating credential. The relay's sender-binding rule reads THIS, so any owner
		 * credential of a wallet opens a session that can act for it — no relay exception (WM-34).
		 */
		walletAddress: text("wallet_address").notNull(),
		// stays globally unique: bearer-token anti-collision IS the property we want
		tokenHash: text("token_hash").notNull().unique(),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
		expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
		/**
		 * When wallet-api last accepted this session, to a resolution of a minute (G5). The idle
		 * timeout reads it; touch() writes it, once a request has passed every check, and only
		 * when the stored value is a minute old.
		 */
		lastUsedAt: timestamp("last_used_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
		revokedAt: timestamp("revoked_at", { withTimezone: true }),
		/** Hash of the session's sign-out handle (G69); null until the wallet asks for the handle. */
		signOutHash: text("sign_out_hash"),
	},
	(t) => [
		uniqueIndex("sessions_sign_out_hash_idx")
			.on(t.signOutHash)
			.where(sql`${t.signOutHash} IS NOT NULL`),
		index("sessions_user_id_idx").on(t.userId),
		index("sessions_expires_at_idx").on(t.expiresAt),
		index("sessions_credential_id_idx").on(t.credentialId),
		// the per-user cap and revocation by user only look at sessions not yet revoked
		index("sessions_user_live_idx")
			.on(t.userId, t.lastUsedAt)
			.where(sql`${t.revokedAt} IS NULL`),
		// an admin revoking every session acting for a wallet matches it ignoring case
		index("sessions_wallet_live_idx")
			.on(sql`lower(${t.walletAddress})`)
			.where(sql`${t.revokedAt} IS NULL`),
	],
);

/**
 * A pending addition (D8): the slot a second device deposits a newly created public key
 * into. Opened by the AUTHORISING device — tenant, user and target wallet come from its
 * authenticated session (WM-19) — routed to by a short single-use claim code, and inert
 * until an existing credential signs the on-chain addition. Chain writes first; the
 * registry binds only at consumption (WM-15), so the registry never claims an owner the
 * chain does not have.
 */
export const pendingAdditions = pgTable(
	"pending_additions",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id),
		userId: uuid("user_id")
			.notNull()
			.references(() => users.id, { onDelete: "cascade" }),
		walletAddress: text("wallet_address").notNull(),
		/** A level-0 slot's code. Null for an invite, which is reached by its token instead. */
		claimCode: text("claim_code").unique(),
		/** `device`: today's real-time addition. `invite`: a member invite (level 1). */
		kind: text("kind", { enum: ["device", "invite"] })
			.notNull()
			.default("device"),
		/** An invite's display-only label, such as the member's name; the passkey's name on approval. */
		label: text("label"),
		/** sha256 of an invite's token. The token itself is returned once and never stored. */
		inviteTokenHash: text("invite_token_hash").unique(),
		status: text("status", {
			enum: ["open", "filled", "consumed", "declined", "expired"],
		})
			.notNull()
			.default("open"),
		credentialId: text("credential_id"),
		cosePublicKey: bytea("cose_public_key"),
		publicKeyX: text("public_key_x"),
		publicKeyY: text("public_key_y"),
		transports: text("transports").array(),
		...passkeyStorageColumns(),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
		expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
		filledAt: timestamp("filled_at", { withTimezone: true }),
		consumedAt: timestamp("consumed_at", { withTimezone: true }),
	},
	(t) => [
		index("pending_additions_user_id_idx").on(t.userId),
		index("pending_additions_expires_at_idx").on(t.expiresAt),
	],
);

/** Durable audit of every attempted owner-set change and pending-addition transition (WM-50, WM-51). */
export const walletManagementLog = pgTable(
	"wallet_management_log",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id),
		userId: uuid("user_id").references(() => users.id, {
			onDelete: "set null",
		}),
		sessionId: uuid("session_id").references(() => sessions.id, {
			onDelete: "set null",
		}),
		walletAddress: text("wallet_address").notNull(),
		action: text("action").notNull(),
		outcome: text("outcome", { enum: ["ok", "refused"] }).notNull(),
		detail: jsonb("detail").notNull().default({}),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
	},
	(t) => [
		index("wallet_management_log_wallet_idx").on(t.walletAddress, t.createdAt),
		index("wallet_management_log_tenant_idx").on(t.tenantId, t.createdAt),
	],
);

export const useropLog = pgTable(
	"userop_log",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		// stays globally unique: the hash commits to the chain id, so two chains cannot
		// collide, and the constraint continues to back relay idempotency
		useropHash: text("userop_hash").notNull().unique(),
		/** Which chain the operation went to — answerable directly, never by inference (MC-59). */
		chainId: bigint("chain_id", { mode: "number" }).notNull(),
		sender: text("sender").notNull(),
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id),
		userId: uuid("user_id").references(() => users.id, {
			onDelete: "set null",
		}),
		sessionId: uuid("session_id").references(() => sessions.id, {
			onDelete: "set null",
		}),
		status: text("status", {
			enum: ["accepted", "rejected", "submitted", "failed"],
		}).notNull(),
		policyResults: jsonb("policy_results").notNull().default([]),
		rejectReason: text("reject_reason"),
		bundlerResponse: jsonb("bundler_response"),
		/** Links a relayed op to the sponsorship decision that authorised it — one join from
		 *  "we relayed this" to "why was it sponsored and what was it charged". */
		sponsorshipDecisionId: uuid("sponsorship_decision_id"),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
	},
	(t) => [
		index("userop_log_sender_idx").on(t.sender),
		index("userop_log_tenant_id_created_at_idx").on(t.tenantId, t.createdAt),
		index("userop_log_chain_id_created_at_idx").on(t.chainId, t.createdAt),
	],
);

export const rorOrigins = pgTable(
	"ror_origins",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id),
		origin: text("origin").notNull(),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
	},
	(t) => [unique("ror_origins_tenant_id_origin_key").on(t.tenantId, t.origin)],
);

// ── Sponsorship ────────────────────────────────────────────────────────────────
//
// A tenant's sponsorship *rules* are its own to edit through its admin key, and live in their
// own table, apart from the tenant row its platform admins edit. A tenant with no row sponsors nothing, which is deny-by-default in the storage
// layer as well as in the rules engine.
//
// A tenant's *balance* is not the service's to own: it is chain state, cached here from paymaster
// events and reconciled against the deposit. Reservations are the one thing the service owns
// outright, and they are what makes per-tenant segregation hold when several of a tenant's
// operations are authorised concurrently.

export const tenantSponsorship = pgTable(
	"tenant_sponsorship",
	{
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id, { onDelete: "cascade" }),
		chainId: bigint("chain_id", { mode: "number" }).notNull(),
		/** Validated by the zod schema in services/sponsorship-config.ts on every write. */
		config: jsonb("config").notNull(),
		updatedAt: timestamp("updated_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
		/** sha256 of the admin key that wrote it — who changed the rules, without storing the key. */
		updatedByKeyHash: text("updated_by_key_hash"),
		/**
		 * Incremented by every settings write. A write that names a stale version in `If-Match` is
		 * refused, so two edits from the same version cannot both succeed. 0 means never written.
		 */
		version: integer("version").notNull().default(0),
	},
	(t) => [primaryKey({ columns: [t.tenantId, t.chainId] })],
);

/**
 * A tenant's sponsorship rules, one row per contract (openspec sponsorship-rules-api).
 *
 * A row per rule, not an array in the settings, so a tenant that deploys a contract for every
 * payment can add one rule without reading or rewriting the others, and the unique keys hold under
 * concurrent writes. `config.allowlist` in `tenant_sponsorship` mirrors the legacy rules, those
 * with neither a client reference nor an expiry, for the deprecated field and for a rollback;
 * evaluation never reads it.
 */
export const tenantSponsorshipRules = pgTable(
	"tenant_sponsorship_rules",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id, { onDelete: "cascade" }),
		chainId: bigint("chain_id", { mode: "number" }).notNull(),
		/** Lower case, as the rules engine compares it. */
		contract: text("contract").notNull(),
		/** `"all"`, or the 4-byte selectors the rule allows. */
		functions: jsonb("functions").$type<"all" | string[]>().notNull(),
		/** The tenant's own reference: a create that repeats it returns the existing rule. */
		clientReference: text("client_reference"),
		/** After this time the rule allows nothing. */
		expiresAt: timestamp("expires_at", { withTimezone: true }),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
		updatedAt: timestamp("updated_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
		createdByKeyHash: text("created_by_key_hash"),
		updatedByKeyHash: text("updated_by_key_hash"),
	},
	(t) => [
		unique("tenant_sponsorship_rules_contract_key").on(
			t.tenantId,
			t.chainId,
			t.contract,
		),
		uniqueIndex("tenant_sponsorship_rules_reference_key")
			.on(t.tenantId, t.chainId, t.clientReference)
			.where(sql`client_reference IS NOT NULL`),
		index("tenant_sponsorship_rules_expires_idx").on(
			t.tenantId,
			t.chainId,
			t.expiresAt,
		),
	],
);

/** Who created, changed or removed which rule. A removed rule keeps its events. */
export const tenantSponsorshipRuleEvents = pgTable(
	"tenant_sponsorship_rule_events",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id, { onDelete: "cascade" }),
		chainId: bigint("chain_id", { mode: "number" }).notNull(),
		ruleId: uuid("rule_id").notNull(),
		action: text("action", {
			enum: ["created", "updated", "deleted", "expired-removed"],
		}).notNull(),
		/** The rule after the change, or before a removal. */
		rule: jsonb("rule").notNull(),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
		/** Null when wallet-api made the change itself: a migration, or removing an expired rule. */
		createdByKeyHash: text("created_by_key_hash"),
	},
	(t) => [
		index("tenant_sponsorship_rule_events_tenant_idx").on(
			t.tenantId,
			t.chainId,
			t.createdAt,
		),
	],
);

export const tenantSponsorshipHistory = pgTable(
	"tenant_sponsorship_history",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id, { onDelete: "cascade" }),
		chainId: bigint("chain_id", { mode: "number" }).notNull(),
		config: jsonb("config").notNull(),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
		createdByKeyHash: text("created_by_key_hash"),
	},
	(t) => [
		index("tenant_sponsorship_history_tenant_idx").on(t.tenantId, t.createdAt),
	],
);

/** Cache of on-chain per-tenant balances. Rebuilt from events; never the authority. */
export const paymasterTenants = pgTable(
	"paymaster_tenants",
	{
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id, { onDelete: "cascade" }),
		chainId: bigint("chain_id", { mode: "number" }).notNull(),
		paymasterAddress: text("paymaster_address").notNull(),
		/** wei, as a numeric string — bigints do not survive JSON or a JS number. */
		balanceWei: numeric("balance_wei", { precision: 78, scale: 0 })
			.notNull()
			.default("0"),
		deficitWei: numeric("deficit_wei", { precision: 78, scale: 0 })
			.notNull()
			.default("0"),
		withdrawAddress: text("withdraw_address"),
		lastSyncedBlock: bigint("last_synced_block", { mode: "bigint" }),
		lastSyncedAt: timestamp("last_synced_at", { withTimezone: true }),
	},
	(t) => [primaryKey({ columns: [t.tenantId, t.chainId] })],
);

export const sponsorshipReservations = pgTable(
	"sponsorship_reservations",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id, { onDelete: "cascade" }),
		chainId: bigint("chain_id", { mode: "number" }).notNull(),
		sender: text("sender").notNull(),
		nonce: numeric("nonce", { precision: 78, scale: 0 }).notNull(),
		useropHash: text("userop_hash"),
		maxCostWei: numeric("max_cost_wei", { precision: 78, scale: 0 }).notNull(),
		feeWei: numeric("fee_wei", { precision: 78, scale: 0 }).notNull(),
		overheadWei: numeric("overhead_wei", { precision: 78, scale: 0 }).notNull(),
		totalWei: numeric("total_wei", { precision: 78, scale: 0 }).notNull(),
		state: text("state", {
			enum: ["reserved", "settled", "expired", "released"],
		})
			.notNull()
			.default("reserved"),
		expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
		settledAt: timestamp("settled_at", { withTimezone: true }),
	},
	(t) => [
		index("sponsorship_reservations_tenant_state_idx").on(
			t.tenantId,
			t.chainId,
			t.state,
		),
		index("sponsorship_reservations_expires_at_idx").on(t.expiresAt),
		index("sponsorship_reservations_userop_hash_idx").on(t.useropHash),
	],
);

/** One row per observed `Sponsored` event — the R-43 breakdown a tenant reconciles against. */
export const sponsorshipSettlements = pgTable(
	"sponsorship_settlements",
	{
		chainId: bigint("chain_id", { mode: "number" }).notNull(),
		useropHash: text("userop_hash").notNull(),
		tenantId: uuid("tenant_id").references(() => tenants.id, {
			onDelete: "set null",
		}),
		sender: text("sender").notNull(),
		gasCostWei: numeric("gas_cost_wei", { precision: 78, scale: 0 }).notNull(),
		feeWei: numeric("fee_wei", { precision: 78, scale: 0 }).notNull(),
		overheadWei: numeric("overhead_wei", { precision: 78, scale: 0 }).notNull(),
		totalWei: numeric("total_wei", { precision: 78, scale: 0 }).notNull(),
		success: boolean("success").notNull(),
		blockNumber: bigint("block_number", { mode: "bigint" }).notNull(),
		logIndex: bigint("log_index", { mode: "number" }).notNull(),
		observedAt: timestamp("observed_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
	},
	(t) => [
		primaryKey({ columns: [t.chainId, t.useropHash] }),
		index("sponsorship_settlements_tenant_idx").on(t.tenantId, t.observedAt),
		// GET /v1/platform/usage: one chain over a time range (migration 0010)
		index("sponsorship_settlements_chain_observed_idx").on(
			t.chainId,
			t.observedAt,
		),
	],
);

/**
 * Every evaluation, allowed or refused, including the pre-flight ones that never became
 * transactions. This is what answers "why was this sponsored?", "why was this refused?" and
 * "what was it charged?", and it is what makes a refusal-rate spike computable.
 */
export const sponsorshipDecisions = pgTable(
	"sponsorship_decisions",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id, { onDelete: "cascade" }),
		chainId: bigint("chain_id", { mode: "number" }).notNull(),
		userId: uuid("user_id").references(() => users.id, {
			onDelete: "set null",
		}),
		sessionId: uuid("session_id").references(() => sessions.id, {
			onDelete: "set null",
		}),
		method: text("method", { enum: ["stub", "data"] }).notNull(),
		sender: text("sender").notNull(),
		useropHash: text("userop_hash"),
		outcome: text("outcome", { enum: ["allowed", "refused"] }).notNull(),
		reason: text("reason"),
		ruleResults: jsonb("rule_results").notNull().default([]),
		/** The rules that allowed the operation's application calls; empty for wallet management alone. */
		ruleIds: uuid("rule_ids").array().notNull().default(sql`'{}'`),
		feeWei: numeric("fee_wei", { precision: 78, scale: 0 }),
		reservationId: uuid("reservation_id").references(
			() => sponsorshipReservations.id,
			{ onDelete: "set null" },
		),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
	},
	(t) => [
		index("sponsorship_decisions_tenant_created_idx").on(
			t.tenantId,
			t.createdAt,
		),
		// GET /v1/platform/usage: one chain over a time range (migration 0010)
		index("sponsorship_decisions_chain_created_idx").on(t.chainId, t.createdAt),
	],
);

/** Deployment-wide chain state: the right-hand side of the accounting invariant. */
export const paymasterState = pgTable("paymaster_state", {
	chainId: bigint("chain_id", { mode: "number" }).primaryKey(),
	paymasterAddress: text("paymaster_address").notNull(),
	treasuryWei: numeric("treasury_wei", { precision: 78, scale: 0 })
		.notNull()
		.default("0"),
	depositWei: numeric("deposit_wei", { precision: 78, scale: 0 })
		.notNull()
		.default("0"),
	stakeWei: numeric("stake_wei", { precision: 78, scale: 0 })
		.notNull()
		.default("0"),
	lastSyncedBlock: bigint("last_synced_block", { mode: "bigint" }),
	/** deposit − (Σ balances + treasury). Expected positive; its growth rate is the calibration signal. */
	invariantSlackWei: numeric("invariant_slack_wei", {
		precision: 78,
		scale: 0,
	}),
	checkedAt: timestamp("checked_at", { withTimezone: true }),
});

// ── Transaction display mappings ───────────────────────────────────────────────
//
// ERC-7730 descriptors a tenant publishes so the wallet can explain calls to its contracts
// (migration 0006). One row per (tenant, chain, contract); the tenant's own data, written only
// through its admin key, validated on write by @appliedblockchain/giano-tx-describe and
// re-validated when served.

export const tenantTxMappings = pgTable(
	"tenant_tx_mappings",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id, { onDelete: "cascade" }),
		chainId: bigint("chain_id", { mode: "number" }).notNull(),
		/** Lowercase 0x address; the descriptor's deployments must include (chainId, contract). */
		contract: text("contract").notNull(),
		descriptor: jsonb("descriptor").notNull(),
		updatedAt: timestamp("updated_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
		/** sha256 of the admin key that wrote it — who changed the mapping, without storing the key. */
		updatedByKeyHash: text("updated_by_key_hash"),
	},
	(t) => [
		unique("tenant_tx_mappings_tenant_id_chain_id_contract_key").on(
			t.tenantId,
			t.chainId,
			t.contract,
		),
	],
);

export const tenantTxMappingsHistory = pgTable(
	"tenant_tx_mappings_history",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		tenantId: uuid("tenant_id")
			.notNull()
			.references(() => tenants.id, { onDelete: "cascade" }),
		chainId: bigint("chain_id", { mode: "number" }).notNull(),
		contract: text("contract").notNull(),
		/** 'put' | 'delete' */
		action: text("action").notNull(),
		/** The descriptor written; null for a delete. */
		descriptor: jsonb("descriptor"),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
		createdByKeyHash: text("created_by_key_hash"),
	},
	(t) => [
		index("tenant_tx_mappings_history_tenant_idx").on(
			t.tenantId,
			t.chainId,
			t.createdAt,
		),
	],
);

// ── Chain relay policy ─────────────────────────────────────────────────────────────
//
// One row per chain (openspec chain-relay-policy-console). Seeded by wallet-api at boot for every
// served chain without one, then edited by platform admins. GIANO_CHAINS and the USEROP_* env vars
// override it field by field (services/chain-policy.ts).

export const chainRelayPolicyActions = ["seed", "update"] as const;

export const chainRelayPolicy = pgTable("chain_relay_policy", {
	chainId: bigint("chain_id", { mode: "number" }).primaryKey(),
	/** Validated by `storedChainPolicySchema` (services/chain-policy.ts) on every write and read. */
	policy: jsonb("policy").notNull(),
	version: integer("version").notNull().default(1),
	updatedAt: timestamp("updated_at", { withTimezone: true })
		.notNull()
		.defaultNow(),
	/** 'platform-admin:<id>:<address>' | 'system:seed' */
	updatedBy: text("updated_by").notNull(),
});

/** Append-only record of every chain relay policy write. */
export const chainRelayPolicyHistory = pgTable(
	"chain_relay_policy_history",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		chainId: bigint("chain_id", { mode: "number" }).notNull(),
		action: text("action", { enum: chainRelayPolicyActions }).notNull(),
		actor: text("actor").notNull(),
		platformAdminSessionId: uuid("platform_admin_session_id").references(
			() => platformAdminSessions.id,
		),
		before: jsonb("before"),
		after: jsonb("after").notNull(),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
	},
	(t) => [
		index("chain_relay_policy_history_chain_idx").on(t.chainId, t.createdAt),
	],
);

// ── The sponsorship signer (openspec hsm-signing-keys, design D3) ─────────────────

export const sponsorshipSignerKinds = ["local", "hsm"] as const;
/** Only a platform admin's switch writes the signer; nothing is written at boot. */
export const sponsorshipSignerActions = ["update"] as const;

/**
 * The active sponsorship signer: one row (`id = 1`), because one key signs for every chain. Written only
 * by a platform admin's switch; with no row, the environment's signer signs. No private key: a `local`
 * row has no `keyRef`, and wallet-api signs with the key from its environment.
 */
export const sponsorshipSigner = pgTable("sponsorship_signer", {
	id: smallint("id").primaryKey().default(1),
	kind: text("kind", { enum: sponsorshipSignerKinds }).notNull(),
	/** The KMS key ARN; set for `hsm` only (a check in migration 0019). */
	keyRef: text("key_ref"),
	/** Lower case. */
	address: text("address").notNull(),
	version: integer("version").notNull().default(1),
	updatedAt: timestamp("updated_at", { withTimezone: true })
		.notNull()
		.defaultNow(),
	/** 'platform-admin:<id>:<address>' */
	updatedBy: text("updated_by").notNull(),
});

/** Append-only record of every sponsorship signer write; `before` and `after` are `{ kind, keyRef, address }`. */
export const sponsorshipSignerHistory = pgTable(
	"sponsorship_signer_history",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		action: text("action", { enum: sponsorshipSignerActions }).notNull(),
		actor: text("actor").notNull(),
		platformAdminSessionId: uuid("platform_admin_session_id").references(
			() => platformAdminSessions.id,
		),
		before: jsonb("before"),
		after: jsonb("after").notNull(),
		createdAt: timestamp("created_at", { withTimezone: true })
			.notNull()
			.defaultNow(),
	},
	(t) => [
		index("sponsorship_signer_history_created_idx").on(t.createdAt, t.id),
	],
);
