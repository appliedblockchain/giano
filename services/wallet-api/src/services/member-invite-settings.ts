import { z } from "zod";
import type { tenants } from "../db/schema.js";

/** The tenant setting behind member invites (openspec member-invites): its schema, patch and stored form. */

/** `memberInvites` as the tenant row holds it. */
export type StoredMemberInvites =
	(typeof tenants.$inferSelect)["memberInvites"];

/** One hour to thirty days: long enough for an admin who is away, bounded for a link in an inbox. */
export const MEMBER_INVITE_TTL = {
	min: 3600,
	max: 2_592_000,
	default: 604_800,
};

/**
 * Security level 1 for adding a passkey (openspec member-invites). Off unless a platform admin
 * turns it on: it lets a wallet's admin approve a new owner without a live fingerprint check.
 */
export const memberInvitesSchema = z
	.object({
		enabled: z.boolean(),
		ttlSeconds: z
			.number()
			.int()
			.min(MEMBER_INVITE_TTL.min)
			.max(MEMBER_INVITE_TTL.max)
			.default(MEMBER_INVITE_TTL.default),
		/**
		 * Whether the member and the admin are shown the passkey's fingerprint to compare (openspec
		 * invite-fingerprint-option). On unless a platform admin turns it off, for a tenant that trusts
		 * its own delivery of the links: off, nothing tells the admin that someone else used the link.
		 */
		fingerprintCheck: z.boolean().default(true),
	})
	.strict();

export type MemberInvites = z.infer<typeof memberInvitesSchema>;

/**
 * A PATCH of `memberInvites` names only what changes: the rest stays as stored. The full schema's
 * defaults would otherwise fill an absent field, so turning invites off and on again would reset the
 * lifetime to 7 days and turn the fingerprint check back on.
 */
export const memberInvitesPatchSchema = z
	.object({
		enabled: z.boolean(),
		ttlSeconds: z
			.number()
			.int()
			.min(MEMBER_INVITE_TTL.min)
			.max(MEMBER_INVITE_TTL.max),
		fingerprintCheck: z.boolean(),
	})
	.partial()
	.strict();

/** A stored value read back: anything that does not parse means invites off, and the check on. */
export function memberInvitesOf(raw: unknown): MemberInvites {
	const parsed = memberInvitesSchema.safeParse(raw);
	return parsed.success
		? parsed.data
		: {
				enabled: false,
				ttlSeconds: MEMBER_INVITE_TTL.default,
				fingerprintCheck: true,
			};
}

/**
 * `memberInvites` as it is stored: `fingerprintCheck` only when it is off. Every write stores the
 * whole field, and a wallet-api from before the option refuses a value that has it, which means
 * invites off. Stored for everyone, a rollback would turn invites off for tenants that never used it.
 */
export function storedMemberInvites({
	fingerprintCheck,
	...rest
}: MemberInvites): StoredMemberInvites {
	return fingerprintCheck ? rest : { ...rest, fingerprintCheck };
}
