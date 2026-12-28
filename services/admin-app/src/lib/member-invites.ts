import type { PlatformTenant } from "./platform-api";

/** The tenant editor's member-invite fields, as the platform admin sees them. */
export type InviteForm = {
	memberInvites: boolean;
	/** How long a member invite lives, in whole hours, as typed. */
	inviteHours: string;
	/** Whether the member and the admin compare the passkey's fingerprint. */
	inviteFingerprintCheck: boolean;
};

/** wallet-api's bounds on an invite's life (openspec member-invites): one hour to thirty days. */
export const INVITE_HOURS = { min: 1, max: 30 * 24, default: 7 * 24 };

/** The lifetime in seconds, or null when it is not a whole number of hours within the bounds. */
export function inviteTtlSeconds(hours: string): number | null {
	const value = Number(hours);
	if (
		!Number.isInteger(value) ||
		value < INVITE_HOURS.min ||
		value > INVITE_HOURS.max
	)
		return null;
	return value * 3600;
}

/** Whether this wallet-api has the fingerprint option: one from before it does not send the field. */
export const hasFingerprintOption = (
	tenant: Pick<PlatformTenant, "memberInvites">,
): boolean => tenant.memberInvites?.fingerprintCheck !== undefined;

/**
 * The `memberInvites` part of a save: only what the platform admin changed from what the form opened
 * with (`start`). wallet-api keeps the rest as stored, so a save after a 412 never undoes another
 * admin's change to a field this one did not touch.
 *
 * Turning invites on also sends a ticked fingerprint check. Another admin may have turned it off
 * since, and invites must not go live without the check the form shows.
 */
export function invitesPatch(
	form: InviteForm,
	start: InviteForm,
	{ fingerprintOption }: { fingerprintOption: boolean },
): { memberInvites?: Partial<NonNullable<PlatformTenant["memberInvites"]>> } {
	const patch: Partial<NonNullable<PlatformTenant["memberInvites"]>> = {};
	const enabledChanged = form.memberInvites !== start.memberInvites;
	if (enabledChanged) patch.enabled = form.memberInvites;
	// With invites off, the form shows neither of the other two.
	if (form.memberInvites) {
		const ttlSeconds = inviteTtlSeconds(form.inviteHours);
		if (
			ttlSeconds !== null &&
			ttlSeconds !== inviteTtlSeconds(start.inviteHours)
		)
			patch.ttlSeconds = ttlSeconds;
		if (
			fingerprintOption &&
			(form.inviteFingerprintCheck !== start.inviteFingerprintCheck ||
				(enabledChanged && form.inviteFingerprintCheck))
		)
			patch.fingerprintCheck = form.inviteFingerprintCheck;
	}
	return Object.keys(patch).length > 0 ? { memberInvites: patch } : {};
}
