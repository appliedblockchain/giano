/**
 * What the wallet origin remembers about the passkeys on this device, and how it names new ones.
 *
 * The external user id a device stores names whom it last knew, not which passkeys it holds: a
 * passkey added from another device (WM-18) belongs to another user, and a returning user's synced
 * passkey reaches a browser that stores no id at all. So the connect screen asks the browser for
 * whichever passkey the device holds once it knows the device holds one, rather than trusting the
 * stored id. Storage can be blocked or cleared; then the device is treated as holding none, and the
 * user can still choose "use a passkey I already have".
 */

import { displayNameOf } from "@appliedblockchain/giano-wallet-transport";

const KEY = "giano:passkey-on-device";
/** Until when a passkey this device deposited into a pending addition may still be approved. */
const JOINING_UNTIL_KEY = "giano:passkey-joining-until";
/**
 * How long a deposited passkey may wait for the other device's approval: the longest a pending
 * addition can live (PENDING_ADDITION_TTL_SECONDS is at most 1800).
 */
const JOINING_WINDOW_MS = 30 * 60 * 1000;

/** Records that this device holds a passkey for the wallet origin: after a sign-in or a registration. */
export function markPasskeyOnDevice(): void {
	try {
		localStorage.setItem(KEY, "1");
		// A passkey that signed in or registered is known to wallet-api: nothing is pending any more.
		localStorage.removeItem(JOINING_UNTIL_KEY);
	} catch {
		// Storage blocked: the connect screen then offers the held-passkey sign-in as the alternative.
	}
}

/**
 * Records that this device holds a passkey it deposited into a pending addition (a claim). Until the
 * other device can no longer approve it, a sign-in wallet-api refuses as `unknown-credential` does not
 * remove the mark: the approval may simply not have happened yet, and nothing would mark the device
 * again once it does.
 */
export function markJoiningPasskeyOnDevice(
	now: number = Date.now(),
	/** How long the approval may take: a claim's 30 minutes unless given, an invite's days. */
	windowMs: number = JOINING_WINDOW_MS,
): void {
	try {
		localStorage.setItem(KEY, "1");
		// Never shortened: a passkey joining through an invite may still be waiting.
		const until = Math.max(
			now + windowMs,
			Number(localStorage.getItem(JOINING_UNTIL_KEY) ?? 0),
		);
		localStorage.setItem(JOINING_UNTIL_KEY, String(until));
	} catch {
		// Storage blocked: see markPasskeyOnDevice.
	}
}

/** The invites this device set up a passkey for, by the token's hash: never the token itself. */
const INVITE_JOINS_KEY = "giano:invite-joins";
/** How long an invite's passkey may wait for approval: the longest invite lifetime, 30 days, and a day. */
export const INVITE_JOIN_WINDOW_MS: number = 31 * 24 * 60 * 60 * 1000;

type InviteJoins = Record<
	string,
	{ fingerprint: string; label: string | null; until: number }
>;

async function inviteKey(inviteToken: string): Promise<string> {
	const digest = await crypto.subtle.digest(
		"SHA-256",
		new TextEncoder().encode(inviteToken),
	);
	return [...new Uint8Array(digest)]
		.map((byte) => byte.toString(16).padStart(2, "0"))
		.join("");
}

/**
 * The stored records still in their window; throws when storage is unavailable. A record past its
 * window is deleted here too, not only at the next write: it holds the invite's label, which can
 * name a person, and it must not outlive its use on a shared computer.
 */
function readInviteJoins(now: number): InviteJoins {
	const raw = localStorage.getItem(INVITE_JOINS_KEY);
	let parsed: unknown = {};
	try {
		parsed = raw ? JSON.parse(raw) : {};
	} catch {
		parsed = {};
	}
	const joins: InviteJoins = {};
	for (const [key, value] of Object.entries(
		typeof parsed === "object" && parsed !== null ? parsed : {},
	)) {
		const entry = value as {
			fingerprint?: unknown;
			label?: unknown;
			until?: unknown;
		};
		if (
			typeof entry?.fingerprint === "string" &&
			typeof entry.until === "number" &&
			entry.until > now
		)
			joins[key] = {
				fingerprint: entry.fingerprint,
				label: typeof entry.label === "string" ? entry.label : null,
				until: entry.until,
			};
	}
	const stored =
		typeof parsed === "object" && parsed !== null
			? Object.keys(parsed).length
			: 0;
	if (Object.keys(joins).length !== stored) {
		if (Object.keys(joins).length === 0)
			localStorage.removeItem(INVITE_JOINS_KEY);
		else localStorage.setItem(INVITE_JOINS_KEY, JSON.stringify(joins));
	}
	return joins;
}

/**
 * Records that this device set up the passkey with `fingerprint` for an invite (openspec
 * member-invites). The join screen waits for approval, and marks the device once approved, only
 * where this record exists: anywhere else, a used link is someone else's passkey.
 */
export async function recordInviteJoin(
	inviteToken: string,
	fingerprint: string,
	/** Who the invite is for, as the claim named it, so a reopened link can show it again. */
	label: string | null = null,
	now: number = Date.now(),
): Promise<void> {
	const key = await inviteKey(inviteToken);
	try {
		const joins = readInviteJoins(now);
		joins[key] = { fingerprint, label, until: now + INVITE_JOIN_WINDOW_MS };
		localStorage.setItem(INVITE_JOINS_KEY, JSON.stringify(joins));
	} catch {
		// Storage blocked: inviteJoinOnDevice then reports "unknown".
	}
}

/**
 * Whether this device set up a passkey for the invite: its fingerprint when it did, null when it did
 * not, and "unknown" when storage cannot be read, where nothing can be told either way.
 */
export async function inviteJoinOnDevice(
	inviteToken: string,
	now: number = Date.now(),
): Promise<{ fingerprint: string; label: string | null } | null | "unknown"> {
	const key = await inviteKey(inviteToken);
	try {
		const entry = readInviteJoins(now)[key];
		return entry
			? { fingerprint: entry.fingerprint, label: entry.label }
			: null;
	} catch {
		return "unknown";
	}
}

/** Drops the record of an invite once it was approved, declined or expired. */
export async function forgetInviteJoin(inviteToken: string): Promise<void> {
	const key = await inviteKey(inviteToken);
	try {
		const joins = readInviteJoins(Date.now());
		delete joins[key];
		localStorage.setItem(INVITE_JOINS_KEY, JSON.stringify(joins));
	} catch {
		// Storage unavailable: nothing was recorded either.
	}
}

/** True when this device is known to hold a passkey for the wallet origin. */
export function hasPasskeyOnDevice(): boolean {
	try {
		return localStorage.getItem(KEY) === "1";
	} catch {
		return false;
	}
}

/**
 * Forgets that this device holds a passkey: wallet-api did not know the one it signed in with (a
 * joining passkey whose addition was declined or expired). The next connect goes back to the
 * default instead of offering a sign-in that cannot work.
 */
export function forgetPasskeyOnDevice(now: number = Date.now()): void {
	try {
		// A joining passkey may still be approved: keep the mark until it no longer can be.
		if (Number(localStorage.getItem(JOINING_UNTIL_KEY) ?? 0) > now) return;
		localStorage.removeItem(KEY);
		localStorage.removeItem(JOINING_UNTIL_KEY);
	} catch {
		// Storage unavailable: nothing was remembered either.
	}
}

/**
 * The name a new passkey shows in the browser's and the password manager's picker:
 * `<brand> · <name>`, or the brand alone without a valid name (openspec app-passkey-names). The brand
 * always comes first, so a name the application gave can neither hide nor imitate it.
 *
 * @param name - Who the passkey is for: the name the application gave for its user, or an invite's
 *               label. Ignored when it breaks the rule of `displayNameOf`, and when it is an address,
 *               which users do not recognise.
 * @param _now - Deprecated and ignored: the name no longer carries the day. Kept so a caller that
 *               passes it still compiles.
 */
export function passkeyName(brand: string, name?: string, _now?: Date): string {
	const valid = displayNameOf(name);
	if (valid === null || /^0x[0-9a-fA-F]{40}$/.test(valid)) return brand;
	return `${brand} · ${valid}`;
}
