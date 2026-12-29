/**
 * The invites this device set up a passkey for (openspec member-invites), so the device that set
 * one up can wait for its approval, and any other device is told the link was already used.
 * Records are kept by the hash of the invite's token, never the token itself. Storage can be
 * blocked: then nothing is recorded, and nothing can be told either way.
 */

import { browserStorage, INVITE_JOINS_KEY } from "./storage";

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
	const raw = browserStorage.getItem(INVITE_JOINS_KEY);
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
			browserStorage.removeItem(INVITE_JOINS_KEY);
		else browserStorage.setItem(INVITE_JOINS_KEY, JSON.stringify(joins));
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
		browserStorage.setItem(INVITE_JOINS_KEY, JSON.stringify(joins));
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
		browserStorage.setItem(INVITE_JOINS_KEY, JSON.stringify(joins));
	} catch {
		// Storage unavailable: nothing was recorded either.
	}
}
