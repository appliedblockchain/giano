/**
 * What the wallet origin remembers about the passkeys on this device.
 *
 * The external user id a device stores names whom it last knew, not which passkeys it holds: a
 * passkey added from another device (WM-18) belongs to another user, and a returning user's synced
 * passkey reaches a browser that stores no id at all. So the connect screen asks the browser for
 * whichever passkey the device holds once it knows the device holds one, rather than trusting the
 * stored id. Storage can be blocked or cleared; then the device is treated as holding none, and the
 * user can still choose "use a passkey I already have".
 */

import {
	browserStorage,
	PASSKEY_JOINING_UNTIL_KEY as JOINING_UNTIL_KEY,
	PASSKEY_ON_DEVICE_KEY as KEY,
} from "./storage";

/**
 * How long a deposited passkey may wait for the other device's approval: the longest a pending
 * addition can live (PENDING_ADDITION_TTL_SECONDS is at most 1800).
 */
const JOINING_WINDOW_MS = 30 * 60 * 1000;

/** Records that this device holds a passkey for the wallet origin: after a sign-in or a registration. */
export function markPasskeyOnDevice(): void {
	try {
		browserStorage.setItem(KEY, "1");
		// A passkey that signed in or registered is known to wallet-api: nothing is pending any more.
		browserStorage.removeItem(JOINING_UNTIL_KEY);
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
		browserStorage.setItem(KEY, "1");
		// Never shortened: a passkey joining through an invite may still be waiting.
		const until = Math.max(
			now + windowMs,
			Number(browserStorage.getItem(JOINING_UNTIL_KEY) ?? 0),
		);
		browserStorage.setItem(JOINING_UNTIL_KEY, String(until));
	} catch {
		// Storage blocked: see markPasskeyOnDevice.
	}
}

/** True when this device is known to hold a passkey for the wallet origin. */
export function hasPasskeyOnDevice(): boolean {
	try {
		return browserStorage.getItem(KEY) === "1";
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
		if (Number(browserStorage.getItem(JOINING_UNTIL_KEY) ?? 0) > now) return;
		browserStorage.removeItem(KEY);
		browserStorage.removeItem(JOINING_UNTIL_KEY);
	} catch {
		// Storage unavailable: nothing was remembered either.
	}
}
