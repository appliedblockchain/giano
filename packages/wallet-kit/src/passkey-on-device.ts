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
export function markJoiningPasskeyOnDevice(now: number = Date.now()): void {
	try {
		localStorage.setItem(KEY, "1");
		localStorage.setItem(JOINING_UNTIL_KEY, String(now + JOINING_WINDOW_MS));
	} catch {
		// Storage blocked: see markPasskeyOnDevice.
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
 * The name a new passkey shows in the browser's and the password manager's picker. Every passkey for
 * a wallet origin shares its relying party, so the name is what tells them apart: the wallet it
 * belongs to when that is known (a passkey added to an existing wallet), else the day it was made
 * (a first passkey, whose wallet is derived from it afterwards).
 */
export function passkeyName(
	brand: string,
	walletAddress?: string,
	now: Date = new Date(),
): string {
	if (walletAddress && /^0x[0-9a-fA-F]{40}$/.test(walletAddress)) {
		return `${brand} · ${walletAddress.slice(0, 6)}…${walletAddress.slice(-4)}`;
	}
	// The local date, as the user would say it: a UTC date is tomorrow's for an evening west of UTC.
	const pad = (n: number) => String(n).padStart(2, "0");
	return `${brand} · ${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
}
