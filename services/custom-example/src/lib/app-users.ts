/**
 * A simulated application with users of its own (openspec app-sign-out): what an integrator's app
 * knows about its user, what it tells the wallet at a connect, and what it accepts back. There are no
 * passwords, on purpose: the section is about the two sessions, the application's and Giano's.
 */
export type AppUser = {
	id: string;
	name: string;
	/** The Giano account this application has on record for the user. */
	address?: string;
};

/** What the application last learned about the Giano session. It cannot read it. */
export type GianoSession = "unknown" | "open" | "ended" | "maybe-open";

export type AppState = {
	users: AppUser[];
	signedInId?: string;
	giano: GianoSession;
};

export const INITIAL_APP_STATE: AppState = {
	users: [
		{ id: "ana", name: "Ana" },
		{ id: "ben", name: "Ben" },
	],
	giano: "unknown",
};

/** `auto` is what an application should do; the others show what each value changes. */
export type HintMode =
	| "auto"
	| "none"
	| "login-hint"
	| "create"
	| "select-account";

export type ConnectParams = {
	loginHint?: string;
	prompt?: "create" | "select_account";
	passkeyUserName?: string;
};

/** The params of the user's `eth_requestAccounts`. */
export function connectParamsFor(user: AppUser, mode: HintMode): ConnectParams {
	const named = { passkeyUserName: user.name };
	const hint = user.address ? { loginHint: user.address } : {};
	switch (mode) {
		case "none":
			return named;
		case "login-hint":
			return { ...named, ...hint };
		case "create":
			return { ...named, prompt: "create" };
		case "select-account":
			return { ...named, prompt: "select_account" };
		case "auto":
			return user.address
				? { ...named, ...hint }
				: { ...named, prompt: "create" };
	}
}

export type AddressCheck = { ok: true } | { ok: false; reason: string };

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/**
 * The check every application must make: the wallet guides the user and decides nothing, so the
 * account that comes back can be anyone's.
 */
export function checkAddress(
	users: readonly AppUser[],
	user: AppUser,
	address: string,
): AddressCheck {
	const owner = users.find(
		(other) =>
			other.id !== user.id && other.address && same(other.address, address),
	);
	if (owner)
		return {
			ok: false,
			reason: `this account belongs to ${owner.name}, not ${user.name}`,
		};
	if (user.address && !same(user.address, address))
		return {
			ok: false,
			reason: `this is not the account on record for ${user.name}`,
		};
	return { ok: true };
}

/** Puts the account on record for the user. */
export const linkAddress = (
	state: AppState,
	userId: string,
	address: string,
): AppState => ({
	...state,
	users: state.users.map((user) =>
		user.id === userId ? { ...user, address } : user,
	),
});

const keyFor = (walletOrigin: string) => `giano-demo:app-users:${walletOrigin}`;

export function loadAppState(walletOrigin: string): AppState {
	try {
		const raw = localStorage.getItem(keyFor(walletOrigin));
		const saved = raw ? (JSON.parse(raw) as Partial<AppState>) : undefined;
		return Array.isArray(saved?.users)
			? { ...INITIAL_APP_STATE, ...saved }
			: INITIAL_APP_STATE;
	} catch {
		return INITIAL_APP_STATE;
	}
}

export function saveAppState(walletOrigin: string, state: AppState): void {
	try {
		localStorage.setItem(keyFor(walletOrigin), JSON.stringify(state));
	} catch (error) {
		console.warn("[giano-demo] the simulated users could not be saved", error);
	}
}

export type SignOut = () => Promise<{ ended: boolean }>;

/** The provider's `signOut`, or undefined when the installed connector is older than it. */
export function signOutOf(provider: object): SignOut | undefined {
	const { signOut } = provider as { signOut?: unknown };
	return typeof signOut === "function"
		? () => (signOut as SignOut).call(provider)
		: undefined;
}
