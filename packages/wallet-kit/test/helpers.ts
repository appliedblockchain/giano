import type {
	PendingRequest,
	PendingRequestOf,
	ScreenKind,
} from "../src/requests";

type Store = { readonly current: PendingRequest | null };

/** A pending request the user approves or rejects: every kind but the notices. */
export type PendingConsent = Extract<PendingRequest, { approve: () => void }>;

/**
 * The pending request; fails the test when there is none.
 *
 * With a kind, the request of that kind, typed: fails when another kind is on screen. Without
 * one, a request for consent (`approve` / `reject`): fails when a notice is on screen.
 */
export function pendingOf(store: Store): PendingConsent;
export function pendingOf<K extends ScreenKind>(
	store: Store,
	kind: K,
): PendingRequestOf<K>;
export function pendingOf(store: Store, kind?: ScreenKind): PendingRequest {
	const pending = store.current;
	if (!pending) throw new Error("expected a pending consent request");
	if (kind !== undefined && pending.kind !== kind) {
		throw new Error(
			`expected a pending '${kind}' request, got '${pending.kind}'`,
		);
	}
	if (kind === undefined && !("approve" in pending)) {
		throw new Error(
			`expected a request for consent, got the '${pending.kind}' notice`,
		);
	}
	return pending;
}
