import {
	RPC_ERRORS,
	TransportError,
	TransportRpcError,
} from "@appliedblockchain/giano-wallet-transport";

/** Opens one of the wallet's own views: see {@link createWalletViews}. */
export type OpenView = (
	method: string,
	requestParams?: unknown,
) => Promise<void>;

/**
 * Builds the function that opens the wallet's own views (management, pending members) and keeps
 * track of the one that is open.
 */
export function createWalletViews({
	requestViaWallet,
	focusPopup,
	dismissPopup,
	unanswered,
}: {
	/** Sends one request through the wallet popup. */
	requestViaWallet: <T>(
		method: string,
		requestParams: unknown,
		options?: { timeoutMs?: number | null },
	) => Promise<T>;
	/** Brings the popup to the front, when there is one. */
	focusPopup: () => void;
	dismissPopup: () => void;
	/** How many requests the wallet has not answered yet. */
	unanswered: () => number;
}): OpenView {
	/** The wallet's view that is open now, if one is. */
	let openedView: { method: string; closed: Promise<void> } | null = null;

	/**
	 * Opens one of the wallet's own views. Result-discarding (WM-40), and parameterless (WM-39): the
	 * wallet refuses any parameters a `request` came with. No timeout: the user may spend as long as
	 * they need in the view (adding a device alone can take the whole lifetime of its pairing code),
	 * and a timeout here reported a failure for changes that went through. Closing the popup still
	 * ends the request, as the user's rejection (4001).
	 *
	 * Asked for again while it is open, as when its popup is hidden behind the application, the view
	 * comes to the front and both calls settle with it. A second request would be refused.
	 */
	const openView = (method: string, requestParams?: unknown): Promise<void> => {
		const plain =
			requestParams === undefined ||
			requestParams === null ||
			(Array.isArray(requestParams) && requestParams.length === 0);
		if (plain && openedView?.method === method) {
			focusPopup();
			return openedView.closed;
		}
		const view = { method, closed: Promise.resolve() };
		if (plain && openedView === null) openedView = view;
		view.closed = (async () => {
			try {
				await requestViaWallet<void>(method, requestParams, {
					timeoutMs: null,
				});
			} catch (error) {
				if (error instanceof TransportError && error.code === "POPUP_CLOSED") {
					throw new TransportRpcError(
						RPC_ERRORS.USER_REJECTED,
						"the user closed the wallet window",
					);
				}
				throw error;
			} finally {
				if (openedView === view) openedView = null;
				// The popup is shared: a view refused because the user is busy with another request
				// must not close the popup they are working in.
				if (unanswered() === 0) dismissPopup();
			}
		})();
		return view.closed;
	};

	return openView;
}
