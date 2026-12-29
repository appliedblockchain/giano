import {
	createTransactionReview,
	createWalletHost,
	createWalletRuntimes,
	type PendingRequest,
	type PendingTransaction,
	type ScreenKind,
	type TransactionReview,
} from "@appliedblockchain/giano-wallet-kit";
import packageJson from "../package.json" with { type: "json" };
import { walletConfig } from "./config";
import { renderManage } from "./manage";
import { type RenderedRequest, render } from "./views";

/**
 * A BYO Wallet, built by the tenant: framework-free reference implementation of
 * a wallet origin ON THE KIT'S CORE (WK-31) — the same consent semantics as the stock
 * wallet-web, a visibly different everything else. Everything below the pixels — config
 * validation, per-chain runtimes, the transport host, the consent queue, the management
 * state machine — is `@appliedblockchain/giano-wallet-kit`; this file only renders.
 */

const config = walletConfig();
const runtimes = createWalletRuntimes(config);
// The wallet's own version goes into the transport handshake: this package's, never a constant.
/**
 * The request kinds this wallet renders, and so the only ones the kit's host raises here. It has
 * no screen for a member invite, for naming a new passkey, for account selection or for pending
 * members: the host refuses the first and the last (4200) and skips the other two, so none of
 * them can reach `render` and be shown as something else.
 */
const SCREENS = [
	"connect",
	"transaction",
	"sign",
	"manage",
	"refusal",
] as const satisfies readonly ScreenKind[];

const host = createWalletHost({
	runtimes,
	config,
	walletVersion: packageJson.version,
	screens: SCREENS,
});
const root = (() => {
	const element = document.getElementById("view");
	if (!element) throw new Error("#view is missing from the page");
	return element;
})();

let busy = false;
let managing = false;
/**
 * The kit's review of the transaction request on screen: it asks what each call does and whether
 * the fee is covered, and says when the request is approvable. Null for any other request.
 */
let review: TransactionReview | null = null;

/** The pending request when `render` has a screen for it. 'manage' has its own view, below. */
function rendered(pending: PendingRequest | null): RenderedRequest | null {
	if (!pending) return null;
	switch (pending.kind) {
		case "connect":
		case "transaction":
		case "sign":
		case "refusal":
			return pending;
		default:
			return null;
	}
}

const rerender = () => {
	if (managing) return; // the management view owns the root while it is open
	const pending = rendered(host.requests.current);
	render(root, pending && withBusy(pending), busy, review?.state ?? null);
};

/** Marks the popup busy after approval, while the provider runs the ceremony. */
function withBusy(pending: RenderedRequest): RenderedRequest {
	// A notice is closed, not approved: nothing runs afterwards.
	if (pending.kind === "refusal") return pending;
	return {
		...pending,
		approve: () => {
			busy = true;
			pending.approve();
			rerender();
		},
	};
}

/**
 * Starts the kit's review when a transaction request arrives, before anything approvable is
 * rendered; the BYO UI only renders its answers (WK-30). The sponsorship reason is written to the
 * console as well as shown, because a transient notice is gone by the time anyone investigates —
 * and the reason is what separates "this app is misconfigured" from "this app is out of credit".
 */
function startReview(pending: PendingTransaction): TransactionReview {
	const started = createTransactionReview(pending, {
		onPreflight: (result) => {
			if (result.state === "refused") {
				console.error("[giano-byo] sponsorship refused", {
					reason: result.reason,
					message: result.message,
					ruleResults: result.ruleResults,
				});
			} else if (result.state === "unavailable") {
				console.error("[giano-byo] sponsorship unavailable", {
					message: result.message,
				});
			} else if (result.state === "sponsored") {
				console.info(
					"[giano-byo] sponsorship available — fees covered by the app",
				);
			}
		},
		onPreflightFailed: (message) => {
			console.error("[giano-byo] sponsorship unavailable", { message });
		},
		onDescribed: (results) => {
			results.forEach((result, index) => {
				if (result.kind === "unknown")
					console.warn("[giano-byo] transaction not described", {
						call: index + 1,
						of: results.length,
						reason: result.reason,
						selector: result.selector,
					});
			});
		},
	});
	started.subscribe(rerender);
	return started;
}

function openManage(onClose?: () => void) {
	managing = true;
	renderManage(root, {
		runtimes,
		config,
		onClose: onClose
			? () => {
					managing = false;
					onClose();
					rerender();
				}
			: undefined,
	});
}

host.requests.subscribe((pending) => {
	// busy survives the approve-triggered null notification: the ceremony is still running.
	if (pending) busy = false;
	// A review belongs to one request: the answers of the one before are ignored from here.
	review?.stop();
	// WM-54/WM-60: the BYO wallet mounts its own management view for the manage request,
	// against the same kit (and therefore the same API) as the stock UI. Closing the
	// request when the view closes returns nothing to the dApp (WM-40).
	if (pending?.kind === "manage") {
		openManage(pending.close);
		return;
	}
	review = pending?.kind === "transaction" ? startReview(pending) : null;
	rerender();
});

if (window.opener) {
	rerender();
} else {
	// Opened directly (WM-56): the standalone entry is the management view, with the same
	// capabilities the popup path offers.
	openManage();
}
host.start();
window.addEventListener("beforeunload", () => host.stop());
