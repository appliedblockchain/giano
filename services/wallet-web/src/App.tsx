import type {
	PendingRequest,
	ScreenKind,
	WalletConfig,
} from "@appliedblockchain/giano-wallet-kit";
import {
	SCREEN_KINDS,
	walletLinkFromUrl,
} from "@appliedblockchain/giano-wallet-kit";
import {
	usePendingRequest,
	useWalletKit,
	WalletHostProvider,
} from "@appliedblockchain/giano-wallet-kit/react";
import { useEffect, useState } from "react";
import { AccountMismatch } from "./views/AccountMismatch";
import { Connect } from "./views/Connect";
import { ConnectRefused } from "./views/ConnectRefused";
import { InviteMember } from "./views/InviteMember";
import { Manage } from "./views/Manage";
import { PasskeyCreated } from "./views/PasskeyCreated";
import { PasskeyDeviceGuidance } from "./views/PasskeyDeviceGuidance";
import { ReviewPendingMembers } from "./views/ReviewPendingMembers";
import { ReviewTransaction } from "./views/ReviewTransaction";
import { SignMessage } from "./views/SignMessage";

// This package's own version, set by Vite at build (vite.config.ts); it goes into the handshake.
const WALLET_VERSION = __WALLET_VERSION__;

/**
 * The request kinds this UI renders, which is all of them: the host raises no other. The naming
 * step after a new wallet ('created'), account selection ('account-mismatch') and the pending
 * members screen are on because their views are below.
 */
const SCREENS: readonly ScreenKind[] = SCREEN_KINDS;

/** A request the user approves or rejects: every kind but the notices, which only close. */
type ConsentRequest = Extract<PendingRequest, { approve: () => void }>;

/**
 * The stock wallet origin: the kit's runtimes and host behind Giano's own pixels. All of
 * the orchestration — per-chain runtimes, the consent gate, the management state machine —
 * lives in @appliedblockchain/giano-wallet-kit (WK-30); this tree only renders.
 */
export function App({ config }: { config: WalletConfig }) {
	return (
		<WalletHostProvider
			config={config}
			walletVersion={WALLET_VERSION}
			screens={SCREENS}
			appPasskeyNames
		>
			<Popup config={config} />
		</WalletHostProvider>
	);
}

function Popup({ config }: { config: WalletConfig }) {
	const { host } = useWalletKit();
	const pending = usePendingRequest();
	// What the approved request was: an invite needs no passkey, so it says so instead.
	const [processing, setProcessing] = useState<ScreenKind | null>(null);

	// A window an application opened is a popup, unless it was opened on an invite or pairing link:
	// that page is the member's or the new device's, whatever opened it. Read once, before Manage
	// takes the link out of the address bar.
	const [isPopup] = useState(
		() =>
			typeof window !== "undefined" &&
			!!window.opener &&
			walletLinkFromUrl(window.location.href) === null,
	);

	useEffect(() => {
		if (pending) setProcessing(null);
	}, [pending]);

	/** The same action, which first records what was approved for the status shown meanwhile. */
	const processingThen = (kind: ScreenKind, action: () => void) => () => {
		setProcessing(kind);
		action();
	};
	/** A request for consent whose approving actions record what was approved. */
	const withProcessing = <Request extends ConsentRequest>(
		request: Request,
	): Request => ({
		...request,
		approve: processingThen(request.kind, request.approve),
		...("approveAlternative" in request && request.approveAlternative
			? {
					approveAlternative: processingThen(
						request.kind,
						request.approveAlternative,
					),
				}
			: {}),
		...("approveNewAccount" in request && request.approveNewAccount
			? {
					approveNewAccount: processingThen(
						request.kind,
						request.approveNewAccount,
					),
				}
			: {}),
	});

	return (
		<div className="shell">
			<div className="brand">{config.branding.name}</div>

			{pending?.kind === "connect" ||
			pending?.kind === "transaction" ||
			pending?.kind === "sign" ||
			(processing && processing !== "invite") ? (
				<PasskeyDeviceGuidance />
			) : null}

			{pending?.kind === "connect" ? (
				<Connect request={withProcessing(pending)} />
			) : null}
			{/* The account signed in with is not the one the app expected: said here before the app hears. */}
			{pending?.kind === "account-mismatch" ? (
				<AccountMismatch request={withProcessing(pending)} />
			) : null}
			{/* A connect the user approved, refused by the wallet: said here before the app hears it. */}
			{pending?.kind === "refusal" ? (
				<ConnectRefused request={pending} />
			) : null}
			{/* A connect created a new wallet: name its passkey before the app hears back. */}
			{pending?.kind === "created" ? (
				<PasskeyCreated request={pending} />
			) : null}
			{pending?.kind === "transaction" ? (
				<ReviewTransaction
					request={withProcessing(pending)}
					runtime={pending.runtime}
				/>
			) : null}
			{pending?.kind === "sign" ? (
				<SignMessage request={withProcessing(pending)} />
			) : null}
			{/* The management interface, opened by the application (WM-54). Closing it resolves
          the transport request with nothing (WM-40); the same view serves the standalone
          entry below, so the two entry points share one set of capabilities (WM-56). */}
			{pending?.kind === "manage" ? <Manage onClose={pending.close} /> : null}
			{/* Only the members waiting for approval, opened by the application the same way. */}
			{pending?.kind === "pending-members" ? (
				<ReviewPendingMembers onClose={pending.close} />
			) : null}
			{/* A member invite asked for by the application (openspec member-invites). */}
			{pending?.kind === "invite" ? (
				<InviteMember request={withProcessing(pending)} />
			) : null}

			{!pending && processing ? (
				<div className="status">
					<span className="spinner" />{" "}
					{processing === "invite"
						? "Creating the invite, then returning to the app…"
						: "Follow your browser's passkey prompt, then return to the app…"}
				</div>
			) : null}

			{!pending && !processing && isPopup ? (
				<div className="status">
					Waiting for a request from {host.dappOrigin ?? "the application"}…
				</div>
			) : null}

			{!pending && !processing && !isPopup ? <Manage /> : null}
		</div>
	);
}
