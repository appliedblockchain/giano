import type {
	ManagementController,
	PendingInviteRow,
} from "@appliedblockchain/giano-wallet-kit";
import { useState } from "react";
import { addedFromLabel } from "./shared";

/**
 * One pending member. Cancelling spends the invite's token for good, and is how an admin stops a
 * leaked link, so it asks first, shows when it runs, and says when it did not work.
 */
export function PendingMemberRow({
	invite,
	actions,
}: {
	invite: PendingInviteRow;
	actions: ManagementController;
}) {
	const [confirming, setConfirming] = useState(false);
	const [cancelling, setCancelling] = useState(false);
	const [cancelFailed, setCancelFailed] = useState(false);
	const cancel = async () => {
		setCancelling(true);
		setCancelFailed(false);
		try {
			if (!(await actions.cancelInvite(invite.id))) setCancelFailed(true);
			else setConfirming(false);
		} finally {
			setCancelling(false);
		}
	};
	return (
		<div
			className="owner-row"
			data-testid="manage-pending-member"
			data-status={invite.status}
		>
			<div className="owner-head">
				<span className="owner-name">{invite.label}</span>
				<span className="owner-badge">
					{invite.status === "filled" ? "Waiting for you" : "Invited"}
				</span>
			</div>
			<div className="owner-meta">
				{invite.status === "filled"
					? `Passkey set up${addedFromLabel(invite) ? ` on ${addedFromLabel(invite)}` : ""}. Review it before you approve.`
					: `Not used yet. Expires ${new Date(invite.expiresAt).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}.`}
			</div>
			<div className="actions">
				{invite.status === "filled" ? (
					<button
						type="button"
						className="primary"
						onClick={() => actions.startApproveInvite(invite.id)}
						data-testid="manage-review-member"
					>
						Review
					</button>
				) : confirming ? (
					<>
						<span className="owner-meta">
							Cancel this invite? Its link stops working for good.
						</span>
						<button
							type="button"
							className="link"
							onClick={() => setConfirming(false)}
							disabled={cancelling}
						>
							Keep it
						</button>
						<button
							type="button"
							className="link danger"
							onClick={() => void cancel()}
							disabled={cancelling}
							data-testid="manage-cancel-invite-confirm"
						>
							{cancelling ? "Cancelling…" : "Cancel invite"}
						</button>
					</>
				) : (
					<button
						type="button"
						className="link"
						onClick={() => setConfirming(true)}
						data-testid="manage-cancel-invite"
					>
						Cancel invite
					</button>
				)}
			</div>
			{cancelFailed ? (
				<div className="error" data-testid="manage-cancel-invite-error">
					The invite was not cancelled, so its link still works. Try again.
				</div>
			) : null}
		</div>
	);
}
