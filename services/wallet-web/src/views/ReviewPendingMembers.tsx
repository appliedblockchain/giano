import { useManagement } from "@appliedblockchain/giano-wallet-kit/react";
import { useEffect, useRef } from "react";
import { FlowView } from "./manage/FlowView";
import { PendingMemberRow } from "./manage/PendingMemberRow";
import { NOTICES } from "./manage/shared";
import { PasskeyDeviceGuidance } from "./PasskeyDeviceGuidance";
import { ServiceError } from "./service-error";

/**
 * The member invites waiting for this user's approval, and nothing else (openspec
 * pending-members-screen), opened by an application through `giano_reviewPendingMembers`. One member
 * waiting opens their review at once. Invites no one has used are not shown: they wait for the member,
 * and Manage cancels them. Closing resolves the application's request with nothing (WM-40).
 */
export function ReviewPendingMembers({ onClose }: { onClose: () => void }) {
	const { state, flow, actions } = useManagement();
	const waiting = state.pendingInvites.filter(
		(invite) => invite.status === "filled",
	);
	const signedOut = state.view === "signed-out";
	const loaded =
		state.view !== "loading" && !signedOut && state.pendingInvitesKnown;

	// Decided once, when the invites are first known: a user who goes back from the only review sees
	// the list, and is not sent into the review again.
	const decided = useRef(false);
	const only = waiting.length === 1 ? waiting[0].id : null;
	useEffect(() => {
		if (!loaded || flow || decided.current) return;
		decided.current = true;
		console.info("[giano] pending members loaded", { waiting: waiting.length });
		if (only) actions.startApproveInvite(only);
	}, [loaded, flow, only, waiting.length, actions]);

	if (flow) return <FlowView flow={flow} state={state} actions={actions} />;

	if (signedOut) {
		return (
			<>
				<PasskeyDeviceGuidance />
				<div className="card">
					<h2>Review pending members</h2>
					{state.notice ? (
						<p className="note" data-testid="manage-notice">
							{NOTICES[state.notice]}
						</p>
					) : null}
					<p>
						Sign in to see the members waiting for your approval to use your
						account.
					</p>
					{state.error ? (
						<ServiceError
							message={state.error}
							code={state.errorCode}
							testId="manage-error"
						/>
					) : null}
				</div>
				<div className="actions">
					<button type="button" onClick={onClose}>
						Close
					</button>
					<button
						type="button"
						className="primary"
						onClick={() => void actions.signIn()}
						disabled={state.busy}
						data-testid="manage-sign-in"
					>
						{state.busy ? "Waiting for passkey…" : "Sign in with passkey"}
					</button>
				</div>
			</>
		);
	}

	const loading = state.view === "loading";
	return (
		<>
			<div className="card" data-testid="review-pending-members">
				<h2>Pending members</h2>
				{loading ? <p>Loading…</p> : null}
				{/* A list that could not be read is never shown as an empty one. */}
				{!loading && !loaded ? (
					<p data-testid="review-members-unknown">
						The members waiting for your approval could not be read right now.
						Try again.
					</p>
				) : null}
				{loaded && waiting.length === 0 ? (
					<p data-testid="review-members-none">
						No one is waiting for your approval.
					</p>
				) : null}
				{waiting.map((invite) => (
					<PendingMemberRow key={invite.id} invite={invite} actions={actions} />
				))}
				{state.error ? (
					<ServiceError
						message={state.error}
						code={state.errorCode}
						testId="manage-error"
					/>
				) : null}
			</div>
			<div className="actions">
				{!loading && !loaded ? (
					<button
						type="button"
						onClick={() => void actions.load()}
						data-testid="review-members-retry"
					>
						Try again
					</button>
				) : null}
				<button
					type="button"
					className="primary"
					onClick={onClose}
					data-testid="manage-close"
				>
					Done
				</button>
			</div>
		</>
	);
}
