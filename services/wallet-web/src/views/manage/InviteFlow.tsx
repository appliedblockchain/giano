import type {
	ManagementController,
	ManagementFlow,
} from "@appliedblockchain/giano-wallet-kit";
import { PasskeyDeviceGuidance } from "../PasskeyDeviceGuidance";
import { ServiceError } from "../service-error";
import {
	AppliedChainsNote,
	addedFromLabel,
	ChainProgressList,
	FlowShell,
	RefusalNotice,
} from "./shared";

/**
 * Renders the kit's `invite` flow (openspec member-invites): the admin reviews a member's passkey
 * set up from an invite, with no live fingerprint comparison, and approves or declines it. A tenant
 * can skip the fingerprint altogether; the member's details and the warning are always shown.
 * Approving signs `addOwnerPublicKey` with the admin's passkey on every network.
 */
export function InviteFlow({
	flow,
	actions,
}: {
	flow: Extract<ManagementFlow, { type: "invite" }>;
	actions: ManagementController;
}) {
	if (flow.step === "confirm") {
		const device = addedFromLabel(flow.invite);
		return (
			<FlowShell title="Approve a new member?">
				<div className="kv">
					<span className="k">Member</span>
					<span className="v plain" data-testid="invite-confirm-label">
						{flow.invite.label}
					</span>
				</div>
				{device ? (
					<div className="kv">
						<span className="k">Set up on</span>
						<span className="v plain">{device}</span>
					</div>
				) : null}
				{flow.invite.provider ? (
					<div className="kv">
						<span className="k">Stored in</span>
						<span className="v plain">{flow.invite.provider}</span>
					</div>
				) : null}
				{flow.invite.filledAt ? (
					<div className="kv">
						<span className="k">Set up</span>
						<span className="v plain">
							{new Date(flow.invite.filledAt).toLocaleString()}
						</span>
					</div>
				) : null}
				{/* The tenant may skip the check (openspec invite-fingerprint-option): the warning then
				    speaks of no fingerprint either. */}
				{flow.fingerprintCheck ? (
					<>
						<p>Fingerprint of their passkey:</p>
						<div
							className="data-box"
							style={{ fontSize: 20, textAlign: "center", letterSpacing: 2 }}
							data-testid="invite-confirm-fingerprint"
						>
							{flow.fingerprint}
						</div>
					</>
				) : null}
				<div className="error" data-testid="invite-confirm-warning">
					{flow.warning}
				</div>
				<div className="actions">
					<button type="button" onClick={flow.back}>
						Back
					</button>
					<button
						type="button"
						className="danger"
						onClick={flow.decline}
						data-testid="invite-decline"
					>
						Decline
					</button>
					<button
						type="button"
						className="primary"
						onClick={flow.approve}
						data-testid="invite-approve-member"
					>
						Approve
					</button>
				</div>
			</FlowShell>
		);
	}

	if (flow.step === "preparing") {
		// The review is opening, or Approve or Decline was pressed: nothing to press while it is checked.
		return (
			<FlowShell title="One moment…">
				<p className="status" data-testid="invite-preparing">
					<span className="spinner" />
					Checking the invite before anything is signed.
				</p>
			</FlowShell>
		);
	}

	if (flow.step === "applying") {
		return (
			<FlowShell title="Adding the member…">
				<p>Confirm each network's passkey prompt. Progress per network:</p>
				<PasskeyDeviceGuidance />
				<ChainProgressList progress={flow.chains} />
			</FlowShell>
		);
	}

	if (flow.step === "declined") {
		return (
			<FlowShell title="Nothing was added">
				<p data-testid="invite-declined-note">
					The member's passkey was declined. The invite is closed and cannot be
					used again.
				</p>
				<Done actions={actions} />
			</FlowShell>
		);
	}

	if (flow.step === "error") {
		return (
			<FlowShell title="The member could not be added">
				<ServiceError message={flow.message} code={flow.code} />
				<Done actions={actions} />
			</FlowShell>
		);
	}

	if (flow.saveFailed) {
		return (
			<FlowShell title="Added, but not saved yet">
				<p data-testid="manage-save-failed">
					The member's passkey is now an owner of your account, but saving it
					failed, so they cannot sign in yet. Try again; nothing is signed
					twice. You can also save it later from your list of passkeys.
				</p>
				<ChainProgressList progress={flow.chains} />
				{/* Leaving is safe: the passkey list offers to save it later (as in the add flow). */}
				<div className="actions">
					<button
						type="button"
						onClick={() => actions.dismissFlow()}
						disabled={flow.retrying}
						data-testid="manage-save-later"
					>
						Later
					</button>
					<button
						type="button"
						className="primary"
						onClick={flow.retrySave}
						disabled={flow.retrying}
						data-testid="manage-retry-save"
					>
						{flow.retrying ? "Saving…" : "Try again"}
					</button>
				</div>
			</FlowShell>
		);
	}

	return (
		<FlowShell
			title={
				flow.ok
					? "Member added"
					: flow.appliedChainIds.length > 0
						? "Member added — attention needed"
						: "Nothing was added"
			}
		>
			{flow.refusal ? (
				<RefusalNotice
					reason={flow.refusal.reason}
					message={flow.refusal.message}
					ruleResults={flow.refusal.ruleResults}
				/>
			) : null}
			<ChainProgressList progress={flow.chains} />
			{!flow.ok && flow.appliedChainIds.length > 0 ? (
				<p data-testid="invite-partial-note">
					The change is not complete on every network (WM-44) — the owner list
					will show the difference until it is reconciled.
				</p>
			) : null}
			{flow.appliedChainIds.length > 0 ? (
				<div data-testid="invite-done-note">
					<AppliedChainsNote subject="The member" progress={flow.chains} />
				</div>
			) : null}
			<Done actions={actions} />
		</FlowShell>
	);
}

function Done({ actions }: { actions: ManagementController }) {
	return (
		<div className="actions">
			<button
				type="button"
				className="primary"
				onClick={() => actions.dismissFlow()}
				data-testid="manage-flow-done"
			>
				Back to the list
			</button>
		</div>
	);
}
