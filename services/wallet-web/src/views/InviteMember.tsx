import type { PendingRequest } from "@appliedblockchain/giano-wallet-kit";

/**
 * The consent screen for `giano_inviteMember` (openspec member-invites): the application asks the
 * signed-in admin to invite a member. Approving opens an invite and hands the application a link
 * to send the member. Nothing becomes an owner here: the admin approves the member's passkey
 * later, from Manage.
 */
export function InviteMember({ request }: { request: PendingRequest }) {
	const { label } = request.params as { label: string };
	return (
		<>
			<div className="origin-banner">
				Invite request from
				<b>{request.dappOrigin}</b>
			</div>
			<div className="card">
				<h2>Invite a member to this account</h2>
				<div className="kv">
					<span className="k">Member</span>
					<span className="v plain" data-testid="invite-label">
						{label}
					</span>
				</div>
				<p data-testid="invite-explanation">
					The app gets a link to send them. Whoever uses that link can set up a
					passkey for this account. It does nothing until you approve it on the
					screen where you manage your account, and once approved it has{" "}
					<b>full control of the account</b>, like your own passkey.
				</p>
				<p className="note">
					The link expires if no one uses it, and you can cancel it on that same
					screen at any time.
				</p>
			</div>
			<div className="actions">
				<button type="button" className="danger" onClick={request.reject}>
					Cancel
				</button>
				<button
					type="button"
					className="primary"
					onClick={request.approve}
					data-testid="invite-approve"
				>
					Create invite
				</button>
			</div>
		</>
	);
}
