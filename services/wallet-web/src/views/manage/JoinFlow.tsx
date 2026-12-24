import type {
	ManagementController,
	ManagementFlow,
} from "@appliedblockchain/giano-wallet-kit";
import { useRawErrorLog } from "../service-error";
import { FlowShell } from "./shared";

/**
 * Renders the kit's `join` flow (openspec member-invites): a member opened an invite link, sets up
 * a passkey with no session, and waits for the account's admin to approve it. The passkey can do
 * nothing until then.
 */
export function JoinFlow({
	flow,
	actions,
}: {
	flow: Extract<ManagementFlow, { type: "join" }>;
	actions: ManagementController;
}) {
	const failure = flow.step === "error" ? flow : null;
	useRawErrorLog(failure?.message, failure?.code);
	if (flow.step === "checking") {
		return (
			<FlowShell title="Checking your invite…">
				<div className="status">
					<span className="spinner" /> One moment…
				</div>
			</FlowShell>
		);
	}

	if (flow.step === "ready" || flow.step === "creating") {
		const creating = flow.step === "creating";
		return (
			<FlowShell title="You've been invited to an account">
				<p data-testid="join-explanation">
					Create a passkey on this device to join. The account's admin then
					approves it, and you can sign in with it.
				</p>
				<div className="actions">
					<button type="button" onClick={() => actions.dismissFlow()}>
						Not now
					</button>
					<button
						type="button"
						className="primary"
						onClick={() => flow.step === "ready" && flow.start()}
						disabled={creating}
						data-testid="join-create-passkey"
					>
						{creating ? "Creating passkey…" : "Create a passkey"}
					</button>
				</div>
			</FlowShell>
		);
	}

	if (flow.step === "waiting") {
		return (
			<FlowShell title="Waiting for the admin to approve">
				{flow.label ? (
					<div className="kv">
						<span className="k">Invited as</span>
						<span className="v plain" data-testid="join-label">
							{flow.label}
						</span>
					</div>
				) : null}
				{flow.fingerprint && !flow.fingerprintCheck ? (
					<p>Your passkey is ready. There is nothing else for you to do.</p>
				) : flow.fingerprint ? (
					<>
						<p>
							If the admin asks, read them this fingerprint. It identifies the
							passkey you just created:
						</p>
						<div
							className="data-box"
							style={{ fontSize: 20, textAlign: "center", letterSpacing: 2 }}
							data-testid="join-fingerprint"
						>
							{flow.fingerprint}
						</div>
					</>
				) : (
					// Storage could not be read, so which device set it up cannot be told.
					<p>
						A passkey was set up from this invite. If that was not you, tell the
						account's admin not to approve it.
					</p>
				)}
				<div className="status" data-testid="join-waiting">
					<span className="spinner" />{" "}
					{flow.fingerprint
						? "You can close this page. Open the invite link again on this device to see whether the admin approved it; your passkey works once they do."
						: "Keep this page open to see the admin's decision."}
				</div>
			</FlowShell>
		);
	}

	if (flow.step === "approved" && !flow.onThisDevice) {
		// Approved, but the passkey was set up on another device: this one holds none to sign in with.
		return (
			<FlowShell title="This invite was approved">
				<p data-testid="join-approved-elsewhere">
					The admin approved the passkey set up with this invite, on another
					device. Sign in on that device.
				</p>
				<div className="actions">
					<button
						type="button"
						className="primary"
						onClick={() => actions.dismissFlow()}
						data-testid="manage-flow-done"
					>
						Close
					</button>
				</div>
			</FlowShell>
		);
	}

	if (flow.step === "approved") {
		return (
			<FlowShell title="You're in">
				<p data-testid="join-approved">
					The admin approved your passkey. Sign in with it here, or choose{" "}
					<b>Sign in with my passkey</b> in the app.
				</p>
				<div className="actions">
					<button
						type="button"
						className="primary"
						onClick={() => {
							actions.dismissFlow();
							void actions.signIn();
						}}
						data-testid="join-sign-in"
					>
						Sign in with passkey
					</button>
				</div>
			</FlowShell>
		);
	}

	const code = flow.step === "error" ? flow.code : flow.step;
	const copy = JOIN_REFUSALS[code];
	// The SDK offers a retry exactly when one can help (the network, a busy service, a cancelled
	// passkey prompt), so the button follows it and the two can never disagree. The token is no
	// longer in the address bar, so Close would end the flow.
	const retry = flow.step === "error" ? flow.retry : undefined;
	const retryable = retry !== undefined;
	return (
		<FlowShell
			title={retryable ? "Something went wrong" : "This invite can't be used"}
		>
			<p data-testid="join-refused">
				{copy ??
					(code === "cancelled"
						? "The passkey prompt was cancelled. Try again to create your passkey."
						: retryable
							? "The invite could not be checked right now. Try again in a moment."
							: "This invite link is not valid here. Ask the account's admin for a new one.")}
			</p>
			<div className="actions">
				{retry ? (
					<button type="button" onClick={retry} data-testid="join-retry">
						Try again
					</button>
				) : null}
				<button
					type="button"
					className="primary"
					onClick={() => actions.dismissFlow()}
					data-testid="manage-flow-done"
				>
					Close
				</button>
			</div>
		</FlowShell>
	);
}

/** The final answers about an invite, by flow step or error code: none of them can be retried. */
const JOIN_REFUSALS: Record<string, string> = {
	declined:
		"This invite was declined or cancelled by the account's admin. Ask them for a new one.",
	"pending-declined":
		"This invite was declined or cancelled by the account's admin. Ask them for a new one.",
	expired: "This invite expired. Ask the account's admin for a new one.",
	"pending-expired":
		"This invite expired. Ask the account's admin for a new one.",
	"pending-consumed":
		"This invite was already used. Ask the account's admin for a new one.",
	"pending-already-filled":
		"Someone already used this invite to set up a passkey. If it was not you, tell the account's admin not to approve it.",
	"invite-already-used":
		"Someone already used this invite to set up a passkey. If it was not you, tell the account's admin not to approve it.",
	"invite-unknown":
		"This invite link is not valid here. Check that you opened the whole link, or ask for a new one.",
	"pending-unknown":
		"This invite link is not valid here. Check that you opened the whole link, or ask for a new one.",
	"invite-invalid":
		"This invite link is not valid. Check that you opened the whole link, or ask for a new one.",
	"invites-not-enabled":
		"Member invites are turned off for this account. Ask the account's admin.",
};
