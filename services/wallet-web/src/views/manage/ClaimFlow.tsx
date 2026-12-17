import type {
	ManagementController,
	ManagementFlow,
} from "@appliedblockchain/giano-wallet-kit";
import { FlowShell, formatClaimCode } from "./shared";

/**
 * Renders the kit's `claim` flow — the NEW device's half of a cross-device addition (D8
 * phase 4): enter the claim code shown on the authorising device, create a passkey,
 * deposit it — then display the fingerprint for the user to compare over on the other
 * screen (WM-20). Nothing here needs or receives a session: the code routes, it does not
 * authorise (WM-19).
 */
export function ClaimFlow({
	flow,
	actions,
}: {
	flow: Extract<ManagementFlow, { type: "claim" }>;
	actions: ManagementController;
}) {
	if (flow.step === "input" || flow.step === "depositing") {
		const depositing = flow.step === "depositing";
		return (
			<FlowShell title="Add this device to an existing wallet">
				<p>
					Enter the code shown on the device that already holds a passkey for
					the wallet. Both devices need to stay open.
				</p>
				<input
					// Shown as the other device shows it ("3X8K-GVVG"), whether typed or filled in from
					// the pairing link; wallet-api ignores the hyphen.
					value={flow.step === "input" ? formatClaimCode(flow.code) : ""}
					onChange={(event) =>
						flow.step === "input" &&
						flow.setCode(formatClaimCode(event.target.value))
					}
					placeholder="e.g. AB3D-9KFM"
					autoCapitalize="characters"
					disabled={depositing}
					style={{
						width: "100%",
						borderRadius: 8,
						border: "1px solid var(--border)",
						padding: "10px",
						background: "var(--bg)",
						color: "var(--fg)",
						fontFamily: "ui-monospace, monospace",
						fontSize: 18,
						textAlign: "center",
						letterSpacing: 2,
					}}
					data-testid="manage-claim-input"
				/>
				<div className="actions">
					<button type="button" onClick={() => actions.dismissFlow()}>
						Back
					</button>
					<button
						type="button"
						className="primary"
						onClick={() => flow.step === "input" && flow.submit()}
						disabled={
							depositing ||
							(flow.step === "input" && flow.code.trim().length < 4)
						}
						data-testid="manage-claim-continue"
					>
						{depositing ? "Creating passkey…" : "Create a passkey here"}
					</button>
				</div>
			</FlowShell>
		);
	}

	if (flow.step === "deposited") {
		return (
			<FlowShell title="Now compare the fingerprints">
				<p>
					This device created a passkey with the fingerprint below. Your other
					device will show the fingerprint of the key it is being asked to add —
					approve there <b>only if all four groups match</b>, character by
					character.
				</p>
				<div
					className="data-box"
					style={{ fontSize: 20, textAlign: "center", letterSpacing: 2 }}
					data-testid="manage-claim-fingerprint"
				>
					{flow.fingerprint}
				</div>
				{flow.walletAddress ? (
					<div className="kv">
						<span className="k">Joining wallet</span>
						<span className="v" data-testid="manage-claim-wallet">
							{flow.walletAddress}
						</span>
					</div>
				) : null}
				<p data-testid="manage-claim-waiting">
					<span className="spinner" /> Waiting for your other device to approve
					or decline… Keep this screen open to see the outcome.
				</p>
				<div className="actions">
					<button
						type="button"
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
		// The other device saves the passkey once one network confirms, even if another failed, and
		// this device is not told which: it names no network and points to the other device's list.
		return (
			<FlowShell title="This device was added">
				<p data-testid="manage-claim-approved">
					Your other device approved this passkey and it is now an owner of the
					wallet
					{flow.walletAddress ? (
						<>
							{" "}
							<b className="url">{flow.walletAddress}</b>
						</>
					) : null}
					. It works only on the networks where your other device added it,
					which that device lists; on any other network, it is not an owner yet.
					To use it, choose <b>Sign in with my passkey</b> in the app, or{" "}
					<b>Sign in with passkey</b> here.
				</p>
				<div className="actions">
					<button
						type="button"
						className="primary"
						onClick={() => actions.dismissFlow()}
						data-testid="manage-flow-done"
					>
						Done
					</button>
				</div>
			</FlowShell>
		);
	}

	if (flow.step === "declined") {
		return (
			<FlowShell title="Declined — nothing was added">
				<p data-testid="manage-claim-declined">
					Your other device declined this passkey, so it was not added to the
					wallet. The passkey this device created belongs to no wallet: you can
					delete it from your password manager. To try again, ask your other
					device for a fresh code.
				</p>
				<div className="actions">
					<button
						type="button"
						className="primary"
						onClick={() => actions.dismissFlow()}
						data-testid="manage-flow-done"
					>
						Done
					</button>
				</div>
			</FlowShell>
		);
	}

	if (flow.step === "expired") {
		// Not final: the other device may have approved just before the deadline and still add this
		// passkey once the chain confirms. The controller keeps checking, and this screen turns to
		// "This device was added" if it does.
		return (
			<FlowShell title="The code expired">
				<p data-testid="manage-claim-expired">
					The code expired before this passkey was added to the wallet. If your
					other device approved it just as the code expired, it may still be
					added: this screen keeps checking for a few minutes and says so if it
					is. Before you delete this passkey from your password manager, check
					in <b>Manage wallet</b> on your other device that it is not listed as
					an owner. To try again, ask your other device for a fresh code.
				</p>
				<div className="actions">
					<button
						type="button"
						className="primary"
						onClick={() => actions.dismissFlow()}
						data-testid="manage-flow-done"
					>
						Done
					</button>
				</div>
			</FlowShell>
		);
	}

	// WM-23: an expired, unknown or already-used code is refused with a reason the user can
	// act on — visibly different from a network failure. The code is the kit's; the copy is ours.
	const explanation =
		flow.code === "cancelled"
			? "You cancelled the passkey — try again when ready."
			: flow.code === "pending-expired"
				? "The code expired. Ask your other device for a fresh one and try again — a new passkey will be created."
				: flow.code === "pending-unknown"
					? "No pending addition matches this code. Check it character by character on the other device."
					: flow.code === "pending-consumed" ||
							flow.code === "pending-already-filled"
						? "This code was already used. Ask your other device for a fresh one."
						: flow.code === "pending-declined"
							? "This code was declined on your other device, so nothing was added. Ask it for a fresh code to try again."
							: flow.code === "credential-already-registered"
								? "This passkey is already registered. Try again: a new passkey will be created on this device."
								: "Something went wrong talking to the wallet service — this may be a connection problem; try again.";

	return (
		<FlowShell title="That didn't work">
			<div
				className="error"
				data-testid="manage-claim-error"
				data-code={flow.code}
			>
				{explanation}
			</div>
			{/* The service's own message only when the copy above is the generic one: for a known
			    code it repeats the same thing in other words. */}
			{KNOWN_CLAIM_CODES.has(flow.code) ? null : (
				<p style={{ fontSize: 12 }}>{flow.message}</p>
			)}
			<div className="actions">
				<button type="button" onClick={() => actions.dismissFlow()}>
					Back
				</button>
				<button
					type="button"
					className="primary"
					onClick={flow.retry}
					data-testid="manage-claim-retry"
				>
					{flow.code === "pending-unknown"
						? "Edit code"
						: flow.code === "cancelled" || flow.code === "network"
							? "Try again"
							: "Enter a new code"}
				</button>
			</div>
		</FlowShell>
	);
}

/** The claim error codes with copy of their own above. */
const KNOWN_CLAIM_CODES: ReadonlySet<string> = new Set([
	"cancelled",
	"pending-expired",
	"pending-unknown",
	"pending-consumed",
	"pending-already-filled",
	"pending-declined",
	"credential-already-registered",
]);
