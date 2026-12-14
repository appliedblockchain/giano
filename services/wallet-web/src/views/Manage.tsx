import type {
	ManagementController,
	ManagementNotice,
	ManagementState,
	OwnerPresence,
	OwnerRow,
} from "@appliedblockchain/giano-wallet-kit";
import {
	claimCodeFromUrl,
	inviteTokenFromUrl,
	type PendingInviteRow,
} from "@appliedblockchain/giano-wallet-kit";
import { useManagement } from "@appliedblockchain/giano-wallet-kit/react";
import { useEffect, useRef, useState } from "react";
import { AddFlow, type AddVariant } from "./manage/AddFlow";
import { AddressFlow } from "./manage/AddressFlow";
import { ClaimFlow } from "./manage/ClaimFlow";
import { InviteFlow } from "./manage/InviteFlow";
import { JoinFlow } from "./manage/JoinFlow";
import { RemoveFlow } from "./manage/RemoveFlow";
import { BlockedNote, presenceLabel, RepairFlow } from "./manage/RepairFlow";
import { addedFromLabel, RefusalNotice } from "./manage/shared";
import { PasskeyDeviceGuidance } from "./PasskeyDeviceGuidance";

/**
 * The wallet-management interface (WM-01…WM-11), rendered over the kit's headless
 * controller (WK-16, WK-30): the owner set read from the chain, reconciled against the
 * registry — with divergence shown rather than hidden — plus the add and remove flows.
 * Everything ordering-critical (chain-before-registry, index re-reads, fingerprint
 * recompute, the last-owner guard) is the kit's; this file is pixels.
 *
 * Reached two ways with the same capabilities (WM-56): standalone on the wallet origin,
 * and from an application through `giano_openWalletManagement` (then `onClose` resolves
 * the transport request with nothing, WM-40).
 */
export function Manage({ onClose }: { onClose?: () => void }) {
	const { state, flow, actions } = useManagement();
	// Which entry point started the add flow is a copy decision, so it lives in the view.
	const [addVariant, setAddVariant] = useState<AddVariant>("this-device");

	// PS-2: a pairing link (a scanned QR code) opens the wallet origin with the claim code in its
	// fragment. Start the claim with it filled in; the user still continues before a passkey is made.
	// Only on the wallet origin's own page, never in an application's popup.
	const claimedFromLink = useRef(false);
	useEffect(() => {
		if (claimedFromLink.current || onClose) return;
		const code = claimCodeFromUrl(window.location.href);
		// A member invite's link (openspec member-invites): the token routes this device to it. A
		// link whose token does not parse (a mail client added a character) still opens the join
		// flow, which says the link is not valid instead of showing the plain sign-in page.
		const inviteToken =
			inviteTokenFromUrl(window.location.href) ??
			(/[#&]invite=/.test(window.location.hash) ? "" : null);
		if (!code && inviteToken === null) return;
		claimedFromLink.current = true;
		// The code or token has done its job: keep it out of the address bar and the history.
		window.history.replaceState(
			null,
			"",
			window.location.pathname + window.location.search,
		);
		if (inviteToken !== null) actions.joinFromInvite(inviteToken);
		else if (code) actions.startClaimOnThisDevice(code);
	}, [actions, onClose]);

	// ── Active flow ──────────────────────────────────────────────────────────────────
	if (flow) {
		if (flow.type === "add")
			return (
				<AddFlow
					flow={flow}
					state={state}
					actions={actions}
					variant={addVariant}
				/>
			);
		if (flow.type === "address")
			return <AddressFlow flow={flow} state={state} actions={actions} />;
		if (flow.type === "remove")
			return <RemoveFlow flow={flow} state={state} actions={actions} />;
		if (flow.type === "claim")
			return <ClaimFlow flow={flow} actions={actions} />;
		if (flow.type === "invite")
			return <InviteFlow flow={flow} actions={actions} />;
		if (flow.type === "join") return <JoinFlow flow={flow} actions={actions} />;
		if (flow.type === "repair")
			return <RepairFlow flow={flow} actions={actions} />;
		// flow.type === 'refused': a sponsorship refusal met before any passkey prompt (WM-68)
		return (
			<>
				<RefusalNotice
					reason={flow.reason}
					message={flow.message}
					ruleResults={flow.ruleResults}
				/>
				<div className="actions">
					<button type="button" onClick={flow.back}>
						Back
					</button>
				</div>
			</>
		);
	}

	// ── Signed out (WM-57): offer sign-in rather than failing ────────────────────────
	if (state.view === "signed-out") {
		return (
			<>
				<PasskeyDeviceGuidance />
				<div className="card">
					<h2>Manage your wallet</h2>
					{state.notice ? (
						<p className="note" data-testid="manage-notice">
							{NOTICES[state.notice]}
						</p>
					) : null}
					<p>
						Sign in to see and control the passkeys and accounts that can act on
						your wallet.
					</p>
					{state.error ? (
						<div className="error" data-testid="manage-error">
							{state.error}
						</div>
					) : null}
				</div>
				<div className="actions" style={{ flexDirection: "column" }}>
					<button
						type="button"
						className="primary"
						onClick={() => void actions.signIn()}
						disabled={state.busy}
						data-testid="manage-sign-in"
					>
						{state.busy ? "Waiting for passkey…" : "Sign in with passkey"}
					</button>
					<button
						type="button"
						onClick={() => actions.startClaimOnThisDevice()}
						disabled={state.busy}
						data-testid="manage-claim-entry"
					>
						Add this device to an existing wallet
					</button>
					{/* Sign-in uses a passkey the device holds; a new user creates their wallet here. */}
					<button
						type="button"
						onClick={() => void actions.createWallet()}
						disabled={state.busy}
						data-testid="manage-create-wallet"
					>
						Create a new wallet
					</button>
					{onClose ? (
						<button type="button" onClick={onClose}>
							Close
						</button>
					) : null}
				</div>
			</>
		);
	}

	// ── The set ──────────────────────────────────────────────────────────────────────
	return (
		<>
			<div className="card">
				<h2>Wallet</h2>
				{state.walletAddress ? (
					<>
						{/* The address on a line of its own, so it breaks only where it must. */}
						<div className="wallet-address">
							<span className="k">Address</span>
							<span className="address" data-testid="settings-address">
								{state.walletAddress}
							</span>
						</div>
						{state.chains.map((row) => (
							<div
								className="kv"
								key={row.chainId}
								data-testid={`settings-chain-${row.chainId}`}
							>
								<span className="k">
									{row.chainName}{" "}
									<span className="chain-id">{row.chainId}</span>
								</span>
								<span className="v plain">{chainStatus(row)}</span>
							</div>
						))}
					</>
				) : (
					<p>{state.view === "loading" ? "Loading…" : "No data yet."}</p>
				)}
				{state.error ? (
					<div className="error" data-testid="manage-error">
						{state.error}
					</div>
				) : null}
			</div>

			{state.divergent ? <Divergence state={state} actions={actions} /> : null}

			{state.unsavedUnknown ? (
				<div className="card" data-testid="manage-unsaved-unknown">
					<p>
						We could not check for passkeys that were added but not saved, so a
						passkey shown as added outside this app may be one. Try again to
						check.
					</p>
					<div className="actions">
						<button type="button" onClick={() => void actions.load()}>
							Try again
						</button>
					</div>
				</div>
			) : null}

			{state.view === "unreadable" ? (
				// WM-05: the set could not be read anywhere — say so; never render an empty list.
				<div className="card" data-testid="manage-unreadable">
					<h2>The owner set could not be read</h2>
					<p>
						None of the served networks could be reached, so what controls this
						wallet cannot be shown right now. This is a connectivity problem,
						not your credential list.
					</p>
					<div className="actions">
						<button type="button" onClick={() => void actions.load()}>
							Try again
						</button>
					</div>
				</div>
			) : null}

			{state.walletAddress && state.view === "set" && (
				<div className="card">
					<h2>Who can use this wallet</h2>
					{/* WM-06: the list is the one read from this network. */}
					{state.chains.length > 1 && state.referenceChainName ? (
						<p className="owner-meta">Read from {state.referenceChainName}.</p>
					) : null}
					{/* Wrapped, so the last owner row is the last child whatever follows the list. */}
					<div className="owner-list">
						{state.owners.map((row) => (
							<OwnerRowView
								key={row.ownerBytes}
								row={row}
								missingOn={missingOn(state, row)}
								actions={actions}
								canRemove={state.owners.length > 1}
								onRemove={() => actions.startRemove(row)}
							/>
						))}
					</div>
					{state.owners.length === 1 ? (
						<p data-testid="manage-last-owner-note">
							This is the only credential that can act on the wallet, so it
							cannot be removed — removing it would lock the wallet forever. Add
							another passkey or account first.
						</p>
					) : null}
					{state.strays.map((stray) => (
						<div
							className="kv"
							key={stray.credentialId ?? stray.ownerBytes}
							data-testid="manage-stray-credential"
						>
							<span className="k">
								{/* A passkey has no stored name until the user gives one: show its device first. */}
								{stray.name ??
									addedFromLabel(stray) ??
									`${(stray.credentialId ?? stray.fingerprint).slice(0, 12)}…`}
							</span>
							<span className="v">
								{stray.removedAt
									? "removed — no longer an owner"
									: "NOT an owner of this wallet"}
							</span>
						</div>
					))}
					{!state.deployed ? (
						<p>
							The wallet is not deployed on any served network yet — owner
							management becomes available with its first transaction.
						</p>
					) : null}
				</div>
			)}

			{state.walletAddress && state.pendingInvites.length > 0 ? (
				<PendingMembers invites={state.pendingInvites} actions={actions} />
			) : null}

			{state.walletAddress && (
				<div className="card">
					<h2>Add a credential</h2>
					<div
						className="actions"
						style={{ flexDirection: "column", paddingTop: 4 }}
					>
						<button
							type="button"
							className="primary"
							onClick={() => {
								setAddVariant("this-device");
								actions.startAddThisDevice();
							}}
							data-testid="manage-add-passkey"
							disabled={!state.deployed}
						>
							Add a passkey on this device
						</button>
						<button
							type="button"
							onClick={() => {
								setAddVariant("second-device");
								actions.startAddSecondDevice();
							}}
							data-testid="manage-add-device"
							disabled={!state.deployed}
						>
							Add a passkey on another device
						</button>
						<button
							type="button"
							onClick={() => actions.startAddAddress()}
							data-testid="manage-add-address"
							disabled={!state.deployed}
						>
							Add an Ethereum account
						</button>
					</div>
				</div>
			)}

			<div className="card">
				<h2>Signed-in devices</h2>
				<p className="note">
					Lost a device, or signed in somewhere you no longer trust? Sign out
					everywhere ends the session on every device signed in to this wallet,
					this one included. Each one needs its passkey to sign in again.
				</p>
			</div>

			<div className="actions">
				{onClose ? (
					<button type="button" onClick={onClose} data-testid="manage-close">
						Done
					</button>
				) : (
					<button
						type="button"
						className="danger"
						onClick={() => void actions.logout()}
						disabled={state.busy}
					>
						Log out (revoke session)
					</button>
				)}
				<button
					type="button"
					className="danger"
					onClick={() => void actions.logoutAll()}
					disabled={state.busy}
					data-testid="manage-logout-all"
				>
					Sign out everywhere
				</button>
			</div>
		</>
	);
}

/**
 * The member invites waiting on this admin (openspec member-invites): ones a member has set up a
 * passkey for, to review and approve or decline, and ones no one has used yet, to cancel.
 */
function PendingMembers({
	invites,
	actions,
}: {
	invites: PendingInviteRow[];
	actions: ManagementController;
}) {
	return (
		<div className="card" data-testid="manage-pending-members">
			<h2>Pending members</h2>
			{invites.map((invite) => (
				<PendingMemberRow key={invite.id} invite={invite} actions={actions} />
			))}
		</div>
	);
}

/**
 * One pending member. Cancelling spends the invite's token for good, and is how an admin stops a
 * leaked link, so it asks first, shows when it runs, and says when it did not work.
 */
function PendingMemberRow({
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

/** Why the user is looking at sign-in (G5), in words. */
const NOTICES: Record<ManagementNotice, string> = {
	"session-ended": "Your session ended. Sign in again.",
	"signed-out-everywhere": "You're signed out on every device.",
	"signed-out-everywhere-unconfirmed":
		"You're signed out on this device, but the wallet service couldn't confirm the others. They may still be signed in. Sign in and try again once you're back online.",
};

/**
 * The owner sets differ between networks (WM-06). Usually an owner was added while the wallet was
 * not deployed on a network: the change was skipped there (WM-46) and nothing adds it later, so that
 * owner cannot act for the wallet on that network. Says which owner is missing where, and offers to
 * add them (QA-1 bug 5).
 */
function Divergence({
	state,
	actions,
}: {
	state: ManagementState;
	actions: ManagementController;
}) {
	const missing = state.ownerPresence.filter(
		(owner) => owner.missingOn.length > 0,
	);
	const plan = state.repair;
	return (
		<div className="card" data-testid="manage-divergence">
			<h2>⚠ Owners differ between networks</h2>
			<p>
				Some owners of this wallet are not owners on every network it is
				deployed on. An owner added while the wallet was not yet deployed on a
				network was never added there, and nothing adds it later: on that
				network it cannot sign in or act for the wallet.
			</p>
			<div className="owner-list" data-testid="manage-divergence-owners">
				{missing.map((owner) => (
					<div
						className="owner-row"
						key={owner.ownerBytes}
						data-testid="manage-divergence-owner"
						data-fingerprint={owner.fingerprint}
					>
						<div className="owner-head">
							<span className="owner-name">{presenceLabel(owner)}</span>
							{owner.isCurrent ? (
								<span className="owner-badge">Current</span>
							) : null}
						</div>
						<div className="owner-meta">
							{presenceSummary(owner)}
							{owner.removedAt
								? " · removed, so it is not added back"
								: owner.kind === "address"
									? " · an Ethereum account: add it by hand"
									: ""}
						</div>
						<div className="owner-foot">
							<span className="owner-fp">{owner.fingerprint}</span>
						</div>
					</div>
				))}
			</div>
			{plan && plan.blockedChains.length > 0 ? (
				<BlockedNote chains={plan.blockedChains} />
			) : null}
			{plan && plan.addressOwners.length > 0 ? (
				<p className="note" data-testid="manage-repair-address-owners">
					Ethereum accounts are not added back automatically: the wallet keeps
					no record of them, so it cannot tell one that was never added on a
					network from one you removed there. If an account listed should own
					this wallet everywhere, add it again with “Add an Ethereum account”:
					it is added only on the networks that do not list it.
				</p>
			) : null}
			{plan && plan.steps.length > 0 ? (
				<div className="actions">
					<button
						type="button"
						className="primary"
						onClick={() => actions.startRepairOwners()}
						disabled={state.busy}
						data-testid="manage-repair"
					>
						Add the missing owners
					</button>
				</div>
			) : null}
		</div>
	);
}

/** "Owner on Base Sepolia · not on Ethereum Sepolia". */
function presenceSummary(owner: OwnerPresence): string {
	const names = (chains: { chainName: string }[]) =>
		chains.map((chain) => chain.chainName).join(", ");
	return [
		owner.listedOn.length > 0 ? `Owner on ${names(owner.listedOn)}` : null,
		owner.missingOn.length > 0 ? `not on ${names(owner.missingOn)}` : null,
	]
		.filter(Boolean)
		.join(" · ");
}

/** The deployed networks that do not list this owner, by name. */
function missingOn(state: ManagementState, row: OwnerRow): string[] {
	const owner = state.ownerPresence.find(
		(candidate) =>
			candidate.ownerBytes.toLowerCase() === row.ownerBytes.toLowerCase(),
	);
	return owner?.missingOn.map((chain) => chain.chainName) ?? [];
}

function OwnerRowView({
	row,
	missingOn,
	actions,
	canRemove,
	onRemove,
}: {
	row: OwnerRow;
	/** Deployed networks where this owner is not an owner: it cannot act for the wallet there. */
	missingOn: string[];
	actions: ManagementController;
	canRemove: boolean;
	onRemove: () => void;
}) {
	const [renaming, setRenaming] = useState(false);
	const [name, setName] = useState(row.name ?? "");
	const [saving, setSaving] = useState(false);

	useEffect(() => setName(row.name ?? ""), [row.name]);

	const [renameFailed, setRenameFailed] = useState(false);
	// The same box names a passkey whose save failed, as it is saved: the name typed before the
	// save failed is filled in.
	const editable = !!row.credentialId || row.unsaved;
	const saveName = async () => {
		if (!editable) return;
		setSaving(true);
		setRenameFailed(false);
		try {
			const typed = name.trim() || null;
			const ok = row.unsaved
				? await actions.saveUnsaved(row, typed)
				: await actions.rename(row.credentialId as string, typed);
			// The box stays open, with the name typed, when it was not saved.
			if (ok) {
				setRenaming(false);
			} else {
				setRenameFailed(true);
			}
		} finally {
			setSaving(false);
		}
	};

	// WM-03/WM-09: identifiable without a name — the device it was added on, where it is stored,
	// when it was added, and a fingerprint derived from its key.
	const device = addedFromLabel(row);
	const title =
		row.name ??
		(row.kind === "address"
			? "Ethereum account"
			: (device ??
				(row.credentialId || row.unsaved
					? "Passkey"
					: "Passkey added elsewhere")));
	const storage = row.kind === "passkey" ? storageLabel(row) : null;
	const added = row.createdAt
		? `added ${new Date(row.createdAt).toLocaleDateString(undefined, {
				day: "numeric",
				month: "short",
				year: "numeric",
			})}`
		: null;

	return (
		<div
			className="owner-row"
			data-testid="manage-owner-row"
			data-fingerprint={row.fingerprint}
		>
			<div className="owner-head">
				<span className="owner-name" data-testid="manage-owner-name">
					{title}
				</span>
				{row.isCurrent ? (
					<span className="owner-badge" data-testid="manage-owner-current">
						Current
					</span>
				) : null}
			</div>
			<div className="owner-meta" data-testid="manage-owner-meta">
				{row.kind === "address" ? (
					<span style={{ fontFamily: "ui-monospace, monospace" }}>
						{row.address}
					</span>
				) : row.credentialId ? (
					<>
						{/* A user-given name hides the device from the title, so it moves here. Only the
						    parts that exist are shown, with a separator between them and none at the end. */}
						{[
							row.name && device && row.name !== device ? device : null,
							storage ? (
								<span key="storage" data-testid="manage-owner-storage">
									{storage}
								</span>
							) : null,
							added,
						]
							.filter(Boolean)
							.map((part, index) => (
								<span key={typeof part === "string" ? part : `part-${index}`}>
									{index > 0 ? " · " : null}
									{part}
								</span>
							))}
					</>
				) : row.unsaved ? (
					// Added on-chain, but saving it failed: it cannot sign in until it is saved.
					<span data-testid="manage-owner-unsaved">
						Not saved yet, so it cannot sign in
					</span>
				) : (
					// WM-04: an owner with no registry row is listed, never silently omitted.
					"Added outside this app"
				)}
			</div>
			{missingOn.length > 0 ? (
				<div className="owner-meta" data-testid="manage-owner-missing-on">
					Not an owner on {missingOn.join(", ")}: it cannot act for the wallet
					there.
				</div>
			) : null}
			{renaming && editable ? (
				<div className="owner-foot">
					<input
						value={name}
						onChange={(event) => setName(event.target.value)}
						placeholder={device ?? "Name this passkey"}
						style={{
							flex: 1,
							borderRadius: 8,
							border: "1px solid var(--border)",
							padding: "6px 8px",
							background: "var(--bg)",
							color: "var(--fg)",
						}}
						data-testid="manage-rename-input"
					/>
					<button
						type="button"
						className="link"
						onClick={() => {
							setRenaming(false);
							setRenameFailed(false);
							setName(row.name ?? "");
						}}
						disabled={saving}
						data-testid="manage-rename-cancel"
					>
						Cancel
					</button>
					<button
						type="button"
						className="link"
						onClick={() => void saveName()}
						disabled={saving}
						data-testid="manage-rename-save"
					>
						Save
					</button>
				</div>
			) : null}
			{renaming && renameFailed ? (
				<div
					className="error"
					data-testid={
						row.unsaved ? "manage-save-unsaved-error" : "manage-rename-error"
					}
				>
					{row.unsaved
						? "The passkey was not saved. Try again."
						: "The name was not saved. Try again."}
				</div>
			) : null}
			{renaming && editable ? null : (
				<div className="owner-foot">
					<span className="owner-fp" data-testid="manage-owner-fingerprint">
						{row.fingerprint}
					</span>
					<span className="owner-actions">
						{row.unsaved ? (
							<button
								type="button"
								className="link"
								onClick={() => setRenaming(true)}
								data-testid="manage-save-unsaved"
							>
								Save
							</button>
						) : null}
						{row.credentialId ? (
							<button
								type="button"
								className="link"
								onClick={() => setRenaming(true)}
								data-testid="manage-rename"
							>
								Rename
							</button>
						) : null}
						<button
							type="button"
							className="link danger"
							onClick={onRemove}
							disabled={!canRemove}
							title={
								canRemove
									? undefined
									: "The last remaining credential cannot be removed"
							}
							data-testid="manage-remove"
						>
							Remove
						</button>
					</span>
				</div>
			)}
		</div>
	);
}

/** Transports that mean a separate, roaming authenticator, such as a USB or NFC security key. */
const ROAMING_TRANSPORTS = new Set(["usb", "nfc", "ble"]);

/**
 * Where a passkey is stored, in a few words (PS-1): "Apple Passwords · synced", "Security key · this
 * device only", "This device only". The provider when its authenticator named one, a security key when
 * it is a roaming single-device key, and whether it is synced. Null for a row with no registry entry.
 * Display only: never an input to any decision.
 */
function storageLabel(row: OwnerRow): string | null {
	if (!row.storage) return null;
	const { provider, synced, deviceType } = row.storage;
	if (provider === null && synced === null && deviceType === null) {
		return "Where it is stored was not recorded";
	}
	const securityKey =
		provider === null &&
		deviceType === "singleDevice" &&
		!!row.transports?.some((transport) => ROAMING_TRANSPORTS.has(transport));
	const where = provider ?? (securityKey ? "Security key" : null);
	const sync = synced
		? "synced"
		: deviceType === "singleDevice"
			? "this device only"
			: deviceType === "multiDevice"
				? "not synced"
				: null;
	const label = [where, sync]
		.filter((part): part is string => part !== null)
		.join(" · ");
	return label.charAt(0).toUpperCase() + label.slice(1);
}

/** One network's line in the wallet card: whether the wallet exists there, and its owners. */
function chainStatus(row: {
	deployed: boolean | null;
	owners: number | null;
}): string {
	if (row.deployed === null) return "Unreachable";
	if (!row.deployed) return "Not deployed yet";
	const owners = row.owners ?? 0;
	return `Deployed · ${owners} ${owners === 1 ? "owner" : "owners"}`;
}
