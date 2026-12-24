import type {
	ManagementController,
	OwnerRow,
} from "@appliedblockchain/giano-wallet-kit";
import { useEffect, useState } from "react";
import { addedFromLabel, storageLabel } from "./shared";

/**
 * The name box of one owner row: open or not, what is typed, and saving it. The same box names a
 * passkey whose save failed, as it is saved.
 */
function useOwnerName(row: OwnerRow, actions: ManagementController) {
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
	const cancelRename = () => {
		setRenaming(false);
		setRenameFailed(false);
		setName(row.name ?? "");
	};

	return {
		renaming,
		name,
		saving,
		renameFailed,
		editable,
		setName,
		setRenaming,
		cancelRename,
		saveName,
	};
}

/**
 * One owner of the account in the management view: what identifies it, the networks where it is
 * not an owner (`row.missingOn`: it cannot act for the wallet there), and its name box, rename and
 * remove controls.
 */
export function OwnerRowView({
	row,
	actions,
	canRemove,
	onRemove,
}: {
	row: OwnerRow;
	actions: ManagementController;
	canRemove: boolean;
	onRemove: () => void;
}) {
	const {
		renaming,
		name,
		saving,
		renameFailed,
		editable,
		setName,
		setRenaming,
		cancelRename,
		saveName,
	} = useOwnerName(row, actions);
	const missingOn = row.missingOn.map((chain) => chain.chainName);

	// WM-03/WM-09: identifiable without a name — the device it was added on, where it is stored,
	// when it was added, and a fingerprint derived from its key.
	const device = addedFromLabel(row);
	const title =
		row.name ??
		(row.kind === "address"
			? "External address"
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
					"Added elsewhere"
				)}
			</div>
			{missingOn.length > 0 ? (
				<div className="owner-meta" data-testid="manage-owner-missing-on">
					Not an owner on {missingOn.join(", ")}: it cannot act for the account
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
						onClick={cancelRename}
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
