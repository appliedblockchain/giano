import type {
	PasskeyCreatedNotice,
	PendingRequest,
} from "@appliedblockchain/giano-wallet-kit";
import { useEffect, useRef, useState } from "react";
import { addedFromLabel, storageLabel } from "./manage/shared";

/** The registry's limit on a passkey's name. */
const MAX_NAME_LENGTH = 256;

/**
 * Shown after a connect that created a new wallet, before the application hears back (openspec
 * passkey-naming-ux): the user may name the new passkey right away, and is told when it does not
 * sync. Naming is optional, and a failed save never fails the connect. Where the passkey is stored
 * is what its authenticator reported: display only.
 */
export function PasskeyCreated({ request }: { request: PendingRequest }) {
	const notice = request.params as PasskeyCreatedNotice;
	const credential = notice.credential;
	const [name, setName] = useState(() => suggestedName(notice));
	const [saving, setSaving] = useState(false);
	const [saveFailed, setSaveFailed] = useState(false);
	const nameInput = useRef<HTMLInputElement>(null);

	const storage = credential ? storageLabel(credential) : null;
	const synced = credential?.storage?.synced ?? null;
	const provider = credential?.storage?.provider ?? null;
	const shortAddress = `${notice.walletAddress.slice(0, 6)}…${notice.walletAddress.slice(-4)}`;

	useEffect(() => {
		console.info("[giano] new wallet created", {
			walletAddress: notice.walletAddress,
			credentialId: notice.credentialId,
			storage: credential?.storage ?? "not read",
		});
	}, [notice.walletAddress, notice.credentialId, credential]);

	/** Saves the name when there is one, then continues with `next`. A failure stays on screen. */
	const saveThen = async (next: () => void) => {
		const typed = name.trim();
		if (!typed || saveFailed) {
			next();
			return;
		}
		setSaving(true);
		const saved = await notice.rename(typed);
		setSaving(false);
		if (saved) {
			console.info("[giano] passkey named", {
				credentialId: notice.credentialId,
				name: typed,
			});
			next();
			return;
		}
		console.error("[giano] could not save the passkey's name", {
			credentialId: notice.credentialId,
		});
		setSaveFailed(true);
	};

	return (
		<>
			<div className="origin-banner">
				Connection request from
				<b>{request.dappOrigin}</b>
			</div>
			<div className="card" data-testid="passkey-created">
				<h2>Your account is ready</h2>
				<p>
					Account <span className="url">{shortAddress}</span> is protected by a
					passkey{provider ? ` saved in ${provider}` : ""}.
				</p>
				<label htmlFor="passkey-created-name" className="field-label">
					Name this passkey
				</label>
				<div className="editable-field">
					<input
						ref={nameInput}
						id="passkey-created-name"
						className="text-input"
						value={name}
						maxLength={MAX_NAME_LENGTH}
						placeholder="For example: Work laptop"
						onChange={(event) => {
							setName(event.target.value);
							setSaveFailed(false);
						}}
						disabled={saving}
						data-testid="passkey-created-name"
					/>
					<button
						type="button"
						className="edit-icon"
						aria-label="Edit the name"
						onClick={() => nameInput.current?.focus()}
						disabled={saving}
						data-testid="passkey-created-edit"
					>
						<svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
							<path
								d="M4 20h4L19 9l-4-4L4 16v4zM13 7l4 4"
								fill="none"
								stroke="currentColor"
								strokeWidth="2"
								strokeLinecap="round"
								strokeLinejoin="round"
							/>
						</svg>
					</button>
				</div>
				<p className="hint">
					Shown in your list of passkeys so you can tell them apart. You can
					change it later when you manage your account.
				</p>
				{saveFailed ? (
					<div className="error" data-testid="passkey-created-error">
						The name could not be saved. Your account works without it:
						continue, and name the passkey later when you manage your account.
					</div>
				) : null}
			</div>

			{synced === true ? (
				<div className="card" data-testid="passkey-created-synced">
					<h2>Synced across your devices</h2>
					<p>
						{storage ? `${storage}. ` : ""}It is available on your other devices
						that use {provider ?? "the same password manager"}. If it does not
						show up there yet, restart the browser.
					</p>
				</div>
			) : null}
			{synced === false ? (
				<div
					className="card warning-card"
					data-testid="passkey-created-not-synced"
				>
					<h2>This passkey is not backed up</h2>
					<p>
						{storage ? `${storage}. ` : ""}It exists only in this browser or on
						this device. If you lose it, you lose access to the account. Once
						you are connected, manage your account to add a backup passkey on
						another device or in another password manager.
					</p>
				</div>
			) : null}

			<div className="actions">
				{/* No action opens Manage here: the application's connect is still waiting, and adding a
				    device can outlast its timeout. The warning points to Manage for afterwards. */}
				<button
					type="button"
					onClick={request.approve}
					disabled={saving}
					data-testid="passkey-created-skip"
				>
					Skip
				</button>
				<button
					type="button"
					className="primary"
					onClick={() => void saveThen(request.approve)}
					disabled={saving}
					data-testid="passkey-created-save"
				>
					{saving ? "Saving…" : saveFailed ? "Continue" : "Done"}
				</button>
			</div>
		</>
	);
}

/** The name the field starts with: the device it was made on and its provider, when known. */
function suggestedName(notice: PasskeyCreatedNotice): string {
	const credential = notice.credential;
	if (!credential) return "";
	const provider = credential.storage?.provider ?? null;
	const device = credential.addedFrom?.device ?? null;
	if (provider) return device ? `${device} · ${provider}` : provider;
	return addedFromLabel({ addedFrom: credential.addedFrom ?? null }) ?? "";
}
