import type { WalletConfig } from "@appliedblockchain/giano-wallet-kit";
import { useState } from "react";
import {
	adoptWalletIdentity,
	type ClaimedWalletImport,
	type DepositedWalletImport,
	depositWalletImportPasskey,
	postWalletImportToOpener,
	WalletImportApiError,
} from "../import/wallet-import";
import { FlowShell } from "./manage/shared";

const mono = { fontFamily: "ui-monospace, monospace" };
const short = (address: string) =>
	`${address.slice(0, 6)}…${address.slice(-4)}`;

/** Copy for the API's refusal codes, keyed off the code rather than its prose. */
function explain(error: unknown): string {
	const code = error instanceof WalletImportApiError ? error.code : null;
	switch (code) {
		case "import-expired":
			return "This link has expired. Go back to the app and start the move again.";
		case "import-unknown":
			return "This link is not valid for this wallet. Go back to the app and start the move again.";
		case "import-already-filled":
		case "import-consumed":
			return "A passkey was already created for this move. Go back to the app to finish it.";
		case "verification-failed":
			return "Your device did not verify you (no PIN, fingerprint or face check). Giano needs that on every signature, so this passkey can't be used. Try again, or use another device or password manager.";
		default:
			return error instanceof Error && error.name === "NotAllowedError"
				? "The passkey prompt was cancelled. Try again when you're ready."
				: "Something went wrong talking to the wallet service. This may be a connection problem; try again.";
	}
}

/**
 * The wallet origin's half of a wallet import (`/?import=<claimCode>`), opened by a tenant's page
 * that is moving an existing account, such as a first-generation Giano wallet, to Giano. It creates the
 * passkey that will become an owner of that account, shows its fingerprint, and hands the key back
 * to the page that opened it. The page then has the account's current owner sign the move. Nothing
 * here signs in or grants anything.
 *
 * TEMPORARY, like the rest of the wallet import: see `../import/wallet-import.ts`.
 */
export function Import({
	config,
	claimCode,
}: {
	config: WalletConfig;
	claimCode: string;
}) {
	const [state, setState] = useState<
		| { step: "ready" }
		| { step: "creating"; claimed?: ClaimedWalletImport }
		| { step: "done"; deposited: DepositedWalletImport; posted: boolean }
		| { step: "failed"; message: string }
	>({ step: "ready" });

	const create = async () => {
		setState({ step: "creating" });
		try {
			const deposited = await depositWalletImportPasskey({
				config,
				claimCode,
				onClaimed: (claimed) => setState({ step: "creating", claimed }),
			});
			// The passkey belongs to the import's user: the next connect must sign that user in.
			adoptWalletIdentity(deposited.claimed.externalUserId);
			const posted = postWalletImportToOpener(window.opener, deposited);
			console.info("[giano] wallet import: passkey deposited", {
				walletAddress: deposited.claimed.walletAddress,
				fingerprint: deposited.fingerprint,
				posted,
			});
			setState({ step: "done", deposited, posted });
		} catch (error) {
			console.error("[giano] wallet import failed", error);
			setState({ step: "failed", message: explain(error) });
		}
	};

	if (state.step === "done") {
		const { claimed, fingerprint } = state.deposited;
		return (
			<FlowShell title="Your Giano passkey is ready">
				<p>
					It will become an owner of your wallet{" "}
					<span style={mono}>{short(claimed.walletAddress)}</span>, which keeps
					its address, balance and contracts.
				</p>
				<p>Its fingerprint:</p>
				<div
					className="data-box"
					style={{ fontSize: 20, textAlign: "center", letterSpacing: 2 }}
					data-testid="import-fingerprint"
				>
					{fingerprint}
				</div>
				<p data-testid="import-next">
					{state.posted
						? "Go back to the app. Confirm the move there only if it shows this same fingerprint. You can close this window."
						: "Go back to the app you came from, and confirm the move there only if it shows this same fingerprint."}
				</p>
				<div className="actions">
					<button
						type="button"
						className="primary"
						onClick={() => window.close()}
						data-testid="import-close"
					>
						Close
					</button>
				</div>
			</FlowShell>
		);
	}

	const creating = state.step === "creating";
	return (
		<FlowShell title="Create your Giano passkey">
			<p>
				This passkey will become an owner of your existing wallet
				{creating && state.claimed ? (
					<>
						{" "}
						<span style={mono} data-testid="import-wallet">
							{short(state.claimed.walletAddress)}
						</span>
					</>
				) : null}
				. Your wallet keeps its address, balance and contracts.
			</p>
			<p>
				Your device will ask you to verify yourself with a PIN, fingerprint or
				face check. Giano asks for that on every signature.
			</p>
			{state.step === "failed" ? (
				<p className="error" role="alert" data-testid="import-error">
					{state.message}
				</p>
			) : null}
			<div className="actions">
				<button
					type="button"
					className="primary"
					onClick={() => void create()}
					disabled={creating}
					data-testid="import-create-passkey"
				>
					{creating ? "Creating passkey…" : "Create passkey"}
				</button>
			</div>
		</FlowShell>
	);
}
