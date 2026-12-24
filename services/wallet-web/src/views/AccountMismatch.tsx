import type {
	AccountMismatchNotice,
	PendingRequest,
} from "@appliedblockchain/giano-wallet-kit";
import { useEffect } from "react";
import { AccountLabel, shortAddress } from "./account-label";

/**
 * Shown when the account the user connected is not the one the application expects (openspec
 * account-selection-on-connect), before the application hears back. The browser lists every passkey of
 * this site, so picking another account's is easy. The user decides: another passkey, this account
 * anyway, or nothing.
 */
export function AccountMismatch({ request }: { request: PendingRequest }) {
	const { expected, account } = request.params as AccountMismatchNotice;

	useEffect(() => {
		console.warn("[giano] this is not the account the app expected", {
			expected,
			connected: account.address,
		});
	}, [expected, account.address]);

	return (
		<>
			<div className="origin-banner">
				Connection request from
				<b>{request.dappOrigin}</b>
			</div>
			<div className="card" data-testid="account-mismatch">
				<h2>This isn’t the account the app expected</h2>
				<div className="kv">
					<span className="k">You chose</span>
					<AccountLabel account={account} testId="account-mismatch-chosen" />
				</div>
				<div className="kv">
					<span className="k">The app expected</span>
					<span
						className="v plain"
						title={expected}
						data-testid="account-mismatch-expected"
					>
						{shortAddress(expected)}
					</span>
				</div>
				<p>
					Try again and pick the passkey of the other account. If you continue
					with this one, the app may refuse it.
				</p>
			</div>
			<div className="choices">
				<button
					type="button"
					className="primary choice"
					onClick={request.approve}
					data-testid="account-mismatch-retry"
				>
					Try again
					<small>Pick another passkey from your browser’s list</small>
				</button>
				<button
					type="button"
					className="choice"
					onClick={request.approveAlternative}
					data-testid="account-mismatch-continue"
				>
					Continue with this account
					<small>Connects the account you chose</small>
				</button>
			</div>
			<div className="actions">
				<button
					type="button"
					className="link-plain"
					onClick={request.reject}
					data-testid="connect-cancel"
				>
					Cancel
				</button>
			</div>
		</>
	);
}
