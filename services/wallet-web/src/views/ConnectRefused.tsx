import type {
	PendingRequest,
	RefusalNotice,
} from "@appliedblockchain/giano-wallet-kit";
import { useEffect } from "react";

/**
 * Why a connect the user approved was refused anyway, shown before the application hears of it:
 * the popup closes as soon as the application has its answer, so without this screen the user
 * would see the passkey prompt succeed and then nothing at all (QA-1 bug 5).
 *
 * Today the one reason is a passkey that is not an owner of the wallet on this network. An owner
 * added while the wallet was not deployed on a network never reaches it, and a wallet deployed
 * there later starts with only the passkey it was created with.
 */
export function ConnectRefused({ request }: { request: PendingRequest }) {
	const notice = request.params as RefusalNotice;

	useEffect(() => {
		console.error("[giano] connect refused: this passkey is not an owner", {
			chain: request.chainName,
			chainId: request.chainId,
			reason: notice.reason,
			message: notice.message,
		});
	}, [request.chainName, request.chainId, notice.reason, notice.message]);

	return (
		<>
			<div className="origin-banner">
				Connection request from
				<b>{request.dappOrigin}</b>
			</div>
			<div className="card" data-testid="connect-refused">
				<h2>This passkey can’t use the account on {request.chainName}</h2>
				<div className="kv">
					<span className="k">Network</span>
					<span className="v" data-testid="consent-chain">
						{request.chainName}
					</span>
				</div>
				<p>
					This passkey was added to the account on other networks, but it is not
					an owner on {request.chainName}. An owner added while the account was
					not yet set up on a network is never added there, and signing in again
					will not change that.
				</p>
				<p data-testid="connect-refused-action">
					To use it here, manage your account on a device whose passkey already
					works on {request.chainName} (usually the one that created the
					account). If the account has been used on {request.chainName}, that
					screen offers to add the missing owners there. If it has not, make any
					transaction on {request.chainName} from that device first.
				</p>
				<p className="note">{notice.message}</p>
			</div>
			<div className="actions">
				<button
					type="button"
					className="primary"
					onClick={request.approve}
					data-testid="connect-refused-close"
				>
					Close
				</button>
			</div>
		</>
	);
}
