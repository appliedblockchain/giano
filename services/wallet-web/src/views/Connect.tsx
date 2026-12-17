import type {
	ConnectOffer,
	PendingRequest,
} from "@appliedblockchain/giano-wallet-kit";

type Choice = { label: string; detail: string; testId: string };

/**
 * Each state's two actions, labelled by what they do (openspec passkey-naming-ux D4). The primary is
 * what `approve` does and the alternative what `approveAlternative` does; only the words changed.
 * - session: continue with the session's passkey, or sign in with another one.
 * - held-passkey: this device is known to hold a passkey, so signing in comes first.
 * - default: the device never signed in here, so creating a wallet comes first. A stored user that
 *   has passkeys but no "passkey on this device" mark gets a sign-in from the browser, as before.
 */
const CHOICES: Record<
	ConnectOffer["primary"],
	{ explanation: string; primary: Choice; alternative: Choice }
> = {
	session: {
		explanation:
			"You are signed in on this device. This app only receives your wallet address.",
		primary: {
			label: "Continue with this wallet",
			detail: "Uses the passkey you are signed in with",
			testId: "connect-primary",
		},
		alternative: {
			label: "Use another passkey",
			detail: "Pick a passkey of another wallet from your browser’s list",
			testId: "connect-other-passkey",
		},
	},
	"held-passkey": {
		explanation:
			"Welcome back. Your browser lets you sign in with your passkey from any device or app that stores it: this device, a password manager or your phone. This app only receives your wallet address, never your passkey.",
		primary: {
			label: "Sign in with my passkey",
			detail: "Choose where your passkey is in the next window",
			testId: "connect-primary",
		},
		alternative: {
			label: "Create a new wallet",
			detail: "Only if you want a second, separate wallet",
			testId: "connect-new-wallet",
		},
	},
	default: {
		explanation:
			"New here? Create a wallet protected by a passkey. Already have one? Sign in with it from this device, a password manager or your phone. This app only receives your wallet address, never your passkey.",
		primary: {
			label: "Create a new wallet",
			detail: "A passkey is saved on this device or in your password manager",
			testId: "connect-primary",
		},
		alternative: {
			label: "Sign in with my passkey",
			detail: "Choose where your passkey is in the next window",
			testId: "connect-existing-passkey",
		},
	},
};

/**
 * The connect consent. With a session it continues with that session's passkey. Without one, it
 * offers signing in with a passkey and creating a new wallet, the likelier one first, and says
 * what to expect when the passkey is on a phone.
 */
export function Connect({ request }: { request: PendingRequest }) {
	const state = request.connect?.primary ?? "default";
	const { explanation, primary, alternative } = CHOICES[state];
	return (
		<>
			<div className="origin-banner">
				Connection request from
				<b>{request.dappOrigin}</b>
			</div>
			<div className="card">
				<h2>Connect your wallet</h2>
				<p data-testid="connect-explanation">{explanation}</p>
				{/* The chain the dApp asked for and was granted — named on every consent screen (MC-80). */}
				<div className="kv">
					<span className="k">Network</span>
					<span className="v" data-testid="consent-chain">
						{request.chainName}
					</span>
				</div>
			</div>
			<div className="choices">
				<button
					type="button"
					className="primary choice"
					onClick={request.approve}
					data-testid={primary.testId}
				>
					{primary.label}
					<small>{primary.detail}</small>
				</button>
				{request.approveAlternative ? (
					<button
						type="button"
						className="choice"
						onClick={request.approveAlternative}
						data-testid={alternative.testId}
					>
						{alternative.label}
						<small>{alternative.detail}</small>
					</button>
				) : null}
			</div>
			{state === "session" ? null : (
				<p className="note phone-note" data-testid="connect-phone-note">
					<b>Passkey on your phone?</b> Choose the phone option in the next
					window and scan the QR code. A new wallet created from your phone
					takes two scans: one to create it, one to sign in.
				</p>
			)}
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
