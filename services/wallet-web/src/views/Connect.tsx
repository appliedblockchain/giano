import type {
	ConnectOffer,
	PendingRequest,
} from "@appliedblockchain/giano-wallet-kit";

type Choice = { label: string; detail: string; testId: string };

/**
 * Each state's two actions, labelled by what they do (openspec passkey-naming-ux D4). `primary` is
 * what `approve` does and `alternative` what `approveAlternative` does.
 * `lead` says which one is shown first and emphasised.
 * - session: continue with the session's passkey, or sign in with another one.
 * - held-passkey: this device is known to hold a passkey, so signing in leads.
 * - default: the device never signed in here. Signing in still leads, because a returning user on a
 *   new device should not be pushed into a second wallet; creating one is the secondary action.
 */
const CHOICES: Record<
	ConnectOffer["primary"],
	{
		explanation: string;
		primary: Choice;
		alternative: Choice;
		lead: "primary" | "alternative";
	}
> = {
	session: {
		explanation:
			"You are signed in on this device. This app only receives your account address.",
		primary: {
			label: "Continue with this account",
			detail: "Uses the passkey you are signed in with",
			testId: "connect-primary",
		},
		alternative: {
			label: "Use another passkey",
			detail: "Pick a passkey of another account from your browser’s list",
			testId: "connect-other-passkey",
		},
		lead: "primary",
	},
	"held-passkey": {
		explanation:
			"Welcome back. Your browser lets you sign in with your passkey from any device or app that stores it: this device, a password manager or your phone.",
		primary: {
			label: "Sign in with my passkey",
			detail: "Select your passkey from one of your devices in the next window",
			testId: "connect-primary",
		},
		alternative: {
			label: "Create a new account",
			detail: "Only if you want a second, separate account",
			testId: "connect-new-wallet",
		},
		lead: "primary",
	},
	default: {
		explanation:
			"New here? Create an account protected by a passkey. Already have one? Sign in with it from this device, a password manager or your phone.",
		primary: {
			label: "Create a new account",
			detail: "A passkey is saved on this device or in your password manager",
			testId: "connect-new-wallet",
		},
		alternative: {
			label: "Sign in with my passkey",
			detail: "Select your passkey from one of your devices in the next window",
			testId: "connect-existing-passkey",
		},
		lead: "alternative",
	},
};

/**
 * The connect consent. With a session it continues with that session's passkey. Without one, it
 * offers signing in with a passkey, shown first and emphasised, and creating a new wallet, and says
 * the browser can use a passkey from any device that stores it.
 */
export function Connect({ request }: { request: PendingRequest }) {
	const state = request.connect?.primary ?? "default";
	const { explanation, primary, alternative, lead } = CHOICES[state];
	const approveButton = {
		choice: primary,
		onClick: request.approve,
		approve: true,
	};
	const alternativeButton = request.approveAlternative
		? {
				choice: alternative,
				onClick: request.approveAlternative,
				approve: false,
			}
		: null;
	const buttons = (
		lead === "alternative" && alternativeButton
			? [alternativeButton, approveButton]
			: [approveButton, alternativeButton]
	).filter((button) => button !== null);
	return (
		<>
			<div className="origin-banner">
				Connection request from
				<b>{request.dappOrigin}</b>
			</div>
			<div className="card">
				<h2>Connect your account</h2>
				<p data-testid="connect-explanation">{explanation}</p>
				{/* The chain the dApp asked for and was granted — named on every consent screen (MC-80). */}
				<div className="kv">
					<span className="k">Network</span>
					<span className="v" data-testid="consent-chain">
						{request.chainName}
					</span>
				</div>
				{/* The name the app gave for its user, after the wallet's brand: seen before it is used. */}
				{request.connect?.newPasskeyName ? (
					<div className="kv">
						<span className="k">New passkey name</span>
						{/* Breaks inside a long word too, such as an email: the whole name must be readable. */}
						<span
							className="v plain"
							style={{ overflowWrap: "anywhere" }}
							data-testid="connect-new-passkey-name"
						>
							{request.connect.newPasskeyName}
						</span>
					</div>
				) : null}
			</div>
			<div className="choices">
				{buttons.map(({ choice, onClick, approve }, index) => (
					<button
						key={choice.testId}
						type="button"
						className={index === 0 ? "primary choice" : "choice"}
						onClick={onClick}
						data-testid={choice.testId}
						// What `approve` does, wherever it is shown: the E2E helpers approve through it.
						data-approve={approve ? "" : undefined}
					>
						{choice.label}
						<small>{choice.detail}</small>
					</button>
				))}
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
