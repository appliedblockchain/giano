import type {
	AccountSelection,
	ConnectOffer,
	ConsentDecision,
	PendingRequest,
} from "@appliedblockchain/giano-wallet-kit";
import { AccountLabel } from "./account-label";

type Choice = { label: string; detail: string; testId: string };

const CREATE: Choice = {
	label: "Create a new account",
	detail: "A passkey is saved on this device or in your password manager",
	testId: "connect-new-wallet",
};

/**
 * Each state's actions, labelled by what they do (openspec passkey-naming-ux D4). `primary` is what
 * `approve` does, `alternative` what `approveAlternative` does, and `new-account` what
 * `approveNewAccount` does. The kit says which one leads (`selection.lead`).
 * - session: continue with the session's passkey, sign in with another one, or create an account.
 * - held-passkey: this device is known to hold a passkey.
 * - default: the device never signed in here.
 */
const CHOICES: Record<
	ConnectOffer["primary"],
	{ explanation: string } & Partial<Record<ConsentDecision, Choice>>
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
		"new-account": {
			...CREATE,
			detail: "Separate from the account signed in on this device",
		},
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
			...CREATE,
			detail: "Only if you want a second, separate account",
		},
	},
	default: {
		explanation:
			"New here? Create an account protected by a passkey. Already have one? Sign in with it from this device, a password manager or your phone.",
		primary: CREATE,
		alternative: {
			label: "Sign in with my passkey",
			detail: "Select your passkey from one of your devices in the next window",
			testId: "connect-existing-passkey",
		},
	},
};

/** The title and explanation, for what the application asked and who is signed in. */
function heading(
	state: ConnectOffer["primary"],
	selection: AccountSelection | undefined,
): { title: string; explanation: string } {
	const { explanation } = CHOICES[state];
	const session = state === "session";
	if (selection?.prompt === "create") {
		return {
			title: "Create your account",
			explanation: session
				? "Someone is already signed in on this device. If that is not you, create an account of your own: it is separate from theirs."
				: "Create an account protected by a passkey. Already have one? Sign in with it from this device, a password manager or your phone.",
		};
	}
	if (selection?.differentAccount) {
		return {
			title: "You’re signed in with a different account",
			explanation:
				"The app expected another account. Use that account’s passkey, or continue with the one you are signed in with.",
		};
	}
	if (selection?.prompt === "select_account" && session) {
		return { title: "Choose an account", explanation };
	}
	return { title: "Connect your account", explanation };
}

/**
 * The connect consent. With a session it says which account is signed in, and offers continuing with
 * it, another passkey, or a new account. Without one, it offers signing in with a passkey, from any
 * device that stores it, and creating an account. What the application asked for changes the order,
 * the emphasis and the words, never the actions.
 */
export function Connect({ request }: { request: PendingRequest }) {
	const state = request.connect?.primary ?? "default";
	const selection = request.connect?.selection;
	const { title, explanation } = heading(state, selection);
	const lead = selection ? selection.lead : "primary";
	const actions: Record<ConsentDecision, (() => void) | undefined> = {
		primary: request.approve,
		alternative: request.approveAlternative,
		"new-account": request.approveNewAccount,
	};
	const buttons = (["primary", "alternative", "new-account"] as const)
		.flatMap((decision) => {
			const choice = CHOICES[state][decision];
			const onClick = actions[decision];
			return choice && onClick ? [{ decision, choice, onClick }] : [];
		})
		// Stable: the leading action first, the others in their usual order.
		.sort((a, b) => Number(b.decision === lead) - Number(a.decision === lead));
	return (
		<>
			<div className="origin-banner">
				Connection request from
				<b>{request.dappOrigin}</b>
			</div>
			<div className="card">
				<h2 data-testid="connect-title">{title}</h2>
				<p data-testid="connect-explanation">{explanation}</p>
				{state === "session" && selection ? (
					<div className="kv">
						<span className="k">Signed in as</span>
						{selection.account ? (
							<AccountLabel
								account={selection.account}
								testId="connect-account"
							/>
						) : (
							<span className="v plain" data-testid="connect-account-unknown">
								Could not be checked right now
							</span>
						)}
					</div>
				) : null}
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
				{buttons.map(({ decision, choice, onClick }) => (
					<button
						key={choice.testId}
						type="button"
						className={decision === lead ? "primary choice" : "choice"}
						onClick={onClick}
						data-testid={choice.testId}
						// What `approve` does, wherever it is shown: the E2E helpers approve through it.
						data-approve={decision === "primary" ? "" : undefined}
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
