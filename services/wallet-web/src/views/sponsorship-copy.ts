import type {
	SponsorshipRefusalReason,
	SponsorshipRuleResult,
} from "@appliedblockchain/giano-wallet-kit";

/**
 * What a refusal says to the person in front of the screen.
 *
 * One map, keyed by the machine-readable reason, because "this app doesn't support that contract"
 * and "this app has run out of gas credit" are genuinely different sentences and a user who is
 * shown the wrong one will take the wrong action. The wallet never renders a reason code, and
 * never keys behaviour off the server's prose.
 *
 * `action` is not optional in spirit: a user meeting any of these cannot resolve it themselves —
 * they cannot fund an application's fee balance or edit its allowlist — so every refusal has to
 * name the party who can, or it leaves them retrying something that will never work. The point of
 * typed refusals is that the user can tell "wait and retry" from "the app's team has to fix this".
 */
type Copy = { title: string; body: string; action: string; retryable: boolean };

const COPY: Record<SponsorshipRefusalReason, Copy> = {
	"sponsorship-disabled": {
		title: "This app does not cover transaction fees",
		body: "Fee sponsorship is switched off for this application, so this transaction cannot be sent for free.",
		action:
			"Nothing you can change will affect this — let the application’s team know if you expected it to work.",
		retryable: false,
	},
	"no-sponsorship-config": {
		title: "Fee sponsorship is not set up",
		body: "This application has not configured which transactions it will cover the fees for.",
		action: "The application’s developers need to set this up.",
		retryable: false,
	},
	"contract-not-allowed": {
		title: "This app does not cover fees for this contract",
		body: "The transaction targets a contract this application has not agreed to sponsor.",
		action:
			"If you expected this to work, the application’s developers need to allow this contract.",
		retryable: false,
	},
	"function-not-allowed": {
		title: "This app does not cover fees for this action",
		body: "The contract is sponsored, but not this particular function on it.",
		action:
			"If you expected this to work, the application’s developers need to allow this function.",
		retryable: false,
	},
	"wallet-management-not-sponsored": {
		title: "Account changes are not covered",
		body:
			"Changes to the account itself — adding or removing a passkey, or recovery — are covered by default, but this " +
			"application has switched that off.",
		action:
			"Only the application’s team can turn this back on. Let them know you could not add a passkey.",
		retryable: false,
	},
	"cost-exceeds-cap": {
		title: "This transaction costs too much to be covered",
		body: "The network fee for this transaction is above the limit this application covers per transaction.",
		action:
			"Network fees change over time, so this may work later — but raising the limit is the application team’s to do.",
		retryable: false,
	},
	"insufficient-balance": {
		title: "This app has run out of fee credit",
		body: "The application has no remaining balance to cover transaction fees.",
		action:
			"The application’s operators need to top it up. This is not a problem with your account.",
		retryable: true,
	},
	"tenant-in-deficit": {
		title: "This app has run out of fee credit",
		body: "The application’s fee balance is overdrawn and needs to be settled before further transactions can be covered.",
		action: "The application’s operators need to top it up.",
		retryable: true,
	},
	"not-your-wallet": {
		title: "This transaction is not for your account",
		body: "The transaction names a different account from the one you are signed in with.",
		action: "Try reconnecting the application.",
		retryable: false,
	},
	"chain-or-entrypoint-mismatch": {
		title: "This transaction is for a different network",
		body: "The application asked to send this transaction on a network that is not supported here.",
		action:
			"This is a mismatch in the application’s configuration; its developers need to correct it.",
		retryable: false,
	},
	"sender-limit": {
		title: "Too many transactions are waiting",
		body: "This account already has as many fee-covered transactions in progress as can be covered at once.",
		action:
			"Wait for your pending transactions to finish, then try again. This is not a problem with the application’s balance.",
		retryable: true,
	},
	"temporarily-unavailable": {
		title: "Fee sponsorship is temporarily unavailable",
		body: "The service that covers transaction fees could not be reached.",
		action: "This is usually brief — try again in a moment.",
		retryable: true,
	},
};

/**
 * The tenant's switch is on, but this network's paymaster has not registered it or has disabled it
 * (wallet-api's `paymaster-tenant` rule). The wire reason is `sponsorship-disabled`, whose copy says
 * the app switched sponsorship off — not true here, so the failed rule picks this copy instead.
 */
const PAYMASTER_TENANT: Copy = {
	title: "Fee sponsorship is not set up on this network",
	body: "This application covers transaction fees, but not yet on this network.",
	action:
		"Nothing you can change will affect this — the application’s team needs to finish setting up sponsorship here.",
	retryable: false,
};

/**
 * What changes when the refusal is about a batch of calls (`wallet_sendCalls`). A batch is one
 * user operation, sponsored whole or not at all, so one call the application does not cover
 * refuses them all: the copy says "these calls", and says that one call is enough. Reasons that
 * do not speak of the transaction itself (the application's balance, an outage) read the same.
 */
const BATCH_COPY: Partial<Record<SponsorshipRefusalReason, Partial<Copy>>> = {
	"sponsorship-disabled": {
		body: "Fee sponsorship is switched off for this application, so these calls cannot be sent for free.",
	},
	"contract-not-allowed": {
		title: "This app does not cover fees for these calls",
		body: "One of these calls targets a contract this application has not agreed to sponsor. The calls are sent together, so the application covers none of them.",
		action:
			"If you expected this to work, the application’s developers need to allow every contract these calls use.",
	},
	"function-not-allowed": {
		title: "This app does not cover fees for these calls",
		body: "One of these calls uses a function this application has not agreed to sponsor. The calls are sent together, so the application covers none of them.",
		action:
			"If you expected this to work, the application’s developers need to allow every function these calls use.",
	},
	"cost-exceeds-cap": {
		title: "These calls cost too much to be covered",
		body: "The network fee for these calls together is above the limit this application covers per transaction.",
	},
	"not-your-wallet": {
		title: "These calls are not for your account",
		body: "The request names a different account from the one you are signed in with.",
	},
	"chain-or-entrypoint-mismatch": {
		title: "These calls are for a different network",
		body: "The application asked to send these calls on a network that is not supported here.",
	},
};

/**
 * Why one network of a change is not covered, in a few words, for its row in the progress list.
 * Undefined when `code` is not a refusal reason.
 *
 * `sponsorship-disabled` stands for two causes that only the failed rule tells apart (see
 * PAYMASTER_TENANT), and a row has no rules, so its text is true for both.
 */
export function refusalRowText(code: string | undefined): string | undefined {
	if (code === "sponsorship-disabled")
		return "the network fee is not covered here";
	return code !== undefined && Object.hasOwn(COPY, code)
		? COPY[code as SponsorshipRefusalReason].title
		: undefined;
}

export function refusalCopy(
	reason: SponsorshipRefusalReason,
	ruleResults: readonly SponsorshipRuleResult[] = [],
	/** Whether the request is a batch of two or more calls. */
	batch = false,
): Copy {
	if (
		ruleResults.some((rule) => rule.rule === "paymaster-tenant" && !rule.passed)
	)
		return PAYMASTER_TENANT;
	// An unrecognised reason means the service is ahead of this build. Falling back to the outage
	// copy is the safe choice: it is the one message that does not make a claim about *why*.
	const copy = COPY[reason] ?? COPY["temporarily-unavailable"];
	return batch ? { ...copy, ...BATCH_COPY[reason] } : copy;
}
