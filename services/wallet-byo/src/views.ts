import {
	describePersonalMessage,
	type PendingRequestOf,
	type PendingTransaction,
	type RequestCall,
	type SponsorshipPreflight,
	type SponsorshipRefusalReason,
	type TransactionDescription,
	type TransactionReviewState,
} from "@appliedblockchain/giano-wallet-kit";

/**
 * Plain-DOM views — what wallet-web renders with React, a BYO UI can render however it
 * likes. Labels are deliberately different from the stock UI ("Unlock with passkey",
 * "Confirm"/"Decline", "Sign it") so the e2e suite can prove a different UI ran the flow.
 */

function el<K extends keyof HTMLElementTagNameMap>(
	tag: K,
	props: Partial<HTMLElementTagNameMap[K]> & {
		dataset?: Record<string, string>;
	} = {},
	...children: (Node | string)[]
) {
	const node = document.createElement(tag);
	const { dataset, ...rest } = props;
	Object.assign(node, rest);
	if (dataset)
		for (const [k, v] of Object.entries(dataset)) node.dataset[k] = v;
	node.append(...children);
	return node;
}

const originBadge = (dappOrigin: string) =>
	el(
		"div",
		{ className: "origin", dataset: { testid: "dapp-origin" } },
		dappOrigin,
	);
/** Every consent screen names the chain — by name, never a bare id (MC-80, MC-81). */
const chainBadge = (chainName: string) =>
	el(
		"div",
		{ className: "origin", dataset: { testid: "consent-chain" } },
		`Network: ${chainName}`,
	);

function describeSignPayload(
	method: string,
	params: unknown,
): { body: string; rawHex: boolean } {
	const list = Array.isArray(params) ? params : [];
	// personal_sign: [message, address]; eth_sign and eth_signTypedData_v4: [address, payload]
	const raw = method === "personal_sign" ? list[0] : list[1];
	if (
		(method === "personal_sign" || method === "eth_sign") &&
		typeof raw === "string"
	)
		return describePersonalMessage(raw);
	if (method === "eth_signTypedData_v4" && typeof raw === "string") {
		try {
			return { body: JSON.stringify(JSON.parse(raw), null, 2), rawHex: false };
		} catch {
			return { body: raw, rawHex: false };
		}
	}
	return {
		body: typeof raw === "string" ? raw : JSON.stringify(raw),
		rawHex: false,
	};
}

function rawCall(call: RequestCall | undefined): string {
	return [
		`to:    ${call?.to ?? "(contract creation)"}`,
		`value: ${call?.value ?? "0x0"}`,
		`data:  ${call?.data ?? "0x"}`,
	].join("\n");
}

/**
 * One call, in the BYO UI's own words, from the kit's description (WK-30: the same description
 * the stock wallet uses, rendered differently). The raw dump survives only for the `unknown`
 * case — raw data is what is left when nothing readable exists, not a default.
 *
 * `suffix` is "" for a single transaction and "-<position>" for a call of a batch, so every
 * call's intent sits under its own test id (`byo-tx-intent-1`, `byo-tx-intent-2`, …).
 */
function callSummary(
	call: RequestCall | undefined,
	description: TransactionDescription,
	suffix: string,
): HTMLElement[] {
	if (description.kind === "unknown") {
		return [
			el(
				"div",
				{
					className: "notice",
					dataset: {
						testid: `byo-tx-unknown${suffix}`,
						reason: description.reason,
					},
				},
				"This wallet cannot work out what this call does. Raw request follows.",
			),
			el(
				"pre",
				{ className: "payload", dataset: { testid: `byo-tx-raw${suffix}` } },
				rawCall(call),
			),
		];
	}
	const nodes = [
		el(
			"div",
			{
				className: "intent",
				dataset: {
					testid: `byo-tx-intent${suffix}`,
					source: description.source,
				},
			},
			description.intent,
		),
	];
	// A tenant UI decides its own trade-off; this one shows every address in full, always.
	for (const field of description.fields)
		nodes.push(
			el(
				"div",
				{ className: "field" },
				`${field.label}: ${field.address ?? field.value}`,
			),
		);
	if (description.source === "generic") {
		nodes.push(
			el(
				"div",
				{ className: "notice", dataset: { testid: `byo-tx-generic${suffix}` } },
				"Read as a standard token action; the app has not described this contract.",
			),
		);
	}
	return nodes;
}

/**
 * The request's calls: one for eth_sendTransaction, every call of a wallet_sendCalls batch. A
 * batch is listed step by step, each call with its own summary, under one Confirm: the calls
 * happen together or not at all. A call the kit cannot describe is named before the list, so
 * the user knows the whole confirmation covers something unexplained.
 */
function transactionSummary(
	pending: PendingTransaction,
	descriptions: TransactionDescription[] | null,
): HTMLElement[] {
	if (descriptions === null) {
		return [
			el(
				"div",
				{ className: "idle", dataset: { testid: "byo-tx-describing" } },
				"Working out what this does…",
			),
		];
	}
	const { calls } = pending;
	if (descriptions.length <= 1) {
		const [description] = descriptions;
		return description ? callSummary(calls[0], description, "") : [];
	}

	const unknown = descriptions.flatMap((description, index) =>
		description.kind === "unknown" ? [index + 1] : [],
	);
	const nodes: HTMLElement[] = [
		el(
			"div",
			{
				className: "idle",
				dataset: { testid: "byo-tx-count", count: String(descriptions.length) },
			},
			`${descriptions.length} steps, done together or not at all:`,
		),
	];
	if (unknown.length > 0) {
		nodes.push(
			el(
				"div",
				{
					className: "notice",
					dataset: { testid: "byo-batch-unknown", calls: unknown.join(",") },
				},
				`This wallet cannot work out what step ${unknown.join(", ")} does. Confirming confirms every step.`,
			),
		);
	}
	descriptions.forEach((description, index) => {
		const position = index + 1;
		nodes.push(
			el(
				"div",
				{
					className: "field",
					dataset: { testid: `byo-tx-call-${position}` },
				},
				el("div", { className: "idle" }, `Step ${position}`),
				...callSummary(calls[index], description, `-${position}`),
			),
		);
	});
	return nodes;
}

/**
 * Who can actually resolve each refusal, in the BYO UI's own words.
 *
 * A user meeting any of these cannot fix it themselves — they can neither top up an application's
 * fee balance nor edit its allowlist — so a refusal that stops at "this cannot be sponsored"
 * leaves them retrying something that will never work. Keyed by the machine-readable reason for
 * the same purpose as the stock wallet's copy map, and with a fallback because an unrecognised
 * reason means the service is ahead of this build.
 */
const NEXT_STEP: Record<SponsorshipRefusalReason, string> = {
	"sponsorship-disabled":
		"Nothing you can change will affect this — tell the app’s team if you expected it to be free.",
	"no-sponsorship-config":
		"The app’s developers have not set fee coverage up yet.",
	"contract-not-allowed":
		"The app’s developers need to allow this contract before its fees can be covered.",
	"function-not-allowed":
		"The app’s developers need to allow this action before its fees can be covered.",
	"wallet-management-not-sponsored":
		"Only the app’s team can turn this back on — tell them you could not change your wallet.",
	"cost-exceeds-cap":
		"Fees move around, so this may work later — raising the limit is the app team’s to do.",
	"insufficient-balance":
		"The app’s operators need to top up its fee balance. Nothing is wrong with your wallet.",
	"tenant-in-deficit":
		"The app’s operators need to settle and top up its fee balance.",
	"not-your-wallet": "Reconnect the app and try again.",
	"chain-or-entrypoint-mismatch":
		"The app is pointed at a different network; its developers need to correct that.",
	"temporarily-unavailable": "This is usually brief — try again in a moment.",
	"sender-limit":
		"Your wallet has too many transactions waiting — let them finish, then try again.",
};

/**
 * The pre-approval refusal, in the BYO UI's own idiom.
 *
 * Deliberately worded differently from the stock wallet — a tenant writes its own copy — but with
 * the same three obligations: the machine-readable reason is exposed for the test to assert, the
 * refusal names who can act on it, and no confirm button is rendered at all. Offering one and
 * failing afterwards would mean asking for a passkey ceremony that could never have succeeded.
 */
function sponsorshipNotice(
	preflight: SponsorshipPreflight,
	/** A batch is sponsored whole or not at all, so one notice covers every step. */
	batch: boolean,
): HTMLElement | null {
	if (preflight.state === "sponsored") {
		return el(
			"div",
			{ className: "idle", dataset: { testid: "byo-sponsorship-covered" } },
			batch
				? "Fees for all of these steps are covered by the app."
				: "Fees for this transaction are covered by the app.",
		);
	}
	if (preflight.state === "not-applicable") return null;

	const reason =
		preflight.state === "refused"
			? preflight.reason
			: "temporarily-unavailable";
	return el(
		"div",
		{
			className: "payload",
			dataset: { testid: "byo-sponsorship-refusal", reason },
		},
		preflight.state === "refused"
			? batch
				? `This app will not cover the fee for these steps together (${preflight.reason}).`
				: `This app will not cover the fee for this transaction (${preflight.reason}).`
			: "Fee coverage is temporarily unavailable — try again shortly.",
		el(
			"p",
			{ dataset: { testid: "byo-sponsorship-refusal-action" } },
			// sponsorship-disabled also covers a tenant this network's paymaster has not registered:
			// its own switch is on, so "tell the app's team if you expected it to be free" misleads
			preflight.state === "refused" &&
				preflight.ruleResults.some(
					(rule) => rule.rule === "paymaster-tenant" && !rule.passed,
				)
				? "The app covers fees, but not yet on this network — its team needs to finish setting that up."
				: (NEXT_STEP[reason] ?? NEXT_STEP["temporarily-unavailable"]),
		),
	);
}

/**
 * The requests this wallet has a screen for. Its host is created with the same kinds (and
 * 'manage', which `main` gives its own view), so no other kind is ever raised: a request this
 * file cannot explain never falls through to the signature screen.
 */
export type RenderedRequest = PendingRequestOf<
	"connect" | "transaction" | "sign" | "refusal"
>;

export function render(
	root: HTMLElement,
	pending: RenderedRequest | null,
	busy: boolean,
	/**
	 * The kit's review of a transaction request: one description per call (null until they have all
	 * settled), the sponsorship pre-flight's answer (null until it has one), and whether the request
	 * is approvable. Null for any other request.
	 */
	review: TransactionReviewState | null = null,
): void {
	const descriptions = review?.descriptions ?? null;
	const preflight = review?.preflight ?? null;
	root.replaceChildren();

	if (!pending) {
		root.append(
			el(
				"div",
				{ className: "idle" },
				busy
					? "Working — follow your passkey prompt…"
					: "Waiting for a request from the connected app…",
			),
		);
		return;
	}

	// Not a request for consent: the wallet already refused what the user approved, and says why
	// before the app hears of it. Its only action is to close.
	if (pending.kind === "refusal") {
		const { notice } = pending;
		root.append(
			el("h2", { dataset: { testid: "byo-refusal" } }, "Could not connect"),
			originBadge(pending.dappOrigin),
			chainBadge(pending.chainName),
			el(
				"div",
				{ className: "notice", dataset: { reason: notice.reason } },
				`This passkey is not an owner of the wallet on ${pending.chainName}, so it cannot use it there. ` +
					"Connect with a passkey that owns the wallet on this network, or add this one from a device that does.",
			),
			el(
				"div",
				{ className: "row" },
				el("button", {
					textContent: "Close",
					dataset: { testid: "byo-refusal-close" },
					onclick: () => pending.close(),
				}),
			),
		);
		return;
	}

	const buttons = (approveLabel: string, approveTestId: string) =>
		el(
			"div",
			{ className: "row" },
			el("button", {
				className: "secondary",
				textContent: "Decline",
				onclick: () => pending.reject(),
			}),
			el("button", {
				textContent: approveLabel,
				dataset: { testid: approveTestId },
				onclick: () => pending.approve(),
			}),
		);

	if (pending.kind === "connect") {
		const offer = pending.offer.primary;
		root.append(
			el("h2", {}, "Connection request"),
			originBadge(pending.dappOrigin),
			chainBadge(pending.chainName),
			el(
				"div",
				{ className: "idle" },
				offer === "session"
					? "Continue with the BYO wallet this device is signed in to."
					: offer === "held-passkey"
						? "Unlock your BYO wallet with a passkey this device holds."
						: "Unlock your BYO wallet (or create one) with a passkey.",
			),
			buttons("Unlock with passkey", "byo-connect"),
			// The kit offers the other choice; a tenant's own UI words it as it likes.
			pending.approveAlternative
				? el("button", {
						className: "secondary",
						textContent:
							offer === "session"
								? "Use another passkey (signs out of this wallet)"
								: offer === "held-passkey"
									? "Start a new wallet instead"
									: "I already have a passkey",
						dataset: { testid: "byo-connect-alternative" },
						onclick: () => pending.approveAlternative?.(),
					})
				: "",
		);
		return;
	}

	if (pending.kind === "transaction") {
		root.append(
			el("h2", { dataset: { testid: "byo-tx" } }, "Confirm transaction"),
			originBadge(pending.dappOrigin),
			chainBadge(pending.chainName),
			...transactionSummary(pending, descriptions),
		);

		// Nothing is approvable until the user has been shown what this is (or told that the wallet
		// cannot say), for every call, AND the pre-flight has answered for the whole request.
		if (preflight === null || descriptions === null) {
			if (preflight === null)
				root.append(
					el(
						"div",
						{
							className: "idle",
							dataset: { testid: "byo-sponsorship-checking" },
						},
						"Checking fee coverage…",
					),
				);
			root.append(
				el(
					"div",
					{ className: "row" },
					el("button", {
						className: "secondary",
						textContent: "Decline",
						onclick: () => pending.reject(),
					}),
				),
			);
			return;
		}

		const notice = sponsorshipNotice(preflight, descriptions.length > 1);
		if (notice) root.append(notice);

		// The kit says when the request is approvable. Anything else the pre-flight answered (refused,
		// unavailable, a malformed request, an ended session) gets the notice above and Close.
		if (review?.status !== "approvable") {
			// No confirm button, and therefore no passkey prompt.
			root.append(
				el(
					"div",
					{ className: "row" },
					el("button", {
						className: "secondary",
						textContent: "Close",
						onclick: () => pending.reject(),
					}),
				),
			);
			return;
		}

		root.append(buttons("Confirm", "byo-confirm"));
		return;
	}

	const { body, rawHex } = describeSignPayload(pending.method, pending.params);
	root.append(
		el("h2", {}, "Signature requested"),
		originBadge(pending.dappOrigin),
		chainBadge(pending.chainName),
		el("pre", { className: "payload" }, body),
	);
	if (rawHex)
		root.append(
			el(
				"div",
				{ className: "notice", dataset: { testid: "byo-raw-hex-warning" } },
				"Shown as hex: it is not safe to show as text. You sign exactly these bytes.",
			),
		);
	root.append(buttons("Sign it", "byo-sign"));
}
