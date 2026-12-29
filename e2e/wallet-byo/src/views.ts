import {
	type DescriptionField,
	describePersonalMessage,
	describeSignInMessage,
	describeTypedData,
	type PendingRequest,
	type RefusalNotice,
	type RequestCall,
	type RequestOperation,
	type SignInMessageDifference,
	type SponsorshipPreflight,
	type SponsorshipRefusalReason,
	type TransactionDescription,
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

const shortAddress = (address: string) =>
	`${address.slice(0, 6)}…${address.slice(-4)}`;

/**
 * A token amount shown with the token's own symbol. An unresolved one already reads
 * "<raw amount> (token 0x1234…abcd)" and has no name to qualify.
 */
const isNamedTokenAmount = (field: DescriptionField): boolean =>
	field.kind === "token-amount" &&
	field.address !== undefined &&
	!field.value.includes(shortAddress(field.address));

/**
 * What a field shows. An address is shown in full (this UI's choice). A token amount is the
 * amount first, never the token's address in its place, and then the token's address: the symbol
 * is whatever the token contract calls itself, so the amount does not stand without it.
 */
function fieldText(field: DescriptionField): string {
	if (field.kind !== "token-amount") return field.address ?? field.value;
	return field.address && isNamedTokenAmount(field)
		? `${field.value} (token ${shortAddress(field.address)})`
		: field.value;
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
				{ className: "field", dataset: { kind: field.kind } },
				`${field.label}: ${fieldText(field)}`,
			),
		);
	// A token nobody vouched for: another contract than the one the app's mapping describes, or any
	// token when the call was only recognised by its shape.
	const generic = description.source === "generic";
	if (
		description.fields.some(
			(field) =>
				isNamedTokenAmount(field) &&
				(generic ||
					field.address?.toLowerCase() !== description.contract.toLowerCase()),
		)
	) {
		nodes.push(
			el(
				"div",
				{
					className: "notice",
					dataset: { testid: `byo-tx-token-note${suffix}` },
				},
				"The token name is what the token contract calls itself, and any contract can use any name. Check the token address.",
			),
		);
	}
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
	pending: PendingRequest,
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
	const calls = pending.calls ?? [];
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

export function render(
	root: HTMLElement,
	pending: PendingRequest | null,
	busy: boolean,
	preflight: SponsorshipPreflight | null = { state: "not-applicable" },
	/** One description per call of a transaction request; null until they have all settled. */
	descriptions: TransactionDescription[] | null = null,
): void {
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

	const declineOnly = (label = "Decline") =>
		el(
			"div",
			{ className: "row" },
			el("button", {
				className: "secondary",
				textContent: label,
				dataset: { testid: "byo-decline" },
				onclick: () => pending.reject(),
			}),
		);

	/**
	 * Fail closed: a request this view has no screen for is never given an approve control. A new
	 * kind or method in a later kit lands here, not on a screen written for something else.
	 */
	const unsupported = (why: string) => {
		root.append(
			el(
				"h2",
				{ dataset: { testid: "byo-unsupported" } },
				"This wallet cannot show this request",
			),
			originBadge(pending.dappOrigin),
			chainBadge(pending.chainName),
			el("div", { className: "notice" }, `${why} It cannot be approved here.`),
			declineOnly(),
		);
	};

	switch (pending.kind) {
		// Not a request for consent: the wallet already refused what the user approved, and says why
		// before the app hears of it. Without this branch it would fall through to the signature screen.
		case "refusal": {
			const notice = pending.params as RefusalNotice;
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
						onclick: () => pending.approve(),
					}),
				),
			);
			return;
		}

		case "connect": {
			const offer = pending.connect?.primary;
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

		case "transaction": {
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

			if (preflight.state === "refused" || preflight.state === "unavailable") {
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

		case "sign":
			renderSign(root, pending, descriptions, {
				buttons,
				declineOnly,
				unsupported,
			});
			return;

		case "invite": {
			// The host only raises this with `{ label }`, a checked display name; anything else is
			// not a request this screen can state.
			const label = (pending.params as { label?: unknown } | null)?.label;
			if (
				pending.method !== "giano_inviteMember" ||
				typeof label !== "string"
			) {
				unsupported("The invite request is not in a form this wallet knows.");
				return;
			}
			root.append(
				el("h2", { dataset: { testid: "byo-invite" } }, "Invite a member"),
				originBadge(pending.dappOrigin),
				chainBadge(pending.chainName),
				el(
					"div",
					{ className: "field", dataset: { testid: "byo-invite-label" } },
					`Member: ${label}`,
				),
				el(
					"div",
					{
						className: "notice",
						dataset: { testid: "byo-invite-explanation" },
					},
					"The app gets a link to hand to this member. Whoever opens it can set up a passkey for your wallet. " +
						"It does nothing until you approve that passkey in your wallet's settings, and once approved it controls the wallet as fully as yours does.",
				),
				buttons("Invite", "byo-invite-approve"),
			);
			return;
		}

		// main.ts mounts the management view for 'manage' and never passes it here. The others are
		// raised only by host options this wallet does not enable. None has a screen in this view.
		case "manage":
		case "created":
		case "account-mismatch":
		case "pending-members":
			unsupported("This kind of request has no screen in this wallet.");
			return;

		default: {
			// A kind added to the kit after this view was written fails the type check here, and
			// fails closed at run time.
			const unknownKind: never = pending.kind;
			void unknownKind;
			unsupported("This kind of request is not known to this wallet.");
		}
	}
}

type SignControls = {
	buttons: (approveLabel: string, approveTestId: string) => HTMLElement;
	declineOnly: (label?: string) => HTMLElement;
	unsupported: (why: string) => void;
};

/** A typed-data domain's chain id, however the application wrote it; undefined when it has none. */
function domainChainId(typedData: unknown): number | undefined {
	const parsed = (
		typeof typedData === "string" ? JSON.parse(typedData) : typedData
	) as { domain?: { chainId?: unknown } } | null;
	const value = parsed?.domain?.chainId;
	if (typeof value === "number") return value;
	if (typeof value === "bigint") return Number(value);
	if (typeof value === "string" && /^(0x[0-9a-fA-F]+|[0-9]+)$/.test(value))
		return Number(value);
	return undefined;
}

/** The warning for one way in which a sign-in message does not match the request. */
function signInWarning(
	{ field, message, request }: SignInMessageDifference,
	chainName: string,
): string {
	switch (field) {
		case "domain":
			return `This message signs you in to ${message}, but ${request} is asking. Another site may be trying to sign in as you.`;
		case "address":
			return `This message is for the wallet ${message}, but you are connected with ${request}.`;
		case "chain":
			return `This message is for chain ${message}, but you are on ${chainName} (chain ${request}).`;
	}
}

/** Wei as a decimal amount of the chain's currency, with no rounding. */
function formatAmount(wei: bigint, decimals: number): string {
	const base = 10n ** BigInt(decimals);
	const fraction = (wei % base).toString().padStart(decimals, "0");
	const trimmed = fraction.replace(/0+$/, "");
	return trimmed ? `${wei / base}.${trimmed}` : `${wei / base}`;
}

/** What signing the user operation can cost, and who pays. The kit has already bounded the fee. */
function operationFee(
	pending: PendingRequest,
	operation: RequestOperation,
): HTMLElement[] {
	const currency = pending.runtime.nativeCurrency ?? {
		symbol: "ETH",
		decimals: 18,
	};
	const amount = `${formatAmount(operation.maxCostWei, currency.decimals)} ${currency.symbol}`;
	const nodes = [
		el(
			"div",
			{
				className:
					operation.payer === "account" && operation.maxCostWei > 0n
						? "notice"
						: "field",
				dataset: { testid: "byo-userop-fee", payer: operation.payer },
			},
			operation.payer === "account"
				? `Network fee: up to ${amount}, taken from your wallet. Whoever submits this operation receives it.`
				: `Network fee: up to ${amount}, paid by ${operation.paymaster ?? "a paymaster"}, not from your wallet.`,
		),
	];
	if (operation.factory)
		nodes.push(
			el(
				"div",
				{ className: "field", dataset: { testid: "byo-userop-factory" } },
				`Creates your wallet with: ${operation.factory}`,
			),
		);
	return nodes;
}

/**
 * The 'sign' requests, one screen per method the kit raises: a message (personal_sign, eth_sign),
 * typed data, a user operation, an authenticated read. Each shows what the signature covers, in
 * this UI's own words, and any other method fails closed.
 */
function renderSign(
	root: HTMLElement,
	pending: PendingRequest,
	descriptions: TransactionDescription[] | null,
	{ buttons, declineOnly, unsupported }: SignControls,
): void {
	const params: unknown[] = Array.isArray(pending.params) ? pending.params : [];
	const heading = (text: string, testid: string) => [
		el("h2", { dataset: { testid } }, text),
		originBadge(pending.dappOrigin),
		chainBadge(pending.chainName),
	];

	if (pending.method === "personal_sign" || pending.method === "eth_sign") {
		// personal_sign: [message, address]; eth_sign: [address, message]
		const raw = pending.method === "personal_sign" ? params[0] : params[1];
		if (typeof raw !== "string") {
			unsupported("The message to sign is not text or bytes.");
			return;
		}
		const { body, rawHex } = describePersonalMessage(raw);
		const signIn = describeSignInMessage({
			message: body,
			origin: pending.dappOrigin,
			address: pending.runtime.provider.getSmartAccount()?.address,
			chainId: pending.chainId,
		});
		root.append(...heading("Signature requested", "byo-sign-message"));
		if (signIn.kind === "mismatch")
			for (const difference of signIn.differences)
				root.append(
					el(
						"div",
						{
							className: "notice",
							dataset: { testid: `byo-sign-in-${difference.field}-warning` },
						},
						`${signInWarning(difference, pending.chainName)} Only sign if you expected that.`,
					),
				);
		if (signIn.kind === "match")
			root.append(
				el(
					"div",
					{ className: "intent", dataset: { testid: "byo-sign-in-statement" } },
					signIn.mainText,
				),
			);
		root.append(
			el(
				"pre",
				{ className: "payload", dataset: { testid: "byo-sign-payload" } },
				body,
			),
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
		return;
	}

	if (pending.method === "eth_signTypedData_v4") {
		let shown: ReturnType<typeof describeTypedData>;
		let declaredChain: number | undefined;
		try {
			// Only what the signature covers, with BigInts and hidden characters made visible.
			shown = describeTypedData(params[1]);
			declaredChain = domainChainId(params[1]);
		} catch {
			unsupported("This typed data is malformed and cannot be shown in full.");
			return;
		}
		root.append(...heading("Typed data to sign", "byo-sign-typed"));
		if (shown.permitLike)
			root.append(
				el(
					"div",
					{ className: "notice", dataset: { testid: "byo-permit-warning" } },
					"Signing this lets the spender below move your tokens with no further confirmation. Check the spender, the amount and the deadline.",
				),
			);
		if (shown.hiddenCharacters)
			root.append(
				el(
					"div",
					{
						className: "notice",
						dataset: { testid: "byo-hidden-character-warning" },
					},
					"This data holds hidden or reordering characters, written out below as \\u escapes.",
				),
			);
		if (declaredChain !== undefined && declaredChain !== pending.chainId)
			root.append(
				el(
					"div",
					{
						className: "notice",
						dataset: { testid: "byo-chain-mismatch-warning" },
					},
					`This data is for chain ${declaredChain}, but you are on ${pending.chainName} (chain ${pending.chainId}). Only sign if you meant the other chain.`,
				),
			);
		root.append(
			el(
				"pre",
				{ className: "payload", dataset: { testid: "byo-sign-payload" } },
				shown.body,
			),
			buttons("Sign it", "byo-sign"),
		);
		return;
	}

	if (pending.method === "eth_signUserOperation") {
		const { calls, operation } = pending;
		// Without the decoded calls and the fee there is nothing true to put on the screen.
		if (!calls || !operation) {
			unsupported(
				"This user operation came without its calls or its fee, so it cannot be shown.",
			);
			return;
		}
		root.append(
			...heading("Sign a user operation", "byo-sign-userop"),
			el(
				"div",
				{ className: "notice", dataset: { testid: "byo-userop-warning" } },
				calls.length === 0
					? "The app gets this signature and can submit the operation itself."
					: `Signing lets your wallet make ${calls.length === 1 ? "the call" : `the ${calls.length} calls`} below. The app gets the signature and can submit it itself.`,
			),
			...operationFee(pending, operation),
		);
		if (calls.length === 0) {
			root.append(
				el(
					"div",
					{ className: "field", dataset: { testid: "byo-userop-no-calls" } },
					operation.payer === "account" && operation.maxCostWei > 0n
						? "This operation makes no calls. It can still cost your wallet up to the network fee above."
						: "This operation makes no calls.",
				),
				buttons("Sign it", "byo-sign"),
			);
			return;
		}
		root.append(...transactionSummary(pending, descriptions));
		// As for a transaction: nothing to approve until every call has been described.
		root.append(
			descriptions === null ? declineOnly() : buttons("Sign it", "byo-sign"),
		);
		return;
	}

	if (pending.method === "signed_eth_call") {
		const call = params[0] as
			| { to?: unknown; data?: unknown; value?: unknown }
			| null
			| undefined;
		if (
			typeof call !== "object" ||
			call === null ||
			typeof call.to !== "string" ||
			typeof call.data !== "string"
		) {
			unsupported("This read request names no contract or no data.");
			return;
		}
		const block = params[1];
		const lines = [`contract: ${call.to}`, `data:     ${call.data}`];
		if (typeof call.value === "string" || typeof call.value === "bigint")
			lines.push(`value:    ${call.value}`);
		lines.push(
			`block:    ${typeof block === "string" || typeof block === "number" ? block : "latest"}`,
		);
		root.append(
			...heading("Authorise a private read", "byo-sign-read"),
			el(
				"div",
				{ className: "idle" },
				"The app asks to read from this contract as your wallet. Your signature proves the read is yours; it moves nothing.",
			),
			el(
				"pre",
				{ className: "payload", dataset: { testid: "byo-sign-payload" } },
				lines.join("\n"),
			),
			buttons("Sign it", "byo-sign"),
		);
		return;
	}

	unsupported(`This wallet has no screen for ${pending.method}.`);
}
