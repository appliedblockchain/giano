import type {
	DescriptionField,
	PendingRequest,
	RequestCall,
	SponsorshipPreflight,
	TransactionDescription,
	UnknownReason,
	WalletRuntime,
} from "@appliedblockchain/giano-wallet-kit";
import { useEffect, useMemo, useState } from "react";
import { formatUnits } from "viem";
import { isSelfCallBlocked, SelfCallBlocked } from "./SelfCallBlocked";
import { refusalCopy } from "./sponsorship-copy";

export type NativeCurrency = { symbol: string; decimals: number };

/**
 * The calls of a transaction request. The host puts them on the request (one for
 * eth_sendTransaction, every call of a wallet_sendCalls batch). A host from before that field
 * existed sends a single transaction in `params`.
 */
function callsOf(request: PendingRequest): readonly RequestCall[] {
	if (request.calls) return request.calls;
	const [tx] = (request.params as
		| [{ to?: `0x${string}`; value?: `0x${string}`; data?: `0x${string}` }]
		| undefined) ?? [{}];
	return [{ to: tx?.to, value: tx?.value ?? "0x0", data: tx?.data ?? "0x" }];
}

/** What the screen shows for a call whose description failed: unknown, with the raw request. */
export function undescribed(
	call: RequestCall,
	error: unknown,
): TransactionDescription {
	return {
		kind: "unknown",
		reason: "decode-failed",
		selector: call.data.length >= 10 ? call.data.slice(0, 10) : null,
		contract: call.to ?? null,
		warnings: [
			{
				code: "engine",
				message: error instanceof Error ? error.message : "description failed",
			},
		],
		raw: { to: call.to ?? null, value: call.value, data: call.data },
	};
}

/** The native value the calls carry together; 0 when a value cannot be read. */
function totalValue(calls: readonly RequestCall[]): bigint {
	let total = 0n;
	for (const call of calls) {
		try {
			total += BigInt(call.value);
		} catch {
			// an unreadable value adds nothing; the call's own card shows it as received
		}
	}
	return total;
}

/** "2", "2 and 3", "1, 2 and 4": the positions of the calls a warning names. */
function positions(numbers: readonly number[]): string {
	if (numbers.length <= 1) return numbers.join("");
	return `${numbers.slice(0, -1).join(", ")} and ${numbers[numbers.length - 1]}`;
}

/**
 * The transaction consent screen, for one transaction and for a batch of calls
 * (`wallet_sendCalls`). A single transaction is a batch of one and looks as it always did; two
 * or more calls are numbered, each with its own description, under one approval.
 *
 * Two things have to settle before an approve button exists, and both are gates for the same
 * reason: a user must not be asked for a passkey until they have seen what they are approving
 * and know it can be paid for.
 *
 *   1. The descriptions — the runtime's human-readable account of every call, from the
 *      application's published mappings and the kit's built-ins. When one is `unknown`, the
 *      screen says so in so many words and shows the raw data, because raw data is the truth
 *      of last resort, not a default. In a batch the warning stands above all the calls and
 *      names the ones it is about: one unexplained call makes the whole approval a blind one.
 *   2. The sponsorship pre-flight (WK-13…WK-15), asked once for the whole request: a batch is
 *      one user operation, sponsored whole or not at all.
 *
 * A request that calls one of the user's own account functions is never approvable here.
 * Such a self-call can add or remove owners or upgrade the account, and only the management
 * view may build one. The host already refuses it before consent; this screen blocks it as a
 * second layer. A value-only transfer to the account carries no calldata and is not blocked.
 */
export function ReviewTransaction({
	request,
	runtime,
}: {
	request: PendingRequest;
	runtime: WalletRuntime;
}) {
	// Stable for one request: the host builds `calls` once, and `params` never changes.
	// biome-ignore lint/correctness/useExhaustiveDependencies: `request` is a new object on every render; its calls and params are not
	const calls = useMemo(
		() => callsOf(request),
		[request.calls, request.params],
	);
	const batch = calls.length > 1;
	const nativeCurrency: NativeCurrency = runtime.nativeCurrency ?? {
		symbol: "ETH",
		decimals: 18,
	};

	/** One description per call, in order; null until every one has settled. */
	const [descriptions, setDescriptions] = useState<
		TransactionDescription[] | null
	>(null);
	const [preflight, setPreflight] = useState<SponsorshipPreflight | null>(null);
	const [attempt, setAttempt] = useState(0);

	const blocked = isSelfCallBlocked(request);

	// biome-ignore lint/correctness/useExhaustiveDependencies: the calls never change for one request; `attempt` is what a retry increments
	useEffect(() => {
		let cancelled = false;
		setDescriptions(null);
		setPreflight(null);
		if (blocked) return;

		// The runtime never rejects here, but a screen that could hang on a promise that did would
		// leave the user with no button at all — so the fallback is spelled out anyway.
		void runtime
			.describeCalls(calls)
			.catch((error: unknown) => calls.map((call) => undescribed(call, error)))
			.then((results) => {
				if (cancelled) return;
				setDescriptions(results);
				results.forEach((result, index) => {
					if (result.kind === "unknown") {
						console.warn("[giano] transaction could not be described", {
							call: index + 1,
							of: results.length,
							reason: result.reason,
							selector: result.selector,
							to: result.contract,
						});
					} else if (result.warnings.length > 0) {
						console.info("[giano] transaction described with warnings", {
							call: index + 1,
							of: results.length,
							source: result.source,
							warnings: result.warnings,
						});
					}
				});
			});

		// One question for the whole request: the calls are encoded as they will be submitted.
		const targets = calls.map((call) => call.to);
		void runtime
			.checkSponsorship(calls)
			.then((result) => {
				if (cancelled) return;
				setPreflight(result);

				// Shown *and* logged. A transient banner is not enough: by the time a developer or a
				// support engineer is looking, the banner is long gone, and the reason is the only thing
				// that distinguishes "this app is misconfigured" from "this app is out of credit".
				if (result.state === "refused") {
					console.error("[giano] sponsorship refused", {
						reason: result.reason,
						message: result.message,
						ruleResults: result.ruleResults,
						to: batch ? targets : targets[0],
					});
				} else if (result.state === "unavailable") {
					console.error("[giano] sponsorship unavailable", {
						message: result.message,
						to: batch ? targets : targets[0],
					});
				} else if (result.state === "invalid") {
					console.error("[giano] the transaction request is malformed", {
						message: result.message,
						to: batch ? targets : targets[0],
					});
				} else if (result.state === "session-ended") {
					console.warn("[giano] the wallet session ended during review");
				} else if (result.state === "sponsored") {
					console.info(
						batch
							? "[giano] sponsorship available — the fees for these calls are covered by the application"
							: "[giano] sponsorship available — this transaction’s fees are covered by the application",
					);
				}
			})
			.catch((error: unknown) => {
				if (cancelled) return;
				const message =
					error instanceof Error ? error.message : "sponsorship check failed";
				console.error("[giano] sponsorship check failed", { message });
				setPreflight({ state: "unavailable", message });
			});

		return () => {
			cancelled = true;
		};
	}, [runtime, calls, attempt]);

	const payable =
		preflight?.state === "sponsored" || preflight?.state === "not-applicable";
	const refused =
		preflight?.state === "refused" || preflight?.state === "unavailable";
	// G5: wallet-api refused the session. Nothing here can succeed, and closing answers the
	// dApp 4100 (session ended), not 4001 (user rejected).
	const sessionEnded = preflight?.state === "session-ended";
	// A request the wallet cannot even encode is malformed: no retry, no outage copy.
	const invalid = preflight?.state === "invalid" ? preflight : null;

	if (blocked) {
		return (
			<SelfCallBlocked
				request={request}
				bannerLabel="Transaction request from"
			/>
		);
	}

	// A single transaction: its one description, placed as it always was.
	const single = batch ? null : (descriptions?.[0] ?? null);
	// A batch: the positions of the calls the wallet cannot explain.
	const unexplained = batch
		? (descriptions ?? []).flatMap((description, index) =>
				description.kind === "unknown" ? [index + 1] : [],
			)
		: [];
	const total = batch ? totalValue(calls) : 0n;

	return (
		<>
			<div className="origin-banner">
				Transaction request from
				<b>{request.dappOrigin}</b>
			</div>

			<div className="card">
				<h2>Review transaction</h2>
				{/* Which chain this lands on is material to the decision (MC-80, D10). */}
				<div className="kv">
					<span className="k">Network</span>
					<span className="v" data-testid="consent-chain">
						{request.chainName}
					</span>
				</div>

				{batch ? (
					<div className="kv">
						<span className="k">This request</span>
						<span className="v" data-testid="batch-count">
							{calls.length} calls
						</span>
					</div>
				) : null}
				{batch && total > 0n ? (
					<div className="kv">
						<span className="k">Total value</span>
						<span className="v" data-testid="batch-total-value">
							{formatUnits(total, nativeCurrency.decimals)}{" "}
							{nativeCurrency.symbol}
						</span>
					</div>
				) : null}

				{descriptions === null ? (
					<div className="status" data-testid="tx-describing">
						<span className="spinner" /> Preparing the transaction summary…
					</div>
				) : null}

				{single?.kind === "described" ? (
					<Described description={single} />
				) : null}

				{batch && descriptions !== null ? (
					<p data-testid="batch-atomic">
						The calls below run together, in this order, as one transaction:
						either every one takes effect or none does.
					</p>
				) : null}

				{payable && descriptions !== null ? (
					<p>
						{preflight?.state === "sponsored" ? (
							<span data-testid="sponsorship-covered">
								{batch
									? "This application covers the network fee for these calls. Approving signs them all with your passkey, once, and submits them."
									: "This application covers the network fee for this transaction. Approving signs it with your passkey and submits it."}
							</span>
						) : batch ? (
							"Approving signs these calls with your passkey, once, and submits them."
						) : (
							"Approving signs this transaction with your passkey and submits it."
						)}
					</p>
				) : null}
			</div>

			{single?.kind === "unknown" ? (
				<Unknown description={single} nativeCurrency={nativeCurrency} />
			) : null}

			{/* Above the calls, and so before any approve control: one call the wallet cannot explain
          makes approving the whole batch an act of trust, and the user is told which call. */}
			{unexplained.length > 0 ? (
				<div
					className="card warning-card"
					data-testid="batch-unknown"
					data-calls={unexplained.join(",")}
				>
					<h2>
						{unexplained.length === 1 ? "Call" : "Calls"}{" "}
						{positions(unexplained)} cannot be explained
					</h2>
					<p>
						{unexplained.length === 1
							? `Call ${unexplained[0]} of this request has no readable description.`
							: `Calls ${positions(unexplained)} of this request have no readable description.`}{" "}
						Approving approves every call together, including what cannot be
						explained.
					</p>
					<p>
						Only approve if you trust the application and expected exactly these
						actions. The raw request of each unexplained call is shown below.
					</p>
				</div>
			) : null}

			{batch
				? (descriptions ?? []).map((description, index) => (
						<BatchCall
							// biome-ignore lint/suspicious/noArrayIndexKey: the calls of one request are never reordered, and two calls can be identical
							key={index}
							position={index + 1}
							description={description}
							nativeCurrency={nativeCurrency}
						/>
					))
				: null}

			{preflight === null ? (
				<div className="status" data-testid="sponsorship-checking">
					<span className="spinner" />{" "}
					{batch
						? "Checking whether the fee for these calls is covered…"
						: "Checking whether this transaction’s fee is covered…"}
				</div>
			) : null}

			{refused && preflight ? (
				<SponsorshipRefusal
					preflight={preflight}
					batch={batch}
					onRetry={() => setAttempt((n) => n + 1)}
				/>
			) : null}

			{invalid ? (
				<div className="card" data-testid="request-invalid">
					<h2>This request is malformed</h2>
					<p>
						The application sent a transaction that cannot be read, so it cannot
						be signed. Trying again will not help: the application has to fix
						the request. Reject it to tell the application.
					</p>
				</div>
			) : null}

			{sessionEnded ? (
				<div className="card" data-testid="session-ended">
					<p className="note">
						Your session ended. Close this window, then connect again from{" "}
						<b>{request.dappOrigin}</b> to sign in with your passkey.
					</p>
				</div>
			) : null}

			<div className="actions">
				{sessionEnded ? (
					<button type="button" onClick={request.sessionEnded}>
						Close
					</button>
				) : (
					<button type="button" className="danger" onClick={request.reject}>
						{refused ? "Close" : "Reject"}
					</button>
				)}
				{/*
          No approve button until BOTH every description has settled and the pre-flight says this
          request can actually be paid for. Offering one earlier would mean asking for a passkey
          ceremony for something the user has not seen, or that could never succeed. One button
          for a batch: its calls are approved together or not at all.
        */}
				{payable && descriptions !== null ? (
					<button type="button" className="primary" onClick={request.approve}>
						Approve
					</button>
				) : null}
			</div>
		</>
	);
}

/** One call of a batch: its position, then its description, or why there is none and the raw data. */
function BatchCall({
	position,
	description,
	nativeCurrency,
}: {
	position: number;
	description: TransactionDescription;
	nativeCurrency: NativeCurrency;
}) {
	if (description.kind === "described") {
		return (
			<div
				className="card"
				data-testid="batch-call"
				data-position={position}
				data-kind="described"
			>
				<h2>Call {position}</h2>
				<Described description={description} />
			</div>
		);
	}
	return (
		<div
			className="card warning-card"
			data-testid="batch-call"
			data-position={position}
			data-kind="unknown"
		>
			<h2>Call {position}</h2>
			<div data-testid="tx-unknown" data-reason={description.reason}>
				<p>{unknownCopy(description.reason)}</p>
				<UnknownFacts
					description={description}
					nativeCurrency={nativeCurrency}
				/>
			</div>
		</div>
	);
}

export function Described({
	description,
}: {
	description: Extract<TransactionDescription, { kind: "described" }>;
}) {
	const generic = description.source === "generic";
	const notes = description.warnings.filter(
		(w) => w.code !== "generic-interface" && w.code !== "engine",
	);
	const addresses = description.fields.filter((field) => field.address);
	// A token amount named by a contract nobody vouched for: another contract than the one the
	// tenant's mapping describes, or any token when the call was only recognised by its shape.
	const selfNamedToken = description.fields.some(
		(field) =>
			isNamedTokenAmount(field) &&
			(generic ||
				field.address?.toLowerCase() !== description.contract.toLowerCase()),
	);

	return (
		<>
			<p
				className="intent"
				data-testid="tx-intent"
				data-source={description.source}
			>
				{description.intent}
			</p>

			{description.fields.map((field, index) => (
				<div
					className="kv"
					// biome-ignore lint/suspicious/noArrayIndexKey: a static list that is never reordered; labels can repeat, so the index keeps keys unique
					key={`${field.label}-${index}`}
					data-testid="tx-field"
					data-label={field.label}
				>
					<span className="k">{field.label}</span>
					<span className="v">
						{field.address && isNamedTokenAmount(field) ? (
							// The name is the token contract's own word for itself, so the amount never
							// stands without the address it is a balance of.
							<span data-testid="tx-token-amount">
								{field.value} · token{" "}
								<Address full={field.address} short={shorten(field.address)} />
							</span>
						) : field.address ? (
							<Address full={field.address} short={field.value} />
						) : (
							field.value
						)}
					</span>
				</div>
			))}

			{description.source !== "native" ? (
				<div className="kv">
					<span className="k">Contract</span>
					<span className="v">
						{description.metadata?.contractName
							? `${description.metadata.contractName} · `
							: ""}
						<Address
							full={description.contract}
							short={shorten(description.contract)}
						/>
					</span>
				</div>
			) : null}

			{selfNamedToken ? (
				<p className="note" data-testid="tx-token-note">
					The token name shown is the one the token contract gives itself, and
					any contract can use any name. Check the token address.
				</p>
			) : null}

			{generic ? (
				<p className="note" data-testid="tx-generic-note">
					This is shown as a standard token action because the call has the
					shape of one. The application has not confirmed what this contract is,
					so check the contract address before approving.
				</p>
			) : null}

			{notes.map((warning) => (
				<p
					className="note"
					key={warning.code}
					data-testid="tx-warning"
					data-code={warning.code}
				>
					{warningCopy(warning.code) ?? warning.message}
				</p>
			))}

			{/* Everything above is the account the user acts on; this is the evidence, on demand (spec: MAY reveal). */}
			{description.source !== "native" ? (
				<details className="technical">
					<summary>Technical details</summary>
					<div className="kv">
						<span className="k">Contract</span>
						<span className="v">{description.contract}</span>
					</div>
					<div className="kv">
						<span className="k">Function</span>
						<span className="v">{description.functionSignature}</span>
					</div>
					{addresses.map((field, index) => (
						// biome-ignore lint/suspicious/noArrayIndexKey: a static list that is never reordered; labels can repeat, so the index keeps keys unique
						<div className="kv" key={`${field.label}-${index}`}>
							<span className="k">{field.label}</span>
							<span className="v">{field.address}</span>
						</div>
					))}
					<div className="data-box">{description.raw.data}</div>
				</details>
			) : null}
		</>
	);
}

/**
 * A token amount shown with the token's own symbol. An unresolved one already reads
 * "<raw amount> (token 0x1234…abcd)" and has no name to qualify.
 */
function isNamedTokenAmount(field: DescriptionField): boolean {
	return (
		field.kind === "token-amount" &&
		field.address !== undefined &&
		!field.value.includes(shorten(field.address))
	);
}

/**
 * An address, short by default and full on demand. Shortening is what makes the intent readable;
 * the full checksummed value is what lets a careful user compare it character by character, and a
 * click is the only thing between the two — no hover, so it works on touch as well.
 */
export function Address({ full, short }: { full: string; short: string }) {
	const [expanded, setExpanded] = useState(false);
	return (
		<button
			type="button"
			className="addr"
			data-testid="tx-address"
			data-expanded={expanded}
			title={expanded ? "Show short form" : "Show full address"}
			onClick={() => setExpanded((v) => !v)}
		>
			{expanded ? full : short}
		</button>
	);
}

function Unknown({
	description,
	nativeCurrency,
}: {
	description: Extract<TransactionDescription, { kind: "unknown" }>;
	nativeCurrency: NativeCurrency;
}) {
	return (
		<div
			className="card warning-card"
			data-testid="tx-unknown"
			data-reason={description.reason}
		>
			<h2>This transaction cannot be explained</h2>
			<p>{unknownCopy(description.reason)}</p>
			<p>
				Only approve it if you trust the application and expected exactly this
				action. What follows is the raw request, shown because nothing more
				readable is available.
			</p>
			<UnknownFacts description={description} nativeCurrency={nativeCurrency} />
		</div>
	);
}

/** The raw request of a call the wallet cannot explain: its target, selector, value and data. */
export function UnknownFacts({
	description,
	nativeCurrency,
}: {
	description: Extract<TransactionDescription, { kind: "unknown" }>;
	nativeCurrency: NativeCurrency;
}) {
	let value = description.raw.value;
	try {
		value = `${formatUnits(BigInt(description.raw.value), nativeCurrency.decimals)} ${nativeCurrency.symbol}`;
	} catch {
		// shown as received
	}

	return (
		<>
			{description.contract ? (
				<div className="kv">
					<span className="k">Contract</span>
					<span className="v">{description.contract}</span>
				</div>
			) : null}
			{description.selector ? (
				<div className="kv">
					<span className="k">Function selector</span>
					<span className="v">{description.selector}</span>
				</div>
			) : null}
			<div className="kv">
				<span className="k">Value</span>
				<span className="v">{value}</span>
			</div>
			<div className="data-box" data-testid="tx-raw">
				{description.raw.data}
			</div>
		</>
	);
}

export function unknownCopy(reason: UnknownReason): string {
	switch (reason) {
		case "no-mapping":
			return "The application has not published a description for this contract and function, so what it does cannot be shown.";
		case "decode-failed":
			return "The call data does not fit any known function of this contract. It may be malformed, or built for a different contract.";
		case "contract-creation":
			return "This transaction deploys a new contract rather than calling an existing one.";
	}
}

function warningCopy(code: string): string | null {
	switch (code) {
		case "token-unresolved":
			return "The token’s symbol and decimals could not be read from the network, so the amount is shown as a raw number.";
		case "mappings-unavailable":
			return "The application’s own transaction descriptions could not be loaded; this summary uses only generic ones.";
		case "interpolation-failed":
			return "Part of the summary could not be filled in; check the fields below.";
		default:
			return null;
	}
}

export function shorten(address: string): string {
	return `${address.slice(0, 6)}…${address.slice(-4)}`;
}

function SponsorshipRefusal({
	preflight,
	batch,
	onRetry,
}: {
	preflight: SponsorshipPreflight;
	/** Whether the refusal is about a batch of calls: the copy then says "these calls". */
	batch: boolean;
	onRetry: () => void;
}) {
	const copy =
		preflight.state === "refused"
			? refusalCopy(preflight.reason, preflight.ruleResults, batch)
			: refusalCopy("temporarily-unavailable", [], batch);
	const reason =
		preflight.state === "refused"
			? preflight.reason
			: "temporarily-unavailable";

	return (
		<div
			className="card"
			data-testid="sponsorship-refusal"
			data-reason={reason}
		>
			<h2>{copy.title}</h2>
			<p>{copy.body}</p>
			{/*
        Always present, never conditional: the user cannot resolve any of these themselves, so a
        refusal that does not say who can leaves them retrying something that will never work.
      */}
			<p data-testid="sponsorship-refusal-action">{copy.action}</p>
			{copy.retryable ? (
				<button
					type="button"
					className="primary"
					onClick={onRetry}
					data-testid="sponsorship-retry"
				>
					Try again
				</button>
			) : null}
		</div>
	);
}
