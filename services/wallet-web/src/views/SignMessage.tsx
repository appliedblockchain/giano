import {
	describePersonalMessage,
	describeSignInMessage,
	describeTypedData,
	type PendingRequest,
	type RequestCall,
	type RequestOperation,
	type SignInMessageDifference,
	type SignInMessageDisplay,
	type TransactionDescription,
} from "@appliedblockchain/giano-wallet-kit";
import { useEffect, useState } from "react";
import { formatUnits } from "viem";
import {
	Address,
	Described,
	type NativeCurrency,
	shorten,
	UnknownFacts,
	undescribed,
	unknownCopy,
} from "./ReviewTransaction";
import { isSelfCallBlocked, SelfCallBlocked } from "./SelfCallBlocked";

function toChainId(value: unknown): number | undefined {
	if (typeof value === "number") return value;
	if (typeof value === "bigint") return Number(value);
	if (typeof value === "string" && /^(0x[0-9a-fA-F]+|[0-9]+)$/.test(value))
		return Number(value);
	return undefined;
}

function renderPayload(request: PendingRequest): {
	title: string;
	body: string;
	domainChainId?: number;
	rawHexWarning?: boolean;
	hiddenCharacterWarning?: boolean;
	permitWarning?: boolean;
	unrenderable?: boolean;
	signIn?: SignInMessageDisplay;
} {
	const params = (request.params as unknown[]) ?? [];
	if (
		request.method === "eth_signUserOperation" ||
		request.method === "signed_eth_call"
	) {
		return {
			title:
				request.method === "eth_signUserOperation"
					? "Sign user operation"
					: "Authorise contract read",
			body: JSON.stringify(
				params[0],
				(_, value) => (typeof value === "bigint" ? value.toString() : value),
				2,
			),
		};
	}
	if (request.method === "eth_signTypedData_v4") {
		const [, typedData] = params as [string, string];
		try {
			const parsed =
				typeof typedData === "string" ? JSON.parse(typedData) : typedData;
			const domainChainId = toChainId(parsed?.domain?.chainId);
			// Only what the signature covers is shown; keys outside `types` are dropped.
			const { body, hiddenCharacters, permitLike } = describeTypedData(parsed);
			return {
				title: "Sign typed data",
				body,
				domainChainId,
				hiddenCharacterWarning: hiddenCharacters,
				permitWarning: permitLike,
			};
		} catch {
			return {
				title: "Sign typed data",
				body: "This typed data is malformed and cannot be shown.",
				unrenderable: true,
			};
		}
	}
	// personal_sign: [message, address]; eth_sign: [address, message]
	const raw = request.method === "personal_sign" ? params[0] : params[1];
	// Only a string is a message: anything else has no bytes the user could be shown.
	if (typeof raw !== "string")
		return {
			title: "Sign message",
			body: "This message is malformed and cannot be shown.",
			unrenderable: true,
		};
	const { body, rawHex } = describePersonalMessage(raw);
	return {
		title: "Sign message",
		body,
		rawHexWarning: rawHex,
		signIn: describeSignInMessage({
			message: body,
			origin: request.dappOrigin,
			address: request.runtime.provider.getSmartAccount()?.address,
			chainId: request.chainId,
		}),
	};
}

/** The warning for one way in which a sign-in message does not match the request. */
function signInWarning(
	{ field, message, request: actual }: SignInMessageDifference,
	chainName: string,
): string {
	switch (field) {
		case "domain":
			return `This message signs you in to ${message}, but the request comes from ${actual}. Another site may be trying to sign in as you. Only sign if you trust this application to do that.`;
		case "address":
			return `This message is for the account ${message}, but you are connected with ${actual}. Only sign if you expected that.`;
		case "chain":
			return `This message is for chain ${message}, but this session is connected to ${chainName} (chain ${actual}). Only sign if you meant to sign for that other chain.`;
	}
}

/**
 * What signing the user operation can cost, and who pays. Whoever submits a signed operation is
 * paid its fee, and the application gets the signature: a fee the account pays is money the user
 * may be giving away, so it is shown as prominently as the calls. The host has already refused a
 * fee far above the network's; the amount is still the user's to judge.
 */
function OperationFee({
	operation,
	currency,
}: {
	operation: RequestOperation;
	currency: NativeCurrency;
}) {
	const amount = `${formatUnits(operation.maxCostWei, currency.decimals)} ${currency.symbol}`;
	return (
		<>
			{operation.payer === "account" ? (
				<div
					className={operation.maxCostWei > 0n ? "error" : "note"}
					data-testid="userop-fee"
					data-payer="account"
				>
					Maximum network fee: <b data-testid="userop-fee-amount">{amount}</b>,
					paid from your account.
					{operation.maxCostWei > 0n
						? " Whoever submits this operation receives the fee. Only sign if you expected to pay up to this amount."
						: null}
				</div>
			) : (
				<div className="kv" data-testid="userop-fee" data-payer="paymaster">
					<span className="k">Network fee</span>
					<span className="v">
						Up to <span data-testid="userop-fee-amount">{amount}</span>, paid by{" "}
						{operation.paymaster ? (
							<Address
								full={operation.paymaster}
								short={shorten(operation.paymaster)}
							/>
						) : (
							"a paymaster"
						)}
						, not from your account
					</span>
				</div>
			)}
			{operation.factory ? (
				<div className="kv" data-testid="userop-factory">
					<span className="k">Creates your account with</span>
					<span className="v">
						<Address
							full={operation.factory}
							short={shorten(operation.factory)}
						/>
					</span>
				</div>
			) : null}
		</>
	);
}

/**
 * The calls a user operation makes, as the host decoded them from its callData, each described
 * as the transaction screen describes it (an unlimited approve reads as one), with the raw
 * request when the wallet cannot explain a call. The signature goes back to the application,
 * which can submit it, so the user sees what the wallet would do before the passkey prompt,
 * not only the raw operation. `descriptions` is null until every call has been described.
 */
function UserOperationCalls({
	request,
	calls,
	descriptions,
}: {
	request: PendingRequest;
	calls: readonly RequestCall[];
	descriptions: readonly TransactionDescription[] | null;
}) {
	const currency: NativeCurrency = request.runtime.nativeCurrency ?? {
		symbol: "ETH",
		decimals: 18,
	};
	return (
		<div data-testid="userop-calls">
			<div className="error" data-testid="userop-warning">
				Signing this user operation authorises your account to make{" "}
				{calls.length === 1 ? "the call" : `the ${calls.length} calls`} below.
				The application receives the signature and can submit it. Only sign if
				you expected exactly these calls.
			</div>
			{request.operation ? (
				<OperationFee operation={request.operation} currency={currency} />
			) : null}
			{calls.length === 0 ? (
				<p data-testid="userop-no-calls">
					This user operation makes no calls.
					{request.operation?.payer === "account" &&
					request.operation.maxCostWei > 0n
						? " It can still cost your account up to the maximum network fee above."
						: null}
				</p>
			) : null}
			{calls.length > 0 && descriptions === null ? (
				<div className="status" data-testid="tx-describing">
					<span className="spinner" /> Preparing the summary of these calls…
				</div>
			) : null}
			{(descriptions ?? []).map((description, index) => (
				<div
					// biome-ignore lint/suspicious/noArrayIndexKey: the calls of one operation are never reordered, and two calls can be identical
					key={index}
					data-testid="userop-call"
					data-kind={description.kind}
				>
					<h3>Call {index + 1}</h3>
					{description.kind === "described" ? (
						<Described description={description} />
					) : (
						<div data-testid="tx-unknown" data-reason={description.reason}>
							<p>{unknownCopy(description.reason)}</p>
							<UnknownFacts
								description={description}
								nativeCurrency={currency}
							/>
						</div>
					)}
				</div>
			))}
		</div>
	);
}

/**
 * The descriptions of a user operation's calls, from the runtime's describer, as the transaction
 * screen gets them. Null while they are pending, and for any other request.
 */
function useCallDescriptions(
	request: PendingRequest,
): TransactionDescription[] | null {
	// a blocked self-call is never shown, so there is nothing to describe
	const calls =
		request.method === "eth_signUserOperation" && !isSelfCallBlocked(request)
			? request.calls
			: undefined;
	const [descriptions, setDescriptions] = useState<
		TransactionDescription[] | null
	>(null);
	useEffect(() => {
		let cancelled = false;
		setDescriptions(null);
		if (!calls || calls.length === 0) return;
		// The runtime never rejects here, but the screen must not wait forever if it did.
		void request.runtime
			.describeCalls(calls)
			.catch((error: unknown) => calls.map((call) => undescribed(call, error)))
			.then((results) => {
				if (cancelled) return;
				setDescriptions(results);
				results.forEach((result, index) => {
					if (result.kind === "unknown")
						console.warn("[giano] user operation call could not be described", {
							call: index + 1,
							of: results.length,
							reason: result.reason,
							selector: result.selector,
							to: result.contract,
						});
				});
			});
		return () => {
			cancelled = true;
		};
	}, [request.runtime, calls]);
	return descriptions;
}

export function SignMessage({ request }: { request: PendingRequest }) {
	const descriptions = useCallDescriptions(request);
	// A user operation that makes the account call itself is never signable here. The host
	// refuses it before consent; this blocks it as a second layer.
	if (isSelfCallBlocked(request)) {
		return (
			<SelfCallBlocked request={request} bannerLabel="Signature request from" />
		);
	}
	const {
		title,
		body,
		domainChainId,
		rawHexWarning,
		hiddenCharacterWarning,
		permitWarning,
		unrenderable,
		signIn,
	} = renderPayload(request);
	// MC-82: where the typed-data domain carries its own chain and it differs from the
	// session's, the mismatch is SHOWN rather than silently accepted. A warning, not a
	// refusal: signing a message scoped to another chain is a legitimate thing to do
	// deliberately and an alarming thing to do unknowingly.
	const chainMismatch =
		domainChainId !== undefined && domainChainId !== request.chainId;
	// As on the transaction screen, no passkey prompt before the user has seen what the
	// user operation's calls do.
	const describing =
		request.method === "eth_signUserOperation" &&
		(request.calls?.length ?? 0) > 0 &&
		descriptions === null;
	return (
		<>
			<div className="origin-banner">
				Signature request from
				<b>{request.dappOrigin}</b>
			</div>
			<div className="card">
				<h2>{title}</h2>
				<div className="kv">
					<span className="k">Network</span>
					<span className="v" data-testid="consent-chain">
						{request.chainName}
					</span>
				</div>
				{permitWarning ? (
					<div className="error" data-testid="permit-warning">
						This signature lets the spender below move your tokens without a
						further transaction. Check the spender, amount and deadline.
					</div>
				) : null}
				{hiddenCharacterWarning ? (
					<div className="error" data-testid="hidden-character-warning">
						This data contains hidden or reordering characters, shown as \u
						escapes. Only sign if you know why they are there.
					</div>
				) : null}
				{request.method === "eth_signUserOperation" && request.calls ? (
					<UserOperationCalls
						request={request}
						calls={request.calls}
						descriptions={descriptions}
					/>
				) : null}
				{signIn?.kind === "mismatch"
					? signIn.differences.map((difference) => (
							<div
								className="error"
								key={difference.field}
								data-testid={`sign-in-${difference.field}-warning`}
							>
								{signInWarning(difference, request.chainName)}
							</div>
						))
					: null}
				{signIn?.kind === "match" ? (
					<>
						<p className="intent" data-testid="sign-in-statement">
							{signIn.mainText}
						</p>
						<details className="technical">
							<summary>Show details</summary>
							<div className="data-box" data-testid="sign-payload">
								{body}
							</div>
						</details>
					</>
				) : (
					<div className="data-box" data-testid="sign-payload">
						{body}
					</div>
				)}
				{rawHexWarning ? (
					<div className="error" data-testid="raw-hex-warning">
						This message cannot be shown safely as text, so it is shown as hex.
						You are signing exactly these bytes. Only sign if you know what they
						mean.
					</div>
				) : null}
				{unrenderable ? (
					<div className="error" data-testid="unrenderable-warning">
						This request cannot be shown in full, so it cannot be signed.
					</div>
				) : null}
				{chainMismatch ? (
					<div className="error" data-testid="chain-mismatch-warning">
						This message declares chain {domainChainId}, but this session is
						connected to {request.chainName} (chain {request.chainId}). Only
						sign if you meant to sign for that other chain.
					</div>
				) : null}
				{request.method === "eth_signUserOperation" ? null : (
					<p>
						Only sign if you trust this application. Signatures are replay-safe:
						they bind to your account and chain.
					</p>
				)}
			</div>
			<div className="actions">
				<button type="button" className="danger" onClick={request.reject}>
					Reject
				</button>
				<button
					type="button"
					className="primary"
					onClick={request.approve}
					disabled={unrenderable || describing}
				>
					Sign
				</button>
			</div>
		</>
	);
}
