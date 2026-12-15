import {
	describePersonalMessage,
	describeTypedData,
	type PendingRequest,
	type RequestCall,
} from "@appliedblockchain/giano-wallet-kit";
import { formatUnits } from "viem";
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
	if (typeof raw !== "string")
		return { title: "Sign message", body: String(raw) };
	const { body, rawHex } = describePersonalMessage(raw);
	return { title: "Sign message", body, rawHexWarning: rawHex };
}

/**
 * The calls a user operation makes, as the host decoded them from its callData. The signature goes
 * back to the application, which can submit it, so the user sees where the wallet's assets would
 * go before the passkey prompt, not only the raw operation.
 */
function UserOperationCalls({
	request,
	calls,
}: {
	request: PendingRequest;
	calls: readonly RequestCall[];
}) {
	const currency = request.runtime.nativeCurrency ?? {
		symbol: "ETH",
		decimals: 18,
	};
	return (
		<div data-testid="userop-calls">
			<div className="error" data-testid="userop-warning">
				Signing this user operation authorises your wallet to make{" "}
				{calls.length === 1 ? "the call" : `the ${calls.length} calls`} below.
				The application receives the signature and can submit it. Only sign if
				you expected exactly these calls.
			</div>
			{calls.length === 0 ? <p>This user operation makes no calls.</p> : null}
			{calls.map((call, index) => (
				<div
					// biome-ignore lint/suspicious/noArrayIndexKey: the calls of one operation are never reordered, and two calls can be identical
					key={index}
					data-testid="userop-call"
				>
					<div className="kv">
						<span className="k">Call {index + 1} to</span>
						<span className="v">{call.to}</span>
					</div>
					<div className="kv">
						<span className="k">Value</span>
						<span className="v">
							{formatUnits(BigInt(call.value), currency.decimals)}{" "}
							{currency.symbol}
						</span>
					</div>
					<div className="data-box">{call.data}</div>
				</div>
			))}
		</div>
	);
}

export function SignMessage({ request }: { request: PendingRequest }) {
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
	} = renderPayload(request);
	// MC-82: where the typed-data domain carries its own chain and it differs from the
	// session's, the mismatch is SHOWN rather than silently accepted. A warning, not a
	// refusal: signing a message scoped to another chain is a legitimate thing to do
	// deliberately and an alarming thing to do unknowingly.
	const chainMismatch =
		domainChainId !== undefined && domainChainId !== request.chainId;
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
					<UserOperationCalls request={request} calls={request.calls} />
				) : null}
				<div className="data-box" data-testid="sign-payload">
					{body}
				</div>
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
						they bind to your wallet and chain.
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
					disabled={unrenderable}
				>
					Sign
				</button>
			</div>
		</>
	);
}
