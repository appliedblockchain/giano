import {
	type ConnectPrompt,
	createGianoWalletProvider,
	TransportRpcError,
	UnsupportedChainError,
} from "@appliedblockchain/giano-connector";
import {
	type Address,
	createWalletClient,
	custom,
	defineChain,
	type Hex,
	http,
} from "viem";
import { sendCalls, waitForCallsStatus } from "viem/actions";

const chain = defineChain({
	id: Number(process.env.CHAIN_ID),
	name: "e2e",
	nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
	rpcUrls: { default: { http: [process.env.RPC_URL as string] } },
});

const chainB = defineChain({
	id: Number(process.env.CHAIN_B_ID),
	name: "e2e-b",
	nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
	rpcUrls: { default: { http: [process.env.RPC_B_URL as string] } },
});

const provider = createGianoWalletProvider({
	walletUrl: process.env.WALLET_URL as string,
	chain,
	transport: http(process.env.RPC_URL as string),
	// A test sets it on the page: who the user is, for the name of a new passkey.
	passkeyUserName: () => window.giano.passkeyUserName,
	// Also set by a test: the account the dApp expects, and what the wallet starts with.
	loginHint: () => window.giano.loginHint,
	prompt: () => window.giano.prompt,
});

// TWO providers over the SAME wallet URL, one per chain — the real mechanism (MC-10, MC-122):
// providerB negotiates chain B in its own handshake and holds its own session cache.
const providerB = createGianoWalletProvider({
	walletUrl: process.env.WALLET_URL as string,
	chain: chainB,
	transport: http(process.env.RPC_B_URL as string),
});

function byId(id: string): HTMLElement {
	const element = document.getElementById(id);
	if (!element) throw new Error(`#${id} is missing from the page`);
	return element;
}

const out = byId("out");
const log = (label: string, value: unknown) => {
	out.textContent += `${label}: ${typeof value === "string" ? value : JSON.stringify(value)}\n`;
};

declare global {
	interface Window {
		giano: {
			provider: typeof provider;
			providerB: typeof providerB;
			log: typeof log;
			passkeyUserName?: string;
			loginHint?: string;
			prompt?: ConnectPrompt;
		};
	}
}
window.giano = { provider, providerB, log };

provider.on("accountsChanged", (accounts) =>
	log("event:accountsChanged", accounts),
);
provider.on("disconnect", () => log("event:disconnect", ""));

byId("connect").addEventListener("click", async () => {
	try {
		const accounts = await provider.request<string[]>({
			method: "eth_requestAccounts",
		});
		log("accounts", accounts);
	} catch (error) {
		log(
			"connect:error",
			error instanceof TransportRpcError
				? `rpc:${error.code} ${error.message}`
				: (error as Error).message,
		);
	}
});

/**
 * Sends 0 ETH to self through the given provider and reports, in the output surface, the
 * chain the transaction went to and the account used — so a test asserts both DIRECTLY
 * rather than inferring them (MC-123).
 */
async function sendToSelf(via: typeof provider, chainId: number) {
	const [account] = await via.request<string[]>({ method: "eth_accounts" });
	const hash = await via.request<string>({
		method: "eth_sendTransaction",
		params: [{ to: account, value: "0x0" }],
	});
	log("userOpHash", hash);
	const receipt = await via.request<{ success: boolean }>({
		method: "giano_waitForUserOperationReceipt",
		params: [hash],
	});
	log("receipt:success", receipt.success);
	log("result", {
		action: "send",
		chainId,
		account,
		userOpHash: hash,
		receiptSuccess: receipt.success,
	});
}

byId("send").addEventListener("click", async () => {
	try {
		await sendToSelf(provider, chain.id);
	} catch (error) {
		log(
			"send:error",
			error instanceof TransportRpcError
				? `rpc:${error.code}`
				: (error as Error).message,
		);
	}
});

byId("connect-chain-b").addEventListener("click", async () => {
	try {
		const accounts = await providerB.request<string[]>({
			method: "eth_requestAccounts",
		});
		log("accountsB", accounts);
	} catch (error) {
		log(
			"connectB:error",
			error instanceof TransportRpcError
				? `rpc:${error.code} ${error.message}`
				: (error as Error).message,
		);
	}
});

byId("send-chain-b").addEventListener("click", async () => {
	try {
		await sendToSelf(providerB, chainB.id);
	} catch (error) {
		log(
			"sendB:error",
			error instanceof TransportRpcError
				? `rpc:${error.code}`
				: (error as Error).message,
		);
	}
});

/** A chain the wallet origin does not serve: the connection itself must be refused (MC-109). */
byId("connect-unserved").addEventListener("click", async () => {
	const unserved = defineChain({
		id: 99_999,
		name: "unserved",
		nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
		rpcUrls: { default: { http: [process.env.RPC_URL as string] } },
	});
	const doomed = createGianoWalletProvider({
		walletUrl: process.env.WALLET_URL as string,
		chain: unserved,
		transport: http(process.env.RPC_URL as string),
	});
	try {
		await doomed.request({ method: "eth_requestAccounts" });
		log("unserved:error", "connection unexpectedly SUCCEEDED");
	} catch (error) {
		if (error instanceof UnsupportedChainError) {
			log("unserved:refused", {
				code: error.code,
				requestedChainId: error.requestedChainId,
				supportedChainIds: error.supportedChainIds,
			});
		} else {
			log("unserved:error", (error as Error).message);
		}
	}
});

/**
 * A transfer of the demo ERC-20 — an ordinary allow-listed contract call, which is what the
 * sponsored path looks like for a real application. `#send` is a self-call, which the sponsorship
 * rules classify as wallet management, so it cannot stand in for this.
 */
byId("send-erc20").addEventListener("click", async () => {
	try {
		const [account] = await provider.request<string[]>({
			method: "eth_accounts",
		});
		// transfer(address,uint256) — to self, 0 tokens: the call has to be valid, not meaningful.
		const data = `0xa9059cbb${account.slice(2).padStart(64, "0")}${"0".repeat(64)}`;
		const hash = await provider.request<string>({
			method: "eth_sendTransaction",
			params: [
				{ to: process.env.TEST_ERC20_ADDRESS as string, value: "0x0", data },
			],
		});
		log("userOpHash", hash);
		const receipt = await provider.request<{ success: boolean }>({
			method: "giano_waitForUserOperationReceipt",
			params: [hash],
		});
		log("receipt:success", receipt.success);
	} catch (error) {
		log(
			"send:error",
			error instanceof TransportRpcError
				? `rpc:${error.code}`
				: (error as Error).message,
		);
	}
});

/** A call to a contract no tenant allow-lists — the sponsorship refusal path. */
byId("send-unlisted").addEventListener("click", async () => {
	try {
		const hash = await provider.request<string>({
			method: "eth_sendTransaction",
			params: [
				{
					to: "0x000000000000000000000000000000000000dEaD",
					value: "0x0",
					data: "0xa9059cbb",
				},
			],
		});
		log("userOpHash", hash);
	} catch (error) {
		log(
			"send:error",
			error instanceof TransportRpcError
				? `rpc:${error.code}`
				: (error as Error).message,
		);
	}
});

// ── EIP-5792 batches (wallet_sendCalls) ──────────────────────────────────────

/** A contract no tenant allow-lists, and that no mapping describes. */
const UNLISTED_CONTRACT = "0x000000000000000000000000000000000000dEaD";
const DEMO_TOKEN = process.env.TEST_ERC20_ADDRESS as Address;

const word = (value: string) => value.replace(/^0x/, "").padStart(64, "0");
/** `approve(address,uint256)` and `transfer(address,uint256)`, both for 0 tokens. */
const approveData = (spender: string): Hex =>
	`0x095ea7b3${word(spender)}${word("0")}`;
const transferData = (to: string): Hex => `0xa9059cbb${word(to)}${word("0")}`;

type BatchCall = { to: string; value?: Hex; data?: Hex };
type CallsStatus = {
	id: string;
	status: number;
	atomic: boolean;
	receipts: { status: string; transactionHash: string; logs: unknown[] }[];
};

/**
 * Writes an outcome to the page and to the console. The page is what a test reads. The console
 * is what is left when someone looks at a failure afterwards.
 */
function report(label: string, value: unknown, failed = false) {
	log(label, value);
	(failed ? console.error : console.info)(`[giano-e2e-dapp] ${label}`, value);
}

function reportBatchError(label: string, error: unknown) {
	report(
		`${label}:error`,
		error instanceof TransportRpcError
			? `rpc:${error.code} ${error.message}`
			: (error as Error).message,
		true,
	);
}

/** The status of a batch, asked once a second until it is final. It never asks the chain. */
async function waitForBatch(
	id: string,
	timeoutMs = 60_000,
): Promise<CallsStatus> {
	const deadline = Date.now() + timeoutMs;
	for (;;) {
		const status = await provider.request<CallsStatus>({
			method: "wallet_getCallsStatus",
			params: [id],
		});
		if (status.status !== 100) return status;
		if (Date.now() > deadline)
			throw new Error(`batch ${id} still has no receipt after ${timeoutMs} ms`);
		await new Promise((resolve) => setTimeout(resolve, 1_000));
	}
}

/**
 * Sends the calls as one `wallet_sendCalls` batch, then shows its status from
 * `wallet_getCallsStatus`: the id, the status code, and the one receipt of the user operation.
 */
async function sendBatch(
	label: string,
	calls: (account: string) => BatchCall[],
) {
	try {
		const [account] = await provider.request<string[]>({
			method: "eth_accounts",
		});
		const { id } = await provider.request<{ id: string }>({
			method: "wallet_sendCalls",
			params: [
				{
					version: "2.0.0",
					chainId: `0x${chain.id.toString(16)}`,
					from: account,
					atomicRequired: true,
					calls: calls(account),
				},
			],
		});
		report(`${label}:id`, id);
		const status = await waitForBatch(id);
		report(`${label}:status`, status.status, status.status !== 200);
		report(`${label}:result`, {
			id,
			status: status.status,
			atomic: status.atomic,
			receipts: status.receipts.length,
			receiptStatus: status.receipts[0]?.status ?? null,
			transactionHash: status.receipts[0]?.transactionHash ?? null,
			logs: status.receipts[0]?.logs.length ?? 0,
		});
	} catch (error) {
		reportBatchError(label, error);
	}
}

/**
 * Two calls every tenant sponsors and describes: let a spender spend 0 demo tokens, then send 0
 * demo tokens to self. The calls have to be valid, not meaningful.
 */
byId("send-batch").addEventListener("click", () =>
	sendBatch("batch", (account) => [
		{ to: DEMO_TOKEN, value: "0x0", data: approveData(UNLISTED_CONTRACT) },
		{ to: DEMO_TOKEN, value: "0x0", data: transferData(account) },
	]),
);

/** A batch of one call: the wallet must show it as it shows a single transaction. */
byId("send-batch-single").addEventListener("click", () =>
	sendBatch("batch-single", (account) => [
		{ to: DEMO_TOKEN, value: "0x0", data: transferData(account) },
	]),
);

/**
 * The second call targets a contract no rule allows, with calldata nothing can describe. The
 * batch is one user operation, so the whole batch is refused sponsorship.
 */
byId("send-batch-unlisted").addEventListener("click", () =>
	sendBatch("batch-unlisted", (account) => [
		{ to: DEMO_TOKEN, value: "0x0", data: transferData(account) },
		{ to: UNLISTED_CONTRACT, value: "0x0", data: "0xa9059cbb" },
	]),
);

/**
 * The second call targets the wallet itself with calldata. Such a call can change the wallet's
 * owners, so the wallet refuses the batch (4100) before it shows any consent screen.
 */
byId("send-batch-self-call").addEventListener("click", () =>
	sendBatch("batch-self-call", (account) => [
		{ to: DEMO_TOKEN, value: "0x0", data: transferData(account) },
		// removeOwnerAtIndex(uint256,bytes)'s selector: what a hostile application would hide here.
		{ to: account, value: "0x0", data: "0x89625b57" },
	]),
);

/**
 * The same two-call batch through viem's own EIP-5792 actions, unchanged: `sendCalls` and
 * `waitForCallsStatus` over the provider, as an application that uses viem or wagmi would.
 */
byId("send-batch-viem").addEventListener("click", async () => {
	try {
		const [account] = await provider.request<Address[]>({
			method: "eth_accounts",
		});
		const client = createWalletClient({
			account,
			chain,
			transport: custom(provider),
		});
		const { id } = await sendCalls(client, {
			calls: [
				{ to: DEMO_TOKEN, data: approveData(UNLISTED_CONTRACT) },
				{ to: DEMO_TOKEN, data: transferData(account) },
			],
		});
		report("viem:id", id);
		const result = await waitForCallsStatus(client, {
			id,
			pollingInterval: 1_000,
			timeout: 60_000,
		});
		report("viem:status", result.status, result.status !== "success");
		report("viem:result", {
			id,
			status: result.status,
			statusCode: result.statusCode,
			atomic: result.atomic,
			receipts: result.receipts?.length ?? 0,
			receiptStatus: result.receipts?.[0]?.status ?? null,
		});
	} catch (error) {
		reportBatchError("viem", error);
	}
});

byId("sign").addEventListener("click", async () => {
	try {
		const [account] = await provider.request<string[]>({
			method: "eth_accounts",
		});
		const signature = await provider.request<string>({
			method: "personal_sign",
			params: [
				`0x${Array.from(new TextEncoder().encode("giano e2e"), (b) => b.toString(16).padStart(2, "0")).join("")}`,
				account,
			],
		});
		log("signature", `len=${signature.length} ${signature.slice(0, 20)}…`);
	} catch (error) {
		log(
			"sign:error",
			error instanceof TransportRpcError
				? `rpc:${error.code}`
				: (error as Error).message,
		);
	}
});

byId("sign-typed").addEventListener("click", async () => {
	try {
		const [account] = await provider.request<string[]>({
			method: "eth_accounts",
		});
		const typedData = JSON.stringify({
			domain: { name: "E2E", version: "1", chainId: chain.id },
			types: { Greeting: [{ name: "text", type: "string" }] },
			primaryType: "Greeting",
			message: { text: "hello giano" },
		});
		const signature = await provider.request<string>({
			method: "eth_signTypedData_v4",
			params: [account, typedData],
		});
		log("typedSignature", `len=${signature.length} ${signature.slice(0, 20)}…`);
	} catch (error) {
		log(
			"signTyped:error",
			error instanceof TransportRpcError
				? `rpc:${error.code}`
				: (error as Error).message,
		);
	}
});

/**
 * The management interface (WM-63): opened through the SDK function of WM-54 and nothing
 * else — the dApp implements no credential handling, no ceremony, no owner-set
 * construction (WM-65). The outcome written here is only that the view closed: the wallet
 * returns no owner data to the application (WM-40).
 */
byId("manage").addEventListener("click", async () => {
	try {
		const result = (await provider.openWalletManagement()) as unknown;
		log(
			"manage:closed",
			result == null
				? "(no data returned)"
				: `UNEXPECTED DATA RETURNED: ${JSON.stringify(result)}`,
		);
	} catch (error) {
		log(
			"manage:error",
			error instanceof TransportRpcError
				? `rpc:${error.code} ${error.message}`
				: (error as Error).message,
		);
	}
});

/** The label the tests invite with; a real app would name its own member. */
const INVITE_LABEL = "Maria (maria@example.com)";

byId("invite-member").addEventListener("click", async () => {
	try {
		const invite = await provider.inviteMember({ label: INVITE_LABEL });
		log("invite", invite);
	} catch (error) {
		log(
			"invite:error",
			error instanceof TransportRpcError
				? `rpc:${error.code}:${(error.data as { reason?: string } | undefined)?.reason ?? ""}`
				: (error as Error).message,
		);
	}
});

/** Like Manage, the outcome written here is only that the view closed (WM-40). */
byId("review-members").addEventListener("click", async () => {
	try {
		const result = (await provider.reviewPendingMembers()) as unknown;
		log(
			"review:closed",
			result == null
				? "(no data returned)"
				: `UNEXPECTED DATA RETURNED: ${JSON.stringify(result)}`,
		);
	} catch (error) {
		log(
			"review:error",
			error instanceof TransportRpcError
				? `rpc:${error.code} ${error.message}`
				: (error as Error).message,
		);
	}
});

byId("disconnect").addEventListener("click", () => {
	provider.disconnect();
	log("disconnected", "");
});

byId("sign-out").addEventListener("click", async () => {
	log("signed-out", await provider.signOut());
});

byId("sign-out-and-leave").addEventListener("click", () => {
	void provider.signOut();
	window.location.href = "/?signed-out";
});
