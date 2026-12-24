import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import {
	gianoPaymasterAbi,
	gianoTimelockAbi,
	iEntryPointAbi,
} from "@appliedblockchain/giano-contracts";
import {
	type Abi,
	type Address,
	decodeFunctionData,
	encodeFunctionResult,
	getAddress,
	type Hex,
	keccak256,
	pad,
	toHex,
	zeroAddress,
} from "viem";
import { PAYMASTER_ROLES } from "../../src/roles";
import { toTenantId } from "../../src/tenant-id";
import { TIMELOCK_ROLES } from "../../src/timelock";

/**
 * A JSON-RPC endpoint that answers as a chain with one paymaster, its EntryPoint and its timelock
 * would, from fixed state. The operator CLI is run against it as a child process, so what a command
 * prints, the requests it makes and the code it exits with are those of the real binary.
 */

export const PAYMASTER: Address = "0x00000000000000000000000000000000000000b2";
export const ENTRY_POINT: Address = getAddress(
	"0x00000000000000000000000000000000000000e1",
);
export const TIMELOCK: Address = "0x00000000000000000000000000000000000000A1";
export const IMPLEMENTATION: Address = getAddress(
	"0x00000000000000000000000000000000000000d4",
);
/** Anvil's first account: the key the CLI falls back to on chain 31337. */
export const ANVIL_ACCOUNT: Address =
	"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
export const WITHDRAW_ADDRESS: Address =
	"0x00000000000000000000000000000000000000C3";
export const SIGNER: Address = getAddress(
	"0x00000000000000000000000000000000000000f5",
);

export const ACME = "11111111-2222-3333-4444-555555555555";
export const GLOBEX = "99999999-2222-3333-4444-555555555555";

/** A head far in the future, so a proposal's ETA comes from the chain and not from this machine. */
export const HEAD_TIMESTAMP = 4_102_444_800n;
const HEAD = 1_000n;

const TENANTS = [
	{
		id: toTenantId(ACME),
		record: {
			registered: true,
			enabled: true,
			hasFeeOverride: true,
			withdrawAddress: WITHDRAW_ADDRESS,
			balance: 2_000_000_000_000_000_000n,
			deficit: 0n,
			feeWeiOverride: 300_000_000_000_000n,
		},
	},
	{
		id: toTenantId(GLOBEX),
		record: {
			registered: true,
			enabled: false,
			hasFeeOverride: false,
			withdrawAddress: WITHDRAW_ADDRESS,
			balance: 0n,
			deficit: 1_000_000_000_000_000n,
			feeWeiOverride: 0n,
		},
	},
];
const DEFAULT_FEE = 100_000_000_000_000n;
const UNREGISTERED = {
	registered: false,
	enabled: false,
	hasFeeOverride: false,
	withdrawAddress: zeroAddress,
	balance: 0n,
	deficit: 0n,
	feeWeiOverride: 0n,
};

type Call = { functionName: string; args: readonly unknown[] };

export type ChainOptions = {
	chainId?: number;
	/** Whether the timelock holds the timelocked paymaster roles. Default true. */
	handedOff?: boolean;
	/** The account that holds every paymaster role the timelock does not. */
	operator?: Address;
};

const same = (a: unknown, b: Address) =>
	typeof a === "string" && a.toLowerCase() === b.toLowerCase();

function paymasterCall(
	{ functionName, args }: Call,
	options: Required<ChainOptions>,
): unknown {
	const tenant = (id: unknown) =>
		TENANTS.find((each) => each.id === String(id).toLowerCase());
	const timelocked: Hex[] = [
		PAYMASTER_ROLES.UPGRADER_ROLE,
		PAYMASTER_ROLES.ROLE_ADMIN,
		PAYMASTER_ROLES.FEE_ADMIN_ROLE,
		PAYMASTER_ROLES.WITHDRAW_ADDRESS_ADMIN_ROLE,
	];
	const holders = (role: unknown): Address[] => {
		if (role === `0x${"00".repeat(32)}`) return [];
		return options.handedOff && timelocked.includes(role as Hex)
			? [TIMELOCK]
			: [options.operator];
	};
	switch (functionName) {
		case "entryPoint":
			return ENTRY_POINT;
		case "defaultFeeWei":
			return DEFAULT_FEE;
		case "postOpGasAllowance":
			return 60_000;
		case "penaltyBps":
			return 1000;
		case "paused":
			return false;
		case "treasury":
			return 5_000_000_000_000_000n;
		case "getDeposit":
			return 3_000_000_000_000_000_000n;
		case "tenantCount":
			return BigInt(TENANTS.length);
		case "getTenantIds":
			return TENANTS.map((each) => each.id);
		case "getTenants":
			return [
				TENANTS.map((each) => each.id),
				TENANTS.map((each) => each.record),
			];
		case "getTenant":
			return tenant(args[0])?.record ?? UNREGISTERED;
		case "feeFor": {
			const record = tenant(args[0])?.record;
			return record?.hasFeeOverride ? record.feeWeiOverride : DEFAULT_FEE;
		}
		case "getSigners":
			return [SIGNER];
		case "isSigner":
			return same(args[0], SIGNER);
		case "getRoleMembers":
			return holders(args[0]);
		case "hasRole":
			return holders(args[0]).some((holder) => same(args[1], holder));
		default:
			// A write being simulated: it succeeds and returns nothing.
			return undefined;
	}
}

function timelockCall({ functionName, args }: Call): unknown {
	switch (functionName) {
		case "getMinDelay":
			return 300n;
		case "getFunctionDelay":
		case "getEffectiveDelay":
			return 3600n;
		case "getDelay":
		case "getBatchDelay":
			return 3600n;
		case "hasRole":
			// Executors are open; nobody else holds a timelock role here.
			return (
				args[0] === TIMELOCK_ROLES.EXECUTOR_ROLE && same(args[1], zeroAddress)
			);
		case "getOperationState":
			return 0;
		case "getTimestamp":
			return 0n;
		default:
			return undefined;
	}
}

function answerCall(
	to: Address,
	data: Hex,
	options: Required<ChainOptions>,
): Hex {
	const [abi, answer]: [Abi, (call: Call) => unknown] = same(to, PAYMASTER)
		? [gianoPaymasterAbi, (call) => paymasterCall(call, options)]
		: same(to, TIMELOCK)
			? [gianoTimelockAbi, timelockCall]
			: [
					iEntryPointAbi,
					() => ({
						deposit: 3_000_000_000_000_000_000n,
						staked: true,
						stake: 1_000_000_000_000_000_000n,
						unstakeDelaySec: 86_400,
						withdrawTime: 0,
					}),
				];
	const { functionName, args = [] } = decodeFunctionData({ abi, data }) as Call;
	const result = answer({ functionName, args });
	if (result === undefined) return "0x";
	return encodeFunctionResult({ abi, functionName, result } as never);
}

const block = () => ({
	number: toHex(HEAD),
	hash: pad("0xb10c", { size: 32 }),
	parentHash: pad("0x00", { size: 32 }),
	timestamp: toHex(HEAD_TIMESTAMP),
	baseFeePerGas: "0x1",
	gasLimit: "0x1c9c380",
	gasUsed: "0x0",
	miner: "0x0000000000000000000000000000000000000000",
	difficulty: "0x0",
	totalDifficulty: "0x0",
	extraData: "0x",
	logsBloom: `0x${"00".repeat(256)}`,
	nonce: "0x0000000000000000",
	mixHash: pad("0x00", { size: 32 }),
	receiptsRoot: pad("0x00", { size: 32 }),
	sha3Uncles: pad("0x00", { size: 32 }),
	stateRoot: pad("0x00", { size: 32 }),
	transactionsRoot: pad("0x00", { size: 32 }),
	size: "0x0",
	transactions: [],
	uncles: [],
});

export type MockChain = {
	url: string;
	/** Every request received, in order. */
	requests: { method: string; params: unknown[] }[];
	/** The raw transactions the CLI sent. */
	sent: Hex[];
	close: () => Promise<void>;
};

export async function startChain(
	chainOptions: ChainOptions = {},
): Promise<MockChain> {
	const options: Required<ChainOptions> = {
		chainId: 31337,
		handedOff: true,
		operator: ANVIL_ACCOUNT,
		...chainOptions,
	};
	const requests: MockChain["requests"] = [];
	const sent: Hex[] = [];

	const answer = (method: string, params: unknown[]): unknown => {
		switch (method) {
			case "eth_chainId":
				return toHex(options.chainId);
			case "eth_blockNumber":
				return toHex(HEAD);
			case "eth_getBlockByNumber":
				return block();
			case "eth_getLogs":
				return [];
			case "eth_getStorageAt":
				return pad(IMPLEMENTATION, { size: 32 });
			case "eth_getCode":
				return "0x6000";
			case "eth_call": {
				const { to, data } = params[0] as { to: Address; data: Hex };
				return answerCall(to, data, options);
			}
			case "eth_estimateGas":
				return toHex(100_000n);
			case "eth_getTransactionCount":
				return "0x7";
			case "eth_maxPriorityFeePerGas":
				return "0x1";
			case "eth_gasPrice":
				return "0x2";
			case "eth_sendRawTransaction": {
				const raw = params[0] as Hex;
				sent.push(raw);
				return keccak256(raw);
			}
			case "eth_getTransactionReceipt":
				return {
					transactionHash: params[0],
					transactionIndex: "0x0",
					blockHash: pad("0xb10c", { size: 32 }),
					blockNumber: toHex(HEAD),
					from: ANVIL_ACCOUNT,
					to: PAYMASTER,
					cumulativeGasUsed: "0x5208",
					gasUsed: "0x5208",
					effectiveGasPrice: "0x2",
					contractAddress: null,
					logs: [],
					logsBloom: `0x${"00".repeat(256)}`,
					status: "0x1",
					type: "0x2",
				};
			default:
				throw new Error(`the mock chain does not answer ${method}`);
		}
	};

	const server: Server = createServer((request, response) => {
		let body = "";
		request.on("data", (chunk) => {
			body += chunk;
		});
		request.on("end", () => {
			const reply = (payload: {
				id: unknown;
				method: string;
				params?: unknown[];
			}) => {
				const params = payload.params ?? [];
				requests.push({ method: payload.method, params });
				try {
					return {
						jsonrpc: "2.0",
						id: payload.id,
						result: answer(payload.method, params),
					};
				} catch (error) {
					return {
						jsonrpc: "2.0",
						id: payload.id,
						error: { code: -32601, message: (error as Error).message },
					};
				}
			};
			const parsed = JSON.parse(body);
			response.setHeader("content-type", "application/json");
			response.end(
				JSON.stringify(
					Array.isArray(parsed) ? parsed.map(reply) : reply(parsed),
				),
			);
		});
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const { port } = server.address() as AddressInfo;
	return {
		url: `http://127.0.0.1:${port}`,
		requests,
		sent,
		close: () =>
			new Promise<void>((resolve, reject) => {
				server.closeAllConnections();
				server.close((error) => (error ? reject(error) : resolve()));
			}),
	};
}
