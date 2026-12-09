import { randomUUID } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { join } from "node:path";
import {
	type Address,
	createPublicClient,
	createWalletClient,
	defineChain,
	getAddress,
	type Hex,
	http,
	parseEther,
	parseEventLogs,
	parseUnits,
} from "viem";
import {
	dollarAbi,
	ERC1967_IMPLEMENTATION_SLOT,
	ESCROW_STATES,
	escrowAbi,
	escrowFactoryAbi,
	factoryAbi,
	walletAbi,
} from "../shared/abis";
import type { AccountView, AppConfig, OwnerView, User } from "../shared/types";
import { ownerBytesOf } from "../shared/webauthn";
import { addresses, freelancer, operator, settings } from "./config";
import { giano } from "./giano";
import { HttpError, Store } from "./store";

const chain = defineChain({
	id: settings.chainId,
	name: settings.chainName,
	nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
	rpcUrls: { default: { http: [settings.rpcUrl] } },
});
const publicClient = createPublicClient({
	chain,
	transport: http(settings.rpcUrl),
	pollingInterval: 100,
});
const operatorClient = createWalletClient({
	account: operator,
	chain,
	transport: http(settings.rpcUrl),
});

/** Methods the page may send to the v0.7 bundler through this backend. */
const BUNDLER_METHODS = new Set([
	"eth_chainId",
	"eth_supportedEntryPoints",
	"eth_estimateUserOperationGas",
	"eth_sendUserOperation",
	"eth_getUserOperationReceipt",
	"eth_getUserOperationByHash",
	"pimlico_getUserOperationGasPrice",
]);
/** Read methods the page may send to the chain through this backend. */
const RPC_METHODS = new Set([
	"eth_chainId",
	"eth_blockNumber",
	"eth_call",
	"eth_getCode",
	"eth_getBalance",
	"eth_getStorageAt",
	"eth_estimateGas",
	"eth_gasPrice",
	"eth_maxPriorityFeePerGas",
	"eth_feeHistory",
	"eth_getBlockByNumber",
	"eth_getTransactionReceipt",
	"eth_getTransactionCount",
	"eth_getLogs",
]);

const DOLLAR_DECIMALS = 6;
const SIGN_UP_DOLLARS = parseUnits("1000", DOLLAR_DECIMALS);
/** Gas money for the first-generation account: it has no paymaster, as the example's v0.7 side. */
const SIGN_UP_ETH = parseEther("5");

/** The operator's transactions, one at a time, so their nonces never race. */
let operatorQueue: Promise<unknown> = Promise.resolve();
function asOperator<T>(task: () => Promise<T>): Promise<T> {
	const run = operatorQueue.then(task, task);
	operatorQueue = run.catch(() => undefined);
	return run;
}

async function operatorWrite(
	request: Parameters<typeof operatorClient.writeContract>[0],
) {
	return asOperator(async () => {
		const hash = await operatorClient.writeContract(request);
		const receipt = await publicClient.waitForTransactionReceipt({ hash });
		if (receipt.status !== "success")
			throw new HttpError(502, `operator transaction ${hash} reverted`);
		return receipt;
	});
}

export function createApi() {
	const store = new Store(join(settings.dataDir, "state.json"));

	const config: AppConfig = {
		chainId: settings.chainId,
		chainName: settings.chainName,
		appOrigin: settings.appOrigin,
		walletUrl: settings.walletUrl,
		firstGeneration: addresses.firstGeneration,
		nextGen: addresses.nextGen,
		dollar: addresses.dollar,
		escrowFactory: addresses.escrowFactory,
		freelancer,
	};

	/** The demo dollar is allowlisted for sponsorship at start, and again before the user transacts through Giano. */
	const ready = giano
		.allowContract(addresses.dollar)
		.then((added) =>
			console.log(
				added
					? `[escrow] added the demo dollar to the tenant's sponsorship allowlist`
					: `[escrow] the demo dollar is already on the tenant's sponsorship allowlist`,
			),
		)
		.catch((error: Error) =>
			console.error(
				`[escrow] could not update the tenant's sponsorship allowlist: ${error.message}`,
			),
		);

	async function register(body: {
		name: string;
		credentialId: string;
		x: Hex;
		y: Hex;
		createdWithUserVerification: boolean;
	}): Promise<User> {
		if (!body.name || !body.credentialId || !body.x || !body.y)
			throw new HttpError(400, "name, credentialId, x and y are required");
		if (store.userByCredential(body.credentialId))
			throw new HttpError(409, "this passkey is already registered");
		const address = await publicClient.readContract({
			address: addresses.firstGeneration.factory,
			abi: factoryAbi,
			functionName: "getAddress",
			args: [[ownerBytesOf(body)], 0n],
		});
		await publicClient.request({
			method: "anvil_setBalance" as never,
			params: [address, `0x${SIGN_UP_ETH.toString(16)}`] as never,
		});
		await operatorWrite({
			address: addresses.dollar,
			abi: dollarAbi,
			functionName: "mint",
			args: [address, SIGN_UP_DOLLARS],
		});
		const user: User = {
			id: randomUUID(),
			name: body.name,
			credentialId: body.credentialId,
			x: body.x,
			y: body.y,
			createdWithUserVerification: body.createdWithUserVerification,
			address,
			createdAt: new Date().toISOString(),
		};
		store.addUser(user);
		return user;
	}

	async function openEscrow(userId: string, amount: string) {
		const user = store.user(userId);
		const value = parseUnits(amount, DOLLAR_DECIMALS);
		const receipt = await operatorWrite({
			address: addresses.escrowFactory,
			abi: escrowFactoryAbi,
			functionName: "createEscrow",
			args: [user.address, freelancer, addresses.dollar, value],
		});
		const [created] = parseEventLogs({
			abi: escrowFactoryAbi,
			eventName: "EscrowCreated",
			logs: receipt.logs,
		});
		if (!created) throw new HttpError(502, "no EscrowCreated event");
		const escrow = created.args.escrow;
		store.addEscrow({
			address: escrow,
			payer: user.address,
			amount: value.toString(),
		});
		// After a move to Next Gen the user funds and releases it through the Giano wallet, sponsored
		// by the tenant, so the tenant allowlists it now.
		await allowSponsoredContracts(user.address);
		return { address: escrow, amount: value.toString() };
	}

	/**
	 * Puts the demo dollar and every escrow of this payer on the tenant's sponsorship allowlist,
	 * adding only what is missing. Run whenever the user is about to transact through Giano, not only
	 * at start: the allowlist lives in Giano, and a local stack resets it when wallet-api restarts.
	 */
	async function allowSponsoredContracts(payer: Address) {
		for (const contract of [
			addresses.dollar,
			...store.escrowsOf(payer).map((escrow) => escrow.address),
		])
			await giano.allowContract(contract);
	}

	async function accountView(user: User): Promise<AccountView> {
		const address = user.address;
		const code = await publicClient.getCode({ address });
		const deployed = !!code && code !== "0x";
		let implementation: Address | null = null;
		let entryPoint: Address | null = null;
		const owners: OwnerView[] = [];
		if (deployed) {
			const slot = await publicClient.getStorageAt({
				address,
				slot: ERC1967_IMPLEMENTATION_SLOT,
			});
			implementation = slot ? getAddress(`0x${slot.slice(-40)}`) : null;
			entryPoint = await publicClient.readContract({
				address,
				abi: walletAbi,
				functionName: "entryPoint",
			});
			const next = await publicClient.readContract({
				address,
				abi: walletAbi,
				functionName: "nextOwnerIndex",
			});
			const ownKey = ownerBytesOf(user).toLowerCase();
			const gianoKey = user.migration?.gianoKey
				? ownerBytesOf(user.migration.gianoKey).toLowerCase()
				: null;
			for (let i = 0n; i < next; i++) {
				const bytes = await publicClient.readContract({
					address,
					abi: walletAbi,
					functionName: "ownerAtIndex",
					args: [i],
				});
				if (bytes === "0x") continue;
				const label =
					bytes.toLowerCase() === ownKey
						? "Escrow Market passkey"
						: bytes.toLowerCase() === gianoKey
							? "Giano passkey"
							: "Other owner";
				owners.push({ index: Number(i), label, bytes });
			}
		}
		const generation: AccountView["generation"] = !deployed
			? "not deployed"
			: implementation === addresses.firstGeneration.implementation
				? "first-generation"
				: implementation === addresses.nextGen.implementation
					? "next-gen"
					: "unknown";
		const balanceOf = (owner: Address) =>
			publicClient.readContract({
				address: addresses.dollar,
				abi: dollarAbi,
				functionName: "balanceOf",
				args: [owner],
			});
		const escrows = await Promise.all(
			store.escrowsOf(address).map(async (escrow) => {
				const state = await publicClient.readContract({
					address: escrow.address,
					abi: escrowAbi,
					functionName: "state",
				});
				const allowance = await publicClient.readContract({
					address: addresses.dollar,
					abi: dollarAbi,
					functionName: "allowance",
					args: [address, escrow.address],
				});
				return {
					address: escrow.address,
					amount: escrow.amount,
					state: ESCROW_STATES[state] ?? String(state),
					allowance: allowance.toString(),
				};
			}),
		);
		return {
			address,
			generation,
			implementation,
			entryPoint,
			eth: (await publicClient.getBalance({ address })).toString(),
			dollars: (await balanceOf(address)).toString(),
			freelancerDollars: (await balanceOf(freelancer)).toString(),
			owners,
			escrows,
			migrated: !!user.migration?.completedAt,
		};
	}

	async function proxy(
		url: string,
		body: { method?: string },
		allowed: Set<string>,
	) {
		if (!body.method || !allowed.has(body.method))
			throw new HttpError(403, `method ${body.method} is not allowed here`);
		const response = await fetch(url, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(body),
		});
		return response.json();
	}

	const routes: Record<
		string,
		(body: Record<string, unknown>, params: string[]) => Promise<unknown>
	> = {
		"GET /api/config": async () => config,
		"POST /api/rpc": (body) => proxy(settings.rpcUrl, body, RPC_METHODS),
		"POST /api/bundler": (body) =>
			proxy(settings.bundlerV07Url, body, BUNDLER_METHODS),
		"POST /api/users": (body) =>
			register(body as Parameters<typeof register>[0]),
		"POST /api/users/lookup": async (body) => {
			const user = store.userByCredential(String(body.credentialId));
			if (!user) throw new HttpError(404, "no account for this passkey");
			return user;
		},
		"GET /api/users/:id": async (_body, [id]) => store.user(id),
		"GET /api/users/:id/account": async (_body, [id]) =>
			accountView(store.user(id)),
		"POST /api/users/:id/escrows": (body, [id]) =>
			openEscrow(id, String(body.amount ?? "100")),
		"POST /api/users/:id/migration": async (_body, [id]) => {
			const user = store.user(id);
			const opened = await giano.openImport({
				externalUserId: `escrow-market:${user.id}`,
				walletAddress: user.address,
			});
			// The claim code goes to this page only, never into the stored user: whoever holds it can
			// deposit a passkey into the import.
			store.updateUser(id, (u) => {
				u.migration = { importId: opened.id };
			});
			return { ...opened, walletUrl: settings.walletUrl };
		},
		"GET /api/users/:id/migration": async (_body, [id]) => {
			const user = store.user(id);
			if (!user.migration) throw new HttpError(404, "no move in progress");
			const status = await giano.readImport(user.migration.importId);
			if (status.publicKey)
				store.updateUser(id, (u) => {
					if (u.migration) u.migration.gianoKey = status.publicKey ?? undefined;
				});
			return status;
		},
		"POST /api/users/:id/migration/complete": async (_body, [id]) => {
			const user = store.user(id);
			if (!user.migration) throw new HttpError(404, "no move in progress");
			const done = await giano.completeImport(user.migration.importId);
			// Giano bound the passkey: record it before anything else can fail, so the page shows the
			// Giano wallet. Completion is idempotent, so a retry after a failure above is safe.
			store.updateUser(id, (u) => {
				if (u.migration) u.migration.completedAt ??= new Date().toISOString();
			});
			// From now on the user transacts through Giano, sponsored by the tenant. Best effort: the
			// move is done either way, and the allowlist is updated again at start and whenever an escrow opens.
			await allowSponsoredContracts(user.address).catch((error: Error) =>
				console.error(
					`[escrow] could not update the tenant's sponsorship allowlist: ${error.message}`,
				),
			);
			return done;
		},
	};

	function match(method: string, path: string) {
		for (const [key, handler] of Object.entries(routes)) {
			const [routeMethod, routePath] = key.split(" ");
			if (routeMethod !== method) continue;
			const pattern = new RegExp(
				`^${(routePath as string).replace(/:[a-z]+/g, "([^/]+)")}$`,
			);
			const found = path.match(pattern);
			if (found) return { handler, params: found.slice(1) };
		}
		return null;
	}

	return {
		ready,
		async handle(request: IncomingMessage, response: ServerResponse) {
			const url = new URL(request.url ?? "/", "http://localhost");
			if (!url.pathname.startsWith("/api/")) return false;
			const found = match(request.method ?? "GET", url.pathname);
			const send = (status: number, body: unknown) => {
				response.writeHead(status, { "content-type": "application/json" });
				response.end(JSON.stringify(body));
			};
			if (!found) {
				send(404, { error: "not found" });
				return true;
			}
			let body: Record<string, unknown> = {};
			if (request.method === "POST") {
				const chunks: Buffer[] = [];
				for await (const chunk of request) chunks.push(chunk as Buffer);
				const text = Buffer.concat(chunks).toString("utf8");
				body = text ? JSON.parse(text) : {};
			}
			const quiet =
				url.pathname === "/api/rpc" || url.pathname === "/api/bundler";
			try {
				const result = await found.handler(body, found.params);
				if (!quiet)
					console.log(`[escrow] ${request.method} ${url.pathname} → ok`);
				send(200, result);
			} catch (error) {
				const status = error instanceof HttpError ? error.status : 500;
				const message = (error as Error).message;
				console.error(
					`[escrow] ${request.method} ${url.pathname} → ${status} ${message}`,
				);
				send(status, { error: message });
			}
			return true;
		},
	};
}
