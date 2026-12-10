import {
	getGianoDeployment,
	gianoPaymasterAbi,
	iEntryPointAbi,
	proxyImplementationWithSource,
	type UpgradedLogWalkOptions,
	waitForReceipt,
} from "@appliedblockchain/giano-contracts";
import {
	type Account,
	type Address,
	type Chain,
	type Hash,
	type Hex,
	type PublicClient,
	type Transport,
	type WalletClient,
	zeroAddress,
} from "viem";
import {
	type AdminEvent,
	type AdminEventKind,
	enrichAdminEvents,
	readAdminEvents,
} from "./admin-events";
import {
	PaymasterSdkError,
	SignerRequiredError,
	translateContractError,
} from "./errors";
import { checkWriteGasLimit, prepareWrite } from "./gas";
import { assessHealth, type HealthContext } from "./health";
import {
	type BlockRange,
	DEFAULT_LOG_WINDOW,
	type Page,
	readWindow,
	resolveWindow,
} from "./log-window";
import {
	DEFAULT_ADMIN_ROLE,
	PAYMASTER_ROLE_NAMES,
	PAYMASTER_ROLES,
	type PaymasterRoleName,
	roleName,
} from "./roles";
import { toTenantId, toTenantUuid } from "./tenant-id";
import { GianoTimelockClient } from "./timelock";
import type {
	HealthReport,
	PaymasterConfig,
	PaymasterOverview,
	RoleHolders,
	Solvency,
	SponsorshipRecord,
	StakeInfo,
	Tenant,
	TenantView,
	WriteResult,
} from "./types";

/** `bytes32(uint256(keccak256("eip1967.proxy.implementation")) - 1)`. Pinned in `test/client-upgrade.test.ts`. */
export const ERC1967_IMPLEMENTATION_SLOT: Hex =
	"0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

/**
 * A viem public client. Reads only — every read path on this SDK needs one and nothing else.
 */
export type PaymasterPublicClient = PublicClient<Transport, Chain | undefined>;

/**
 * A viem wallet client. This is the signer seam, and the only one.
 *
 * The SDK never accepts a private key, a mnemonic or a keystore, and never constructs an account.
 * The caller builds a wallet client from whatever custody it actually uses — a browser extension
 * over EIP-1193, a hardware wallet, a KMS transport, a local account in a script — and hands it
 * over already able to sign. That keeps key material outside this package entirely, which is what
 * makes the same code safe to run in an admin browser tab and in an operations script.
 */
export type PaymasterWalletClient = WalletClient<
	Transport,
	Chain | undefined,
	Account | undefined
>;

export type PaymasterClientConfig = {
	/** The paymaster proxy address. Stable across upgrades; this is what tenants fund. */
	address: Address;
	publicClient: PaymasterPublicClient;
	/** Omit for a read-only client. Every write throws {@link SignerRequiredError} without it. */
	walletClient?: PaymasterWalletClient;
	/**
	 * Blocks one log read covers, ending at the head unless the caller names a range.
	 *
	 * Log-backed reads are a *window*, never the whole history — see {@link getSponsorships}. The
	 * default is a little under the 10,000 that the common public endpoints allow; a node with a
	 * tighter cap narrows this on its own at the first refusal, so this is worth setting only to
	 * skip that one discovery round trip.
	 */
	logWindow?: bigint;
	/**
	 * The block that deployed the proxy. On an RPC that refuses `eth_getStorageAt`, the search
	 * through the proxy's `Upgraded` logs starts here instead of at block 0. {@link
	 * GianoPaymasterClient.fromRegistry} sets it from the contracts registry.
	 */
	deployBlock?: bigint;
	/**
	 * Sends writes with this gas limit, without simulating them. For Silent Data, whose RPC replaces
	 * `from` on unsigned calls, so a role-gated simulation always fails.
	 */
	writeGasLimit?: bigint;
};

/**
 * At most this many `eth_getLogs` requests per implementation read, when the RPC refuses
 * `eth_getStorageAt`. A read that stops at the limit throws, and the next read through the same
 * public client continues the search. Kept well below the platform read relay's 1,200 requests a
 * minute, so one read cannot use a console session's budget.
 */
export const IMPLEMENTATION_LOG_REQUESTS_PER_READ = 100;

/**
 * How a caller asks for slugs alongside the roster.
 *
 * Convenience only. A caller that needs to know *which blocks* the labels came from — to say so on
 * screen, or to page back for the ones that predate them — should call {@link
 * GianoPaymasterClient.getTenantSlugs} itself and merge, since that returns the window and this
 * cannot.
 */
export type TenantListOptions = {
	withSlugs?: boolean;
};

/** How many tenants to pull per `getTenants` page. */
const TENANT_PAGE_SIZE = 200n;

/**
 * Client for the Giano sponsorship paymaster.
 *
 * Reads cover everything the contract exposes, including the tenant roster, which is enumerable
 * on-chain — so an overview needs no backend and no log replay. Writes are gated behind an
 * injected wallet, simulated before they are sent, and their reverts translated into named errors.
 *
 * ```ts
 * const paymaster = new GianoPaymasterClient({ address, publicClient });
 * const overview = await paymaster.getOverview();
 * ```
 */
export class GianoPaymasterClient {
	readonly address: Address;
	readonly publicClient: PaymasterPublicClient;
	readonly walletClient?: PaymasterWalletClient;

	private entryPointAddress?: Address;
	/**
	 * The span this node has actually served. Starts at the configured window and only ever narrows,
	 * so a provider with a tighter cap is discovered once rather than at every read.
	 */
	private logWindow: bigint;
	private readonly deployBlock?: bigint;
	private readonly writeGasLimit?: bigint;

	constructor(config: PaymasterClientConfig) {
		this.address = config.address;
		this.publicClient = config.publicClient;
		this.walletClient = config.walletClient;
		this.logWindow = config.logWindow ?? DEFAULT_LOG_WINDOW;
		this.deployBlock = config.deployBlock;
		checkWriteGasLimit(config.writeGasLimit);
		this.writeGasLimit = config.writeGasLimit;
	}

	/**
	 * Resolves the paymaster address from the contracts registry for the client's chain.
	 *
	 * Throws when the chain has no registered sponsorship paymaster rather than falling back to the
	 * testing paymaster: those are separate registry fields precisely so that no caller can pass one
	 * where the other is meant.
	 */
	static async fromRegistry(
		config: Omit<PaymasterClientConfig, "address">,
	): Promise<GianoPaymasterClient> {
		const chainId = await config.publicClient.getChainId();
		const deployment = getGianoDeployment(chainId);
		if (!deployment.sponsorshipPaymaster) {
			throw new PaymasterSdkError(
				`chain ${chainId} has a Giano deployment but no registered sponsorship paymaster; pass the address explicitly`,
			);
		}
		return new GianoPaymasterClient({
			deployBlock:
				deployment.sponsorshipPaymasterDeployBlock === undefined
					? undefined
					: BigInt(deployment.sponsorshipPaymasterDeployBlock),
			...config,
			address: deployment.sponsorshipPaymaster,
		});
	}

	/** The account writes will be sent from, or `undefined` on a read-only client. */
	get account(): Account | undefined {
		return this.walletClient?.account;
	}

	/** A copy of this client bound to a different (or a newly connected) wallet. */
	withWallet(walletClient: PaymasterWalletClient): GianoPaymasterClient {
		return new GianoPaymasterClient({
			address: this.address,
			publicClient: this.publicClient,
			walletClient,
			logWindow: this.logWindow,
			deployBlock: this.deployBlock,
			writeGasLimit: this.writeGasLimit,
		});
	}

	/**
	 * A client for the GianoTimelock that holds this paymaster's timelocked roles (G9), sharing this
	 * client's connection and wallet. The timelock's address is not discoverable from the paymaster
	 * — a role holder is just an address — so the caller names it.
	 */
	timelock(address: Address): GianoTimelockClient {
		return new GianoTimelockClient({
			address,
			paymaster: this.address,
			publicClient: this.publicClient,
			walletClient: this.walletClient,
			logWindow: this.logWindow,
			writeGasLimit: this.writeGasLimit,
		});
	}

	// -------------------------------------------------------------------------------------------
	// Reads — configuration
	// -------------------------------------------------------------------------------------------

	private read<T>(
		functionName: string,
		args: readonly unknown[] = [],
	): Promise<T> {
		return this.publicClient.readContract({
			address: this.address,
			abi: gianoPaymasterAbi,
			functionName,
			args,
		} as never) as Promise<T>;
	}

	/** The EntryPoint this paymaster is bound to. Cached: it is immutable after initialisation. */
	async getEntryPoint(): Promise<Address> {
		this.entryPointAddress ??= await this.read<Address>("entryPoint");
		return this.entryPointAddress;
	}

	/**
	 * Confirms there is actually a paymaster at this address.
	 *
	 * Worth its own call for the diagnosis rather than the detection. A read against an address with
	 * no code does fail, but it fails as `the contract function "treasury" returned no data ("0x")`,
	 * which reads like a broken ABI or a half-deployed contract. The actual cause is almost always a
	 * wrong address or a console pointed at the wrong chain, and that is worth saying outright —
	 * it is the single most likely first-run mistake.
	 */
	async assertDeployed(): Promise<void> {
		const [code, chainId] = await Promise.all([
			this.publicClient.getCode({ address: this.address }),
			this.publicClient.getChainId(),
		]);
		if (code === undefined || code === "0x") {
			throw new PaymasterSdkError(
				`no contract at ${this.address} on chain ${chainId}. Check the address and the RPC endpoint — this is a wrong-address or wrong-chain error, not a broken paymaster.`,
			);
		}
	}

	/**
	 * The implementation behind the proxy, read from the ERC-1967 implementation slot rather than
	 * from the contract: the slot is what the proxy actually delegates to, whatever the
	 * implementation says about itself.
	 */
	async getImplementation(): Promise<Address> {
		const implementation = await this.readImplementationSlot();
		// An empty slot is not a proxy: say so, rather than report 0x000… as the implementation.
		if (implementation === zeroAddress)
			throw new PaymasterSdkError(
				`${this.address} has no ERC-1967 implementation: it is not a UUPS proxy`,
			);
		return implementation;
	}

	/**
	 * The implementation's address, its runtime code and where the address came from, for
	 * `assessHealth` to match to a release. Unlike {@link getImplementation} it does not throw on an
	 * empty slot: health reports that as a failed check (the zero address, no code) rather than
	 * failing as a whole.
	 */
	async getImplementationCode(): Promise<{
		address: Address;
		code: Hex | undefined;
		source: "slot" | "logs";
	}> {
		const { address, source } = await this.readImplementationWithSource();
		if (address === zeroAddress) return { address, code: undefined, source };
		return {
			address,
			code: await this.publicClient.getCode({ address }),
			source,
		};
	}

	/**
	 * The ERC-1967 implementation slot as it is: the zero address when it is empty, where
	 * {@link getImplementation} throws. For a caller that re-reads the address often and fetches the
	 * code, the size of a contract, only when it changes.
	 */
	async readImplementationSlot(): Promise<Address> {
		return (await this.readImplementationWithSource()).address;
	}

	/**
	 * {@link readImplementationSlot}, and where the address came from: `"slot"` when it was read from
	 * the implementation slot, `"logs"` when the RPC refuses `eth_getStorageAt` and it was read from
	 * the proxy's latest `Upgraded` event. A `"logs"` address is not verified against the slot: the
	 * code the proxy delegates to can emit an `Upgraded` event that names another address.
	 *
	 * The log search starts at the configured `deployBlock` (default 0) and sends at most
	 * {@link IMPLEMENTATION_LOG_REQUESTS_PER_READ} requests; `options` overrides either. A read that
	 * stops at the limit, or at a failed request, throws, and the next read through the same public
	 * client continues from where it stopped.
	 */
	async readImplementationWithSource(
		options: UpgradedLogWalkOptions = {},
	): Promise<{
		address: Address;
		source: "slot" | "logs";
	}> {
		const { implementation, source } = await proxyImplementationWithSource(
			this.publicClient,
			this.address,
			{
				fromBlock: this.deployBlock,
				maxChunks: IMPLEMENTATION_LOG_REQUESTS_PER_READ,
				...options,
			},
		);
		return { address: implementation ?? zeroAddress, source };
	}

	async getConfig(): Promise<PaymasterConfig> {
		const [entryPoint, defaultFeeWei, postOpGasAllowance, penaltyBps, paused] =
			await Promise.all([
				this.getEntryPoint(),
				this.read<bigint>("defaultFeeWei"),
				this.read<number>("postOpGasAllowance"),
				this.read<number>("penaltyBps"),
				this.read<boolean>("paused"),
			]);
		return {
			entryPoint,
			defaultFeeWei,
			postOpGasAllowance,
			penaltyBps,
			paused,
		};
	}

	isPaused(): Promise<boolean> {
		return this.read<boolean>("paused");
	}

	/** Accrued platform fees awaiting collection. */
	getTreasury(): Promise<bigint> {
		return this.read<bigint>("treasury");
	}

	/** The pooled deposit at the EntryPoint — the right-hand side of the solvency invariant. */
	getDeposit(): Promise<bigint> {
		return this.read<bigint>("getDeposit");
	}

	/** Deposit and stake together, read from the EntryPoint itself. */
	async getStakeInfo(): Promise<StakeInfo> {
		const entryPoint = await this.getEntryPoint();
		const info = (await this.publicClient.readContract({
			address: entryPoint,
			abi: iEntryPointAbi,
			functionName: "getDepositInfo",
			args: [this.address],
		})) as {
			deposit: bigint;
			staked: boolean;
			stake: bigint;
			unstakeDelaySec: number;
			withdrawTime: number;
		};

		return {
			depositWei: info.deposit,
			stakeWei: info.stake,
			staked: info.staked,
			unstakeDelaySec: Number(info.unstakeDelaySec),
			withdrawTime: Number(info.withdrawTime),
		};
	}

	// -------------------------------------------------------------------------------------------
	// Reads — tenants
	// -------------------------------------------------------------------------------------------

	getTenantCount(): Promise<bigint> {
		return this.read<bigint>("tenantCount");
	}

	/**
	 * Whether this deployment exposes the on-chain tenant roster.
	 *
	 * False means a proxy that predates it, where the roster can only be reconstructed from
	 * `TenantRegistered` logs — which {@link listTenants} does automatically, but which is slower,
	 * needs log history the node may have pruned, and cannot see a tenant whose registration log is
	 * out of range. Worth surfacing rather than hiding, because the fix is an upgrade.
	 */
	async hasOnChainRoster(): Promise<boolean> {
		try {
			await this.getTenantCount();
			return true;
		} catch {
			return false;
		}
	}

	/** Every registered tenant id, straight from the on-chain roster. */
	getTenantIds(): Promise<readonly Hex[]> {
		return this.read<readonly Hex[]>("getTenantIds");
	}

	/** The fee in force for a tenant: its override if set, otherwise the deployment default. */
	feeFor(tenantId: string): Promise<bigint> {
		return this.read<bigint>("feeFor", [toTenantId(tenantId)]);
	}

	async getTenant(tenantId: string): Promise<TenantView> {
		const id = toTenantId(tenantId);
		const [tenant, effectiveFeeWei] = await Promise.all([
			this.read<Tenant>("getTenant", [id]),
			this.read<bigint>("feeFor", [id]),
		]);
		if (!tenant.registered) {
			throw new PaymasterSdkError(
				`tenant ${id} is not registered on paymaster ${this.address}`,
			);
		}
		return toTenantView(id, tenant, effectiveFeeWei);
	}

	/**
	 * The whole tenant roster with each tenant's accounting record.
	 *
	 * Paged rather than one call, because `getTenants` returns an array whose size grows with the
	 * roster and an unbounded read eventually exceeds the node's response limit. The paging is an
	 * implementation detail — callers get the complete list.
	 */
	async listTenants(
		options: TenantListOptions = {},
	): Promise<readonly TenantView[]> {
		const defaultFeeWei = await this.read<bigint>("defaultFeeWei");

		let views: TenantView[];
		try {
			const total = await this.getTenantCount();
			views = [];
			for (let start = 0n; start < total; start += TENANT_PAGE_SIZE) {
				const [ids, records] = await this.read<
					[readonly Hex[], readonly Tenant[]]
				>("getTenants", [start, TENANT_PAGE_SIZE]);
				ids.forEach((id, index) => {
					const record = records[index];
					const fee = record.hasFeeOverride
						? record.feeWeiOverride
						: defaultFeeWei;
					views.push(toTenantView(id, record, fee));
				});
			}
		} catch {
			// The roster views were added after the paymaster's first deployments, so a proxy that has
			// not been upgraded yet has no `tenantCount` and reverts here. Falling back to the log scan
			// — the only way to enumerate before those views existed — keeps this client usable against
			// both, rather than making every reader wait on an upgrade.
			views = await this.listTenantsFromLogs(defaultFeeWei);
		}

		if (!options.withSlugs) return views;

		// Slugs come from a window of logs, so some tenants will have none — see {@link getTenantSlugs}.
		// A view without a slug still carries the tenant's id, which is its real on-chain identity, so
		// the roster is complete either way and it is the label that is best-effort.
		const { slugs } = await this.getTenantSlugs();
		return views.map((view) => ({ ...view, slug: slugs.get(view.id) }));
	}

	/**
	 * Roster reconstruction for a paymaster predating the on-chain roster. See {@link listTenants}.
	 *
	 * This path enumerates from the same windowed log read, so on a legacy proxy the roster it
	 * returns covers that window and not the whole history — which is why {@link hasOnChainRoster}
	 * exists for a caller to surface. Registration logs were never a reliable enumeration anyway: a
	 * node is free to prune history a caller has no way to ask for.
	 */
	private async listTenantsFromLogs(
		defaultFeeWei: bigint,
	): Promise<TenantView[]> {
		const ids = [...(await this.getTenantSlugs()).slugs.keys()];
		const records = await Promise.all(
			ids.map((id) => this.read<Tenant>("getTenant", [id])),
		);

		return ids
			.map((id, index) => ({ id, record: records[index] }))
			.filter(({ record }) => record.registered)
			.map(({ id, record }) =>
				toTenantView(
					id,
					record,
					record.hasFeeOverride ? record.feeWeiOverride : defaultFeeWei,
				),
			);
	}

	/**
	 * Tenant slugs registered within one window of blocks, and the window that was read.
	 *
	 * The slug is emitted and deliberately not stored — it exists so the on-chain record can be read
	 * against the backend's tenant table without a side channel — so this is the one piece of tenant
	 * data that needs a log query rather than a view call.
	 *
	 * Like {@link getSponsorships}, this reads a window rather than all history, and for the same
	 * reason. It matters more here, because a registration happens once and never again: a tenant
	 * registered before the window is simply not in the answer. Two things make that workable —
	 * a caller polling faster than a window is wide observes every registration as it lands, and
	 * `result.older` pages backwards for the ones that predate it.
	 *
	 * `tenantId` filters on the indexed topic, so hunting one known tenant's label is the node
	 * skipping windows rather than the caller downloading and discarding them.
	 */
	async getTenantSlugs(
		options: { tenantId?: string; range?: Partial<BlockRange> } = {},
	): Promise<Page & { slugs: Map<Hex, string> }> {
		const { logs, ...page } = await this.readEvents<{
			args: { tenantId?: Hex; slug?: string };
		}>(
			"TenantRegistered",
			options.range,
			options.tenantId ? { tenantId: toTenantId(options.tenantId) } : undefined,
		);

		const slugs = new Map<Hex, string>();
		for (const { args } of logs) {
			if (args.tenantId && args.slug !== undefined)
				slugs.set(args.tenantId, args.slug);
		}
		return { ...page, slugs };
	}

	/** One event's logs over one window, with the node's real span discovered on refusal. */
	private readEvents<T>(
		eventName: string,
		range: Partial<BlockRange> | undefined,
		args?: Record<string, unknown>,
	) {
		return resolveWindow(this.publicClient, range, this.logWindow).then(
			(resolved) =>
				readWindow<T>(
					resolved,
					({ fromBlock, toBlock }) =>
						this.publicClient.getContractEvents({
							address: this.address,
							abi: gianoPaymasterAbi,
							eventName,
							args,
							fromBlock,
							toBlock,
						} as never) as unknown as Promise<readonly T[]>,
					(narrowed) => {
						this.logWindow = narrowed;
					},
				),
		);
	}

	// -------------------------------------------------------------------------------------------
	// Reads — signers and roles
	// -------------------------------------------------------------------------------------------

	/** The authorised sponsorship signing keys. */
	getSigners(): Promise<readonly Address[]> {
		return this.read<readonly Address[]>("getSigners");
	}

	isSigner(signer: Address): Promise<boolean> {
		return this.read<boolean>("isSigner", [signer]);
	}

	hasRole(role: PaymasterRoleName, account: Address): Promise<boolean> {
		return this.read<boolean>("hasRole", [PAYMASTER_ROLES[role], account]);
	}

	/**
	 * Every role and who holds it, `DEFAULT_ADMIN_ROLE` included.
	 *
	 * That last one is included precisely because it should be empty: a holder would be a superuser,
	 * which this design does not have, and an overview that omitted the role could not show that.
	 */
	async getRoleHolders(): Promise<readonly RoleHolders[]> {
		const roles: {
			name: PaymasterRoleName | "DEFAULT_ADMIN_ROLE";
			role: Hex;
		}[] = [
			{ name: "DEFAULT_ADMIN_ROLE", role: DEFAULT_ADMIN_ROLE },
			...PAYMASTER_ROLE_NAMES.map((name) => ({
				name,
				role: PAYMASTER_ROLES[name],
			})),
		];

		return Promise.all(
			roles.map(async ({ name, role }) => ({
				name,
				role,
				holders: await this.read<readonly Address[]>("getRoleMembers", [role]),
			})),
		);
	}

	/** Which of the paymaster's roles an account holds. Drives "what may I do here?" in a UI. */
	async getRolesOf(account: Address): Promise<readonly PaymasterRoleName[]> {
		const held = await Promise.all(
			PAYMASTER_ROLE_NAMES.map(async (name) =>
				(await this.hasRole(name, account)) ? name : undefined,
			),
		);
		return held.filter((name): name is PaymasterRoleName => name !== undefined);
	}

	// -------------------------------------------------------------------------------------------
	// Reads — aggregates
	// -------------------------------------------------------------------------------------------

	/** The solvency invariant, evaluated. */
	async getSolvency(tenants?: readonly TenantView[]): Promise<Solvency> {
		const [resolved, treasuryWei, depositWei] = await Promise.all([
			tenants ? Promise.resolve(tenants) : this.listTenants(),
			this.getTreasury(),
			this.getDeposit(),
		]);

		const tenantBalancesWei = resolved.reduce(
			(sum, tenant) => sum + tenant.balance,
			0n,
		);
		const claimsWei = tenantBalancesWei + treasuryWei;
		return {
			tenantBalancesWei,
			treasuryWei,
			claimsWei,
			depositWei,
			slackWei: depositWei - claimsWei,
			holds: claimsWei <= depositWei,
		};
	}

	/**
	 * Everything at once, for an overview screen.
	 *
	 * One call so a dashboard renders a single consistent picture rather than a screen that fills in
	 * piecemeal and briefly shows a solvency figure computed from a half-loaded roster.
	 */
	async getOverview(
		options: TenantListOptions = {},
	): Promise<PaymasterOverview> {
		const [chainId, config, stake, tenants, signers, roles] = await Promise.all(
			[
				this.publicClient.getChainId(),
				this.getConfig(),
				this.getStakeInfo(),
				this.listTenants({ ...options, withSlugs: options.withSlugs ?? true }),
				this.getSigners(),
				this.getRoleHolders(),
			],
		);

		const solvency = await this.getSolvency(tenants);
		return {
			address: this.address,
			chainId,
			config,
			stake,
			solvency,
			tenants,
			signers,
			roles,
		};
	}

	/**
	 * The deployment's health, in the checks `giano-doctor` runs.
	 *
	 * Same thresholds and the same verdicts, so a panel and the CLI gate cannot disagree about
	 * whether a deployment is usable. The implementation is matched to a release here, and one read
	 * from the proxy's `Upgraded` logs is a warning; the timelock, which the paymaster cannot name,
	 * is the caller's to pass (see `timelockDelays`).
	 */
	async getHealth(
		context: Omit<HealthContext, "implementation"> = {},
	): Promise<HealthReport> {
		const [overview, implementation] = await Promise.all([
			this.getOverview(),
			this.getImplementationCode(),
		]);
		return assessHealth(overview, { ...context, implementation });
	}

	// -------------------------------------------------------------------------------------------
	// Reads — history
	// -------------------------------------------------------------------------------------------

	/**
	 * Settled sponsorships from one window of blocks, newest last, with the window that was read.
	 *
	 * **This is a window, not the whole history**, and the returned range says which one. A hosted
	 * RPC caps the span a single `eth_getLogs` may cover, so "every sponsorship ever" is not one
	 * query but a walk that lengthens every day the chain runs — a read that works this month and
	 * times out in six. A window costs the same forever. Step further back with `result.older`:
	 *
	 * ```ts
	 * let page = await paymaster.getSponsorships();
	 * let records = [...page.records];
	 * while (records.length < 100 && page.older) {
	 *   page = await paymaster.getSponsorships({ range: page.older });
	 *   records = [...page.records, ...records]; // older first: the result stays newest-last
	 * }
	 * ```
	 *
	 * `tenantId` filters on the indexed topic, so the node does the filtering rather than the caller
	 * pulling every sponsorship in the window and discarding most of it. That makes paging back for
	 * one tenant's history cheap enough to be worth doing.
	 */
	async getSponsorships(
		options: { tenantId?: string; range?: Partial<BlockRange> } = {},
	): Promise<Page & { records: readonly SponsorshipRecord[] }> {
		const { logs, ...page } = await this.readEvents<SponsoredLog>(
			"Sponsored",
			options.range,
			options.tenantId ? { tenantId: toTenantId(options.tenantId) } : undefined,
		);

		return { ...page, records: logs.map(toSponsorshipRecord) };
	}

	/**
	 * The privileged changes to the paymaster and, given its address, its timelock, in one window of
	 * blocks: role changes, fees, parameters, signers, pause, upgrades, tenant registration, state
	 * and funds, the paymaster's stake (the EntryPoint's stake events for it), and the timelock's
	 * schedule, execute, cancel, delay and role events (B1). Newest first, each with its block time
	 * and actor.
	 *
	 * A window like {@link getSponsorships}: pass `older` back as `range` to read the one before.
	 * `kinds` narrows the list by event name; `tenantId` to one tenant's events, including timelock
	 * calls that change it.
	 */
	async getAdminEvents(
		options: {
			range?: Partial<BlockRange>;
			kinds?: readonly AdminEventKind[];
			timelock?: Address;
			tenantId?: string;
			/**
			 * With `tenantId`: keep every `Cancelled`, not only those whose operation is in this window.
			 * A cancellation usually lands hours after its schedule, in a later window; a caller paging
			 * through windows keeps the ones whose operation it has seen in any of them.
			 */
			allCancellations?: boolean;
		} = {},
	): Promise<Page & { events: readonly AdminEvent[] }> {
		const timelock = options.timelock
			? this.timelock(options.timelock)
			: undefined;
		const [resolved, entryPoint] = await Promise.all([
			resolveWindow(this.publicClient, options.range, this.logWindow),
			this.getEntryPoint(),
		]);
		const { logs, ...page } = await readWindow(
			resolved,
			(range) =>
				readAdminEvents(this.publicClient, range, {
					paymaster: this.address,
					timelock: timelock?.address,
					entryPoint,
					kinds: options.kinds,
					decodeCall: timelock
						? (target, data) => timelock.decodeCall(target, data)
						: undefined,
				}),
			(narrowed) => {
				this.logWindow = narrowed;
			},
		);
		const tenant = options.tenantId
			? toTenantId(options.tenantId).toLowerCase()
			: undefined;
		const about = (event: (typeof logs)[number]) =>
			event.tenant?.id.toLowerCase() === tenant ||
			event.call?.decoded?.args.some(
				(arg) => typeof arg === "string" && arg.toLowerCase() === tenant,
			);
		// `Cancelled` carries only the operation's id: it is the tenant's when the operation is, or a
		// cancelled change would read as still pending.
		const operations = new Set(
			logs
				.filter((event) => event.call && about(event))
				.map((event) => String(event.args.id)),
		);
		const kept = tenant
			? logs.filter(
					(event) =>
						about(event) ||
						(event.kind === "Cancelled" &&
							(options.allCancellations ||
								operations.has(String(event.args.id)))),
				)
			: logs;
		return {
			...page,
			events: await enrichAdminEvents(this.publicClient, kept, {
				paymaster: this.address,
				timelock: timelock?.address,
				entryPoint,
			}),
		};
	}

	/**
	 * Calls `onSponsored` for each settled sponsorship as it lands. Returns an unwatch function.
	 */
	watchSponsorships(
		onSponsored: (record: SponsorshipRecord) => void,
		options: { tenantId?: string } = {},
	): () => void {
		return this.publicClient.watchContractEvent({
			address: this.address,
			abi: gianoPaymasterAbi,
			eventName: "Sponsored",
			args: options.tenantId
				? { tenantId: toTenantId(options.tenantId) }
				: undefined,
			onLogs: (logs: readonly SponsoredLog[]) => {
				for (const log of logs) onSponsored(toSponsorshipRecord(log));
			},
		} as never);
	}

	// -------------------------------------------------------------------------------------------
	// Writes
	// -------------------------------------------------------------------------------------------

	/**
	 * Simulate, then send.
	 *
	 * The simulation is not an optimisation — it is where the legible failure comes from. A write
	 * sent blind reverts on-chain and costs gas to learn "you do not hold FEE_COLLECTOR_ROLE";
	 * simulated first, the same fact arrives as a typed error before anything is signed.
	 */
	private async send(
		functionName: string,
		args: readonly unknown[],
		operation: string,
		value?: bigint,
	): Promise<WriteResult> {
		const walletClient = this.walletClient;
		if (!walletClient) throw new SignerRequiredError(operation);

		const account = walletClient.account;
		if (!account) {
			throw new PaymasterSdkError(
				`${operation} needs an account: the supplied wallet client has none. Pass one when creating it, or connect first.`,
			);
		}

		try {
			const request = await prepareWrite(
				this.publicClient,
				{
					address: this.address,
					abi: gianoPaymasterAbi,
					functionName,
					args,
					account,
					value,
					chain: walletClient.chain ?? this.publicClient.chain,
				},
				this.writeGasLimit,
			);
			const hash = await walletClient.writeContract(request as never);
			return {
				hash,
				wait: (confirmations?: number) =>
					waitForReceipt(this.publicClient, { hash, confirmations }),
			};
		} catch (error) {
			throw translateContractError(error, {
				operation,
				account: account.address,
				lookupRoleName: (role) => roleName(role),
			});
		}
	}

	// --- tenant administration (TENANT_ADMIN_ROLE) ---------------------------------------------

	/**
	 * Registers a tenant. `slug` is emitted, not stored — see {@link getTenantSlugs}.
	 *
	 * Registration is once-only and there is no de-registration, so the roster only ever grows.
	 */
	registerTenant(
		tenantId: string,
		withdrawAddress: Address,
		slug: string,
	): Promise<WriteResult> {
		const id = toTenantId(tenantId);
		return this.send(
			"registerTenant",
			[id, withdrawAddress, slug],
			`register tenant ${id}`,
		);
	}

	/**
	 * Moves a tenant's exit. The new address is the only one that can withdraw the balance.
	 *
	 * Gated by WITHDRAW_ADDRESS_ADMIN_ROLE, not TENANT_ADMIN_ROLE, and timelocked (G9): it redirects
	 * where a tenant's money can go, so on a handed-off deployment only the timelock holds the role
	 * and this direct call is refused — propose it with
	 * `GianoTimelockClient.proposeSetTenantWithdrawAddress` instead.
	 */
	setTenantWithdrawAddress(
		tenantId: string,
		withdrawAddress: Address,
	): Promise<WriteResult> {
		const id = toTenantId(tenantId);
		return this.send(
			"setTenantWithdrawAddress",
			[id, withdrawAddress],
			`set the withdrawal address for tenant ${id}`,
		);
	}

	/** Disabling stops new sponsorships for the tenant. It does not touch, or trap, its balance. */
	setTenantEnabled(tenantId: string, enabled: boolean): Promise<WriteResult> {
		const id = toTenantId(tenantId);
		return this.send(
			"setTenantEnabled",
			[id, enabled],
			`${enabled ? "enable" : "disable"} tenant ${id}`,
		);
	}

	// --- funding (anyone) and withdrawal (the tenant's own address) -----------------------------

	/**
	 * Funds a tenant. Callable by anyone — the tenant, the platform, a finance system.
	 *
	 * Any outstanding deficit is cleared first, and clearing it is what un-blocks that tenant's
	 * authorisations, so a funding call is also the fix for a tenant stuck in deficit.
	 */
	depositFor(tenantId: string, amountWei: bigint): Promise<WriteResult> {
		const id = toTenantId(tenantId);
		return this.send("depositFor", [id], `fund tenant ${id}`, amountWei);
	}

	/**
	 * Withdraws a tenant's unspent balance.
	 *
	 * Callable only by that tenant's registered withdrawal address — no role on this contract can
	 * reach it — and deliberately available while the paymaster is paused, because a pause must not
	 * trap funds.
	 */
	withdrawTenant(
		tenantId: string,
		amountWei: bigint,
		to: Address,
	): Promise<WriteResult> {
		const id = toTenantId(tenantId);
		return this.send(
			"withdrawTenant",
			[id, amountWei, to],
			`withdraw from tenant ${id}`,
		);
	}

	/** Withdraws accrued platform fees, capped at what has accrued. (FEE_COLLECTOR_ROLE) */
	withdrawFees(to: Address, amountWei: bigint): Promise<WriteResult> {
		return this.send("withdrawFees", [to, amountWei], "withdraw treasury fees");
	}

	// --- signing keys (SIGNER_ADMIN_ROLE) -------------------------------------------------------

	addSigner(signer: Address): Promise<WriteResult> {
		return this.send(
			"addSigner",
			[signer],
			`authorise sponsorship signer ${signer}`,
		);
	}

	removeSigner(signer: Address): Promise<WriteResult> {
		return this.send(
			"removeSigner",
			[signer],
			`revoke sponsorship signer ${signer}`,
		);
	}

	// --- fees (FEE_ADMIN_ROLE, timelocked) ------------------------------------------------------
	// Sent directly only where a key still holds the role (a devnet). On a handed-off deployment the
	// timelock holds it: see `GianoTimelockClient.proposeSetDefaultFee` / `proposeSetTenantFee`.

	setDefaultFee(feeWei: bigint): Promise<WriteResult> {
		return this.send("setDefaultFee", [feeWei], "set the default platform fee");
	}

	/** Sets or clears a tenant's fee override. Pass `hasOverride: false` to fall back to the default. */
	setTenantFee(
		tenantId: string,
		hasOverride: boolean,
		feeWei: bigint,
	): Promise<WriteResult> {
		const id = toTenantId(tenantId);
		return this.send(
			"setTenantFee",
			[id, hasOverride, hasOverride ? feeWei : 0n],
			`set the fee override for tenant ${id}`,
		);
	}

	// --- operational parameters (PARAM_ADMIN_ROLE) ----------------------------------------------

	setPostOpGasAllowance(gasUnits: number): Promise<WriteResult> {
		return this.send(
			"setPostOpGasAllowance",
			[gasUnits],
			"set the post-op gas allowance",
		);
	}

	/** Capped at 5000 by the contract; the EntryPoint's own penalty is 1000 (10%). */
	setPenaltyBps(bps: number): Promise<WriteResult> {
		return this.send("setPenaltyBps", [bps], "set the penalty basis points");
	}

	// --- pause (PAUSER_ROLE) --------------------------------------------------------------------

	pause(): Promise<WriteResult> {
		return this.send("pause", [], "pause the paymaster");
	}

	unpause(): Promise<WriteResult> {
		return this.send("unpause", [], "unpause the paymaster");
	}

	// --- stake (STAKE_ADMIN_ROLE) ---------------------------------------------------------------

	/** Bundlers reject an unstaked validating paymaster, which reads to a client as a bug. */
	addStake(amountWei: bigint, unstakeDelaySec: number): Promise<WriteResult> {
		return this.send("addStake", [unstakeDelaySec], "add stake", amountWei);
	}

	/** Starts the unstake delay. The stake is only withdrawable once it has elapsed. */
	unlockStake(): Promise<WriteResult> {
		return this.send("unlockStake", [], "unlock the stake");
	}

	withdrawStake(to: Address): Promise<WriteResult> {
		return this.send("withdrawStake", [to], "withdraw the stake");
	}

	// --- upgrade (UPGRADER_ROLE, timelocked) ---------------------------------------------------
	// Direct only where a key holds UPGRADER_ROLE, as on a devnet. On a handed-off deployment the
	// timelock holds it: build the proposal with `timelock(...).proposeUpgrade` instead.

	/** Points the proxy at `implementation` and, when `data` is not empty, calls it in the same transaction. */
	upgradeToAndCall(
		implementation: Address,
		data: Hex = "0x",
	): Promise<WriteResult> {
		return this.send(
			"upgradeToAndCall",
			[implementation, data],
			"upgrade the paymaster",
		);
	}

	// --- roles (ROLE_ADMIN, timelocked) ---------------------------------------------------------
	// As with fees: direct only where a key holds ROLE_ADMIN. Otherwise `proposeGrantRole` /
	// `proposeRevokeRole` on the timelock client.

	grantRole(role: PaymasterRoleName, account: Address): Promise<WriteResult> {
		return this.send(
			"grantRole",
			[PAYMASTER_ROLES[role], account],
			`grant ${role} to ${account}`,
		);
	}

	/**
	 * `DEFAULT_ADMIN_ROLE` is accepted here only. It is never granted, and is its own admin, so on a
	 * deployment where somebody holds it anyway, revoking it is how it goes — by another holder.
	 */
	revokeRole(
		role: PaymasterRoleName | "DEFAULT_ADMIN_ROLE",
		account: Address,
	): Promise<WriteResult> {
		return this.send(
			"revokeRole",
			[roleHash(role), account],
			`revoke ${role} from ${account}`,
		);
	}

	/**
	 * Gives up a role the connected wallet holds. Needs no admin: only the holder can renounce, and
	 * the contract checks `account` is the caller, so a typo cannot renounce for somebody else.
	 */
	renounceRole(
		role: PaymasterRoleName | "DEFAULT_ADMIN_ROLE",
		account: Address,
	): Promise<WriteResult> {
		return this.send(
			"renounceRole",
			[roleHash(role), account],
			`renounce ${role}`,
		);
	}
}

const roleHash = (role: PaymasterRoleName | "DEFAULT_ADMIN_ROLE"): Hex =>
	role === "DEFAULT_ADMIN_ROLE" ? DEFAULT_ADMIN_ROLE : PAYMASTER_ROLES[role];

/**
 * A decoded `Sponsored` log.
 *
 * Spelled out rather than inferred: the event filter is built conditionally, which widens viem's
 * return type to the undecoded shape, and an inferred `any` here would silently drop a field if
 * the event ever gained one.
 */
type SponsoredLog = {
	args: {
		tenantId: Hex;
		sender: Address;
		userOpHash: Hex;
		gasCostWei: bigint;
		feeWei: bigint;
		overheadWei: bigint;
		newBalance: bigint;
		success: boolean;
	};
	blockNumber: bigint | null;
	transactionHash: Hash | null;
};

function toSponsorshipRecord(log: SponsoredLog): SponsorshipRecord {
	const { args } = log;
	return {
		tenantId: args.tenantId,
		uuid: toTenantUuid(args.tenantId),
		sender: args.sender,
		userOpHash: args.userOpHash,
		gasCostWei: args.gasCostWei,
		feeWei: args.feeWei,
		overheadWei: args.overheadWei,
		newBalanceWei: args.newBalance,
		success: args.success,
		blockNumber: log.blockNumber ?? 0n,
		transactionHash: log.transactionHash ?? ("0x" as Hash),
	};
}

/** Adds the derived fields a caller would otherwise recompute at every call site. */
function toTenantView(
	id: Hex,
	tenant: Tenant,
	effectiveFeeWei: bigint,
): TenantView {
	return {
		...tenant,
		id,
		uuid: toTenantUuid(id),
		effectiveFeeWei,
		status:
			tenant.deficit > 0n
				? "in-deficit"
				: !tenant.enabled
					? "disabled"
					: tenant.balance === 0n
						? "unfunded"
						: "active",
	};
}
