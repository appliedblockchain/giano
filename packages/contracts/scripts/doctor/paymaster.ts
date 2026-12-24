/** The production paymaster's checks: deployment completeness (R-24), the accounting invariant (R-34)
 * and the role topology (R-55). */
import {
	Contract,
	formatEther,
	getAddress,
	type JsonRpcProvider,
} from "ethers";
import { createPublicClient, http } from "viem";
import { proxyImplementationWithSource } from "../../erc1967";
import { gianoPaymasterAbi, iEntryPointAbi } from "../../generated";
import {
	PAYMASTER_LOW_DEPOSIT_WEI as LOW_DEPOSIT_WEI,
	PAYMASTER_MIN_STAKE_WEI as MIN_STAKE_WEI,
} from "../../paymaster";
import { type TenantIdHex, toTenantId, toTenantUuid } from "../../tenant-id";
import { hasCode, inUse, reportReleaseCode } from "./contracts";
import { report, rpcInUse, section } from "./report";
import type { ResolvedDeployment } from "./resolve";

/** Tenants per `getTenants` page — the roster is read in pages so a large one cannot blow the call. */
export const TENANT_PAGE_SIZE = 50;

export type TenantRow = {
	id: string;
	registered: boolean;
	enabled: boolean;
	balance: bigint;
	deficit: bigint;
};

/**
 * The tenant roster, read from the paymaster itself.
 *
 * Reading it on-chain is what lets the accounting invariant be checked with no flags at all: the
 * check that detects an insolvency must not depend on an operator remembering to pass `--tenants`.
 * Deployments that predate the enumerable roster expose no `tenantCount`, so the flag/env list
 * remains as the fallback rather than the primary source.
 */
export async function readTenantRoster(
	paymaster: Contract,
	flags: Record<string, string>,
): Promise<{ rows: TenantRow[]; source: "chain" | "flags" | "none" }> {
	const toRow = (
		id: string,
		record: {
			registered: boolean;
			enabled: boolean;
			balance: bigint;
			deficit: bigint;
		},
	): TenantRow => ({
		id,
		registered: record.registered,
		enabled: record.enabled,
		balance: record.balance,
		deficit: record.deficit,
	});

	try {
		const count: bigint = await paymaster.tenantCount();
		const rows: TenantRow[] = [];
		for (let start = 0n; start < count; start += BigInt(TENANT_PAGE_SIZE)) {
			const remaining = count - start;
			const span =
				remaining < BigInt(TENANT_PAGE_SIZE)
					? remaining
					: BigInt(TENANT_PAGE_SIZE);
			const page = await paymaster.getTenants(start, span);
			const ids: string[] = page.ids ?? page[0];
			const records = page.records ?? page[1];
			ids.forEach((id, i) => {
				rows.push(toRow(id, records[i]));
			});
		}
		return { rows, source: "chain" };
	} catch (error) {
		// Pre-roster deployment (no tenantCount: a revert, or no return data) — fall back to the ids
		// the caller named. Any other failure of the read, such as an unreachable RPC, is thrown.
		const code = (error as { code?: string }).code;
		if (code !== "CALL_EXCEPTION" && code !== "BAD_DATA") throw error;
		const ids = (flags.tenants ?? process.env.PAYMASTER_TENANT_IDS ?? "")
			.split(",")
			.map((t) => t.trim())
			.filter(Boolean)
			.map(toTenantId);
		if (ids.length === 0) return { rows: [], source: "none" };
		const rows: TenantRow[] = [];
		for (const id of ids) rows.push(toRow(id, await paymaster.getTenant(id)));
		return { rows, source: "flags" };
	}
}

/**
 * The production paymaster's deployment-completeness checks (R-24), accounting invariant (R-34)
 * and role topology (R-55).
 *
 * These fail the exit code rather than warning. "Deployed but not staked" and "deployed but the
 * upgrade role is still on an operational key" both look fine from the outside and are exactly
 * the states a pre-flight gate exists to catch.
 */
export async function checkSponsorshipPaymaster(
	provider: JsonRpcProvider,
	address: `0x${string}` | undefined,
	deployment: ResolvedDeployment,
	entryPoint: string,
	flags: Record<string, string>,
	chainId: number,
): Promise<void> {
	section("Sponsorship paymaster (production)");

	// An unresolvable address used to skip this section in silence, which reads exactly like a
	// deployment that passed — the one thing a pre-flight gate must never do. Say it instead, and
	// let `--require-paymaster` turn it into a failure for an environment that is meant to sponsor.
	if (!address) {
		const required =
			(flags["require-paymaster"] ?? process.env.GIANO_REQUIRE_PAYMASTER) ===
			"true";
		report(
			required ? "fail" : "warn",
			"no sponsorship paymaster address",
			`none in the registry for chain ${chainId}, and none was passed`,
		);
		report(
			"info",
			"NOT verified",
			"stake, EntryPoint deposit, the accounting invariant, the tenant roster and the role topology were all skipped",
		);
		report(
			"info",
			"fix",
			"pass --sponsorship-paymaster 0x.. (or set SPONSORSHIP_PAYMASTER_ADDRESS); add --require-paymaster to make its absence critical",
		);
		return;
	}

	const pmHasCode = await hasCode(provider, address);
	report(
		pmHasCode ? "ok" : "fail",
		"sponsorship paymaster proxy deployed",
		address,
	);
	if (!pmHasCode) return;
	inUse.paymasterProxy = getAddress(address) as `0x${string}`;
	await reportReleaseCode(provider, address, "ERC1967Proxy", "paymaster proxy");

	const paymaster = new Contract(address, gianoPaymasterAbi, provider);
	const ep = new Contract(entryPoint, iEntryPointAbi, provider);

	// --- bound to the EntryPoint everything else was checked against -------------------------
	// A paymaster wired to a different EntryPoint passes every address and balance check on this
	// list while sponsoring nothing this chain's wallets can use.
	try {
		const bound: string = await paymaster.entryPoint();
		const matches = getAddress(bound) === getAddress(entryPoint);
		report(
			matches ? "ok" : "fail",
			"bound to the expected EntryPoint",
			matches
				? bound
				: `${bound} — expected ${getAddress(entryPoint)}; this paymaster cannot sponsor operations on that EntryPoint`,
		);
	} catch (error) {
		report("warn", "read paymaster.entryPoint()", (error as Error).message);
	}

	// --- implementation matches the registry -------------------------------------------------
	try {
		// The proxy's code proves nothing about what it delegates to: the slot must hold paymaster
		// release code. On an RPC that refuses eth_getStorageAt (Silent Data), the latest Upgraded
		// event instead, searched from the proxy's deployment block when the registry has it. Any
		// other storage-read error (a timeout, a rate limit) is reported as it is.
		const fromBlock = deployment.sponsorshipPaymasterDeployBlock;
		const { implementation: impl, source } =
			await proxyImplementationWithSource(
				createPublicClient({ transport: http(rpcInUse()) }),
				getAddress(address) as `0x${string}`,
				{ fromBlock },
			);
		// The code the proxy delegates to can emit an Upgraded event that names another address.
		if (source === "logs")
			report(
				"warn",
				"implementation source",
				"read from Upgraded logs, not verified against the implementation slot (the RPC refuses eth_getStorageAt)",
			);
		if (!impl)
			report(
				"fail",
				"paymaster implementation",
				source === "slot"
					? `the implementation slot of ${address} is empty: the proxy delegates to nothing`
					: `${address} emitted no Upgraded event since block ${fromBlock ?? 0n}: no implementation was ever set`,
			);
		else {
			report("info", "implementation", impl);
			inUse.paymasterImplementation = impl;
			await reportReleaseCode(
				provider,
				impl,
				"GianoPaymaster",
				"paymaster implementation",
			);
		}
		if (impl && deployment.sponsorshipPaymasterImplementation) {
			const expected = getAddress(
				deployment.sponsorshipPaymasterImplementation,
			);
			report(
				impl === expected ? "ok" : "warn",
				"implementation matches the registry",
				impl === expected
					? impl
					: `${impl} vs ${expected} — an unannounced upgrade, or a stale registry`,
			);
		}
	} catch (error) {
		report("warn", "read paymaster implementation", (error as Error).message);
	}

	// --- stake and deposit (R-24) --------------------------------------------------------------
	try {
		const info = await ep.getDepositInfo(address);
		const stake: bigint = info.stake ?? info[1];
		const deposit: bigint = info.deposit ?? info[0];
		const staked: boolean = info.staked ?? info[2];

		report(
			staked && stake >= MIN_STAKE_WEI ? "ok" : "fail",
			"paymaster staked",
			`${formatEther(stake)} ETH`,
		);
		if (!staked) {
			report(
				"info",
				"why this matters",
				"bundlers reject an unstaked validating paymaster, which reads as a client bug",
			);
		}
		report(
			deposit >= LOW_DEPOSIT_WEI ? "ok" : "fail",
			"EntryPoint deposit",
			`${formatEther(deposit)} ETH`,
		);
	} catch (error) {
		report("fail", "read stake and deposit", (error as Error).message);
	}

	// --- the tenant roster and the accounting invariant (R-34) ---------------------------------
	try {
		const deposit: bigint = await ep.balanceOf(address);
		const treasury: bigint = await paymaster.treasury();
		const { rows, source } = await readTenantRoster(paymaster, flags);

		if (source === "none") {
			report(
				"fail",
				"tenant roster",
				"unreadable: the paymaster exposes no tenantCount and no --tenants list was given",
			);
			report(
				"info",
				"fix",
				"pass --tenants <uuid,uuid> (or set PAYMASTER_TENANT_IDS) for a deployment that predates the enumerable roster",
			);
		} else {
			// Zero tenants is a warning, not a failure: tenant onboarding is a separate step from
			// deploying the paymaster, so a freshly provisioned one legitimately has an empty roster.
			// Registered-but-unfunded further down stays critical — that is a stalled onboarding.
			report(
				rows.length > 0 ? "ok" : "warn",
				"tenants registered",
				rows.length > 0
					? `${rows.length}${source === "flags" ? " (from --tenants; roster not enumerable on-chain)" : ""}`
					: "none — nothing can be sponsored until a tenant is registered and funded",
			);
		}

		let tenantTotal = 0n;
		let anyFunded = false;
		for (const row of rows) {
			const uuid = toTenantUuid(row.id as TenantIdHex);
			tenantTotal += row.balance;
			if (row.balance > 0n) anyFunded = true;

			if (!row.registered) {
				report(
					"fail",
					`tenant ${uuid} is not registered`,
					"it holds no record on this paymaster — wrong id, or wrong chain",
				);
				continue;
			}
			if (row.deficit > 0n) {
				report(
					"fail",
					`tenant ${uuid} carries a deficit`,
					`${formatEther(row.deficit)} ETH — that tenant cannot transact until it is funded`,
				);
			} else if (!row.enabled) {
				report(
					"warn",
					`tenant ${uuid} is disabled`,
					`${formatEther(row.balance)} ETH balance, but its operations are refused`,
				);
			} else {
				report(
					row.balance > 0n ? "ok" : "warn",
					`tenant ${uuid}`,
					`${formatEther(row.balance)} ETH${row.balance > 0n ? "" : " — enabled but unfunded"}`,
				);
			}
		}

		if (rows.length > 0) {
			const claims = tenantTotal + treasury;
			report(
				claims <= deposit ? "ok" : "fail",
				"accounting invariant (Σ balances + treasury ≤ deposit)",
				`${formatEther(claims)} ≤ ${formatEther(deposit)} ETH`,
			);
			if (claims > deposit) {
				report(
					"info",
					"this is an insolvency",
					"claims exceed the deposit — stop issuing sponsorships and investigate",
				);
			} else {
				report(
					"info",
					"unattributed slack",
					`${formatEther(deposit - claims)} ETH (expected, and monitored for growth)`,
				);
			}
			report(
				anyFunded ? "ok" : "fail",
				"at least one tenant balance is funded",
				anyFunded
					? `${formatEther(tenantTotal)} ETH across ${rows.length} tenant(s)`
					: "no tenant holds a balance — nothing can be sponsored",
			);
		}
	} catch (error) {
		report(
			"fail",
			"read the tenant roster and accounting invariant",
			(error as Error).message,
		);
	}

	// --- roles (R-55) --------------------------------------------------------------------------
	try {
		const roleAdminRole: string = await paymaster.ROLE_ADMIN();
		const upgraderRole: string = await paymaster.UPGRADER_ROLE();

		const defaultAdminCount: bigint = await paymaster.getRoleMemberCount(
			"0x0000000000000000000000000000000000000000000000000000000000000000",
		);
		report(
			defaultAdminCount === 0n ? "ok" : "fail",
			"no DEFAULT_ADMIN_ROLE holder",
			defaultAdminCount === 0n
				? "there is no superuser"
				: `${defaultAdminCount} holder(s) — this is a superuser by another name`,
		);

		// With a timelock, it is the expected authority; the timelock section below checks the rest.
		const expectedAuthority = (flags.timelock ??
			process.env.PAYMASTER_TIMELOCK ??
			flags["role-admin"] ??
			process.env.PAYMASTER_ROLE_ADMIN) as string | undefined;
		for (const [label, role] of [
			["ROLE_ADMIN", roleAdminRole],
			["UPGRADER_ROLE", upgraderRole],
		] as const) {
			const count: bigint = await paymaster.getRoleMemberCount(role);
			const holders: string[] = [];
			for (let i = 0n; i < count; i++)
				holders.push(getAddress(await paymaster.getRoleMember(role, i)));

			if (count !== 1n) {
				report(
					"fail",
					`${label} holders`,
					`${count} holder(s): ${holders.join(", ") || "none"} — expected exactly one`,
				);
			} else if (
				expectedAuthority &&
				holders[0] !== getAddress(expectedAuthority)
			) {
				report(
					"fail",
					`${label} holder`,
					`${holders[0]} — expected the timelock at ${getAddress(expectedAuthority)}`,
				);
			} else {
				report(
					expectedAuthority ? "ok" : "warn",
					`${label} holder`,
					holders[0],
				);
				if (!expectedAuthority) {
					report(
						"info",
						"unverified",
						"pass --role-admin <timelock> so this check asserts rather than reports",
					);
				}
			}
		}

		const signers: string[] = await paymaster.getSigners();
		const expectedSigners = (
			flags.signers ??
			process.env.SPONSORSHIP_SIGNERS ??
			""
		)
			.split(",")
			.map((sig) => sig.trim())
			.filter(Boolean)
			.map((sig) => getAddress(sig));

		if (signers.length === 0) {
			report(
				"fail",
				"sponsorship signer set",
				"empty — nothing can be authorised",
			);
		} else if (expectedSigners.length === 0) {
			report(
				"warn",
				"sponsorship signer set",
				`${signers.map(getAddress).join(", ")} (pass --signers to assert)`,
			);
		} else {
			const actual = signers.map(getAddress).sort().join(",");
			const expected = expectedSigners.sort().join(",");
			report(
				actual === expected ? "ok" : "fail",
				"sponsorship signer set",
				actual === expected ? actual : `${actual} vs expected ${expected}`,
			);
		}

		const paused: boolean = await paymaster.paused();
		report(
			paused ? "warn" : "ok",
			"accepting new sponsorships",
			paused ? "PAUSED — withdrawal still works" : "not paused",
		);
	} catch (error) {
		report("fail", "read the role topology", (error as Error).message);
	}
}
