import { describe, expect, it } from "vitest";
import * as entry0 from "../src";
import source0 from "../src/index.ts?raw";

/**
 * The names an entry point's source exports, sorted, a type written "type Name". An entry point
 * holds export lists and its own declarations only: `export *` would make every export of another
 * file public without anyone deciding so, and is refused.
 */
function exportedNames(source: string): string[] {
	const code = source
		.replace(/\/\*[\s\S]*?\*\//g, "")
		.replace(/^\s*\/\/.*$/gm, "");
	if (/^export\s+\*/m.test(code))
		throw new Error(
			"an entry point must list its exports by name, not `export *`",
		);
	const names: string[] = [];
	for (const [, typeOnly, list] of code.matchAll(
		/^export\s+(type\s+)?\{([^}]*)\}/gm,
	)) {
		for (const item of list.split(",").map((part) => part.trim())) {
			if (!item) continue;
			const name = item
				.replace(/^type\s+/, "")
				.split(/\s+as\s+/)
				.pop();
			names.push(
				typeOnly || item.startsWith("type ") ? `type ${name}` : `${name}`,
			);
		}
	}
	for (const [, kind, name] of code.matchAll(
		/^export\s+(?:declare\s+)?(?:async\s+)?(function|const|class|type|interface|enum)\s+(\w+)/gm,
	))
		names.push(kind === "type" || kind === "interface" ? `type ${name}` : name);
	// An overloaded function is declared once per signature.
	return [...new Set(names)].sort();
}

/** The names of `names` that exist when the code runs: all but the types. */
const values = (names: string[]) =>
	names.filter((name) => !name.startsWith("type "));

/**
 * The public API of this package, pinned (B2). A name is public once an entry point exports it, and
 * removing or renaming one breaks whoever imports it: both are decisions. When this test fails,
 * either undo the change of the entry point, or change the list here in the same commit, with a
 * changeset that says so.
 */
const PUBLIC_API_0 = [
	"DEFAULT_ADMIN_ROLE",
	"DEFAULT_LOG_WINDOW",
	"ENTRYPOINT_ADMIN_EVENTS",
	"ExceedsTreasuryError",
	"GianoPaymasterClient",
	"GianoTimelockClient",
	"InsufficientTenantBalanceError",
	"LOW_DEPOSIT_WEI",
	"MIN_STAKE_WEI",
	"MissingRoleError",
	"NotWithdrawAddressError",
	"PAYMASTER_ADMIN_EVENTS",
	"PAYMASTER_OTHER_EVENTS",
	"PAYMASTER_ROLES",
	"PAYMASTER_ROLE_NAMES",
	"PaymasterPausedError",
	"PaymasterRevertError",
	"PaymasterSdkError",
	"ROLE_DESCRIPTIONS",
	"SignerRequiredError",
	"TIMELOCKED_FUNCTION_NAMES",
	"TIMELOCKED_OPERATIONS",
	"TIMELOCKED_ROLES",
	"TIMELOCK_ADMIN_EVENTS",
	"TIMELOCK_OTHER_EVENTS",
	"TIMELOCK_ROLES",
	"TIMELOCK_ROLE_NAMES",
	"TenantAlreadyRegisteredError",
	"TenantInDeficitError",
	"TimelockOperationStateError",
	"UnknownTenantError",
	"assessHealth",
	"encodeTimelockCall",
	"encodeTimelockProposal",
	"formatDuration",
	"isTenantIdHex",
	"isTenantUuid",
	"isTimelockedRole",
	"parseDelayList",
	"parseDuration",
	"roleName",
	"safeTransactionBatch",
	"timelockCalls",
	"timelockDelays",
	"timelockRoleName",
	"toTenantId",
	"toTenantUuid",
	"type AdminEvent",
	"type AdminEventKind",
	"type BlockRange",
	"type DecodedTimelockCall",
	"type HealthCheck",
	"type HealthContext",
	"type HealthLevel",
	"type HealthReport",
	"type HealthTimelock",
	"type ImplementationReadOptions",
	"type Page",
	"type PaymasterClientConfig",
	"type PaymasterConfig",
	"type PaymasterImplementation",
	"type PaymasterOverview",
	"type PaymasterPublicClient",
	"type PaymasterRoleName",
	"type PaymasterSdkErrorOptions",
	"type PaymasterWalletClient",
	"type ProposeOptions",
	"type RoleDescription",
	"type RoleHolders",
	"type RoleNameLookup",
	"type SafeTransactionBatch",
	"type Solvency",
	"type SponsorshipRecord",
	"type StakeInfo",
	"type Tenant",
	"type TenantIdHex",
	"type TenantListOptions",
	"type TenantView",
	"type TimelockCall",
	"type TimelockCallBuilders",
	"type TimelockCallSpec",
	"type TimelockCallTargets",
	"type TimelockClientConfig",
	"type TimelockConfig",
	"type TimelockDelays",
	"type TimelockFunctionDelay",
	"type TimelockOperation",
	"type TimelockOperationCall",
	"type TimelockOperationState",
	"type TimelockOperationsOptions",
	"type TimelockProposal",
	"type TimelockProposalDraft",
	"type TimelockRoleName",
	"type TimelockedFunctionName",
	"type TimelockedOperation",
	"type Windowed",
	"type WriteResult",
];

describe("the exported names (B2)", () => {
	it("pins every name the package's entry point exports, types included", () => {
		expect(exportedNames(source0)).toEqual(PUBLIC_API_0);
	});

	it("exports from the package's entry point exactly the listed values when the code runs", () => {
		expect(Object.keys(entry0).sort()).toEqual(values(PUBLIC_API_0));
	});
});
