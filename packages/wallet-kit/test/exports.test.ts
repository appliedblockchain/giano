import { describe, expect, it } from "vitest";
import * as entry0 from "../src";
import source0 from "../src/index.ts?raw";
import * as entry1 from "../src/react";
import source1 from "../src/react.ts?raw";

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
	"FINAL_JOIN_CODES",
	"INVITES_NOT_ENABLED_REASON",
	"INVITE_APPROVAL_WARNING",
	"INVITE_APPROVAL_WARNING_NO_FINGERPRINT",
	"KIT_MESSAGE_CODE",
	"REPAIR_NOTICE",
	"SCREEN_KINDS",
	"SessionEndedError",
	"TransportRpcError",
	"WalletManagementApiError",
	"checkSelfCall",
	"claimCodeFromUrl",
	"createHostNewPasskeys",
	"createManagementController",
	"createTransactionDescriber",
	"createTransactionReview",
	"createWalletHost",
	"createWalletRuntimes",
	"describePersonalMessage",
	"describeSignInMessage",
	"describeTypedData",
	"forgetPasskeyOnDevice",
	"hasPasskeyOnDevice",
	"inviteTokenFromUrl",
	"inviteUrl",
	"isSessionEndedError",
	"loadWalletConfig",
	"markJoiningPasskeyOnDevice",
	"markPasskeyOnDevice",
	"pairingUrl",
	"passkeyName",
	"resolveWalletConfig",
	"toPersonalMessageBytes",
	"toRpcError",
	"type AccountMismatchNotice",
	"type AccountSelection",
	"type AddressInputError",
	"type ChainProgress",
	"type ChainRef",
	"type ChainStepState",
	"type ConnectOffer",
	"type ConnectPrompt",
	"type ConsentDecision",
	"type CreateManagementControllerOptions",
	"type CreateTransactionDescriberOptions",
	"type CreateWalletHostOptions",
	"type DescribedTransaction",
	"type DescriptionField",
	"type DescriptionSource",
	"type DescriptionWarning",
	"type DescriptionWarningCode",
	"type FlowDone",
	"type FlowError",
	"type FlowSave",
	"type HostNewPasskeys",
	"type LoadWalletConfigOptions",
	"type ManagementChainStatus",
	"type ManagementController",
	"type ManagementFlow",
	"type ManagementNotice",
	"type ManagementState",
	"type NewPasskeyRegistration",
	"type OwnerPresence",
	"type OwnerRow",
	"type PasskeyAddedFrom",
	"type PasskeyCreatedNotice",
	"type PasskeyStorage",
	"type PendingAccountMismatch",
	"type PendingConnect",
	"type PendingCreated",
	"type PendingInvite",
	"type PendingInviteRow",
	"type PendingManage",
	"type PendingMembersReview",
	"type PendingRefusal",
	"type PendingRequest",
	"type PendingRequestBase",
	"type PendingRequestOf",
	"type PendingSign",
	"type PendingTransaction",
	"type PersonalMessageDisplay",
	"type RawWalletConfig",
	"type RefusalNotice",
	"type RepairPlan",
	"type RepairResult",
	"type RepairStep",
	"type RequestCall",
	"type RequestStore",
	"type ResolveWalletConfigOptions",
	"type ReviewableRequest",
	"type ScreenKind",
	"type SelfCallCheck",
	"type SignInMessageDifference",
	"type SignInMessageDisplay",
	"type SignInMessageRequest",
	"type SignedInAccount",
	"type SponsorshipPreflight",
	"type SponsorshipRefusal",
	"type SponsorshipRefusalReason",
	"type SponsorshipRuleResult",
	"type TenantWalletConfig",
	"type TransactionDescription",
	"type TransactionRequest",
	"type TransactionReview",
	"type TransactionReviewOptions",
	"type TransactionReviewState",
	"type TransactionReviewStatus",
	"type TypedDataDisplay",
	"type UnknownReason",
	"type UnknownTransaction",
	"type WalletChainConfig",
	"type WalletConfig",
	"type WalletHost",
	"type WalletLinkKind",
	"type WalletRuntime",
	"type WalletRuntimes",
	"walletLinkFromUrl",
];

const PUBLIC_API_1 = [
	"WalletHostProvider",
	"type UseManagementResult",
	"type UseTransactionReviewResult",
	"type WalletHostProviderProps",
	"type WalletKitContextValue",
	"useManagement",
	"usePendingRequest",
	"useTransactionReview",
	"useWalletKit",
];

describe("the exported names (B2)", () => {
	it("pins every name the package's entry point exports, types included", () => {
		expect(exportedNames(source0)).toEqual(PUBLIC_API_0);
	});

	it("exports from the package's entry point exactly the listed values when the code runs", () => {
		expect(Object.keys(entry0).sort()).toEqual(values(PUBLIC_API_0));
	});

	it("pins every name the `./react` entry point exports, types included", () => {
		expect(exportedNames(source1)).toEqual(PUBLIC_API_1);
	});

	it("exports from the `./react` entry point exactly the listed values when the code runs", () => {
		expect(Object.keys(entry1).sort()).toEqual(values(PUBLIC_API_1));
	});
});
