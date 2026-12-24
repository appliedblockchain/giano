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
	"ChainType",
	"GianoAccountOwnerError",
	"GianoAddressMismatchError",
	"GianoChainMismatchError",
	"GianoError",
	"GianoNotConnectedError",
	"GianoUnsupportedMethodError",
	"InvalidP256PublicKeyError",
	"MAX_BATCH_CALLS",
	"PROVIDER_CHAIN_READ_METHODS",
	"PROVIDER_METHOD_ALIASES",
	"PendingAdditionKeyMismatchError",
	"SEND_CALLS_ERRORS",
	"SEND_CALLS_VERSION",
	"SPONSORSHIP_REFUSAL_REASONS",
	"SendCallsRequestError",
	"SessionEndedError",
	"SmartAccountDeploymentError",
	"SponsorshipRefusedError",
	"WaitForSmartAccountDeploymentError",
	"WaitForSmartAccountDeploymentTimeoutError",
	"WalletApiError",
	"WalletManagementApiError",
	"addressOwnerBytes",
	"checkSendCallsRequest",
	"classifyOwnerBytes",
	"createErc7677PaymasterClient",
	"createGianoProvider",
	"createWalletApiInjection",
	"createWalletManagementApi",
	"defaultGianoLogger",
	"depositPasskeyIntoPendingAddition",
	"encodeAddOwnerAddress",
	"encodeAddOwnerPublicKey",
	"encodeRemoveOwnerAtIndex",
	"ensureSmartAccountIsDeployed",
	"getWebAuthnAccount",
	"isRetryableRefusal",
	"isSessionEndedError",
	"isSmartAccountDeployed",
	"isSponsorshipRefusalReason",
	"ownerFingerprint",
	"ownerSetsDiverge",
	"parseP256PublicKey",
	"passkeyCredentialCreate",
	"passkeyCredentialGet",
	"publicKeyOwnerBytes",
	"readOwnerSet",
	"resolvePasskeyDevicePreference",
	"toGianoSmartAccount",
	"toPersonalMessageBytes",
	"type ConnectChoice",
	"type CreateGianoProviderParams",
	"type CreateWalletApiInjectionOptions",
	"type CreateWalletManagementApiOptions",
	"type CredentialInfo",
	"type CredentialInfoCreate",
	"type CredentialInfoOptions",
	"type CredentialInfoUse",
	"type CredentialInfoUserPick",
	"type DepositPasskeyParameters",
	"type DepositedPasskey",
	"type Erc7677PaymasterClient",
	"type Erc7677PaymasterClientOptions",
	"type FeeValues",
	"type GianoConnectOptions",
	"type GianoErrorOptions",
	"type GianoLogger",
	"type GianoProvider",
	"type GianoProviderChain",
	"type GianoProviderInjection",
	"type GianoSmartAccount",
	"type GianoSmartAccountImplementation",
	"type MemberInvite",
	"type MemberInviteState",
	"type OnChainOwner",
	"type OwnerKind",
	"type OwnerSet",
	"type P256Coordinates",
	"type P256PublicKeyInput",
	"type PasskeyAddedFrom",
	"type PasskeyDevicePreference",
	"type PasskeyStorage",
	"type PaymasterHookParams",
	"type PaymasterResult",
	"type PaymasterUserOperation",
	"type PendingAddition",
	"type PendingAdditionRoute",
	"type PendingAdditionStatus",
	"type ProviderRequestMethod",
	"type RegistryCredential",
	"type SendCallsCall",
	"type SendCallsCapability",
	"type SendCallsErrorCode",
	"type SendCallsRequest",
	"type SendCallsRequestCall",
	"type SendCallsResponse",
	"type SessionEndReason",
	"type SponsorshipCheck",
	"type SponsorshipRefusalReason",
	"type SponsorshipRuleResult",
	"type TenantCapabilities",
	"type ToGianoSmartAccountParameters",
	"type ToGianoSmartAccountReturnType",
	"type UnsavedAddition",
	"type WaitForSmartAccountDeploymentErrorType",
	"type WaitForSmartAccountDeploymentParameters",
	"type WalletApiInjection",
	"type WalletManagementApi",
	"waitForSmartAccountDeployment",
];

describe("the exported names (B2)", () => {
	it("pins every name the package's entry point exports, types included", () => {
		expect(exportedNames(source0)).toEqual(PUBLIC_API_0);
	});

	it("exports from the package's entry point exactly the listed values when the code runs", () => {
		expect(Object.keys(entry0).sort()).toEqual(values(PUBLIC_API_0));
	});
});
