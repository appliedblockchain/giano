import type { GianoProvider } from "@appliedblockchain/giano-wallet-core";
import {
	WALLET_METHOD_TABLE,
	type WalletMethodName,
} from "@appliedblockchain/giano-wallet-transport";
import type { EIP1474Methods } from "viem";
import { describe, expect, expectTypeOf, it } from "vitest";

/**
 * The methods of the table that the wallet host answers itself, without the provider: they open a
 * view of the wallet and have no entry in the provider's own list of methods.
 */
const HOST_ONLY = [
	"giano_openWalletManagement",
	"giano_reviewPendingMembers",
	"giano_inviteMember",
] as const;
type HostOnlyMethod = (typeof HOST_ONLY)[number];

/** The literal method names in a union of request arguments; viem's catch-all `string` is left out. */
type LiteralMethod<Args> = Args extends { method: infer Name }
	? string extends Name
		? never
		: Name
	: never;

/** The methods wallet-core's provider adds to EIP-1474: its own type-level list. */
type GianoCustomMethod = LiteralMethod<Parameters<GianoProvider["request"]>[0]>;

/** Every method the provider of wallet-core types: Giano's own and the EIP-1474 ones. */
type ProviderMethod = GianoCustomMethod | EIP1474Methods[number]["Method"];

describe("wallet method table and the provider's method list", () => {
	// wallet-core cannot depend on wallet-transport, so it keeps its own type-level list of methods.
	// These are checked by the typecheck: a method added to the table that the provider does not
	// type, or one added to the provider's list that the table does not describe, fails to compile.
	it("types every table method that reaches the provider", () => {
		expectTypeOf<
			Exclude<WalletMethodName, HostOnlyMethod>
		>().toExtend<ProviderMethod>();
		expectTypeOf<HostOnlyMethod>().toExtend<WalletMethodName>();
	});

	it("gives each of the provider's own methods an entry in the table", () => {
		// The one exception is answered by the provider for the wallet itself, with no consent, no
		// account check and no popup: it has no trait to record.
		expectTypeOf<
			Exclude<GianoCustomMethod, "waitForUserOperationReceipt">
		>().toExtend<WalletMethodName>();
		expectTypeOf<"giano_restoreAccount">().toExtend<GianoCustomMethod>();
	});

	it("keeps the host-only methods in the table at run time too", () => {
		for (const method of HOST_ONLY) {
			expect(WALLET_METHOD_TABLE[method].popup).toBe(true);
		}
	});
});
