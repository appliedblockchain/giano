import {
	type GianoProvider,
	PROVIDER_CHAIN_READ_METHODS,
	PROVIDER_METHOD_ALIASES,
} from "@appliedblockchain/giano-wallet-core";
import {
	WALLET_CHAIN_READ_METHODS,
	WALLET_METHOD_ALIASES,
	WALLET_METHOD_TABLE,
	type WalletMethodName,
} from "@appliedblockchain/giano-wallet-transport";
import type { EIP1474Methods } from "viem";
import { describe, expect, expectTypeOf, it } from "vitest";

/** The methods of the table that open a view of the wallet. */
const VIEWS = [
	"giano_openWalletManagement",
	"giano_reviewPendingMembers",
	"giano_inviteMember",
] as const;
/**
 * The methods of the table that the wallet host answers itself, without the provider: the views,
 * and the session's sign-out handle. They have no entry in the provider's own list of methods.
 */
const HOST_ONLY = [...VIEWS, "giano_getSignOutHandle"] as const;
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
		expectTypeOf<GianoCustomMethod>().toExtend<WalletMethodName>();
		expectTypeOf<"giano_restoreAccount">().toExtend<GianoCustomMethod>();
		expectTypeOf<"giano_waitForUserOperationReceipt">().toExtend<GianoCustomMethod>();
	});

	// wallet-core cannot import wallet-transport's lists, so it repeats them (B7). A former name
	// accepted on one side only, or a read forwarded by one side only, would be a hole.
	it("keeps the provider's former method names equal to the transport's", () => {
		expect(PROVIDER_METHOD_ALIASES).toEqual(WALLET_METHOD_ALIASES);
	});

	it("keeps the provider's chain reads equal to the transport's", () => {
		expect([...PROVIDER_CHAIN_READ_METHODS].sort()).toEqual(
			[...WALLET_CHAIN_READ_METHODS].sort(),
		);
	});

	it("keeps the host-only methods in the table at run time too", () => {
		for (const method of HOST_ONLY) {
			expect(WALLET_METHOD_TABLE[method]).toBeDefined();
		}
		for (const method of VIEWS) {
			expect(WALLET_METHOD_TABLE[method].popup).toBe(true);
		}
	});
});
