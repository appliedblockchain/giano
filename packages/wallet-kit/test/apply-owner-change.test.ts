import { SponsorshipRefusedError } from "@appliedblockchain/giano-wallet-core";
import { describe, expect, it, vi } from "vitest";
import {
	applyOwnerChange,
	OwnerChangeStopError,
} from "../src/management/apply-owner-change";
import type {
	SponsorshipPreflight,
	WalletRuntime,
	WalletRuntimes,
} from "../src/runtimes";

const WALLET = "0x00000000000000000000000000000000000000aa" as const;

const notOnThisChain: SponsorshipPreflight = {
	state: "refused",
	reason: "sponsorship-disabled",
	message:
		"sponsorship is unavailable: this tenant is not registered on the paymaster",
	ruleResults: [
		{ rule: "sponsorship-enabled", passed: true },
		{
			rule: "paymaster-tenant",
			passed: false,
			detail: "not registered on the paymaster",
		},
	],
};

const switchedOff: SponsorshipPreflight = {
	state: "refused",
	reason: "sponsorship-disabled",
	message: "sponsorship is switched off for this tenant",
	ruleResults: [
		{
			rule: "sponsorship-enabled",
			passed: false,
			detail: "sponsorship is switched off for this tenant",
		},
	],
};

/** Two deployed chains, 1 then 2, each answering the pre-flight as given. */
function runtimes(preflights: Record<number, SponsorshipPreflight>) {
	const sent: number[] = [];
	const runtimeFor = (chainId: number) =>
		({
			provider: {
				getSmartAccount: () => ({ address: WALLET }),
				request: vi.fn(async ({ method }: { method: string }) => {
					if (method === "eth_sendTransaction") {
						sent.push(chainId);
						return "0xhash";
					}
					if (method === "waitForUserOperationReceipt")
						return { success: true };
					return undefined;
				}),
			},
			isAccountDeployed: async () => true,
			checkSponsorship: vi.fn(async () => preflights[chainId]),
		}) as unknown as WalletRuntime;
	const cache = new Map<number, WalletRuntime>();
	const set: WalletRuntimes = {
		servedChainIds: [1, 2],
		runtimeFor: (chainId) => {
			const runtime = cache.get(chainId) ?? runtimeFor(chainId);
			cache.set(chainId, runtime);
			return runtime;
		},
		descriptorFor: (chainId) =>
			({ chainId, name: `Chain ${chainId}` }) as never,
	};
	return { set, sent };
}

const apply = (set: WalletRuntimes) =>
	applyOwnerChange({
		runtimes: set,
		walletAddress: WALLET,
		label: "test",
		buildData: async () => "0x1234",
		onProgress: () => undefined,
	});

describe("applyOwnerChange: sponsorship refusals", () => {
	it("still applies the change on a later chain when the tenant is not live on an earlier one's paymaster", async () => {
		const { set, sent } = runtimes({
			1: notOnThisChain,
			2: { state: "sponsored" },
		});
		const outcome = await apply(set);

		expect(sent).toEqual([2]);
		expect(outcome.appliedChainIds).toEqual([2]);
		expect(outcome.progress.map((row) => row.state)).toEqual([
			"refused",
			"confirmed",
		]);
		// not every chain confirmed, and the refusal is still reported
		expect(outcome.ok).toBe(false);
		expect(outcome.refusal).toEqual(notOnThisChain);
	});

	it("still applies the change on a later chain when sponsorship is switched off on an earlier one", async () => {
		// The tenant's sponsorship settings are stored per chain: off on chain 1 says nothing of chain 2.
		const { set, sent } = runtimes({
			1: switchedOff,
			2: { state: "sponsored" },
		});
		const outcome = await apply(set);

		expect(sent).toEqual([2]);
		expect(set.runtimeFor(2).checkSponsorship).toHaveBeenCalled();
		expect(outcome.appliedChainIds).toEqual([2]);
		expect(outcome.progress.map((row) => row.state)).toEqual([
			"refused",
			"confirmed",
		]);
		expect(outcome.ok).toBe(false);
		expect(outcome.refusal).toEqual(switchedOff);
	});

	it("still applies the change on a later chain when an earlier one is out of credit", async () => {
		const outOfCredit: SponsorshipPreflight = {
			state: "refused",
			reason: "insufficient-balance",
			message: "the tenant's balance on this chain cannot cover the operation",
			ruleResults: [{ rule: "sufficient-balance", passed: false }],
		};
		const { set, sent } = runtimes({
			1: outOfCredit,
			2: { state: "sponsored" },
		});
		const outcome = await apply(set);

		expect(sent).toEqual([2]);
		expect(outcome.refusal).toEqual(outOfCredit);
	});

	it("reports a later settings refusal over an earlier paymaster-tenant one", async () => {
		const { set } = runtimes({
			1: notOnThisChain,
			2: switchedOff,
		});
		const outcome = await apply(set);

		expect(outcome.refusal).toEqual(switchedOff);
	});

	it("keeps the first paymaster-tenant refusal when every refusal is one", async () => {
		const disabledHere: SponsorshipPreflight = {
			...notOnThisChain,
			message:
				"sponsorship is unavailable: this tenant is disabled on the paymaster",
		};
		const { set } = runtimes({ 1: notOnThisChain, 2: disabledHere });
		const outcome = await apply(set);

		expect(outcome.refusal).toEqual(notOnThisChain);
	});
});

describe("the code of each network's failure (D6)", () => {
	const sponsored: SponsorshipPreflight = {
		state: "sponsored",
	} as SponsorshipPreflight;
	const rowOf = async (
		preflight: SponsorshipPreflight,
		buildData: () => Promise<`0x${string}` | null> = async () => "0x00",
	) => {
		const { set } = runtimes({ 1: preflight, 2: preflight });
		const { progress } = await applyOwnerChange({
			runtimes: set,
			walletAddress: WALLET,
			label: "test",
			buildData,
			onProgress: () => undefined,
		});
		return progress[0];
	};

	it("carries one with raw text", async () => {
		expect(
			await rowOf({ state: "unavailable", message: "503" } as never),
		).toMatchObject({
			state: "failed",
			detail: "sponsorship temporarily unavailable: 503",
			code: "sponsorship-unavailable",
		});
		expect(await rowOf(switchedOff)).toMatchObject({
			state: "refused",
			code: "sponsorship-disabled",
		});
		const cases: [Error, string][] = [
			[new TypeError("Failed to fetch"), "network"],
			[new DOMException("not allowed", "NotAllowedError"), "cancelled"],
			[Object.assign(new Error("refused"), { code: "paused" }), "paused"],
		];
		for (const [error, code] of cases) {
			expect(await rowOf(sponsored, () => Promise.reject(error))).toMatchObject(
				{ state: "failed", detail: error.message, code },
			);
		}
	});

	/** The row of chain 1 when one step of sending its operation fails. */
	const rowWhenSending = async (failing: string, error: Error) => {
		const { set } = runtimes({ 1: sponsored, 2: sponsored });
		const request = vi.mocked(set.runtimeFor(1).provider.request);
		const answer = request.getMockImplementation();
		request.mockImplementation((async (call: { method: string }) => {
			if (call.method === failing) throw error;
			return answer?.(call as never);
		}) as never);
		return (await apply(set)).progress[0];
	};

	it("names a sponsorship refusal met when the operation is sent by its reason", async () => {
		const row = await rowWhenSending(
			"eth_sendTransaction",
			new Error("could not send", {
				cause: new SponsorshipRefusedError("no balance left", {
					reason: "insufficient-balance",
					code: -32007,
				}),
			}),
		);
		expect(row).toMatchObject({
			state: "failed",
			code: "insufficient-balance",
		});
		expect(row).not.toHaveProperty("userOpHash");
	});

	it("keeps the hash of an operation whose confirmation could not be read", async () => {
		expect(
			await rowWhenSending(
				"waitForUserOperationReceipt",
				new Error("timed out"),
			),
		).toMatchObject({
			state: "failed",
			code: "network",
			userOpHash: "0xhash",
		});
	});

	it("carries none with a message written for the user", async () => {
		const stopped = await rowOf(sponsored, () =>
			Promise.reject(new OwnerChangeStopError("removed since")),
		);
		expect(stopped).toMatchObject({ state: "failed", detail: "removed since" });
		expect(stopped).not.toHaveProperty("code");
		const skipped = await rowOf(sponsored, async () => null);
		expect(skipped.state).toBe("skipped");
		expect(skipped).not.toHaveProperty("code");
		const ended = await rowOf({ state: "session-ended" });
		expect(ended).toMatchObject({ state: "failed" });
		expect(ended).not.toHaveProperty("code");
	});
});
