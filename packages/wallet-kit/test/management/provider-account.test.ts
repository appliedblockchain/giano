import { describe, expect, it, vi } from "vitest";
import { ensureAccount } from "../../src/management/apply-owner-change";
import { fakeRuntime } from "../support/fake-runtime";
import { bytesA, harness, WALLET } from "../support/management-harness";

describe("the account the provider holds", () => {
	/** A runtime whose provider holds `held`, and restores `restores` from the session. */
	function accountRuntime(held: string | null, restores: string | null) {
		let account: { address: string } | null = held ? { address: held } : null;
		const calls: string[] = [];
		const runtime = fakeRuntime({
			provider: {
				getSmartAccount: () => account,
				request: vi.fn(async ({ method }: { method: string }) => {
					calls.push(method);
					if (method === "giano_clearAccount") account = null;
					if (method === "giano_restoreAccount")
						account = restores ? { address: restores } : null;
					return null;
				}),
			},
		});
		return { runtime, calls };
	}

	it("keeps a cached account of the same wallet", async () => {
		const { runtime, calls } = accountRuntime(WALLET, WALLET);
		expect(await ensureAccount(runtime, WALLET)).toBe(true);
		expect(calls).toEqual([]);
	});

	it("drops a cached account of another wallet and restores the session's", async () => {
		const other = "0x00000000000000000000000000000000000000bb";
		const { runtime, calls } = accountRuntime(other, WALLET);
		expect(await ensureAccount(runtime, WALLET)).toBe(true);
		expect(calls).toEqual(["giano_clearAccount", "giano_restoreAccount"]);
	});

	it("refuses when the session restores another wallet than the one asked for", async () => {
		const other = "0x00000000000000000000000000000000000000bb";
		const { runtime } = accountRuntime(null, other);
		expect(await ensureAccount(runtime, WALLET)).toBe(false);
	});

	it("clears every runtime's account on logout and after a sign-in", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: true, owners: [bytesA] },
			},
		});
		await h.controller.load();
		await h.controller.logout();
		expect(h.events).toEqual(
			expect.arrayContaining(["logout", "clear:31337", "clear:31338"]),
		);
		h.events.length = 0;
		h.issueSession();
		await h.controller.signIn();
		expect(h.events).toEqual(
			expect.arrayContaining(["clear:31337", "clear:31338"]),
		);
	});

	it("creates a new wallet through a connect that asks for one", async () => {
		const h = harness({ session: null });
		const runtime = h.runtimeFor(31337) as unknown as {
			provider: { request: ReturnType<typeof vi.fn> };
		};
		await h.controller.createWallet();
		expect(runtime.provider.request).toHaveBeenCalledWith({
			method: "eth_requestAccounts",
			params: [{ connectChoice: "new" }],
		});
	});
});
