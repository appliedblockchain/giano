import { describe, expect, it, vi } from "vitest";
import { createGianoConnector } from "../src/connector";

const ACCOUNTS = [
	"0x1111111111111111111111111111111111111111",
	"0x2222222222222222222222222222222222222222",
] as const;

function build() {
	const request = vi.fn(async ({ method }: { method: string }) => {
		if (method === "eth_requestAccounts") return ACCOUNTS;
		if (method === "eth_chainId") return "0x7a69";
		throw new Error(`unexpected ${method}`);
	});
	const provider = { request, on: () => {}, removeListener: () => {} };
	// The connector uses nothing of wagmi's config.
	const connector = createGianoConnector({ provider })({} as never);
	return { connector, request };
}

describe("the wagmi connector", () => {
	it("reports atomic batches for each account when wagmi connects with capabilities", async () => {
		const { connector } = build();
		await expect(
			connector.connect({ withCapabilities: true }),
		).resolves.toEqual({
			accounts: ACCOUNTS.map((address) => ({
				address,
				capabilities: { atomic: { status: "supported" } },
			})),
			chainId: 31337,
		});
	});

	it("returns plain addresses when wagmi connects without capabilities", async () => {
		const { connector } = build();
		await expect(connector.connect()).resolves.toEqual({
			accounts: ACCOUNTS,
			chainId: 31337,
		});
		await expect(
			connector.connect({ withCapabilities: false }),
		).resolves.toEqual({ accounts: ACCOUNTS, chainId: 31337 });
	});

	it("hands wagmi the provider itself, so wallet_sendCalls and the status methods are the provider's", async () => {
		const { connector, request } = build();
		const provider = await connector.getProvider();
		expect(provider.request).toBe(request);
	});
});
