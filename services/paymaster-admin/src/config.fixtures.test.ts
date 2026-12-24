import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AdminConfig } from "./config";

/**
 * A deployment's fields are named in three places: the jq projection of this console's container
 * entrypoint (`docker/entrypoint.sh`), which decides what reaches `/config.json`; `config.ts`,
 * which reads it; and `paymasterAdminChainSectionSchema` in the contracts package. This holds the
 * first two together, and runs every `/config.json` the start-up fixtures render
 * (`scripts/spa-parity/fixtures/paymaster-admin`) through `config.ts`. The schema is held to the
 * entrypoint by `packages/paymaster-sdk/test/console-chain-section.test.ts`.
 */

const HERE = dirname(fileURLToPath(import.meta.url));
const ENTRYPOINT = readFileSync(join(HERE, "../docker/entrypoint.sh"), "utf8");
const CONFIG_SOURCE = readFileSync(join(HERE, "config.ts"), "utf8");
const FIXTURES = resolve(
	HERE,
	"../../../scripts/spa-parity/fixtures/paymaster-admin",
);

/** The entrypoint's projection: `{ name, chainId, …, walletRpcUrl: (…), … }`. */
function projection(): { shared: string[]; section: string[] } {
	const start = ENTRYPOINT.indexOf("| { name,");
	const end = ENTRYPOINT.indexOf("}", start);
	expect(start).toBeGreaterThan(0);
	const body = ENTRYPOINT.slice(start + 3, end);
	const [first, ...rest] = body.split("\n");
	return {
		// The fields a chain entry carries at its top, kept as they are.
		shared: first.split(",").flatMap((name) => name.trim() || []),
		// The console's own, read from the entry's `paymasterAdmin` section or spelled flat.
		section: rest.flatMap((line) => /^\s*(\w+):/.exec(line)?.[1] ?? []),
	};
}

/** Loads `rendered` as `/config.json`, through a fresh `config.ts` (it caches what it loaded). */
async function load(rendered: unknown): Promise<AdminConfig> {
	vi.resetModules();
	vi.stubGlobal("fetch", async () => ({
		ok: true,
		status: 200,
		json: async () => rendered,
	}));
	const { loadAdminConfig } = await import("./config");
	return loadAdminConfig();
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe("the fields of a deployment", () => {
	it("are the same in the entrypoint's projection and in config.ts", () => {
		const { shared, section } = projection();
		expect(shared).toEqual([
			"name",
			"chainId",
			"rpcUrl",
			"sponsorshipPaymaster",
			"nativeCurrency",
		]);
		expect(section).toHaveLength(7);
		// Every `.paymasterAdmin.<field>` the entrypoint reads is one of the section fields it keeps.
		expect(
			[
				...new Set(
					[...ENTRYPOINT.matchAll(/\.paymasterAdmin\.(\w+)/g)].map(
						([, field]) => field,
					),
				),
			].sort(),
		).toEqual([...section].sort());

		// What `toDeployment` reads off a raw deployment (`raw.<field>`) is what the entrypoint keeps.
		const from = CONFIG_SOURCE.indexOf("function toDeployment(");
		const to = CONFIG_SOURCE.indexOf("\n}\n", from);
		const read = new Set(
			[...CONFIG_SOURCE.slice(from, to).matchAll(/\braw\.(\w+)/g)].map(
				([, field]) => field,
			),
		);
		expect([...read].sort()).toEqual([...shared, ...section].sort());
	});

	it("are each read by config.ts when the section sets every one", async () => {
		const delays = {
			minDelay: 300,
			upgradeToAndCall: 3600,
			grantRole: 3600,
			revokeRole: 3600,
			renounceRole: 3600,
			setTenantWithdrawAddress: 3600,
			setDefaultFee: 3600,
			setTenantFee: 3600,
		};
		const rendered = {
			name: "Base Sepolia",
			chainId: 84532,
			rpcUrl: "/rpc/84532",
			sponsorshipPaymaster: "0x00000000000000000000000000000000000000bb",
			nativeCurrency: { symbol: "TST", decimals: 6 },
			walletRpcUrl: "https://sepolia.base.org",
			timelockAddress: "0x00000000000000000000000000000000000000A1",
			timelockDelays: delays,
			explorerUrl: "https://explorer.example/",
			writeGasLimit: "1000000",
			addresses: {
				"0x00000000000000000000000000000000000000C3": {
					label: "Treasury",
					kind: "safe",
				},
			},
			refreshSeconds: 20,
		};
		const { shared, section } = projection();
		expect(Object.keys(rendered).sort()).toEqual(
			[...shared, ...section].sort(),
		);

		const config = await load({ deployments: [rendered], platformApi: true });
		expect(config).toEqual({
			platformApi: true,
			deployments: [
				{
					...rendered,
					explorerUrl: "https://explorer.example",
					writeGasLimit: 1_000_000n,
					addresses: {
						"0x00000000000000000000000000000000000000c3": {
							label: "Treasury",
							kind: "safe",
						},
					},
				},
			],
		});
	});
});

describe("the /config.json each start-up fixture renders", () => {
	type Rendered = {
		deployments?: Record<string, unknown>[];
		platformApi?: boolean;
	};
	const fixtures = readdirSync(FIXTURES)
		.sort()
		.map((name) => ({
			name,
			expected: JSON.parse(
				readFileSync(join(FIXTURES, name, "expected.json"), "utf8"),
			) as { exit: number; config?: Rendered | null },
		}));

	it("covers the fixtures that start, and the shared chain document among them", () => {
		const started = fixtures.filter(({ expected }) => expected.exit === 0);
		expect(started.length).toBeGreaterThan(0);
		expect(started.map(({ name }) => name)).toContain("shared-chain-document");
		for (const { name, expected } of started)
			expect(expected.config?.deployments?.length, name).toBeGreaterThan(0);
	});

	for (const { name, expected } of fixtures) {
		const rendered = expected.config;
		if (expected.exit !== 0 || !rendered?.deployments) continue;

		it(`${name}: loads through config.ts, with only fields the entrypoint keeps`, async () => {
			const { shared, section } = projection();
			const kept = new Set([...shared, ...section]);
			for (const deployment of rendered.deployments ?? [])
				for (const field of Object.keys(deployment))
					expect(kept.has(field), `${name}: ${field}`).toBe(true);

			const config = await load(rendered);
			expect(config.platformApi).toBe(rendered.platformApi === true);
			expect(
				config.deployments.map(({ chainId, rpcUrl, refreshSeconds }) => ({
					chainId,
					rpcUrl,
					refreshSeconds,
				})),
			).toEqual(
				(rendered.deployments ?? []).map((deployment) => ({
					chainId: Number(deployment.chainId),
					rpcUrl: deployment.rpcUrl,
					refreshSeconds: deployment.refreshSeconds,
				})),
			);
		});
	}
});

// The single-deployment shape (chainId, rpcUrl, … at the top level) was removed in 10.0.0: a
// console for one chain declares a list of one.
describe("a /config.json without a deployments list", () => {
	it("is refused when it spells one deployment flat", async () => {
		await expect(
			load({
				chainId: 8453,
				rpcUrl: "/rpc/8453",
				environmentLabel: "Base",
				refreshSeconds: 15,
			}),
		).rejects.toThrow(/no deployments.*GIANO_DEPLOYMENTS/);
	});

	it("is refused when the list is empty or missing", async () => {
		await expect(load({ deployments: [] })).rejects.toThrow(/no deployments/);
		await expect(load({ platformApi: true })).rejects.toThrow(/no deployments/);
	});

	it("loads a list of one", async () => {
		const config = await load({
			deployments: [{ chainId: 8453, rpcUrl: "/rpc/8453" }],
		});
		expect(config.deployments).toEqual([
			expect.objectContaining({
				name: "chain 8453",
				chainId: 8453,
				rpcUrl: "/rpc/8453",
				refreshSeconds: 15,
			}),
		]);
	});
});
