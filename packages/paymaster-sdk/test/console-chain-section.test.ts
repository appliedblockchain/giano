import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { paymasterAdminChainSectionSchema } from "@appliedblockchain/giano-contracts";
import { describe, expect, it } from "vitest";

/**
 * The admin console's section of a chain entry is defined three times: the jq projection of the
 * console's container entrypoint, the validators in the console's `config.ts`, and
 * `paymasterAdminChainSectionSchema` in the contracts package. Nothing runs the schema, so only a
 * test keeps it true. This one holds it to the entrypoint and to the start-up fixtures; the
 * console's own `config.fixtures.test.ts` holds `config.ts` to the same two.
 *
 * It lives here because this package's tests can import the schema and read the repository; the
 * console cannot import the contracts package.
 */

const REPOSITORY = resolve(__dirname, "../../..");
const ENTRYPOINT = join(
	REPOSITORY,
	"services/paymaster-admin/docker/entrypoint.sh",
);
const FIXTURES = join(
	REPOSITORY,
	"scripts/spa-parity/fixtures/paymaster-admin",
);

/** The fields the entrypoint reads from an entry's `paymasterAdmin` section. */
const sectionFieldsRead = (): string[] => [
	...new Set(
		[
			...readFileSync(ENTRYPOINT, "utf8").matchAll(/\.paymasterAdmin\.(\w+)/g),
		].map(([, field]) => field),
	),
];

/** Every `paymasterAdmin` section the fixtures hand the entrypoint in `GIANO_DEPLOYMENTS`. */
function fixtureSections(): { fixture: string; section: unknown }[] {
	const sections: { fixture: string; section: unknown }[] = [];
	for (const fixture of readdirSync(FIXTURES).sort()) {
		const env = JSON.parse(
			readFileSync(join(FIXTURES, fixture, "env.json"), "utf8"),
		) as { GIANO_DEPLOYMENTS?: string };
		let entries: unknown;
		try {
			entries = JSON.parse(env.GIANO_DEPLOYMENTS ?? "[]");
		} catch {
			continue; // The malformed-JSON fixture: the entrypoint refuses it before any section.
		}
		if (!Array.isArray(entries)) continue;
		for (const entry of entries as { paymasterAdmin?: unknown }[])
			if (entry.paymasterAdmin !== undefined)
				sections.push({ fixture, section: entry.paymasterAdmin });
	}
	return sections;
}

describe("paymasterAdminChainSectionSchema", () => {
	it("has exactly the fields the console's entrypoint reads from the section", () => {
		const read = sectionFieldsRead();
		expect(read).toHaveLength(7);
		expect(Object.keys(paymasterAdminChainSectionSchema.shape).sort()).toEqual(
			[...read].sort(),
		);
	});

	it("accepts every section in the start-up fixtures", () => {
		const sections = fixtureSections();
		// At least the shared chain document, which is the fixture the section exists for.
		expect(sections.map(({ fixture }) => fixture)).toContain(
			"shared-chain-document",
		);
		for (const { fixture, section } of sections)
			expect(
				paymasterAdminChainSectionSchema.safeParse(section).success,
				fixture,
			).toBe(true);
	});

	it("accepts a section with every field, as the console reads them", () => {
		const section = {
			walletRpcUrl: "https://rpc.example",
			timelockAddress: "0x00000000000000000000000000000000000000A1",
			timelockDelays: { minDelay: 300, setDefaultFee: 3600 },
			explorerUrl: "https://explorer.example",
			writeGasLimit: "1000000",
			addresses: {
				"0x00000000000000000000000000000000000000C3": {
					label: "Treasury",
					kind: "safe",
				},
			},
			refreshSeconds: 20,
		};
		expect(Object.keys(section).sort()).toEqual(sectionFieldsRead().sort());
		expect(paymasterAdminChainSectionSchema.parse(section)).toEqual(section);
		expect(
			paymasterAdminChainSectionSchema.parse({
				...section,
				writeGasLimit: 1_000_000,
			}).writeGasLimit,
		).toBe(1_000_000);
	});

	it("accepts an empty section, and refuses a field the entrypoint would drop", () => {
		expect(paymasterAdminChainSectionSchema.parse({})).toEqual({});
		expect(
			paymasterAdminChainSectionSchema.safeParse({ bundlerUrl: "https://x" })
				.success,
		).toBe(false);
	});
});
