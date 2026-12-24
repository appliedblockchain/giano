import assert from "node:assert";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
	sponsorshipDecisions,
	sponsorshipSettlements,
	tenantSponsorshipHistory,
	tenants,
	tenantTxMappingsHistory,
} from "../src/db/schema.js";
import {
	BadCursorError,
	decodeCursor,
	encodeCursor,
	pageOf,
} from "../src/http/pagination.js";
import {
	ADMIN_KEY,
	startTestStack,
	stopTestStack,
	TENANT_A,
	type TestContext,
} from "./setup.js";

/**
 * The paging contract of the tenant admin's list and history endpoints (openspec list-pagination):
 * `limit` and `cursor` in, `nextCursor` out, newest first, no entry skipped or repeated. The platform
 * histories are covered in their own files, the rules and rule events in sponsorship-rules-api.
 */

const CHAIN = 31337;
const TOKEN = "0x3333333333333333333333333333333333333333";

let ctx: TestContext;
let tenantId: string;

beforeAll(async () => {
	ctx = await startTestStack();
	const rows = await ctx.db
		.select({ id: tenants.id, slug: tenants.slug })
		.from(tenants);
	const row = rows.find((r) => r.slug === TENANT_A.slug);
	assert(row, "expected tenant A to exist");
	tenantId = row.id;
}, 120_000);

afterAll(async () => {
	if (ctx) await stopTestStack(ctx);
});

const get = (url: string) =>
	ctx.app.inject({
		method: "GET",
		url,
		headers: { authorization: `Bearer ${ADMIN_KEY}` },
	});

/** Reads every page of `path` with `limit`, returning the entries under `field` and the page sizes. */
async function readAll<Entry>(path: string, field: string, limit: number) {
	const entries: Entry[] = [];
	const sizes: number[] = [];
	let cursor: string | null = null;
	do {
		const sep = path.includes("?") ? "&" : "?";
		const res = await get(
			`${path}${sep}limit=${limit}${cursor ? `&cursor=${cursor}` : ""}`,
		);
		expect(res.statusCode).toBe(200);
		const body = res.json() as Record<string, unknown> & {
			nextCursor: string | null;
		};
		expect(body).toHaveProperty("nextCursor");
		const page = body[field] as Entry[];
		entries.push(...page);
		sizes.push(page.length);
		cursor = body.nextCursor;
	} while (cursor && sizes.length < 50);
	expect(cursor).toBeNull();
	return { entries, sizes };
}

const at = (seconds: number) =>
	new Date(Date.parse("2026-03-01T00:00:00.000Z") + seconds * 1000);

describe("the cursor", () => {
	it("round-trips a position, for a uuid and for a text tiebreak", () => {
		const uuid = {
			at: "2026-03-01T00:00:00.123456Z",
			key: "0b1f7f1e-3c0a-4a53-9d5e-6f0d3c2b1a00",
		};
		expect(decodeCursor(encodeCursor(uuid))).toEqual(uuid);
		const text = { at: uuid.at, key: `0x${"ab".repeat(32)}` };
		expect(decodeCursor(encodeCursor(text), "text")).toEqual(text);
	});

	it("refuses what this API did not return", () => {
		for (const bad of [
			"not-a-cursor",
			"",
			encodeCursor({ at: "2026-03-01", key: "x" }),
			// a text tiebreak where a uuid is compared: it would be a database error, not a page
			encodeCursor({ at: "2026-03-01T00:00:00.123456Z", key: "0xabc" }),
			Buffer.from("2026-03-01T00:00:00.123456Z|a|b").toString("base64url"),
		])
			expect(() => decodeCursor(bad), bad).toThrow(BadCursorError);
	});

	it("gives a next cursor only when a further row exists", () => {
		const position = (n: number) => ({ at: `t${n}`, key: `k${n}` });
		expect(pageOf([1, 2, 3], 2, position)).toEqual({
			page: [1, 2],
			nextCursor: encodeCursor(position(2)),
		});
		expect(pageOf([1, 2], 2, position)).toEqual({
			page: [1, 2],
			nextCursor: null,
		});
		expect(pageOf([], 2, position)).toEqual({ page: [], nextCursor: null });
	});
});

describe("GET /v1/admin/sponsorship/history", () => {
	it("reaches the second page and ends with nextCursor null", async () => {
		// Two of the five share a timestamp, as two writes of one transaction would.
		const inserted = await ctx.db
			.insert(tenantSponsorshipHistory)
			.values(
				[0, 1, 1, 2, 3].map((seconds, n) => ({
					tenantId,
					chainId: CHAIN,
					config: { enabled: false, n },
					createdAt: at(seconds),
				})),
			)
			.returning({ id: tenantSponsorshipHistory.id });
		const { entries, sizes } = await readAll<{ id: string; createdAt: string }>(
			"/v1/admin/sponsorship/history?chainId=31337",
			"revisions",
			2,
		);
		expect(sizes).toEqual([2, 2, 1]);
		expect(entries.map((e) => e.id).sort()).toEqual(
			inserted.map((row) => row.id).sort(),
		);
		expect(entries.map((e) => e.createdAt)).toEqual(
			[...entries.map((e) => e.createdAt)].sort().reverse(),
		);
	});
});

describe("GET /v1/admin/sponsorship/decisions", () => {
	it("reaches the second page, with the outcome filter kept across pages", async () => {
		await ctx.db.insert(sponsorshipDecisions).values(
			[0, 1, 2, 3, 4, 5].map((seconds) => ({
				tenantId,
				chainId: CHAIN,
				method: "data" as const,
				sender: TOKEN,
				outcome:
					seconds % 2 === 0 ? ("allowed" as const) : ("refused" as const),
				reason: seconds % 2 === 0 ? null : "contract-not-allowed",
				createdAt: at(seconds),
			})),
		);
		const all = await readAll<{ id: string; outcome: string }>(
			"/v1/admin/sponsorship/decisions?chainId=31337",
			"decisions",
			4,
		);
		expect(all.sizes).toEqual([4, 2]);
		expect(new Set(all.entries.map((e) => e.id)).size).toBe(6);

		const refused = await readAll<{ id: string; outcome: string }>(
			"/v1/admin/sponsorship/decisions?chainId=31337&outcome=refused",
			"decisions",
			2,
		);
		expect(refused.sizes).toEqual([2, 1]);
		expect(refused.entries.every((e) => e.outcome === "refused")).toBe(true);
	});
});

describe("GET /v1/admin/sponsorship/spend", () => {
	const hash = (n: number) => `0x${n.toString(16).padStart(64, "0")}`;

	it("returns each settlement once when two with the same observation time fall on a page boundary", async () => {
		// Five settlements, the middle three observed at the same instant: with pages of two, a
		// boundary falls inside that group whichever way the tie is broken.
		await ctx.db.insert(sponsorshipSettlements).values(
			[0, 1, 1, 1, 2].map((seconds, n) => ({
				chainId: CHAIN,
				useropHash: hash(n + 1),
				tenantId,
				sender: TOKEN,
				gasCostWei: "100",
				feeWei: "10",
				overheadWei: "1",
				totalWei: "111",
				success: true,
				blockNumber: BigInt(100 + n),
				logIndex: 0,
				observedAt: at(seconds),
			})),
		);
		const { entries, sizes } = await readAll<{
			useropHash: string;
			observedAt: string;
		}>("/v1/admin/sponsorship/spend?chainId=31337", "settlements", 2);
		expect(sizes).toEqual([2, 2, 1]);
		expect(entries.map((e) => e.useropHash).sort()).toEqual(
			[1, 2, 3, 4, 5].map(hash),
		);
		// newest first, and the tie broken by the operation hash, descending
		expect(entries.map((e) => e.useropHash)).toEqual([5, 4, 3, 2, 1].map(hash));

		// the totals cover every settlement on every page
		const page = (
			await get("/v1/admin/sponsorship/spend?chainId=31337&limit=2")
		).json() as {
			totals: { count: number; totalWei: string };
		};
		expect(page.totals).toMatchObject({ count: 5, totalWei: "555" });
	});

	it("no longer accepts before", async () => {
		const res = await get(
			"/v1/admin/sponsorship/spend?chainId=31337&before=2026-03-01T00:00:00.000Z",
		);
		expect(res.statusCode).toBe(400);
		expect(res.json()).toMatchObject({ error: "validation" });
		expect(JSON.stringify(res.json())).toContain("before");
	});
});

describe("GET /v1/admin/tx-mappings/history", () => {
	it("reaches the second page and ends with nextCursor null", async () => {
		const inserted = await ctx.db
			.insert(tenantTxMappingsHistory)
			.values(
				[0, 1, 1].map((seconds) => ({
					tenantId,
					chainId: CHAIN,
					contract: TOKEN,
					action: "delete",
					createdAt: at(seconds),
				})),
			)
			.returning({ id: tenantTxMappingsHistory.id });
		const { entries, sizes } = await readAll<{ id: string }>(
			"/v1/admin/tx-mappings/history?chainId=31337",
			"revisions",
			2,
		);
		expect(sizes).toEqual([2, 1]);
		expect(entries.map((e) => e.id).sort()).toEqual(
			inserted.map((row) => row.id).sort(),
		);
	});
});

describe("every paged tenant endpoint", () => {
	const paged = [
		"/v1/admin/sponsorship/rules",
		"/v1/admin/sponsorship/rules/events",
		"/v1/admin/sponsorship/history",
		"/v1/admin/sponsorship/spend",
		"/v1/admin/sponsorship/decisions",
		"/v1/admin/tx-mappings/history",
	];

	it("refuses a malformed cursor with 400 validation", async () => {
		for (const path of paged) {
			const res = await get(`${path}?chainId=${CHAIN}&cursor=not-a-cursor`);
			expect(res.statusCode, path).toBe(400);
			expect(res.json(), path).toMatchObject({ error: "validation" });
		}
	});

	it("refuses a limit outside its range with 400 validation", async () => {
		for (const path of paged)
			for (const limit of ["0", "100000", "abc"]) {
				const res = await get(`${path}?chainId=${CHAIN}&limit=${limit}`);
				expect(res.statusCode, `${path} ${limit}`).toBe(400);
				expect(res.json(), path).toMatchObject({ error: "validation" });
			}
	});

	it("refuses the former before parameter by name", async () => {
		for (const path of paged) {
			const res = await get(
				`${path}?chainId=${CHAIN}&before=00000000-0000-4000-8000-000000000000`,
			);
			expect(res.statusCode, path).toBe(400);
			expect(res.json(), path).toMatchObject({ error: "validation" });
			expect(JSON.stringify(res.json()), path).toContain("before");
		}
	});

	it("always answers a nextCursor field", async () => {
		for (const path of paged) {
			const res = await get(`${path}?limit=1&chainId=${CHAIN}`);
			expect(res.statusCode, path).toBe(200);
			expect(res.json(), path).toHaveProperty("nextCursor");
		}
	});
});
