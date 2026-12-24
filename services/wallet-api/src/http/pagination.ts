import { type AnyColumn, type SQL, sql } from "drizzle-orm";
import { z } from "zod";
import { ApiError } from "../errors.js";

/**
 * The paging contract of every list and history endpoint (openspec list-pagination): `limit` and
 * `cursor` in, `nextCursor` out, newest first.
 *
 * A cursor is the position of the last entry a page returned: its time and a tiebreak, the row's id
 * or, for a table without one, another column that is unique among rows of the same time. It is
 * opaque to a client: base64url of `<time, to the microsecond>|<tiebreak>`. The time is Postgres's
 * own, to the microsecond: a JS Date keeps milliseconds only, and rows written in one transaction
 * share a timestamp, so a millisecond cursor would skip them.
 *
 * A cursor names a position, not a row, so it stays usable after its row is deleted, and one
 * returned for another filter (another chain, another tenant) reads the entries of the request's own
 * filter that are older than the position.
 */

/** A `cursor` this API did not return: a 400 the error handler answers. */
export class BadCursorError extends ApiError {
	constructor() {
		super(400, "validation", "cursor is not one this API returned");
		this.name = "BadCursorError";
	}
}

export type CursorPosition = { at: string; key: string };

const CURSOR_AT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;

/** What the tiebreak of a cursor must look like, by the type of the column it is compared with. */
const TIEBREAK = {
	uuid: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
	text: /^[^|]+$/,
} as const;

export type TiebreakKind = keyof typeof TIEBREAK;

export function encodeCursor(position: CursorPosition): string {
	return Buffer.from(`${position.at}|${position.key}`).toString("base64url");
}

/** The position a cursor names. Throws BadCursorError for a string this API did not return. */
export function decodeCursor(
	cursor: string,
	kind: TiebreakKind = "uuid",
): CursorPosition {
	const [at, key, extra] = Buffer.from(cursor, "base64url")
		.toString("utf8")
		.split("|");
	if (extra !== undefined || !at || !key) throw new BadCursorError();
	if (!CURSOR_AT.test(at) || !TIEBREAK[kind].test(key))
		throw new BadCursorError();
	return { at, key };
}

/** A row's time as the cursor carries it: UTC, to the microsecond. Select it beside the row. */
export const cursorAt = (column: AnyColumn): SQL<string> =>
	sql<string>`to_char(${column} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`;

/**
 * The condition "older than the cursor's position" on `(time, tiebreak)`, or undefined without a
 * cursor. Order the query by both columns, descending.
 */
export function olderThanCursor(
	time: AnyColumn,
	tiebreak: AnyColumn,
	cursor: string | undefined,
	kind: TiebreakKind = "uuid",
): SQL | undefined {
	if (cursor === undefined) return undefined;
	const { at, key } = decodeCursor(cursor, kind);
	return kind === "uuid"
		? sql`(${time}, ${tiebreak}) < (${at}::timestamptz, ${key}::uuid)`
		: sql`(${time}, ${tiebreak}) < (${at}::timestamptz, ${key})`;
}

/**
 * One page out of `limit + 1` rows read newest first: the first `limit` rows, and the cursor of the
 * last one when a further row exists.
 */
export function pageOf<Row>(
	rows: Row[],
	limit: number,
	position: (row: Row) => CursorPosition,
): { page: Row[]; nextCursor: string | null } {
	const page = rows.slice(0, limit);
	const last = page[page.length - 1];
	return {
		page,
		nextCursor:
			rows.length > limit && last !== undefined
				? encodeCursor(position(last))
				: null,
	};
}

/**
 * The `limit` and `cursor` query parameters of a paged endpoint. Spread it into a strict query
 * object, so a parameter the endpoint does not have (the former `before`) is refused by name.
 */
export const pageQueryFields = (limits: { max: number; default: number }) => ({
	limit: z.coerce.number().int().min(1).max(limits.max).default(limits.default),
	cursor: z.string().optional(),
});

/** `nextCursor` in a paged response: the cursor of the next page, or null on the last one. */
export const nextCursorSchema = z.string().nullable();
