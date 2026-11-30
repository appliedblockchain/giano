import { formatUnits } from "viem";

type Attrs = Record<string, unknown>;

/** A tiny element builder: attributes, `on*` handlers, `data-*` and children. */
export function h<K extends keyof HTMLElementTagNameMap>(
	tag: K,
	attrs: Attrs = {},
	...children: (Node | string | null | undefined | false)[]
): HTMLElementTagNameMap[K] {
	const element = document.createElement(tag);
	for (const [key, value] of Object.entries(attrs)) {
		if (value === undefined || value === null || value === false) continue;
		if (key.startsWith("on") && typeof value === "function")
			element.addEventListener(
				key.slice(2).toLowerCase(),
				value as EventListener,
			);
		else if (key === "className") element.className = String(value);
		else if (key in element && !key.includes("-"))
			(element as unknown as Record<string, unknown>)[key] = value;
		else element.setAttribute(key, String(value));
	}
	for (const child of children)
		if (child !== null && child !== undefined && child !== false)
			element.append(child);
	return element;
}

export const short = (value: string, keep = 6) =>
	value.length > 2 * keep + 2
		? `${value.slice(0, keep + 2)}…${value.slice(-keep)}`
		: value;

export const dollars = (raw: string | bigint) =>
	`${Number(formatUnits(BigInt(raw), 6)).toLocaleString("en", { maximumFractionDigits: 2 })} dUSD`;

export type LogKind = "ok" | "error" | "info";

/**
 * Every outcome is shown in the activity list and written to the console, so a run can be read
 * back from either.
 */
export function logActivity(kind: LogKind, title: string, detail?: string) {
	const list = document.querySelector<HTMLOListElement>("#activity");
	const line = `[escrow-market] ${title}${detail ? ` — ${detail}` : ""}`;
	if (kind === "error") console.error(line);
	else console.log(line);
	list?.prepend(
		h(
			"li",
			{ className: `log log-${kind}`, "data-kind": kind },
			h("span", { className: "log-time" }, new Date().toLocaleTimeString()),
			h("span", { className: "log-title" }, title),
			detail ? h("span", { className: "log-detail" }, detail) : null,
		),
	);
}

/** Disables a button while its action runs, and logs a failure instead of losing it. */
export async function guarded(
	button: HTMLButtonElement,
	action: () => Promise<unknown>,
) {
	button.disabled = true;
	try {
		await action();
	} catch (error) {
		logActivity("error", (error as Error).message);
	} finally {
		button.disabled = false;
	}
}

export const storage = {
	get(key: string) {
		try {
			return localStorage.getItem(key);
		} catch {
			return null;
		}
	},
	set(key: string, value: string | null) {
		try {
			if (value === null) localStorage.removeItem(key);
			else localStorage.setItem(key, value);
		} catch {
			// private window or blocked storage: the session simply does not persist
		}
	},
};
