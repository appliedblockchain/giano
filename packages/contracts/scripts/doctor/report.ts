/** The checklist doctor prints: one ✓/⚠/✗ line per check, and whether any of them failed. */
import { redactRpcUrls } from "../../deploy/config";

// --- tiny ✓/⚠/✗ checklist reporter ---
export type Level = "ok" | "warn" | "fail" | "info";
const ICON: Record<Level, string> = {
	ok: "  ✓",
	warn: "  ⚠",
	fail: "  ✗",
	info: "  •",
};
let hadFailure = false;

/** The RPC in use, so no line ever prints more of it than its origin (a provider key hides in it). */
let rpcUrl: string | undefined;

/** The RPC in use, once `connect` has set it. */
export function rpcInUse(): string | undefined {
	return rpcUrl;
}

export function setRpcInUse(rpc: string): void {
	rpcUrl = rpc;
}

/** Whether any check reported a failure: the run's exit code. */
export function failed(): boolean {
	return hadFailure;
}

export function report(level: Level, label: string, detail?: string) {
	if (level === "fail") hadFailure = true;
	const line = `${ICON[level]} ${label}${detail ? `: ${detail}` : ""}`;
	// Provider errors can quote the request URL.
	console.log(redactRpcUrls(line, [rpcUrl]));
}

export function section(title: string) {
	console.log(`\n${title}`);
}
