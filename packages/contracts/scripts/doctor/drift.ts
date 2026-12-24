/** Whether the services still run the contracts the chain has (doctor-drift.ts). */
import { type DriftChain, driftLines, driftUrl } from "../doctor-drift";
import { report, section } from "./report";

/**
 * B5: wallet-api's own comparison of its registry and ledger with this chain's paymaster. The doctor
 * cannot see wallet-api's database, so it reads the comparison rather than repeating it, and fails
 * on drift in this deployment's own records (doctor-drift.ts says which).
 */
export async function checkDrift(
	flags: Record<string, string>,
	chainId: number,
): Promise<void> {
	section("Drift: wallet-api's records against the paymaster");
	// Its own variable: wallet-web's GIANO_WALLET_API_URL means something else (a relative /api).
	const api = flags["wallet-api"] ?? process.env.GIANO_DOCTOR_WALLET_API_URL;
	const token = process.env.GIANO_PLATFORM_SESSION;
	if (!api || !token) {
		report(
			"info",
			"drift not checked",
			"set GIANO_DOCTOR_WALLET_API_URL (or --wallet-api) and GIANO_PLATFORM_SESSION, a platform admin session token, to read GET /v1/platform/drift",
		);
		return;
	}
	let body: { chains: DriftChain[] };
	try {
		const response = await fetch(driftUrl(api), {
			headers: { authorization: `Bearer ${token}` },
			// A redirect would carry the token somewhere this run did not name.
			redirect: "error",
			signal: AbortSignal.timeout(15_000),
		});
		if (!response.ok) {
			report(
				"fail",
				"read the drift",
				`wallet-api answered ${response.status}${response.status === 401 ? " — the session token is missing, expired or not a platform admin's" : ""}`,
			);
			return;
		}
		body = (await response.json()) as { chains: DriftChain[] };
	} catch (error) {
		report("fail", "read the drift", (error as Error).message);
		return;
	}
	const chain = body.chains.find((entry) => entry.chainId === chainId);
	if (!chain) {
		report(
			"warn",
			"drift",
			`wallet-api does not sponsor chain ${chainId}, so it keeps no ledger to compare`,
		);
		return;
	}
	for (const line of driftLines(chain))
		report(line.level, line.label, line.detail);
}
