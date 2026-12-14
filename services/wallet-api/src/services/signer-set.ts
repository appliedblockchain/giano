import type { FastifyBaseLogger } from "fastify";
import type { Address } from "viem";
import type { ChainServices } from "./chains.js";
import type { SponsorshipSigner } from "./sponsorship-signer.js";

/**
 * The signer-set check (OpenSpec `hsm-signing-keys`, design D4): is the sponsorship signer's address in
 * each sponsoring chain's paymaster signer set (`isSigner`)?
 *
 * The answer is kept on the chain's registry entry as `signerRegistered`: `true`, `false`, or unset while
 * unknown (the chain or the key service has not answered yet). It runs at boot and again on every pass
 * of the background prober, so it finds a chain or a key service that recovered, an address added to the
 * signer set after boot, and an address removed while wallet-api runs.
 *
 * The check never stops wallet-api. With `hsm`, the sponsorship service refuses on a chain whose value is
 * not `true` (`temporarily-unavailable`), and a missing address is logged at error level. With `local`,
 * it only warns: the dev and e2e stacks register their local signer in a provisioning step that may run
 * after wallet-api starts.
 *
 * Checks may overlap: the prober starts one per chain on every pass without waiting for the last, and a
 * slow `isSigner` read can outlast the probe interval. Only the answer of the latest check started on a
 * chain is kept, so a late `true` from before a signer was removed never replaces the newer `false`.
 */

export type SignerSetCheckOptions = {
	signer: SponsorshipSigner;
	kind: "hsm" | "local";
	log: Pick<FastifyBaseLogger, "info" | "warn" | "error">;
};

export type SignerSetCheck = (
	chains: readonly ChainServices[],
) => Promise<void>;

export function createSignerSetCheck({
	signer,
	kind,
	log,
}: SignerSetCheckOptions): SignerSetCheck {
	let loggedAddress: Address | undefined;
	// The number of the latest check started on each chain. An answer from an older check is dropped.
	const latestCheck = new Map<number, number>();

	async function checkChain(
		chain: ChainServices,
		address: Address,
		check: number,
	) {
		const { paymaster } = chain;
		if (!paymaster || !chain.sponsorship || chain.status !== "ready") return;
		let registered: boolean;
		try {
			registered = await paymaster.isSigner(address);
		} catch {
			// A read that fails says nothing about the signer set: the last answer stands, and the prober
			// reports the chain itself.
			return;
		}
		// A newer check started while this one waited: its answer is the current one, even if it failed.
		if (latestCheck.get(chain.chainId) !== check) return;
		const previous = chain.signerRegistered;
		chain.signerRegistered = registered;
		if (previous === registered) return;
		const context = {
			chainId: chain.chainId,
			paymaster: paymaster.address,
			address,
			signerKind: kind,
			keyId: signer.keyId,
		};
		if (registered) {
			log.info(
				context,
				"the sponsorship signer is in the paymaster's signer set",
			);
		} else if (kind === "hsm") {
			log.error(
				context,
				"ALERT: the sponsorship signer is not in the paymaster's signer set — sponsorship on this chain is refused until it is",
			);
		} else {
			log.warn(
				context,
				"the sponsorship signer is not in the paymaster's signer set yet — a local signer is not blocked, but the paymaster will reject its authorisations until it is",
			);
		}
	}

	return async (chains) => {
		const sponsoring = chains.filter(
			(chain) => chain.paymaster && chain.sponsorship,
		);
		if (sponsoring.length === 0) return;
		// Numbered before any wait, so the order is the order in which the checks were started.
		const checks = sponsoring.map((chain) => {
			const check = (latestCheck.get(chain.chainId) ?? 0) + 1;
			latestCheck.set(chain.chainId, check);
			return check;
		});
		let address: Address;
		try {
			address = await signer.address();
		} catch {
			// The key service is down: every value stays as it is, and `/readyz` reports the signer.
			return;
		}
		if (address !== loggedAddress) {
			loggedAddress = address;
			log.info(
				{ signerKind: kind, keyId: signer.keyId, address },
				"sponsorship signer",
			);
		}
		await Promise.all(
			sponsoring.map((chain, i) => checkChain(chain, address, checks[i] ?? 0)),
		);
	};
}
