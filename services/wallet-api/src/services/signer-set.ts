import type { FastifyBaseLogger } from "fastify";
import type { ChainServices } from "./chains.js";
import type {
	ActiveSigner,
	SignerResolution,
	SignerSource,
} from "./sponsorship-signer.js";

/**
 * The signer-set check (OpenSpec `hsm-signing-keys`, design D4): is the active sponsorship signer's
 * address in each sponsoring chain's paymaster signer set (`isSigner`)?
 *
 * The answer is kept on the chain's registry entry as `signerSet`: `true` or `false`, for one signer
 * key (`ActiveSigner.setKey`), or unset while unknown. The key is the stored signer's version, or the
 * replica's own address where the environment chooses the signer. A result never applies to another
 * key, even one with the same address: after a switch from A to B and back to A, a result for A from
 * before the switches is not used.
 *
 * It runs at boot and again on every pass of the background prober, with the signer the row names at
 * the time of the pass. So it finds a chain or a key service that recovered, an address added to the
 * signer set after boot, and an address removed while wallet-api runs. A sponsorship request that finds
 * no result for its signer's key checks the chain itself ({@link SignerSet.ensure}), with one shared
 * check for each chain and key, so a replica that did not write a switch does not refuse sponsorship
 * until its next prober pass.
 *
 * The check never stops wallet-api. With `hsm`, the sponsorship service refuses on a chain whose value
 * is not `true` (`temporarily-unavailable`), and a missing address is logged at error level. With
 * `local`, it only warns: the dev and e2e stacks register their local signer in a provisioning step that
 * may run after wallet-api starts.
 *
 * Checks may overlap: the prober starts one per chain on every pass without waiting for the last, and a
 * slow `isSigner` read can outlast the probe interval. Each check is numbered when it starts, and its
 * answer is kept only if no check of the same or a newer key that started later has answered (or
 * failed), and no check of a newer key has. So a late `true` from before a signer was removed never
 * replaces the newer `false`, an answer for an older version never replaces a newer version's, and reads
 * that are always slower than the interval, but answer in order, still update the value every time.
 */

export type SignerSetCheckOptions = {
	/** The active signer, resolved for each check. */
	signer: SignerSource;
	log: Pick<FastifyBaseLogger, "info" | "warn" | "error">;
};

/** The identity a result is kept for. */
type SignerKey = Pick<
	ActiveSigner,
	"address" | "kind" | "setKey" | "rank" | "signer"
>;

export type SignerSet = {
	/** Checks the given chains for the active signer, at boot and on every prober pass. */
	check: (chains: readonly ChainServices[]) => Promise<void>;
	/**
	 * The chain's result for this signer: the kept one, or else one check of the chain, shared by every
	 * request on the same chain and key. Undefined when the chain did not answer.
	 */
	ensure: (
		chain: ChainServices,
		signer: SignerKey,
	) => Promise<boolean | undefined>;
	/**
	 * Numbers a check that runs elsewhere, when it starts: a switch's own check (design D5). Take the
	 * number before the read, and give it to {@link SignerSet.record}, so the result is ordered by when
	 * its read started, as every other check is.
	 */
	reserve: (chain: ChainServices) => number;
	/**
	 * Keeps a result read elsewhere: a switch's own check, before it stored the new version (design D5).
	 * `check` is the number {@link SignerSet.reserve} gave before the read. A newer check of the same
	 * version that started after it and has already answered is not replaced.
	 */
	record: (
		chain: ChainServices,
		signer: SignerKey,
		registered: boolean,
		check: number,
	) => void;
};

export function createSignerSetCheck({
	signer: source,
	log,
}: SignerSetCheckOptions): SignerSet {
	let loggedKey: string | undefined;
	// Per chain: the number of the latest check started, and the (rank, number) of the latest check that
	// answered or failed.
	const started = new Map<number, number>();
	const settled = new Map<number, { rank: number; check: number }>();
	const inFlight = new Map<string, Promise<boolean | undefined>>();

	const nextCheck = (chainId: number) => {
		const check = (started.get(chainId) ?? 0) + 1;
		started.set(chainId, check);
		return check;
	};

	/** Keeps an answer, or nothing for a failed read, unless a later or newer check has settled. */
	function settle(
		chain: ChainServices,
		active: SignerKey,
		check: number,
		registered: boolean | undefined,
	) {
		const last = settled.get(chain.chainId);
		if (
			last &&
			(active.rank < last.rank ||
				(active.rank === last.rank && check <= last.check))
		)
			return;
		settled.set(chain.chainId, { rank: active.rank, check });
		// A read that fails says nothing about the signer set: the last answer stands, and the prober
		// reports the chain itself.
		if (registered === undefined) return;
		const previous =
			chain.signerSet?.key === active.setKey
				? chain.signerSet.registered
				: undefined;
		chain.signerSet = {
			key: active.setKey,
			rank: active.rank,
			registered,
		};
		if (previous === registered) return;
		const context = {
			chainId: chain.chainId,
			paymaster: chain.paymaster?.address,
			address: active.address,
			signerKind: active.kind,
			keyId: active.signer.keyId,
		};
		if (registered) {
			log.info(
				context,
				"the sponsorship signer is in the paymaster's signer set",
			);
		} else if (active.kind === "hsm") {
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

	async function checkChain(
		chain: ChainServices,
		active: SignerKey,
		check: number,
	) {
		const { paymaster } = chain;
		if (!paymaster || !chain.sponsorship || chain.status !== "ready") return;
		let registered: boolean | undefined;
		try {
			registered = await paymaster.isSigner(active.address);
		} catch {
			registered = undefined;
		}
		settle(chain, active, check, registered);
	}

	const kept = (chain: ChainServices, active: SignerKey) =>
		chain.signerSet?.key === active.setKey
			? chain.signerSet.registered
			: undefined;

	return {
		async check(chains) {
			const sponsoring = chains.filter(
				(chain) => chain.paymaster && chain.sponsorship,
			);
			if (sponsoring.length === 0) return;
			// Numbered before any wait, so the order is the order in which the checks were started.
			const checks = sponsoring.map((chain) => nextCheck(chain.chainId));
			// The check never throws (the prober calls it with no catch). A source that throws, like one that
			// gives no signer, leaves every value as it is.
			let active: SignerResolution;
			try {
				active = await source();
			} catch (error) {
				log.warn(
					{ error: error instanceof Error ? error.message : String(error) },
					"the signer-set check could not resolve the sponsorship signer: every chain keeps its last answer",
				);
				return;
			}
			// No stored signer, or the key service or the database is down: every value stays as it is, and
			// `/readyz` reports the signer.
			if (!active.ok) return;
			if (active.setKey !== loggedKey) {
				loggedKey = active.setKey;
				log.info(
					{
						signerKind: active.kind,
						keyId: active.signer.keyId,
						address: active.address,
					},
					"sponsorship signer",
				);
			}
			await Promise.all(
				sponsoring.map((chain, i) => checkChain(chain, active, checks[i] ?? 0)),
			);
		},

		ensure(chain, active) {
			const known = kept(chain, active);
			if (known !== undefined) return Promise.resolve(known);
			const key = `${chain.chainId}:${active.setKey}`;
			let pending = inFlight.get(key);
			if (!pending) {
				const check = nextCheck(chain.chainId);
				pending = checkChain(chain, active, check)
					.then(() => kept(chain, active))
					.finally(() => inFlight.delete(key));
				inFlight.set(key, pending);
			}
			return pending;
		},

		reserve(chain) {
			return nextCheck(chain.chainId);
		},

		record(chain, active, registered, check) {
			settle(chain, active, check, registered);
		},
	};
}
