import type { GianoWalletProvider } from "@appliedblockchain/giano-connector";
import {
	createContext,
	type ReactNode,
	useCallback,
	useContext,
	useEffect,
	useMemo,
	useReducer,
	useRef,
} from "react";
import {
	type ChainConfig,
	CONNECTOR_VERSION,
	type RuntimeConfig,
} from "../config";
import { ChainRegistry, type ProviderOptions } from "../lib/chains";
import type { ErrorRecord } from "../lib/errors";
import type { Address } from "../lib/format";
import {
	emptyLedger,
	type LedgerAction,
	type LedgerEntry,
	type LedgerState,
	ledgerReducer,
	loadLedger,
	newId,
	type Section,
	saveLedger,
} from "../lib/ledger";
import { type PreflightResult, runPreflight } from "../lib/preflight";
import {
	type ActionApi,
	type ActionSpec,
	type RunOutcome,
	runAction,
} from "../lib/run";

/**
 * One store for the page: the ledger, the per-chain sessions, the selected chain, the invariant
 * violations, the preflight result and the reconnect prompt. Cards read from it and act through
 * `run()`; nothing else writes to the ledger.
 */
export type Session = {
	account?: Address;
	/** The chain the wallet GRANTED in the handshake, as `eth_chainId` returns it. */
	grantedChainId?: string;
	supportedChainIds: readonly number[];
	connectedAt?: string;
};

export type Violation = {
	id: string;
	at: string;
	title: string;
	detail: string;
};

type State = {
	ledger: LedgerState;
	sessions: Record<number, Session>;
	selectedChainId: number;
	violations: Violation[];
	preflight?: PreflightResult;
	preflightRunning: boolean;
	reconnectPrompt?: { chainId: number; at: string; error: ErrorRecord };
	/** Bumped when the registry changes shape (ad-hoc chain, provider options) so lists re-render. */
	registryVersion: number;
};

type Action =
	| { type: "ledger"; action: LedgerAction }
	| { type: "session"; chainId: number; session: Partial<Session> }
	| { type: "clear-session"; chainId: number }
	| { type: "select"; chainId: number }
	| { type: "violation"; violation: Violation }
	| { type: "dismiss-violation"; id: string }
	| { type: "preflight-start" }
	| { type: "preflight"; result: PreflightResult }
	| { type: "reconnect-prompt"; prompt: State["reconnectPrompt"] }
	| { type: "registry-changed" };

function reducer(state: State, action: Action): State {
	switch (action.type) {
		case "ledger":
			return { ...state, ledger: ledgerReducer(state.ledger, action.action) };
		case "session": {
			const base: Session = state.sessions[action.chainId] ?? {
				supportedChainIds: [],
			};
			// A new account on the chain the prompt names answers the prompt, however the app
			// reconnected (the header, the Setup tab, wagmi or RainbowKit over the same provider).
			const answered =
				action.session.account !== undefined &&
				state.reconnectPrompt?.chainId === action.chainId;
			return {
				...state,
				...(answered ? { reconnectPrompt: undefined } : {}),
				sessions: {
					...state.sessions,
					[action.chainId]: { ...base, ...action.session },
				},
			};
		}
		case "clear-session": {
			const sessions = { ...state.sessions };
			delete sessions[action.chainId];
			return { ...state, sessions };
		}
		case "select":
			return { ...state, selectedChainId: action.chainId };
		case "violation":
			return { ...state, violations: [action.violation, ...state.violations] };
		case "dismiss-violation":
			return {
				...state,
				violations: state.violations.filter(
					(violation) => violation.id !== action.id,
				),
			};
		case "preflight-start":
			return { ...state, preflightRunning: true };
		case "preflight":
			return { ...state, preflight: action.result, preflightRunning: false };
		case "reconnect-prompt":
			return { ...state, reconnectPrompt: action.prompt };
		case "registry-changed":
			return { ...state, registryVersion: state.registryVersion + 1 };
	}
}

export type Demo = {
	config: RuntimeConfig;
	registry: ChainRegistry;
	state: State;
	selected: { config: ChainConfig; chainId: number };
	/** The account granted on the selected chain, if any. */
	account?: Address;
	/** The first account any chain granted: the reference for the identity invariant. */
	referenceAccount?: Address;
	run: <T>(
		spec: Omit<ActionSpec, "chainId"> & { chainId?: number },
		fn: (api: ActionApi) => Promise<T>,
	) => Promise<RunOutcome<T>>;
	selectChain: (chainId: number) => void;
	/** `params` guide the wallet to an account; the outcome is recorded under `section`. */
	connect: (
		chainId?: number,
		options?: { section: Section; label: string; params: object },
	) => Promise<RunOutcome<string[]>>;
	disconnect: (chainId?: number) => Promise<void>;
	/** wallet_revokePermissions, then eth_accounts; the outcome is recorded under `section`. */
	revoke: (chainId?: number, section?: Section) => Promise<void>;
	addAdHocChain: (
		chainId: number,
		rpcUrl: string,
		name?: string,
		options?: { select?: boolean; probe?: boolean },
	) => void;
	setProviderOptions: (chainId: number, options: ProviderOptions) => void;
	recordViolation: (
		section: Section,
		title: string,
		detail: string,
		chainId?: number,
	) => void;
	dismissViolation: (id: string) => void;
	rerunPreflight: () => Promise<void>;
	clearReconnectPrompt: () => void;
	clearLedger: () => void;
	ledgerDispatch: (action: LedgerAction) => void;
	isChainDisabled: (chainId: number) => boolean;
};

const DemoContext = createContext<Demo | null>(null);

/** What to call when this app ends a provider's session itself; the current store sets it. */
const localEndHandlers = new WeakMap<GianoWalletProvider, () => void>();
const wrappedProviders = new WeakSet<GianoWalletProvider>();

/**
 * Wraps a provider's `disconnect` and its `wallet_revokePermissions` once, so each calls the
 * provider's local-end handler first. The connector answers both with a `disconnect` event carrying
 * 4900, and the store must know it was this app, whichever path (the store, wagmi, RainbowKit, a
 * provider rebuilt for new options) ended the session.
 */
function markLocalEnds(provider: GianoWalletProvider): void {
	if (wrappedProviders.has(provider)) return;
	wrappedProviders.add(provider);
	const request = provider.request.bind(provider);
	const disconnect = provider.disconnect.bind(provider);
	provider.request = ((args: { method?: unknown }) => {
		if (args?.method === "wallet_revokePermissions")
			localEndHandlers.get(provider)?.();
		return request(args as never);
	}) as typeof provider.request;
	provider.disconnect = () => {
		localEndHandlers.get(provider)?.();
		disconnect();
	};
}

export function DemoProvider({
	config,
	children,
}: {
	config: RuntimeConfig;
	children: ReactNode;
}) {
	const registryRef = useRef<ChainRegistry | null>(null);
	if (!registryRef.current)
		registryRef.current = new ChainRegistry(config.walletUrl, config.chains);
	const registry = registryRef.current;

	const [state, dispatch] = useReducer(
		reducer,
		undefined,
		(): State => ({
			ledger:
				typeof localStorage !== "undefined"
					? loadLedger(registry.walletOrigin)
					: emptyLedger,
			sessions: {},
			selectedChainId: config.chains[0].chainId,
			violations: [],
			preflightRunning: false,
			registryVersion: 0,
		}),
	);

	/**
	 * Chains this app itself disconnected or revoked, with when. The connector answers either with a
	 * `disconnect` event carrying 4900, the same code as a session the wallet ended; this tells the two
	 * apart so the "session ended" prompt is raised only when the wallet ended it.
	 */
	const appEnded = useRef(new Map<number, number>());
	const markAppEnded = useCallback((chainId: number) => {
		appEnded.current.set(chainId, Date.now());
	}, []);

	const ledgerDispatch = useCallback(
		(action: LedgerAction) => dispatch({ type: "ledger", action }),
		[],
	);

	// Persist the ledger (design.md D7). Namespaced by wallet origin; capped in the reducer.
	useEffect(() => {
		saveLedger(registry.walletOrigin, state.ledger);
	}, [registry, state.ledger]);

	// Subscribe to every provider the registry builds: events go to the events log, accounts to sessions.
	useEffect(() => {
		const attached: Array<() => void> = [];
		const unsubscribe = registry.onProvider(
			(chainId: number, provider: GianoWalletProvider) => {
				// Every way this app ends its own session is marked at the provider, not only the
				// store's helpers: wagmi's and RainbowKit's disconnect (createGianoConnector sends
				// wallet_revokePermissions) and a provider rebuilt for new options (disconnect()).
				localEndHandlers.set(provider, () => markAppEnded(chainId));
				markLocalEnds(provider);
				const record = (event: string) => (payload: unknown) => {
					ledgerDispatch({
						type: "event",
						event: {
							id: newId(),
							at: new Date().toISOString(),
							chainId,
							event,
							payload,
						},
					});
					if (event === "accountsChanged") {
						const accounts = payload as string[];
						if (accounts?.length)
							dispatch({
								type: "session",
								chainId,
								session: { account: accounts[0] as Address },
							});
						else dispatch({ type: "clear-session", chainId });
					}
					if (event === "disconnect") {
						const error = payload as
							| { code?: number; message?: string }
							| undefined;
						dispatch({ type: "clear-session", chainId });
						const endedByApp = appEnded.current.get(chainId);
						if (endedByApp !== undefined) {
							appEnded.current.delete(chainId);
							if (Date.now() - endedByApp < 10_000) {
								console.info(
									`[giano-demo] chain ${chainId}: disconnect event after this app ended its own session; no reconnect prompt`,
									payload,
								);
								return;
							}
						}
						if (
							error &&
							typeof error === "object" &&
							"code" in error &&
							error.code === 4900
						) {
							dispatch({
								type: "reconnect-prompt",
								prompt: {
									chainId,
									at: new Date().toISOString(),
									error: {
										name: "disconnect",
										code: 4900,
										message: error.message ?? "session ended by the wallet",
									},
								},
							});
						}
					}
				};
				for (const event of [
					"connect",
					"accountsChanged",
					"chainChanged",
					"disconnect",
				]) {
					const listener = record(event);
					provider.on(event, listener);
					attached.push(() => provider.removeListener(event, listener));
				}
			},
		);
		return () => {
			unsubscribe();
			for (const detach of attached) detach();
		};
	}, [registry, ledgerDispatch, markAppEnded]);

	// Session resume: eth_accounts answers from the cached session without a popup.
	useEffect(() => {
		for (const chain of config.chains) {
			const provider = registry.providerFor(chain.chainId);
			if (!provider.isConnected()) continue;
			void provider
				.request<string[]>({ method: "eth_accounts" })
				.then(async (accounts) => {
					if (!accounts?.length) return;
					const grantedChainId = await provider
						.request<string>({ method: "eth_chainId" })
						.catch(() => undefined);
					dispatch({
						type: "session",
						chainId: chain.chainId,
						session: {
							account: accounts[0] as Address,
							grantedChainId,
							supportedChainIds: provider.supportedChainIds,
						},
					});
					ledgerDispatch({
						type: "add",
						entry: {
							id: newId(),
							at: new Date().toISOString(),
							section: "session",
							label: "Session resumed from cache",
							method: "eth_accounts",
							chainId: chain.chainId,
							chainName: chain.name,
							walletOrigin: registry.walletOrigin,
							account: accounts[0] as Address,
							status: "ok",
							result: accounts,
							note: "answered without a popup",
						},
					});
				})
				.catch(() => undefined);
		}
	}, [config.chains, registry, ledgerDispatch]);

	const rerunPreflight = useCallback(async () => {
		dispatch({ type: "preflight-start" });
		const result = await runPreflight(config, registry, CONNECTOR_VERSION);
		dispatch({ type: "preflight", result });
		console.info("[giano-demo] preflight", result);
	}, [config, registry]);

	useEffect(() => {
		void rerunPreflight();
	}, [rerunPreflight]);

	const run = useCallback<Demo["run"]>(
		(spec, fn) =>
			runAction(
				{
					registry,
					ledger: ledgerDispatch,
					onSessionEnded: (chainId, error) => {
						dispatch({ type: "clear-session", chainId });
						dispatch({
							type: "reconnect-prompt",
							prompt: { chainId, at: new Date().toISOString(), error },
						});
					},
				},
				{ ...spec, chainId: spec.chainId ?? state.selectedChainId },
				fn,
			),
		[registry, ledgerDispatch, state.selectedChainId],
	);

	const referenceAccount = useMemo(() => {
		const ordered = Object.values(state.sessions)
			.flatMap(({ account, connectedAt }) =>
				account && connectedAt ? [{ account, connectedAt }] : [],
			)
			.sort((a, b) => (a.connectedAt < b.connectedAt ? -1 : 1));
		return (
			ordered[0]?.account ??
			Object.values(state.sessions).find((session) => session.account)?.account
		);
	}, [state.sessions]);

	const recordViolation = useCallback<Demo["recordViolation"]>(
		(section, title, detail, chainId) => {
			const id = newId();
			const at = new Date().toISOString();
			dispatch({ type: "violation", violation: { id, at, title, detail } });
			const chain = registry.get(chainId ?? state.selectedChainId)?.config;
			ledgerDispatch({
				type: "add",
				entry: {
					id,
					at,
					section,
					label: title,
					method: "invariant",
					chainId: chain?.chainId ?? 0,
					chainName: chain?.name ?? "—",
					walletOrigin: registry.walletOrigin,
					status: "violation",
					note: detail,
				},
			});
			console.error(`[giano-demo] VIOLATION: ${title} — ${detail}`);
		},
		[registry, ledgerDispatch, state.selectedChainId],
	);

	const connect = useCallback<Demo["connect"]>(
		async (chainId = state.selectedChainId, options) => {
			const params = options ? [options.params] : undefined;
			const outcome = await run(
				{
					section: options?.section ?? "session",
					label:
						options?.label ??
						`Connect on ${registry.require(chainId).config.name}`,
					method: "eth_requestAccounts",
					params,
					chainId,
					noBalances: true,
				},
				async (api) => {
					const accounts = await api.provider.request<string[]>({
						method: "eth_requestAccounts",
						...(params ? { params } : {}),
					});
					const grantedChainId = await api.provider.request<string>({
						method: "eth_chainId",
					});
					api.update({
						result: {
							accounts,
							grantedChainId,
							supportedChainIds: api.provider.supportedChainIds,
						},
						account: accounts[0] as Address,
					});
					dispatch({
						type: "session",
						chainId,
						session: {
							account: accounts[0] as Address,
							grantedChainId,
							supportedChainIds: api.provider.supportedChainIds,
							connectedAt: new Date().toISOString(),
						},
					});
					if (Number.parseInt(grantedChainId, 16) !== chainId) {
						recordViolation(
							"chain",
							"Granted chain differs from the configured chain",
							`provider for ${chainId} reports eth_chainId ${grantedChainId}`,
							chainId,
						);
					}
					return accounts;
				},
			);
			return outcome;
		},
		[run, registry, state.selectedChainId, recordViolation],
	);

	const disconnect = useCallback<Demo["disconnect"]>(
		async (chainId = state.selectedChainId) => {
			await run(
				{
					section: "session",
					label: `Disconnect on ${registry.require(chainId).config.name}`,
					method: "disconnect()",
					chainId,
					noBalances: true,
				},
				async (api) => {
					markAppEnded(chainId);
					api.provider.disconnect();
					dispatch({ type: "clear-session", chainId });
					return "disconnected";
				},
			);
		},
		[run, registry, state.selectedChainId, markAppEnded],
	);

	const revoke = useCallback<Demo["revoke"]>(
		async (chainId = state.selectedChainId, section = "session") => {
			await run(
				{
					section,
					label: "Revoke permissions, then read eth_accounts (expect [])",
					method: "wallet_revokePermissions",
					chainId,
					noBalances: true,
				},
				async (api) => {
					// The app revokes its own access: the disconnect event that follows is not the
					// wallet ending the session.
					markAppEnded(chainId);
					await api.provider.request({
						method: "wallet_revokePermissions",
						params: [{ eth_accounts: {} }],
					});
					dispatch({ type: "clear-session", chainId });
					const accounts = await api.provider.request<string[]>({
						method: "eth_accounts",
					});
					// The connector answers the revoke itself, by dropping its cached connection; it does
					// not reach the wallet yet, so the wallet's connection grant for this origin remains
					// (a follow-up forwards the revoke). The note claims no more than that.
					api.update({
						result: { afterRevoke: { eth_accounts: accounts } },
						note: accounts.length
							? "eth_accounts still answers after the revoke"
							: "the connector dropped its cached connection; eth_accounts → []. The wallet keeps this app's connection grant until the revoke is forwarded to it",
					});
					if (accounts.length)
						recordViolation(
							section,
							"eth_accounts still answers after wallet_revokePermissions",
							JSON.stringify(accounts),
							chainId,
						);
					else
						console.info(
							"[giano-demo] wallet_revokePermissions: eth_accounts → [] as expected",
						);
					return accounts;
				},
			);
		},
		[run, state.selectedChainId, recordViolation, markAppEnded],
	);

	const value = useMemo<Demo>(() => {
		const selectedEntry =
			registry.get(state.selectedChainId) ?? registry.list()[0];
		return {
			config,
			registry,
			state,
			selected: {
				config: selectedEntry.config,
				chainId: selectedEntry.config.chainId,
			},
			account: state.sessions[selectedEntry.config.chainId]?.account,
			referenceAccount,
			run,
			selectChain: (chainId) => dispatch({ type: "select", chainId }),
			connect,
			disconnect,
			revoke,
			addAdHocChain: (chainId, rpcUrl, name, options) => {
				registry.addAdHocChain(chainId, rpcUrl, name, {
					probe: options?.probe,
				});
				dispatch({ type: "registry-changed" });
				// The Chain card selects what the user just added; the failure lab must not move the selection.
				if (options?.select !== false) dispatch({ type: "select", chainId });
			},
			setProviderOptions: (chainId, options) => {
				registry.setOptions(chainId, options);
				dispatch({ type: "clear-session", chainId });
				dispatch({ type: "registry-changed" });
			},
			recordViolation,
			dismissViolation: (id) => dispatch({ type: "dismiss-violation", id }),
			rerunPreflight,
			clearReconnectPrompt: () =>
				dispatch({ type: "reconnect-prompt", prompt: undefined }),
			clearLedger: () => ledgerDispatch({ type: "clear" }),
			ledgerDispatch,
			isChainDisabled: (chainId) =>
				state.preflight?.wrongNetworkChainIds.includes(chainId) ?? false,
		};
	}, [
		config,
		registry,
		state,
		referenceAccount,
		run,
		connect,
		disconnect,
		revoke,
		recordViolation,
		rerunPreflight,
		ledgerDispatch,
	]);

	return <DemoContext.Provider value={value}>{children}</DemoContext.Provider>;
}

export function useDemo(): Demo {
	const demo = useContext(DemoContext);
	if (!demo) throw new Error("useDemo must be used inside DemoProvider");
	return demo;
}

/**
 * How many ledger entries have SETTLED (a receipt, a result or an error). Balances refresh on this,
 * not on the entry count: an entry is added at submission, but the balance only moves at the receipt.
 */
export function useSettledCount(): number {
	const { state } = useDemo();
	return useMemo(
		() =>
			state.ledger.entries.filter(
				(entry) => entry.status !== "pending" && entry.status !== "submitted",
			).length,
		[state.ledger.entries],
	);
}

/** The latest ledger entry for a section: what each card shows inline. */
export function useSectionEntries(section: Section, limit = 3): LedgerEntry[] {
	const { state } = useDemo();
	return useMemo(
		() =>
			state.ledger.entries
				.filter((entry) => entry.section === section)
				.slice(0, limit),
		[state.ledger.entries, section, limit],
	);
}
