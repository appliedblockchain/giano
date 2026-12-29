/**
 * The React adapter (WK-23, D2): thin hooks over the framework-free core, behind its own
 * entry point (`@appliedblockchain/giano-wallet-kit/react`). It adds no capability the
 * core lacks — it only wraps the core's subscriptions as idiomatic React state.
 */
import {
	createContext,
	createElement,
	type FunctionComponentElement,
	type ProviderProps,
	type ReactNode,
	useContext,
	useEffect,
	useMemo,
	useRef,
	useState,
	useSyncExternalStore,
} from "react";
import type { WalletConfig } from "./config";
import { createWalletHost, type WalletHost } from "./host";
import {
	createManagementController,
	type ManagementController,
	type ManagementFlow,
	type ManagementState,
} from "./management/controller";
import type { PendingRequest } from "./requests";
import { createWalletRuntimes, type WalletRuntimes } from "./runtimes";
import {
	createTransactionReview,
	reviewAtStart,
	type TransactionReview,
	type TransactionReviewOptions,
	type TransactionReviewState,
} from "./transaction-review";

export type WalletKitContextValue = {
	config: WalletConfig;
	runtimes: WalletRuntimes;
	host: WalletHost;
};

const WalletKitContext = createContext<WalletKitContextValue | null>(null);

export type WalletHostProviderProps = {
	config: WalletConfig;
	walletVersion: string;
	/** See {@link CreateWalletHostOptions.nameNewPasskeys}. Off by default. */
	nameNewPasskeys?: boolean;
	/** See {@link CreateWalletHostOptions.appPasskeyNames}. Off by default. */
	appPasskeyNames?: boolean;
	/** See {@link CreateWalletHostOptions.accountSelection}. Off by default. */
	accountSelection?: boolean;
	/** See {@link CreateWalletHostOptions.pendingMembers}. Off by default. */
	pendingMembers?: boolean;
	children: ReactNode;
};

/**
 * Builds the runtimes and the host once, starts the transport for the component's
 * lifetime, and makes them available to the hooks below.
 */
export function WalletHostProvider({
	config,
	walletVersion,
	nameNewPasskeys = false,
	appPasskeyNames = false,
	accountSelection = false,
	pendingMembers = false,
	children,
}: WalletHostProviderProps): FunctionComponentElement<
	ProviderProps<WalletKitContextValue | null>
> {
	const runtimes = useMemo(() => createWalletRuntimes(config), [config]);
	const host = useMemo(
		() =>
			createWalletHost({
				runtimes,
				config,
				walletVersion,
				nameNewPasskeys,
				appPasskeyNames,
				accountSelection,
				pendingMembers,
			}),
		[
			runtimes,
			config,
			walletVersion,
			nameNewPasskeys,
			appPasskeyNames,
			accountSelection,
			pendingMembers,
		],
	);

	useEffect(() => {
		host.start();
		return () => host.stop();
	}, [host]);

	return createElement(
		WalletKitContext.Provider,
		{ value: { config, runtimes, host } },
		children,
	);
}

export function useWalletKit(): WalletKitContextValue {
	const context = useContext(WalletKitContext);
	if (!context)
		throw new Error("useWalletKit must be used inside <WalletHostProvider>");
	return context;
}

/** The single-slot pending request (WK-10), re-rendered on every change. */
export function usePendingRequest(): PendingRequest | null {
	const { host } = useWalletKit();
	return useSyncExternalStore(
		(onStoreChange) => host.requests.subscribe(onStoreChange),
		() => host.requests.current,
	);
}

export type UseManagementResult = {
	state: ManagementState;
	flow: ManagementFlow | null;
	actions: ManagementController;
};

/**
 * Mounts a management controller for the component's lifetime; `load()` runs on mount.
 * Returns the controller's state and flow (re-rendered on change) and its actions.
 */
export function useManagement(): UseManagementResult {
	const { config, runtimes } = useWalletKit();
	const controller = useMemo(
		() => createManagementController({ runtimes, config }),
		[runtimes, config],
	);
	const [state, setState] = useState<ManagementState>(controller.state);

	useEffect(() => {
		const unsubscribe = controller.subscribe(setState);
		void controller.load();
		return () => {
			unsubscribe();
			controller.destroy();
		};
	}, [controller]);

	return { state, flow: controller.flow, actions: controller };
}

/** The state of a request's review, and what starts it over. */
export type UseTransactionReviewResult = TransactionReviewState & {
	/** Drops both answers and asks again, as after an outage of the sponsorship check. */
	retry: () => void;
};

/**
 * The review gate of a pending request that makes calls (see `createTransactionReview`), for the
 * time the request is on screen: re-rendered at each change, stopped when the request's runtime,
 * calls or params change or the component unmounts.
 *
 * Render an approve control for the status `approvable` only. Pass null for a request with nothing
 * to review (a signature that makes no calls): the result is then null, and nothing is asked.
 *
 * The options are read when a review starts: a callback passed later is used from the next one.
 */
export function useTransactionReview(
	request: PendingRequest,
	options?: TransactionReviewOptions,
): UseTransactionReviewResult;
export function useTransactionReview(
	request: PendingRequest | null,
	options?: TransactionReviewOptions,
): UseTransactionReviewResult | null;
export function useTransactionReview(
	request: PendingRequest | null,
	options?: TransactionReviewOptions,
): UseTransactionReviewResult | null {
	const [state, setState] = useState<TransactionReviewState | null>(() =>
		request ? reviewAtStart(request) : null,
	);
	const review = useRef<TransactionReview | null>(null);
	const retry = useRef(() => review.current?.retry()).current;
	const none = request === null;
	const runtime = request?.runtime;
	const calls = request?.calls;
	const params = request?.params;

	// biome-ignore lint/correctness/useExhaustiveDependencies: `request` is a new object on every render; its runtime, calls and params are not, and the options are read when a review starts
	useEffect(() => {
		if (!request) {
			setState(null);
			return;
		}
		const started = createTransactionReview(request, options);
		review.current = started;
		setState(started.state);
		const unsubscribe = started.subscribe(setState);
		return () => {
			unsubscribe();
			started.stop();
			if (review.current === started) review.current = null;
		};
	}, [none, runtime, calls, params]);

	return useMemo(() => (state ? { ...state, retry } : null), [state, retry]);
}
