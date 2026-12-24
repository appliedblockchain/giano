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
	type ManagementState,
} from "./management/controller";
import type { PendingRequest, ScreenKind } from "./requests";
import { createWalletRuntimes, type WalletRuntimes } from "./runtimes";
import {
	createTransactionReview,
	type ReviewableRequest,
	reviewAtStart,
	type TransactionReview,
	type TransactionReviewOptions,
	type TransactionReviewState,
} from "./transaction-review";

export type WalletKitContextValue = {
	config: WalletConfig;
	runtimes: WalletRuntimes;
	host: WalletHost;
	/** The wallet origin the provider was given, when it was given one. */
	walletOrigin?: string;
};

const WalletKitContext = createContext<WalletKitContextValue | null>(null);

export type WalletHostProviderProps = {
	config: WalletConfig;
	walletVersion: string;
	/**
	 * The request kinds this UI renders: see {@link CreateWalletHostOptions.screens}. Required. Read
	 * by value, so an array written inline does not rebuild the host at each render.
	 */
	screens: readonly ScreenKind[];
	/** See {@link CreateWalletHostOptions.appPasskeyNames}. Off by default. */
	appPasskeyNames?: boolean;
	/**
	 * See {@link CreateWalletHostOptions.walletOrigin}. Also given to the management controller of
	 * {@link useManagement}, so the host's invite links and the controller's invite and pairing
	 * links point at the same origin.
	 */
	walletOrigin?: string;
	children: ReactNode;
};

/** Whether two `screens` values name the same kinds. A value that is no array equals only itself. */
function sameScreens(a: unknown, b: unknown): boolean {
	if (a === b) return true;
	if (!Array.isArray(a) || !Array.isArray(b)) return false;
	return a.length === b.length && a.every((kind, index) => kind === b[index]);
}

/**
 * Builds the runtimes and the host once, starts the transport for the component's
 * lifetime, and makes them available to the hooks below.
 */
export function WalletHostProvider({
	config,
	walletVersion,
	screens,
	appPasskeyNames = false,
	walletOrigin,
	children,
}: WalletHostProviderProps): FunctionComponentElement<
	ProviderProps<WalletKitContextValue | null>
> {
	const runtimes = useMemo(() => createWalletRuntimes(config), [config]);
	// The same kinds in a new array are the same screens: the host is rebuilt only when they change.
	const declared = useRef(screens);
	if (!sameScreens(declared.current, screens)) declared.current = screens;
	const stableScreens = declared.current;
	const host = useMemo(
		() =>
			createWalletHost({
				runtimes,
				config,
				walletVersion,
				screens: stableScreens,
				appPasskeyNames,
				walletOrigin,
			}),
		[
			runtimes,
			config,
			walletVersion,
			stableScreens,
			appPasskeyNames,
			walletOrigin,
		],
	);

	useEffect(() => {
		host.start();
		return () => host.stop();
	}, [host]);

	return createElement(
		WalletKitContext.Provider,
		{ value: { config, runtimes, host, walletOrigin } },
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
	/** Re-rendered on every change. Its `flow` is the current step of the current flow. */
	state: ManagementState;
	actions: ManagementController;
};

/**
 * Mounts a management controller for the component's lifetime; `load()` runs on mount.
 * Returns the controller's state (re-rendered on change; the flow is `state.flow`) and its actions.
 */
export function useManagement(): UseManagementResult {
	const { config, runtimes, walletOrigin } = useWalletKit();
	const controller = useMemo(
		() => createManagementController({ runtimes, config, walletOrigin }),
		[runtimes, config, walletOrigin],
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

	return { state, actions: controller };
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
	request: ReviewableRequest,
	options?: TransactionReviewOptions,
): UseTransactionReviewResult;
export function useTransactionReview(
	request: ReviewableRequest | null,
	options?: TransactionReviewOptions,
): UseTransactionReviewResult | null;
export function useTransactionReview(
	request: ReviewableRequest | null,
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
