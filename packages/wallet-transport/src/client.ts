import { ulid } from "ulid";
import {
	HandshakeRefusedError,
	TransportError,
	TransportRpcError,
	UnsupportedChainError,
} from "./errors";
import { PopupManager } from "./popup-manager";
import {
	PENDING_ERROR_EVENT,
	PROTOCOL_VERSION,
	parseTransportMessage,
	rpcErrorSchema,
	type TransportMessage,
} from "./protocol";

export type TransportClientOptions = {
	/** Full URL of the wallet page (e.g. https://wallet.clientapp.com/connect). */
	walletUrl: string;
	/**
	 * The chain this session will transact on — REQUIRED, declared in the handshake and fixed
	 * for the session's life (MC-01, MC-02, MC-11). The wallet origin grants it or refuses the
	 * connection outright; there is no default chain.
	 */
	chainId: number;
	sdkVersion?: string;
	capabilities?: string[];
	/** ms to wait for the popup's ready+handshake:ack (default 15s). */
	handshakeTimeoutMs?: number;
	/** ms to wait for an rpc:response — user actions can be slow (default 5 min). */
	requestTimeoutMs?: number;
	/** The dApp window (overridable in tests). */
	listenWindow?: Window;
	popupManager?: PopupManager;
};

type EventHandler = (data: unknown) => void;

/**
 * dApp side of the popup transport. Origin discipline: outgoing messages always use an
 * explicit `targetOrigin` (the wallet origin), and incoming messages are dropped unless
 * `event.origin` is the wallet origin AND `event.source` is our popup window.
 */
export class TransportClient {
	readonly walletOrigin: string;
	/** The chain declared for every session this client opens. */
	readonly chainId: number;
	/** Chains the wallet origin advertised in the last handshake ack. */
	private advertisedChainIds: readonly number[] = [];
	private readonly options: Required<
		Pick<
			TransportClientOptions,
			"sdkVersion" | "capabilities" | "handshakeTimeoutMs" | "requestTimeoutMs"
		>
	>;
	private readonly listenWindow: Window;
	private readonly popupManager: PopupManager;
	private popup: Window | null = null;
	private connected = false;
	private connectPromise: Promise<void> | null = null;
	private readonly pending = new Map<
		string,
		{
			resolve: (value: unknown) => void;
			reject: (error: Error) => void;
			timer: ReturnType<typeof setTimeout> | undefined;
			/** What the wallet said this request ends with (PENDING_ERROR_EVENT), if it said. */
			announced?: TransportRpcError;
		}
	>();
	private readonly eventHandlers = new Map<string, Set<EventHandler>>();
	private closeWatcher: ReturnType<typeof setInterval> | null = null;
	private readonly onMessage = (event: MessageEvent) =>
		this.handleMessage(event);

	constructor(options: TransportClientOptions) {
		this.walletOrigin = new URL(options.walletUrl).origin;
		this.chainId = options.chainId;
		this.options = {
			sdkVersion: options.sdkVersion ?? "0.0.0",
			capabilities: options.capabilities ?? [],
			handshakeTimeoutMs: options.handshakeTimeoutMs ?? 15_000,
			requestTimeoutMs: options.requestTimeoutMs ?? 300_000,
		};
		this.listenWindow = options.listenWindow ?? window;
		this.popupManager =
			options.popupManager ?? new PopupManager({ url: options.walletUrl });
	}

	get isConnected(): boolean {
		return this.connected && !!this.popup && !this.popup.closed;
	}

	/** Every chain the wallet origin declared it serves, from the last handshake ack (MC-05). */
	get supportedChainIds(): readonly number[] {
		return this.advertisedChainIds;
	}

	/** Must be called from a user gesture (popup). Resolves once the handshake is acked. */
	connect(): Promise<void> {
		if (this.isConnected) return Promise.resolve();
		if (this.connectPromise) return this.connectPromise;

		this.listenWindow.addEventListener("message", this.onMessage);
		this.popup = this.popupManager.open();
		this.watchPopupClosed();

		this.connectPromise = new Promise<void>((resolve, reject) => {
			const timer = setTimeout(() => {
				this.connectPromise = null;
				reject(
					new TransportError(
						"HANDSHAKE_TIMEOUT",
						"wallet popup did not complete the handshake — if the dApp sends Cross-Origin-Opener-Policy: same-origin, window.opener is severed; use same-origin-allow-popups",
					),
				);
			}, this.options.handshakeTimeoutMs);

			this.handshakeWaiter = { resolve, reject, timer };
		});
		return this.connectPromise;
	}

	private handshakeWaiter: {
		resolve: () => void;
		reject: (e: Error) => void;
		timer: ReturnType<typeof setTimeout>;
	} | null = null;

	/**
	 * EIP-1193-style request over the popup channel.
	 *
	 * `options.timeoutMs` overrides the client's request timeout for this request; `null` sets
	 * none, for a view the user works in for as long as they need (wallet management, where
	 * pairing a device alone may take the whole lifetime of its code). Closing the popup still
	 * ends such a request.
	 */
	async request<T = unknown>(
		method: string,
		params?: unknown,
		options?: { timeoutMs?: number | null },
	): Promise<T> {
		if (!this.isConnected) {
			throw new TransportError(
				"NOT_CONNECTED",
				"transport is not connected — call connect() from a user gesture first",
			);
		}
		const id = ulid();
		const message = {
			giano: PROTOCOL_VERSION,
			id,
			type: "rpc" as const,
			payload: { method, params },
		};
		const timeoutMs =
			options?.timeoutMs === undefined
				? this.options.requestTimeoutMs
				: options.timeoutMs;
		return new Promise<T>((resolve, reject) => {
			const timer =
				timeoutMs === null
					? undefined
					: setTimeout(() => {
							const announced = this.pending.get(id)?.announced;
							this.pending.delete(id);
							if (announced) return reject(announced);
							reject(
								new TransportError(
									"REQUEST_TIMEOUT",
									`no response for ${method} within ${timeoutMs}ms`,
								),
							);
						}, timeoutMs);
			this.pending.set(id, {
				resolve: resolve as (value: unknown) => void,
				reject,
				timer,
			});
			this.post(message);
		});
	}

	on(event: string, handler: EventHandler): () => void {
		let handlers = this.eventHandlers.get(event);
		if (!handlers) {
			handlers = new Set();
			this.eventHandlers.set(event, handlers);
		}
		handlers.add(handler);
		return () => this.eventHandlers.get(event)?.delete(handler);
	}

	disconnect(): void {
		if (this.popup && !this.popup.closed) {
			this.post({ giano: PROTOCOL_VERSION, id: ulid(), type: "close" });
		}
		this.teardown(new TransportError("DISCONNECTED", "disconnected"));
		this.popupManager.close();
	}

	/**
	 * Closes the wallet popup after a completed interaction WITHOUT ending the session.
	 * The teardown is reported as `POPUP_CLOSED`, which callers treat as benign — the
	 * cached session survives and the next request re-opens the popup (and the wallet
	 * silently restores the account). Used for the ephemeral-popup UX where the popup
	 * closes itself once each connect/sign/transaction resolves.
	 */
	dismissPopup(): void {
		if (!this.popup) return;
		this.popupManager.close();
		this.teardown(
			new TransportError(
				"POPUP_CLOSED",
				"wallet popup dismissed after the request completed",
			),
		);
	}

	private post(message: TransportMessage): void {
		this.popup?.postMessage(message, this.walletOrigin);
	}

	private handleMessage(event: MessageEvent): void {
		if (event.origin !== this.walletOrigin) return;
		if (!this.popup || event.source !== this.popup) return;
		const message = parseTransportMessage(event.data);
		if (!message) return;

		switch (message.type) {
			case "ready": {
				this.post({
					giano: PROTOCOL_VERSION,
					id: ulid(),
					type: "handshake",
					payload: {
						sdkVersion: this.options.sdkVersion,
						capabilities: this.options.capabilities,
						chainId: this.chainId,
					},
				});
				return;
			}
			case "handshake:ack": {
				// MC-06: the granted chain must equal the requested one. A wallet origin that granted
				// a different chain (or an old origin that granted none) must fail loudly here — a
				// silent difference between the chain the dApp believes it is on and the chain its
				// transactions reach must not be reachable.
				if (message.payload.chainId !== this.chainId) {
					this.teardown(
						new UnsupportedChainError(
							this.chainId,
							message.payload.supportedChainIds ?? [],
							`the wallet granted chain ${message.payload.chainId ?? "none"} but this session requested chain ${this.chainId}`,
						),
					);
					this.popupManager.close();
					return;
				}
				this.advertisedChainIds = message.payload.supportedChainIds;
				this.connected = true;
				this.connectPromise = null;
				if (this.handshakeWaiter) {
					clearTimeout(this.handshakeWaiter.timer);
					this.handshakeWaiter.resolve();
					this.handshakeWaiter = null;
				}
				return;
			}
			case "handshake:nack": {
				const {
					reason,
					message: detail,
					supportedChainIds = [],
				} = message.payload;
				const error =
					reason === "unsupported-chain" || reason === "chain-required"
						? new UnsupportedChainError(
								reason === "chain-required" ? undefined : this.chainId,
								supportedChainIds,
								detail,
							)
						: new HandshakeRefusedError(reason, detail, supportedChainIds);
				this.teardown(error);
				this.popupManager.close();
				return;
			}
			case "rpc:response": {
				const waiter = this.pending.get(message.id);
				if (!waiter) return;
				this.pending.delete(message.id);
				clearTimeout(waiter.timer);
				if (message.payload.error) {
					waiter.reject(TransportRpcError.from(message.payload.error));
				} else {
					waiter.resolve(message.payload.result);
				}
				return;
			}
			case "event": {
				if (message.payload.event === PENDING_ERROR_EVENT) {
					this.recordAnnouncedError(message.payload.data);
					return;
				}
				this.eventHandlers.get(message.payload.event)?.forEach((handler) => {
					handler(message.payload.data);
				});
				return;
			}
			case "close": {
				this.teardown(
					new TransportError("DISCONNECTED", "wallet closed the session"),
				);
				return;
			}
			default:
				return;
		}
	}

	private watchPopupClosed(): void {
		if (this.closeWatcher) clearInterval(this.closeWatcher);
		this.closeWatcher = setInterval(() => {
			if (this.popup?.closed) {
				this.teardown(
					new TransportError("POPUP_CLOSED", "the wallet popup was closed"),
				);
			}
		}, 400);
	}

	/** Remembers the error the wallet announced for a pending request (PENDING_ERROR_EVENT). */
	private recordAnnouncedError(data: unknown): void {
		if (typeof data !== "object" || data === null) return;
		const { id, error } = data as { id?: unknown; error?: unknown };
		if (typeof id !== "string") return;
		const parsed = rpcErrorSchema.safeParse(error);
		if (!parsed.success) return;
		const waiter = this.pending.get(id);
		if (waiter) waiter.announced = TransportRpcError.from(parsed.data);
	}

	private teardown(error: Error): void {
		if (this.closeWatcher) {
			clearInterval(this.closeWatcher);
			this.closeWatcher = null;
		}
		this.listenWindow.removeEventListener("message", this.onMessage);
		const wasConnected = this.connected;
		this.connected = false;
		this.popup = null;
		this.connectPromise = null;
		if (this.handshakeWaiter) {
			clearTimeout(this.handshakeWaiter.timer);
			this.handshakeWaiter.reject(error);
			this.handshakeWaiter = null;
		}
		for (const [, waiter] of this.pending) {
			clearTimeout(waiter.timer);
			// A popup the user closed is the answer the wallet already announced, not a transport fault.
			const closed =
				error instanceof TransportError && error.code === "POPUP_CLOSED";
			waiter.reject(closed && waiter.announced ? waiter.announced : error);
		}
		this.pending.clear();
		if (wasConnected) {
			this.eventHandlers.get("disconnect")?.forEach((handler) => {
				handler(error);
			});
		}
	}
}
