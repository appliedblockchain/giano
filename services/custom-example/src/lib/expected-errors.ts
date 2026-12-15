import type { ErrorRecord } from "./errors";

/**
 * What a deliberate failure control expects (finding QA-1 bug 3). `runAction` records a failure as
 * `refused · expected` only when the control's matcher accepts it; anything else is `failed`, so a
 * control that fails the wrong way (a popup that opened, a 4001 where -32602 was due) shows up.
 */
export type ExpectedError = (error: ErrorRecord) => boolean;

/** -32602: the wallet refused the request's params before any popup or consent screen. */
export const invalidParams: ExpectedError = (error) => error.code === -32602;

/** The browser refused the wallet popup because the call came without a user gesture. */
export const popupBlocked: ExpectedError = (error) =>
	error.name === "TransportError" && error.code === "POPUP_BLOCKED";

/** The handshake refused a chain the wallet does not serve: UnsupportedChainError, 4902. */
export const unsupportedChain: ExpectedError = (error) =>
	error.name === "UnsupportedChainError" &&
	error.code === 4902 &&
	error.reason === "unsupported-chain";

/** The wallet origin refused the handshake because this dApp origin is not allow-listed. */
export const originNotAllowed: ExpectedError = (error) =>
	error.name === "HandshakeRefusedError" &&
	error.reason === "origin-not-allowed";

/**
 * 4001: the user rejected, or closed the wallet after it refused before approval (a sponsorship
 * refusal reaches the dApp as the same 4001, finding G5).
 */
export const userRejected: ExpectedError = (error) => error.code === 4001;

/**
 * The wallet refused sponsorship before approval and the user closed it: 4001 when the wallet
 * answers the close, or POPUP_CLOSED when the window was closed before it could answer. Either
 * way nothing was signed.
 */
export const refusedThenClosed: ExpectedError = (error) =>
	userRejected(error) ||
	(error.name === "TransportError" && error.code === "POPUP_CLOSED");

/** AA21: the EntryPoint refused a self-paid operation from an account with no balance. */
export const selfPaidNoFunds: ExpectedError = (error) =>
	/AA21/.test(error.message);

/** wagmi's switchChain refused by the Giano connector, which binds one chain per provider. */
export const chainSwitchRefused: ExpectedError = (error) =>
	error.name === "UnsupportedChainSwitchError";

/** 4200: wallet_switchEthereumChain / wallet_addEthereumChain refused, one chain per provider. */
export const unsupportedMethod: ExpectedError = (error) => error.code === 4200;
