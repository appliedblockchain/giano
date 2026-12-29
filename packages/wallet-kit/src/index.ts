/**
 * @appliedblockchain/giano-wallet-kit — the framework-agnostic orchestration a Giano
 * wallet origin is built from (WALLET-SDK-REQUIREMENTS.md / WALLET-SDK-SPECS.md).
 *
 * The kit is headless: it owns config validation, the per-chain runtimes, the transport
 * host with its consent gate, and the wallet-management controller — and no pixel. It is
 * built on the published primitives (`giano-wallet-core`, `giano-wallet-transport`) and
 * the documented wallet-api exactly as a tenant could build directly (D3, D5), and it
 * re-exports only what a Wallet Origin app needs (WK-24).
 */

export type {
	DescribedTransaction,
	DescriptionField,
	DescriptionSource,
	DescriptionWarning,
	DescriptionWarningCode,
	TransactionDescription,
	UnknownReason,
	UnknownTransaction,
} from "@appliedblockchain/giano-tx-describe";
// ── the wallet-management controller (WK-16…WK-21) ──
/** Where a passkey is stored (PS-1), as wallet-api reports it on each owner row. */
export type {
	PasskeyAddedFrom,
	PasskeyStorage,
} from "@appliedblockchain/giano-wallet-core";
// ── the error shapes and reason codes a client keys behaviour off (spec §9, WK-15), and the
// exact bytes a personal_sign / eth_sign request signs, for the consent screen ──
export {
	isSessionEndedError,
	SessionEndedError,
	type SponsorshipRefusalReason,
	type SponsorshipRuleResult,
	toPersonalMessageBytes,
	WalletManagementApiError,
} from "@appliedblockchain/giano-wallet-core";
export {
	type ConnectPrompt,
	TransportRpcError,
} from "@appliedblockchain/giano-wallet-transport";
// ── configuration (WK-06, WK-07) ──
export {
	type LoadWalletConfigOptions,
	loadWalletConfig,
	type RawWalletConfig,
	type ResolveWalletConfigOptions,
	resolveWalletConfig,
	type TenantWalletConfig,
	type WalletChainConfig,
	type WalletConfig,
} from "./config";
// ── transaction descriptions (the review screen's account of a request) ──
export {
	type CreateTransactionDescriberOptions,
	createTransactionDescriber,
} from "./describe";
// ── the host and consent (WK-08…WK-12) ──
export {
	type CreateWalletHostOptions,
	createHostNewPasskeys,
	createWalletHost,
	type HostNewPasskeys,
	INVITES_NOT_ENABLED_REASON,
	type WalletHost,
} from "./host";
// ── the link a member opens to join a wallet they were invited to (openspec member-invites) ──
export { inviteTokenFromUrl, inviteUrl } from "./invites";
export type {
	ChainProgress,
	ChainStepState,
} from "./management/apply-owner-change";
export {
	type AddressInputError,
	type CreateManagementControllerOptions,
	createManagementController,
	FINAL_JOIN_CODES,
	type FlowDone,
	type FlowError,
	type FlowSave,
	INVITE_APPROVAL_WARNING,
	INVITE_APPROVAL_WARNING_NO_FINGERPRINT,
	KIT_MESSAGE_CODE,
	type ManagementChainStatus,
	type ManagementController,
	type ManagementFlow,
	type ManagementNotice,
	type ManagementState,
	type OwnerRow,
	type PendingInviteRow,
	type RepairResult,
	type SponsorshipRefusal,
} from "./management/controller";
// ── owners missing on some networks, and the repair that adds them (QA-1) ──
export {
	type ChainRef,
	type OwnerPresence,
	REPAIR_NOTICE,
	type RepairPlan,
	type RepairStep,
} from "./management/repair";
// ── the link a second device opens to join a wallet (PS-2) ──
export { claimCodeFromUrl, pairingUrl } from "./pairing";
export { passkeyName } from "./passkey-name";
export {
	forgetPasskeyOnDevice,
	hasPasskeyOnDevice,
	markJoiningPasskeyOnDevice,
	markPasskeyOnDevice,
} from "./passkey-on-device";
// ── how a consent screen shows a personal_sign / eth_sign message ──
export {
	describePersonalMessage,
	type PersonalMessageDisplay,
} from "./personal-message";
// ── how a connect signs in, and what the device remembers about its passkeys ──
export type {
	AccountMismatchNotice,
	AccountSelection,
	ConnectOffer,
	ConsentDecision,
	PasskeyCreatedNotice,
	RefusalNotice,
	SignedInAccount,
} from "./requests";
export {
	type PendingAccountMismatch,
	type PendingConnect,
	type PendingCreated,
	type PendingInvite,
	type PendingManage,
	type PendingMembersReview,
	type PendingRefusal,
	type PendingRequest,
	type PendingRequestBase,
	type PendingRequestOf,
	type PendingSign,
	type PendingTransaction,
	type RequestCall,
	type RequestStore,
	SCREEN_KINDS,
	type ScreenKind,
	toRpcError,
} from "./requests";
// ── runtimes (WK-01…WK-05) ──
export {
	createWalletRuntimes,
	type NewPasskeyRegistration,
	type SponsorshipPreflight,
	type TransactionRequest,
	type WalletRuntime,
	type WalletRuntimes,
} from "./runtimes";
// ── requests that would make the account call itself (refused by the host; the review
// screen blocks them too) ──
export { checkSelfCall, type SelfCallCheck } from "./self-calls";
// ── how a consent screen shows a Sign-In with Ethereum (EIP-4361) message ──
export {
	describeSignInMessage,
	type SignInMessageDifference,
	type SignInMessageDisplay,
	type SignInMessageRequest,
} from "./sign-in-message";
// ── the review gate of a request that makes calls: nothing approvable before every call is
// described and the sponsorship pre-flight has answered (WK-13…WK-15) ──
export {
	createTransactionReview,
	type ReviewableRequest,
	type TransactionReview,
	type TransactionReviewOptions,
	type TransactionReviewState,
	type TransactionReviewStatus,
} from "./transaction-review";
// ── how a consent screen shows an eth_signTypedData_v4 payload ──
export { describeTypedData, type TypedDataDisplay } from "./typed-data";
// ── which link of the wallet origin a URL is, an invite or a pairing link ──
export { type WalletLinkKind, walletLinkFromUrl } from "./wallet-link";
