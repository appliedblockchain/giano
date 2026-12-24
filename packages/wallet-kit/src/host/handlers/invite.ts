import {
	RPC_ERRORS,
	TransportRpcError,
} from "@appliedblockchain/giano-wallet-transport";
import { inviteUrl } from "../../invites";
import { toRpcError } from "../../requests";
import type { WalletRuntime } from "../../runtimes";
import { type HostContext, type RequestContext, screenOf } from "../context";
import { inviteLabelOf } from "../params";
import { INVITES_NOT_ENABLED_REASON } from "../wallet-api-adapters";

/**
 * openspec member-invites: the signed-in admin invites a member from the application. A
 * request of its own, not the management interface (which still takes nothing and returns
 * nothing, WM-39/WM-40): the application gives a display-only label and gets back the link
 * to deliver — never owners, names or whether the invite is later approved.
 */
export async function handleInvite(
	host: HostContext,
	runtime: WalletRuntime,
	method: string,
	params: unknown,
	context: RequestContext,
): Promise<{ inviteUrl: string; expiresAt: string }> {
	const { requests, invites, requireGrant, refuseWhileConnectOpens } = host;
	requireGrant(context.dappOrigin);
	const label = inviteLabelOf(params);
	if (label === null) {
		throw new TransportRpcError(
			RPC_ERRORS.INVALID_PARAMS,
			"giano_inviteMember takes [{ label }]: 1 to 120 characters with no control or formatting characters",
		);
	}
	if (!invites) {
		throw new TransportRpcError(
			RPC_ERRORS.UNSUPPORTED_METHOD,
			"this wallet does not support member invites",
			{ reason: INVITES_NOT_ENABLED_REASON },
		);
	}
	if (!runtime.injection.getSessionToken()) {
		throw new TransportRpcError(
			RPC_ERRORS.UNAUTHORIZED,
			"Sign in to the wallet before inviting a member",
		);
	}
	let policy: { enabled: boolean } | null;
	try {
		policy = await invites.policy(runtime);
	} catch (error) {
		throw toRpcError(error, runtime.injection.isWalletApiUrl);
	}
	// Refused before any screen: a tenant without invites never asks the admin anything.
	if (!policy?.enabled) {
		throw new TransportRpcError(
			RPC_ERRORS.UNSUPPORTED_METHOD,
			"member invites are not enabled for this wallet",
			{ reason: INVITES_NOT_ENABLED_REASON },
		);
	}
	// No link can be given from an opaque origin: refused before the admin is asked, and before
	// an invite opens whose token would be lost.
	const origin = invites.walletOrigin();
	if (!origin || origin === "null") {
		throw new TransportRpcError(
			RPC_ERRORS.UNSUPPORTED_METHOD,
			"member invites need the wallet's own origin",
			{ reason: INVITES_NOT_ENABLED_REASON },
		);
	}
	refuseWhileConnectOpens();
	await requests.requestConsent({
		kind: "invite",
		method,
		params: { label },
		...screenOf(runtime, context.dappOrigin),
	});
	requireGrant(context.dappOrigin);
	try {
		const opened = await invites.open(runtime, label);
		return {
			inviteUrl: inviteUrl(origin, opened.inviteToken),
			expiresAt: opened.expiresAt,
		};
	} catch (error) {
		if ((error as { code?: string }).code === INVITES_NOT_ENABLED_REASON) {
			throw new TransportRpcError(
				RPC_ERRORS.UNSUPPORTED_METHOD,
				"member invites are not enabled for this wallet",
				{ reason: INVITES_NOT_ENABLED_REASON },
			);
		}
		throw toRpcError(error, runtime.injection.isWalletApiUrl);
	}
}
