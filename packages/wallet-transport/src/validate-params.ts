/**
 * Checks the parts of a wallet request that no consent screen can make sense of: a `to` that is
 * not an address, or `data` that is not hex. Such a request is malformed, and is refused with
 * JSON-RPC -32602 before the popup opens (on the dApp side) and again before consent (on the
 * wallet side), instead of reaching a screen that can only show it as unexplainable.
 *
 * Only the shapes this module recognises are checked. Anything else (params that are not an
 * array, a transaction that is not an object, a `to` or `data` that is not a primitive string) is
 * left to the wallet's own checks, which refuse it with their own errors.
 */

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const HEX_BYTES = /^0x(?:[0-9a-fA-F]{2})*$/;

/** Why the params of `method` are invalid, or null when they are fine or not checked here. */
export function invalidParamsReason(
	method: string,
	params: unknown,
): string | null {
	if (method === "personal_sign" || method === "eth_sign") {
		const message = Array.isArray(params)
			? params[method === "personal_sign" ? 0 : 1]
			: undefined;
		return typeof message === "string"
			? null
			: `${method}: the message must be a string`;
	}
	if (method !== "eth_sendTransaction" && method !== "signed_eth_call") {
		return null;
	}
	if (!Array.isArray(params)) return null;
	const [transaction] = params as unknown[];
	if (
		typeof transaction !== "object" ||
		transaction === null ||
		Array.isArray(transaction)
	) {
		return null;
	}
	const { to, data } = transaction as { to?: unknown; data?: unknown };

	if (method === "signed_eth_call") {
		if (to === undefined || to === null) {
			return "signed_eth_call: `to` is required";
		}
		if (data === undefined || data === null || data === "" || data === "0x") {
			return "signed_eth_call: `data` is required";
		}
	}
	// eth_sendTransaction without `to` deploys a contract; the wallet shows it as such.
	if (typeof to === "string" && !ADDRESS.test(to)) {
		return `${method}: \`to\` must be a 20-byte hex address`;
	}
	if (typeof data === "string" && !HEX_BYTES.test(data)) {
		return `${method}: \`data\` must be 0x-prefixed hex bytes`;
	}
	return null;
}
