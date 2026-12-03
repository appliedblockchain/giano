import { stdSerializers } from "pino";

/**
 * The logger's serializers for an error under `err` or `error`. viem's errors, and ox's, put the
 * call's arguments, the HTTP request body and the node's URL in their message, their stack and their
 * own fields (`body`, `url`, `args`, `metaMessages`, `details`). That is calldata, a signed
 * transaction, or a provider key in the URL's path. Logs leave the host, so an error that is such an
 * error, or that one of these errors caused, is logged with viem's `shortMessage` as its message
 * and only the frames of its stack. Every other error is logged as pino logs it.
 *
 * wallet-api has the same file (services/wallet-api/src/log-serializers.ts).
 */
export const logSerializers = { err: serializeError, error: serializeError };

/** What the serializer writes for an error; the same shape as pino's own. */
type SerializedError = {
	type: string;
	message: string;
	stack: string;
	[key: string]: unknown;
};

type ViemLikeError = Error & { shortMessage: string };

/** The first error in `error`'s cause chain that carries a `shortMessage`, as viem's and ox's do. */
function viemLikeCause(error: unknown): ViemLikeError | undefined {
	for (
		let current: unknown = error, depth = 0;
		current instanceof Error && depth < 10;
		current = current.cause, depth++
	) {
		if (
			typeof (current as { shortMessage?: unknown }).shortMessage === "string"
		)
			return current as ViemLikeError;
	}
	return undefined;
}

/**
 * Typed as pino's `stdSerializers.err`, and like it, it returns any value that is not an error
 * unchanged.
 */
export function serializeError(error: Error): SerializedError {
	if (!(error instanceof Error)) return error;
	const cause = viemLikeCause(error);
	if (!cause) return stdSerializers.err(error);
	const { code, status } = cause as { code?: unknown; status?: unknown };
	// The stack's first lines repeat the full message; its frames name only files and functions.
	const frames = (error.stack ?? "")
		.split("\n")
		.filter((line) => /^\s+at /.test(line));
	return {
		type: error.name,
		message: cause.shortMessage,
		stack: [`${error.name}: ${cause.shortMessage}`, ...frames].join("\n"),
		...(cause === error ? {} : { causeType: cause.name }),
		...(typeof code === "number" ? { code } : {}),
		...(typeof status === "number" ? { status } : {}),
	};
}
