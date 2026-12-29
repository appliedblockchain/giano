import { GianoError } from "../giano-error";

/**
 * A failed call to wallet-api: the one error type every client in this package throws for it.
 *
 * `code` is the machine-readable reason, the thing to compare: wallet-api's own `error` code when
 * it answered with one, `no-session` when the call needed a session and there was none (nothing
 * was sent), `session-replaced` when the answer was a 401 for a token a sign-in has since replaced
 * (send the request again), and the HTTP status as a string when the answer carried no code. A
 * sponsorship refusal carries the JSON-RPC number of its reason. `status` is the HTTP status, when
 * there was a response.
 *
 * A session that wallet-api refused while it was still the current one is not this error: it is a
 * `SessionEndedError`, because the session is gone and no retry brings it back.
 */
export class WalletApiError extends GianoError {
	override readonly name: string = "WalletApiError";
	readonly code: string | number;
	readonly status?: number;

	constructor(
		message: string,
		args: { code: string | number; status?: number; cause?: unknown },
	) {
		super(message, { cause: args.cause });
		this.code = args.code;
		if (args.status !== undefined) this.status = args.status;
	}
}
