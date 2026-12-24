/**
 * A refusal with the HTTP status and error code the API answers with. Thrown from a route or from
 * the service it calls; the error handler (plugins/error-handler.ts) answers
 * `{ error: code, message, ...detail }` with `statusCode`.
 *
 * A service's own refusals are subclasses, so a route needs no mapper of its own.
 */
export class ApiError extends Error {
	constructor(
		public readonly statusCode: number,
		public readonly code: string,
		message: string,
		/** Extra fields of the response body, beside `error` and `message`. */
		public readonly detail: Record<string, unknown> = {},
	) {
		super(message);
		this.name = "ApiError";
	}

	/** The HTTP status, under the name the service write errors have always used. */
	get status(): number {
		return this.statusCode;
	}
}
