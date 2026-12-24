import {
	type ConnectPrompt,
	connectPromptOf,
	displayNameOf,
	loginHintOf,
} from "@appliedblockchain/giano-wallet-transport";

/** The options of the provider that travel with each connect. A function is read at each connect. */
export type ConnectOptionSources = {
	passkeyUserName?: string | (() => string | undefined);
	loginHint?: string | (() => string | undefined);
	prompt?: ConnectPrompt | (() => ConnectPrompt | undefined);
};

type ConnectOptionName = "passkeyUserName" | "loginHint" | "prompt";

/**
 * A value the application gave for a connect, checked: undefined when it gave none or an invalid
 * one, because a bad value never fails a connect. The warning never prints the value, which may
 * contain personal data.
 */
const checkedValue = <T>(
	name: ConnectOptionName,
	given: unknown,
	check: (value: unknown) => T | null,
	rule: string,
): T | undefined => {
	if (given === undefined) return undefined;
	const value = check(given);
	if (value !== null) return value;
	// An async function's promise is not a value and is not awaited. Its rejection is dropped:
	// unhandled, the browser would print the error.
	Promise.resolve(given).catch(() => {});
	console.warn(`[giano] ${name} is ignored: it must be ${rule}`);
	return undefined;
};

/**
 * Builds the function that adds the provider's connect options to the params of an
 * `eth_requestAccounts` request.
 */
export function createConnectOptions(
	params: ConnectOptionSources,
): (requestParams: unknown) => unknown {
	/**
	 * One of the provider's connect options, read and checked (see checkedValue). A function's error
	 * is not printed either.
	 */
	const connectOption = <T>(
		name: ConnectOptionName,
		check: (value: unknown) => T | null,
		rule: string,
	): T | undefined => {
		const option = params[name];
		let given: unknown;
		try {
			given = typeof option === "function" ? option() : option;
		} catch {
			console.warn(
				`[giano] ${name} threw an error; the connect continues without it`,
			);
			return undefined;
		}
		return checkedValue(name, given, check, rule);
	};

	/**
	 * The connect's params with the provider's options. A `loginHint` or `prompt` given with the
	 * request itself wins over the option, so one button can ask for an account of its own. One that
	 * is undefined or invalid is left out, and the option applies.
	 */
	const withConnectOptions = (requestParams: unknown): unknown => {
		const passkeyUserName = connectOption(
			"passkeyUserName",
			displayNameOf,
			"a string of 1 to 120 characters with no control or formatting characters",
		);
		const [first, ...rest] = Array.isArray(requestParams) ? requestParams : [];
		const ofRequest: Record<string, unknown> =
			typeof first === "object" && first !== null ? first : {};
		const choose = <T>(
			name: "loginHint" | "prompt",
			check: (value: unknown) => T | null,
			rule: string,
		): T | undefined =>
			checkedValue(name, ofRequest[name], check, rule) ??
			connectOption(name, check, rule);
		const loginHint = choose("loginHint", loginHintOf, "a wallet address");
		const prompt = choose(
			"prompt",
			connectPromptOf,
			'"select_account" or "create"',
		);
		if (
			passkeyUserName === undefined &&
			loginHint === undefined &&
			prompt === undefined &&
			!("loginHint" in ofRequest) &&
			!("prompt" in ofRequest)
		)
			return requestParams;
		const { loginHint: _hint, prompt: _prompt, ...others } = ofRequest;
		return [
			{
				...others,
				...(loginHint !== undefined ? { loginHint } : {}),
				...(prompt !== undefined ? { prompt } : {}),
				...(passkeyUserName !== undefined ? { passkeyUserName } : {}),
			},
			...rest,
		];
	};

	return withConnectOptions;
}
