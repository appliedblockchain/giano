import {
	type GianoProviderInjection,
	isGianoProviderInjection,
} from "../injection";
import { resultValidators, synchronousHooks } from "./validation-hooks";

/**
 * Wraps the implementation of a Giano provider injection with validation hooks,
 * without modifying the original implementation instance.
 *
 * The wrapped implementation instance is returned, which includes the original
 * implementation instance as a property `implementation`.
 *
 * Optional hooks that are `undefined` are not wrapped, and stay `undefined` (so
 * code can check if this hook is to be used or not). This brings a edge case
 * limitation for optional hooks if the implementation is changed at runtime:
 * - a hook that was `undefined` is now defined; this wrapper will still have it
 *   `undefined` and will not call the new hook.
 * - a hook that was defined is now `undefined`; this wrapper will fail trying to
 *   call the hook in the implementation which is now `undefined`.
 *
 * @param implementation - The implementation of a Giano provider injection
 * @returns The wrapped implementation with validation hooks
 */
export const withValidation = <
	I extends GianoProviderInjection = GianoProviderInjection,
>(
	implementation: I,
): I & { readonly implementation: I } => {
	if (!isGianoProviderInjection(implementation)) {
		throw new Error("Invalid Giano provider injection implementation");
	}

	const injection = { implementation } as I & { readonly implementation: I };

	// Each hook is typed against its own key; the loop only ever pairs a key with its own validator.
	const hooks = injection as Record<keyof GianoProviderInjection, unknown>;
	for (const key of Object.keys(
		resultValidators,
	) as (keyof GianoProviderInjection)[]) {
		if (implementation[key] === undefined) {
			hooks[key] = undefined;
			continue;
		}
		const validate = resultValidators[key] as (result: unknown) => unknown;
		// The hook is read from the implementation at each call, not captured here.
		const callHook = (args: unknown[]): unknown =>
			(
				injection.implementation[key] as (
					this: unknown,
					...args: unknown[]
				) => unknown
			).apply(injection.implementation, args);
		hooks[key] = synchronousHooks.has(key)
			? (...args: unknown[]) => validate(callHook(args))
			: async (...args: unknown[]) => validate(await callHook(args));
	}
	return injection;
};
