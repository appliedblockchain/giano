import { displayNameOf } from "@appliedblockchain/giano-wallet-transport";

/**
 * The name a new passkey shows in the browser's and the password manager's picker:
 * `<brand> · <name>`, or the brand alone without a valid name (openspec app-passkey-names). The brand
 * always comes first, so a name the application gave can neither hide nor imitate it.
 *
 * @param name - Who the passkey is for: the name the application gave for its user, or an invite's
 *               label. Ignored when it breaks the rule of `displayNameOf`, and when it is an address,
 *               which users do not recognise.
 * @param _now - Deprecated and ignored: the name no longer carries the day. Kept so a caller that
 *               passes it still compiles.
 */
export function passkeyName(brand: string, name?: string, _now?: Date): string {
	const valid = displayNameOf(name);
	if (valid === null || /^0x[0-9a-fA-F]{40}$/.test(valid)) return brand;
	return `${brand} · ${valid}`;
}
