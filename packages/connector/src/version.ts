/** Replaced at build with the `version` of this package's `package.json` (see `tsdown.base.mts`). */
declare const __GIANO_PACKAGE_VERSION__: string;

/**
 * The version of this package, as published. The provider sends it to the wallet in the transport
 * handshake (`sdkVersion`), so a wallet can tell which connector a dApp runs.
 */
export const SDK_VERSION: string = __GIANO_PACKAGE_VERSION__;
