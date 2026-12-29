import { ADMIN_KEY, TEST_ORIGIN } from "../setup.js";

/** The headers of a wallet request made with a session: the tenant's Origin and the bearer token. */
export const sessionHeaders = (
	token: string,
	origin: string = TEST_ORIGIN,
) => ({
	origin,
	authorization: `Bearer ${token}`,
});

/** The header of a tenant-admin request: the tenant's admin key as a bearer token. */
export const adminHeaders = (adminKey: string = ADMIN_KEY) => ({
	authorization: `Bearer ${adminKey}`,
});
