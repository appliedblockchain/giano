export const log = (message: string, data?: unknown) =>
	console.log(`[paymaster-admin] sponsorship signer: ${message}`, data ?? "");
