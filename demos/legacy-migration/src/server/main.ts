import { createServer } from "node:http";
import { resolve } from "node:path";
import { createServer as createVite } from "vite";
import { createApi } from "./api";
import { appRoot, settings } from "./config";

/**
 * Escrow Market: one Node process serving the app's backend (/api) and its page (Vite in
 * middleware mode). Routed by portless at http://escrow.localhost (e2e/origins.mjs).
 */
const api = createApi();
const httpServer = createServer();
const vite = await createVite({
	root: resolve(appRoot, "src/web"),
	server: {
		middlewareMode: true,
		hmr: { server: httpServer },
		allowedHosts: true,
	},
	appType: "spa",
	logLevel: "warn",
});

httpServer.on("request", async (request, response) => {
	if (await api.handle(request, response)) return;
	vite.middlewares(request, response);
});

httpServer.listen(settings.port, "127.0.0.1", async () => {
	await api.ready;
	console.log(
		[
			"",
			"Escrow Market (first-generation Giano wallet, moving to Next Gen Giano) is running.",
			`  App:          ${settings.appOrigin}   (loopback http://127.0.0.1:${settings.port})`,
			`  Giano wallet: ${settings.walletUrl}`,
			`  Chain:        ${settings.rpcUrl} (${settings.chainId})`,
			`  v0.7 bundler: ${settings.bundlerV07Url}`,
			"",
		].join("\n"),
	);
});

const shutdown = () => {
	void vite.close();
	httpServer.close(() => process.exit(0));
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
