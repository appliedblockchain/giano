import { readFileSync } from "node:fs";
import react from "@vitejs/plugin-react";
import { type Connect, defineConfig } from "vite";

/**
 * Serves `/config.json` with GIANO_PASSKEY_DEVICE_PREFERENCE applied, for both `vite dev`
 * and `vite preview`. An empty value counts as unset, as `:-` does in docker/entrypoint.sh.
 */
const serveRuntimeConfig: Connect.NextHandleFunction = (
	request,
	response,
	next,
) => {
	if (request.url?.split("?")[0] !== "/config.json") return next();
	const config = JSON.parse(
		readFileSync(new URL("./public/config.json", import.meta.url), "utf8"),
	);
	config.passkeyDevicePreference =
		process.env.GIANO_PASSKEY_DEVICE_PREFERENCE || "browser-default";
	response.setHeader("Content-Type", "application/json");
	response.end(JSON.stringify(config));
};

const packageJson = JSON.parse(
	readFileSync(new URL("./package.json", import.meta.url), "utf8"),
) as { version: string };

export default defineConfig({
	// The wallet reports its own version in the transport handshake (`walletVersion`).
	define: { __WALLET_VERSION__: JSON.stringify(packageJson.version) },
	plugins: [
		react(),
		{
			name: "wallet-runtime-config",
			configureServer(server) {
				server.middlewares.use(serveRuntimeConfig);
			},
			configurePreviewServer(server) {
				server.middlewares.use(serveRuntimeConfig);
			},
		},
	],
	server: {
		port: 5173,
		// dev parity with the nginx proxy: /api and /.well-known go to the wallet-api, with the
		// page's Host, which wallet-api resolves the tenant by
		proxy: {
			"/api": {
				target: "http://localhost:8080",
				rewrite: (p) => p.replace(/^\/api/, ""),
			},
			"/.well-known/webauthn": {
				target: "http://localhost:8080",
			},
		},
	},
	build: { sourcemap: true },
});
