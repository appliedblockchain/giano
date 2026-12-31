import * as http from "node:http";
import { type BrowserContext, expect, type Page, test } from "@playwright/test";
import {
	type Address,
	createWalletClient,
	type Hex,
	parseAbi,
	parseEther,
	http as viemHttp,
} from "viem";

import { CHAINS, loopbackOf, ORIGINS } from "../origins.mjs";
import { ADDRESSES, chainA, freshAddress, operationsFrom } from "./chain-reads";
import { OPERATOR } from "./console-wallet";
import {
	addVirtualAuthenticator,
	closePasskeyCreated,
	expectOutContains,
	openWalletPopup,
	readConnectedAddress,
	seedCredentials,
	TENANTS,
	type Tenant,
	trackResidentCredentials,
} from "./helpers";
import { platformCall, platformSignIn } from "./platform-api";

/**
 * A new application, from nothing to its first sponsored user, on a stack that is already running:
 * the platform admin creates the tenant, registers and funds it on chain, the tenant's backend
 * allows a contract with the key it was given, and a person creates a wallet on the tenant's own
 * origin and sends a transaction the tenant pays for. Then what the platform admin can change
 * afterwards, seen from the application's and the user's side.
 *
 * The new tenant's two names are served by the stack's own wallet-web and dApp Fixture: the test
 * answers the browser's requests for them by forwarding to the loopback ports, with the Host the
 * browser used. wallet-api finds the tenant by that Host, exactly as behind a real DNS name.
 */

const PAYMASTER = parseAbi([
	"function registerTenant(bytes16 tenantId, address withdrawAddress, string slug)",
	"function depositFor(bytes16 tenantId) payable",
	"function setTenantEnabled(bytes16 tenantId, bool enabled)",
	"function withdrawTenant(bytes16 tenantId, uint256 amount, address to)",
	"function getTenant(bytes16 tenantId) view returns ((bool registered, bool enabled, bool hasFeeOverride, address withdrawAddress, uint128 balance, uint128 deficit, uint128 feeWeiOverride))",
]);

/** Forwards one browser request to a loopback port, keeping the Host it was sent to. */
function forward(
	base: string,
	url: URL,
	method: string,
	headers: Record<string, string>,
	body: Buffer | null,
) {
	return new Promise<{
		status: number;
		headers: Record<string, string>;
		body: Buffer;
	}>((resolve, reject) => {
		const {
			"accept-encoding": _encoding,
			"content-length": _length,
			...kept
		} = headers;
		const request = http.request(
			new URL(url.pathname + url.search, base),
			{
				method,
				headers: {
					...kept,
					host: url.host,
					...(body ? { "content-length": String(body.length) } : {}),
				},
			},
			(response) => {
				const chunks: Buffer[] = [];
				response.on("data", (chunk) => chunks.push(chunk));
				response.on("end", () => {
					const answered: Record<string, string> = {};
					for (const [name, value] of Object.entries(response.headers))
						if (value !== undefined && name !== "transfer-encoding")
							answered[name] = Array.isArray(value) ? value.join(", ") : value;
					resolve({
						status: response.statusCode ?? 502,
						headers: answered,
						body: Buffer.concat(chunks),
					});
				});
			},
		);
		request.on("error", reject);
		request.end(body ?? undefined);
	});
}

/** Serves the new tenant's wallet origin and its application to this browser context. */
async function serveTenant(context: BrowserContext, tenant: Tenant) {
	const serve = (origin: string, port: string, rewrite?: boolean) =>
		context.route(`${origin}/**`, async (route) => {
			const request = route.request();
			const answer = await forward(
				loopbackOf(port),
				new URL(request.url()),
				request.method(),
				await request.allHeaders(),
				request.postDataBuffer(),
			);
			if (rewrite) {
				// The fixture's bundle names the stock wallet; this application has its own.
				answer.body = Buffer.from(
					answer.body
						.toString("utf8")
						.replaceAll(ORIGINS.wallet, tenant.walletUrl),
				);
				delete answer.headers["content-length"];
			}
			await route.fulfill(answer);
		});
	await serve(tenant.walletUrl, "wallet");
	await serve(tenant.dappUrl, "app", true);
}

/** The stock wallet's connect action, whichever outcome its label names. */
const connectAction = (popup: Page) => popup.locator("button[data-approve]");

const DAPP_LABEL = "Onboarded app";

test.describe("a new tenant", () => {
	let admin: Record<string, string>;
	let tenant: Tenant;
	let version: number;
	const created: string[] = [];

	/** Creates a tenant with its own names, open to its own application. */
	async function createTenant(extra: Record<string, unknown> = {}) {
		const slug = `onboard-${Date.now()}`;
		tenant = {
			...TENANTS.stock,
			slug: slug as Tenant["slug"],
			walletUrl: `http://wallet-${slug}.localhost`,
			dappUrl: `http://app-${slug}.localhost`,
		};
		const response = await platformCall("POST", "/v1/platform/tenants", {
			headers: admin,
			body: {
				slug,
				walletOrigin: tenant.walletUrl,
				rpName: DAPP_LABEL,
				allowedDappOrigins: [tenant.dappUrl],
				corsOrigins: [tenant.dappUrl],
				openRegistration: true,
				adminKeys: [{ label: "backend" }],
				...extra,
			},
		});
		expect(response.status).toBe(201);
		created.push(slug);
		const body = response.json<{
			tenant: { id: string; version: number };
			adminKeys: { key: string }[];
		}>();
		version = body.tenant.version;
		tenant.adminKey = body.adminKeys[0].key;
		return body.tenant;
	}

	async function edit(patch: Record<string, unknown>) {
		const response = await platformCall(
			"PATCH",
			`/v1/platform/tenants/${tenant.slug}`,
			{ headers: { ...admin, "if-match": `"${version}"` }, body: patch },
		);
		expect(response.status).toBe(200);
		version = response.json<{ version: number }>().version;
	}

	/** Creates a wallet on the tenant's own origin, as its first user does. */
	async function connect(page: Page) {
		await page.goto(tenant.dappUrl);
		const popup = await openWalletPopup(page, "#connect");
		await popup.waitForURL(`${tenant.walletUrl}/**`);
		const { cdp } = await addVirtualAuthenticator(popup);
		const credentials = trackResidentCredentials(cdp);
		await expect(popup.locator(".brand")).toHaveText(DAPP_LABEL);
		await connectAction(popup).click();
		await closePasskeyCreated(popup);
		await expectOutContains(page, 'accounts: ["0x');
		return { credentials, address: await readConnectedAddress(page) };
	}

	test.beforeAll(async () => {
		admin = { authorization: `Bearer ${await platformSignIn()}` };
	});

	test.afterAll(async () => {
		// A tenant holding a balance cannot be deleted; suspended, it resolves nowhere.
		for (const slug of created) {
			const { status } = await platformCall(
				"POST",
				`/v1/platform/tenants/${slug}/suspend`,
				{ headers: admin, body: { reason: "e2e cleanup" } },
			);
			expect(status).toBe(200);
		}
	});

	test("goes from created to its first user's sponsored transaction, paid from its own balance, and out again", async ({
		page,
	}) => {
		const { id } = await createTenant();
		const tenantId = `0x${id.replaceAll("-", "")}` as Hex;
		await serveTenant(page.context(), tenant);

		const operator = createWalletClient({
			account: OPERATOR as Address,
			transport: viemHttp(CHAINS.a.rpc),
		});
		const contract = {
			address: ADDRESSES.sponsorshipPaymaster,
			abi: PAYMASTER,
			chain: null,
		} as const;
		for (const hash of [
			await operator.writeContract({
				...contract,
				functionName: "registerTenant",
				args: [tenantId, OPERATOR as Address, tenant.slug],
			}),
			await operator.writeContract({
				...contract,
				functionName: "depositFor",
				args: [tenantId],
				value: parseEther("1"),
			}),
		])
			expect((await chainA.waitForTransactionReceipt({ hash })).status).toBe(
				"success",
			);

		const asTenant = (method: string, path: string, body?: unknown) =>
			platformCall(
				method,
				`/v1/admin/sponsorship${path}?chainId=${CHAINS.a.chainId}`,
				{ headers: { authorization: `Bearer ${tenant.adminKey}` }, body },
			);
		const balance = async () =>
			BigInt(
				(await asTenant("GET", "/balance")).json<{ balanceWei: string }>()
					.balanceWei,
			);
		expect(
			(
				await asTenant("PUT", "", {
					enabled: true,
					maxCostPerTxWei: parseEther("0.5").toString(),
				})
			).status,
		).toBe(200);
		expect(
			(
				await asTenant("POST", "/rules", {
					contract: ADDRESSES.testErc20,
					functions: "all",
				})
			).status,
		).toBe(201);
		await expect.poll(balance, { timeout: 30_000 }).toBe(parseEther("1"));

		const { credentials, address } = await connect(page);
		const popup = await openWalletPopup(page, "#send-erc20");
		const { cdp, authenticatorId } = await addVirtualAuthenticator(popup);
		await seedCredentials(cdp, authenticatorId, credentials);
		await popup
			.getByRole("button", { name: tenant.ui.approveTx })
			.click({ timeout: 30_000 });
		await expectOutContains(page, "success: true");

		const operations = await operationsFrom(address);
		expect(operations.length).toBeGreaterThan(0);
		for (const { args } of operations) {
			expect(args.success).toBe(true);
			expect(args.paymaster).toBe(ADDRESSES.sponsorshipPaymaster);
		}
		await expect
			.poll(balance, { timeout: 30_000 })
			.toBeLessThan(parseEther("1"));

		// Its balance is still there, so it cannot be deleted by mistake.
		await platformCall("POST", `/v1/platform/tenants/${tenant.slug}/suspend`, {
			headers: admin,
			body: { reason: "e2e" },
		});
		created.splice(created.indexOf(tenant.slug), 1);
		const remove = () =>
			platformCall("DELETE", `/v1/platform/tenants/${tenant.slug}`, {
				headers: admin,
			});
		const refused = await remove();
		expect(refused.status).toBe(409);
		expect(refused.json()).toMatchObject({ error: "tenant-has-funds" });

		// The tenant takes back what is left, to the last wei, and then it can go.
		// Switched off on chain too, or the service would report a drift for as long as it runs.
		const disabled = await operator.writeContract({
			...contract,
			functionName: "setTenantEnabled",
			args: [tenantId, false],
		});
		expect(
			(await chainA.waitForTransactionReceipt({ hash: disabled })).status,
		).toBe("success");
		const { balance: left } = await chainA.readContract({
			...contract,
			functionName: "getTenant",
			args: [tenantId],
		});
		const treasurer = freshAddress();
		const withdrawal = await operator.writeContract({
			...contract,
			functionName: "withdrawTenant",
			args: [tenantId, left, treasurer],
		});
		expect(
			(await chainA.waitForTransactionReceipt({ hash: withdrawal })).status,
		).toBe("success");
		expect(await chainA.getBalance({ address: treasurer })).toBe(left);
		await expect
			.poll(async () => (await remove()).status, { timeout: 60_000 })
			.toBe(204);
	});

	test("an application taken off the tenant's list can no longer open its wallet", async ({
		page,
	}) => {
		await createTenant();
		await serveTenant(page.context(), tenant);
		await page.goto(tenant.dappUrl);
		const allowed = await openWalletPopup(page, "#connect");
		await expect(connectAction(allowed)).toBeVisible();
		await allowed.close();
		await expectOutContains(page, "connect:error:");

		await edit({ allowedDappOrigins: ["https://another.example.com"] });
		await page.reload();
		const popup = await openWalletPopup(page, "#connect");
		await expectOutContains(page, "connect:error:");
		await expect(page.getByTestId("out")).not.toContainText("accounts:");
		if (!popup.isClosed()) await expect(connectAction(popup)).toHaveCount(0);
	});

	test("with registration closed, only the tenant's own backend can start a sign-up", async () => {
		await createTenant({ openRegistration: false });
		const start = (headers: Record<string, string> = {}) =>
			platformCall("POST", "/v1/webauthn/options", {
				headers: { origin: tenant.walletUrl, ...headers },
				body: { externalUserId: "customer-1", kind: "registration" },
			});
		expect((await start()).status).toBe(401);
		expect(
			(
				await start({
					authorization: `Bearer ${TENANTS.stock.adminKey}`,
				})
			).status,
		).toBe(401);
		const vouched = await start({ authorization: `Bearer ${tenant.adminKey}` });
		expect(vouched.status).toBe(200);
		expect(vouched.json()).toMatchObject({
			kind: "registration",
			userExists: false,
		});
	});

	test("an edit made from an old copy is refused, and its identity can never change", async () => {
		await createTenant();
		const path = `/v1/platform/tenants/${tenant.slug}`;
		const old = version;
		await edit({ rpName: "Renamed" });
		const stale = await platformCall("PATCH", path, {
			headers: { ...admin, "if-match": `"${old}"` },
			body: { rpName: "From an old copy" },
		});
		expect(stale.status).toBe(412);
		const moved = await platformCall("PATCH", path, {
			headers: { ...admin, "if-match": `"${version}"` },
			body: { walletOrigin: "http://elsewhere.localhost" },
		});
		expect(moved.status).toBe(422);
		const read = await platformCall("GET", path, { headers: admin });
		expect(read.json<{ tenant: unknown }>().tenant).toMatchObject({
			rpName: "Renamed",
			walletOrigin: tenant.walletUrl,
		});
	});

	test("an admin key stops working the moment it is revoked", async () => {
		await createTenant();
		const path = `/v1/platform/tenants/${tenant.slug}`;
		const issued = await platformCall("POST", `${path}/admin-keys`, {
			headers: admin,
			body: { label: "second" },
		});
		expect(issued.status).toBe(201);
		const { id, key } = issued.json<{ id: string; key: string }>();
		const use = async (secret: string) =>
			(
				await platformCall("GET", "/v1/admin/ror-origins", {
					headers: { authorization: `Bearer ${secret}` },
				})
			).status;
		expect(await use(key)).toBe(200);
		expect(
			(
				await platformCall("DELETE", `${path}/admin-keys/${id}`, {
					headers: admin,
				})
			).status,
		).toBe(204);
		expect(await use(key)).toBe(401);
		expect(await use(tenant.adminKey)).toBe(200);
	});
});
