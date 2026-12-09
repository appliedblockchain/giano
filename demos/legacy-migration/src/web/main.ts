import { type Address, encodeFunctionData, type Hex, parseUnits } from "viem";
import {
	dollarAbi,
	ERC1271_MAGIC_VALUE,
	escrowAbi,
	walletAbi,
} from "../shared/abis";
import { migrationCalls } from "../shared/legacy-account";
import type { AccountView, AppConfig, User } from "../shared/types";
import {
	authenticatorFlags,
	encodeWebAuthnAuth,
	ownerBytesOf,
	wrapSignature,
} from "../shared/webauthn";
import { api } from "./api";
import { publicClientOf } from "./chain";
import { type FirstGenResult, sendFirstGen } from "./first-gen";
import { connectGiano, sendWithGiano } from "./giano";
import { browserSigner, createPasskey, discoverPasskey } from "./passkey";
import { dollars, guarded, h, logActivity, short, storage } from "./ui";
import "./style.css";

const USER_KEY = "escrow-market:user";
const GIANO_KEY = "escrow-market:giano-address";

type State = {
	config: AppConfig;
	user: User | null;
	account: AccountView | null;
	/** The key the Giano wallet posted back during a move, checked against wallet-api's copy. */
	pendingKey: { x: Hex; y: Hex; fingerprint: string } | null;
	/** The Giano wallet address the connector returned, once connected. */
	gianoAddress: Address | null;
};

const app = document.querySelector<HTMLDivElement>("#app") as HTMLDivElement;
let state: State;

/** How the first-generation passkey is asked to verify the user: as created (see sign-up). */
const firstGenUV = (user: User): UserVerificationRequirement =>
	user.createdWithUserVerification ? "preferred" : "discouraged";

function logFirstGen(label: string, result: FirstGenResult) {
	const uv =
		result.userVerified === null
			? ""
			: ` · UV flag ${result.userVerified ? "set" : "NOT set"}`;
	if (result.ok)
		logActivity(
			"ok",
			`${label}: done (embedded wallet, EntryPoint v0.7)`,
			`tx ${short(result.transactionHash)}${uv}`,
		);
	else logActivity("error", `${label}: refused`, `${result.error}${uv}`);
	return result;
}

async function refresh() {
	state.account = state.user ? await api.account(state.user.id) : null;
	render();
}

// ── Embedded first-generation wallet ────────────────────────────────────────────

async function signUp(button: HTMLButtonElement) {
	await guarded(button, async () => {
		const name =
			(document.querySelector<HTMLInputElement>("#name")?.value ?? "").trim() ||
			"Alex";
		const presenceOnly =
			document.querySelector<HTMLInputElement>("#presence-only")?.checked ??
			false;
		const passkey = await createPasskey({
			userName: `${name} · Escrow Market`,
			userVerification: presenceOnly ? "discouraged" : "preferred",
		});
		logActivity(
			"ok",
			"Passkey created for Escrow Market",
			`UV flag at creation: ${passkey.userVerified ? "set" : "NOT set"}`,
		);
		const user = await api.register({
			name,
			credentialId: passkey.credentialId,
			x: passkey.x,
			y: passkey.y,
			createdWithUserVerification: passkey.userVerified && !presenceOnly,
		});
		state.user = user;
		storage.set(USER_KEY, user.id);
		logActivity(
			"ok",
			`Account ready: ${short(user.address)}`,
			"1,000 dUSD to start with",
		);
		await refresh();
	});
}

async function signIn(button: HTMLButtonElement) {
	await guarded(button, async () => {
		const credentialId = await discoverPasskey();
		state.user = await api.lookup(credentialId);
		storage.set(USER_KEY, state.user.id);
		logActivity("ok", `Signed in as ${state.user.name}`);
		await refresh();
	});
}

function signOut() {
	state.user = null;
	state.account = null;
	state.gianoAddress = null;
	storage.set(USER_KEY, null);
	storage.set(GIANO_KEY, null);
	render();
}

const transfer = (config: AppConfig, amount: string) => ({
	to: config.dollar,
	data: encodeFunctionData({
		abi: dollarAbi,
		functionName: "transfer",
		args: [config.freelancer, parseUnits(amount, 6)],
	}),
});

async function firstGen(label: string, calls: { to: Hex; data: Hex }[]) {
	const user = state.user as User;
	logActivity("info", `${label}: confirm with your Escrow Market passkey…`);
	const result = logFirstGen(
		label,
		await sendFirstGen({
			config: state.config,
			user,
			calls,
			userVerification: firstGenUV(user),
		}),
	);
	await refresh();
	return result;
}

// ── The move to Giano ───────────────────────────────────────────────────────────

let pollTimer: number | undefined;

async function startMove(button: HTMLButtonElement) {
	await guarded(button, async () => {
		const user = state.user as User;
		const opened = await api.startMove(user.id);
		logActivity(
			"info",
			"Giano is ready to receive your wallet",
			`import ${opened.id}`,
		);
		const url = `${opened.walletUrl}/?import=${encodeURIComponent(opened.claimCode)}`;
		const popup = window.open(
			url,
			"giano-import",
			"popup,width=480,height=720",
		);
		if (!popup)
			logActivity(
				"error",
				"The Giano window was blocked",
				"allow pop-ups for this site and try again",
			);
		// wallet-api is the source of truth for the deposited key; the window's message only
		// tells us to look sooner, and must agree with it.
		window.clearInterval(pollTimer);
		pollTimer = window.setInterval(() => void checkDeposit(), 2000);
	});
}

/**
 * The page asks for the irreversible upgrade only while the import is `filled`. Giano would still
 * complete an expired one after the upgrade (so a late confirmation never strands the user), but a
 * stale move is better started again than signed.
 */
function dropUnconfirmableMove(status: string) {
	state.pendingKey = null;
	logActivity(
		"error",
		status === "expired"
			? "The move expired before it was confirmed. Nothing was signed; open Giano again to restart it."
			: `The move can't be confirmed (it is ${status}). Nothing was signed.`,
	);
	render();
}

async function checkDeposit(fromMessage?: {
	x: Hex;
	y: Hex;
	fingerprint: string;
}) {
	const user = state.user;
	if (!user) return;
	let status: Awaited<ReturnType<typeof api.moveStatus>>;
	try {
		status = await api.moveStatus(user.id);
	} catch (error) {
		window.clearInterval(pollTimer);
		logActivity(
			"error",
			"Could not read the move's status. Open Giano again to restart it.",
			(error as Error).message,
		);
		return;
	}
	if (status.status === "open") return;
	window.clearInterval(pollTimer);
	if (status.status !== "filled" || !status.publicKey) {
		dropUnconfirmableMove(status.status);
		return;
	}
	if (
		fromMessage &&
		(BigInt(fromMessage.x) !== BigInt(status.publicKey.x) ||
			BigInt(fromMessage.y) !== BigInt(status.publicKey.y))
	) {
		logActivity(
			"error",
			"The Giano window and Giano disagree about your new passkey. Nothing was signed.",
		);
		return;
	}
	if (state.pendingKey) return;
	state.pendingKey = status.publicKey;
	logActivity(
		"ok",
		"Giano passkey created",
		`fingerprint ${status.publicKey.fingerprint}`,
	);
	render();
}

window.addEventListener("message", (event) => {
	if (!state || event.origin !== new URL(state.config.walletUrl).origin) return;
	const data = event.data as {
		type?: string;
		x?: Hex;
		y?: Hex;
		fingerprint?: string;
	};
	if (
		data?.type !== "giano:wallet-import" ||
		!data.x ||
		!data.y ||
		!data.fingerprint
	)
		return;
	void checkDeposit({ x: data.x, y: data.y, fingerprint: data.fingerprint });
});

async function confirmMove(button: HTMLButtonElement) {
	await guarded(button, async () => {
		const user = state.user as User;
		const key = state.pendingKey;
		if (!key) return;
		// The upgrade can't be undone: sign it only while Giano can still bind this same key.
		const status = await api.moveStatus(user.id);
		if (
			status.status !== "filled" ||
			!status.publicKey ||
			BigInt(status.publicKey.x) !== BigInt(key.x) ||
			BigInt(status.publicKey.y) !== BigInt(key.y)
		) {
			dropUnconfirmableMove(status.status);
			return;
		}
		const result = await firstGen(
			"Move to Giano (add the Giano passkey, switch to Next Gen)",
			migrationCalls({
				account: user.address,
				newOwner: key,
				nextGenImplementation: state.config.nextGen.implementation,
			}),
		);
		if (!result.ok) return;
		// The account runs Next Gen now. Whatever completion does, refresh, so the page offers
		// to finish the move rather than to sign the upgrade again.
		state.pendingKey = null;
		try {
			await completeMove(user);
		} finally {
			await refresh();
		}
	});
}

/** Has Giano bind the new passkey to the account. Idempotent, so it is safe to retry. */
async function completeMove(user: User) {
	const done = await api.completeMove(user.id);
	logActivity(
		"ok",
		"Giano now recognises your wallet",
		short(done.walletAddress),
	);
	state.user = await api.lookup(user.credentialId);
}

async function finishMove(button: HTMLButtonElement) {
	await guarded(button, async () => {
		try {
			await completeMove(state.user as User);
		} finally {
			await refresh();
		}
	});
}

// ── Next Gen Giano, through the connector SDK ───────────────────────────────────

async function gianoConnect(button: HTMLButtonElement) {
	await guarded(button, async () => {
		const address = await connectGiano(state.config);
		state.gianoAddress = address;
		storage.set(GIANO_KEY, address);
		const same = address.toLowerCase() === state.user?.address.toLowerCase();
		logActivity(
			same ? "ok" : "error",
			`Connected to your Giano wallet ${short(address)}`,
			same
				? "the same address as before the move"
				: "a DIFFERENT address than your wallet",
		);
		render();
	});
}

/** One transaction through the Giano wallet, logged. Returns whether it landed and succeeded. */
async function gianoSend(
	label: string,
	call: { to: Address; data: Hex },
): Promise<boolean> {
	const from = state.gianoAddress as Address;
	logActivity("info", `${label}: confirm in the Giano wallet…`);
	let succeeded = false;
	try {
		const result = await sendWithGiano(state.config, from, call);
		const sponsored =
			result.paymaster?.toLowerCase() ===
			state.config.nextGen.paymaster.toLowerCase();
		succeeded = result.success;
		logActivity(
			result.success ? "ok" : "error",
			`${label}: ${result.success ? "done" : "reverted"} (Giano wallet, EntryPoint v0.9)`,
			`tx ${short(result.transactionHash)} · ${sponsored ? "gas sponsored by Giano" : "paid by the account"}`,
		);
	} catch (error) {
		logActivity("error", `${label}: refused`, (error as Error).message);
	}
	await refresh();
	return succeeded;
}

/**
 * Funding an escrow from the Giano wallet takes two transactions: allow the escrow to take the
 * amount, then fund it. The stock wallet signs one transaction per request and has no batch
 * method, and its pop-up closes after each one, so each is its own click: a browser opens a
 * pop-up only straight after a click, not after waiting for the first transaction to land.
 */
function gianoApprove(escrow: AccountView["escrows"][number]) {
	return gianoSend("Fund the escrow, 1 of 2: allow it to take the dUSD", {
		to: state.config.dollar,
		data: encodeFunctionData({
			abi: dollarAbi,
			functionName: "approve",
			args: [escrow.address, BigInt(escrow.amount)],
		}),
	});
}

function gianoFund(escrow: AccountView["escrows"][number]) {
	return gianoSend("Fund the escrow, 2 of 2: fund it", {
		to: escrow.address,
		data: encodeFunctionData({ abi: escrowAbi, functionName: "fund" }),
	});
}

async function openEscrow(user: User) {
	const escrow = await api.openEscrow(user.id, "100");
	logActivity(
		"ok",
		`Escrow opened: ${short(escrow.address)}`,
		`${dollars(escrow.amount)} to fund`,
	);
	await refresh();
}

/**
 * Asks the upgraded account whether the first-generation passkey can still sign for it (ERC-1271,
 * a read: nothing is sent). Next Gen requires the user-verification flag, so a key that never
 * reports it is refused although it is still listed as an owner.
 */
async function checkOldPasskey(button: HTMLButtonElement) {
	await guarded(button, async () => {
		const user = state.user as User;
		const client = publicClientOf(state.config);
		const hash =
			`0x${Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("")}` as Hex;
		const safe = await client.readContract({
			address: user.address,
			abi: walletAbi,
			functionName: "replaySafeHash",
			args: [hash],
		});
		const assertion = await browserSigner({
			credentialId: user.credentialId,
			userVerification: firstGenUV(user),
		})(safe);
		const uv = authenticatorFlags(assertion.authenticatorData).userVerified;
		const result = await client.readContract({
			address: user.address,
			abi: walletAbi,
			functionName: "isValidSignature",
			args: [
				hash,
				wrapSignature(ownerBytesOf(user), encodeWebAuthnAuth(assertion)),
			],
		});
		if (result === ERC1271_MAGIC_VALUE)
			logActivity(
				"ok",
				"Your Escrow Market passkey can still sign for this wallet",
				`UV flag set: keep it as a backup, or remove it in the Giano wallet`,
			);
		else
			logActivity(
				"error",
				"Your Escrow Market passkey can no longer sign for this wallet",
				`UV flag ${uv ? "set" : "NOT set"}: Next Gen Giano requires user verification`,
			);
	});
}

// ── Rendering ───────────────────────────────────────────────────────────────────

function accountCard(
	account: AccountView,
	escrowAction?: (escrow: AccountView["escrows"][number]) => Node | null,
) {
	return h(
		"section",
		{ className: "card", "data-testid": "account" },
		h("h2", {}, "Your wallet"),
		h(
			"dl",
			{ className: "facts" },
			h("dt", {}, "Address"),
			h(
				"dd",
				{ className: "mono", "data-testid": "account-address" },
				account.address,
			),
			h("dt", {}, "Wallet"),
			h(
				"dd",
				{},
				h(
					"span",
					{
						className: `pill pill-${account.generation}`,
						"data-testid": "account-generation",
					},
					account.generation === "first-generation"
						? "Embedded (first-generation Giano, EntryPoint v0.7)"
						: account.generation === "next-gen"
							? "Giano (Next Gen, EntryPoint v0.9)"
							: account.generation,
				),
			),
			h("dt", {}, "Balance"),
			h("dd", { "data-testid": "account-dollars" }, dollars(account.dollars)),
		),
		account.owners.length
			? h(
					"div",
					{},
					h("h3", {}, "Who can sign for it"),
					h(
						"ul",
						{ className: "owners", "data-testid": "owners" },
						...account.owners.map((owner) =>
							h("li", {}, `#${owner.index} ${owner.label}`),
						),
					),
				)
			: h("p", { className: "muted" }, "Deployed on your first transaction."),
		account.escrows.length
			? h(
					"div",
					{},
					h("h3", {}, "Escrows"),
					h(
						"table",
						{ className: "escrows" },
						h(
							"tr",
							{},
							h("th", {}, "Escrow"),
							h("th", {}, "Amount"),
							h("th", {}, "State"),
							h("th", {}),
						),
						...account.escrows.map((escrow) =>
							h(
								"tr",
								{ "data-testid": "escrow" },
								h("td", { className: "mono" }, short(escrow.address)),
								h("td", {}, dollars(escrow.amount)),
								h("td", { "data-testid": "escrow-state" }, escrow.state),
								h("td", {}, escrowAction?.(escrow) ?? ""),
							),
						),
					),
					h(
						"p",
						{ className: "muted" },
						`Freelancer's balance: ${dollars(account.freelancerDollars)}`,
					),
				)
			: null,
	);
}

function signedOut() {
	return h(
		"section",
		{ className: "card" },
		h("h2", {}, "Pay freelancers safely"),
		h(
			"p",
			{},
			"Escrow Market holds each payment in escrow until the work is done. Your wallet is built in: a passkey on this site is all you need.",
		),
		h("label", { for: "name" }, "Your name"),
		h("input", { id: "name", type: "text", placeholder: "Alex" }),
		h(
			"label",
			{ className: "check" },
			h("input", {
				id: "presence-only",
				type: "checkbox",
				"data-testid": "presence-only",
			}),
			"Ask my device for presence only (no PIN, fingerprint or face check). First-generation Giano accepted that; Next Gen does not.",
		),
		h(
			"div",
			{ className: "row" },
			h(
				"button",
				{
					"data-testid": "create-account",
					onclick: (e: Event) => signUp(e.currentTarget as HTMLButtonElement),
				},
				"Create my account",
			),
			h(
				"button",
				{
					className: "secondary",
					"data-testid": "sign-in",
					onclick: (e: Event) => signIn(e.currentTarget as HTMLButtonElement),
				},
				"I have an account",
			),
		),
	);
}

function firstGenActions(user: User) {
	return h(
		"section",
		{ className: "card" },
		h("h2", {}, "Use your wallet"),
		h(
			"p",
			{ className: "muted" },
			"Signed with your Escrow Market passkey and sent through EntryPoint v0.7, as the embedded wallet always has.",
		),
		h(
			"div",
			{ className: "row" },
			h(
				"button",
				{
					"data-testid": "send",
					onclick: (e: Event) =>
						guarded(
							e.currentTarget as HTMLButtonElement,
							async () =>
								void (await firstGen("Send 10 dUSD to the freelancer", [
									transfer(state.config, "10"),
								])),
						),
				},
				"Send 10 dUSD",
			),
			h(
				"button",
				{
					className: "secondary",
					"data-testid": "open-escrow",
					onclick: (e: Event) =>
						guarded(e.currentTarget as HTMLButtonElement, () =>
							openEscrow(user),
						),
				},
				"Open a 100 dUSD escrow",
			),
		),
	);
}

function fundButton(escrow: AccountView["escrows"][number]) {
	if (escrow.state !== "Open") return null;
	return h(
		"button",
		{
			className: "small",
			"data-testid": "fund-escrow",
			onclick: (e: Event) =>
				guarded(e.currentTarget as HTMLButtonElement, async () => {
					await firstGen("Fund the escrow", [
						{
							to: state.config.dollar,
							data: encodeFunctionData({
								abi: dollarAbi,
								functionName: "approve",
								args: [escrow.address, BigInt(escrow.amount)],
							}),
						},
						{
							to: escrow.address,
							data: encodeFunctionData({
								abi: escrowAbi,
								functionName: "fund",
							}),
						},
					]);
				}),
		},
		"Fund",
	);
}

/** After the move: the escrow is funded from the Giano wallet, once it is connected. */
function gianoFundButton(escrow: AccountView["escrows"][number]) {
	if (escrow.state !== "Open" || !state.gianoAddress) return null;
	const allowed = BigInt(escrow.allowance) >= BigInt(escrow.amount);
	return h(
		"button",
		{
			className: "small",
			"data-testid": allowed ? "giano-fund-escrow" : "giano-approve-escrow",
			onclick: (e: Event) =>
				guarded(e.currentTarget as HTMLButtonElement, () =>
					allowed ? gianoFund(escrow) : gianoApprove(escrow),
				),
		},
		allowed ? "2. Fund with Giano" : `1. Allow ${dollars(escrow.amount)}`,
	);
}

function moveCard() {
	const key = state.pendingKey;
	return h(
		"section",
		{ className: "card move", "data-testid": "move" },
		h("h2", {}, "Move your wallet to Giano"),
		h(
			"p",
			{},
			"Your wallet keeps its address, balance and escrows. You get a Giano passkey and the Giano wallet, and you confirm the move once with your Escrow Market passkey.",
		),
		h(
			"ol",
			{ className: "steps" },
			h(
				"li",
				{},
				"Create your Giano passkey in the Giano window. ",
				h(
					"button",
					{
						className: "small",
						"data-testid": "start-move",
						disabled: !!key,
						onclick: (e: Event) =>
							startMove(e.currentTarget as HTMLButtonElement),
					},
					"Open Giano",
				),
			),
			h(
				"li",
				{},
				"Check the fingerprint matches the one the Giano window shows: ",
				h(
					"b",
					{ className: "mono", "data-testid": "move-fingerprint" },
					key?.fingerprint ?? "…",
				),
			),
			h(
				"li",
				{},
				"Confirm with your Escrow Market passkey. ",
				h(
					"button",
					{
						className: "small",
						"data-testid": "confirm-move",
						disabled: !key,
						onclick: (e: Event) =>
							confirmMove(e.currentTarget as HTMLButtonElement),
					},
					"Confirm the move",
				),
			),
		),
	);
}

/** The upgrade landed but Giano has not bound the passkey yet, for example after a failed completion. */
function finishMoveCard() {
	return h(
		"section",
		{ className: "card move", "data-testid": "finish-move" },
		h("h2", {}, "Finish moving your wallet to Giano"),
		h(
			"p",
			{},
			"Your wallet already runs Next Gen Giano, but Giano does not recognise your Giano passkey yet. Finishing the move signs nothing.",
		),
		h(
			"button",
			{
				"data-testid": "finish-move-button",
				onclick: (e: Event) => finishMove(e.currentTarget as HTMLButtonElement),
			},
			"Finish the move",
		),
	);
}

function gianoCard(account: AccountView) {
	const connected = state.gianoAddress;
	return h(
		"section",
		{ className: "card giano", "data-testid": "giano" },
		h("h2", {}, "Your Giano wallet"),
		h(
			"p",
			{ className: "muted" },
			"Through the Giano SDK: every signature happens in the Giano wallet with your Giano passkey, and Giano sponsors the gas.",
		),
		connected
			? h(
					"p",
					{},
					"Connected: ",
					h(
						"span",
						{ className: "mono", "data-testid": "giano-address" },
						connected,
					),
				)
			: h(
					"button",
					{
						"data-testid": "giano-connect",
						onclick: (e: Event) =>
							gianoConnect(e.currentTarget as HTMLButtonElement),
					},
					"Connect your Giano wallet",
				),
		connected
			? h(
					"div",
					{ className: "row" },
					h(
						"button",
						{
							"data-testid": "giano-send",
							onclick: (e: Event) =>
								guarded(e.currentTarget as HTMLButtonElement, () =>
									gianoSend(
										"Send 10 dUSD to the freelancer",
										transfer(state.config, "10"),
									),
								),
						},
						"Send 10 dUSD",
					),
					h(
						"button",
						{
							className: "secondary",
							"data-testid": "giano-open-escrow",
							onclick: (e: Event) =>
								guarded(e.currentTarget as HTMLButtonElement, () =>
									openEscrow(state.user as User),
								),
						},
						"Open a 100 dUSD escrow",
					),
					...account.escrows
						.filter((escrow) => escrow.state === "Funded")
						.map((escrow) =>
							h(
								"button",
								{
									className: "secondary",
									"data-testid": "giano-release",
									onclick: (e: Event) =>
										guarded(e.currentTarget as HTMLButtonElement, () =>
											gianoSend("Release the escrow to the freelancer", {
												to: escrow.address,
												data: encodeFunctionData({
													abi: escrowAbi,
													functionName: "release",
												}),
											}),
										),
								},
								`Release ${short(escrow.address, 4)}`,
							),
						),
				)
			: null,
		h("h3", {}, "After the move"),
		h(
			"div",
			{ className: "row" },
			h(
				"button",
				{
					className: "secondary small",
					"data-testid": "old-way",
					onclick: (e: Event) =>
						guarded(
							e.currentTarget as HTMLButtonElement,
							async () =>
								void (await firstGen("Send the old way (EntryPoint v0.7)", [
									transfer(state.config, "1"),
								])),
						),
				},
				"Try the old way",
			),
			h(
				"button",
				{
					className: "secondary small",
					"data-testid": "check-old-passkey",
					onclick: (e: Event) =>
						checkOldPasskey(e.currentTarget as HTMLButtonElement),
				},
				"Can my Escrow Market passkey still sign?",
			),
		),
	);
}

function render() {
	const { user, account } = state;
	const main = h(
		"main",
		{},
		!user
			? signedOut()
			: h(
					"div",
					{ className: "signed-in" },
					h("span", {}, `Signed in as ${user.name}`),
					h("button", { className: "link", onclick: signOut }, "Sign out"),
				),
		account
			? accountCard(account, account.migrated ? gianoFundButton : fundButton)
			: null,
		user && account && !account.migrated ? firstGenActions(user) : null,
		user &&
			account &&
			!account.migrated &&
			account.generation === "first-generation"
			? moveCard()
			: null,
		user && account && !account.migrated && account.generation === "next-gen"
			? finishMoveCard()
			: null,
		user &&
			account &&
			!account.migrated &&
			account.generation === "not deployed"
			? h(
					"p",
					{ className: "muted card" },
					"Moving to Giano becomes available after your first transaction deploys the wallet.",
				)
			: null,
		account?.migrated ? gianoCard(account) : null,
	);
	const existing = document.querySelector("#activity");
	app.replaceChildren(
		h(
			"header",
			{ className: "topbar" },
			h(
				"div",
				{ className: "brand" },
				h("span", { className: "brand-name" }, "Escrow Market"),
				h("span", { className: "brand-sub" }, "an example client of Giano"),
			),
		),
		h(
			"div",
			{ className: "layout" },
			main,
			h(
				"aside",
				{ className: "side" },
				h("h2", {}, "Activity"),
				existing ?? h("ol", { id: "activity", className: "activity" }),
			),
		),
	);
}

async function start() {
	const config = await api.config();
	state = {
		config,
		user: null,
		account: null,
		pendingKey: null,
		gianoAddress: null,
	};
	const saved = storage.get(USER_KEY);
	if (saved) {
		try {
			state.user = await api.user(saved);
			state.account = await api.account(saved);
			state.gianoAddress = (storage.get(GIANO_KEY) as Address | null) ?? null;
		} catch {
			storage.set(USER_KEY, null);
			state.user = null;
		}
	}
	render();
}

void start();
