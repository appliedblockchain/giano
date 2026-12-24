import {
	Alert,
	Button,
	Heading,
	HStack,
	Input,
	List,
	SimpleGrid,
	Stack,
	Text,
} from "@chakra-ui/react";
import { type ReactNode, useCallback, useEffect, useState } from "react";
import {
	LuLogIn,
	LuLogOut,
	LuRotateCcw,
	LuTimer,
	LuUserPlus,
} from "react-icons/lu";
import {
	type AppState,
	type AppUser,
	checkAddress,
	connectParamsFor,
	type GianoSession,
	type HintMode,
	INITIAL_APP_STATE,
	linkAddress,
	loadAppState,
	saveAppState,
	signOutOf,
} from "../lib/app-users";
import { shortHex } from "../lib/format";
import { newId } from "../lib/ledger";
import { useDemo, useSectionEntries } from "../state/store";
import {
	ActionPicker,
	Mono,
	Outcomes,
	SectionCard,
	StatusText,
	type Tone,
} from "./primitives";

const TIMEOUT_SECONDS = 10;

const HINTS: Array<{ value: HintMode; label: string }> = [
	{ value: "auto", label: "What an app should send" },
	{ value: "none", label: "Nothing" },
	{ value: "login-hint", label: "loginHint: the account on record" },
	{ value: "create", label: "prompt: create" },
	{ value: "select-account", label: "prompt: select_account" },
];

const GIANO: Record<GianoSession, { tone: Tone; label: string; note: string }> =
	{
		unknown: {
			tone: "gray",
			label: "unknown",
			note: "An app cannot read it. It learns something only by connecting or signing out.",
		},
		open: {
			tone: "green",
			label: "open",
			note: "The user signed in to Giano when they connected.",
		},
		ended: {
			tone: "gray",
			label: "ended",
			note: "signOut() ended it. The next person has to sign in with a passkey.",
		},
		"maybe-open": {
			tone: "orange",
			label: "still open",
			note: "The app signed out alone. Until Giano's own session expires, the next person sees this account.",
		},
	};

type Message = { tone: "info" | "success" | "warning"; text: string };

/**
 * A simulated application login beside the Giano session (openspec app-sign-out), to play with what
 * happens when the application's user signs in, signs out or changes on a shared browser.
 */
export function AppSignInCard() {
	const {
		registry,
		selected,
		account,
		connect,
		disconnect,
		run,
		isChainDisabled,
	} = useDemo();
	const entries = useSectionEntries("app-sign-in", 5);
	const [state, setState] = useState<AppState>(() =>
		loadAppState(registry.walletOrigin),
	);
	const [mode, setMode] = useState<HintMode>("auto");
	const [newName, setNewName] = useState("");
	const [busy, setBusy] = useState(false);
	const [message, setMessage] = useState<Message>();
	const [secondsLeft, setSecondsLeft] = useState<number>();

	useEffect(
		() => saveAppState(registry.walletOrigin, state),
		[registry, state],
	);

	const user = state.users.find(({ id }) => id === state.signedInId);
	const giano = GIANO[state.giano];
	const canSignOut =
		signOutOf(registry.providerFor(selected.chainId)) !== undefined;

	const tell = useCallback((next: Message) => {
		setMessage(next);
		(next.tone === "warning" ? console.warn : console.info)(
			`[giano-demo] app sign-in: ${next.text}`,
		);
	}, []);

	const signIn = (next: AppUser) => {
		setState((current) => ({ ...current, signedInId: next.id }));
		tell({
			tone: "info",
			text: next.address
				? `${next.name} signed in to the app. The app has ${shortHex(next.address)} on record for them.`
				: `${next.name} signed in to the app, and has no Giano account on record yet.`,
		});
	};

	const addUser = () => {
		const name = newName.trim();
		if (!name) return;
		const created: AppUser = { id: newId(), name };
		setState((current) => ({
			...current,
			users: [...current.users, created],
		}));
		setNewName("");
		signIn(created);
	};

	const connectUser = async (current: AppUser) => {
		setBusy(true);
		setMessage(undefined);
		try {
			const { result, error } = await connect(selected.chainId, {
				section: "app-sign-in",
				label: `Connect ${current.name}`,
				params: connectParamsFor(current, mode),
			});
			const address = result?.[0];
			if (!address) {
				tell({
					tone: "warning",
					text: `Not connected: ${error?.message ?? "the wallet returned no account"}`,
				});
				return;
			}
			const check = checkAddress(state.users, current, address);
			if (!check.ok) {
				await disconnect(selected.chainId);
				setState((latest) => ({ ...latest, giano: "maybe-open" }));
				tell({
					tone: "warning",
					text: `The app refused ${shortHex(address)}: ${check.reason}. Giano only guides the user, so every app has to check the address.`,
				});
				return;
			}
			setState((latest) => ({
				...linkAddress(latest, current.id, address),
				giano: "open",
			}));
			tell({
				tone: "success",
				text: `${current.name} is connected as ${shortHex(address)}.`,
			});
		} finally {
			setBusy(false);
		}
	};

	/** Every chain has its own provider and its own cached account; the Giano session is one. */
	const disconnectEveryChain = useCallback(() => {
		for (const { config } of registry.list()) {
			if (!registry.hasProvider(config.chainId)) continue;
			const provider = registry.providerFor(config.chainId);
			if (provider.isConnected()) provider.disconnect();
		}
	}, [registry]);

	const signOutOfApp = async () => {
		setSecondsLeft(undefined);
		await run(
			{
				section: "app-sign-in",
				label: `Sign ${user?.name ?? "the user"} out of the app only`,
				method: "disconnect()",
				noBalances: true,
			},
			async () => {
				disconnectEveryChain();
				return "disconnected; nothing was sent to Giano";
			},
		);
		setState((current) => ({
			...current,
			signedInId: undefined,
			giano: current.giano === "open" ? "maybe-open" : current.giano,
		}));
		tell({
			tone: "warning",
			text: "Signed out of the app. Giano was not told, so its session stays open.",
		});
	};

	const signOutOfBoth = useCallback(
		async (label: string) => {
			setSecondsLeft(undefined);
			setBusy(true);
			try {
				const { result } = await run(
					{
						section: "app-sign-in",
						label,
						method: "signOut()",
						noBalances: true,
					},
					async (api) => {
						const signOut = signOutOf(api.provider);
						if (!signOut)
							throw new Error("the installed connector has no signOut()");
						const pending = signOut();
						disconnectEveryChain();
						const answer = await pending;
						if (!answer.ended)
							api.update({
								status: "failed",
								note: "the app is disconnected, but the end of the Giano session was not confirmed",
							});
						return answer;
					},
				);
				const ended = result?.ended === true;
				setState((current) => ({
					...current,
					signedInId: undefined,
					giano: ended
						? "ended"
						: current.giano === "open"
							? "maybe-open"
							: current.giano,
				}));
				tell(
					ended
						? {
								tone: "success",
								text: "Signed out of the app and of Giano. No window opened.",
							}
						: {
								tone: "warning",
								text: "Signed out of the app. Giano did not confirm that its session ended.",
							},
				);
			} finally {
				setBusy(false);
			}
		},
		[run, tell, disconnectEveryChain],
	);

	useEffect(() => {
		if (secondsLeft === undefined) return;
		if (secondsLeft === 0) {
			void signOutOfBoth("Inactivity timeout: sign out of the app and Giano");
			return;
		}
		const timer = setTimeout(() => setSecondsLeft(secondsLeft - 1), 1_000);
		return () => clearTimeout(timer);
	}, [secondsLeft, signOutOfBoth]);

	const reset = () => {
		setState((current) => ({ ...INITIAL_APP_STATE, giano: current.giano }));
		setSecondsLeft(undefined);
		tell({
			tone: "info",
			text: "The app forgot its users. Their passkeys and Giano accounts still exist.",
		});
	};

	return (
		<SectionCard
			id="app-sign-in"
			title="Signing in and out of an app"
			description="A pretend app with its own users, next to the real Giano session. Switch users as if people shared this browser, and see what the next person finds."
			sdk={[
				[
					"eth_requestAccounts · loginHint, prompt",
					"tells the wallet which account the app expects, or that the user is new",
				],
				[
					"provider.disconnect()",
					"disconnects this app only; the user stays signed in to Giano",
				],
				[
					"provider.signOut()",
					"disconnects this app and ends the Giano session on this browser, with no window and no click needed",
				],
			]}
		>
			<SimpleGrid columns={{ base: 1, md: 3 }} gap="4">
				<Fact
					title="App session"
					testId="app-session"
					tone={user ? "green" : "gray"}
					label={user ? user.name : "signed out"}
					note={
						user?.address
							? `Account on record: ${shortHex(user.address)}`
							: user
								? "No Giano account on record yet."
								: "Nobody is signed in to the app."
					}
				/>
				<Fact
					title="App connected to Giano"
					testId="app-connection"
					tone={account ? "green" : "gray"}
					label={account ? shortHex(account) : "not connected"}
					note={`What the connector remembers on ${selected.config.name}.`}
				/>
				<Fact
					title="Giano session, as far as the app knows"
					testId="giano-session"
					tone={giano.tone}
					label={giano.label}
					note={giano.note}
				/>
			</SimpleGrid>

			{message && (
				<Alert.Root
					status={message.tone}
					variant="subtle"
					data-testid="app-message"
				>
					<Alert.Indicator />
					<Alert.Title fontWeight="normal">{message.text}</Alert.Title>
				</Alert.Root>
			)}

			{user ? (
				<>
					<Step title={`Connect ${user.name}'s Giano account`}>
						<HStack gap="3" flexWrap="wrap">
							<ActionPicker
								label="What the app tells Giano"
								value={mode}
								options={HINTS}
								onChange={setMode}
								disabled={busy}
							/>
							<Button
								colorPalette="brand"
								onClick={() => void connectUser(user)}
								disabled={busy || isChainDisabled(selected.chainId)}
								data-testid="app-connect"
							>
								<LuLogIn /> Connect
							</Button>
						</HStack>
						<Mono muted>
							params: [{JSON.stringify(connectParamsFor(user, mode))}]
						</Mono>
					</Step>
					<Step title={`Sign ${user.name} out`}>
						<HStack gap="3" flexWrap="wrap">
							<Button
								variant="outline"
								onClick={() => void signOutOfApp()}
								disabled={busy}
								data-testid="app-sign-out"
							>
								<LuLogOut /> App only
							</Button>
							<Button
								colorPalette="brand"
								onClick={() =>
									void signOutOfBoth(
										`Sign ${user.name} out of the app and Giano`,
									)
								}
								disabled={busy || !canSignOut}
								data-testid="app-sign-out-giano"
							>
								<LuLogOut /> App and Giano
							</Button>
							<Button
								variant="ghost"
								colorPalette="gray"
								onClick={() =>
									setSecondsLeft(
										secondsLeft === undefined ? TIMEOUT_SECONDS : undefined,
									)
								}
								disabled={busy || !canSignOut}
								data-testid="app-timeout"
							>
								<LuTimer />
								{secondsLeft === undefined
									? `Time out in ${TIMEOUT_SECONDS} seconds`
									: `Signing out in ${secondsLeft} s. Stay signed in`}
							</Button>
						</HStack>
						{!canSignOut && (
							<Text
								fontSize="sm"
								color="fg.muted"
								data-testid="sign-out-missing"
							>
								The installed connector has no signOut() yet. Run the demo on
								this repository's connector with{" "}
								<Mono>pnpm demo:workspace</Mono>.
							</Text>
						)}
					</Step>
				</>
			) : (
				<Step title="Who is using this browser?">
					<HStack gap="3" flexWrap="wrap">
						{state.users.map((entry) => (
							<Button
								key={entry.id}
								variant="outline"
								onClick={() => signIn(entry)}
								disabled={busy}
								data-testid={`app-user-${entry.id}`}
							>
								<LuLogIn /> {entry.name}
								{entry.address && <Mono muted>{shortHex(entry.address)}</Mono>}
							</Button>
						))}
					</HStack>
					<HStack
						as="form"
						gap="3"
						flexWrap="wrap"
						onSubmit={(event) => {
							event.preventDefault();
							addUser();
						}}
					>
						<Input
							aria-label="Name of a new user"
							placeholder="Name of a new user"
							width="60"
							maxLength={60}
							value={newName}
							onChange={(event) => setNewName(event.target.value)}
						/>
						<Button type="submit" variant="outline" disabled={!newName.trim()}>
							<LuUserPlus /> Sign up
						</Button>
					</HStack>
				</Step>
			)}

			<Step title="Try this">
				<List.Root gap="2" ps="5" fontSize="sm" color="fg.muted">
					<List.Item>
						<b>The problem.</b> Sign in as Ana and connect. Sign out of the app
						only. Sign in as Ben, send nothing, and connect: Giano offers Ana's
						account. If Ben continues with it, the app refuses it.
					</List.Item>
					<List.Item>
						<b>The fix.</b> Do the same, but sign Ana out of the app and Giano.
						Ben is asked to sign in or create an account, and never sees Ana's.
					</List.Item>
					<List.Item>
						<b>A forgotten sign-out.</b> Sign Ana out of the app only, then
						connect Ben with what an app should send: creating an account comes
						first.
					</List.Item>
					<List.Item>
						<b>The wrong account.</b> With both accounts on record, sign Ben out
						of the app only and connect Ana: Giano says another account is
						signed in.
					</List.Item>
					<List.Item>
						<b>No click needed.</b> Connect, then start the timeout and wait.
					</List.Item>
				</List.Root>
				<Button
					alignSelf="start"
					size="xs"
					variant="ghost"
					colorPalette="gray"
					onClick={reset}
					disabled={busy || !!user}
				>
					<LuRotateCcw /> Forget the app's users
				</Button>
			</Step>
			<Outcomes entries={entries} />
		</SectionCard>
	);
}

function Fact({
	title,
	tone,
	label,
	note,
	testId,
}: {
	title: string;
	tone: Tone;
	label: string;
	note: string;
	testId: string;
}) {
	return (
		<Stack gap="1" p="4" borderWidth="1px" rounded="l3" data-testid={testId}>
			<Text fontSize="xs" color="fg.muted">
				{title}
			</Text>
			<StatusText tone={tone}>{label}</StatusText>
			<Text fontSize="sm" color="fg.muted">
				{note}
			</Text>
		</Stack>
	);
}

function Step({ title, children }: { title: string; children: ReactNode }) {
	return (
		<Stack gap="3">
			<Heading size="sm">{title}</Heading>
			{children}
		</Stack>
	);
}
