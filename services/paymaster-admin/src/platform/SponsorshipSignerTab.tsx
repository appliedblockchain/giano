import { Alert, Button, Stack, Text } from "@chakra-ui/react";
import { LuRefreshCw } from "react-icons/lu";
import { SectionCard } from "../components/ui";
import { usePlatformRead } from "../hooks/usePlatformRead";
import { ActiveSigner } from "./signer/ActiveSigner";
import { ChainsTable, PaymasterLink } from "./signer/ChainsTable";
import { log } from "./signer/log";
import { PreviousSigner } from "./signer/PreviousSigner";
import { SignerHistory } from "./signer/SignerHistory";
import { SwitchCard } from "./signer/SwitchCard";

/**
 * The sponsorship signer (openspec hsm-signing-keys, design D6): the key wallet-api signs each
 * sponsorship with. The stored signer comes first, then the environment's; a platform admin checks a
 * key here and switches to it. wallet-api checks the key and each paymaster again before it stores it.
 */
export function SponsorshipSignerTab() {
	// A Refresh that started before a switch can answer after it: its older view must not replace the
	// switch's answer.
	const {
		value: view,
		setValue: setView,
		loading,
		error: loadError,
		setError: setLoadError,
		load,
		invalidate,
	} = usePlatformRead((run) => run((api) => api.sponsorshipSigner()), {
		onRead: (read) => log("read", read),
		onRefused: (error) =>
			console.error(
				"[paymaster-admin] sponsorship signer: could not read",
				error,
			),
		onFailed: (cause) =>
			console.error(
				"[paymaster-admin] sponsorship signer: could not read",
				cause,
			),
		onStale: (...cause) => log("dropped a stale read", ...cause),
	});

	return (
		<Stack gap="4">
			<SectionCard
				title="Sponsorship signer"
				subtitle="The key wallet-api signs each sponsorship with. Its address must be a signer on every sponsoring chain's paymaster. A stored signer comes before the environment's."
				action={
					<Button
						size="sm"
						variant="ghost"
						onClick={() => void load()}
						loading={loading}
						aria-label="Refresh sponsorship signer"
					>
						<LuRefreshCw />
					</Button>
				}
			>
				{loadError ? (
					<Alert.Root status="error" size="sm">
						<Alert.Indicator />
						<Alert.Content>
							<Alert.Title>Could not read the sponsorship signer</Alert.Title>
							<Alert.Description overflowWrap="anywhere">
								{loadError}
							</Alert.Description>
						</Alert.Content>
					</Alert.Root>
				) : view ? (
					<ActiveSigner view={view} />
				) : (
					<Text color="fg.muted">Reading…</Text>
				)}
			</SectionCard>
			{view && view.chains.length > 0 && (
				<SectionCard
					title="Paymasters"
					subtitle="Whether the active address is a signer on each sponsoring chain's paymaster. A signer admin adds or removes signers in the Paymaster tab."
				>
					<ChainsTable chains={view.chains} />
					<PaymasterLink />
				</SectionCard>
			)}
			{view?.previous && <PreviousSigner previous={view.previous} />}
			{view && (
				<SwitchCard
					view={view}
					onSwitched={(next) => {
						invalidate();
						setLoadError(undefined);
						setView(next);
					}}
					onRefresh={() => void load()}
				/>
			)}
			{view && (
				<SectionCard title="History" subtitle="Every switch, newest first.">
					{/* A new version mounts a new history, so a read started before the switch can
					    neither replace nor extend the new one. */}
					<SignerHistory key={view.version} />
				</SectionCard>
			)}
		</Stack>
	);
}
