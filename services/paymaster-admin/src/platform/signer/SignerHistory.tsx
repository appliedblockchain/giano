import { Button, Stack, Text } from "@chakra-ui/react";
import { usePlatformHistory } from "../../hooks/usePlatformHistory";
import type { SponsorshipSignerHistoryEntry } from "../../lib/platform-api";
import { describeSnapshot } from "../../lib/sponsorship-signer";
import { actorLabel } from "../shared";
import { log } from "./log";

/**
 * The switches, newest first. The tab keys it by the signer's version: a switch mounts a new one, which
 * reads the history again, and the answers to the old one's reads go nowhere.
 */
export function SignerHistory() {
	const { entries, nextCursor, loadingMore, error, loadMore } =
		usePlatformHistory<SponsorshipSignerHistoryEntry>(
			(api, cursor) => api.sponsorshipSignerHistory(cursor),
			{
				onRead: (page) => log("history read", page),
				onFailed: (detail) =>
					console.error(
						"[paymaster-admin] sponsorship signer: could not read the history",
						detail,
					),
			},
		);
	const failed = error && (
		<Text fontSize="sm" color="red.fg">
			Could not read the history: {error}
		</Text>
	);
	if (!entries)
		return failed || <Text color="fg.muted">Reading the history…</Text>;
	return (
		<Stack gap="2">
			{entries.length === 0 && (
				<Text color="fg.muted" fontSize="sm">
					No switch yet.
				</Text>
			)}
			{entries.map((entry) => (
				<Stack key={entry.id} gap="0" fontSize="xs">
					<Text>
						<b>Switched</b> by {actorLabel(entry.actor)} ·{" "}
						{new Date(entry.createdAt).toLocaleString()}
					</Text>
					<Text fontFamily="mono" color="fg.muted" overflowWrap="anywhere">
						{describeSnapshot(entry.before)} → {describeSnapshot(entry.after)}
					</Text>
				</Stack>
			))}
			{nextCursor && (
				<Button
					size="xs"
					variant="ghost"
					alignSelf="start"
					loading={loadingMore}
					onClick={() => void loadMore()}
				>
					Load older entries
				</Button>
			)}
			{failed}
		</Stack>
	);
}
