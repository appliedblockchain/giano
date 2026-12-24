import {
	Box,
	Button,
	HStack,
	NativeSelect,
	Stack,
	Text,
} from "@chakra-ui/react";
import { useEffect, useRef, useState } from "react";
import { InlineError } from "../components/status";
import { SectionCard } from "../components/ui";
import { useHash } from "../lib/router";
import { useConsole } from "../shell/ConsoleContext";
import { OperationRow } from "./OperationRow";

type Filter = "pending" | "done" | "cancelled" | "all";

export function OperationsCard() {
	const { timelockOperations } = useConsole();
	const { operations, range, hasOlder, loading, lookFurther } =
		timelockOperations;
	const [filter, setFilter] = useState<Filter>("pending");
	const shown = operations.filter((operation) =>
		filter === "all"
			? true
			: filter === "pending"
				? operation.state === "waiting" || operation.state === "ready"
				: operation.state === filter,
	);

	// A queued marker elsewhere links to /timelock#<id>: bring that operation into view, whatever the
	// filter — once per link followed. Every poll brings a new list, and re-applying the link on each
	// one would undo whatever the operator filtered or scrolled to since.
	const hash = useHash();
	const followed = useRef<string>(undefined);
	useEffect(() => {
		const id = hash.slice(1);
		if (!id || followed.current === hash) return;
		if (!operations.some((operation) => operation.id === id)) return;
		followed.current = hash;
		setFilter("all");
		requestAnimationFrame(() =>
			document.getElementById(id)?.scrollIntoView({ block: "start" }),
		);
	}, [hash, operations]);

	return (
		<SectionCard
			title={`Operations (${timelockOperations.pending.length} pending)`}
			subtitle={
				range
					? `Read from blocks ${range.fromBlock}–${range.toBlock}, newest first. Each refresh reads only the new blocks.`
					: "Read from the timelock's logs."
			}
			action={
				<HStack gap="2">
					<NativeSelect.Root size="sm" width="auto">
						<NativeSelect.Field
							aria-label="Show operations"
							value={filter}
							onChange={(event) =>
								setFilter(event.currentTarget.value as Filter)
							}
						>
							<option value="pending">Pending</option>
							<option value="done">Done</option>
							<option value="cancelled">Cancelled</option>
							<option value="all">All</option>
						</NativeSelect.Field>
						<NativeSelect.Indicator />
					</NativeSelect.Root>
					{hasOlder && (
						<Button
							size="sm"
							variant="outline"
							loading={loading}
							onClick={() => void lookFurther()}
						>
							Look further back
						</Button>
					)}
				</HStack>
			}
		>
			{timelockOperations.error && (
				<Box mb="3">
					<InlineError
						title="Could not read the timelock's operations"
						error={timelockOperations.error}
						retry={() => void timelockOperations.reload()}
						retrying={loading}
						stale={operations.length > 0}
					/>
				</Box>
			)}
			{shown.length === 0 ? (
				// Until a read succeeds, an empty list means nothing was read: the error above says why.
				timelockOperations.settled && !timelockOperations.read ? null : (
					<Text fontSize="sm" color="fg.muted">
						{!timelockOperations.settled
							? "Reading the timelock's logs…"
							: filter === "pending"
								? "Nothing pending in these blocks."
								: "Nothing in these blocks."}
					</Text>
				)
			) : (
				<Stack gap="3" data-testid="timelock-operations">
					{shown.map((operation) => (
						<OperationRow key={operation.id} operation={operation} />
					))}
				</Stack>
			)}
		</SectionCard>
	);
}
