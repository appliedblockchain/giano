import { type Page, test } from "@playwright/test";
import { LANES } from "./flows";
import type { Lane } from "./lane";
import { CAPTURE_DIR, imageName, THEMES } from "./paths.mjs";

async function shoot(lane: Lane, id: string, wallet: Page): Promise<void> {
	const screen = lane.screens[id];
	if (screen.app || screen.unreachable)
		throw new Error(
			`${lane.id}/${id} is declared as having no screenshot, but a scenario takes one`,
		);
	try {
		for (const theme of THEMES) {
			await wallet.emulateMedia({ colorScheme: theme });
			await wallet.screenshot({
				path: `${CAPTURE_DIR}${imageName(lane.id, id, theme)}`,
				fullPage: true,
				animations: "disabled",
			});
		}
	} finally {
		await wallet.emulateMedia({ colorScheme: null });
	}
}

for (const lane of LANES) {
	test.describe(lane.title, () => {
		for (const scenario of lane.scenarios) {
			test(scenario.name, async ({ browser, page }) => {
				await scenario.run({
					browser,
					page,
					shot: (id, wallet) =>
						test.step(`shot ${id}`, () => shoot(lane, id, wallet)),
				});
			});
		}
	});
}
