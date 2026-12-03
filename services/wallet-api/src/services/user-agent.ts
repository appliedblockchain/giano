/**
 * The device and browser a request came from, from its User-Agent, in a few words ("iPhone",
 * "Safari"), so the wallet can say which device a passkey was added on (PS-1).
 *
 * Deliberately small: the device family and the browser, not versions or models (browsers reduce
 * their User-Agent to roughly that anyway). The User-Agent is whatever the browser sends, so this is
 * display only and never an input to any decision. Unknown values yield null.
 */
export type AddedFrom = { device: string | null; browser: string | null };

const DEVICES: readonly [RegExp, string][] = [
	[/iPhone/, "iPhone"],
	[/iPad/, "iPad"],
	[/Android/, "Android"],
	[/CrOS/, "ChromeOS"],
	[/Windows/, "Windows"],
	// iPadOS Safari sends the Mac User-Agent by default, so an iPad on Safari reads as Mac.
	[/Macintosh|Mac OS X/, "Mac"],
	[/Linux/, "Linux"],
];

// Order matters: Chromium-based browsers also say "Chrome", and every iOS and Chromium browser
// also says "Safari".
const BROWSERS: readonly [RegExp, string][] = [
	[/EdgiOS|EdgA|Edg\//, "Edge"],
	// OPT/ is Opera on iOS. Brave and Vivaldi send Chrome's User-Agent, so they read as Chrome.
	[/OPR\/|OPT\/|Opera/, "Opera"],
	[/SamsungBrowser/, "Samsung Internet"],
	[/FxiOS|Firefox\//, "Firefox"],
	[/CriOS|Chrome\/|Chromium\//, "Chrome"],
	[/Version\/[\d.]+.*Safari\//, "Safari"],
];

/**
 * How much of the User-Agent is read. Real browsers send far less; a capped input keeps every
 * pattern below linear, however long a header a client sends (the Safari pattern backtracks).
 */
const MAX_USER_AGENT_LENGTH = 512;

export function describeUserAgent(userAgent: string | undefined): AddedFrom {
	if (!userAgent) return { device: null, browser: null };
	const head = userAgent.slice(0, MAX_USER_AGENT_LENGTH);
	const pick = (table: readonly [RegExp, string][]) =>
		table.find(([pattern]) => pattern.test(head))?.[1] ?? null;
	return { device: pick(DEVICES), browser: pick(BROWSERS) };
}

/** The two credential columns for a request's User-Agent. */
export function addedFromColumns(userAgent: string | undefined): {
	addedDevice: string | null;
	addedBrowser: string | null;
} {
	const { device, browser } = describeUserAgent(userAgent);
	return { addedDevice: device, addedBrowser: browser };
}
