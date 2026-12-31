// Runs the check as CI does, in a repository of its own, for each scenario of the requirement
// "A pull request that changes the wallet UI updates the storybook" (openspec: wallet-storybook).
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { isWalletUi } from "./check-storybook.mjs";

const SCRIPT = fileURLToPath(new URL("./check-storybook.mjs", import.meta.url));
const VIEW = "services/wallet-web/src/views/Connect.tsx";
const FLOW = "e2e/storybook/flows/connect.ts";

const folders = [];
after(() => {
	for (const folder of folders)
		rmSync(folder, { recursive: true, force: true });
});

/** A repository with a `main` that has the view and the flow, and a branch to commit on. */
function repository() {
	const cwd = mkdtempSync(join(tmpdir(), "giano-check-storybook-"));
	folders.push(cwd);
	const git = (...args) =>
		execFileSync("git", args, { cwd, encoding: "utf8", stdio: "pipe" });
	let edits = 0;
	const commit = (files, message = "feat: change") => {
		for (const file of files) {
			mkdirSync(join(cwd, dirname(file)), { recursive: true });
			writeFileSync(join(cwd, file), String(++edits));
		}
		git("add", ".");
		git("commit", "-m", message);
	};
	/** What `origin/<name>` is for the pull request. */
	const push = (name) =>
		git("update-ref", `refs/remotes/origin/${name}`, "HEAD");
	git("init", "-b", "main");
	git("config", "user.name", "test");
	git("config", "user.email", "test@example.com");
	git("config", "commit.gpgsign", "false");
	commit([VIEW, FLOW, "README.md"]);
	push("main");
	git("checkout", "-b", "feat/change");
	const check = (base = "main") => {
		const { BASE_REF: _, ...env } = process.env;
		const { status, stdout, stderr } = spawnSync("node", [SCRIPT], {
			cwd,
			encoding: "utf8",
			env: base ? { ...env, BASE_REF: base } : env,
		});
		return { status, output: stdout + stderr };
	};
	return { git, commit, push, check };
}

describe("the storybook check", () => {
	it("fails a UI change with no storybook change, naming the view and both ways to pass", () => {
		const { commit, check } = repository();
		commit([VIEW]);
		const { status, output } = check();
		assert.equal(status, 1);
		assert.ok(output.includes(VIEW));
		assert.match(output, /e2e\/storybook\/flows\//);
		assert.match(output, /Storybook-Unchanged: <reason>/);
		assert.match(output, /e2e\/README\.md/);
	});

	it("passes a UI change with a flow script change, in any commit", () => {
		const { commit, check } = repository();
		commit([VIEW]);
		commit([FLOW]);
		assert.equal(check().status, 0);
	});

	it("does not take another storybook file for a flow script", () => {
		const { commit, check } = repository();
		commit([VIEW, "e2e/storybook/site/style.css"]);
		assert.equal(check().status, 1);
	});

	it("passes a UI change with an exemption, and prints the reason", () => {
		const { commit, check } = repository();
		commit(
			[VIEW],
			"fix: wording\n\nStorybook-Unchanged: wording only, same screens",
		);
		commit(["README.md"]);
		const { status, output } = check();
		assert.equal(status, 0);
		assert.match(output, /wording only, same screens/);
	});

	it("fails an exemption with no reason", () => {
		const { commit, check } = repository();
		commit([VIEW], "fix: wording\n\nStorybook-Unchanged:");
		const { status, output } = check();
		assert.equal(status, 1);
		assert.match(output, /trailer with no reason/);
	});

	it("ignores an exemption that is already on the base", () => {
		const { git, commit, push, check } = repository();
		git("checkout", "main");
		commit([VIEW], "fix: wording\n\nStorybook-Unchanged: an older change");
		push("main");
		git("checkout", "-b", "feat/next");
		commit([VIEW]);
		assert.equal(check().status, 1);
	});

	it("compares a layer of a stack with the layer below it", () => {
		const { git, commit, push, check } = repository();
		commit([VIEW]);
		push("feat/change");
		git("checkout", "-b", "feat/upper");
		commit(["README.md"]);
		assert.equal(check("feat/change").status, 0);
		assert.equal(check("main").status, 1);
	});

	it("does not count what the base gained since the branch left it", () => {
		const { git, commit, push, check } = repository();
		commit(["README.md"]);
		git("checkout", "main");
		commit([VIEW]);
		push("main");
		git("checkout", "feat/change");
		assert.equal(check().status, 0);
	});

	it("passes with no base to compare with, as in the release gate", () => {
		const { commit, check } = repository();
		commit([VIEW]);
		assert.equal(check("").status, 0);
	});

	it("fails when the base cannot be read", () => {
		assert.notEqual(repository().check("missing").status, 0);
	});

	it("counts the wallet's source and page, and not its tests or build files", () => {
		assert.ok(isWalletUi(VIEW));
		assert.ok(isWalletUi("services/wallet-web/src/styles.css"));
		assert.ok(isWalletUi("services/wallet-web/index.html"));
		assert.ok(!isWalletUi("services/wallet-web/src/views/Connect.test.tsx"));
		assert.ok(!isWalletUi("services/wallet-web/Dockerfile"));
		assert.ok(!isWalletUi("services/wallet-web-byo/src/App.tsx"));
	});
});
