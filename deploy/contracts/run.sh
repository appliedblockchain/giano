#!/usr/bin/env bash
# Bootstrap checks run before loading any TypeScript or requesting credentials.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
command -v node >/dev/null || { echo 'Install Node.js 24+ and enable Corepack, then rerun.' >&2; exit 1; }
node -e 'if (Number(process.versions.node.split(".")[0]) < 24) process.exit(1)' || { echo 'Select Node.js 24+ (for example: nvm use 24), then rerun.' >&2; exit 1; }
# Node.js 26.0.0 to 26.15.0 has CVE-2026-143945 (memory corruption in JSON.parse), and the tooling parses RPC responses.
node -e 'var v = process.versions.node.split("."), minor = parseInt(v[1], 10); if (v[0] === "26" && (minor < 15 || (minor === 15 && parseInt(v[2], 10) < 1))) process.exit(1)' || { echo 'This Node.js 26 release has a critical vulnerability (CVE-2026-143945). Select Node.js 26.15.1 or later (for example: nvm install 26.15.1), then rerun.' >&2; exit 1; }
command -v pnpm >/dev/null || { echo 'Enable pnpm with corepack enable; this repo pins its version in package.json.' >&2; exit 1; }
[ -x packages/contracts/node_modules/.bin/tsx ] || { echo 'Install dependencies first: corepack pnpm install --frozen-lockfile' >&2; exit 1; }
COMMAND="${1:-deploy}"
if [ "$#" -gt 0 ]; then shift; fi
case "$COMMAND" in
  deploy) exec pnpm --filter @appliedblockchain/giano-contracts deploy:guided "$@" ;;
  funding|provision|sponsorship|doctor|timelock|handoff) exec pnpm --filter @appliedblockchain/giano-contracts deploy:operate "$COMMAND" "$@" ;;
  rehearse) exec pnpm --filter @appliedblockchain/giano-contracts rehearse "$@" ;;
  *) echo 'Choose deploy, funding, provision, sponsorship, doctor, timelock, handoff or rehearse.' >&2; exit 1 ;;
esac
