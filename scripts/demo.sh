#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v node >/dev/null 2>&1; then
  echo "Error: Node.js (>= 20) is required." >&2
  exit 1
fi

if [ ! -d node_modules ]; then
  echo "Installing Node.js dependencies..."
  npm install --no-audit --no-fund
fi

echo "[1/3] Running TypeScript unit & non-custodial security tests (16 tests)..."
npm test

echo "[2/3] Running 6-scenario live Stellar Testnet Protocol 30 E2E demo..."
npm run demo -- "$@"

echo "[3/3] Running dual-process non-custodial external agent verification (strict zero-agent-key gateway)..."
export NO_PROXY="127.0.0.1,localhost"
export no_proxy="127.0.0.1,localhost"
PORT=18805 ORBITGUARD_DISABLE_SANDBOX=1 npx tsx src/gateway/server.ts > /tmp/orbitguard_demo_strict.log 2>&1 &
GW_PID=$!
trap 'kill $GW_PID 2>/dev/null || true; rm -f /tmp/orbitguard_demo_strict.log' EXIT
for i in 1 2 3 4 5 6 7 8 9 10; do
  if curl -s http://127.0.0.1:18805/api/health >/dev/null 2>&1; then break; fi
  sleep 0.5
done
GATEWAY_URL="http://127.0.0.1:18805" npx tsx examples/autonomous-agent.ts
