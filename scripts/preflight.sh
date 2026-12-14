#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== OrbitGuard Preflight Guard ==="
FAIL=0

# 1. Disk headroom check (must stay >= 20 GiB free)
AVAIL_KB=$(df -k / | awk 'NR==2 {print $4}')
AVAIL_GB=$((AVAIL_KB / 1024 / 1024))
echo "[1/5] Root disk free: ${AVAIL_GB} GiB (minimum threshold: 20 GiB)"
if [ "$AVAIL_GB" -lt 20 ]; then
  echo "FAIL: Free disk below 20 GiB threshold!"
  FAIL=1
fi

# 2. Check repository footprint
REPO_MB=$(du -sm "$ROOT_DIR" | awk '{print $1}')
echo "[2/5] Repo directory size: ${REPO_MB} MiB"

# 3. Check tracked files for secrets, private keys, or unreplaced placeholders
echo "[3/5] Checking tracked files for .env / secrets / private keys / placeholders..."
if git ls-files | grep -E '(^\.env$|\.env\.local$|probe-keys\.json|testnet-keys\.json|\.pem$|\.key$)' >/dev/null 2>&1; then
  echo "FAIL: Sensitive file is tracked by git!"
  FAIL=1
fi

TRACKED_FILES=$(git ls-files)
if [ -n "$TRACKED_FILES" ]; then
  SECRET_PATTERN='(ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|\bS[A-Z2-7]{55}\b|BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY|<REPO[_]URL>)'
  if git grep -nE "$SECRET_PATTERN" -- ':!scripts/preflight.sh' ':!Cargo.lock' ':!package-lock.json' >/dev/null 2>&1; then
    echo "FAIL: Potential secret key or unreplaced placeholder found in tracked files:"
    git grep -nE "$SECRET_PATTERN" -- ':!scripts/preflight.sh' ':!Cargo.lock' ':!package-lock.json' || true
    FAIL=1
  fi
fi

# 4. Check git author identity
AUTHOR_NAME=$(git config user.name || true)
AUTHOR_EMAIL=$(git config user.email || true)
echo "[4/5] Git identity: ${AUTHOR_NAME} <${AUTHOR_EMAIL}>"
if [ "$AUTHOR_NAME" != "SANZ Dev" ] || [ "$AUTHOR_EMAIL" != "dljsanz@users.noreply.github.com" ]; then
  echo "FAIL: Git author identity does not match SANZ Dev <dljsanz@users.noreply.github.com>"
  FAIL=1
fi

# 5. Check prebuilt WASM integrity
echo "[5/5] Verifying bundled prebuilt WASM artifacts..."
for wasm in contracts/prebuilt/demo_usd.wasm contracts/prebuilt/muxed_billing_router.wasm contracts/prebuilt/policy_vault.wasm; do
  if [ ! -f "$wasm" ]; then
    echo "FAIL: Missing prebuilt artifact: $wasm"
    FAIL=1
  fi
done

if [ "$FAIL" -ne 0 ]; then
  echo "=== PREFLIGHT FAILED ==="
  exit 1
fi
echo "=== PREFLIGHT PASSED ==="
