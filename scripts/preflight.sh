#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== OrbitGuard Preflight Guard ==="
FAIL=0

# 1. Disk headroom check (20 GiB locally; 5 GiB threshold on GitHub Actions ubuntu-latest runners)
AVAIL_KB=$(df -k / | awk 'NR==2 {print $4}')
AVAIL_GB=$((AVAIL_KB / 1024 / 1024))
MIN_DISK_GB=20
if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
  MIN_DISK_GB=5
fi
echo "[1/5] Root disk free: ${AVAIL_GB} GiB (minimum threshold: ${MIN_DISK_GB} GiB)"
if [ "$AVAIL_GB" -lt "$MIN_DISK_GB" ]; then
  echo "FAIL: Free disk below ${MIN_DISK_GB} GiB threshold!"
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
  if git grep -nE "$SECRET_PATTERN" -- ':!scripts/preflight.sh' ':!Cargo.lock' ':!package-lock.json' ':!docs/app.js' >/dev/null 2>&1; then
    echo "FAIL: Potential secret key or unreplaced placeholder found in tracked files:"
    git grep -nE "$SECRET_PATTERN" -- ':!scripts/preflight.sh' ':!Cargo.lock' ':!package-lock.json' ':!docs/app.js' || true
    FAIL=1
  fi
fi

# 4. Check git author identity on HEAD commit (works identically locally, in Clean Clones, and on CI)
HEAD_AUTHOR_NAME=$(git log -1 --format='%an' 2>/dev/null || true)
HEAD_AUTHOR_EMAIL=$(git log -1 --format='%ae' 2>/dev/null || true)
echo "[4/5] HEAD commit author: ${HEAD_AUTHOR_NAME} <${HEAD_AUTHOR_EMAIL}>"
if [ -n "$HEAD_AUTHOR_NAME" ]; then
  if [ "$HEAD_AUTHOR_NAME" != "SANZ Dev" ] || [ "$HEAD_AUTHOR_EMAIL" != "dljsanz@users.noreply.github.com" ]; then
    echo "FAIL: HEAD commit author does not match SANZ Dev <dljsanz@users.noreply.github.com>"
    FAIL=1
  fi
fi

# 5. Check prebuilt WASM & static web app integrity
echo "[5/5] Verifying bundled prebuilt WASM & static web artifacts..."
for artifact in \
  contracts/prebuilt/demo_usd.wasm \
  contracts/prebuilt/muxed_billing_router.wasm \
  contracts/prebuilt/policy_vault.wasm \
  docs/index.html \
  docs/demo.html \
  docs/app.js \
  docs/data/testnet.json; do
  if [ ! -s "$artifact" ]; then
    echo "FAIL: Missing or empty artifact: $artifact"
    FAIL=1
  fi
done

if [ "$FAIL" -ne 0 ]; then
  echo "=== PREFLIGHT FAILED ==="
  exit 1
fi
echo "=== PREFLIGHT PASSED ==="
