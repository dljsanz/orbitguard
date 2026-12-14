# AGENTS.md — OrbitGuard v2.0 Workspace Guide for AI Agents & Judges

This repository follows the Stellar CLI / open `AGENTS.md` convention so coding agents and automated reviewers can verify every contract, endpoint, and Testnet transaction cleanly.

## Safety Boundaries

- **Network**: Default and only target is **Stellar Testnet** (`Test SDF Network ; September 2015`, RPC `https://soroban-testnet.stellar.org`, Protocol 30 `"Bell"`). Never pass `--network mainnet`.
- **Custody**: External paid endpoints (`/api/v1/*`) operate strictly in **non-custodial** mode (`exact-soroban-vault-auth-entry`). Run `npm run gateway:strict` (`ORBITGUARD_DISABLE_SANDBOX=1`) to guarantee zero agent secret keys in the gateway process.
- **Secrets**: Ephemeral Testnet keys live exclusively in `.runtime/testnet-keys.json` (gitignored). Never commit `.env` or `.runtime/`.
- **Local Ports**: Gateway defaults to `http://127.0.0.1:18801` (override via `PORT`).

## Repository Map

- `contracts/policy-vault/` — Soroban v30 guardrail vault: per-tx caps, rolling ledger budgets, merchant whitelist, and CAP-87 `ML-DSA-65` freeze/unfreeze + `rotate_pq_key`.
- `contracts/muxed-billing-router/` — Soroban v30 CAP-84 `W...` multi-tenant billing router with admin-managed `AuthorizedVault` allowlist + `caller_vault.require_auth()`.
- `contracts/demo-usd/` — SEP-41 Testnet USD token supporting CAP-84 `MuxedAddress` transfers and capped open `faucet_mint`.
- `contracts/prebuilt/` — Reproducible optimized WASM artifacts (`30.4 KB` total) enabling Node-only deployment without Rust.
- `src/shared/stellar.ts` — Soroban RPC client, CAP-84 `W...` Strkey codec, CAP-87 `ML-DSA-65` freeze/unfreeze/rotate signer, and non-custodial `submitNonCustodialAuthEntry()`.
- `src/shared/x402.ts` — Non-custodial `SorobanAuthorizationEntry` builder & 7-point zero-trust verifier, dual x402/MPP headers, and deterministic Soroban static audit engine.
- `src/gateway/server.ts` — Hono HTTP server hosting 3 non-custodial x402/MPP endpoints and unified static console (`docs/`).
- `examples/autonomous-agent.ts` — Independent OS-process AI agent client signing `SorobanAuthorizationEntry` offline against a strict zero-agent-key gateway.
- `src/mcp/server.ts` — Stdio MCP server exposing 5 tools for Claude, Cursor, Codex, and CLI agents.
- `web/` → `docs/` — Zero-backend GitHub Pages static web app (`https://dljsanz.github.io/orbitguard/`) with direct Testnet RPC, `@stellar/freighter-api` Judge Try-It & Policy Admin, and interactive CAP-84 Codec.
- `deployments/testnet.json` & `deployments/latest-e2e-report.json` — Public Testnet contract IDs and machine-generated E2E verification proofs.

## One-Command Verification Loops

```bash
# 1. Full one-command verification (Node.js >= 20 only — no Rust required):
#    Runs 16 TS/security tests, 6-scenario E2E + MCP check, and dual-process non-custodial agent check
./scripts/demo.sh

# 2. Run strict zero-agent-key gateway + independent autonomous agent manually
npm run gateway:strict   # Terminal 1 (127.0.0.1:18801, ZERO agent keys)
npm run agent:demo       # Terminal 2 (independent external client)

# 3. Rebuild zero-backend GitHub Pages static app (docs/) & verify types/tests
npm run build && npm test && ./scripts/preflight.sh

# 4. Optional: Rebuild & test Soroban Rust contracts from source (23 tests, 0 clippy warnings)
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
stellar contract build --optimize
```

## MCP Client Configuration Snippet

```json
{
  "mcpServers": {
    "orbitguard": {
      "command": "npx",
      "args": ["tsx", "src/mcp/server.ts"],
      "cwd": "/path/to/orbitguard"
    }
  }
}
```
