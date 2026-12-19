# AGENTS.md — OrbitGuard v2.1 Workspace Guide for AI Agents & Judges

This repository follows the Stellar CLI / open `AGENTS.md` convention so coding agents and automated reviewers can verify every contract, endpoint, and Testnet transaction cleanly.

## Safety Boundaries

- **Network**: Default and only target is **Stellar Testnet** (`Test SDF Network ; September 2015`, RPC `https://soroban-testnet.stellar.org`, Protocol 30 `"Bell"`). Never pass `--network mainnet`.
- **Custody**: External paid endpoints (`/api/v1/*`) operate strictly in **non-custodial** mode (`exact-soroban-vault-auth-entry`). Run `npm run gateway:strict` (`ORBITGUARD_DISABLE_SANDBOX=1`) to guarantee zero agent secret keys in the gateway process.
- **Secrets**: Ephemeral Testnet keys live exclusively in `.runtime/testnet-keys.json` (gitignored). Never commit `.env` or `.runtime/`.
- **Local Ports**: Gateway defaults to `http://127.0.0.1:18801` (override via `PORT`).

## Repository Map

- `contracts/policy-vault/` — Soroban v30 guardrail vault: per-tx caps, rolling ledger budgets, merchant whitelist, CAP-87 `ML-DSA-65` freeze/unfreeze + `rotate_pq_key`, and CAP-88 dual-clock sub-second burst guard (`BurstGuard`).
- `contracts/muxed-billing-router/` — Soroban v30 CAP-84 `W...` multi-tenant billing router with admin-managed `AuthorizedVault` allowlist + `caller_vault.require_auth()`.
- `contracts/demo-usd/` — SEP-41 Testnet USD token supporting CAP-84 `MuxedAddress` transfers and capped open `faucet_mint`.
- `contracts/prebuilt/` — Reproducible optimized WASM artifacts (`33.4 KB` total) enabling Node-only deployment without Rust.
- `src/shared/stellar.ts` — Dual-asset (`ORBITGUARD_ASSET=dusd|xlm`) Soroban RPC client with transient `-32004` retry, CAP-84 `W...` Strkey codec, CAP-87 `ML-DSA-65` freeze/unfreeze/rotate signer, CAP-88 `getBurstGuard()`, and non-custodial `submitNonCustodialAuthEntry()`.
- `src/shared/x402.ts` — Non-custodial `SorobanAuthorizationEntry` builder & 7-point zero-trust verifier, dual x402/MPP headers, and deterministic Soroban static audit engine.
- `src/gateway/server.ts` — Hono HTTP server hosting 3 non-custodial x402/MPP endpoints (for both Official Native XLM SAC and DemoUSD) and unified static console (`docs/` + `docs/demo.html`).
- `examples/autonomous-agent.ts` — Independent OS-process AI agent client signing `SorobanAuthorizationEntry` offline against a strict zero-agent-key gateway.
- `src/mcp/server.ts` — Stdio MCP server exposing 5 tools for Claude, Cursor, Codex, and CLI agents.
- `web/` → `docs/` — Zero-backend GitHub Pages static web app (`https://dljsanz.github.io/orbitguard/` & inline video player `demo.html`) with direct Testnet RPC, 5-action zero-wallet Attack Sim (incl. Official Native XLM SAC), `Freighter / Varial` Try-It & Policy Admin, and interactive CAP-84 Codec.
- `deployments/` — Public Testnet manifests & verified proofs (`testnet.json`, `native-xlm-sac-proof.json`, `dusd-agent-proof.json`, `latest-e2e-report.json`).

## One-Command Verification Loops

```bash
# 1. Full one-command verification (Node.js >= 20 only — no Rust required):
#    Runs 16 TS/security tests, 6-scenario E2E + MCP check, and dual-process non-custodial agent check
./scripts/demo.sh

# 2. Run strict zero-agent-key gateway + independent autonomous agent manually (DemoUSD or Official Native XLM SAC)
npm run gateway:strict       # Terminal 1 (DemoUSD, 127.0.0.1:18801, ZERO agent keys)
npm run agent:demo           # Terminal 2 (independent external client)
npm run gateway:xlm:strict   # Or Official Native XLM SAC strict zero-key gateway
npm run agent:xlm            # Independent external client settling real Testnet XLM

# 3. Rebuild zero-backend GitHub Pages static app (docs/) & verify types/tests
npm run build && npm test && ./scripts/preflight.sh

# 4. Optional: Rebuild & test Soroban Rust contracts from source (30 tests + 714 proptest cases, 0 clippy warnings)
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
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
