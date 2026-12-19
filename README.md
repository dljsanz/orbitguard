# OrbitGuard v2.1 — Non-Custodial Protocol 30 Payment Guardrails for AI Agents on Stellar

[![OrbitGuard CI](https://github.com/dljsanz/orbitguard/actions/workflows/ci.yml/badge.svg)](https://github.com/dljsanz/orbitguard/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages%20%28Testnet%20RPC%29-0ea5e9)](https://dljsanz.github.io/orbitguard/)
[![Video Walkthrough](https://img.shields.io/badge/Video%20Player-Watch%20117s%20Demo-a855f7)](https://dljsanz.github.io/orbitguard/demo.html)
[![Stellar Protocol 30](https://img.shields.io/badge/Stellar-Protocol%2030%20Bell-38bdf8)](https://stellar.org)
[![CAP-84 Muxed Contracts](https://img.shields.io/badge/CAP--84-W...%20Muxed%20Contracts-22c55e)](https://stellar.org)
[![CAP-87 Post-Quantum](https://img.shields.io/badge/CAP--87-ML--DSA--65%20%2B%20Key%20Rotation-a855f7)](https://stellar.org)
[![CAP-88 Sub-Second Guard](https://img.shields.io/badge/CAP--88-Sub--Second%20Burst%20Guard-f59e0b)](https://stellar.org)
[![Tests](https://img.shields.io/badge/Tests-46%2F46%20%2B%20714%20Proptest-16a34a)](#test-coverage-summary)
[![License: MIT](https://img.shields.io/badge/License-MIT-slate)](./LICENSE)

**Non-custodial x402 / MPP spending guardrails on Stellar Protocol 30 ("Bell"): authenticated CAP-84 `W...` multi-tenant billing, CAP-87 `ML-DSA-65` post-quantum kill-switch + on-chain key rotation, CAP-88 dual-clock sub-second retry-storm protection, and live dual-asset settlement across both Official Native XLM SAC and SEP-41 DemoUSD.**

- **Live Zero-Backend Web App (Direct Testnet RPC + No-Wallet 5-Action Attack Sim + Freighter / Varial)**: **https://dljsanz.github.io/orbitguard/**
- **Inline Browser Video Player (117s English-Narrated Demo, Zero Download)**: **https://dljsanz.github.io/orbitguard/demo.html** ([Download MP4](https://github.com/dljsanz/orbitguard/releases/download/v2.0.0/orbitguard-v2-demo.mp4))
- **Built for Stellar Hacks: Full Orbit (2026)** by **SANZ Dev (`dljsanz`)**
- Runs end-to-end on **Stellar Testnet** across both **Official Native XLM SAC** and **SEP-41 DemoUSD** with zero real funds and zero external faucet sign-ups.

![OrbitGuard v2.1 Live Stellar Testnet Console](./docs/console-preview.png)

---

## Try It in 10 Seconds (Zero Install, No Wallet Required — Live in Browser)

Open **[https://dljsanz.github.io/orbitguard/](https://dljsanz.github.io/orbitguard/)**:
1. **Live Attack Simulator (No Wallet Required)**: Click any of the **5 buttons** under **Attack Sim** to run live `simulateTransaction` calls directly against deployed **Stellar Testnet Protocol 30** contracts (0 gas, real Soroban VM verdicts): valid `$0.50 dUSD` dry-run, valid **`0.50 XLM` Official Native XLM SAC** dry-run, over-limit `$10 > $5` (`Vault #6`), prompt injection to attacker (`Vault #8`), and rogue caller on `MuxedBillingRouter` (`Router #6`).
2. **Inline Video Walkthrough**: Play the 117s narrated demo right in the browser at **[demo.html](https://dljsanz.github.io/orbitguard/demo.html)** or directly on the main console page — no file download required.
3. **Freighter / Varial Try-It (Optional Live On-Chain Writes)**: Connect [Freighter](https://www.freighter.app/) / Varial on **Testnet**, click **`1. Mint 10 dUSD`** and **`2. Deposit 10 dUSD into PolicyVault`**, sign in your wallet, and watch the live vault balance update on-chain with a clickable Stellar.Expert tx link.
4. **Interactive CAP-84 `W...` Codec & Policy Admin**: Derive/decode Protocol 30 `W...` muxed contract addresses in real time, inspect live CAP-88 burst guardrails & Native XLM SAC metrics, and execute admin policy updates (or copy exact `stellar` CLI commands).

---

## Technical Architecture Comparison

| Capability | Typical Custodial / Single-Key Agent Wrapper | **OrbitGuard v2.1 (Protocol 30 Triple-CAP)** |
|---|---|---|
| **Key Custody** | Server or API gateway holds the agent's signing key | **Strict zero-agent-key gateway (`ORBITGUARD_DISABLE_SANDBOX=1`)**; independent external agent signs `SorobanAuthorizationEntry` offline |
| **Multi-Tenant Billing** | Off-chain memos or separate contract per customer | **Protocol 30 CAP-84 `W...`** muxed contract addresses + `AuthorizedVault` allowlist (`caller_vault.require_auth()`) |
| **Sub-Second Block Safety** | Timestamp-only rate limit (bypassed when multiple ledgers share a second) | **Protocol 30 CAP-88 dual-clock `(ledger_sequence, timestamp)` Burst Guard** blocking retry storms (`#13`) and enforcing ledger cooldown (`#14`) |
| **Post-Quantum Emergency Control** | Relies solely on classical Ed25519 admin key | **Protocol 30 CAP-87 NIST FIPS 204 `ML-DSA-65`** freeze, unfreeze & on-chain **`rotate_pq_key`** with zero Ed25519 auth |
| **Asset Support** | Custom mock token only | **Dual-asset verified on Testnet**: **Official Native XLM SAC** (`CDLZFC3S...`) + SEP-41 `DemoUSD` (drop-in Testnet USDC compatible) |
| **Verification & Fuzzing** | Happy-path mocks only | **46/46 unit/security tests + 714 randomized `proptest` fuzz cases**, 0 Clippy warnings, automated GitHub Actions CI |

---

## Non-Custodial x402 Security Architecture (Zero Agent Keys on Server)

Unlike custodial demos where a gateway holds the agent's secret key, OrbitGuard v2.0 enforces strict custody separation:
1. **Challenge (`HTTP 402`)**: Gateway issues dual x402 (`PAYMENT-REQUIRED`) and MPP (`WWW-Authenticate: Payment`) challenges targeting a tenant-specific **CAP-84 `W...`** address on `MuxedBillingRouter` with a short TTL.
2. **Offline Client Auth (`examples/autonomous-agent.ts`)**: The autonomous AI agent runs in its own isolated OS process holding **only** its own Ed25519 key, builds a canonical Soroban **`SorobanAuthorizationEntry`** for `PolicyVault::execute_payment`, signs it offline, and sends the Base64 XDR inside `PAYMENT-SIGNATURE`.
3. **Zero-Trust Facilitator Verification (`ORBITGUARD_DISABLE_SANDBOX=1`)**: The gateway holds **zero agent private keys**. It verifies challenge TTL, decodes the `SorobanAuthorizationEntry`, checks exact `vault` ID, `execute_payment`, `payTo` (`W...`), `amount`, `serviceTag`, and non-empty signature, then sponsors XLM gas and submits to Stellar Testnet.
4. **Hard On-Chain Enforcement**:
   - Over-limit request (`$10.00 > $5.00` cap) → `VaultError::ExceedsPerTxLimit (#6)` (0 funds moved)
   - Prompt-injection diversion to unwhitelisted attacker `G...` → `VaultError::MerchantNotWhitelisted (#8)` (0 funds moved)
   - Unregistered stranger key → `403 SorobanAuthRejected / PolicyNotFound` (0 funds moved)
   - Rogue caller trying to pollute `MuxedBillingRouter` → `BillingError::UnauthorizedCaller (#6)`
   - Compromised environment → Admin signs **NIST FIPS 204 `ML-DSA-65`** emergency freeze or key rotation (`rotate_pq_key`) verified natively via **Protocol 30 CAP-87 (`env.crypto().ml_dsa_65_verify`)** — requiring zero classical Ed25519 admin keys.

---

## Live Stellar Testnet v2.1 Dual-Asset Deployment (Verified on Protocol 30)

All hashes below come directly from [`deployments/testnet.json`](./deployments/testnet.json), [`deployments/native-xlm-sac-proof.json`](./deployments/native-xlm-sac-proof.json), and [`EVIDENCE.md`](./EVIDENCE.md) — every transaction verified `successful=true` on Horizon Testnet:

### Rail A — Official Stellar Testnet Native XLM SAC (Real Friendbot XLM, Zero Custom Token)

| Contract | Optimized WASM | Testnet Contract ID | Explorer |
|---|---:|---|---|
| **Official Native XLM SAC** | Stellar Protocol SAC | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` | [Stellar.Expert](https://stellar.expert/explorer/testnet/contract/CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC) |
| **PolicyVault v2.1 (XLM)** | 19.0 KB | `CD5O5U2U4MTXYBAWVOEYOJJ4OY6J5CE7PGN3MUUPB2HT4PRRUOLTSBOC` | [Stellar.Expert](https://stellar.expert/explorer/testnet/contract/CD5O5U2U4MTXYBAWVOEYOJJ4OY6J5CE7PGN3MUUPB2HT4PRRUOLTSBOC) |
| **MuxedBillingRouter v2.1 (XLM)** | 8.1 KB | `CD2U3DFMP74NU6WGF7Q4Z34AOSUGW6KAWHTGJBBJGXQGC2FNHBHYRJQM` | [Stellar.Expert](https://stellar.expert/explorer/testnet/contract/CD2U3DFMP74NU6WGF7Q4Z34AOSUGW6KAWHTGJBBJGXQGC2FNHBHYRJQM) |

### Rail B — DemoUSD (SEP-41 + CAP-84 Zero-Faucet Judge Onboarding)

| Contract | Optimized WASM | Testnet Contract ID | Explorer |
|---|---:|---|---|
| **PolicyVault v2.1 (dUSD)** | 19.0 KB | `CDE6QAOJAAFNDSRE23XNE754ZTRL42EFTM3643VPIAC74ZGOJWVKNT72` | [Stellar.Expert](https://stellar.expert/explorer/testnet/contract/CDE6QAOJAAFNDSRE23XNE754ZTRL42EFTM3643VPIAC74ZGOJWVKNT72) |
| **MuxedBillingRouter v2.1 (dUSD)** | 8.1 KB | `CCNUSOHNFBIUJLK6P6YUIGWIBYMIXYC5R2I6KLAU5YKJYZQASNXD52O4` | [Stellar.Expert](https://stellar.expert/explorer/testnet/contract/CCNUSOHNFBIUJLK6P6YUIGWIBYMIXYC5R2I6KLAU5YKJYZQASNXD52O4) |
| **DemoUSD (SEP-41 + CAP-84)** | 6.3 KB | `CBD2M2EVCXJSYXTEN64KWNO4XPDFFIOVKTXJKRXU5YXQHI3UA64YA5ZP` | [Stellar.Expert](https://stellar.expert/explorer/testnet/contract/CBD2M2EVCXJSYXTEN64KWNO4XPDFFIOVKTXJKRXU5YXQHI3UA64YA5ZP) |

### Verified Live Testnet Transactions (Zero Mock Data)

| Scenario | Verdict | Verified Stellar.Expert Proof |
|---|---|---|
| Native XLM SAC Deposit (`50 XLM` -> `PolicyVault v2.1`) | `CONFIRMED` | [`484e1bd4...5c88b940`](https://stellar.expert/explorer/testnet/tx/484e1bd496d0f42c4000b948155376f361e0b5e9dbde219faad16fda5c88b940) |
| CAP-88 Strict Burst Guard (`max=2/s, gap=3 ledgers`) + Retry Storm Block | `BLOCKED (#14)` | [`6dbe837b...28c04151`](https://stellar.expert/explorer/testnet/tx/6dbe837b8350e71d23f309ecc382ec016c08e2affe0ea93ef871c8d228c04151) / `CooldownLedgerNotElapsed (#14)` |
| Independent External Agent -> `/api/v1/risk-check` (`0.50 XLM`, Tenant `#1001`) | `APPROVED (NATIVE XLM SAC)` | [`4b5bfa99...004908e3`](https://stellar.expert/explorer/testnet/tx/4b5bfa99a496e2d58fb6b64b3cf1d1f739781c5dddf5e62aa55dcd42004908e3) |
| Independent External Agent -> `/api/v1/audit-snippet` (`1.50 XLM`, Tenant `#1002`) | `APPROVED (NATIVE XLM SAC)` | [`34a41984...1cd6751e`](https://stellar.expert/explorer/testnet/tx/34a41984935625e66c9476fb11546ddea576d9d2aa0e5eb621cb73bf1cd6751e) |
| CAP-87 `ML-DSA-65` Post-Quantum Key Rotation (`rotate_pq_key`, XLM Vault) | `VERIFIED ON-CHAIN` | [`b82af536...3ff2b8df`](https://stellar.expert/explorer/testnet/tx/b82af5363723de457f5e0f90fff390f6344821ab5785a432041fac7d3ff2b8df) |
| Independent External Agent -> `/api/v1/risk-check` (`$0.50 dUSD`, Tenant `#1001`) | `APPROVED (NON-CUSTODIAL)` | [`7379a5b4...179898a0`](https://stellar.expert/explorer/testnet/tx/7379a5b454ae8992fdb9dad2442c3df82134f7d91ed8df35fc1f438b179898a0) |
| Over-Limit (`10 > 5`), Prompt Injection (`Attacker G...`), Rogue Router Caller | `BLOCKED ON-CHAIN` | `ExceedsPerTxLimit (#6)` / `MerchantNotWhitelisted (#8)` / `UnauthorizedCaller (#6)` |
| CAP-87 `ML-DSA-65` Freeze (`nonce 3 -> 4`) & Unfreeze (`nonce 4 -> 5`) | `VERIFIED ON-CHAIN` | [`c1a89837...efea6f104`](https://stellar.expert/explorer/testnet/tx/c1a89837aa99a05a101cbb86677f80fa6b0595b3bcebb803451cac5efea6f104) / [`5a8994ba...86f4f2d5`](https://stellar.expert/explorer/testnet/tx/5a8994baafa965d919cb27f6bc271561c9156538699560087092aa4786f4f2d5) |

---

## 60-Second Judge Quickstart (Node.js ≥ 20 Only — No Rust Required)

Bundled optimized WASM artifacts (`contracts/prebuilt/*.wasm`, 33.4 KB total) allow judges to deploy fresh Testnet instances without installing Rust:

```bash
git clone https://github.com/dljsanz/orbitguard.git
cd orbitguard
./scripts/demo.sh
```

`./scripts/demo.sh` automatically installs packages, runs all 16 TypeScript/security tests, auto-deploys fresh Testnet contracts if `.runtime/testnet-keys.json` is absent, executes all 6 live Testnet scenarios + MCP 5-tool verification, and then launches a **strict zero-agent-key gateway (`ORBITGUARD_DISABLE_SANDBOX=1`)** paired with the independent external agent process (`examples/autonomous-agent.ts`).

### Run Dual-Process Non-Custodial Mode Manually

```bash
# Terminal 1: Strict zero-agent-key Facilitator Gateway (holds ZERO agent keys)
npm run gateway:strict

# Terminal 2: Independent Autonomous AI Agent Process
npm run agent:demo
```

### Run Local Web Console or Rebuild Contracts from Source

```bash
# Local console + gateway at http://127.0.0.1:18801
npm run gateway

# Rebuild static GitHub Pages bundle (docs/)
npm run build:web

# Optional: Rust contract test suite & reproducible WASM build (Rust + wasm32v1-none + stellar-cli v30)
cargo test --workspace                                # 30/30 audit-grade Rust tests (714 proptest cases)
cargo clippy --workspace --all-targets -- -D warnings # 0 warnings
stellar contract build --optimize
```

> **Official Stellar Testnet USDC Compatibility**: `PolicyVault` and `MuxedBillingRouter` interact strictly via the standard SEP-41 `token::Client` interface. Swap `DemoUSD` for official Testnet USDC (`CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`) by passing that contract ID into the constructors.

---

## Architecture Overview

![OrbitGuard v2.1 Non-Custodial Protocol 30 Architecture](./docs/architecture.png)

```mermaid
flowchart TB
    A["Autonomous AI Agent Process<br/>(Holds Agent Key Only)"] -->|"1. HTTP Request (X-Tenant-Id: 1001)"| G["OrbitGuard Facilitator Gateway<br/>(Strict Mode: ZERO Agent Keys)"]
    G -->|"2. HTTP 402 + PAYMENT-REQUIRED + MPP<br/>payTo: W... (CAP-84 Muxed Address)"| A
    A -->|"3. Offline Signed SorobanAuthorizationEntry<br/>(PAYMENT-SIGNATURE Base64 XDR)"| G
    G -->|"4. Zero-Trust Param Match + Gas Sponsorship"| V["PolicyVault v2 (Soroban v30)<br/>Per-tx cap • 24h window • Whitelist"]
    V -->|"Blocked: #1/#2/#6/#7/#8"| G
    V -->|"5. SEP-41 transfer(vault -> W...)"| T["DemoUSD / USDC (SEP-41)<br/>MuxedAddress Transfer"]
    V -->|"6. settle_received(caller_vault, agent, W...)"| R["MuxedBillingRouter v2 (CAP-84)<br/>AuthorizedVault Allowlist + require_auth()"]
    R -->|"Atomic Sweep"| M["Unified Merchant Treasury"]
    PQ["Offline Admin PQ Key<br/>(NIST FIPS 204 ML-DSA-65)"] -->|"7. CAP-87 ml_dsa_65_verify()<br/>Freeze / Unfreeze / rotate_pq_key"| V
    W["Live Browser App (GitHub Pages)<br/>Freighter Wallet + Direct Soroban RPC"] -->|"Mint / Deposit / Policy Admin / Codec"| V
```

---

## Test Coverage Summary (46/46 Automated Tests + 714 Proptest Fuzz Cases Passing)

- **Rust Contracts (`cargo test --workspace`)**: **30/30 passing** (**714 randomized `proptest` property-fuzzing cases**), **0 Clippy warnings**
  - `demo-usd`: 4 unit tests (metadata, capped faucet mint, CAP-84 muxed transfer, allowance expiration & `transfer_from`)
  - `muxed-billing-router`: 5 unit/auth tests + 1 `proptest` (`100` random cases verifying multi-tenant CAP-84 conservation & rogue caller `#6` rejection)
  - `policy-vault`: 16 unit/auth/CAP-87/CAP-88 tests + 4 `proptest` suites (`614` random cases: `200` per-tx/window/overflow invariants, `200` CAP-88 dual-clock sub-second burst & cooldown reference-oracle checks, `150` whitelist isolation checks, `64` CAP-87 `ML-DSA-65` nonce & 1-bit signature tamper checks)
- **TypeScript & Non-Custodial Security Suite (`npm test`)**: **16/16 passing**
  - `tests/unit.test.ts` (9 tests): CAP-84 Strkey round-trip & bounds, CAP-87 `ML-DSA-65` freeze/unfreeze & `rotate_pq_key` domain/nonce/vault isolation, dual x402+MPP header encoding, Soroban error code parser (including CAP-88 `#13`/`#14`), deterministic Soroban static audit engine.
  - `tests/security-x402.test.ts` (7 tests): stranger key `403`, tampered amount `401`, tampered `payTo` `401`, forged `contractId` `401`, expired challenge TTL `402`, replay of consumed challenge `402`, strict `disableSandbox` `403`.

---

## License

[MIT](./LICENSE) — SANZ Dev (`dljsanz`).
