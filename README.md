# OrbitGuard v2.0 — Non-Custodial Protocol 30 Payment Guardrails for AI Agents on Stellar

[![Live Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages%20%28Testnet%20RPC%29-0ea5e9)](https://dljsanz.github.io/orbitguard/)
[![Stellar Protocol 30](https://img.shields.io/badge/Stellar-Protocol%2030%20Bell-38bdf8)](https://stellar.org)
[![CAP-84 Muxed Contracts](https://img.shields.io/badge/CAP--84-W...%20Muxed%20Contracts-22c55e)](https://stellar.org)
[![CAP-87 Post-Quantum](https://img.shields.io/badge/CAP--87-ML--DSA--65%20%2B%20Key%20Rotation-a855f7)](https://stellar.org)
[![Tests](https://img.shields.io/badge/Automated%20Tests-39%2F39%20Passing-16a34a)](#test-coverage-summary)
[![License: MIT](https://img.shields.io/badge/License-MIT-slate)](./LICENSE)

**Non-custodial x402 / MPP spending guardrails, authenticated CAP-84 `W...` multi-tenant billing attribution, and a CAP-87 `ML-DSA-65` post-quantum kill-switch with on-chain key rotation for autonomous AI agents on Stellar.**

- **Live Zero-Backend Web App (Direct Testnet RPC + No-Wallet Attack Sim + Freighter)**: **https://dljsanz.github.io/orbitguard/**
- **Narrated Demo Video (117s, H.264 + AAC)**: **[Watch / Download `orbitguard-v2-demo.mp4` (`v2.0.0` Release)](https://github.com/dljsanz/orbitguard/releases/download/v2.0.0/orbitguard-v2-demo.mp4)**
- **Built for Stellar Hacks: Full Orbit (2026)** by **SANZ Dev (`dljsanz`)**
- Runs end-to-end on **Stellar Testnet** with zero real funds and zero external faucet sign-ups.

![OrbitGuard v2.0 Live Stellar Testnet Console](./docs/console-preview.png)

---

## Try It in 10 Seconds (Zero Install, No Wallet Required — Live in Browser)

Open **[https://dljsanz.github.io/orbitguard/](https://dljsanz.github.io/orbitguard/)**:
1. **Live Attack Simulator (No Wallet Required)**: Click any of the 4 buttons under **Live Attack Sim** to run live `simulateTransaction` calls directly against deployed **Stellar Testnet Protocol 30** contracts (0 gas, real Soroban VM verdicts): valid `$0.50` CAP-84 dry-run, over-limit `$10 > $5` (`Vault #6`), prompt injection to attacker (`Vault #8`), and rogue caller on `MuxedBillingRouter` (`Router #6`).
2. **Freighter Try-It (Optional Live On-Chain Writes)**: Connect [Freighter](https://www.freighter.app/) on **Testnet**, click **`1. Mint 10 dUSD`** and **`2. Deposit 10 dUSD into PolicyVault`**, sign in Freighter, and watch the live vault balance update on-chain with a clickable Stellar.Expert tx link.
3. **Interactive CAP-84 `W...` Codec & Policy Admin**: Derive/decode Protocol 30 `W...` muxed contract addresses in real time, inspect agent caps/whitelists, and execute admin policy updates (or copy exact `stellar` CLI commands).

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

## Live Stellar Testnet v2.0 Deployment (Verified on Protocol 30)

All hashes below come directly from [`deployments/testnet.json`](./deployments/testnet.json) and [`EVIDENCE.md`](./EVIDENCE.md):

| Contract | Optimized WASM | Testnet Contract ID | Explorer |
|---|---:|---|---|
| **PolicyVault v2** | 16.0 KB | `CAGL2MBKTDEO3YCEEDAHSCEG4YUFTOD2JPDMQHWDDGGDBVAUEYIXA7N3` | [Stellar.Expert](https://stellar.expert/explorer/testnet/contract/CAGL2MBKTDEO3YCEEDAHSCEG4YUFTOD2JPDMQHWDDGGDBVAUEYIXA7N3) |
| **MuxedBillingRouter v2** | 8.1 KB | `CBYTZ5RKIBSYHTNP76SIALLYJWG2UPTLBMUCZC3KXQD5DWOFHCB7G5JJ` | [Stellar.Expert](https://stellar.expert/explorer/testnet/contract/CBYTZ5RKIBSYHTNP76SIALLYJWG2UPTLBMUCZC3KXQD5DWOFHCB7G5JJ) |
| **DemoUSD (SEP-41 + CAP-84)** | 6.3 KB | `CCKBYP5ROOSCFOQADDLOAITZL6F5ECAJP4FX2P6BDTUROYIANLM7MAIF` | [Stellar.Expert](https://stellar.expert/explorer/testnet/contract/CCKBYP5ROOSCFOQADDLOAITZL6F5ECAJP4FX2P6BDTUROYIANLM7MAIF) |

### Verified Live Testnet Transactions (Zero Mock Data)

| Scenario | Verdict | Verified Stellar.Expert Proof |
|---|---|---|
| Allowlist `PolicyVault v2` on `MuxedBillingRouter v2` | `CONFIRMED` | [`cadd72dd...cd9b67`](https://stellar.expert/explorer/testnet/tx/cadd72dd5f1450daef06818c98cd9669babcd3782981466f9a026f5df6cd9b67) |
| Rogue Caller Calling `MuxedBillingRouter.settle_received` | `BLOCKED ON-CHAIN` | `BillingError::UnauthorizedCaller (#6)` |
| CAP-87 `ML-DSA-65` Post-Quantum Key Rotation (`rotate_pq_key`) | `VERIFIED ON-CHAIN` | [`4574cf59...223ef5`](https://stellar.expert/explorer/testnet/tx/4574cf59af02cbe7134b071516acf3af0e52e575b98ce29d86967aac51223ef5) |
| Independent External Agent -> `/api/v1/risk-check` (`$0.50`, Tenant `#1001`) | `APPROVED (NON-CUSTODIAL)` | [`aecabfd5...27c9bff`](https://stellar.expert/explorer/testnet/tx/aecabfd5a2041edc7918ec3aedf76a8901671b7fc54a9b0fb3c95b78227c9bff) |
| Independent External Agent -> `/api/v1/audit-snippet` (`$1.50`, Tenant `#1002`) | `APPROVED (NON-CUSTODIAL)` | [`800aa684...20399c`](https://stellar.expert/explorer/testnet/tx/800aa68468c32df40ed7aefab1032caa77d894ce20c7d8cf49044115b520399c) |
| Over-Limit (`$10.00 > $5.00` cap) & Prompt Injection (`Attacker G...`) | `BLOCKED ON-CHAIN` | `ExceedsPerTxLimit (#6)` / `MerchantNotWhitelisted (#8)` |
| CAP-87 `ML-DSA-65` Post-Quantum Freeze (`nonce 3 -> 4`) | `VERIFIED ON-CHAIN` | [`3e1c1dfd...bd3fadc`](https://stellar.expert/explorer/testnet/tx/3e1c1dfd7cd1d235149da099778f19db346314bd9ca19547c065a66abbd3fadc) |
| Valid `$0.50` Call While Frozen | `BLOCKED ON-CHAIN` | `VaultError::VaultFrozen (#1)` |
| CAP-87 `ML-DSA-65` Post-Quantum Unfreeze (`nonce 4 -> 5`) | `VERIFIED ON-CHAIN` | [`ba5af626...b7b455daf`](https://stellar.expert/explorer/testnet/tx/ba5af62609cb4198f772841e4a06a9ea05df58e8f015092d5ab1778b7b455daf) |

---

## 60-Second Judge Quickstart (Node.js ≥ 20 Only — No Rust Required)

Bundled optimized WASM artifacts (`contracts/prebuilt/*.wasm`, 30.4 KB total) allow judges to deploy fresh Testnet instances without installing Rust:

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
cargo test --workspace                                # 23/23 audit-grade Rust tests
cargo clippy --workspace --all-targets -- -D warnings # 0 warnings
stellar contract build --optimize
```

> **Official Stellar Testnet USDC Compatibility**: `PolicyVault` and `MuxedBillingRouter` interact strictly via the standard SEP-41 `token::Client` interface. Swap `DemoUSD` for official Testnet USDC (`CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`) by passing that contract ID into the constructors.

---

## Architecture Overview

![OrbitGuard v2.0 Non-Custodial Protocol 30 Architecture](./docs/architecture.png)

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

## Test Coverage Summary (39/39 Automated Tests Passing)

- **Rust Contracts (`cargo test --workspace`)**: **23/23 passing**, **0 Clippy warnings**
  - `demo-usd`: 4 tests (metadata, capped faucet mint, CAP-84 muxed transfer, allowance expiration & `transfer_from`)
  - `muxed-billing-router`: 5 tests (multi-tenant attribution & sweep, unauthorized/revoked caller rejection `#6`, exact `env.auths()` admin & vault assertions, spoofing vault without auth panic, unmuxed/wrong destination rejection)
  - `policy-vault`: 14 tests (guardrailed CAP-84 routing, exact `env.auths()` assertions proving `execute_payment` requires `agent` and `emergency_freeze_pq` requires zero Ed25519 auth, per-tx cap & prompt-injection whitelist blocks, rolling window reset, revocation & expiry, CAP-87 `ML-DSA-65` freeze/unfreeze/replay protection, `rotate_pq_key` activating new key, revoking old key, and rejecting swapped target key, tampered signature trap, admin withdraw, invalid config, direct merchant payment)
- **TypeScript & Non-Custodial Security Suite (`npm test`)**: **16/16 passing**
  - `tests/unit.test.ts` (9 tests): CAP-84 Strkey round-trip & bounds, CAP-87 `ML-DSA-65` freeze/unfreeze & `rotate_pq_key` domain/nonce/vault isolation, dual x402+MPP header encoding, Soroban error code parser, deterministic Soroban static audit engine.
  - `tests/security-x402.test.ts` (7 tests): stranger key `403`, tampered amount `401`, tampered `payTo` `401`, forged `contractId` `401`, expired challenge TTL `402`, replay of consumed challenge `402`, strict `disableSandbox` `403`.

---

## License

[MIT](./LICENSE) — SANZ Dev (`dljsanz`).
