# OrbitGuard v2.0 — Live Stellar Testnet Verification Evidence

All contract IDs, ledger numbers, and transaction hashes below were captured verbatim from live **Stellar Testnet (Protocol 30 `"Bell"`, `stellar-core 30.0.0`)** runs on `2026-12-13` and match [`deployments/testnet.json`](./deployments/testnet.json) and [`deployments/latest-e2e-report.json`](./deployments/latest-e2e-report.json).

---

## 1. Deployed Protocol 30 v2.0 Smart Contracts

| Contract | Optimized WASM | Testnet Contract ID | Deployment Tx |
|---|---:|---|---|
| `DemoUSD` (SEP-41 + CAP-84) | 6,408 B | `CCKBYP5ROOSCFOQADDLOAITZL6F5ECAJP4FX2P6BDTUROYIANLM7MAIF` | [`9525cc06...845718a5`](https://stellar.expert/explorer/testnet/tx/9525cc069083002ffda3be5350fcb5d8aba398ee3cf16be9da486f63845718a5) |
| `MuxedBillingRouter v2` (CAP-84 + Auth Allowlist) | 8,343 B | `CBYTZ5RKIBSYHTNP76SIALLYJWG2UPTLBMUCZC3KXQD5DWOFHCB7G5JJ` | [`e523257e...f4ba2e9a`](https://stellar.expert/explorer/testnet/tx/e523257e95863d4f65a6fdbffc5d8a601a2cb815c2b477ff27b8234ef4ba2e9a) |
| `PolicyVault v2` (CAP-87 ML-DSA-65 + Rotation) | 16,018 B | `CAGL2MBKTDEO3YCEEDAHSCEG4YUFTOD2JPDMQHWDDGGDBVAUEYIXA7N3` | [`64a4a480...35d7f007`](https://stellar.expert/explorer/testnet/tx/64a4a480cf56d5feaae7e81ad52cc1429dc4a4b586f55a18af01e3ec35d7f007) |

### Derived CAP-84 `W...` Multi-Tenant Addresses (`MuxedBillingRouter v2`)

- **Tenant `#1001`**: `WBYTZ5RKIBSYHTNP76SIALLYJWG2UPTLBMUCZC3KXQD5DWOFHCB7GAAAAAAAAAAD5FOHG`
- **Tenant `#1002`**: `WBYTZ5RKIBSYHTNP76SIALLYJWG2UPTLBMUCZC3KXQD5DWOFHCB7GAAAAAAAAAAD5I7UG`

---

## 2. Live Protocol 30 Security & Deployment Proofs (`deploy_testnet.mjs`)

| Step | Action | On-Chain Verdict | Stellar.Expert Proof |
|---|---|---|---|
| Router Auth | `set_authorized_vault(PolicyVault v2, true)` | Confirmed | [`cadd72dd...f5df6cd9b67`](https://stellar.expert/explorer/testnet/tx/cadd72dd5f1450daef06818c98cd9669babcd3782981466f9a026f5df6cd9b67) |
| Vault Funding | Mint `1,000 dUSD` & Deposit `500 dUSD` | Confirmed | [`ebf8fbc2...66d361125`](https://stellar.expert/explorer/testnet/tx/ebf8fbc23fc440831b2d9abfae1e616c40a421b0d754cd03932ded166d361125) |
| Agent Policy | Set `$5/tx`, `$20/24h`, whitelist `Router v2` | Confirmed | [`77bdaa2d...83f57398`](https://stellar.expert/explorer/testnet/tx/77bdaa2d3a771614b47484ca9e263c0ad598a3458070c6a2fba5326983f57398) |
| Rogue Caller | Unallowlisted account calling `router.settle_received` | `BLOCKED` | `BillingError::UnauthorizedCaller (#6)` |
| CAP-84 Smoke | Vault → Router v2 `$1.50` payment (`Tenant #1001`) | Confirmed | [`e28f340f...08a38ad4`](https://stellar.expert/explorer/testnet/tx/e28f340fe0f7fe9b99036c7e80836059058cdaad9e4514d043e7816c08a38ad4) |
| CAP-87 Rotation | `rotate_pq_key` (`ML-DSA-65`, `nonce 0 -> 1`) | `VERIFIED ON-CHAIN` | [`4574cf59...51223ef5`](https://stellar.expert/explorer/testnet/tx/4574cf59af02cbe7134b071516acf3af0e52e575b98ce29d86967aac51223ef5) |
| CAP-87 Freeze (New Key) | `emergency_freeze_pq` (`nonce 1 -> 2`) | `VERIFIED ON-CHAIN` | [`598cbc0f...1c6696a`](https://stellar.expert/explorer/testnet/tx/598cbc0f7bc674ed49140fcefc75cf0117d536ebde11382de7ebe7d2a1c6696a) |
| CAP-87 Unfreeze (New Key) | `unfreeze_pq` (`nonce 2 -> 3`) | `VERIFIED ON-CHAIN` | [`6de12d5f...f2fcf2b06`](https://stellar.expert/explorer/testnet/tx/6de12d5f927c4ac45a61be8afda3cde0efc41da5559e89a10b43b54f2fcf2b06) |

---

## 3. Dual-Process Non-Custodial External Agent Proofs (`ORBITGUARD_DISABLE_SANDBOX=1`)

Verified with the gateway holding **zero agent secret keys** (`Sandbox enabled: false`) while `examples/autonomous-agent.ts` ran in a separate OS process signing `SorobanAuthorizationEntry` offline:

| Step | Action | Verdict | Stellar.Expert Proof |
|---|---|---|---|
| Agent #1 | `GET /api/v1/risk-check` (`$0.50` -> Tenant `#1001` `W...`) | `HTTP 200 SETTLED` | [`aecabfd5...8227c9bff`](https://stellar.expert/explorer/testnet/tx/aecabfd5a2041edc7918ec3aedf76a8901671b7fc54a9b0fb3c95b78227c9bff) |
| Agent #2 | `POST /api/v1/audit-snippet` (`$1.50` -> Tenant `#1002` `W...`) | `HTTP 200 SETTLED` (Grade A) | [`800aa684...b520399c`](https://stellar.expert/explorer/testnet/tx/800aa68468c32df40ed7aefab1032caa77d894ce20c7d8cf49044115b520399c) |
| Agent #3 | `GET /api/v1/premium-feed` (`$10.00 > $5.00` cap) | `HTTP 403 BLOCKED` | `VaultError::ExceedsPerTxLimit (#6)` |
| Stranger Key | Random unwhitelisted key calling `/api/v1/risk-check` | `HTTP 403 BLOCKED` | `SorobanAuthRejected` (0 funds spent) |
| Prompt Injection | Direct call to unwhitelisted attacker `G...` | `BLOCKED ON-CHAIN` | `VaultError::MerchantNotWhitelisted (#8)` |

---

## 4. Full 6-Scenario E2E & MCP Verification (`deployments/latest-e2e-report.json`)

| Scenario | Verdict | Stellar.Expert Proof |
|---|---|---|
| 1. x402 Risk Check (`$0.50`, Tenant `#1001`) | `APPROVED ($0.50)` | [`2e76a56f...722d01c6c`](https://stellar.expert/explorer/testnet/tx/2e76a56fc5146f67f4bd47ac3182ecc5027b6cc21e576e7139f39e6722d01c6c) |
| 2. x402 Audit API (`$1.50`, Tenant `#1002`) | `APPROVED ($1.50)` | [`e8d787a8...92941fc9d`](https://stellar.expert/explorer/testnet/tx/e8d787a86d1aaead3bbd416101179d84276ab8f5727e1c3b12dd59e92941fc9d) |
| 3. Over-Limit (`$10 vs $5 cap`) | `BLOCKED ON-CHAIN` | `ExceedsPerTxLimit (#6)` |
| 4. Prompt Injection (Attacker `G...`) | `BLOCKED ON-CHAIN` | `MerchantNotWhitelisted (#8)` |
| 5a. CAP-87 `ML-DSA-65` Freeze (`nonce 3 -> 4`) | `VERIFIED ON-CHAIN` | [`3e1c1dfd...abbd3fadc`](https://stellar.expert/explorer/testnet/tx/3e1c1dfd7cd1d235149da099778f19db346314bd9ca19547c065a66abbd3fadc) |
| 5b. Valid `$0.50` Call While Frozen | `BLOCKED ON-CHAIN` | `VaultFrozen (#1)` |
| 5c. CAP-87 `ML-DSA-65` Unfreeze (`nonce 4 -> 5`) | `VERIFIED ON-CHAIN` | [`ba5af626...b7b455daf`](https://stellar.expert/explorer/testnet/tx/ba5af62609cb4198f772841e4a06a9ea05df58e8f015092d5ab1778b7b455daf) |
| 6. MCP Server (5 Tools) + CAP-84 Ledgers | `2 TENANTS / $8.00` | Tenant `#1001` `$3.50 (5 txs)` + Tenant `#1002` `$4.50 (3 txs)` |

---

## 5. Automated Test & Audit Results

- **Rust Contracts (`cargo test --workspace`)**: **23 passed, 0 failed** (`cargo clippy --workspace --all-targets -- -D warnings`: **0 warnings**).
- **TypeScript + Non-Custodial Security (`npm test`)**: **16 passed, 0 failed** (`tsc --noEmit`: **0 errors**).
- **Static Web App (`docs/`)**: Verified on zero-backend static server (`1280×800` & `1440×900`, **0 console errors**, **0 HTTP 4xx/5xx**, live direct Soroban RPC read + Freighter graceful fallback).
- **Previous v1.0.0 Testnet Contracts** (preserved in `deployments/testnet.json` under `previousDeploymentV1`): `PolicyVault` `CAVYY6EWNKEHG7Y7MAFNCKH2DX5CWVZKDPJ5YAP3TFZMNMO36IECCGCR`, `MuxedBillingRouter` `CBZAOCM7D2CVBSJWF4MY2WTZ5F7FRHHCXSGQNHQMQCRXIQV3SDIRNCM6`, `DemoUSD` `CCOBDTIVNRQT4AYQKZPQSR6VBDXWCLXAWGQN2VLXDZSKV3EL7FDKKY3F`.
