# OrbitGuard v2.1 — Live Stellar Testnet Verification Evidence (Dual-Asset)

All contract IDs, ledger numbers, and transaction hashes below were captured verbatim from live **Stellar Testnet (Protocol 30 `"Bell"`, `stellar-core 30.0.0`)** runs on `2026-12-19`, independently verified `successful=true` against Horizon Testnet, and match [`deployments/testnet.json`](./deployments/testnet.json), [`deployments/native-xlm-sac-proof.json`](./deployments/native-xlm-sac-proof.json), [`deployments/dusd-agent-proof.json`](./deployments/dusd-agent-proof.json), and [`deployments/latest-e2e-report.json`](./deployments/latest-e2e-report.json).

---

## 1. Deployed Protocol 30 v2.1 Smart Contracts (Dual-Asset Rails)

### Rail A — Official Stellar Testnet Native XLM SAC (`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`)

| Contract | Optimized WASM | Testnet Contract ID | Deployment Tx |
|---|---:|---|---|
| **Official Native XLM SAC** | Stellar Protocol SAC | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` | [Stellar.Expert](https://stellar.expert/explorer/testnet/contract/CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC) |
| `MuxedBillingRouter v2.1 (XLM)` | 8,343 B | `CD2U3DFMP74NU6WGF7Q4Z34AOSUGW6KAWHTGJBBJGXQGC2FNHBHYRJQM` | [`205b94d8...8dc754d2`](https://stellar.expert/explorer/testnet/tx/205b94d8a803cfeb96857ac01b8e6ef8bf59a51aba289f22f06ad6978dc754d2) |
| `PolicyVault v2.1 (XLM)` (CAP-84 + CAP-87 + CAP-88) | 19,404 B | `CD5O5U2U4MTXYBAWVOEYOJJ4OY6J5CE7PGN3MUUPB2HT4PRRUOLTSBOC` | [`37d91521...11bad88`](https://stellar.expert/explorer/testnet/tx/37d915216ca53e486c4921cff7532f4034ebcc3b5828333d6e20b0f1411bad88) |

- **CAP-84 `W...` Tenant `#1001` (XLM)**: `WD2U3DFMP74NU6WGF7Q4Z34AOSUGW6KAWHTGJBBJGXQGC2FNHBHYQAAAAAAAAAAD5FTNS`
- **CAP-84 `W...` Tenant `#1002` (XLM)**: `WD2U3DFMP74NU6WGF7Q4Z34AOSUGW6KAWHTGJBBJGXQGC2FNHBHYQAAAAAAAAAAD5IC6S`

### Rail B — DemoUSD (SEP-41 + CAP-84 Zero-Faucet Judge Onboarding Rail)

| Contract | Optimized WASM | Testnet Contract ID | Deployment Tx |
|---|---:|---|---|
| `DemoUSD` (SEP-41 + CAP-84) | 6,408 B | `CBD2M2EVCXJSYXTEN64KWNO4XPDFFIOVKTXJKRXU5YXQHI3UA64YA5ZP` | [`cba524a5...0d5d9257`](https://stellar.expert/explorer/testnet/tx/cba524a52661c47d8bf6b47048b7969bf4ba1071590aae7b2e7f160c0d5d9257) |
| `MuxedBillingRouter v2.1 (dUSD)` | 8,343 B | `CCNUSOHNFBIUJLK6P6YUIGWIBYMIXYC5R2I6KLAU5YKJYZQASNXD52O4` | [`b927eb88...e31e671b`](https://stellar.expert/explorer/testnet/tx/b927eb88f7879daa1ffdcbf1146e408c98731ff68dc9a57fabc45bc6e31e671b) |
| `PolicyVault v2.1 (dUSD)` (CAP-84 + CAP-87 + CAP-88) | 19,404 B | `CDE6QAOJAAFNDSRE23XNE754ZTRL42EFTM3643VPIAC74ZGOJWVKNT72` | [`fb372660...9c1920e3`](https://stellar.expert/explorer/testnet/tx/fb3726607b55c6c1c5fcf98a611caae3940d12e692e128c1e9907fa49c1920e3) |

- **CAP-84 `W...` Tenant `#1001` (dUSD)**: `WCNUSOHNFBIUJLK6P6YUIGWIBYMIXYC5R2I6KLAU5YKJYZQASNXD4AAAAAAAAAAD5GDLQ`
- **CAP-84 `W...` Tenant `#1002` (dUSD)**: `WCNUSOHNFBIUJLK6P6YUIGWIBYMIXYC5R2I6KLAU5YKJYZQASNXD4AAAAAAAAAAD5LSYQ`

---

## 2. Official Native XLM SAC Live Proofs (`ORBITGUARD_ASSET=xlm`, `ORBITGUARD_DISABLE_SANDBOX=1`)

All on-chain transactions verified `successful=true` on Horizon Testnet using real Friendbot XLM through the official Native XLM SAC (`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`):

| Step | Action | On-Chain Verdict | Ledger | Stellar.Expert Proof |
|---|---|---|---:|---|
| Vault Auth | `xlmRouter.set_authorized_vault(xlmVault, true)` | `CONFIRMED` | 6330884 | [`1b8fb29a...894e5330`](https://stellar.expert/explorer/testnet/tx/1b8fb29a24d3aa80d5e4437da7191ff2d4d1a40d0b73db95bb501a82894e5330) |
| Native XLM Deposit | Deposit **50 real Testnet XLM** via official SAC into `PolicyVault v2.1` | `CONFIRMED` | 6330885 | [`484e1bd4...5c88b940`](https://stellar.expert/explorer/testnet/tx/484e1bd496d0f42c4000b948155376f361e0b5e9dbde219faad16fda5c88b940) |
| CAP-88 Strict Guard | `set_burst_guard(agent, max=2/s, min_ledger_gap=3)` | `CONFIRMED` | 6330887 | [`6dbe837b...28c04151`](https://stellar.expert/explorer/testnet/tx/6dbe837b8350e71d23f309ecc382ec016c08e2affe0ea93ef871c8d228c04151) |
| CAP-84 Native XLM Smoke | Vault → Router `1.00 XLM` (`Tenant #1001 W...`) | `CONFIRMED` | 6330888 | [`30eda19d...69ed4a5a`](https://stellar.expert/explorer/testnet/tx/30eda19d927d7365849cb2c7b270ce04b054f7c5a1eb21d1622464ed69ed4a5a) |
| CAP-88 Burst Block | Immediate retry within `< 3` ledgers | `BLOCKED ON-CHAIN` | 6330888 | `VaultError::CooldownLedgerNotElapsed (#14)` |
| Rogue Router Call | Unallowlisted caller calling `xlmRouter.settle_received` | `BLOCKED ON-CHAIN` | — | `BillingError::UnauthorizedCaller (#6)` |
| CAP-87 PQ Key Rotate | `rotate_pq_key` (`ML-DSA-65`, `nonce 0 -> 1`) | `VERIFIED ON-CHAIN` | 6330890 | [`b82af536...3ff2b8df`](https://stellar.expert/explorer/testnet/tx/b82af5363723de457f5e0f90fff390f6344821ab5785a432041fac7d3ff2b8df) |
| CAP-87 PQ Freeze | `emergency_freeze_pq` (`nonce 1 -> 2`) | `VERIFIED ON-CHAIN` | 6330891 | [`d525eb99...39715f26`](https://stellar.expert/explorer/testnet/tx/d525eb99ff13dc342510ffc85970a5a13278c0ebc87018a1889c7a5639715f26) |
| CAP-87 PQ Unfreeze | `unfreeze_pq` (`nonce 2 -> 3`) | `VERIFIED ON-CHAIN` | 6330892 | [`1c75d2cc...2fe1ed96`](https://stellar.expert/explorer/testnet/tx/1c75d2ccf85daa2b10da910cb6d39f024378301f680b2d1d6eb4e1ed2fe1ed96) |
| External Agent #1 (XLM) | Separate OS process -> `0.50 XLM` (`Tenant #1001 W...`, 0 keys on gateway) | `HTTP 200 SETTLED` | 6330917 | [`4b5bfa99...004908e3`](https://stellar.expert/explorer/testnet/tx/4b5bfa99a496e2d58fb6b64b3cf1d1f739781c5dddf5e62aa55dcd42004908e3) |
| External Agent #2 (XLM) | Separate OS process -> `1.50 XLM` (`Tenant #1002 W...`, Grade A) | `HTTP 200 SETTLED` | 6330919 | [`34a41984...1cd6751e`](https://stellar.expert/explorer/testnet/tx/34a41984935625e66c9476fb11546ddea576d9d2aa0e5eb621cb73bf1cd6751e) |
| External Agent #3 (XLM) | Over-limit `10.00 > 5.00 XLM` cap | `HTTP 403 BLOCKED` | — | `VaultError::ExceedsPerTxLimit (#6)` |
| Stranger Key (XLM) | Unregistered random key calling `/api/v1/risk-check` | `HTTP 403 BLOCKED` | — | `SorobanAuthRejected` (0 funds spent) |
| Prompt Injection (XLM) | Direct call to unwhitelisted attacker `G...` | `BLOCKED ON-CHAIN` | — | `VaultError::MerchantNotWhitelisted (#8)` |

---

## 3. DemoUSD Rail Live Proofs (`deployments/latest-e2e-report.json` & `deployments/dusd-agent-proof.json`)

| Step | Action | Verdict | Stellar.Expert Proof |
|---|---|---|---|
| CAP-88 Burst Guard | `set_burst_guard(agent, max=3/s, gap=0)` | `CONFIRMED` | [`014a0bec...1626dbe4`](https://stellar.expert/explorer/testnet/tx/014a0bec49f30cabe504a041395223fac207f365cfe19612e8126a101626dbe4) |
| CAP-87 PQ Rotation | `rotate_pq_key` (`ML-DSA-65`, `nonce 0 -> 1`) | `VERIFIED ON-CHAIN` | [`189703a7...ba7c618ce`](https://stellar.expert/explorer/testnet/tx/189703a716b4c34310b74887be5f1e615c1203c31e707364ce19017ba7c618ce) |
| E2E #1 Risk Check | x402 `$0.50` -> Tenant `#1001 W...` | `APPROVED ($0.50)` | [`199033df...10977f45`](https://stellar.expert/explorer/testnet/tx/199033df894d1c4d6605cc476a209f8a5db7578a317ec222a69f147e10977f45) |
| E2E #2 Audit API | x402 `$1.50` -> Tenant `#1002 W...` | `APPROVED ($1.50)` | [`c7038049...487dd257`](https://stellar.expert/explorer/testnet/tx/c7038049ba772ee331848fa47b4402b85bb3ba2ebf2b40bf46a50d17487dd257) |
| E2E #3 / #4 Defenses | Over-limit `$10 > $5` & Prompt Injection | `BLOCKED ON-CHAIN` | `ExceedsPerTxLimit (#6)` / `MerchantNotWhitelisted (#8)` |
| E2E #5a CAP-87 Freeze | `emergency_freeze_pq` (`nonce 3 -> 4`) | `VERIFIED ON-CHAIN` | [`c1a89837...efea6f104`](https://stellar.expert/explorer/testnet/tx/c1a89837aa99a05a101cbb86677f80fa6b0595b3bcebb803451cac5efea6f104) |
| E2E #5b Frozen Check | Valid `$0.50` call while frozen | `BLOCKED ON-CHAIN` | `VaultError::VaultFrozen (#1)` |
| E2E #5c CAP-87 Unfreeze | `unfreeze_pq` (`nonce 4 -> 5`) | `VERIFIED ON-CHAIN` | [`5a8994ba...86f4f2d5`](https://stellar.expert/explorer/testnet/tx/5a8994baafa965d919cb27f6bc271561c9156538699560087092aa4786f4f2d5) |
| External Agent #1 (dUSD) | Strict zero-key gateway `$0.50` (`Tenant #1001 W...`) | `HTTP 200 SETTLED` | [`7379a5b4...179898a0`](https://stellar.expert/explorer/testnet/tx/7379a5b454ae8992fdb9dad2442c3df82134f7d91ed8df35fc1f438b179898a0) |
| External Agent #2 (dUSD) | Strict zero-key gateway `$1.50` (`Tenant #1002 W...`) | `HTTP 200 SETTLED` | [`4c6cc35f...be298dad0`](https://stellar.expert/explorer/testnet/tx/4c6cc35fa5d53d01952c836afbc50756146bf16e0cafbd7bdb979aebe298dad0) |
| E2E #6 MCP + CAP-84 | 5 stdio MCP tools + 2 tenants attributed | `2 TENANTS / 5 TOOLS` | Tenant `#1001` + Tenant `#1002` reconciled on-chain |

---

## 4. Automated Test & Property-Fuzzing Summary (**46/46 Passing + 714 Proptest Cases**)

- **Rust Contracts (`cargo test --workspace`)**: **30 passed, 0 failed** (`cargo clippy --workspace --all-targets -- -D warnings`: **0 warnings**):
  - `demo-usd`: 4 unit tests
  - `muxed-billing-router`: 5 unit/auth tests + 1 `proptest` (`100` random cases verifying CAP-84 multi-tenant conservation & rogue rejection)
  - `policy-vault`: 16 unit/auth/CAP-87/CAP-88 tests + 4 `proptest` suites (**`614` random cases**: `200` per-tx/window/overflow + `200` CAP-88 dual-clock reference oracle + `150` whitelist isolation + `64` CAP-87 nonce & 1-bit signature tamper)
- **TypeScript & Non-Custodial Security (`npm test`)**: **16 passed, 0 failed** (`tsc --noEmit`: **0 errors**).
- **Previous Deployments Preserved** in `deployments/testnet.json` (`previousDeploymentV2`, `previousDeploymentV1`).
