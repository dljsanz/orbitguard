# OrbitGuard v2.0 — Technical Architecture & Threat Model

## 1. Threat Model & End-to-End Defenses

| Threat | Attack Vector | OrbitGuard v2.0 Enforcement |
|---|---|---|
| **Custodial Gateway Compromise** | Compromised API server drains agent wallets if server stores agent private keys | **Strict Non-Custodial `SorobanAuthorizationEntry`**: Gateway runs with `ORBITGUARD_DISABLE_SANDBOX=1` (zero agent secrets). Client signs `PolicyVault::execute_payment` authorization offline; gateway only sponsors XLM gas. |
| **Forged / Tampered x402 Payment** | Attacker signs `$0.01` for a `$0.50` endpoint, swaps `payTo` / `contractId`, replays old `challengeId`, or signs with an unauthorized key | `verifyNonCustodialAuthEntry()` validates challenge TTL, XDR integrity, exact `vault` / `execute_payment` / `payTo` / `amount` / `serviceTag` / `settle_router=true`, non-empty signature, and atomic single-use `challengeId` consumption (`401/402`). Soroban host + `PolicyVault` reject unregistered keys (`403`). |
| **Runaway Agent Loop** | Buggy or looping AI agent retries expensive calls | `PolicyVault` enforces on-chain `max_per_tx` (`#6 ExceedsPerTxLimit`) and rolling ledger `window_limit` (`#7 ExceedsWindowLimit`). |
| **Prompt Injection Exfiltration** | Malicious webpage redirects agent payment to an attacker `G...` address | Explicit on-chain `whitelist: Vec<Address>` check on `destination.address()` (`#8 MerchantNotWhitelisted`). |
| **Billing Ledger Spoofing** | Untrusted caller invokes `MuxedBillingRouter.settle_received` with spoofed `payer` or wrong tenant ID | `MuxedBillingRouter v2` enforces admin-managed `AuthorizedVault(caller_vault)` allowlist (`#6 UnauthorizedCaller`) + `caller_vault.require_auth()`, ensuring only allowlisted `PolicyVault` contracts can attribute payments while funds always sweep to the immutable `treasury`. |
| **Quantum Key Exposure & Key Rotation** | Long-lived classical admin key compromised or threatened by quantum decryption | **Protocol 30 CAP-87 `ml_dsa_65_verify()`** (NIST FIPS 204) secures `emergency_freeze_pq`, `unfreeze_pq`, and **`rotate_pq_key`** with zero Ed25519 dependency, binding payloads to `vault_id`, `sha256(new_pq_pubkey)` (for rotation), monotonic `pq_nonce`, and FIPS 204 context `OrbitGuard:PQ:v1`. |

---

## 2. Smart Contract Specifications (Soroban SDK v30.0.0)

### 2.1 `PolicyVault v2` (`contracts/policy-vault`)

- **Atomic `__constructor(admin, token, pq_pubkey)`**: Prevents front-run initialization.
- **Checks-Effects-Interactions (CEI)**: In `execute_payment`, all policy/balance checks and persistent state updates execute before `token.transfer` and `router.settle_received(&self_addr, ...)`.
- **Canonical Post-Quantum Payloads**:
  - Freeze / Unfreeze: `("ORBITGUARD:FREEZE:" | "ORBITGUARD:UNFREEZE:") || vault_strkey || ":" || be_u64(pq_nonce)`
  - Key Rotation (`rotate_pq_key`): `"ORBITGUARD:ROTATE_PQ:" || vault_strkey || ":" || sha256(new_pq_pubkey) || ":" || be_u64(pq_nonce)`
  - Domain Separation Context: `b"OrbitGuard:PQ:v1"` (verified via `env.crypto().ml_dsa_65_verify`).
- **On-Chain Telemetry (`VaultStatus`)**: Exposes `admin`, `token`, `frozen`, `pq_nonce`, `pq_pubkey_sha256`, `total_approved_txs`, `total_spent`, and `vault_balance`.

### 2.2 `MuxedBillingRouter v2` (`contracts/muxed-billing-router`)

- **Authenticated Vault Allowlist**: Admin registers trusted `PolicyVault` contracts via `set_authorized_vault(vault, true)`. `settle_received(caller_vault, payer, destination, amount, service_tag)` checks `AuthorizedVault(caller_vault)` (`BillingError::UnauthorizedCaller = 6`) and enforces `caller_vault.require_auth()`.
- **CAP-84 Attribution & Atomic Sweep**: Verifies `destination.address() == env.current_contract_address()`, extracts `tenant_id = destination.id()?`, updates persistent `TenantLedger`, emits `MuxedBillingSettledEvent`, and sweeps funds atomically to the immutable `treasury`.

### 2.3 `DemoUSD` (`contracts/demo-usd`) & Official Testnet USDC Compatibility

- Standard SEP-41 token accepting Protocol 30 `MuxedAddress` in `transfer`.
- Includes capped Testnet `faucet_mint` (`MAX_FAUCET_MINT = 100,000 dUSD`) so judges and Freighter wallets can test without faucet rate limits.
- Drop-in replaceable with Stellar Testnet USDC (`CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`) or any SEP-41 asset.

---

## 3. Zero-Backend GitHub Pages Frontend (`web/` → `docs/`)

- Bundled with `esbuild` into a self-contained static site (`docs/index.html` + `docs/app.js` + `docs/data/*.json`) served directly by GitHub Pages (`main /docs`) and by the local gateway.
- Queries `https://soroban-testnet.stellar.org` directly from the browser for real-time balances, policies, and CAP-84 ledgers.
- Connects to [Freighter](https://www.freighter.app/) via `@stellar/freighter-api` for judge Testnet mint/deposit signing and admin policy updates, with graceful read-only fallback and exact `stellar` CLI command generation when Freighter or admin keys are absent.
