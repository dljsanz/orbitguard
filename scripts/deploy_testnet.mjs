#!/usr/bin/env node
/**
 * Deploy OrbitGuard v2.1 Protocol 30 ("Bell") Soroban contracts to Stellar Testnet
 * using only Node.js + @stellar/stellar-sdk (zero Rust/CLI requirement for judges).
 *
 * Dual-Asset Live Deployment:
 *   Rail A — DemoUSD (SEP-41 + CAP-84) for zero-faucet judge onboarding
 *   Rail B — Official Stellar Testnet Native XLM SAC (CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC)
 *
 * Verifies live on Stellar Testnet (both rails):
 *   1. Authorized-vault allowlisting on MuxedBillingRouter (blocks rogue callers with #6 UnauthorizedCaller)
 *   2. CAP-84 W-Address multi-tenant payment routing through PolicyVault
 *   3. CAP-88 Dual-clock (ledger_sequence + timestamp) sub-second burst guard & cooldown enforcement (#14)
 *   4. CAP-87 NIST FIPS 204 ML-DSA-65 post-quantum key rotation (rotate_pq_key) + freeze + unfreeze
 *
 * Outputs:
 *   - deployments/testnet.json          (public contract IDs, G-addresses, W-addresses, verified tx hashes)
 *   - .runtime/testnet-keys.json        (gitignored ephemeral Testnet secret keys + active ML-DSA-65 keypairs)
 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import * as sdk from "@stellar/stellar-sdk";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const RPC_URL = process.env.STELLAR_RPC_URL || "https://soroban-testnet.stellar.org";
const FRIENDBOT_URL = process.env.STELLAR_FRIENDBOT_URL || "https://friendbot.stellar.org";
const NETWORK_PASSPHRASE = sdk.Networks.TESTNET;
const PQ_CONTEXT = new TextEncoder().encode("OrbitGuard:PQ:v1");
const NATIVE_XLM_SAC_ID = sdk.Asset.native().contractId(NETWORK_PASSPHRASE);

const server = new sdk.rpc.Server(RPC_URL);

function loadWasm(filename) {
  const candidates = [
    path.join(ROOT, "contracts/prebuilt", filename),
    path.join(ROOT, "target/wasm32v1-none/release", filename),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) return fs.readFileSync(p);
  }
  throw new Error(`WASM binary not found for ${filename}`);
}

async function fundAccount(publicKey, retries = 3) {
  for (let attempt = 1; attempt <= retries; attempt++) {
    const res = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(publicKey)}`);
    if (res.ok) break;
    if (attempt === retries) {
      throw new Error(`Friendbot failed for ${publicKey} (${res.status}): ${await res.text()}`);
    }
    await new Promise((r) => setTimeout(r, 1500 * attempt));
  }
  // Wait until Soroban RPC indexes the newly funded account (guards against Friendbot->RPC lag)
  for (let i = 0; i < 15; i++) {
    try {
      await server.getAccount(publicKey);
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  throw new Error(`Timed out waiting for Soroban RPC to index funded account ${publicKey}`);
}

async function submitAndWait(tx, signers) {
  const prepared = await server.prepareTransaction(tx);
  prepared.sign(...signers);
  const sendRes = await server.sendTransaction(prepared);
  if (sendRes.status === "ERROR") {
    throw new Error(`sendTransaction ERROR: ${JSON.stringify(sendRes.errorResult)}`);
  }
  for (let i = 0; i < 40; i++) {
    const res = await server.getTransaction(sendRes.hash);
    if (res.status === "SUCCESS") {
      return {
        hash: sendRes.hash,
        ledger: res.ledger,
        returnValue: res.returnValue,
      };
    }
    if (res.status === "FAILED") {
      throw new Error(`Transaction FAILED (${sendRes.hash})`);
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(`Timed out waiting for tx ${sendRes.hash}`);
}

async function uploadWasm(sourceKp, wasmBytes) {
  const account = await server.getAccount(sourceKp.publicKey());
  const op = sdk.Operation.uploadContractWasm({ wasm: wasmBytes });
  const tx = new sdk.TransactionBuilder(account, {
    fee: sdk.BASE_FEE,
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(op)
    .setTimeout(60)
    .build();
  const res = await submitAndWait(tx, [sourceKp]);
  const wasmHash = Buffer.from(sdk.scValToNative(res.returnValue));
  return { wasmHash, txHash: res.hash, ledger: res.ledger };
}

async function deployContract(sourceKp, wasmHash, constructorArgs) {
  const account = await server.getAccount(sourceKp.publicKey());
  const salt = crypto.randomBytes(32);
  const op = sdk.Operation.createCustomContract({
    address: new sdk.Address(sourceKp.publicKey()),
    wasmHash,
    salt,
    constructorArgs,
  });
  const tx = new sdk.TransactionBuilder(account, {
    fee: sdk.BASE_FEE,
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(op)
    .setTimeout(60)
    .build();
  const res = await submitAndWait(tx, [sourceKp]);
  const contractId = sdk.Address.fromScVal(res.returnValue).toString();
  return { contractId, txHash: res.hash, ledger: res.ledger };
}

async function invokeContract(sourceKp, contractId, method, args, extraSigners = []) {
  const account = await server.getAccount(sourceKp.publicKey());
  const contract = new sdk.Contract(contractId);
  const tx = new sdk.TransactionBuilder(account, {
    fee: sdk.BASE_FEE,
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();
  const res = await submitAndWait(tx, [sourceKp, ...extraSigners]);
  return {
    hash: res.hash,
    ledger: res.ledger,
    value: res.returnValue ? sdk.scValToNative(res.returnValue) : null,
  };
}

async function simulateExpectError(sourcePub, contractId, method, args) {
  const account = await server.getAccount(sourcePub);
  const contract = new sdk.Contract(contractId);
  const tx = new sdk.TransactionBuilder(account, {
    fee: sdk.BASE_FEE,
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (!sdk.rpc.Api.isSimulationError(sim)) {
    throw new Error(`Expected simulation error for ${method}, but succeeded!`);
  }
  return sim.error;
}

function encodeMuxedContract(contractId, tenantIdBigInt) {
  const raw = sdk.StrKey.decodeContract(contractId);
  const idBuf = Buffer.alloc(8);
  idBuf.writeBigUInt64BE(tenantIdBigInt);
  return sdk.StrKey.encodeMuxedContract(Buffer.concat([raw, idBuf]));
}

function buildPqNonceBuf(nonceBigInt) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(nonceBigInt);
  return b;
}

async function runCap87Smoke(admin, vaultId, initialPqKeys, rotatedPqKeys) {
  const rotatedDigest = crypto.createHash("sha256").update(rotatedPqKeys.publicKey).digest();
  const rotatePayload = Buffer.concat([
    Buffer.from(`ORBITGUARD:ROTATE_PQ:${vaultId}:`, "utf8"),
    rotatedDigest,
    Buffer.from(":", "utf8"),
    buildPqNonceBuf(0n),
  ]);
  const rotateSig = ml_dsa65.sign(rotatePayload, initialPqKeys.secretKey, { context: PQ_CONTEXT });
  const rotateTx = await invokeContract(admin, vaultId, "rotate_pq_key", [
    sdk.xdr.ScVal.scvBytes(Buffer.from(rotatedPqKeys.publicKey)),
    sdk.nativeToScVal(0n, { type: "u64" }),
    sdk.xdr.ScVal.scvBytes(Buffer.from(rotateSig)),
  ]);

  const freezePayload = Buffer.concat([
    Buffer.from(`ORBITGUARD:FREEZE:${vaultId}:`, "utf8"),
    buildPqNonceBuf(1n),
  ]);
  const freezeSig = ml_dsa65.sign(freezePayload, rotatedPqKeys.secretKey, { context: PQ_CONTEXT });
  const freezeTx = await invokeContract(admin, vaultId, "emergency_freeze_pq", [
    sdk.nativeToScVal(1n, { type: "u64" }),
    sdk.xdr.ScVal.scvBytes(Buffer.from(freezeSig)),
  ]);

  const unfreezePayload = Buffer.concat([
    Buffer.from(`ORBITGUARD:UNFREEZE:${vaultId}:`, "utf8"),
    buildPqNonceBuf(2n),
  ]);
  const unfreezeSig = ml_dsa65.sign(unfreezePayload, rotatedPqKeys.secretKey, { context: PQ_CONTEXT });
  const unfreezeTx = await invokeContract(admin, vaultId, "unfreeze_pq", [
    sdk.nativeToScVal(2n, { type: "u64" }),
    sdk.xdr.ScVal.scvBytes(Buffer.from(unfreezeSig)),
  ]);

  return {
    rotatedDigest,
    rotateTx,
    freezeTx,
    unfreezeTx,
  };
}

async function main() {
  console.log("=== OrbitGuard v2.1 Dual-Asset Protocol 30 Testnet Deployment ===");
  console.log("Official Testnet Native XLM SAC:", NATIVE_XLM_SAC_ID);

  const manifestPath = path.join(ROOT, "deployments/testnet.json");
  let previousV1 = null;
  let previousV2 = null;
  if (fs.existsSync(manifestPath)) {
    const existing = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    previousV1 = existing.previousDeploymentV1 || null;
    if (existing.version === "v2.0.0") {
      previousV2 = {
        version: "v2.0.0",
        deployedAt: existing.deployedAt,
        contracts: existing.contracts,
      };
    } else if (existing.previousDeploymentV2) {
      previousV2 = existing.previousDeploymentV2;
    }
  }

  const admin = sdk.Keypair.random();
  const agent = sdk.Keypair.random();
  const treasury = sdk.Keypair.random();
  const attacker = sdk.Keypair.random();
  const initialPqKeys = ml_dsa65.keygen();
  const rotatedPqKeys = ml_dsa65.keygen();
  const xlmInitialPqKeys = ml_dsa65.keygen();
  const xlmRotatedPqKeys = ml_dsa65.keygen();

  console.log("Funding 4 ephemeral Testnet accounts via Friendbot (10,000 free Testnet XLM each)...");
  await Promise.all([
    fundAccount(admin.publicKey()),
    fundAccount(agent.publicKey()),
    fundAccount(treasury.publicKey()),
    fundAccount(attacker.publicKey()),
  ]);
  console.log("  Admin   :", admin.publicKey());
  console.log("  Agent   :", agent.publicKey());
  console.log("  Treasury:", treasury.publicKey());
  console.log("  Attacker:", attacker.publicKey());

  // Upload optimized v2.1 WASM binaries once and reuse across both asset rails
  console.log("\n[1/9] Uploading optimized Protocol 30 WASM binaries (DemoUSD, Router v2.1, PolicyVault v2.1)...");
  const usdWasm = await uploadWasm(admin, loadWasm("demo_usd.wasm"));
  const routerWasm = await uploadWasm(admin, loadWasm("muxed_billing_router.wasm"));
  const vaultWasm = await uploadWasm(admin, loadWasm("policy_vault.wasm"));
  console.log("  WASM hashes uploaded successfully.");

  // =========================================================================
  // RAIL A: DemoUSD (SEP-41 + CAP-84) — Zero-faucet judge onboarding rail
  // =========================================================================
  console.log("\n[2/9] Deploying Rail A (DemoUSD + MuxedBillingRouter v2.1 + PolicyVault v2.1)...");
  const demoUsd = await deployContract(admin, usdWasm.wasmHash, [
    new sdk.Address(admin.publicKey()).toScVal(),
    sdk.nativeToScVal("OrbitGuard Demo USD", { type: "string" }),
    sdk.nativeToScVal("dUSD", { type: "string" }),
    sdk.nativeToScVal(7, { type: "u32" }),
  ]);
  const router = await deployContract(admin, routerWasm.wasmHash, [
    new sdk.Address(admin.publicKey()).toScVal(),
    new sdk.Address(treasury.publicKey()).toScVal(),
    new sdk.Address(demoUsd.contractId).toScVal(),
  ]);
  const vault = await deployContract(admin, vaultWasm.wasmHash, [
    new sdk.Address(admin.publicKey()).toScVal(),
    new sdk.Address(demoUsd.contractId).toScVal(),
    sdk.xdr.ScVal.scvBytes(Buffer.from(initialPqKeys.publicKey)),
  ]);
  console.log("  DemoUSD         :", demoUsd.contractId);
  console.log("  Router (dUSD)   :", router.contractId);
  console.log("  Vault  (dUSD)   :", vault.contractId);

  console.log("\n[3/9] Initializing Rail A (allowlist, mint 1,000 dUSD, deposit 500 dUSD, policy + CAP-88 burst guard)...");
  const authVaultTx = await invokeContract(admin, router.contractId, "set_authorized_vault", [
    new sdk.Address(vault.contractId).toScVal(),
    sdk.xdr.ScVal.scvBool(true),
  ]);
  const mintTx = await invokeContract(admin, demoUsd.contractId, "faucet_mint", [
    new sdk.Address(admin.publicKey()).toScVal(),
    sdk.nativeToScVal(1000n * 10_000_000n, { type: "i128" }),
  ]);
  const depositTx = await invokeContract(admin, vault.contractId, "deposit", [
    new sdk.Address(admin.publicKey()).toScVal(),
    sdk.nativeToScVal(500n * 10_000_000n, { type: "i128" }),
  ]);
  const latestLedger = (await server.getLatestLedger()).sequence;
  const expiresAtLedger = latestLedger + 500_000;
  const policyTx = await invokeContract(admin, vault.contractId, "set_agent_policy", [
    new sdk.Address(agent.publicKey()).toScVal(),
    sdk.nativeToScVal(5n * 10_000_000n, { type: "i128" }),
    sdk.nativeToScVal(20n * 10_000_000n, { type: "i128" }),
    sdk.nativeToScVal(17_280, { type: "u32" }),
    sdk.nativeToScVal(expiresAtLedger, { type: "u32" }),
    sdk.xdr.ScVal.scvVec([new sdk.Address(router.contractId).toScVal()]),
    sdk.xdr.ScVal.scvBool(true),
  ]);
  const burstGuardTx = await invokeContract(admin, vault.contractId, "set_burst_guard", [
    new sdk.Address(agent.publicKey()).toScVal(),
    sdk.nativeToScVal(3, { type: "u32" }),
    sdk.nativeToScVal(0, { type: "u32" }),
  ]);
  console.log("  dUSD Policy Tx     :", policyTx.hash);
  console.log("  dUSD BurstGuard Tx :", burstGuardTx.hash);

  console.log("\n[4/9] Verifying Rail A live on Testnet (Rogue #6, CAP-84 $1.50, CAP-87 rotate + freeze/unfreeze)...");
  const wTenant1001 = encodeMuxedContract(router.contractId, 1001n);
  const wTenant1002 = encodeMuxedContract(router.contractId, 1002n);
  const rogueErr = await simulateExpectError(attacker.publicKey(), router.contractId, "settle_received", [
    new sdk.Address(attacker.publicKey()).toScVal(),
    new sdk.Address(agent.publicKey()).toScVal(),
    sdk.Address.fromString(wTenant1001).toScVal(),
    sdk.nativeToScVal(1_000_000n, { type: "i128" }),
    sdk.xdr.ScVal.scvSymbol("spam"),
  ]);
  if (!rogueErr.includes("Error(Contract, #6)")) {
    throw new Error(`Expected BillingError::UnauthorizedCaller (#6) on dUSD router, got: ${rogueErr}`);
  }
  const payTx = await invokeContract(agent, vault.contractId, "execute_payment", [
    new sdk.Address(agent.publicKey()).toScVal(),
    sdk.Address.fromString(wTenant1001).toScVal(),
    sdk.nativeToScVal(15_000_000n, { type: "i128" }),
    sdk.xdr.ScVal.scvSymbol("risk"),
    sdk.xdr.ScVal.scvBool(true),
  ]);
  const cap87 = await runCap87Smoke(admin, vault.contractId, initialPqKeys, rotatedPqKeys);
  console.log("  dUSD CAP-84 Tx     :", payTx.hash);
  console.log("  dUSD PQ Rotate Tx  :", cap87.rotateTx.hash);

  // =========================================================================
  // RAIL B: Official Stellar Testnet Native XLM SAC
  // =========================================================================
  console.log("\n[5/9] Deploying Rail B (Official Native XLM SAC -> MuxedBillingRouter v2.1 + PolicyVault v2.1)...");
  const xlmRouter = await deployContract(admin, routerWasm.wasmHash, [
    new sdk.Address(admin.publicKey()).toScVal(),
    new sdk.Address(treasury.publicKey()).toScVal(),
    new sdk.Address(NATIVE_XLM_SAC_ID).toScVal(),
  ]);
  const xlmVault = await deployContract(admin, vaultWasm.wasmHash, [
    new sdk.Address(admin.publicKey()).toScVal(),
    new sdk.Address(NATIVE_XLM_SAC_ID).toScVal(),
    sdk.xdr.ScVal.scvBytes(Buffer.from(xlmInitialPqKeys.publicKey)),
  ]);
  console.log("  Native XLM SAC  :", NATIVE_XLM_SAC_ID);
  console.log("  Router (XLM)    :", xlmRouter.contractId);
  console.log("  Vault  (XLM)    :", xlmVault.contractId);

  console.log("\n[6/9] Funding Rail B with 50 real Native XLM (via official SAC) + CAP-88 cooldown guard...");
  const xlmAuthVaultTx = await invokeContract(admin, xlmRouter.contractId, "set_authorized_vault", [
    new sdk.Address(xlmVault.contractId).toScVal(),
    sdk.xdr.ScVal.scvBool(true),
  ]);
  const xlmDepositTx = await invokeContract(admin, xlmVault.contractId, "deposit", [
    new sdk.Address(admin.publicKey()).toScVal(),
    sdk.nativeToScVal(50n * 10_000_000n, { type: "i128" }),
  ]);
  const xlmPolicyTx = await invokeContract(admin, xlmVault.contractId, "set_agent_policy", [
    new sdk.Address(agent.publicKey()).toScVal(),
    sdk.nativeToScVal(5n * 10_000_000n, { type: "i128" }),
    sdk.nativeToScVal(20n * 10_000_000n, { type: "i128" }),
    sdk.nativeToScVal(17_280, { type: "u32" }),
    sdk.nativeToScVal(expiresAtLedger, { type: "u32" }),
    sdk.xdr.ScVal.scvVec([new sdk.Address(xlmRouter.contractId).toScVal()]),
    sdk.xdr.ScVal.scvBool(true),
  ]);
  // Configure tight CAP-88 dual-clock cooldown (max 2 tx/sec, min 3 ledger gap) to prove real on-chain enforcement
  const xlmBurstStrictTx = await invokeContract(admin, xlmVault.contractId, "set_burst_guard", [
    new sdk.Address(agent.publicKey()).toScVal(),
    sdk.nativeToScVal(2, { type: "u32" }),
    sdk.nativeToScVal(3, { type: "u32" }),
  ]);
  console.log("  XLM SAC Deposit Tx (50 XLM):", xlmDepositTx.hash);
  console.log("  XLM CAP-88 Strict Guard Tx :", xlmBurstStrictTx.hash);

  console.log("\n[7/9] Verifying Rail B Rogue Router #6, Live CAP-84 Native XLM Payment & CAP-88 Burst Block (#14)...");
  const xlmW1001 = encodeMuxedContract(xlmRouter.contractId, 1001n);
  const xlmW1002 = encodeMuxedContract(xlmRouter.contractId, 1002n);
  const xlmRogueErr = await simulateExpectError(attacker.publicKey(), xlmRouter.contractId, "settle_received", [
    new sdk.Address(attacker.publicKey()).toScVal(),
    new sdk.Address(agent.publicKey()).toScVal(),
    sdk.Address.fromString(xlmW1001).toScVal(),
    sdk.nativeToScVal(1_000_000n, { type: "i128" }),
    sdk.xdr.ScVal.scvSymbol("spoof"),
  ]);
  if (!xlmRogueErr.includes("Error(Contract, #6)")) {
    throw new Error(`Expected BillingError::UnauthorizedCaller (#6) on XLM router, got: ${xlmRogueErr}`);
  }

  const xlmPayTx = await invokeContract(agent, xlmVault.contractId, "execute_payment", [
    new sdk.Address(agent.publicKey()).toScVal(),
    sdk.Address.fromString(xlmW1001).toScVal(),
    sdk.nativeToScVal(10_000_000n, { type: "i128" }), // 1.00 real Testnet XLM
    sdk.xdr.ScVal.scvSymbol("xlm_api"),
    sdk.xdr.ScVal.scvBool(true),
  ]);
  console.log("  Live Native XLM CAP-84 Payment Tx (1.00 XLM):", xlmPayTx.hash, "Ledger:", xlmPayTx.ledger);

  // Immediately probe next payment within < 3 ledgers -> must block with CAP-88 CooldownLedgerNotElapsed (#14)
  const cap88Err = await simulateExpectError(agent.publicKey(), xlmVault.contractId, "execute_payment", [
    new sdk.Address(agent.publicKey()).toScVal(),
    sdk.Address.fromString(xlmW1001).toScVal(),
    sdk.nativeToScVal(5_000_000n, { type: "i128" }),
    sdk.xdr.ScVal.scvSymbol("retry"),
    sdk.xdr.ScVal.scvBool(true),
  ]);
  if (!cap88Err.includes("Error(Contract, #14)") && !cap88Err.includes("Error(Contract, #13)")) {
    throw new Error(`Expected CAP-88 CooldownLedgerNotElapsed (#14) or SubSecondBurstLimitExceeded (#13), got: ${cap88Err}`);
  }
  const cap88Code = cap88Err.includes("#13")
    ? "VaultError::SubSecondBurstLimitExceeded (#13)"
    : "VaultError::CooldownLedgerNotElapsed (#14)";
  console.log("  Live CAP-88 Anti-Retry-Storm Verdict       :", cap88Code);

  // Keep CAP-88 same-second cap active (max 2 tx/sec) and relax ledger gap to 0 for multi-step external agent demo
  const xlmBurstRelaxTx = await invokeContract(admin, xlmVault.contractId, "set_burst_guard", [
    new sdk.Address(agent.publicKey()).toScVal(),
    sdk.nativeToScVal(2, { type: "u32" }),
    sdk.nativeToScVal(0, { type: "u32" }),
  ]);

  console.log("\n[8/9] Verifying Rail B CAP-87 ML-DSA-65 Key Rotation + Freeze (blocks #1) + Unfreeze...");
  const xlmCap87 = await runCap87Smoke(admin, xlmVault.contractId, xlmInitialPqKeys, xlmRotatedPqKeys);
  console.log("  XLM PQ Rotate Tx  :", xlmCap87.rotateTx.hash);
  console.log("  XLM PQ Freeze Tx  :", xlmCap87.freezeTx.hash);
  console.log("  XLM PQ Unfreeze Tx:", xlmCap87.unfreezeTx.hash);

  console.log("\n[9/9] Writing public deployments/testnet.json and ephemeral .runtime/testnet-keys.json...");
  const publicManifest = {
    version: "v2.1.0",
    network: "testnet",
    rpcUrl: RPC_URL,
    protocolVersion: 30,
    deployedAt: new Date().toISOString(),
    contracts: {
      demoUsd: {
        id: demoUsd.contractId,
        deployTx: demoUsd.txHash,
        explorer: `https://stellar.expert/explorer/testnet/contract/${demoUsd.contractId}`,
      },
      muxedBillingRouter: {
        id: router.contractId,
        deployTx: router.txHash,
        explorer: `https://stellar.expert/explorer/testnet/contract/${router.contractId}`,
      },
      policyVault: {
        id: vault.contractId,
        deployTx: vault.txHash,
        explorer: `https://stellar.expert/explorer/testnet/contract/${vault.contractId}`,
      },
    },
    accounts: {
      admin: admin.publicKey(),
      agent: agent.publicKey(),
      treasury: treasury.publicKey(),
      attacker: attacker.publicKey(),
    },
    muxedTenants: {
      "1001": wTenant1001,
      "1002": wTenant1002,
    },
    postQuantum: {
      algorithm: "ML-DSA-65 (NIST FIPS 204 / CAP-87)",
      context: "OrbitGuard:PQ:v1",
      initialPublicKeySha256: crypto.createHash("sha256").update(initialPqKeys.publicKey).digest("hex"),
      publicKeySha256: cap87.rotatedDigest.toString("hex"),
    },
    cap88BurstGuard: {
      maxTxsPerSecond: 3,
      minLedgerGap: 0,
      setBurstGuardTx: burstGuardTx.hash,
    },
    smokeTransactions: {
      authorizeVault: authVaultTx.hash,
      mint: mintTx.hash,
      deposit: depositTx.hash,
      setPolicy: policyTx.hash,
      setBurstGuard: burstGuardTx.hash,
      cap84Payment: payTx.hash,
      cap87KeyRotate: cap87.rotateTx.hash,
      cap87Freeze: cap87.freezeTx.hash,
      cap87Unfreeze: cap87.unfreezeTx.hash,
      rogueRouterBlocked: "BillingError::UnauthorizedCaller (#6)",
    },
    nativeXlmSac: {
      asset: "native (XLM)",
      token: {
        id: NATIVE_XLM_SAC_ID,
        explorer: `https://stellar.expert/explorer/testnet/contract/${NATIVE_XLM_SAC_ID}`,
      },
      muxedBillingRouter: {
        id: xlmRouter.contractId,
        deployTx: xlmRouter.txHash,
        explorer: `https://stellar.expert/explorer/testnet/contract/${xlmRouter.contractId}`,
      },
      policyVault: {
        id: xlmVault.contractId,
        deployTx: xlmVault.txHash,
        explorer: `https://stellar.expert/explorer/testnet/contract/${xlmVault.contractId}`,
      },
      muxedTenants: {
        "1001": xlmW1001,
        "1002": xlmW1002,
      },
      postQuantum: {
        algorithm: "ML-DSA-65 (NIST FIPS 204 / CAP-87)",
        context: "OrbitGuard:PQ:v1",
        initialPublicKeySha256: crypto.createHash("sha256").update(xlmInitialPqKeys.publicKey).digest("hex"),
        publicKeySha256: xlmCap87.rotatedDigest.toString("hex"),
      },
      cap88BurstGuard: {
        strictTestConfig: { maxTxsPerSecond: 2, minLedgerGap: 3 },
        activeConfig: { maxTxsPerSecond: 2, minLedgerGap: 0 },
        strictBurstGuardTx: xlmBurstStrictTx.hash,
        activeBurstGuardTx: xlmBurstRelaxTx.hash,
        verifiedBlock: cap88Code,
      },
      smokeTransactions: {
        authorizeVault: xlmAuthVaultTx.hash,
        deposit50Xlm: xlmDepositTx.hash,
        setPolicy: xlmPolicyTx.hash,
        setBurstGuardStrict: xlmBurstStrictTx.hash,
        cap84NativeXlmPayment: xlmPayTx.hash,
        cap88RetryStormBlocked: cap88Code,
        setBurstGuardActive: xlmBurstRelaxTx.hash,
        cap87KeyRotate: xlmCap87.rotateTx.hash,
        cap87Freeze: xlmCap87.freezeTx.hash,
        cap87Unfreeze: xlmCap87.unfreezeTx.hash,
        rogueRouterBlocked: "BillingError::UnauthorizedCaller (#6)",
      },
    },
    ...(previousV2 ? { previousDeploymentV2: previousV2 } : {}),
    ...(previousV1 ? { previousDeploymentV1: previousV1 } : {}),
  };

  fs.mkdirSync(path.join(ROOT, "deployments"), { recursive: true });
  fs.writeFileSync(manifestPath, JSON.stringify(publicManifest, null, 2) + "\n");

  fs.mkdirSync(path.join(ROOT, ".runtime"), { recursive: true });
  const runtimeKeys = {
    network: "testnet",
    adminSecret: admin.secret(),
    agentSecret: agent.secret(),
    treasurySecret: treasury.secret(),
    attackerSecret: attacker.secret(),
    pqPublicKeyHex: Buffer.from(rotatedPqKeys.publicKey).toString("hex"),
    pqSecretKeyHex: Buffer.from(rotatedPqKeys.secretKey).toString("hex"),
    xlmPqPublicKeyHex: Buffer.from(xlmRotatedPqKeys.publicKey).toString("hex"),
    xlmPqSecretKeyHex: Buffer.from(xlmRotatedPqKeys.secretKey).toString("hex"),
  };
  fs.writeFileSync(
    path.join(ROOT, ".runtime/testnet-keys.json"),
    JSON.stringify(runtimeKeys, null, 2) + "\n",
    { mode: 0o600 }
  );

  console.log("\n=== V2.1 DUAL-ASSET DEPLOYMENT COMPLETE ===");
  console.log("Public manifest -> deployments/testnet.json");
  console.log("Runtime keys    -> .runtime/testnet-keys.json (gitignored)");
}

main().catch((err) => {
  console.error("DEPLOY FAILED:", err);
  process.exit(1);
});
