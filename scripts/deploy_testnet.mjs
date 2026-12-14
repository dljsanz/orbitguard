#!/usr/bin/env node
/**
 * Deploy OrbitGuard v2.0 Protocol 30 ("Bell") Soroban contracts to Stellar Testnet
 * using only Node.js + @stellar/stellar-sdk (zero Rust/CLI requirement for judges).
 *
 * Verifies live on Stellar Testnet:
 *   1. Authorized-vault allowlisting on MuxedBillingRouter (blocks rogue callers with #6 UnauthorizedCaller)
 *   2. CAP-84 W-Address multi-tenant payment routing through PolicyVault
 *   3. CAP-87 NIST FIPS 204 ML-DSA-65 post-quantum key rotation (rotate_pq_key) + freeze + unfreeze
 *
 * Outputs:
 *   - deployments/testnet.json          (public contract IDs, G-addresses, W-addresses, verified tx hashes)
 *   - .runtime/testnet-keys.json        (gitignored ephemeral Testnet secret keys + active ML-DSA-65 keypair)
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

const server = new sdk.rpc.Server(RPC_URL);

function loadWasm(filename) {
  const candidates = [
    path.join(ROOT, "target/wasm32v1-none/release", filename),
    path.join(ROOT, "contracts/prebuilt", filename),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) return fs.readFileSync(p);
  }
  throw new Error(`WASM binary not found for ${filename}`);
}

async function fundAccount(publicKey, retries = 3) {
  for (let attempt = 1; attempt <= retries; attempt++) {
    const res = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(publicKey)}`);
    if (res.ok) return;
    if (attempt === retries) {
      throw new Error(`Friendbot failed for ${publicKey} (${res.status}): ${await res.text()}`);
    }
    await new Promise((r) => setTimeout(r, 1500 * attempt));
  }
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

async function main() {
  console.log("=== OrbitGuard v2.0 Protocol 30 Testnet Deployment ===");
  const manifestPath = path.join(ROOT, "deployments/testnet.json");
  let previousV1 = null;
  if (fs.existsSync(manifestPath)) {
    const existing = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    previousV1 = existing.previousDeploymentV1 || {
      version: "v1.0.0",
      deployedAt: existing.deployedAt,
      contracts: existing.contracts,
    };
  }

  const admin = sdk.Keypair.random();
  const agent = sdk.Keypair.random();
  const treasury = sdk.Keypair.random();
  const attacker = sdk.Keypair.random();
  const initialPqKeys = ml_dsa65.keygen();
  const rotatedPqKeys = ml_dsa65.keygen();

  console.log("Funding 4 ephemeral Testnet accounts via Friendbot...");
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

  // 1. Deploy DemoUSD
  console.log("\n[1/6] Uploading & deploying DemoUSD (SEP-41 + CAP-84 MuxedAddress)...");
  const usdWasm = await uploadWasm(admin, loadWasm("demo_usd.wasm"));
  const demoUsd = await deployContract(admin, usdWasm.wasmHash, [
    new sdk.Address(admin.publicKey()).toScVal(),
    sdk.nativeToScVal("OrbitGuard Demo USD", { type: "string" }),
    sdk.nativeToScVal("dUSD", { type: "string" }),
    sdk.nativeToScVal(7, { type: "u32" }),
  ]);
  console.log("  DemoUSD Contract:", demoUsd.contractId, "tx:", demoUsd.txHash);

  // 2. Deploy MuxedBillingRouter (v2 with authorized-vault allowlist)
  console.log("\n[2/6] Uploading & deploying MuxedBillingRouter v2 (CAP-84 + Vault Auth Allowlist)...");
  const routerWasm = await uploadWasm(admin, loadWasm("muxed_billing_router.wasm"));
  const router = await deployContract(admin, routerWasm.wasmHash, [
    new sdk.Address(admin.publicKey()).toScVal(),
    new sdk.Address(treasury.publicKey()).toScVal(),
    new sdk.Address(demoUsd.contractId).toScVal(),
  ]);
  console.log("  Router Contract :", router.contractId, "tx:", router.txHash);

  // 3. Deploy PolicyVault (v2 with CAP-87 ML-DSA-65 + rotate_pq_key)
  console.log("\n[3/6] Uploading & deploying PolicyVault v2 (CAP-87 ML-DSA-65 + Key Rotation)...");
  const vaultWasm = await uploadWasm(admin, loadWasm("policy_vault.wasm"));
  const vault = await deployContract(admin, vaultWasm.wasmHash, [
    new sdk.Address(admin.publicKey()).toScVal(),
    new sdk.Address(demoUsd.contractId).toScVal(),
    sdk.xdr.ScVal.scvBytes(Buffer.from(initialPqKeys.publicKey)),
  ]);
  console.log("  Vault Contract  :", vault.contractId, "tx:", vault.txHash);

  // 4. Authorize PolicyVault on MuxedBillingRouter
  console.log("\n[4/6] Allowlisting PolicyVault on MuxedBillingRouter...");
  const authVaultTx = await invokeContract(admin, router.contractId, "set_authorized_vault", [
    new sdk.Address(vault.contractId).toScVal(),
    sdk.xdr.ScVal.scvBool(true),
  ]);
  console.log("  Authorize Vault Tx:", authVaultTx.hash);

  // 5. Mint 1,000 dUSD & deposit 500 dUSD into PolicyVault
  console.log("\n[5/6] Minting 1,000 dUSD and depositing 500 dUSD into PolicyVault...");
  const mintTx = await invokeContract(admin, demoUsd.contractId, "faucet_mint", [
    new sdk.Address(admin.publicKey()).toScVal(),
    sdk.nativeToScVal(1000n * 10_000_000n, { type: "i128" }),
  ]);
  const depositTx = await invokeContract(admin, vault.contractId, "deposit", [
    new sdk.Address(admin.publicKey()).toScVal(),
    sdk.nativeToScVal(500n * 10_000_000n, { type: "i128" }),
  ]);
  console.log("  Mint Tx   :", mintTx.hash);
  console.log("  Deposit Tx:", depositTx.hash);

  // 6. Configure default AI Agent spending policy ($5 max/tx, $20 per 17,280 ledgers (~24h), whitelist=[router])
  console.log("\n[6/6] Configuring AI Agent spending policy on-chain...");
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
  console.log("  Policy Tx :", policyTx.hash);

  // Live security & protocol verification
  console.log("\n[Verify 1/4] Proving rogue caller cannot pollute MuxedBillingRouter...");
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
    throw new Error(`Expected BillingError::UnauthorizedCaller (#6), got: ${rogueErr}`);
  }
  console.log("  Rogue caller blocked on-chain -> BillingError::UnauthorizedCaller (#6)");

  console.log("\n[Verify 2/4] Live CAP-84 payment through authenticated PolicyVault -> MuxedBillingRouter...");
  const payTx = await invokeContract(agent, vault.contractId, "execute_payment", [
    new sdk.Address(agent.publicKey()).toScVal(),
    sdk.Address.fromString(wTenant1001).toScVal(),
    sdk.nativeToScVal(15_000_000n, { type: "i128" }),
    sdk.xdr.ScVal.scvSymbol("risk"),
    sdk.xdr.ScVal.scvBool(true),
  ]);
  console.log("  Live CAP-84 Payment Tx:", payTx.hash, "Remaining Window:", Number(payTx.value) / 1e7, "dUSD");

  console.log("\n[Verify 3/4] Live CAP-87 ML-DSA-65 Post-Quantum Key Rotation (nonce 0 -> 1)...");
  const rotatedDigest = crypto.createHash("sha256").update(rotatedPqKeys.publicKey).digest();
  const rotatePayload = Buffer.concat([
    Buffer.from(`ORBITGUARD:ROTATE_PQ:${vault.contractId}:`, "utf8"),
    rotatedDigest,
    Buffer.from(":", "utf8"),
    buildPqNonceBuf(0n),
  ]);
  const rotateSig = ml_dsa65.sign(rotatePayload, initialPqKeys.secretKey, { context: PQ_CONTEXT });
  const rotateTx = await invokeContract(admin, vault.contractId, "rotate_pq_key", [
    sdk.xdr.ScVal.scvBytes(Buffer.from(rotatedPqKeys.publicKey)),
    sdk.nativeToScVal(0n, { type: "u64" }),
    sdk.xdr.ScVal.scvBytes(Buffer.from(rotateSig)),
  ]);
  console.log("  Live CAP-87 PQ Key Rotation Tx:", rotateTx.hash, "Next PQ Nonce:", String(rotateTx.value));

  console.log("\n[Verify 4/4] Live CAP-87 Freeze & Unfreeze using newly rotated ML-DSA-65 key (nonce 1 -> 3)...");
  const freezePayload = Buffer.concat([
    Buffer.from(`ORBITGUARD:FREEZE:${vault.contractId}:`, "utf8"),
    buildPqNonceBuf(1n),
  ]);
  const freezeSig = ml_dsa65.sign(freezePayload, rotatedPqKeys.secretKey, { context: PQ_CONTEXT });
  const freezeTx = await invokeContract(admin, vault.contractId, "emergency_freeze_pq", [
    sdk.nativeToScVal(1n, { type: "u64" }),
    sdk.xdr.ScVal.scvBytes(Buffer.from(freezeSig)),
  ]);
  console.log("  Live CAP-87 PQ Freeze Tx  :", freezeTx.hash, "Next PQ Nonce:", String(freezeTx.value));

  const unfreezePayload = Buffer.concat([
    Buffer.from(`ORBITGUARD:UNFREEZE:${vault.contractId}:`, "utf8"),
    buildPqNonceBuf(2n),
  ]);
  const unfreezeSig = ml_dsa65.sign(unfreezePayload, rotatedPqKeys.secretKey, { context: PQ_CONTEXT });
  const unfreezeTx = await invokeContract(admin, vault.contractId, "unfreeze_pq", [
    sdk.nativeToScVal(2n, { type: "u64" }),
    sdk.xdr.ScVal.scvBytes(Buffer.from(unfreezeSig)),
  ]);
  console.log("  Live CAP-87 PQ Unfreeze Tx:", unfreezeTx.hash, "Next PQ Nonce:", String(unfreezeTx.value));

  const publicManifest = {
    version: "v2.0.0",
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
      publicKeySha256: rotatedDigest.toString("hex"),
    },
    smokeTransactions: {
      authorizeVault: authVaultTx.hash,
      mint: mintTx.hash,
      deposit: depositTx.hash,
      setPolicy: policyTx.hash,
      cap84Payment: payTx.hash,
      cap87KeyRotate: rotateTx.hash,
      cap87Freeze: freezeTx.hash,
      cap87Unfreeze: unfreezeTx.hash,
      rogueRouterBlocked: "BillingError::UnauthorizedCaller (#6)",
    },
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
  };
  fs.writeFileSync(
    path.join(ROOT, ".runtime/testnet-keys.json"),
    JSON.stringify(runtimeKeys, null, 2) + "\n",
    { mode: 0o600 }
  );

  console.log("\n=== V2.0 DEPLOYMENT COMPLETE ===");
  console.log("Public manifest -> deployments/testnet.json");
  console.log("Runtime keys    -> .runtime/testnet-keys.json (gitignored)");
}

main().catch((err) => {
  console.error("DEPLOY FAILED:", err);
  process.exit(1);
});
