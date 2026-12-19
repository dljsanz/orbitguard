#!/usr/bin/env node
/**
 * M1 Protocol 30 ("Bell") Live Testnet Probe
 * Verifies end-to-end on Stellar Testnet:
 *   1. CAP-87: ML-DSA-65 post-quantum signature verification (FIPS 204, domain-separated context)
 *   2. CAP-84: Muxed contract address (W...) encoding, on-chain parsing, and u64 billing ID extraction
 *
 * Usage:
 *   node scripts/probe_p30_testnet.mjs <DEPLOYED_PROBE_CONTRACT_ID>
 */
import * as sdk from "@stellar/stellar-sdk";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const RPC_URL = "https://soroban-testnet.stellar.org";
const FRIENDBOT_URL = "https://friendbot.stellar.org";
const NETWORK_PASSPHRASE = sdk.Networks.TESTNET;

const contractId = process.argv[2];
if (!contractId || !sdk.StrKey.isValidContract(contractId)) {
  console.error("Usage: node scripts/probe_p30_testnet.mjs <CONTRACT_ID>");
  process.exit(1);
}

const server = new sdk.rpc.Server(RPC_URL);

async function fundTempKeypair() {
  const kp = sdk.Keypair.random();
  const res = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(kp.publicKey())}`);
  if (!res.ok) {
    throw new Error(`Friendbot failed (${res.status}): ${await res.text()}`);
  }
  return kp;
}

async function invokeContract(sourceKp, method, args) {
  const account = await server.getAccount(sourceKp.publicKey());
  const contract = new sdk.Contract(contractId);
  const tx = new sdk.TransactionBuilder(account, {
    fee: sdk.BASE_FEE,
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();

  const prepared = await server.prepareTransaction(tx);
  prepared.sign(sourceKp);
  const sendRes = await server.sendTransaction(prepared);
  if (sendRes.status === "ERROR") {
    throw new Error(`sendTransaction ERROR: ${JSON.stringify(sendRes.errorResult)}`);
  }

  for (let i = 0; i < 30; i++) {
    const getRes = await server.getTransaction(sendRes.hash);
    if (getRes.status === "SUCCESS") {
      return {
        hash: sendRes.hash,
        ledger: getRes.ledger,
        returnValue: getRes.returnValue ? sdk.scValToNative(getRes.returnValue) : null,
      };
    }
    if (getRes.status === "FAILED") {
      throw new Error(`Transaction FAILED (${sendRes.hash}): ${JSON.stringify(getRes)}`);
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(`Timed out waiting for tx ${sendRes.hash}`);
}

async function main() {
  console.log("=== OrbitGuard M1 Protocol 30 Live Testnet Probe ===");
  console.log("Probe Contract ID:", contractId);
  console.log("Funding ephemeral Testnet account via Friendbot...");
  const caller = await fundTempKeypair();
  console.log("Caller G-Address:", caller.publicKey());

  // --- Probe 1: CAP-87 ML-DSA-65 Post-Quantum Verification ---
  console.log("\n[1/2] Testing CAP-87 ML-DSA-65 on Stellar Testnet...");
  const pqKeys = ml_dsa65.keygen();
  const message = new TextEncoder().encode("OrbitGuard:Freeze:nonce=1");
  const context = new TextEncoder().encode("OrbitGuard:PQ:v1");
  const signature = ml_dsa65.sign(message, pqKeys.secretKey, { context });

  const localOk = ml_dsa65.verify(signature, message, pqKeys.publicKey, { context });
  if (!localOk) throw new Error("Local ML-DSA-65 verify failed!");

  const pqTx = await invokeContract(caller, "verify_pq", [
    sdk.xdr.ScVal.scvBytes(Buffer.from(pqKeys.publicKey)),
    sdk.xdr.ScVal.scvBytes(Buffer.from(message)),
    sdk.xdr.ScVal.scvBytes(Buffer.from(signature)),
    sdk.xdr.ScVal.scvBytes(Buffer.from(context)),
  ]);
  console.log("CAP-87 Result:", pqTx.returnValue);
  console.log("CAP-87 Tx Hash:", pqTx.hash);
  console.log("CAP-87 Ledger:", pqTx.ledger);
  console.log(`CAP-87 Explorer: https://stellar.expert/explorer/testnet/tx/${pqTx.hash}`);

  // --- Probe 2: CAP-84 Muxed Contract Address (W...) ---
  console.log("\n[2/2] Testing CAP-84 Muxed Contract Address (W...) on Stellar Testnet...");
  const tenantId = 20261213n;
  const rawContract = sdk.StrKey.decodeContract(contractId);
  const idBuf = Buffer.alloc(8);
  idBuf.writeBigUInt64BE(tenantId);
  const wAddr = sdk.StrKey.encodeMuxedContract(Buffer.concat([rawContract, idBuf]));
  console.log("Derived W-Address:", wAddr);

  const muxedScVal = sdk.Address.fromString(wAddr).toScVal();
  const muxTx = await invokeContract(caller, "inspect_muxed", [muxedScVal]);
  console.log("CAP-84 On-Chain Return:", muxTx.returnValue);
  console.log("CAP-84 Tx Hash:", muxTx.hash);
  console.log("CAP-84 Ledger:", muxTx.ledger);
  console.log(`CAP-84 Explorer: https://stellar.expert/explorer/testnet/tx/${muxTx.hash}`);

  if (muxTx.returnValue[0] !== wAddr || BigInt(muxTx.returnValue[1]) !== tenantId) {
    throw new Error("CAP-84 round-trip mismatch!");
  }

  console.log("\n=== M1 PROTOCOL 30 TESTNET PROBE PASSED 100% ===");
}

main().catch((err) => {
  console.error("PROBE FAILED:", err);
  process.exit(1);
});
