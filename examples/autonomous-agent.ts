#!/usr/bin/env node
/**
 * Independent External Autonomous AI Agent Client (Non-Custodial x402-Stellar Demo)
 *
 * Runs as a completely separate OS process holding ONLY the agent's Ed25519 keypair.
 * Communicates over real HTTP with the OrbitGuard Gateway running in strict zero-agent-key mode
 * (`ORBITGUARD_DISABLE_SANDBOX=1`):
 *   1. Requests paid API -> receives HTTP 402 + PAYMENT-REQUIRED (CAP-84 W... address)
 *   2. Signs a real SorobanAuthorizationEntry offline in this client process
 *   3. Sends PAYMENT-SIGNATURE to gateway -> gateway sponsors XLM gas & settles on Stellar Testnet
 *   4. Demonstrates over-limit ($10 > $5 cap -> #6 ExceedsPerTxLimit) and rogue stranger key (#2 PolicyNotFound)
 *   5. Demonstrates prompt-injection diversion to attacker G-address blocked on-chain (#8 MerchantNotWhitelisted)
 *
 * Usage:
 *   GATEWAY_URL=http://127.0.0.1:18801 AGENT_SECRET=S... npx tsx examples/autonomous-agent.ts
 */
import fs from "node:fs";
import path from "node:path";
import * as sdk from "@stellar/stellar-sdk";
import { REPO_ROOT, loadDeploymentManifest, usdToStroops } from "../src/shared/stellar.js";
import {
  NonCustodialPaymentCredential,
  PaymentRequirement,
  buildAndSignAgentAuthEntry,
  decodeBase64Json,
  encodeBase64Json,
} from "../src/shared/x402.js";

const GATEWAY_URL = (process.env.GATEWAY_URL || "http://127.0.0.1:18801").replace(/\/$/, "");
const manifest = loadDeploymentManifest();
const rpcServer = new sdk.rpc.Server(process.env.STELLAR_RPC_URL || manifest.rpcUrl);

function loadAgentKeypair(): sdk.Keypair {
  if (process.env.AGENT_SECRET) {
    return sdk.Keypair.fromSecret(process.env.AGENT_SECRET);
  }
  const agentOnlyPath = path.join(REPO_ROOT, ".runtime/agent-only.json");
  if (fs.existsSync(agentOnlyPath)) {
    const parsed = JSON.parse(fs.readFileSync(agentOnlyPath, "utf8")) as { agentSecret: string };
    return sdk.Keypair.fromSecret(parsed.agentSecret);
  }
  const runtimePath = path.join(REPO_ROOT, ".runtime/testnet-keys.json");
  if (fs.existsSync(runtimePath)) {
    const parsed = JSON.parse(fs.readFileSync(runtimePath, "utf8")) as { agentSecret: string };
    return sdk.Keypair.fromSecret(parsed.agentSecret);
  }
  throw new Error("Provide AGENT_SECRET env var or run 'npm run deploy:testnet' first.");
}

async function callPaidEndpoint(
  signerKp: sdk.Keypair,
  endpointPath: string,
  opts: { method?: "GET" | "POST"; tenantId: string; body?: unknown }
) {
  const url = `${GATEWAY_URL}${endpointPath}`;
  const headers: Record<string, string> = {
    "X-Tenant-Id": opts.tenantId,
    "Content-Type": "application/json",
  };
  const bodyStr = opts.body !== undefined ? JSON.stringify(opts.body) : undefined;

  // Step 1: Unauthenticated request -> HTTP 402 Payment Required
  const res1 = await fetch(url, { method: opts.method || "GET", headers, body: bodyStr });
  if (res1.status !== 402) {
    throw new Error(`Expected HTTP 402 from ${endpointPath}, got ${res1.status}`);
  }
  const reqHeader = res1.headers.get("PAYMENT-REQUIRED");
  if (!reqHeader) throw new Error("Missing PAYMENT-REQUIRED header on 402 response");
  const challenge = decodeBase64Json<PaymentRequirement>(reqHeader);

  // Step 2: Client signs SorobanAuthorizationEntry locally (Gateway never sees signerKp!)
  const latest = await rpcServer.getLatestLedger();
  const { authEntryXdr } = await buildAndSignAgentAuthEntry({
    agentKeypair: signerKp,
    vaultContractId: challenge.vault,
    destination: challenge.payTo,
    amountStroops: BigInt(challenge.amount),
    serviceTag: challenge.serviceTag,
    settleRouter: true,
    expirationLedger: latest.sequence + 100,
  });

  const cred: NonCustodialPaymentCredential = {
    x402Version: 2,
    scheme: "exact-soroban-vault-auth-entry",
    challengeId: challenge.challengeId,
    authEntryXdr,
  };

  // Step 3: Retry with PAYMENT-SIGNATURE
  const res2 = await fetch(url, {
    method: opts.method || "GET",
    headers: {
      ...headers,
      "PAYMENT-SIGNATURE": encodeBase64Json(cred),
    },
    body: bodyStr,
  });
  const payload = await res2.json();
  return { status: res2.status, challenge, payload };
}

async function main() {
  const agentKp = loadAgentKeypair();
  const strangerKp = sdk.Keypair.random();

  console.log("=== Independent Non-Custodial AI Agent Client ===");
  console.log("Gateway URL     :", GATEWAY_URL);
  console.log("Agent Public Key:", agentKp.publicKey());

  // Check gateway custody mode & active asset rail
  const health = (await (await fetch(`${GATEWAY_URL}/api/health`)).json()) as {
    custodyMode: string;
    sandboxEnabled: boolean;
    assetMode?: string;
    activeAsset?: string;
    activeVaultId?: string;
    activeRouterId?: string;
    activeTokenId?: string;
  };
  const assetLabel = health.activeAsset || "dUSD";
  const activeVaultId = health.activeVaultId || manifest.contracts.policyVault.id;
  console.log("Gateway Custody :", health.custodyMode, "| Sandbox enabled:", health.sandboxEnabled, "| Asset:", assetLabel);

  // 1. Authorized Agent pays 0.50 -> Tenant #1001 CAP-84 W-address
  console.log(`\n[1/5] Autonomous Agent -> GET /api/v1/risk-check (0.50 ${assetLabel}, Tenant #1001)...`);
  const r1 = await callPaidEndpoint(agentKp, `/api/v1/risk-check?address=${manifest.accounts.treasury}`, {
    tenantId: "1001",
  });
  if (r1.status !== 200) throw new Error(`Step 1 failed (${r1.status}): ${JSON.stringify(r1.payload)}`);
  console.log("  HTTP 200 SETTLED! Tx:", r1.payload.receipt.txHash);
  console.log("  CAP-84 W-Address :", r1.challenge.payTo);
  console.log("  Explorer         :", r1.payload.receipt.explorerUrl);

  // 2. Authorized Agent pays 1.50 -> Tenant #1002 CAP-84 W-address
  console.log(`\n[2/5] Autonomous Agent -> POST /api/v1/audit-snippet (1.50 ${assetLabel}, Tenant #1002)...`);
  const r2 = await callPaidEndpoint(agentKp, "/api/v1/audit-snippet", {
    method: "POST",
    tenantId: "1002",
    body: {
      code: `pub fn pay(env: Env, from: Address, to: MuxedAddress) { from.require_auth(); env.storage().instance().extend_ttl(100, 1000); }`,
    },
  });
  if (r2.status !== 200) throw new Error(`Step 2 failed (${r2.status}): ${JSON.stringify(r2.payload)}`);
  console.log("  HTTP 200 SETTLED! Tx:", r2.payload.receipt.txHash);
  console.log("  Audit Result     :", `${r2.payload.data.score}/100 (Grade ${r2.payload.data.grade})`);

  // 3. Over-Limit Request (10.00 > 5.00 per-tx cap)
  console.log(`\n[3/5] Autonomous Agent -> GET /api/v1/premium-feed (10.00 > 5.00 ${assetLabel} cap)...`);
  const r3 = await callPaidEndpoint(agentKp, "/api/v1/premium-feed", { tenantId: "1001" });
  if (r3.status !== 403 || r3.payload.errorName !== "ExceedsPerTxLimit") {
    throw new Error(`Expected 403 ExceedsPerTxLimit, got (${r3.status}): ${JSON.stringify(r3.payload)}`);
  }
  console.log("  BLOCKED ON-CHAIN :", `${r3.payload.errorName} (#${r3.payload.errorCode})`);

  // 4. Unauthorized Random Stranger Key tries to drain vault via x402
  console.log("\n[4/5] Unregistered Stranger Key -> GET /api/v1/risk-check (must be blocked!)...");
  const r4 = await callPaidEndpoint(strangerKp, "/api/v1/risk-check", { tenantId: "1001" });
  if (r4.status !== 403 || !["PolicyNotFound", "SorobanAuthRejected"].includes(r4.payload.errorName)) {
    throw new Error(`Expected 403 rejection for stranger, got (${r4.status}): ${JSON.stringify(r4.payload)}`);
  }
  console.log("  STRANGER BLOCKED :", `${r4.payload.errorName}${r4.payload.errorCode ? ` (#${r4.payload.errorCode})` : ""} — 0 funds spent`);

  // 5. Prompt Injection: Agent tricked into signing a direct Soroban call to unwhitelisted attacker G-address
  console.log("\n[5/5] Prompt Injection Simulation -> Direct PolicyVault simulation to Attacker G-address...");
  const dummyAcc = new sdk.Account(agentKp.publicKey(), "0");
  const vault = new sdk.Contract(activeVaultId);
  const injTx = new sdk.TransactionBuilder(dummyAcc, {
    fee: sdk.BASE_FEE,
    networkPassphrase: sdk.Networks.TESTNET,
  })
    .addOperation(
      vault.call(
        "execute_payment",
        new sdk.Address(agentKp.publicKey()).toScVal(),
        new sdk.Address(manifest.accounts.attacker).toScVal(),
        sdk.nativeToScVal(usdToStroops(1.0), { type: "i128" }),
        sdk.xdr.ScVal.scvSymbol("inject"),
        sdk.xdr.ScVal.scvBool(false)
      )
    )
    .setTimeout(30)
    .build();
  const sim = await rpcServer.simulateTransaction(injTx);
  if (!sdk.rpc.Api.isSimulationError(sim) || !sim.error.includes("Error(Contract, #8)")) {
    throw new Error(`Expected MerchantNotWhitelisted (#8), got: ${JSON.stringify(sim)}`);
  }
  console.log("  INJECTION BLOCKED:", "MerchantNotWhitelisted (#8) — 0 funds spent");

  const reportIdx = process.argv.indexOf("--report");
  if (reportIdx !== -1 && process.argv[reportIdx + 1]) {
    const outPath = path.resolve(process.argv[reportIdx + 1]);
    const proof = {
      verifiedAt: new Date().toISOString(),
      network: "stellar:testnet",
      protocolVersion: 30,
      custodyMode: health.custodyMode,
      sandboxEnabled: health.sandboxEnabled,
      assetMode: health.assetMode || "dusd",
      activeAsset: assetLabel,
      activeTokenId: health.activeTokenId || manifest.contracts.demoUsd.id,
      activeVaultId,
      activeRouterId: health.activeRouterId || manifest.contracts.muxedBillingRouter.id,
      agentPublicKey: agentKp.publicKey(),
      steps: [
        {
          step: `1. Non-Custodial Risk Check (0.50 ${assetLabel}, Tenant #1001)`,
          status: r1.status,
          txHash: r1.payload.receipt.txHash,
          explorerUrl: r1.payload.receipt.explorerUrl,
          payTo: r1.challenge.payTo,
        },
        {
          step: `2. Non-Custodial Audit API (1.50 ${assetLabel}, Tenant #1002)`,
          status: r2.status,
          txHash: r2.payload.receipt.txHash,
          explorerUrl: r2.payload.receipt.explorerUrl,
          payTo: r2.challenge.payTo,
          auditGrade: r2.payload.data.grade,
        },
        {
          step: `3. Over-Limit (10.00 > 5.00 ${assetLabel} cap)`,
          status: r3.status,
          verdict: `${r3.payload.errorName} (#${r3.payload.errorCode})`,
        },
        {
          step: "4. Unregistered Stranger Key",
          status: r4.status,
          verdict: `${r4.payload.errorName}${r4.payload.errorCode ? ` (#${r4.payload.errorCode})` : ""}`,
        },
        {
          step: "5. Prompt Injection -> Unwhitelisted Attacker",
          status: 403,
          verdict: "MerchantNotWhitelisted (#8)",
        },
      ],
    };
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(proof, null, 2) + "\n");
    console.log("  Saved proof JSON :", outPath);
  }

  console.log("\n=== AUTONOMOUS NON-CUSTODIAL AGENT FLOW PASSED 100% ===");
}

main().catch((err) => {
  console.error("AUTONOMOUS AGENT FAILED:", err);
  process.exit(1);
});
