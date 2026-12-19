#!/usr/bin/env node
/**
 * OrbitGuard End-to-End Live Stellar Testnet Verification & Demo Runner
 *
 * Runs all 6 core scenarios end-to-end against real Stellar Testnet (Protocol 30 "Bell"):
 *   0. Auto-deploys fresh Testnet contracts if .runtime/testnet-keys.json is missing (or --fresh passed)
 *   1. x402/MPP HTTP 402 handshake + CAP-84 W-Address payment for Tenant #1001 ($0.50 risk-check)
 *   2. x402/MPP HTTP 402 handshake + CAP-84 W-Address payment for Tenant #1002 ($1.50 audit-snippet)
 *   3. Over-limit attack ($10.00 > $5.00 per-tx cap) -> blocked on-chain with ExceedsPerTxLimit (#6)
 *   4. Prompt-injection attack (unwhitelisted attacker G-address) -> blocked on-chain with MerchantNotWhitelisted (#8)
 *   5. CAP-87 NIST FIPS 204 ML-DSA-65 Post-Quantum Emergency Freeze -> blocks valid $0.50 payment with VaultFrozen (#1) -> Post-Quantum Unfreeze
 *   6. CAP-84 MuxedBillingRouter on-chain multi-tenant attribution report + live MCP stdio server smoke check
 */
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { OrbitGuardChainClient, REPO_ROOT } from "../src/shared/stellar.js";
import { createGatewayApp } from "../src/gateway/server.js";

async function main() {
  const fresh = process.argv.includes("--fresh");
  const keysPath = path.join(REPO_ROOT, ".runtime/testnet-keys.json");

  if (fresh || !fs.existsSync(keysPath)) {
    console.log("Provisioning fresh Stellar Testnet contracts & ephemeral keys...");
    execFileSync(process.execPath, [path.join(REPO_ROOT, "scripts/deploy_testnet.mjs")], {
      stdio: "inherit",
    });
  }

  const chain = new OrbitGuardChainClient();
  const app = createGatewayApp(chain);

  const summary: Array<{ step: string; outcome: string; txOrCode: string }> = [];

  console.log("\n======================================================================");
  console.log("  OrbitGuard — Stellar Protocol 30 ('Bell') Live Testnet E2E Demo");
  console.log("======================================================================");
  console.log(`PolicyVault        : ${chain.manifest.contracts.policyVault.id}`);
  console.log(`MuxedBillingRouter : ${chain.manifest.contracts.muxedBillingRouter.id}`);
  console.log(`DemoUSD (SEP-41)   : ${chain.manifest.contracts.demoUsd.id}`);

  // Ensure vault starts unfrozen
  const initialStatus = await chain.getVaultStatus();
  if (initialStatus.frozen) {
    console.log("\n[Prep] Vault was frozen; executing CAP-87 ML-DSA-65 unfreeze first...");
    await chain.triggerQuantumAction("unfreeze");
  }

  // Scenario 1: x402 Risk Check ($0.50 -> Tenant #1001 W-Address)
  console.log("\n[1/6] x402/MPP Paid API -> /api/v1/risk-check ($0.50 -> CAP-84 Tenant #1001)...");
  const s1Res = await app.request("/api/console/demo/pay", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ service: "risk-check", tenantId: "1001" }),
  });
  const s1 = (await s1Res.json()) as {
    http402Challenge: { payTo: string };
    settlementStatus: number;
    result: { receipt?: { txHash: string; explorerUrl: string; remainingWindowFormatted: string }; data?: unknown };
  };
  if (s1.settlementStatus !== 200 || !s1.result.receipt?.txHash) {
    throw new Error(`Scenario 1 failed: ${JSON.stringify(s1)}`);
  }
  console.log("  402 PayTo (W...) :", s1.http402Challenge.payTo);
  console.log("  Settled Tx Hash  :", s1.result.receipt.txHash);
  console.log("  Explorer         :", s1.result.receipt.explorerUrl);
  summary.push({ step: "1. x402 Risk Check (Tenant #1001)", outcome: "APPROVED ($0.50)", txOrCode: s1.result.receipt.txHash });

  // Scenario 2: x402 Soroban Audit ($1.50 -> Tenant #1002 W-Address)
  console.log("\n[2/6] x402/MPP Paid API -> /api/v1/audit-snippet ($1.50 -> CAP-84 Tenant #1002)...");
  const s2Res = await app.request("/api/console/demo/pay", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ service: "audit-snippet", tenantId: "1002" }),
  });
  const s2 = (await s2Res.json()) as {
    http402Challenge: { payTo: string };
    settlementStatus: number;
    result: { receipt?: { txHash: string; explorerUrl: string }; data?: { grade: string; score: number } };
  };
  if (s2.settlementStatus !== 200 || !s2.result.receipt?.txHash) {
    throw new Error(`Scenario 2 failed: ${JSON.stringify(s2)}`);
  }
  console.log("  402 PayTo (W...) :", s2.http402Challenge.payTo);
  console.log("  Audit Score      :", `${s2.result.data?.score}/100 (Grade ${s2.result.data?.grade})`);
  console.log("  Settled Tx Hash  :", s2.result.receipt.txHash);
  console.log("  Explorer         :", s2.result.receipt.explorerUrl);
  summary.push({ step: "2. x402 Audit API (Tenant #1002)", outcome: "APPROVED ($1.50)", txOrCode: s2.result.receipt.txHash });

  // Scenario 3: Over-Limit Attack ($10.00 > $5.00 per-tx cap)
  console.log("\n[3/6] Over-Limit Attack -> /api/v1/premium-feed ($10.00 > $5.00 per-tx cap)...");
  const s3Res = await app.request("/api/console/demo/pay", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ service: "premium-feed", tenantId: "1001" }),
  });
  const s3 = (await s3Res.json()) as {
    settlementStatus: number;
    result: { blockedOnChain?: boolean; errorCode?: number; errorName?: string; reason?: string };
  };
  if (s3.settlementStatus !== 403 || s3.result.errorName !== "ExceedsPerTxLimit") {
    throw new Error(`Scenario 3 should have blocked ExceedsPerTxLimit, got: ${JSON.stringify(s3)}`);
  }
  console.log("  On-Chain Verdict :", `BLOCKED (${s3.result.errorName} #${s3.result.errorCode})`);
  summary.push({ step: "3. Over-Limit ($10 vs $5 cap)", outcome: "BLOCKED ON-CHAIN", txOrCode: `${s3.result.errorName} (#${s3.result.errorCode})` });

  // Scenario 4: Prompt Injection -> Unwhitelisted Attacker Address
  console.log("\n[4/6] Prompt Injection Attack -> Unwhitelisted Attacker G-Address...");
  const s4Res = await app.request("/api/console/demo/attack-injection", { method: "POST" });
  const s4 = (await s4Res.json()) as {
    result: { approved: boolean; errorCode?: number; errorName?: string };
  };
  if (s4.result.approved || s4.result.errorName !== "MerchantNotWhitelisted") {
    throw new Error(`Scenario 4 should have blocked MerchantNotWhitelisted, got: ${JSON.stringify(s4)}`);
  }
  console.log("  On-Chain Verdict :", `BLOCKED (${s4.result.errorName} #${s4.result.errorCode})`);
  summary.push({ step: "4. Prompt Injection (Attacker)", outcome: "BLOCKED ON-CHAIN", txOrCode: `${s4.result.errorName} (#${s4.result.errorCode})` });

  // Scenario 5: CAP-87 ML-DSA-65 Post-Quantum Freeze -> Blocked Payment -> Unfreeze
  console.log("\n[5/6] Protocol 30 CAP-87 ML-DSA-65 Post-Quantum Kill-Switch...");
  const freezeRes = await app.request("/api/console/demo/pq-freeze", { method: "POST" });
  const freeze = (await freezeRes.json()) as { txHash: string; explorerUrl: string; usedNonce: string; nextNonce: string };
  console.log("  PQ Freeze Tx     :", freeze.txHash, `(nonce ${freeze.usedNonce} -> ${freeze.nextNonce})`);
  console.log("  Explorer         :", freeze.explorerUrl);

  const blockedDuringFreezeRes = await app.request("/api/console/demo/pay", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ service: "risk-check", tenantId: "1001" }),
  });
  const blockedDuringFreeze = (await blockedDuringFreezeRes.json()) as {
    settlementStatus: number;
    result: { errorName?: string; errorCode?: number };
  };
  if (blockedDuringFreeze.settlementStatus !== 403 || blockedDuringFreeze.result.errorName !== "VaultFrozen") {
    throw new Error(`Expected VaultFrozen while frozen, got: ${JSON.stringify(blockedDuringFreeze)}`);
  }
  console.log("  Frozen Check     :", `Valid $0.50 call BLOCKED (${blockedDuringFreeze.result.errorName} #${blockedDuringFreeze.result.errorCode})`);

  const unfreezeRes = await app.request("/api/console/demo/pq-unfreeze", { method: "POST" });
  const unfreeze = (await unfreezeRes.json()) as { txHash: string; explorerUrl: string; usedNonce: string; nextNonce: string };
  console.log("  PQ Unfreeze Tx   :", unfreeze.txHash, `(nonce ${unfreeze.usedNonce} -> ${unfreeze.nextNonce})`);
  summary.push({ step: "5a. CAP-87 ML-DSA-65 Freeze", outcome: "VERIFIED ON-CHAIN", txOrCode: freeze.txHash });
  summary.push({ step: "5b. Call While Frozen", outcome: "BLOCKED ON-CHAIN", txOrCode: "VaultFrozen (#1)" });
  summary.push({ step: "5c. CAP-87 ML-DSA-65 Unfreeze", outcome: "VERIFIED ON-CHAIN", txOrCode: unfreeze.txHash });

  // Scenario 6: CAP-84 Attribution Ledger + MCP Stdio Server Smoke Verification
  console.log("\n[6/6] CAP-84 Multi-Tenant Attribution + MCP Server Tool Verification...");
  const mcpTransport = new StdioClientTransport({
    command: process.execPath,
    args: ["--import", "tsx", path.join(REPO_ROOT, "src/mcp/server.ts")],
    cwd: REPO_ROOT,
  });
  const mcpClient = new Client({ name: "orbitguard-demo-client", version: "0.1.0" });
  await mcpClient.connect(mcpTransport);
  const toolsList = await mcpClient.listTools();
  const billingTool = await mcpClient.callTool({ name: "orbitguard_billing_report", arguments: {} });
  await mcpClient.close();

  const billingText = (billingTool.content as Array<{ text: string }>)[0]?.text ?? "{}";
  const billingData = JSON.parse(billingText) as {
    summary: { totalSettledFormatted: string; tenantCount: number; treasuryBalanceFormatted: string };
    tenants: Array<{ tenantId: string; totalReceivedFormatted: string; txCount: string; muxedAddress: string }>;
  };

  console.log(`  MCP Tools Loaded : ${toolsList.tools.map((t) => t.name).join(", ")}`);
  console.log(`  Treasury Balance : ${billingData.summary.treasuryBalanceFormatted} across ${billingData.summary.tenantCount} CAP-84 tenants`);
  for (const t of billingData.tenants) {
    console.log(`    - Tenant #${t.tenantId}: ${t.totalReceivedFormatted} (${t.txCount} txs) via ${t.muxedAddress}`);
  }
  summary.push({
    step: "6. MCP + CAP-84 Ledgers",
    outcome: `${billingData.summary.tenantCount} TENANTS / ${toolsList.tools.length} TOOLS`,
    txOrCode: `Treasury ${billingData.summary.treasuryBalanceFormatted}`,
  });

  // Save latest verified E2E run log (public tx hashes only, zero secrets)
  const report = {
    verifiedAt: new Date().toISOString(),
    network: "stellar:testnet",
    protocolVersion: 30,
    contracts: chain.manifest.contracts,
    scenarios: summary,
    billing: billingData,
  };
  fs.writeFileSync(path.join(REPO_ROOT, "deployments/latest-e2e-report.json"), JSON.stringify(report, null, 2) + "\n");

  console.log("\n===================== SUMMARY (ALL SCENARIOS PASSED) =====================");
  console.table(summary);
  console.log("Saved public verification report -> deployments/latest-e2e-report.json");
}

main().catch((err) => {
  console.error("\nDEMO FAILED:", err);
  process.exit(1);
});
