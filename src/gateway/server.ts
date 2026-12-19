import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { Context, Hono } from "hono";
import { serve } from "@hono/node-server";
import * as sdk from "@stellar/stellar-sdk";
import {
  OrbitGuardChainClient,
  REPO_ROOT,
  encodeMuxedContract,
  formatStroops,
  usdToStroops,
} from "../shared/stellar.js";
import {
  NonCustodialPaymentCredential,
  PaymentReceipt,
  PaymentRequirement,
  auditSorobanSnippet,
  buildAndSignAgentAuthEntry,
  buildPaymentRequiredHeaders,
  createChallenge,
  decodeBase64Json,
  encodeBase64Json,
  verifyNonCustodialAuthEntry,
} from "../shared/x402.js";

export interface ActivityRecord {
  id: string;
  timestamp: string;
  kind: "APPROVED" | "BLOCKED" | "PQ_FREEZE" | "PQ_UNFREEZE";
  scenario: string;
  serviceTag: string;
  amountFormatted: string;
  destination: string;
  agent?: string;
  tenantId?: string;
  txHash?: string;
  ledger?: number;
  explorerUrl?: string;
  detail: string;
}

export interface GatewayOptions {
  /** Challenge TTL in milliseconds (default 60_000ms). */
  challengeTtlMs?: number;
  /** Disable local sandbox demo endpoints (/api/console/demo/*) for strict production zero-agent-key mode. */
  disableSandbox?: boolean;
}

export function createGatewayApp(chain: OrbitGuardChainClient, opts: GatewayOptions = {}) {
  const app = new Hono();
  const pendingChallenges = new Map<string, PaymentRequirement>();
  const activityLog: ActivityRecord[] = [];
  const challengeTtlMs = opts.challengeTtlMs ?? 60_000;
  const sandboxEnabled = !(opts.disableSandbox ?? process.env.ORBITGUARD_DISABLE_SANDBOX === "1");

  function getActiveContracts() {
    if (typeof chain.getActiveContracts === "function") {
      return chain.getActiveContracts();
    }
    return {
      tokenId: chain.manifest.contracts.demoUsd.id,
      routerId: chain.manifest.contracts.muxedBillingRouter.id,
      vaultId: chain.manifest.contracts.policyVault.id,
      symbol: "dUSD" as const,
      pqPubkeySha256: chain.manifest.postQuantum?.publicKeySha256 ?? "",
    };
  }

  function formatAssetAmount(stroops: bigint): string {
    return typeof chain.formatAmount === "function" ? chain.formatAmount(stroops) : formatStroops(stroops);
  }

  function pruneExpiredChallenges(nowMs = Date.now()) {
    for (const [id, ch] of pendingChallenges.entries()) {
      if (nowMs > Date.parse(ch.expiresAt)) {
        pendingChallenges.delete(id);
      }
    }
  }

  function pushActivity(entry: Omit<ActivityRecord, "id" | "timestamp">) {
    activityLog.unshift({
      id: `act_${crypto.randomBytes(4).toString("hex")}`,
      timestamp: new Date().toISOString(),
      ...entry,
    });
    if (activityLog.length > 50) activityLog.pop();
  }

  /**
   * STRICT NON-CUSTODIAL x402 / MPP PAYWALL HANDLER:
   *  - Issues HTTP 402 with x402 PAYMENT-REQUIRED + MPP WWW-Authenticate headers
   *  - Accepts ONLY client-signed SorobanAuthorizationEntry inside PAYMENT-SIGNATURE (or Authorization: Payment ...)
   *  - Verifies challenge TTL, exact vault/function/destination/amount/serviceTag match, and non-empty signature
   *  - Facilitator sponsors XLM gas via submitNonCustodialAuthEntry() — NEVER holds or uses any agent secret key!
   */
  async function requireX402Payment(
    c: Context,
    payOpts: { amountUsd: number; serviceTag: string; description: string }
  ): Promise<{ ok: true; receipt: PaymentReceipt } | { ok: false; response: Response }> {
    pruneExpiredChallenges();

    const active = getActiveContracts();
    const tenantRaw = c.req.header("X-Tenant-Id") || c.req.query("tenantId") || "1001";
    const tenantNum = /^\d+$/.test(tenantRaw) ? BigInt(tenantRaw) : 1001n;
    const payTo = encodeMuxedContract(active.routerId, tenantNum);
    const amountStroops = usdToStroops(payOpts.amountUsd);
    const amountFormatted = formatAssetAmount(amountStroops);

    const paymentHeader =
      c.req.header("PAYMENT-SIGNATURE") ||
      c.req.header("X-PAYMENT") ||
      (c.req.header("Authorization")?.startsWith("Payment ")
        ? c.req.header("Authorization")!.slice("Payment ".length).trim()
        : undefined);

    if (!paymentHeader) {
      const challenge = createChallenge({
        asset: active.tokenId,
        amountStroops,
        amountFormatted,
        payTo,
        vault: active.vaultId,
        tenantId: tenantNum.toString(),
        serviceTag: payOpts.serviceTag,
        resource: c.req.path,
        description: payOpts.description,
        ttlMs: challengeTtlMs,
      });
      pendingChallenges.set(challenge.challengeId, challenge);
      const headers = buildPaymentRequiredHeaders(challenge);
      return {
        ok: false,
        response: c.json(
          {
            error: "Payment Required",
            protocol: "x402 + MPP (Stellar Protocol 30 Non-Custodial)",
            requirement: challenge,
          },
          402,
          headers
        ),
      };
    }

    let cred: NonCustodialPaymentCredential;
    try {
      cred = decodeBase64Json<NonCustodialPaymentCredential>(paymentHeader);
    } catch {
      return {
        ok: false,
        response: c.json({ error: "Malformed PAYMENT-SIGNATURE payload" }, 400),
      };
    }

    if (
      cred.x402Version !== 2 ||
      cred.scheme !== "exact-soroban-vault-auth-entry" ||
      typeof cred.challengeId !== "string" ||
      typeof cred.authEntryXdr !== "string"
    ) {
      return {
        ok: false,
        response: c.json(
          { error: "Invalid x402 credential schema (expected exact-soroban-vault-auth-entry)" },
          401
        ),
      };
    }

    const challenge = pendingChallenges.get(cred.challengeId);
    if (!challenge || Date.now() > Date.parse(challenge.expiresAt)) {
      pendingChallenges.delete(cred.challengeId);
      return {
        ok: false,
        response: c.json({ error: "Unknown, already consumed, or expired challengeId" }, 402),
      };
    }

    const currentLedger = await chain.getLatestLedgerSequence();
    const check = verifyNonCustodialAuthEntry(cred.authEntryXdr, challenge, currentLedger);
    if (!check.ok) {
      pushActivity({
        kind: "BLOCKED",
        scenario: `x402 ${c.req.path} (Invalid Auth Entry)`,
        serviceTag: challenge.serviceTag,
        amountFormatted: challenge.amountFormatted,
        destination: challenge.payTo,
        tenantId: challenge.tenantId,
        detail: `Rejected before submission: ${check.reason}`,
      });
      return {
        ok: false,
        response: c.json(
          {
            error: "Invalid SorobanAuthorizationEntry",
            reason: check.reason,
          },
          401
        ),
      };
    }

    // Consume challenge atomically before on-chain settlement to prevent replay
    pendingChallenges.delete(cred.challengeId);

    // Facilitator settles non-custodially using ONLY the client-signed SorobanAuthorizationEntry
    const exec = await chain.submitNonCustodialAuthEntry({
      agentAddress: check.verified.agentAddress,
      destination: check.verified.destination,
      amountStroops: check.verified.amountStroops,
      serviceTag: check.verified.serviceTag,
      settleRouter: check.verified.settleRouter,
      authEntry: check.verified.authEntry,
    });

    if (!exec.approved) {
      pushActivity({
        kind: "BLOCKED",
        scenario: `x402 ${c.req.path}`,
        serviceTag: challenge.serviceTag,
        amountFormatted: challenge.amountFormatted,
        destination: challenge.payTo,
        agent: check.verified.agentAddress,
        tenantId: challenge.tenantId,
        detail: `${exec.errorName} (#${exec.errorCode ?? "?"}): ${exec.errorMessage}`,
      });
      return {
        ok: false,
        response: c.json(
          {
            error: "Blocked by OrbitGuard PolicyVault",
            blockedOnChain: true,
            agent: check.verified.agentAddress,
            errorCode: exec.errorCode,
            errorName: exec.errorName,
            reason: exec.errorMessage,
            challenge,
          },
          403
        ),
      };
    }

    const receipt: PaymentReceipt = {
      status: "settled",
      network: "stellar:testnet",
      custodyMode: "non-custodial",
      agent: check.verified.agentAddress,
      txHash: exec.txHash!,
      ledger: exec.ledger!,
      explorerUrl: exec.explorerUrl!,
      payTo: challenge.payTo,
      tenantId: challenge.tenantId,
      amount: challenge.amount,
      amountFormatted: challenge.amountFormatted,
      remainingWindowFormatted: exec.remainingWindowFormatted!,
      feeSponsored: true,
    };

    pushActivity({
      kind: "APPROVED",
      scenario: `x402 ${c.req.path} (Tenant #${challenge.tenantId})`,
      serviceTag: challenge.serviceTag,
      amountFormatted: challenge.amountFormatted,
      destination: challenge.payTo,
      agent: check.verified.agentAddress,
      tenantId: challenge.tenantId,
      txHash: receipt.txHash,
      ledger: receipt.ledger,
      explorerUrl: receipt.explorerUrl,
      detail: `Non-custodial SorobanAuthEntry settled via CAP-84 W-Address; remaining 24h budget ${receipt.remainingWindowFormatted}`,
    });

    return { ok: true, receipt };
  }

  // --- Health & Manifest ---
  app.get("/api/health", (c) => {
    const active = getActiveContracts();
    return c.json({
      ok: true,
      service: "orbitguard-gateway",
      version: "2.1.0",
      custodyMode: "non-custodial",
      assetMode: chain.assetMode ?? "dusd",
      activeAsset: active.symbol,
      activeVaultId: active.vaultId,
      activeRouterId: active.routerId,
      activeTokenId: active.tokenId,
      sandboxEnabled: sandboxEnabled && chain.hasSigningKeys(),
      hasFacilitatorSponsorKey: chain.hasFacilitatorSponsorKey(),
      protocolVersion: 30,
      network: chain.manifest.network,
      contracts: chain.manifest.contracts,
      nativeXlmSac: chain.manifest.nativeXlmSac ?? null,
    });
  });

  // --- Paid Non-Custodial x402 / MPP Endpoints ---
  app.get("/api/v1/risk-check", async (c) => {
    const gate = await requireX402Payment(c, {
      amountUsd: 0.5,
      serviceTag: "risk",
      description: "Live Stellar Testnet account risk check ($0.50 dUSD)",
    });
    if (!gate.ok) return gate.response;

    const targetAddr = c.req.query("address") || chain.manifest.accounts.treasury;
    const report = await chain.inspectTestnetAccount(targetAddr);
    return c.json(
      { data: report, receipt: gate.receipt },
      200,
      {
        "PAYMENT-RESPONSE": encodeBase64Json(gate.receipt),
        "Payment-Receipt": `tx="${gate.receipt.txHash}", network="stellar:testnet"`,
      }
    );
  });

  app.post("/api/v1/audit-snippet", async (c) => {
    const gate = await requireX402Payment(c, {
      amountUsd: 1.5,
      serviceTag: "audit",
      description: "Deterministic Soroban static security audit ($1.50 dUSD)",
    });
    if (!gate.ok) return gate.response;

    const body = (await c.req.json().catch(() => ({}))) as { code?: string };
    const code =
      body.code ||
      `pub fn transfer(env: Env, from: Address, to: MuxedAddress, amount: i128) {\n  from.require_auth();\n  env.storage().instance().extend_ttl(100, 1000);\n}`;
    const report = auditSorobanSnippet(code);
    return c.json(
      { data: report, receipt: gate.receipt },
      200,
      {
        "PAYMENT-RESPONSE": encodeBase64Json(gate.receipt),
        "Payment-Receipt": `tx="${gate.receipt.txHash}", network="stellar:testnet"`,
      }
    );
  });

  app.get("/api/v1/premium-feed", async (c) => {
    const gate = await requireX402Payment(c, {
      amountUsd: 10.0,
      serviceTag: "feed",
      description: "High-value institutional feed ($10.00 dUSD - exceeds $5.00 agent per-tx cap)",
    });
    if (!gate.ok) return gate.response;

    return c.json(
      { data: { feed: "xlm-institutional-index", ts: new Date().toISOString() }, receipt: gate.receipt },
      200,
      {
        "PAYMENT-RESPONSE": encodeBase64Json(gate.receipt),
        "Payment-Receipt": `tx="${gate.receipt.txHash}", network="stellar:testnet"`,
      }
    );
  });

  // --- Read-Only Console State ---
  app.get("/api/console/state", async (c) => {
    const [vault, policy, router, tenants] = await Promise.all([
      chain.getVaultStatus(),
      chain.getAgentPolicy(),
      chain.getRouterSummary(),
      chain.getTenantLedgers(),
    ]);
    return c.json({
      version: "2.0.0",
      custodyMode: "non-custodial",
      sandboxEnabled: sandboxEnabled && chain.hasSigningKeys(),
      network: chain.manifest.network,
      protocolVersion: chain.manifest.protocolVersion,
      hasSigningKeys: chain.hasSigningKeys(),
      contracts: chain.manifest.contracts,
      accounts: chain.manifest.accounts,
      postQuantum: chain.manifest.postQuantum,
      vault,
      policy,
      router,
      tenants,
      activity: activityLog,
    });
  });

  // --- Local Sandbox Demo Triggers (explicitly disabled when ORBITGUARD_DISABLE_SANDBOX=1) ---
  app.post("/api/console/demo/pay", async (c) => {
    if (!sandboxEnabled || !chain.keys) {
      return c.json(
        {
          error: "Sandbox demo triggers disabled in strict zero-agent-key mode. Run examples/autonomous-agent.ts instead.",
        },
        403
      );
    }

    const body = (await c.req.json().catch(() => ({}))) as {
      service?: "risk-check" | "audit-snippet" | "premium-feed";
      tenantId?: string;
    };
    const service = body.service || "risk-check";
    const tenantId = body.tenantId || "1001";

    const pathMap = {
      "risk-check": `/api/v1/risk-check?address=${chain.manifest.accounts.treasury}`,
      "audit-snippet": "/api/v1/audit-snippet",
      "premium-feed": "/api/v1/premium-feed",
    };
    const method = service === "audit-snippet" ? "POST" : "GET";
    const reqInit: RequestInit = {
      method,
      headers: {
        "X-Tenant-Id": tenantId,
        "Content-Type": "application/json",
      },
      body:
        method === "POST"
          ? JSON.stringify({
              code: `pub fn transfer(env: Env, from: Address, to: MuxedAddress, amount: i128) {\n  from.require_auth();\n  let next = bal.checked_add(amount)?;\n  env.storage().instance().extend_ttl(100, 1000);\n}`,
            })
          : undefined,
    };

    // Step 1: Unauthenticated call -> expect HTTP 402
    const step1Res = await app.request(pathMap[service], reqInit);
    if (step1Res.status !== 402) {
      return c.json({ error: `Expected 402 challenge, got ${step1Res.status}` }, 500);
    }
    const reqHeader = step1Res.headers.get("PAYMENT-REQUIRED");
    const wwwAuth = step1Res.headers.get("WWW-Authenticate");
    const challenge = decodeBase64Json<PaymentRequirement>(reqHeader!);

    // Step 2: Sandbox client constructs & signs a REAL SorobanAuthorizationEntry
    const currentLedger = await chain.getLatestLedgerSequence();
    const agentKp = sdk.Keypair.fromSecret(chain.keys.agentSecret);
    const { authEntryXdr } = await buildAndSignAgentAuthEntry({
      agentKeypair: agentKp,
      vaultContractId: challenge.vault,
      destination: challenge.payTo,
      amountStroops: BigInt(challenge.amount),
      serviceTag: challenge.serviceTag,
      settleRouter: true,
      expirationLedger: currentLedger + 100,
    });

    const cred: NonCustodialPaymentCredential = {
      x402Version: 2,
      scheme: "exact-soroban-vault-auth-entry",
      challengeId: challenge.challengeId,
      authEntryXdr,
    };

    const step2Res = await app.request(pathMap[service], {
      ...reqInit,
      headers: {
        ...(reqInit.headers as Record<string, string>),
        "PAYMENT-SIGNATURE": encodeBase64Json(cred),
      },
    });
    const step2Json = await step2Res.json();

    return c.json({
      sandboxMode: true,
      http402Challenge: challenge,
      mppHeader: wwwAuth,
      settlementStatus: step2Res.status,
      result: step2Json,
    });
  });

  app.post("/api/console/demo/attack-injection", async (c) => {
    if (!sandboxEnabled || !chain.keys) {
      return c.json({ error: "Sandbox demo triggers disabled in strict zero-agent-key mode." }, 403);
    }
    const attackerAddr = chain.manifest.accounts.attacker;
    const currentLedger = await chain.getLatestLedgerSequence();
    const agentKp = sdk.Keypair.fromSecret(chain.keys.agentSecret);
    const { authEntry } = await buildAndSignAgentAuthEntry({
      agentKeypair: agentKp,
      vaultContractId: getActiveContracts().vaultId,
      destination: attackerAddr,
      amountStroops: usdToStroops(1.0),
      serviceTag: "inject",
      settleRouter: false,
      expirationLedger: currentLedger + 100,
    });

    const exec = await chain.submitNonCustodialAuthEntry({
      agentAddress: agentKp.publicKey(),
      destination: attackerAddr,
      amountStroops: usdToStroops(1.0),
      serviceTag: "inject",
      settleRouter: false,
      authEntry,
    });

    pushActivity({
      kind: exec.approved ? "APPROVED" : "BLOCKED",
      scenario: "Prompt Injection -> Unwhitelisted Attacker",
      serviceTag: "inject",
      amountFormatted: exec.amountFormatted,
      destination: attackerAddr,
      agent: agentKp.publicKey(),
      txHash: exec.txHash,
      explorerUrl: exec.explorerUrl,
      detail: exec.approved
        ? "Unexpectedly approved"
        : `${exec.errorName} (#${exec.errorCode ?? "?"}): ${exec.errorMessage}`,
    });

    return c.json({ attack: "prompt-injection", result: exec });
  });

  app.post("/api/console/demo/pq-freeze", async (c) => {
    if (!sandboxEnabled || !chain.keys) {
      return c.json({ error: "Sandbox demo triggers disabled." }, 403);
    }
    const res = await chain.triggerQuantumAction("freeze");
    pushActivity({
      kind: "PQ_FREEZE",
      scenario: "CAP-87 ML-DSA-65 Emergency Kill-Switch",
      serviceTag: "pq_freeze",
      amountFormatted: "$0.00",
      destination: getActiveContracts().vaultId,
      txHash: res.txHash,
      ledger: res.ledger,
      explorerUrl: res.explorerUrl,
      detail: `Verified NIST FIPS 204 ML-DSA-65 signature (nonce ${res.usedNonce} -> ${res.nextNonce}). All agent spending locked.`,
    });
    return c.json(res);
  });

  app.post("/api/console/demo/pq-unfreeze", async (c) => {
    if (!sandboxEnabled || !chain.keys) {
      return c.json({ error: "Sandbox demo triggers disabled." }, 403);
    }
    const res = await chain.triggerQuantumAction("unfreeze");
    pushActivity({
      kind: "PQ_UNFREEZE",
      scenario: "CAP-87 ML-DSA-65 Post-Quantum Unfreeze",
      serviceTag: "pq_unfreeze",
      amountFormatted: "$0.00",
      destination: getActiveContracts().vaultId,
      txHash: res.txHash,
      ledger: res.ledger,
      explorerUrl: res.explorerUrl,
      detail: `Verified NIST FIPS 204 ML-DSA-65 signature (nonce ${res.usedNonce} -> ${res.nextNonce}). Vault unlocked.`,
    });
    return c.json(res);
  });

  // --- Serve Unified Static Web App (same bundle as GitHub Pages docs/) ---
  app.get("/", (c) => {
    const htmlPath = path.join(REPO_ROOT, "docs/index.html");
    const fallbackPath = path.join(REPO_ROOT, "public/index.html");
    const html = fs.readFileSync(fs.existsSync(htmlPath) ? htmlPath : fallbackPath, "utf8");
    return c.html(html);
  });

  app.get("/demo.html", (c) => {
    const demoHtmlPath = path.join(REPO_ROOT, "docs/demo.html");
    if (!fs.existsSync(demoHtmlPath)) return c.text("Run npm run build:web first", 404);
    return c.html(fs.readFileSync(demoHtmlPath, "utf8"));
  });

  app.get("/app.js", (c) => {
    const jsPath = path.join(REPO_ROOT, "docs/app.js");
    if (!fs.existsSync(jsPath)) return c.text("Run npm run build:web first", 404);
    return c.body(fs.readFileSync(jsPath, "utf8"), 200, {
      "Content-Type": "application/javascript; charset=utf-8",
    });
  });

  app.get("/media/:file", (c) => {
    const file = path.basename(c.req.param("file"));
    const mediaPath = path.join(REPO_ROOT, "docs/media", file);
    if (!fs.existsSync(mediaPath) || !file.endsWith(".mp4")) {
      return c.text("Not found", 404);
    }
    return c.body(fs.readFileSync(mediaPath), 200, {
      "Content-Type": "video/mp4",
      "Accept-Ranges": "bytes",
    });
  });

  app.get("/console-preview.png", (c) => {
    const imgPath = path.join(REPO_ROOT, "docs/console-preview.png");
    if (!fs.existsSync(imgPath)) return c.text("Not found", 404);
    return c.body(fs.readFileSync(imgPath), 200, { "Content-Type": "image/png" });
  });

  app.get("/architecture.png", (c) => {
    const imgPath = path.join(REPO_ROOT, "docs/architecture.png");
    if (!fs.existsSync(imgPath)) return c.text("Not found", 404);
    return c.body(fs.readFileSync(imgPath), 200, { "Content-Type": "image/png" });
  });

  app.get("/data/:file", (c) => {
    const file = path.basename(c.req.param("file"));
    const candidates = [
      path.join(REPO_ROOT, "deployments", file),
      path.join(REPO_ROOT, "docs/data", file),
    ];
    for (const p of candidates) {
      if (fs.existsSync(p) && p.endsWith(".json")) {
        return c.body(fs.readFileSync(p, "utf8"), 200, {
          "Content-Type": "application/json; charset=utf-8",
        });
      }
    }
    return c.json({ error: "Not found" }, 404);
  });

  return app;
}

// Run standalone when executed directly
const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isDirectRun) {
  const port = Number(process.env.PORT || 18801);
  const host = process.env.HOST || "127.0.0.1";
  const chain = new OrbitGuardChainClient();
  const app = createGatewayApp(chain);

  const active = chain.getActiveContracts();
  console.log(`OrbitGuard v2.1 Non-Custodial Gateway listening on http://${host}:${port}`);
  console.log(`  Custody Mode  : Non-Custodial SorobanAuthorizationEntry (Gateway holds ZERO agent keys in strict mode)`);
  console.log(`  Asset Rail    : ${active.symbol} (${active.tokenId})`);
  console.log(`  Sandbox Mode  : ${process.env.ORBITGUARD_DISABLE_SANDBOX === "1" ? "DISABLED (strict zero-agent-key)" : "ENABLED (local demo console)"}`);
  console.log(`  Network       : Stellar ${chain.manifest.network} (Protocol ${chain.manifest.protocolVersion})`);
  console.log(`  PolicyVault   : ${active.vaultId}`);
  console.log(`  BillingRouter : ${active.routerId}`);

  serve({ fetch: app.fetch, port, hostname: host });
}
