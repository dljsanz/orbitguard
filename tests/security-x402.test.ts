import { describe, it, expect, vi } from "vitest";
import * as sdk from "@stellar/stellar-sdk";
import { createGatewayApp } from "../src/gateway/server.js";
import { OrbitGuardChainClient, encodeMuxedContract } from "../src/shared/stellar.js";
import {
  NonCustodialPaymentCredential,
  PaymentRequirement,
  buildAndSignAgentAuthEntry,
  decodeBase64Json,
  encodeBase64Json,
} from "../src/shared/x402.js";

/**
 * Security test suite for Non-Custodial x402 Gateway.
 * Uses a strict zero-agent-key stub chain so every attack vector is proven deterministically without leaking funds.
 */
function createMockZeroKeyChain() {
  const vaultId = sdk.StrKey.encodeContract(Buffer.alloc(32, 0x11));
  const routerId = sdk.StrKey.encodeContract(Buffer.alloc(32, 0x22));
  const usdId = sdk.StrKey.encodeContract(Buffer.alloc(32, 0x33));
  const authorizedAgent = sdk.Keypair.random();
  const treasury = sdk.Keypair.random();
  const submitSpy = vi.fn(async (params: { agentAddress: string; destination: string; amountStroops: bigint; serviceTag: string }) => {
    if (params.agentAddress !== authorizedAgent.publicKey()) {
      return {
        approved: false,
        errorCode: 2,
        errorName: "PolicyNotFound",
        errorMessage: "No on-chain spending policy registered for this agent.",
        destination: params.destination,
        amountFormatted: "$0.50",
        serviceTag: params.serviceTag,
      };
    }
    return {
      approved: true,
      txHash: "a".repeat(64),
      ledger: 6235999,
      explorerUrl: `https://stellar.expert/explorer/testnet/tx/${"a".repeat(64)}`,
      remainingWindowFormatted: "$19.50",
      destination: params.destination,
      tenantId: "1001",
      amountFormatted: "$0.50",
      serviceTag: params.serviceTag,
    };
  });

  const fakeChain = {
    manifest: {
      network: "testnet",
      rpcUrl: "https://soroban-testnet.stellar.org",
      protocolVersion: 30,
      deployedAt: "2026-12-13T00:00:00Z",
      contracts: {
        demoUsd: { id: usdId, deployTx: "0".repeat(64), explorer: "" },
        muxedBillingRouter: { id: routerId, deployTx: "0".repeat(64), explorer: "" },
        policyVault: { id: vaultId, deployTx: "0".repeat(64), explorer: "" },
      },
      accounts: {
        admin: sdk.Keypair.random().publicKey(),
        agent: authorizedAgent.publicKey(),
        treasury: treasury.publicKey(),
        attacker: sdk.Keypair.random().publicKey(),
      },
      muxedTenants: {
        "1001": encodeMuxedContract(routerId, 1001n),
      },
      postQuantum: { algorithm: "ML-DSA-65", context: "OrbitGuard:PQ:v1", publicKeySha256: "0".repeat(64) },
      smokeTransactions: {},
    },
    keys: null, // ZERO agent keys in gateway process!
    hasSigningKeys: () => false,
    hasFacilitatorSponsorKey: () => true,
    getLatestLedgerSequence: async () => 6235900,
    submitNonCustodialAuthEntry: submitSpy,
    inspectTestnetAccount: async (address: string) => ({
      address,
      exists: true,
      xlmBalance: "10000",
      subentryCount: 0,
      riskTier: "LOW" as const,
    }),
  } as unknown as OrbitGuardChainClient;

  return { fakeChain, authorizedAgent, vaultId, routerId, submitSpy };
}

async function fetchChallenge(app: ReturnType<typeof createGatewayApp>, path = "/api/v1/risk-check") {
  const res = await app.request(path, { headers: { "X-Tenant-Id": "1001" } });
  expect(res.status).toBe(402);
  const raw = res.headers.get("PAYMENT-REQUIRED");
  expect(raw).toBeTruthy();
  return decodeBase64Json<PaymentRequirement>(raw!);
}

describe("Non-Custodial x402 Gateway Security Suite", () => {
  it("blocks random stranger key with 403 PolicyNotFound and spends 0 funds", async () => {
    const { fakeChain, submitSpy } = createMockZeroKeyChain();
    const app = createGatewayApp(fakeChain, { disableSandbox: true });
    const challenge = await fetchChallenge(app);

    const strangerKp = sdk.Keypair.random();
    const { authEntryXdr } = await buildAndSignAgentAuthEntry({
      agentKeypair: strangerKp,
      vaultContractId: challenge.vault,
      destination: challenge.payTo,
      amountStroops: BigInt(challenge.amount),
      serviceTag: challenge.serviceTag,
      settleRouter: true,
      expirationLedger: 6236000,
    });

    const cred: NonCustodialPaymentCredential = {
      x402Version: 2,
      scheme: "exact-soroban-vault-auth-entry",
      challengeId: challenge.challengeId,
      authEntryXdr,
    };

    const res = await app.request("/api/v1/risk-check", {
      headers: { "X-Tenant-Id": "1001", "PAYMENT-SIGNATURE": encodeBase64Json(cred) },
    });
    expect(res.status).toBe(403);
    const body = (await res.json()) as { errorName: string; agent: string };
    expect(body.errorName).toBe("PolicyNotFound");
    expect(body.agent).toBe(strangerKp.publicKey());
    expect(submitSpy).toHaveBeenCalledTimes(1);
  });

  it("rejects tampered amount ($0.01 signed for $0.50 challenge) with 401 before touching RPC", async () => {
    const { fakeChain, authorizedAgent, submitSpy } = createMockZeroKeyChain();
    const app = createGatewayApp(fakeChain, { disableSandbox: true });
    const challenge = await fetchChallenge(app);

    const { authEntryXdr } = await buildAndSignAgentAuthEntry({
      agentKeypair: authorizedAgent,
      vaultContractId: challenge.vault,
      destination: challenge.payTo,
      amountStroops: 100_000n, // Tampered: $0.01 instead of $0.50 (5_000_000)
      serviceTag: challenge.serviceTag,
      settleRouter: true,
      expirationLedger: 6236000,
    });

    const cred: NonCustodialPaymentCredential = {
      x402Version: 2,
      scheme: "exact-soroban-vault-auth-entry",
      challengeId: challenge.challengeId,
      authEntryXdr,
    };

    const res = await app.request("/api/v1/risk-check", {
      headers: { "X-Tenant-Id": "1001", "PAYMENT-SIGNATURE": encodeBase64Json(cred) },
    });
    expect(res.status).toBe(401);
    expect(submitSpy).not.toHaveBeenCalled();
  });

  it("rejects tampered payTo destination (attacker or wrong tenant W-address) with 401", async () => {
    const { fakeChain, authorizedAgent, routerId, submitSpy } = createMockZeroKeyChain();
    const app = createGatewayApp(fakeChain, { disableSandbox: true });
    const challenge = await fetchChallenge(app);

    const wrongTenantW = encodeMuxedContract(routerId, 9999n);
    const { authEntryXdr } = await buildAndSignAgentAuthEntry({
      agentKeypair: authorizedAgent,
      vaultContractId: challenge.vault,
      destination: wrongTenantW,
      amountStroops: BigInt(challenge.amount),
      serviceTag: challenge.serviceTag,
      settleRouter: true,
      expirationLedger: 6236000,
    });

    const res = await app.request("/api/v1/risk-check", {
      headers: {
        "X-Tenant-Id": "1001",
        "PAYMENT-SIGNATURE": encodeBase64Json({
          x402Version: 2,
          scheme: "exact-soroban-vault-auth-entry",
          challengeId: challenge.challengeId,
          authEntryXdr,
        }),
      },
    });
    expect(res.status).toBe(401);
    expect(submitSpy).not.toHaveBeenCalled();
  });

  it("rejects forged contractId or mismatched serviceTag with 401", async () => {
    const { fakeChain, authorizedAgent, submitSpy } = createMockZeroKeyChain();
    const app = createGatewayApp(fakeChain, { disableSandbox: true });
    const challenge = await fetchChallenge(app);

    const bogusContract = sdk.StrKey.encodeContract(Buffer.alloc(32, 0xff));
    const { authEntryXdr } = await buildAndSignAgentAuthEntry({
      agentKeypair: authorizedAgent,
      vaultContractId: bogusContract,
      destination: challenge.payTo,
      amountStroops: BigInt(challenge.amount),
      serviceTag: challenge.serviceTag,
      settleRouter: true,
      expirationLedger: 6236000,
    });

    const res = await app.request("/api/v1/risk-check", {
      headers: {
        "X-Tenant-Id": "1001",
        "PAYMENT-SIGNATURE": encodeBase64Json({
          x402Version: 2,
          scheme: "exact-soroban-vault-auth-entry",
          challengeId: challenge.challengeId,
          authEntryXdr,
        }),
      },
    });
    expect(res.status).toBe(401);
    expect(submitSpy).not.toHaveBeenCalled();
  });

  it("rejects expired challengeId (past TTL) with 402", async () => {
    const { fakeChain, authorizedAgent, submitSpy } = createMockZeroKeyChain();
    const app = createGatewayApp(fakeChain, { disableSandbox: true, challengeTtlMs: 25 });
    const challenge = await fetchChallenge(app);

    await new Promise((r) => setTimeout(r, 50));

    const { authEntryXdr } = await buildAndSignAgentAuthEntry({
      agentKeypair: authorizedAgent,
      vaultContractId: challenge.vault,
      destination: challenge.payTo,
      amountStroops: BigInt(challenge.amount),
      serviceTag: challenge.serviceTag,
      settleRouter: true,
      expirationLedger: 6236000,
    });

    const res = await app.request("/api/v1/risk-check", {
      headers: {
        "X-Tenant-Id": "1001",
        "PAYMENT-SIGNATURE": encodeBase64Json({
          x402Version: 2,
          scheme: "exact-soroban-vault-auth-entry",
          challengeId: challenge.challengeId,
          authEntryXdr,
        }),
      },
    });
    expect(res.status).toBe(402);
    expect(submitSpy).not.toHaveBeenCalled();
  });

  it("blocks replay of an already-consumed challengeId with 402 after valid 200 settlement", async () => {
    const { fakeChain, authorizedAgent, submitSpy } = createMockZeroKeyChain();
    const app = createGatewayApp(fakeChain, { disableSandbox: true });
    const challenge = await fetchChallenge(app);

    const { authEntryXdr } = await buildAndSignAgentAuthEntry({
      agentKeypair: authorizedAgent,
      vaultContractId: challenge.vault,
      destination: challenge.payTo,
      amountStroops: BigInt(challenge.amount),
      serviceTag: challenge.serviceTag,
      settleRouter: true,
      expirationLedger: 6236000,
    });

    const headerVal = encodeBase64Json({
      x402Version: 2,
      scheme: "exact-soroban-vault-auth-entry",
      challengeId: challenge.challengeId,
      authEntryXdr,
    });

    const res1 = await app.request("/api/v1/risk-check", {
      headers: { "X-Tenant-Id": "1001", "PAYMENT-SIGNATURE": headerVal },
    });
    expect(res1.status).toBe(200);
    expect(submitSpy).toHaveBeenCalledTimes(1);

    // Replay same credential -> must be rejected with 402 and NOT call submit again
    const res2 = await app.request("/api/v1/risk-check", {
      headers: { "X-Tenant-Id": "1001", "PAYMENT-SIGNATURE": headerVal },
    });
    expect(res2.status).toBe(402);
    expect(submitSpy).toHaveBeenCalledTimes(1);
  });

  it("rejects sandbox demo endpoints with 403 when disableSandbox=true (strict zero-agent-key mode)", async () => {
    const { fakeChain } = createMockZeroKeyChain();
    const app = createGatewayApp(fakeChain, { disableSandbox: true });
    const res = await app.request("/api/console/demo/pay", { method: "POST" });
    expect(res.status).toBe(403);
  });
});
