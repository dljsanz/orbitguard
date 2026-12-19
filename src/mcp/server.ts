#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { OrbitGuardChainClient, encodeMuxedContract, usdToStroops } from "../shared/stellar.js";
import { auditSorobanSnippet } from "../shared/x402.js";

const chain = new OrbitGuardChainClient();

const server = new McpServer({
  name: "orbitguard-stellar-p30",
  version: "0.1.0",
});

server.tool(
  "orbitguard_status",
  "Read live Stellar Testnet PolicyVault status, remaining agent budget, whitelist, and CAP-87 ML-DSA-65 freeze state.",
  {},
  async () => {
    const [vault, policy, router] = await Promise.all([
      chain.getVaultStatus(),
      chain.getAgentPolicy(),
      chain.getRouterSummary(),
    ]);
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              network: chain.manifest.network,
              protocolVersion: chain.manifest.protocolVersion,
              contracts: chain.manifest.contracts,
              vault,
              policy,
              router,
            },
            null,
            2
          ),
        },
      ],
    };
  }
);

server.tool(
  "orbitguard_paid_request",
  "Execute a guardrailed x402/MPP micro-payment through PolicyVault using a Protocol 30 CAP-84 W-Address for multi-tenant attribution, then return the paid API result and live Testnet tx hash.",
  {
    service: z.enum(["risk-check", "audit-snippet", "premium-feed"]).describe("Paid API service to call"),
    tenantId: z.string().regex(/^\d+$/).default("1001").describe("u64 tenant/task ID encoded into the CAP-84 W... address"),
    targetAddress: z.string().optional().describe("Optional Stellar G-address for risk-check"),
    codeSnippet: z.string().optional().describe("Optional Soroban Rust snippet for audit-snippet"),
  },
  async ({ service, tenantId, targetAddress, codeSnippet }) => {
    const priceMap = { "risk-check": 0.5, "audit-snippet": 1.5, "premium-feed": 10.0 } as const;
    const tagMap = { "risk-check": "risk", "audit-snippet": "audit", "premium-feed": "feed" } as const;
    const wAddress = encodeMuxedContract(chain.manifest.contracts.muxedBillingRouter.id, BigInt(tenantId));

    const settlement = await chain.executeGuardrailedPayment({
      destination: wAddress,
      amountStroops: usdToStroops(priceMap[service]),
      serviceTag: tagMap[service],
      settleRouter: true,
    });

    if (!settlement.approved) {
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                status: "BLOCKED_ON_CHAIN",
                service,
                tenantId,
                muxedDestination: wAddress,
                settlement,
              },
              null,
              2
            ),
          },
        ],
      };
    }

    let payload: unknown;
    if (service === "risk-check") {
      payload = await chain.inspectTestnetAccount(targetAddress || chain.manifest.accounts.treasury);
    } else if (service === "audit-snippet") {
      payload = auditSorobanSnippet(
        codeSnippet || "pub fn pay(env: Env, from: Address) { from.require_auth(); }"
      );
    } else {
      payload = { feed: "xlm-institutional-index", ts: new Date().toISOString() };
    }

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({ status: "SETTLED", service, tenantId, settlement, data: payload }, null, 2),
        },
      ],
    };
  }
);

server.tool(
  "orbitguard_simulate_injection",
  "Simulate a prompt-injection attack attempting to divert $1.00 dUSD to an unwhitelisted attacker address, proving PolicyVault blocks it on-chain.",
  {},
  async () => {
    const result = await chain.executeGuardrailedPayment({
      destination: chain.manifest.accounts.attacker,
      amountStroops: usdToStroops(1.0),
      serviceTag: "inject",
      settleRouter: false,
    });
    return {
      content: [{ type: "text", text: JSON.stringify({ attack: "prompt-injection", result }, null, 2) }],
    };
  }
);

server.tool(
  "orbitguard_billing_report",
  "Fetch on-chain CAP-84 W-Address multi-tenant billing ledgers from MuxedBillingRouter.",
  {},
  async () => {
    const [summary, tenants] = await Promise.all([chain.getRouterSummary(), chain.getTenantLedgers()]);
    return {
      content: [{ type: "text", text: JSON.stringify({ summary, tenants }, null, 2) }],
    };
  }
);

server.tool(
  "orbitguard_quantum_freeze",
  "Invoke the Protocol 30 CAP-87 NIST FIPS 204 ML-DSA-65 post-quantum emergency kill-switch (freeze or unfreeze) on PolicyVault.",
  {
    action: z.enum(["freeze", "unfreeze"]).describe("Whether to freeze or unfreeze the vault"),
  },
  async ({ action }) => {
    const res = await chain.triggerQuantumAction(action);
    return {
      content: [{ type: "text", text: JSON.stringify(res, null, 2) }],
    };
  }
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error("OrbitGuard MCP Server fatal error:", err);
  process.exit(1);
});
