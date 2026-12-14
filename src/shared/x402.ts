import crypto from "node:crypto";
import * as sdk from "@stellar/stellar-sdk";

export interface PaymentRequirement {
  x402Version: 2;
  scheme: "exact-soroban-vault-auth-entry";
  network: "stellar:testnet";
  asset: string;
  amount: string; // stroops
  amountFormatted: string;
  payTo: string; // CAP-84 W... muxed contract address
  vault: string;
  tenantId: string;
  serviceTag: string;
  areFeesSponsored: true;
  custodyMode: "non-custodial";
  resource: string;
  description: string;
  expiresAt: string;
  challengeId: string;
}

/**
 * Non-custodial x402 payment credential:
 * Client signs a real SorobanAuthorizationEntry for PolicyVault::execute_payment offline.
 * The gateway facilitator NEVER holds or sees the agent's secret key.
 */
export interface NonCustodialPaymentCredential {
  x402Version: 2;
  scheme: "exact-soroban-vault-auth-entry";
  challengeId: string;
  authEntryXdr: string; // Base64 XDR of signed SorobanAuthorizationEntry
}

export interface PaymentReceipt {
  status: "settled";
  network: "stellar:testnet";
  custodyMode: "non-custodial";
  agent: string;
  txHash: string;
  ledger: number;
  explorerUrl: string;
  payTo: string;
  tenantId: string;
  amount: string;
  amountFormatted: string;
  remainingWindowFormatted: string;
  feeSponsored: true;
}

export interface VerifiedAuthEntry {
  agentAddress: string;
  authEntry: sdk.xdr.SorobanAuthorizationEntry;
  signatureExpirationLedger: number;
  destination: string;
  amountStroops: bigint;
  serviceTag: string;
  settleRouter: boolean;
}

export function encodeBase64Json(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
}

export function decodeBase64Json<T>(encoded: string): T {
  const raw = Buffer.from(encoded, "base64url").toString("utf8");
  return JSON.parse(raw) as T;
}

export function buildPaymentRequiredHeaders(req: PaymentRequirement): Record<string, string> {
  const b64 = encodeBase64Json(req);
  const mppHeader = [
    `Payment realm="orbitguard-stellar-testnet"`,
    `method="stellar-soroban-vault-auth-entry"`,
    `intent="charge"`,
    `network="${req.network}"`,
    `asset="${req.asset}"`,
    `amount="${req.amount}"`,
    `recipient="${req.payTo}"`,
    `vault="${req.vault}"`,
    `challenge="${req.challengeId}"`,
  ].join(", ");

  return {
    "PAYMENT-REQUIRED": b64,
    "WWW-Authenticate": mppHeader,
    "X-OrbitGuard-Protocol": "x402+mpp/stellar-p30-noncustodial",
  };
}

export function createChallenge(params: {
  asset: string;
  amountStroops: bigint;
  amountFormatted: string;
  payTo: string;
  vault: string;
  tenantId: string;
  serviceTag: string;
  resource: string;
  description: string;
  ttlMs?: number;
}): PaymentRequirement {
  const ttlMs = params.ttlMs ?? 60_000;
  return {
    x402Version: 2,
    scheme: "exact-soroban-vault-auth-entry",
    network: "stellar:testnet",
    asset: params.asset,
    amount: params.amountStroops.toString(),
    amountFormatted: params.amountFormatted,
    payTo: params.payTo,
    vault: params.vault,
    tenantId: params.tenantId,
    serviceTag: params.serviceTag,
    areFeesSponsored: true,
    custodyMode: "non-custodial",
    resource: params.resource,
    description: params.description,
    expiresAt: new Date(Date.now() + ttlMs).toISOString(),
    challengeId: `og_${crypto.randomBytes(8).toString("hex")}`,
  };
}

/**
 * Client-side helper (runs in autonomous agent process with agent's own secret key).
 * Builds and signs a real SorobanAuthorizationEntry for PolicyVault::execute_payment.
 */
export async function buildAndSignAgentAuthEntry(params: {
  agentKeypair: sdk.Keypair;
  vaultContractId: string;
  destination: string; // W... or G.../C...
  amountStroops: bigint;
  serviceTag: string;
  settleRouter: boolean;
  expirationLedger: number;
  networkPassphrase?: string;
}): Promise<{
  authEntry: sdk.xdr.SorobanAuthorizationEntry;
  authEntryXdr: string;
}> {
  const networkPassphrase = params.networkPassphrase ?? sdk.Networks.TESTNET;
  const nonce = BigInt("0x" + crypto.randomBytes(8).toString("hex")) & 0x7fff_ffff_ffff_ffffn;

  const args: sdk.xdr.ScVal[] = [
    new sdk.Address(params.agentKeypair.publicKey()).toScVal(),
    sdk.Address.fromString(params.destination).toScVal(),
    sdk.nativeToScVal(params.amountStroops, { type: "i128" }),
    sdk.xdr.ScVal.scvSymbol(params.serviceTag),
    sdk.xdr.ScVal.scvBool(params.settleRouter),
  ];

  const rootInvocation = new sdk.xdr.SorobanAuthorizedInvocation({
    function: sdk.xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
      new sdk.xdr.InvokeContractArgs({
        contractAddress: new sdk.Address(params.vaultContractId).toScAddress(),
        functionName: "execute_payment",
        args,
      })
    ),
    subInvocations: [],
  });

  const unsignedEntry = new sdk.xdr.SorobanAuthorizationEntry({
    credentials: sdk.xdr.SorobanCredentials.sorobanCredentialsAddress(
      new sdk.xdr.SorobanAddressCredentials({
        address: new sdk.Address(params.agentKeypair.publicKey()).toScAddress(),
        nonce: sdk.xdr.Int64.fromString(nonce.toString()),
        signatureExpirationLedger: params.expirationLedger,
        signature: sdk.xdr.ScVal.scvVec([]),
      })
    ),
    rootInvocation,
  });

  const signedEntry = await sdk.authorizeEntry(
    unsignedEntry,
    params.agentKeypair,
    params.expirationLedger,
    networkPassphrase
  );

  return {
    authEntry: signedEntry,
    authEntryXdr: signedEntry.toXDR("base64"),
  };
}

/**
 * Facilitator-side zero-trust verification of a client-signed SorobanAuthorizationEntry
 * against the issued HTTP 402 PaymentRequirement.
 */
export function verifyNonCustodialAuthEntry(
  authEntryXdr: string,
  challenge: PaymentRequirement,
  currentLedger: number
): { ok: true; verified: VerifiedAuthEntry } | { ok: false; reason: string } {
  let entry: sdk.xdr.SorobanAuthorizationEntry;
  try {
    entry = sdk.xdr.SorobanAuthorizationEntry.fromXDR(authEntryXdr, "base64");
  } catch {
    return { ok: false, reason: "Malformed SorobanAuthorizationEntry XDR" };
  }

  const creds = entry.credentials;
  if (creds.type !== "sorobanCredentialsAddress") {
    return { ok: false, reason: "Credentials must be sorobanCredentialsAddress" };
  }

  const addrCreds = creds.address;
  let agentAddress: string;
  try {
    agentAddress = sdk.Address.fromScAddress(addrCreds.address).toString();
  } catch {
    return { ok: false, reason: "Invalid agent ScAddress in credentials" };
  }
  if (!sdk.StrKey.isValidEd25519PublicKey(agentAddress)) {
    return { ok: false, reason: "Agent credential address must be a valid Stellar Ed25519 G-address" };
  }

  const expLedger = Number(addrCreds.signatureExpirationLedger);
  if (!Number.isFinite(expLedger) || expLedger <= currentLedger) {
    return {
      ok: false,
      reason: `Authorization entry expired (expLedger=${expLedger}, currentLedger=${currentLedger})`,
    };
  }

  // Must carry a non-empty signature vector
  const sigNative = sdk.scValToNative(addrCreds.signature);
  if (!Array.isArray(sigNative) || sigNative.length === 0) {
    return { ok: false, reason: "Missing cryptographic signature inside SorobanAuthorizationEntry" };
  }

  const root = entry.rootInvocation;
  if (root.subInvocations.length > 0) {
    return { ok: false, reason: "Unexpected sub-invocations attached to payment authorization" };
  }
  const fn = root.function;
  if (fn.type !== "sorobanAuthorizedFunctionTypeContractFn") {
    return { ok: false, reason: "Root invocation must be a contract function call" };
  }

  const contractFn = fn.contractFn;
  const targetContract = sdk.Address.fromScAddress(contractFn.contractAddress).toString();
  if (targetContract !== challenge.vault) {
    return {
      ok: false,
      reason: `Contract mismatch: expected PolicyVault ${challenge.vault}, got ${targetContract}`,
    };
  }

  const fnName = String(contractFn.functionName);
  if (fnName !== "execute_payment") {
    return { ok: false, reason: `Function mismatch: expected execute_payment, got ${fnName}` };
  }

  if (contractFn.args.length !== 5) {
    return { ok: false, reason: `Expected 5 arguments for execute_payment, got ${contractFn.args.length}` };
  }

  const [argAgent, argDest, argAmount, argTag, argSettle] = contractFn.args.map((a) => sdk.scValToNative(a));

  if (String(argAgent) !== agentAddress) {
    return { ok: false, reason: `Agent argument (${argAgent}) does not match credential signer (${agentAddress})` };
  }
  if (String(argDest) !== challenge.payTo) {
    return {
      ok: false,
      reason: `Destination payTo mismatch: expected ${challenge.payTo}, got ${argDest}`,
    };
  }
  let amountBig: bigint;
  try {
    amountBig = BigInt(argAmount);
  } catch {
    return { ok: false, reason: "Invalid i128 amount argument" };
  }
  if (amountBig !== BigInt(challenge.amount)) {
    return {
      ok: false,
      reason: `Amount mismatch: expected ${challenge.amount} stroops, got ${amountBig.toString()}`,
    };
  }
  if (String(argTag) !== challenge.serviceTag) {
    return {
      ok: false,
      reason: `Service tag mismatch: expected ${challenge.serviceTag}, got ${argTag}`,
    };
  }
  if (argSettle !== true) {
    return { ok: false, reason: "settle_router must be true for CAP-84 attributed x402 payments" };
  }

  return {
    ok: true,
    verified: {
      agentAddress,
      authEntry: entry,
      signatureExpirationLedger: expLedger,
      destination: String(argDest),
      amountStroops: amountBig,
      serviceTag: String(argTag),
      settleRouter: true,
    },
  };
}

export interface AuditFinding {
  ruleId: string;
  severity: "HIGH" | "MEDIUM" | "LOW" | "INFO";
  title: string;
  detail: string;
}

/**
 * Deterministic Soroban static security analyzer for the paid /api/v1/audit-snippet endpoint.
 */
export function auditSorobanSnippet(sourceCode: string): {
  score: number;
  grade: "A" | "B" | "C" | "D";
  linesAnalyzed: number;
  findings: AuditFinding[];
} {
  const lines = sourceCode.split(/\r?\n/);
  const findings: AuditFinding[] = [];

  if (!sourceCode.includes("require_auth")) {
    findings.push({
      ruleId: "SOROBAN-AUTH-001",
      severity: "HIGH",
      title: "Missing explicit require_auth() check",
      detail: "State-mutating Soroban entrypoints must call address.require_auth() before moving funds or changing storage.",
    });
  }

  if (sourceCode.includes(".events().publish(")) {
    findings.push({
      ruleId: "SOROBAN-P30-002",
      severity: "MEDIUM",
      title: "Deprecated env.events().publish() call",
      detail: "Soroban SDK v30 deprecates events().publish(); migrate to typed #[contractevent] structs.",
    });
  }

  if (/\b\+\s*amount\b|\b-\s*amount\b/.test(sourceCode) && !sourceCode.includes("checked_add") && !sourceCode.includes("checked_sub")) {
    findings.push({
      ruleId: "SOROBAN-MATH-003",
      severity: "MEDIUM",
      title: "Unchecked arithmetic on token amounts",
      detail: "Prefer checked_add / checked_sub and explicit ContractError returns over panicking arithmetic.",
    });
  }

  if (!sourceCode.includes("extend_ttl")) {
    findings.push({
      ruleId: "SOROBAN-TTL-004",
      severity: "LOW",
      title: "No explicit storage TTL extension",
      detail: "Instance and persistent Soroban entries risk archival unless extend_ttl is refreshed on active paths.",
    });
  }

  if (sourceCode.includes("unwrap()") && !sourceCode.includes("#[cfg(test)]")) {
    findings.push({
      ruleId: "SOROBAN-PANIC-005",
      severity: "LOW",
      title: "Raw unwrap() in contract path",
      detail: "Return typed #[contracterror] variants instead of panicking with unwrap() for clearer client diagnostics.",
    });
  }

  if (sourceCode.includes("MuxedAddress") || sourceCode.includes("ml_dsa_")) {
    findings.push({
      ruleId: "SOROBAN-P30-GOOD",
      severity: "INFO",
      title: "Protocol 30 ('Bell') native primitive detected",
      detail: "Uses modern CAP-84 MuxedAddress or CAP-87 ML-DSA post-quantum verification.",
    });
  }

  let penalty = 0;
  for (const f of findings) {
    if (f.severity === "HIGH") penalty += 35;
    else if (f.severity === "MEDIUM") penalty += 20;
    else if (f.severity === "LOW") penalty += 10;
  }
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 85 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : "D";

  return {
    score,
    grade,
    linesAnalyzed: lines.length,
    findings,
  };
}
