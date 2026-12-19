import { describe, it, expect } from "vitest";
import * as sdk from "@stellar/stellar-sdk";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  buildPqPayload,
  buildPqRotatePayload,
  decodeMuxedContract,
  encodeMuxedContract,
  formatStroops,
  parseContractError,
  signPqAction,
  signPqRotateAction,
  usdToStroops,
  verifyPqAction,
  PQ_CONTEXT,
} from "../src/shared/stellar.js";
import {
  auditSorobanSnippet,
  buildPaymentRequiredHeaders,
  createChallenge,
  decodeBase64Json,
} from "../src/shared/x402.js";

describe("Protocol 30 CAP-84 Muxed Contract Address (W...)", () => {
  const sampleContract = sdk.StrKey.encodeContract(Buffer.alloc(32, 0x2a));

  it("round-trips C-address + u64 tenant ID into valid W-address", () => {
    const wAddr = encodeMuxedContract(sampleContract, 1001n);
    expect(wAddr.startsWith("W")).toBe(true);
    expect(sdk.StrKey.isValidMuxedContract(wAddr)).toBe(true);

    const decoded = decodeMuxedContract(wAddr);
    expect(decoded.contractId).toBe(sampleContract);
    expect(decoded.tenantId).toBe(1001n);
  });

  it("supports max u64 tenant ID and rejects negative IDs", () => {
    const maxU64 = 0xffff_ffff_ffff_ffffn;
    const wAddr = encodeMuxedContract(sampleContract, maxU64);
    expect(decodeMuxedContract(wAddr).tenantId).toBe(maxU64);
    expect(() => encodeMuxedContract(sampleContract, -1n)).toThrow();
  });

  it("rejects non-W addresses on decode", () => {
    expect(() => decodeMuxedContract(sampleContract)).toThrow();
  });
});

describe("Protocol 30 CAP-87 ML-DSA-65 Post-Quantum Payloads", () => {
  const vaultA = sdk.StrKey.encodeContract(Buffer.alloc(32, 0xaa));
  const vaultB = sdk.StrKey.encodeContract(Buffer.alloc(32, 0xbb));

  it("signs and verifies domain-separated freeze/unfreeze payloads", () => {
    const kp = ml_dsa65.keygen();
    const sig = signPqAction("freeze", vaultA, 0n, kp.secretKey);
    expect(sig.length).toBe(3309);
    expect(verifyPqAction("freeze", vaultA, 0n, sig, kp.publicKey)).toBe(true);

    // Cross-action, cross-nonce, and cross-vault replay must all fail
    expect(verifyPqAction("unfreeze", vaultA, 0n, sig, kp.publicKey)).toBe(false);
    expect(verifyPqAction("freeze", vaultA, 1n, sig, kp.publicKey)).toBe(false);
    expect(verifyPqAction("freeze", vaultB, 0n, sig, kp.publicKey)).toBe(false);

    // Tampered signature byte must fail
    const bad = new Uint8Array(sig);
    bad[10] ^= 0xff;
    expect(verifyPqAction("freeze", vaultA, 0n, bad, kp.publicKey)).toBe(false);
  });

  it("encodes canonical big-endian nonce suffix matching Soroban contract", () => {
    const payload = buildPqPayload("freeze", vaultA, 7n);
    const tail = payload.subarray(payload.length - 8);
    expect(tail.readBigUInt64BE(0)).toBe(7n);
  });

  it("signs and verifies CAP-87 rotate_pq_key payload bound to sha256(new_pk) and nonce", () => {
    const oldKp = ml_dsa65.keygen();
    const newKp = ml_dsa65.keygen();
    const attackerKp = ml_dsa65.keygen();
    const sig = signPqRotateAction(vaultA, newKp.publicKey, 0n, oldKp.secretKey);
    const payload = buildPqRotatePayload(vaultA, newKp.publicKey, 0n);
    expect(ml_dsa65.verify(sig, payload, oldKp.publicKey, { context: PQ_CONTEXT })).toBe(true);
    // Swapping target public key must fail verification
    const swappedPayload = buildPqRotatePayload(vaultA, attackerKp.publicKey, 0n);
    expect(ml_dsa65.verify(sig, swappedPayload, oldKp.publicKey, { context: PQ_CONTEXT })).toBe(false);
  });
});

describe("x402 + MPP Headers, Soroban Error Parsing, and Audit Engine", () => {
  it("encodes dual x402 PAYMENT-REQUIRED and MPP WWW-Authenticate headers", () => {
    const sampleContract = sdk.StrKey.encodeContract(Buffer.alloc(32, 0x33));
    const wAddr = encodeMuxedContract(sampleContract, 1002n);
    const ch = createChallenge({
      asset: sampleContract,
      amountStroops: usdToStroops(1.5),
      amountFormatted: formatStroops(usdToStroops(1.5)),
      payTo: wAddr,
      vault: sampleContract,
      tenantId: "1002",
      serviceTag: "audit",
      resource: "/api/v1/audit-snippet",
      description: "Audit test",
    });
    const headers = buildPaymentRequiredHeaders(ch);
    const decoded = decodeBase64Json<typeof ch>(headers["PAYMENT-REQUIRED"]);
    expect(decoded.payTo).toBe(wAddr);
    expect(decoded.amountFormatted).toBe("$1.50");
    expect(headers["WWW-Authenticate"]).toContain('method="stellar-soroban-vault-auth-entry"');
    expect(headers["WWW-Authenticate"]).toContain(`recipient="${wAddr}"`);
  });

  it("parses Soroban VaultError contract codes cleanly", () => {
    const err6 = parseContractError(new Error("HostError: Error(Contract, #6)"));
    expect(err6.code).toBe(6);
    expect(err6.name).toBe("ExceedsPerTxLimit");

    const err8 = parseContractError(new Error("HostError: Error(Contract, #8)"));
    expect(err8.code).toBe(8);
    expect(err8.name).toBe("MerchantNotWhitelisted");

    const err13 = parseContractError(new Error("HostError: Error(Contract, #13)"));
    expect(err13.code).toBe(13);
    expect(err13.name).toBe("SubSecondBurstLimitExceeded");

    const err14 = parseContractError(new Error("HostError: Error(Contract, #14)"));
    expect(err14.code).toBe(14);
    expect(err14.name).toBe("CooldownLedgerNotElapsed");
  });

  it("scores Soroban snippets deterministically", () => {
    const insecure = auditSorobanSnippet(`pub fn withdraw(env: Env, amount: i128) { let x = bal + amount; env.events().publish((), ()); }`);
    expect(insecure.score).toBeLessThan(60);
    expect(insecure.findings.some((f) => f.ruleId === "SOROBAN-AUTH-001")).toBe(true);
    expect(insecure.findings.some((f) => f.ruleId === "SOROBAN-P30-002")).toBe(true);

    const secure = auditSorobanSnippet(`pub fn pay(env: Env, from: Address, to: MuxedAddress) { from.require_auth(); env.storage().instance().extend_ttl(10, 100); }`);
    expect(secure.score).toBe(100);
    expect(secure.grade).toBe("A");
  });
});
