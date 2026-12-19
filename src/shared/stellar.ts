import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import * as sdk from "@stellar/stellar-sdk";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, "../..");

export const PQ_CONTEXT = new TextEncoder().encode("OrbitGuard:PQ:v1");
export const STROOPS_PER_UNIT = 10_000_000n;

export const VAULT_ERROR_MAP: Record<number, { name: string; message: string }> = {
  1: { name: "VaultFrozen", message: "Vault is locked by CAP-87 ML-DSA-65 post-quantum kill-switch." },
  2: { name: "PolicyNotFound", message: "No on-chain spending policy registered for this agent." },
  3: { name: "PolicyInactive", message: "Agent session key has been revoked." },
  4: { name: "PolicyExpired", message: "Agent spending policy has passed its expiration ledger." },
  5: { name: "InvalidAmount", message: "Payment amount must be strictly positive." },
  6: { name: "ExceedsPerTxLimit", message: "Requested amount exceeds the agent's on-chain per-transaction ceiling." },
  7: { name: "ExceedsWindowLimit", message: "Requested amount exceeds the agent's rolling 24h spending budget." },
  8: { name: "MerchantNotWhitelisted", message: "Destination address is not in the agent's on-chain merchant whitelist (prompt-injection blocked)." },
  9: { name: "InsufficientVaultBalance", message: "PolicyVault does not hold enough settlement tokens." },
  10: { name: "InvalidNonce", message: "Post-quantum action nonce mismatch (replay blocked)." },
  11: { name: "InvalidPolicyConfig", message: "Invalid policy configuration parameters." },
  12: { name: "Overflow", message: "Arithmetic overflow prevented." },
  13: { name: "SubSecondBurstLimitExceeded", message: "CAP-88 sub-second burst ceiling exceeded (AI retry storm blocked within same Unix second)." },
  14: { name: "CooldownLedgerNotElapsed", message: "CAP-88 minimum ledger cooldown gap between consecutive agent payments not yet elapsed." },
};

export interface NativeXlmSacManifest {
  asset: string;
  token: { id: string; explorer: string };
  muxedBillingRouter: { id: string; deployTx: string; explorer: string };
  policyVault: { id: string; deployTx: string; explorer: string };
  muxedTenants: Record<string, string>;
  postQuantum: {
    algorithm: string;
    context: string;
    initialPublicKeySha256?: string;
    publicKeySha256: string;
  };
  cap88BurstGuard?: {
    strictTestConfig: { maxTxsPerSecond: number; minLedgerGap: number };
    activeConfig: { maxTxsPerSecond: number; minLedgerGap: number };
    strictBurstGuardTx: string;
    activeBurstGuardTx: string;
    verifiedBlock: string;
  };
  smokeTransactions: Record<string, string>;
}

export interface DeploymentManifest {
  version?: string;
  network: string;
  rpcUrl: string;
  protocolVersion: number;
  deployedAt: string;
  contracts: {
    demoUsd: { id: string; deployTx: string; explorer: string };
    muxedBillingRouter: { id: string; deployTx: string; explorer: string };
    policyVault: { id: string; deployTx: string; explorer: string };
  };
  accounts: {
    admin: string;
    agent: string;
    treasury: string;
    attacker: string;
  };
  muxedTenants: Record<string, string>;
  postQuantum: {
    algorithm: string;
    context: string;
    publicKeySha256: string;
  };
  smokeTransactions: Record<string, string>;
  nativeXlmSac?: NativeXlmSacManifest;
}

export interface RuntimeKeys {
  network: string;
  adminSecret: string;
  agentSecret: string;
  treasurySecret: string;
  attackerSecret: string;
  pqPublicKeyHex: string;
  pqSecretKeyHex: string;
  xlmPqPublicKeyHex?: string;
  xlmPqSecretKeyHex?: string;
}

export interface BurstGuardView {
  agent: string;
  maxTxsPerSecond: number;
  minLedgerGap: number;
  lastTimestamp: string;
  lastLedgerSeq: number;
  sameSecondTxCount: number;
  totalAgentTxs: string;
  subsecondBurstsObserved: string;
}

export interface VaultStatusView {
  admin: string;
  token: string;
  frozen: boolean;
  pqNonce: string;
  pqPubkeySha256: string;
  totalApprovedTxs: string;
  totalSpentStroops: string;
  totalSpentFormatted: string;
  vaultBalanceStroops: string;
  vaultBalanceFormatted: string;
}

export interface AgentPolicyView {
  agent: string;
  maxPerTxStroops: string;
  maxPerTxFormatted: string;
  windowLimitStroops: string;
  windowLimitFormatted: string;
  windowSpentStroops: string;
  windowSpentFormatted: string;
  remainingWindowStroops: string;
  remainingWindowFormatted: string;
  windowLedgers: number;
  windowStartLedger: number;
  expiresAtLedger: number;
  whitelist: string[];
  active: boolean;
}

export interface TenantLedgerView {
  tenantId: string;
  muxedAddress: string;
  totalReceivedStroops: string;
  totalReceivedFormatted: string;
  txCount: string;
  lastPayer: string;
  lastService: string;
  lastLedger: number;
}

export interface RouterSummaryView {
  treasury: string;
  token: string;
  totalSettledStroops: string;
  totalSettledFormatted: string;
  totalTxCount: string;
  tenantCount: number;
  treasuryBalanceFormatted: string;
}

export interface PaymentExecutionResult {
  approved: boolean;
  txHash?: string;
  ledger?: number;
  explorerUrl?: string;
  remainingWindowFormatted?: string;
  errorCode?: number;
  errorName?: string;
  errorMessage?: string;
  destination: string;
  tenantId?: string;
  amountFormatted: string;
  serviceTag: string;
}

export function formatStroops(stroops: bigint | number | string): string {
  const v = BigInt(stroops);
  const whole = v / STROOPS_PER_UNIT;
  const frac = (v < 0n ? -v : v) % STROOPS_PER_UNIT;
  const cents = (frac / 100_000n).toString().padStart(2, "0");
  return `$${whole.toString()}.${cents}`;
}

export function usdToStroops(usd: number): bigint {
  return BigInt(Math.round(usd * 10_000_000));
}

/**
 * Protocol 30 CAP-84: Encode a contract C-address + u64 tenant ID into a unified W... muxed contract Strkey.
 */
export function encodeMuxedContract(contractId: string, tenantId: bigint | number): string {
  const idBig = BigInt(tenantId);
  if (idBig < 0n || idBig > 0xffff_ffff_ffff_ffffn) {
    throw new Error(`Tenant ID out of u64 range: ${tenantId}`);
  }
  const raw = sdk.StrKey.decodeContract(contractId);
  const idBuf = Buffer.alloc(8);
  idBuf.writeBigUInt64BE(idBig);
  return sdk.StrKey.encodeMuxedContract(Buffer.concat([raw, idBuf]));
}

/**
 * Protocol 30 CAP-84: Decode a W... muxed contract Strkey into { contractId, tenantId }.
 */
export function decodeMuxedContract(wAddress: string): { contractId: string; tenantId: bigint } {
  if (!sdk.StrKey.isValidMuxedContract(wAddress)) {
    throw new Error(`Invalid CAP-84 muxed contract address: ${wAddress}`);
  }
  const raw = Buffer.from(sdk.StrKey.decodeMuxedContract(wAddress));
  const contractBytes = raw.subarray(0, 32);
  const idBytes = raw.subarray(32, 40);
  return {
    contractId: sdk.StrKey.encodeContract(contractBytes),
    tenantId: idBytes.readBigUInt64BE(0),
  };
}

/**
 * Protocol 30 CAP-87: Canonical message payload matching PolicyVault::build_pq_payload on-chain.
 */
export function buildPqPayload(
  action: "freeze" | "unfreeze",
  vaultContractId: string,
  nonce: bigint | number
): Buffer {
  const prefix = action === "freeze" ? "ORBITGUARD:FREEZE:" : "ORBITGUARD:UNFREEZE:";
  const nonceBuf = Buffer.alloc(8);
  nonceBuf.writeBigUInt64BE(BigInt(nonce));
  return Buffer.concat([Buffer.from(`${prefix}${vaultContractId}:`, "utf8"), nonceBuf]);
}

export function buildPqRotatePayload(
  vaultContractId: string,
  newPqPublicKey: Uint8Array,
  nonce: bigint | number
): Buffer {
  const digest = crypto.createHash("sha256").update(newPqPublicKey).digest();
  const nonceBuf = Buffer.alloc(8);
  nonceBuf.writeBigUInt64BE(BigInt(nonce));
  return Buffer.concat([
    Buffer.from(`ORBITGUARD:ROTATE_PQ:${vaultContractId}:`, "utf8"),
    digest,
    Buffer.from(":", "utf8"),
    nonceBuf,
  ]);
}

export function signPqRotateAction(
  vaultContractId: string,
  newPqPublicKey: Uint8Array,
  nonce: bigint | number,
  currentPqSecretKey: Uint8Array
): Uint8Array {
  const payload = buildPqRotatePayload(vaultContractId, newPqPublicKey, nonce);
  return ml_dsa65.sign(payload, currentPqSecretKey, { context: PQ_CONTEXT });
}

export function signPqAction(
  action: "freeze" | "unfreeze",
  vaultContractId: string,
  nonce: bigint | number,
  pqSecretKey: Uint8Array
): Uint8Array {
  const payload = buildPqPayload(action, vaultContractId, nonce);
  return ml_dsa65.sign(payload, pqSecretKey, { context: PQ_CONTEXT });
}

export function verifyPqAction(
  action: "freeze" | "unfreeze",
  vaultContractId: string,
  nonce: bigint | number,
  signature: Uint8Array,
  pqPublicKey: Uint8Array
): boolean {
  const payload = buildPqPayload(action, vaultContractId, nonce);
  return ml_dsa65.verify(signature, payload, pqPublicKey, { context: PQ_CONTEXT });
}

export function parseContractError(rawError: unknown): {
  code?: number;
  name: string;
  message: string;
} {
  const text = rawError instanceof Error ? rawError.message : String(rawError);
  const match = text.match(/Error\(Contract,\s*#(\d+)\)/);
  if (match) {
    const code = Number(match[1]);
    const known = VAULT_ERROR_MAP[code];
    if (known) {
      return { code, name: known.name, message: known.message };
    }
    return { code, name: `ContractError#${code}`, message: text };
  }
  if (text.includes("Error(Auth,")) {
    return {
      name: "SorobanAuthRejected",
      message: "Cryptographic authorization entry rejected by Soroban host.",
    };
  }
  return { name: "SimulationError", message: text };
}

export function loadDeploymentManifest(rootDir = REPO_ROOT): DeploymentManifest {
  const manifestPath = path.join(rootDir, "deployments/testnet.json");
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Deployment manifest not found at ${manifestPath}. Run 'npm run deploy:testnet' first.`);
  }
  return JSON.parse(fs.readFileSync(manifestPath, "utf8")) as DeploymentManifest;
}

export function loadRuntimeKeys(rootDir = REPO_ROOT): RuntimeKeys | null {
  const keysPath = path.join(rootDir, ".runtime/testnet-keys.json");
  if (!fs.existsSync(keysPath)) return null;
  return JSON.parse(fs.readFileSync(keysPath, "utf8")) as RuntimeKeys;
}

export interface ChainClientOptions {
  rootDir?: string;
  /** Optional explicit facilitator gas-sponsor secret (allows zero-agent-key gateway operation). */
  facilitatorSecret?: string;
  /** When true, refuses to load .runtime/testnet-keys.json agent secrets (strict non-custodial gateway mode). */
  disableSandboxKeys?: boolean;
  /** Asset rail selector: "dusd" (default DemoUSD) or "xlm" (Official Stellar Testnet Native XLM SAC). */
  assetMode?: "dusd" | "xlm";
}

export class OrbitGuardChainClient {
  public readonly server: sdk.rpc.Server;
  public readonly manifest: DeploymentManifest;
  public readonly keys: RuntimeKeys | null;
  public readonly assetMode: "dusd" | "xlm";
  private readonly facilitatorSecret: string | null;
  private readonly networkPassphrase = sdk.Networks.TESTNET;

  constructor(optsOrRootDir: string | ChainClientOptions = REPO_ROOT) {
    const opts: ChainClientOptions =
      typeof optsOrRootDir === "string" ? { rootDir: optsOrRootDir } : optsOrRootDir;
    const rootDir = opts.rootDir ?? REPO_ROOT;
    this.manifest = loadDeploymentManifest(rootDir);

    const requestedAsset = (opts.assetMode ?? process.env.ORBITGUARD_ASSET ?? "dusd").toLowerCase();
    this.assetMode = requestedAsset === "xlm" ? "xlm" : "dusd";
    if (this.assetMode === "xlm" && !this.manifest.nativeXlmSac) {
      throw new Error("Native XLM SAC deployment not found in deployments/testnet.json. Run 'npm run deploy:testnet' first.");
    }

    const disableSandbox =
      opts.disableSandboxKeys ?? process.env.ORBITGUARD_DISABLE_SANDBOX === "1";
    const loadedRuntime = loadRuntimeKeys(rootDir);

    this.facilitatorSecret =
      opts.facilitatorSecret ??
      process.env.FACILITATOR_SECRET ??
      loadedRuntime?.adminSecret ??
      null;

    this.keys = disableSandbox ? null : loadedRuntime;
    const rpcUrl = process.env.STELLAR_RPC_URL || this.manifest.rpcUrl;
    this.server = new sdk.rpc.Server(rpcUrl);
  }

  public getActiveContracts(): {
    tokenId: string;
    routerId: string;
    vaultId: string;
    symbol: "dUSD" | "XLM";
    pqPubkeySha256: string;
  } {
    if (this.assetMode === "xlm" && this.manifest.nativeXlmSac) {
      return {
        tokenId: this.manifest.nativeXlmSac.token.id,
        routerId: this.manifest.nativeXlmSac.muxedBillingRouter.id,
        vaultId: this.manifest.nativeXlmSac.policyVault.id,
        symbol: "XLM",
        pqPubkeySha256: this.manifest.nativeXlmSac.postQuantum.publicKeySha256,
      };
    }
    return {
      tokenId: this.manifest.contracts.demoUsd.id,
      routerId: this.manifest.contracts.muxedBillingRouter.id,
      vaultId: this.manifest.contracts.policyVault.id,
      symbol: "dUSD",
      pqPubkeySha256: this.manifest.postQuantum.publicKeySha256,
    };
  }

  public formatAmount(stroops: bigint | number | string): string {
    const base = formatStroops(stroops);
    if (this.assetMode === "xlm") {
      return `${base.replace(/^\$/, "")} XLM`;
    }
    return base;
  }

  public hasSigningKeys(): boolean {
    return this.keys !== null;
  }

  public hasFacilitatorSponsorKey(): boolean {
    return this.facilitatorSecret !== null;
  }

  public getSponsorKeypair(): sdk.Keypair {
    if (!this.facilitatorSecret) {
      throw new Error(
        "Facilitator gas-sponsor key missing. Set FACILITATOR_SECRET or run 'npm run deploy:testnet'."
      );
    }
    return sdk.Keypair.fromSecret(this.facilitatorSecret);
  }

  public async getLatestLedgerSequence(): Promise<number> {
    const latest = await this.server.getLatestLedger();
    return latest.sequence;
  }

  private getKeypair(role: "admin" | "agent" | "treasury" | "attacker"): sdk.Keypair {
    if (!this.keys) {
      throw new Error(
        "Ephemeral Testnet keys (.runtime/testnet-keys.json) not found. Run 'npm run deploy:testnet' to provision fresh Testnet contracts and keys."
      );
    }
    const secretMap = {
      admin: this.keys.adminSecret,
      agent: this.keys.agentSecret,
      treasury: this.keys.treasurySecret,
      attacker: this.keys.attackerSecret,
    };
    return sdk.Keypair.fromSecret(secretMap[role]);
  }

  private async simulateWithRetry(tx: sdk.Transaction, retries = 4) {
    for (let attempt = 1; attempt <= retries; attempt++) {
      try {
        return await this.server.simulateTransaction(tx);
      } catch (err) {
        const msg = err instanceof Error ? err.message : JSON.stringify(err);
        const isTransient =
          msg.includes("-32004") ||
          msg.toLowerCase().includes("preflight queue full") ||
          msg.includes("429") ||
          msg.toLowerCase().includes("fetch failed");
        if (!isTransient || attempt === retries) {
          throw err;
        }
        await new Promise((r) => setTimeout(r, 800 * attempt));
      }
    }
    throw new Error("simulateWithRetry exhausted");
  }

  private async simulateRead(contractId: string, method: string, args: sdk.xdr.ScVal[] = []): Promise<unknown> {
    const sourcePub = this.manifest.accounts.admin;
    const dummyAccount = new sdk.Account(sourcePub, "0");
    const contract = new sdk.Contract(contractId);
    const tx = new sdk.TransactionBuilder(dummyAccount, {
      fee: sdk.BASE_FEE,
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(contract.call(method, ...args))
      .setTimeout(30)
      .build();

    const sim = await this.simulateWithRetry(tx);
    if (sdk.rpc.Api.isSimulationError(sim)) {
      throw new Error(sim.error);
    }
    return sim.result?.retval ? sdk.scValToNative(sim.result.retval) : null;
  }

  private async invokeAndConfirm(
    sourceRole: "admin" | "agent",
    contractId: string,
    method: string,
    args: sdk.xdr.ScVal[],
    feeSponsorRole?: "admin"
  ): Promise<{ hash: string; ledger: number; value: unknown }> {
    const sourceKp = this.getKeypair(sourceRole);
    const account = await this.server.getAccount(sourceKp.publicKey());
    const contract = new sdk.Contract(contractId);
    const tx = new sdk.TransactionBuilder(account, {
      fee: sdk.BASE_FEE,
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(contract.call(method, ...args))
      .setTimeout(60)
      .build();

    const sim = await this.simulateWithRetry(tx);
    if (sdk.rpc.Api.isSimulationError(sim)) {
      throw new Error(sim.error);
    }

    const innerPrepared = sdk.rpc.assembleTransaction(tx, sim).build();
    innerPrepared.sign(sourceKp);

    let txToSend: sdk.Transaction | sdk.FeeBumpTransaction = innerPrepared;
    if (feeSponsorRole && feeSponsorRole !== sourceRole) {
      const sponsorKp = this.getKeypair(feeSponsorRole);
      const sponsorFee = String(Math.max(Number(innerPrepared.fee) + 100_000, 1_000_000));
      const feeBump = sdk.TransactionBuilder.buildFeeBumpTransaction(
        sponsorKp,
        sponsorFee,
        innerPrepared,
        this.networkPassphrase
      );
      feeBump.sign(sponsorKp);
      txToSend = feeBump;
    }

    const sendRes = await this.server.sendTransaction(txToSend);
    if (sendRes.status === "ERROR") {
      throw new Error(`sendTransaction ERROR: ${JSON.stringify(sendRes.errorResult)}`);
    }

    for (let i = 0; i < 40; i++) {
      const res = await this.server.getTransaction(sendRes.hash);
      if (res.status === "SUCCESS") {
        return {
          hash: sendRes.hash,
          ledger: res.ledger,
          value: res.returnValue ? sdk.scValToNative(res.returnValue) : null,
        };
      }
      if (res.status === "FAILED") {
        throw new Error(`Transaction FAILED (${sendRes.hash})`);
      }
      await new Promise((r) => setTimeout(r, 1200));
    }
    throw new Error(`Timed out confirming tx ${sendRes.hash}`);
  }

  public async getVaultStatus(): Promise<VaultStatusView> {
    const active = this.getActiveContracts();
    const raw = (await this.simulateRead(active.vaultId, "get_status")) as {
      admin: string;
      token: string;
      frozen: boolean;
      pq_nonce: bigint;
      pq_pubkey_sha256?: Uint8Array;
      total_approved_txs: bigint;
      total_spent: bigint;
      vault_balance: bigint;
    };
    return {
      admin: raw.admin,
      token: raw.token,
      frozen: Boolean(raw.frozen),
      pqNonce: String(raw.pq_nonce),
      pqPubkeySha256: raw.pq_pubkey_sha256
        ? Buffer.from(raw.pq_pubkey_sha256).toString("hex")
        : active.pqPubkeySha256,
      totalApprovedTxs: String(raw.total_approved_txs),
      totalSpentStroops: String(raw.total_spent),
      totalSpentFormatted: this.formatAmount(raw.total_spent),
      vaultBalanceStroops: String(raw.vault_balance),
      vaultBalanceFormatted: this.formatAmount(raw.vault_balance),
    };
  }

  public async getAgentPolicy(agentAddress = this.manifest.accounts.agent): Promise<AgentPolicyView | null> {
    const active = this.getActiveContracts();
    const raw = (await this.simulateRead(active.vaultId, "get_agent_policy", [
      new sdk.Address(agentAddress).toScVal(),
    ])) as {
      agent: string;
      max_per_tx: bigint;
      window_limit: bigint;
      window_ledgers: number;
      window_spent: bigint;
      window_start_ledger: number;
      expires_at_ledger: number;
      whitelist: string[];
      active: boolean;
    } | null;

    if (!raw) return null;
    const remaining = raw.window_limit > raw.window_spent ? raw.window_limit - raw.window_spent : 0n;
    return {
      agent: raw.agent,
      maxPerTxStroops: String(raw.max_per_tx),
      maxPerTxFormatted: this.formatAmount(raw.max_per_tx),
      windowLimitStroops: String(raw.window_limit),
      windowLimitFormatted: this.formatAmount(raw.window_limit),
      windowSpentStroops: String(raw.window_spent),
      windowSpentFormatted: this.formatAmount(raw.window_spent),
      remainingWindowStroops: String(remaining),
      remainingWindowFormatted: this.formatAmount(remaining),
      windowLedgers: Number(raw.window_ledgers),
      windowStartLedger: Number(raw.window_start_ledger),
      expiresAtLedger: Number(raw.expires_at_ledger),
      whitelist: raw.whitelist,
      active: Boolean(raw.active),
    };
  }

  public async getBurstGuard(agentAddress = this.manifest.accounts.agent): Promise<BurstGuardView | null> {
    const active = this.getActiveContracts();
    const raw = (await this.simulateRead(active.vaultId, "get_burst_guard", [
      new sdk.Address(agentAddress).toScVal(),
    ])) as {
      agent: string;
      max_txs_per_second: number;
      min_ledger_gap: number;
      last_timestamp: bigint;
      last_ledger_seq: number;
      same_second_tx_count: number;
      total_agent_txs: bigint;
      subsecond_bursts_observed: bigint;
    } | null;
    if (!raw) return null;
    return {
      agent: raw.agent,
      maxTxsPerSecond: Number(raw.max_txs_per_second),
      minLedgerGap: Number(raw.min_ledger_gap),
      lastTimestamp: String(raw.last_timestamp),
      lastLedgerSeq: Number(raw.last_ledger_seq),
      sameSecondTxCount: Number(raw.same_second_tx_count),
      totalAgentTxs: String(raw.total_agent_txs),
      subsecondBurstsObserved: String(raw.subsecond_bursts_observed),
    };
  }

  public async getRouterSummary(): Promise<RouterSummaryView> {
    const active = this.getActiveContracts();
    const [raw, treasuryBal] = await Promise.all([
      this.simulateRead(active.routerId, "get_summary") as Promise<{
        treasury: string;
        token: string;
        total_settled: bigint;
        total_tx_count: bigint;
        tenant_count: number;
      }>,
      this.simulateRead(active.tokenId, "balance", [
        new sdk.Address(this.manifest.accounts.treasury).toScVal(),
      ]) as Promise<bigint>,
    ]);
    return {
      treasury: raw.treasury,
      token: raw.token,
      totalSettledStroops: String(raw.total_settled),
      totalSettledFormatted: this.formatAmount(raw.total_settled),
      totalTxCount: String(raw.total_tx_count),
      tenantCount: Number(raw.tenant_count),
      treasuryBalanceFormatted: this.formatAmount(treasuryBal),
    };
  }

  public async getTenantLedgers(): Promise<TenantLedgerView[]> {
    const active = this.getActiveContracts();
    const ids = (await this.simulateRead(
      active.routerId,
      "get_tenant_ids"
    )) as bigint[];

    const results: TenantLedgerView[] = [];
    for (const id of ids) {
      const ledger = (await this.simulateRead(
        active.routerId,
        "get_tenant_ledger",
        [sdk.nativeToScVal(id, { type: "u64" })]
      )) as {
        tenant_id: bigint;
        total_received: bigint;
        tx_count: bigint;
        last_payer: string;
        last_service: string;
        last_ledger: number;
      } | null;
      if (ledger) {
        results.push({
          tenantId: String(ledger.tenant_id),
          muxedAddress: encodeMuxedContract(active.routerId, ledger.tenant_id),
          totalReceivedStroops: String(ledger.total_received),
          totalReceivedFormatted: this.formatAmount(ledger.total_received),
          txCount: String(ledger.tx_count),
          lastPayer: ledger.last_payer,
          lastService: ledger.last_service,
          lastLedger: Number(ledger.last_ledger),
        });
      }
    }
    return results;
  }

  /**
   * TRUE NON-CUSTODIAL SETTLEMENT:
   * Submits a client-signed SorobanAuthorizationEntry for PolicyVault::execute_payment.
   * The gateway NEVER holds or touches the agent's secret key — it only sponsors XLM gas.
   */
  public async submitNonCustodialAuthEntry(params: {
    agentAddress: string;
    destination: string;
    amountStroops: bigint;
    serviceTag: string;
    settleRouter: boolean;
    authEntry: sdk.xdr.SorobanAuthorizationEntry;
  }): Promise<PaymentExecutionResult> {
    let tenantId: string | undefined;
    if (sdk.StrKey.isValidMuxedContract(params.destination)) {
      tenantId = String(decodeMuxedContract(params.destination).tenantId);
    }

    try {
      const sponsorKp = this.getSponsorKeypair();
      const sponsorAcc = await this.server.getAccount(sponsorKp.publicKey());
      const initialSeq = sponsorAcc.sequenceNumber();

      const args: sdk.xdr.ScVal[] = [
        new sdk.Address(params.agentAddress).toScVal(),
        sdk.Address.fromString(params.destination).toScVal(),
        sdk.nativeToScVal(params.amountStroops, { type: "i128" }),
        sdk.xdr.ScVal.scvSymbol(params.serviceTag),
        sdk.xdr.ScVal.scvBool(params.settleRouter),
      ];

      const invokeOp = sdk.Operation.invokeContractFunction({
        contract: this.getActiveContracts().vaultId,
        function: "execute_payment",
        args,
        auth: [params.authEntry],
      });

      const simTx = new sdk.TransactionBuilder(sponsorAcc, {
        fee: sdk.BASE_FEE,
        networkPassphrase: this.networkPassphrase,
      })
        .addOperation(invokeOp)
        .setTimeout(60)
        .build();

      const sim = await this.simulateWithRetry(simTx);
      if (sdk.rpc.Api.isSimulationError(sim)) {
        throw new Error(sim.error);
      }

      // Preserve client's signed SorobanAuthorizationEntry verbatim; apply simulated SorobanData + fee.
      const finalTx = new sdk.TransactionBuilder(new sdk.Account(sponsorKp.publicKey(), initialSeq), {
        fee: String(Number(sdk.BASE_FEE) + Number(sim.minResourceFee) + 100_000),
        networkPassphrase: this.networkPassphrase,
      })
        .addOperation(invokeOp)
        .setSorobanData(sim.transactionData.build())
        .setTimeout(60)
        .build();

      finalTx.sign(sponsorKp);
      const sendRes = await this.server.sendTransaction(finalTx);
      if (sendRes.status === "ERROR") {
        throw new Error(`sendTransaction ERROR: ${JSON.stringify(sendRes.errorResult)}`);
      }

      for (let i = 0; i < 40; i++) {
        const res = await this.server.getTransaction(sendRes.hash);
        if (res.status === "SUCCESS") {
          const remaining = res.returnValue ? (sdk.scValToNative(res.returnValue) as bigint) : 0n;
          return {
            approved: true,
            txHash: sendRes.hash,
            ledger: res.ledger,
            explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sendRes.hash}`,
            remainingWindowFormatted: this.formatAmount(remaining),
            destination: params.destination,
            tenantId,
            amountFormatted: this.formatAmount(params.amountStroops),
            serviceTag: params.serviceTag,
          };
        }
        if (res.status === "FAILED") {
          throw new Error(`Transaction FAILED (${sendRes.hash})`);
        }
        await new Promise((r) => setTimeout(r, 1200));
      }
      throw new Error(`Timed out confirming tx ${sendRes.hash}`);
    } catch (err) {
      const parsed = parseContractError(err);
      return {
        approved: false,
        errorCode: parsed.code,
        errorName: parsed.name,
        errorMessage: parsed.message,
        destination: params.destination,
        tenantId,
        amountFormatted: formatStroops(params.amountStroops),
        serviceTag: params.serviceTag,
      };
    }
  }

  /**
   * Sandbox / local admin helper (uses local ephemeral keys when sandbox mode is enabled).
   */
  public async executeGuardrailedPayment(params: {
    destination: string;
    amountStroops: bigint;
    serviceTag: string;
    settleRouter: boolean;
  }): Promise<PaymentExecutionResult> {
    let tenantId: string | undefined;
    if (sdk.StrKey.isValidMuxedContract(params.destination)) {
      tenantId = String(decodeMuxedContract(params.destination).tenantId);
    }

    try {
      const res = await this.invokeAndConfirm(
        "agent",
        this.getActiveContracts().vaultId,
        "execute_payment",
        [
          new sdk.Address(this.manifest.accounts.agent).toScVal(),
          sdk.Address.fromString(params.destination).toScVal(),
          sdk.nativeToScVal(params.amountStroops, { type: "i128" }),
          sdk.xdr.ScVal.scvSymbol(params.serviceTag),
          sdk.xdr.ScVal.scvBool(params.settleRouter),
        ],
        "admin" // Facilitator wraps in native CAP-15 FeeBumpTransaction so agent spends 0 XLM gas
      );

      return {
        approved: true,
        txHash: res.hash,
        ledger: res.ledger,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${res.hash}`,
        remainingWindowFormatted: formatStroops(res.value as bigint),
        destination: params.destination,
        tenantId,
        amountFormatted: formatStroops(params.amountStroops),
        serviceTag: params.serviceTag,
      };
    } catch (err) {
      const parsed = parseContractError(err);
      return {
        approved: false,
        errorCode: parsed.code,
        errorName: parsed.name,
        errorMessage: parsed.message,
        destination: params.destination,
        tenantId,
        amountFormatted: formatStroops(params.amountStroops),
        serviceTag: params.serviceTag,
      };
    }
  }

  public async triggerQuantumAction(action: "freeze" | "unfreeze"): Promise<{
    action: "freeze" | "unfreeze";
    txHash: string;
    ledger: number;
    explorerUrl: string;
    usedNonce: string;
    nextNonce: string;
    algorithm: string;
  }> {
    if (!this.keys) {
      throw new Error("Missing .runtime/testnet-keys.json for ML-DSA-65 signing.");
    }
    const active = this.getActiveContracts();
    const status = await this.getVaultStatus();
    const currentNonce = BigInt(status.pqNonce);
    const pqSecretHex =
      this.assetMode === "xlm" && this.keys.xlmPqSecretKeyHex
        ? this.keys.xlmPqSecretKeyHex
        : this.keys.pqSecretKeyHex;
    const pqSecretKey = Buffer.from(pqSecretHex, "hex");
    const sig = signPqAction(action, active.vaultId, currentNonce, pqSecretKey);

    const method = action === "freeze" ? "emergency_freeze_pq" : "unfreeze_pq";
    const res = await this.invokeAndConfirm("admin", active.vaultId, method, [
      sdk.nativeToScVal(currentNonce, { type: "u64" }),
      sdk.xdr.ScVal.scvBytes(Buffer.from(sig)),
    ]);

    return {
      action,
      txHash: res.hash,
      ledger: res.ledger,
      explorerUrl: `https://stellar.expert/explorer/testnet/tx/${res.hash}`,
      usedNonce: String(currentNonce),
      nextNonce: String(res.value),
      algorithm: "ML-DSA-65 (NIST FIPS 204 / CAP-87)",
    };
  }

  public async inspectTestnetAccount(gAddress: string): Promise<{
    address: string;
    exists: boolean;
    xlmBalance: string;
    subentryCount: number;
    riskTier: "LOW" | "MEDIUM" | "UNKNOWN";
  }> {
    if (!sdk.StrKey.isValidEd25519PublicKey(gAddress)) {
      throw new Error(`Invalid Stellar G-address: ${gAddress}`);
    }
    const res = await fetch(`https://horizon-testnet.stellar.org/accounts/${gAddress}`);
    if (res.status === 404) {
      return { address: gAddress, exists: false, xlmBalance: "0", subentryCount: 0, riskTier: "UNKNOWN" };
    }
    if (!res.ok) {
      throw new Error(`Horizon lookup failed (${res.status})`);
    }
    const data = (await res.json()) as {
      subentry_count: number;
      balances: Array<{ asset_type: string; balance: string }>;
    };
    const nativeBal = data.balances.find((b) => b.asset_type === "native")?.balance ?? "0";
    const subentries = Number(data.subentry_count ?? 0);
    return {
      address: gAddress,
      exists: true,
      xlmBalance: nativeBal,
      subentryCount: subentries,
      riskTier: Number(nativeBal) >= 10 ? "LOW" : "MEDIUM",
    };
  }
}
