import { Buffer } from "buffer";
(globalThis as unknown as { Buffer: typeof Buffer }).Buffer = Buffer;

import * as sdk from "@stellar/stellar-sdk";
import freighterApi from "@stellar/freighter-api";

interface NativeXlmSacManifest {
  asset: string;
  token: { id: string; explorer: string };
  muxedBillingRouter: { id: string; deployTx: string; explorer: string };
  policyVault: { id: string; deployTx: string; explorer: string };
  muxedTenants: Record<string, string>;
  postQuantum: {
    algorithm: string;
    context: string;
    publicKeySha256: string;
  };
  cap88BurstGuard?: {
    strictTestConfig: { maxTxsPerSecond: number; minLedgerGap: number };
    activeConfig: { maxTxsPerSecond: number; minLedgerGap: number };
    strictBurstGuardTx: string;
    activeBurstGuardTx: string;
    verifiedBlock: string;
  };
  smokeTransactions?: Record<string, string>;
}

interface Manifest {
  version?: string;
  network: string;
  rpcUrl: string;
  protocolVersion: number;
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
  postQuantum: {
    algorithm: string;
    context: string;
    publicKeySha256: string;
  };
  smokeTransactions?: Record<string, string>;
  nativeXlmSac?: NativeXlmSacManifest;
}

interface FeedItem {
  kind: "APPROVED" | "BLOCKED" | "PQ_FREEZE" | "PQ_UNFREEZE" | "PQ_VERIFIED";
  scenario: string;
  amountFormatted: string;
  detail: string;
  txHash?: string;
  explorerUrl?: string;
  ledger?: number;
}

const STROOPS = 10_000_000n;
const TESTNET_PASSPHRASE = sdk.Networks.TESTNET;

let manifest: Manifest;
let rpcServer: sdk.rpc.Server;
let walletAddress: string | null = null;
let walletNetwork: string | null = null;
let isVaultFrozen = false;
let localGatewayOnline = false;
let localSandboxEnabled = false;
const liveEvents: FeedItem[] = [];
const seededProofEvents: FeedItem[] = [];

function $(id: string): HTMLElement {
  return document.getElementById(id)!;
}

function escapeHtml(str: string): string {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function midEllipsis(str: string, head = 12, tail = 10): string {
  const s = String(str);
  if (s.length <= head + tail + 3) return s;
  return `${s.slice(0, head)}...${s.slice(-tail)}`;
}

function formatStroops(stroops: bigint | number | string): string {
  const v = BigInt(stroops);
  const whole = v / STROOPS;
  const frac = (v < 0n ? -v : v) % STROOPS;
  const cents = (frac / 100_000n).toString().padStart(2, "0");
  return `$${whole.toString()}.${cents}`;
}

function formatXlmStroops(stroops: bigint | number | string): string {
  return `${formatStroops(stroops).replace(/^\$/, "")} XLM`;
}

function encodeMuxedContract(contractId: string, tenantId: bigint): string {
  const raw = sdk.StrKey.decodeContract(contractId);
  const idBuf = Buffer.alloc(8);
  idBuf.writeBigUInt64BE(tenantId);
  return sdk.StrKey.encodeMuxedContract(Buffer.concat([Buffer.from(raw), idBuf]));
}

function decodeMuxedContract(wAddress: string): { contractId: string; tenantId: bigint } {
  if (!sdk.StrKey.isValidMuxedContract(wAddress)) {
    throw new Error("Not a valid Protocol 30 CAP-84 W... muxed contract address");
  }
  const raw = Buffer.from(sdk.StrKey.decodeMuxedContract(wAddress));
  return {
    contractId: sdk.StrKey.encodeContract(raw.subarray(0, 32)),
    tenantId: raw.subarray(32, 40).readBigUInt64BE(0),
  };
}

function setStatus(msg: string, isError = false) {
  const bar = $("statusBar");
  bar.textContent = msg;
  bar.style.color = isError ? "#fca5a5" : "#38bdf8";
}

function setButtonsBusy(busy: boolean) {
  document.querySelectorAll<HTMLButtonElement>(".action-btn").forEach((b) => {
    b.disabled = busy;
  });
}

async function simulateRead(contractId: string, method: string, args: sdk.xdr.ScVal[] = []): Promise<unknown> {
  const dummyAccount = new sdk.Account(manifest.accounts.admin, "0");
  const contract = new sdk.Contract(contractId);
  const tx = new sdk.TransactionBuilder(dummyAccount, {
    fee: sdk.BASE_FEE,
    networkPassphrase: TESTNET_PASSPHRASE,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();

  const sim = await rpcServer.simulateTransaction(tx);
  if (sdk.rpc.Api.isSimulationError(sim)) {
    throw new Error(sim.error);
  }
  return sim.result?.retval ? sdk.scValToNative(sim.result.retval) : null;
}

async function signAndSubmitViaFreighter(
  contractId: string,
  method: string,
  args: sdk.xdr.ScVal[]
): Promise<{ hash: string; ledger: number; explorerUrl: string }> {
  if (!walletAddress) {
    await connectFreighter();
  }
  if (!walletAddress) {
    throw new Error("Connect Freighter (Testnet) first.");
  }
  if (walletNetwork && !walletNetwork.toUpperCase().includes("TESTNET")) {
    throw new Error(`Freighter is set to ${walletNetwork}. Switch Freighter to Stellar Testnet first.`);
  }

  const account = await rpcServer.getAccount(walletAddress);
  const contract = new sdk.Contract(contractId);
  const tx = new sdk.TransactionBuilder(account, {
    fee: sdk.BASE_FEE,
    networkPassphrase: TESTNET_PASSPHRASE,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();

  const prepared = await rpcServer.prepareTransaction(tx);
  const signed = await freighterApi.signTransaction(prepared.toXDR(), {
    networkPassphrase: TESTNET_PASSPHRASE,
    address: walletAddress,
  });
  if (signed.error || !signed.signedTxXdr) {
    throw new Error(signed.error?.message || "Freighter rejected transaction signature.");
  }

  const signedTx = sdk.TransactionBuilder.fromXDR(signed.signedTxXdr, TESTNET_PASSPHRASE);
  const sent = await rpcServer.sendTransaction(signedTx);
  if (sent.status === "ERROR") {
    throw new Error(`RPC rejected tx: ${JSON.stringify(sent.errorResult)}`);
  }

  for (let i = 0; i < 40; i++) {
    const res = await rpcServer.getTransaction(sent.hash);
    if (res.status === "SUCCESS") {
      return {
        hash: sent.hash,
        ledger: res.ledger,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sent.hash}`,
      };
    }
    if (res.status === "FAILED") {
      throw new Error(`Transaction failed on-chain (${sent.hash})`);
    }
    await new Promise((r) => setTimeout(r, 1200));
  }
  throw new Error(`Timed out confirming tx ${sent.hash}`);
}

async function connectFreighter() {
  try {
    setStatus("Checking Freighter / Varial browser wallet...");
    const conn = await freighterApi.isConnected();
    if (!conn.isConnected) {
      setStatus("Freighter / Varial wallet not detected. Install Freighter (freighter.app) — zero-wallet Attack Sim & live RPC remain active.", true);
      return;
    }
    const access = await freighterApi.requestAccess();
    if (access.error || !access.address) {
      setStatus(`Freighter access denied: ${access.error?.message || "user declined"}`, true);
      return;
    }
    walletAddress = access.address;
    const net = await freighterApi.getNetworkDetails();
    walletNetwork = net.network || "UNKNOWN";

    const btn = $("btnConnectWallet");
    btn.classList.add("connected");
    btn.textContent = `${midEllipsis(walletAddress, 6, 5)} (${walletNetwork})`;

    await refreshWalletDetails();
    if (!walletNetwork.toUpperCase().includes("TESTNET")) {
      setStatus(`Warning: Freighter network is ${walletNetwork}. Switch to TESTNET to sign demo transactions.`, true);
    } else {
      setStatus(`Connected Freighter on Stellar Testnet: ${walletAddress}`);
    }
  } catch (err) {
    setStatus(`Freighter error: ${err instanceof Error ? err.message : String(err)}`, true);
  }
}

async function refreshWalletDetails() {
  if (!walletAddress) return;
  try {
    const bal = (await simulateRead(manifest.contracts.demoUsd.id, "balance", [
      new sdk.Address(walletAddress).toScVal(),
    ])) as bigint;
    $("walletBalanceTag").textContent = `Wallet: ${formatStroops(bal)} dUSD`;

    const isAdmin = walletAddress === manifest.accounts.admin;
    $("adminRoleHint").innerHTML = isAdmin
      ? `<strong>Admin Wallet Active:</strong> Connected as vault admin <code>${escapeHtml(midEllipsis(walletAddress, 6, 6))}</code>. Click below to sign on-chain policy updates via Freighter.`
      : `<strong>Non-Admin Wallet:</strong> Connected as <code>${escapeHtml(midEllipsis(walletAddress, 6, 6))}</code>. Vault admin is <code>${escapeHtml(midEllipsis(manifest.accounts.admin, 6, 6))}</code>. Use <strong>Judge Try-It</strong> to mint &amp; deposit, or copy the CLI command below.`;
  } catch {
    $("walletBalanceTag").textContent = `Wallet: ${midEllipsis(walletAddress, 6, 5)}`;
  }
}

function renderActivityFeed() {
  const all = [...liveEvents, ...seededProofEvents];
  const feed = $("activityFeed");
  if (!all.length) {
    feed.innerHTML = `<div class="empty">No events yet.</div>`;
    return;
  }
  feed.innerHTML = all
    .map((a) => {
      const kindLabel = a.kind.replace("_", " ");
      const pillLabel =
        a.amountFormatted && !a.amountFormatted.toUpperCase().startsWith(kindLabel)
          ? `${kindLabel} • ${a.amountFormatted}`
          : a.amountFormatted || kindLabel;
      return `
      <div class="event-row ${escapeHtml(a.kind)}">
        <div class="event-top">
          <span>${escapeHtml(a.scenario)}</span>
          <span class="pill ${escapeHtml(a.kind)}">${escapeHtml(pillLabel)}</span>
        </div>
        <div class="event-detail">${escapeHtml(a.detail)}</div>
        <div class="event-links">
          ${a.txHash && a.explorerUrl ? `<a href="${escapeHtml(a.explorerUrl)}" target="_blank" rel="noreferrer">Tx: ${escapeHtml(a.txHash.slice(0, 18))}...</a>` : "<span>On-chain guardrail simulation (0 funds moved)</span>"}
          ${a.ledger ? `<span>Ledger #${escapeHtml(String(a.ledger))}</span>` : ""}
        </div>
      </div>`;
    })
    .join("");
}

async function refreshOnChainState() {
  const [vaultRaw, policyRaw, routerRaw, treasuryBal, tenantIds] = await Promise.all([
    simulateRead(manifest.contracts.policyVault.id, "get_status") as Promise<{
      admin: string;
      token: string;
      frozen: boolean;
      pq_nonce: bigint;
      pq_pubkey_sha256?: Uint8Array;
      total_approved_txs: bigint;
      total_spent: bigint;
      vault_balance: bigint;
    }>,
    simulateRead(manifest.contracts.policyVault.id, "get_agent_policy", [
      new sdk.Address(manifest.accounts.agent).toScVal(),
    ]) as Promise<{
      max_per_tx: bigint;
      window_limit: bigint;
      window_spent: bigint;
      whitelist: string[];
      active: boolean;
    } | null>,
    simulateRead(manifest.contracts.muxedBillingRouter.id, "get_summary") as Promise<{
      total_settled: bigint;
      total_tx_count: bigint;
      tenant_count: number;
    }>,
    simulateRead(manifest.contracts.demoUsd.id, "balance", [
      new sdk.Address(manifest.accounts.treasury).toScVal(),
    ]) as Promise<bigint>,
    simulateRead(manifest.contracts.muxedBillingRouter.id, "get_tenant_ids") as Promise<bigint[]>,
  ]);

  isVaultFrozen = Boolean(vaultRaw.frozen);
  $("kpiBalance").textContent = formatStroops(vaultRaw.vault_balance);
  $("kpiSpent").textContent = `Total settled: ${formatStroops(vaultRaw.total_spent)} (${String(vaultRaw.total_approved_txs)} txs)`;
  $("kpiTreasury").textContent = formatStroops(treasuryBal);
  $("kpiTenants").textContent = `Tenants attributed: ${routerRaw.tenant_count} • Total txs: ${String(routerRaw.total_tx_count)}`;
  $("kpiNonce").textContent = `#${String(vaultRaw.pq_nonce)}`;
  const pqHex = vaultRaw.pq_pubkey_sha256
    ? Buffer.from(vaultRaw.pq_pubkey_sha256).toString("hex")
    : manifest.postQuantum.publicKeySha256;
  $("kpiPqHash").textContent = `Key SHA-256: ${pqHex.slice(0, 16)}...`;

  const badge = $("vaultStateBadge");
  const pqBtnLabel = $("pqBtnLabel");
  if (isVaultFrozen) {
    badge.className = "badge frozen";
    badge.textContent = "PQ FROZEN (ML-DSA-65)";
    if (pqBtnLabel) pqBtnLabel.textContent = "5. Unfreeze Vault (ML-DSA-65)";
  } else {
    badge.className = "badge ok";
    badge.textContent = "VAULT ACTIVE";
    if (pqBtnLabel) pqBtnLabel.textContent = "5. Activate ML-DSA-65 Kill-Switch";
  }

  if (policyRaw) {
    const remaining =
      policyRaw.window_limit > policyRaw.window_spent
        ? policyRaw.window_limit - policyRaw.window_spent
        : 0n;
    $("kpiRemaining").textContent = formatStroops(remaining);
    $("kpiCaps").textContent = `Per-tx cap: ${formatStroops(policyRaw.max_per_tx)} • 24h: ${formatStroops(policyRaw.window_limit)}`;
    $("statPerTx").textContent = formatStroops(policyRaw.max_per_tx);
    $("statUsed").textContent = `${formatStroops(policyRaw.window_spent)} / ${formatStroops(policyRaw.window_limit)}`;
    const pct = Math.min(
      100,
      Math.round((Number(policyRaw.window_spent) / Math.max(1, Number(policyRaw.window_limit))) * 100)
    );
    $("budgetBar").style.width = `${pct}%`;

    const wlInput = $("inputWhitelist") as HTMLInputElement;
    if (!wlInput.value && policyRaw.whitelist?.length) {
      wlInput.value = policyRaw.whitelist[0];
    }
  }

  // Render CAP-84 multi-tenant ledgers
  const rows: string[] = [];
  for (const id of tenantIds) {
    const ledger = (await simulateRead(manifest.contracts.muxedBillingRouter.id, "get_tenant_ledger", [
      sdk.nativeToScVal(id, { type: "u64" }),
    ])) as {
      tenant_id: bigint;
      total_received: bigint;
      tx_count: bigint;
      last_service: string;
    } | null;
    if (ledger) {
      const wAddr = encodeMuxedContract(manifest.contracts.muxedBillingRouter.id, ledger.tenant_id);
      rows.push(`
        <tr>
          <td class="mono">#${escapeHtml(String(ledger.tenant_id))}</td>
          <td class="mono"><span title="${escapeHtml(wAddr)}">${escapeHtml(midEllipsis(wAddr, 14, 12))}</span></td>
          <td class="mono">${escapeHtml(formatStroops(ledger.total_received))}</td>
          <td class="mono">${escapeHtml(String(ledger.tx_count))}</td>
          <td class="mono">${escapeHtml(ledger.last_service)}</td>
        </tr>`);
    }
  }
  $("tenantsBody").innerHTML = rows.length
    ? rows.join("")
    : `<tr><td colspan="5" class="empty">No tenant payments yet.</td></tr>`;

  if (walletAddress) {
    await refreshWalletDetails();
  }

  // Live direct Soroban RPC read for Official Native XLM SAC v2.1 rail + CAP-88 Burst Guard
  if (manifest.nativeXlmSac) {
    try {
      const xlm = manifest.nativeXlmSac;
      const [xlmVaultRaw, xlmRouterRaw, xlmBurstRaw] = await Promise.all([
        simulateRead(xlm.policyVault.id, "get_status") as Promise<{
          vault_balance: bigint;
          total_spent: bigint;
          total_approved_txs: bigint;
          pq_nonce: bigint;
          frozen: boolean;
        }>,
        simulateRead(xlm.muxedBillingRouter.id, "get_summary") as Promise<{
          total_settled: bigint;
          total_tx_count: bigint;
          tenant_count: number;
        }>,
        simulateRead(xlm.policyVault.id, "get_burst_guard", [
          new sdk.Address(manifest.accounts.agent).toScVal(),
        ]) as Promise<{
          max_txs_per_second: number;
          min_ledger_gap: number;
          total_agent_txs: bigint;
        } | null>,
      ]);
      $("xlmVaultBal").textContent = formatXlmStroops(xlmVaultRaw.vault_balance);
      $("xlmRouterSettled").textContent = `${formatXlmStroops(xlmRouterRaw.total_settled)} (${String(xlmRouterRaw.total_tx_count)} txs)`;
      $("xlmBurstCfg").textContent = xlmBurstRaw
        ? `max ${xlmBurstRaw.max_txs_per_second}/s • gap ${xlmBurstRaw.min_ledger_gap}`
        : "CAP-88 Active";
      $("xlmPqNonce").textContent = `#${String(xlmVaultRaw.pq_nonce)} (${xlmVaultRaw.frozen ? "FROZEN" : "ACTIVE"})`;
      const links: string[] = [
        `<a href="${escapeHtml(xlm.token.explorer)}" target="_blank" rel="noreferrer">Native XLM SAC</a>`,
        `<a href="${escapeHtml(xlm.policyVault.explorer)}" target="_blank" rel="noreferrer">XLM PolicyVault (${escapeHtml(midEllipsis(xlm.policyVault.id, 6, 5))})</a>`,
        `<a href="${escapeHtml(xlm.muxedBillingRouter.explorer)}" target="_blank" rel="noreferrer">XLM Router (${escapeHtml(midEllipsis(xlm.muxedBillingRouter.id, 6, 5))})</a>`,
      ];
      if (xlm.smokeTransactions?.deposit50Xlm) {
        links.push(
          `<a href="https://stellar.expert/explorer/testnet/tx/${escapeHtml(xlm.smokeTransactions.deposit50Xlm)}" target="_blank" rel="noreferrer">50 XLM Deposit Tx</a>`
        );
      }
      if (xlm.cap88BurstGuard?.strictBurstGuardTx) {
        links.push(
          `<a href="https://stellar.expert/explorer/testnet/tx/${escapeHtml(xlm.cap88BurstGuard.strictBurstGuardTx)}" target="_blank" rel="noreferrer">CAP-88 Guard Tx (${escapeHtml(xlm.cap88BurstGuard.verifiedBlock)})</a>`
        );
      }
      $("xlmProofLinks").innerHTML = links.join(" • ");
    } catch {
      $("xlmProofLinks").textContent = "Native XLM SAC RPC state temporarily unavailable; click Refresh Live State.";
    }
  }
}

function updateCap84Codec() {
  const cInput = ($("codecContract") as HTMLInputElement).value.trim();
  const tInput = ($("codecTenant") as HTMLInputElement).value.trim();
  const out = $("codecWOutput");
  try {
    if (!sdk.StrKey.isValidContract(cInput)) {
      out.textContent = "Enter a valid Soroban C... contract ID.";
      return;
    }
    if (!/^\d+$/.test(tInput)) {
      out.textContent = "Tenant ID must be an unsigned u64 integer.";
      return;
    }
    const wAddr = encodeMuxedContract(cInput, BigInt(tInput));
    out.textContent = wAddr;
  } catch (err) {
    out.textContent = err instanceof Error ? err.message : String(err);
  }
}

function updateCap84Decoder() {
  const wVal = ($("codecDecodeInput") as HTMLInputElement).value.trim();
  const out = $("codecDecodeOut");
  if (!wVal) {
    out.textContent = "Paste a W... address above to extract C-address + u64 tenant ID.";
    return;
  }
  try {
    const decoded = decodeMuxedContract(wVal);
    out.textContent = `Contract C-Address: ${decoded.contractId}\nTenant ID (u64)   : ${decoded.tenantId.toString()}`;
  } catch (err) {
    out.textContent = err instanceof Error ? err.message : String(err);
  }
}

function buildCliPolicyCommand(): string {
  const perTx = BigInt(Math.round(Number(($("inputPerTx") as HTMLInputElement).value || "5") * 1e7));
  const win = BigInt(Math.round(Number(($("inputWindow") as HTMLInputElement).value || "20") * 1e7));
  const wl = ($("inputWhitelist") as HTMLInputElement).value.trim() || manifest.contracts.muxedBillingRouter.id;
  return `stellar contract invoke --id ${manifest.contracts.policyVault.id} --network testnet --source admin -- set_agent_policy --agent ${manifest.accounts.agent} --max_per_tx ${perTx} --window_limit ${win} --window_ledgers 17280 --expires_at_ledger 9999999 --whitelist '["${wl}"]' --active true`;
}

function parseContractErrorCode(rawError: string): number | null {
  const match = rawError.match(/Error\(Contract,\s*#(\d+)\)/);
  return match ? Number(match[1]) : null;
}

const VAULT_ERROR_NAMES: Record<number, { name: string; desc: string }> = {
  1: { name: "VaultFrozen", desc: "Vault is locked by CAP-87 ML-DSA-65 post-quantum kill-switch." },
  2: { name: "PolicyNotFound", desc: "Caller has no registered agent policy on PolicyVault." },
  3: { name: "PolicyInactive", desc: "Agent session key has been revoked." },
  4: { name: "PolicyExpired", desc: "Agent policy expiration ledger has passed." },
  5: { name: "InvalidAmount", desc: "Payment amount must be strictly positive." },
  6: { name: "ExceedsPerTxLimit", desc: "Requested amount exceeds the agent's on-chain per-transaction ceiling." },
  7: { name: "ExceedsWindowLimit", desc: "Requested amount exceeds the rolling 24h budget window." },
  8: { name: "MerchantNotWhitelisted", desc: "Destination address is not in the agent's on-chain merchant whitelist." },
  9: { name: "InsufficientVaultBalance", desc: "Vault balance is lower than requested payment." },
  13: { name: "SubSecondBurstLimitExceeded", desc: "CAP-88 same-second sub-second burst ceiling exceeded (AI retry storm blocked)." },
  14: { name: "CooldownLedgerNotElapsed", desc: "CAP-88 minimum ledger cooldown gap between consecutive payments not elapsed." },
};

const ROUTER_ERROR_NAMES: Record<number, { name: string; desc: string }> = {
  1: { name: "InvalidAmount", desc: "Settlement amount must be strictly positive." },
  2: { name: "WrongDestinationContract", desc: "Muxed destination does not match MuxedBillingRouter." },
  3: { name: "MissingMuxedTenantId", desc: "CAP-84 W... address is missing u64 tenant ID." },
  4: { name: "InsufficientRouterBalance", desc: "Router contract balance is insufficient to sweep." },
  6: { name: "UnauthorizedCaller", desc: "Caller is not in MuxedBillingRouter's AuthorizedVault allowlist." },
};

async function runLiveRpcGuardrailSim(scenario: "valid" | "nativeXlm" | "overlimit" | "injection" | "rogueRouter") {
  setButtonsBusy(true);
  const t0 = performance.now();
  try {
    const w1001 = encodeMuxedContract(manifest.contracts.muxedBillingRouter.id, 1001n);
    let sourcePublicKey = manifest.accounts.agent;
    let contractId = manifest.contracts.policyVault.id;
    let method = "execute_payment";
    let args: sdk.xdr.ScVal[] = [];
    let label = "";
    let amountFormatted = "$0.50";
    let errorMap = VAULT_ERROR_NAMES;
    let isXlmRail = false;

    if (scenario === "valid") {
      label = "Live RPC Sim: Valid x402 ($0.50 dUSD -> Tenant #1001 W...)";
      amountFormatted = "$0.50";
      args = [
        new sdk.Address(manifest.accounts.agent).toScVal(),
        sdk.Address.fromString(w1001).toScVal(),
        sdk.nativeToScVal(5_000_000n, { type: "i128" }),
        sdk.xdr.ScVal.scvSymbol("risk"),
        sdk.xdr.ScVal.scvBool(true),
      ];
      setStatus("Simulating valid $0.50 CAP-84 cross-contract payment on Stellar Testnet RPC...");
    } else if (scenario === "nativeXlm" && manifest.nativeXlmSac) {
      isXlmRail = true;
      contractId = manifest.nativeXlmSac.policyVault.id;
      const xlmW1001 = encodeMuxedContract(manifest.nativeXlmSac.muxedBillingRouter.id, 1001n);
      label = "Live RPC Sim: Official Native XLM SAC (0.50 XLM -> Tenant #1001 W...)";
      amountFormatted = "0.50 XLM";
      args = [
        new sdk.Address(manifest.accounts.agent).toScVal(),
        sdk.Address.fromString(xlmW1001).toScVal(),
        sdk.nativeToScVal(5_000_000n, { type: "i128" }),
        sdk.xdr.ScVal.scvSymbol("xlm_sim"),
        sdk.xdr.ScVal.scvBool(true),
      ];
      setStatus("Simulating 0.50 XLM through Official Native XLM SAC -> PolicyVault v2.1 -> MuxedBillingRouter v2.1...");
    } else if (scenario === "overlimit") {
      label = "Live RPC Attack Sim: Over-Limit ($10.00 > $5.00 cap)";
      amountFormatted = "$10.00";
      args = [
        new sdk.Address(manifest.accounts.agent).toScVal(),
        sdk.Address.fromString(w1001).toScVal(),
        sdk.nativeToScVal(100_000_000n, { type: "i128" }),
        sdk.xdr.ScVal.scvSymbol("premium"),
        sdk.xdr.ScVal.scvBool(true),
      ];
      setStatus("Sending live $10.00 over-limit attack to Stellar Testnet PolicyVault v2...");
    } else if (scenario === "injection") {
      label = "Live RPC Attack Sim: Prompt Injection -> Attacker G...";
      amountFormatted = "$1.00";
      args = [
        new sdk.Address(manifest.accounts.agent).toScVal(),
        sdk.Address.fromString(manifest.accounts.attacker).toScVal(),
        sdk.nativeToScVal(10_000_000n, { type: "i128" }),
        sdk.xdr.ScVal.scvSymbol("exfil"),
        sdk.xdr.ScVal.scvBool(false),
      ];
      setStatus("Sending live prompt-injection transfer toward unwhitelisted attacker on Testnet...");
    } else {
      sourcePublicKey = manifest.accounts.attacker;
      contractId = manifest.contracts.muxedBillingRouter.id;
      method = "settle_received";
      errorMap = ROUTER_ERROR_NAMES;
      label = "Live RPC Attack Sim: Rogue Caller -> MuxedBillingRouter v2";
      amountFormatted = "$1.00";
      args = [
        new sdk.Address(manifest.accounts.attacker).toScVal(),
        new sdk.Address(manifest.accounts.agent).toScVal(),
        sdk.Address.fromString(w1001).toScVal(),
        sdk.nativeToScVal(10_000_000n, { type: "i128" }),
        sdk.xdr.ScVal.scvSymbol("spoof"),
      ];
      setStatus("Sending unauthorized settle_received call to Stellar Testnet MuxedBillingRouter v2...");
    }

    const dummyAccount = new sdk.Account(sourcePublicKey, "0");
    const contract = new sdk.Contract(contractId);
    const tx = new sdk.TransactionBuilder(dummyAccount, {
      fee: sdk.BASE_FEE,
      networkPassphrase: TESTNET_PASSPHRASE,
    })
      .addOperation(contract.call(method, ...args))
      .setTimeout(30)
      .build();

    const sim = await rpcServer.simulateTransaction(tx);
    const elapsedMs = Math.round(performance.now() - t0);
    const ledger = "latestLedger" in sim ? Number(sim.latestLedger) : undefined;

    if (sdk.rpc.Api.isSimulationError(sim)) {
      const code = parseContractErrorCode(sim.error);
      const mapped = code !== null ? errorMap[code] : undefined;
      const errTitle = mapped ? `${mapped.name} (#${code})` : `Contract Rejected${code !== null ? ` (#${code})` : ""}`;
      const detail = mapped
        ? `${errTitle}: ${mapped.desc} [Live Testnet Soroban VM verdict in ${elapsedMs}ms — 0 funds moved]`
        : `${sim.error.slice(0, 180)} [${elapsedMs}ms]`;
      liveEvents.unshift({
        kind: "BLOCKED",
        scenario: label,
        amountFormatted,
        detail,
        ledger,
      });
      renderActivityFeed();
      setStatus(`Live Testnet RPC blocked attack with ${errTitle} at ledger #${ledger ?? "?"} (${elapsedMs}ms).`);
    } else {
      const retval = sim.result?.retval ? (sdk.scValToNative(sim.result.retval) as bigint) : null;
      const remStr = retval !== null ? (isXlmRail ? formatXlmStroops(retval) : formatStroops(retval)) : "OK";
      const railDesc = isXlmRail
        ? "Official Native XLM SAC -> PolicyVault v2.1 -> MuxedBillingRouter v2.1"
        : "PolicyVault v2.1 -> DemoUSD -> MuxedBillingRouter v2.1";
      liveEvents.unshift({
        kind: "APPROVED",
        scenario: label,
        amountFormatted,
        detail: `Live Testnet Soroban VM approved cross-contract ${railDesc} dry-run. Simulated remaining 24h budget: ${remStr} (${elapsedMs}ms, 0 gas spent).`,
        ledger,
      });
      renderActivityFeed();
      setStatus(`Live Testnet RPC dry-run passed at ledger #${ledger ?? "?"} (${elapsedMs}ms) — remaining 24h budget: ${remStr}.`);
    }
  } catch (err) {
    setStatus(`Simulation RPC error: ${err instanceof Error ? err.message : String(err)}`, true);
  } finally {
    setButtonsBusy(false);
  }
}

async function detectLocalGateway() {
  // Only probe local gateway API when actually served from the gateway port (avoids 404 console noise on static GitHub Pages)
  const isLocalGatewayHost =
    (window.location.hostname === "127.0.0.1" || window.location.hostname === "localhost") &&
    window.location.port === "18801";
  if (!isLocalGatewayHost) return;

  try {
    const res = await fetch("./api/health", { signal: AbortSignal.timeout(1200) });
    if (!res.ok) return;
    const data = (await res.json()) as { ok?: boolean; sandboxEnabled?: boolean; custodyMode?: string };
    if (data.ok) {
      localGatewayOnline = true;
      localSandboxEnabled = Boolean(data.sandboxEnabled);
      $("rpcModeBadge").textContent = localSandboxEnabled ? "LOCAL GATEWAY + RPC" : "STRICT ZERO-KEY GATEWAY";
      if (localSandboxEnabled) {
        $("tabBtnSandbox").classList.remove("hidden");
      }
    }
  } catch {
    // Stay cleanly in Direct Soroban RPC mode
  }
}

async function runSandboxAction(kind: string) {
  if (!localGatewayOnline || !localSandboxEnabled) return;
  const tenantId = ($("tenantSelect") as HTMLSelectElement).value;
  setButtonsBusy(true);
  try {
    if (kind === "risk" || kind === "audit" || kind === "overlimit") {
      const svcMap: Record<string, string> = {
        risk: "risk-check",
        audit: "audit-snippet",
        overlimit: "premium-feed",
      };
      setStatus(`Executing non-custodial x402 flow (${svcMap[kind]}) on Stellar Testnet...`);
      const res = await fetch("./api/console/demo/pay", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ service: svcMap[kind], tenantId }),
      });
      const json = (await res.json()) as {
        settlementStatus: number;
        result: { receipt?: { txHash: string; explorerUrl: string; ledger: number; amountFormatted: string }; errorName?: string; errorCode?: number; reason?: string };
      };
      if (json.settlementStatus === 200 && json.result.receipt) {
        liveEvents.unshift({
          kind: "APPROVED",
          scenario: `x402 /api/v1/${svcMap[kind]} (Tenant #${tenantId})`,
          amountFormatted: json.result.receipt.amountFormatted,
          detail: "Non-custodial SorobanAuthorizationEntry settled via CAP-84 W-Address.",
          txHash: json.result.receipt.txHash,
          explorerUrl: json.result.receipt.explorerUrl,
          ledger: json.result.receipt.ledger,
        });
      } else {
        liveEvents.unshift({
          kind: "BLOCKED",
          scenario: `x402 /api/v1/${svcMap[kind]}`,
          amountFormatted: kind === "overlimit" ? "$10.00" : "$0.50",
          detail: `${json.result.errorName} (#${json.result.errorCode ?? "?"}): ${json.result.reason}`,
        });
      }
    } else if (kind === "injection") {
      setStatus("Simulating prompt injection toward unwhitelisted attacker address...");
      const res = await fetch("./api/console/demo/attack-injection", { method: "POST" });
      const json = (await res.json()) as { result: { errorName?: string; errorCode?: number; errorMessage?: string } };
      liveEvents.unshift({
        kind: "BLOCKED",
        scenario: "Prompt Injection -> Unwhitelisted Attacker",
        amountFormatted: "$1.00",
        detail: `${json.result.errorName} (#${json.result.errorCode ?? "?"}): ${json.result.errorMessage}`,
      });
    } else if (kind === "pq") {
      const ep = isVaultFrozen ? "./api/console/demo/pq-unfreeze" : "./api/console/demo/pq-freeze";
      setStatus("Verifying NIST FIPS 204 ML-DSA-65 signature via Protocol 30 CAP-87...");
      const res = await fetch(ep, { method: "POST" });
      const json = (await res.json()) as { action: string; txHash: string; explorerUrl: string; ledger: number; usedNonce: string; nextNonce: string };
      liveEvents.unshift({
        kind: json.action === "freeze" ? "PQ_FREEZE" : "PQ_UNFREEZE",
        scenario: json.action === "freeze" ? "CAP-87 ML-DSA-65 Emergency Kill-Switch" : "CAP-87 ML-DSA-65 Unfreeze",
        amountFormatted: "$0.00",
        detail: `Verified ML-DSA-65 signature (nonce ${json.usedNonce} -> ${json.nextNonce}).`,
        txHash: json.txHash,
        explorerUrl: json.explorerUrl,
        ledger: json.ledger,
      });
    }
    renderActivityFeed();
    await refreshOnChainState();
    setStatus("Synced live with Stellar Testnet.");
  } catch (err) {
    setStatus(`Action failed: ${err instanceof Error ? err.message : String(err)}`, true);
  } finally {
    setButtonsBusy(false);
  }
}

async function bootstrap() {
  // Load bundled public Testnet deployment manifest & latest E2E verification proofs
  const [mRes, rRes, xlmProofRes] = await Promise.all([
    fetch("./data/testnet.json"),
    fetch("./data/latest-e2e-report.json").catch(() => null),
    fetch("./data/native-xlm-sac-proof.json").catch(() => null),
  ]);
  manifest = (await mRes.json()) as Manifest;
  rpcServer = new sdk.rpc.Server(manifest.rpcUrl);

  // Render contracts panel (Dual-Asset: Official Native XLM SAC + DemoUSD)
  const contractEntries: Array<[string, { id: string; explorer: string }]> = [
    ["PolicyVault v2.1 (dUSD)", manifest.contracts.policyVault],
    ["BillingRouter v2.1 (dUSD)", manifest.contracts.muxedBillingRouter],
    ["DemoUSD (SEP-41)", manifest.contracts.demoUsd],
  ];
  if (manifest.nativeXlmSac) {
    contractEntries.push(
      ["Native XLM SAC (Official)", manifest.nativeXlmSac.token],
      ["PolicyVault v2.1 (XLM)", manifest.nativeXlmSac.policyVault],
      ["BillingRouter v2.1 (XLM)", manifest.nativeXlmSac.muxedBillingRouter]
    );
  }
  $("contractsList").innerHTML = contractEntries
    .map(
      ([name, c]) => `
      <div class="contract-item">
        <span>${name}</span>
        <a href="${escapeHtml(c.explorer)}" title="${escapeHtml(c.id)}" target="_blank" rel="noreferrer">${escapeHtml(midEllipsis(c.id, 10, 8))}</a>
      </div>`
    )
    .join("");

  // Seed verified Testnet proof stream (Official Native XLM SAC + DemoUSD)
  if (xlmProofRes && xlmProofRes.ok) {
    const xlmProof = (await xlmProofRes.json()) as {
      steps?: Array<{ step: string; status: number; txHash?: string; explorerUrl?: string; verdict?: string }>;
    };
    for (const st of (xlmProof.steps || []).slice(0, 2)) {
      if (st.txHash && st.explorerUrl) {
        seededProofEvents.push({
          kind: "APPROVED",
          scenario: `Official Native XLM SAC • ${st.step}`,
          amountFormatted: "NATIVE XLM",
          detail: "Non-custodial external agent process settled real Testnet XLM via official SAC + CAP-84 W-Address.",
          txHash: st.txHash,
          explorerUrl: st.explorerUrl,
        });
      }
    }
  }
  if (manifest.smokeTransactions?.cap87KeyRotate) {
    seededProofEvents.push({
      kind: "PQ_VERIFIED",
      scenario: "CAP-87 ML-DSA-65 Post-Quantum Key Rotation (v2.1)",
      amountFormatted: "$0.00",
      detail: "Rotated active NIST FIPS 204 ML-DSA-65 key on-chain via rotate_pq_key (nonce 0 -> 1).",
      txHash: manifest.smokeTransactions.cap87KeyRotate,
      explorerUrl: `https://stellar.expert/explorer/testnet/tx/${manifest.smokeTransactions.cap87KeyRotate}`,
    });
  }
  if (rRes && rRes.ok) {
    const report = (await rRes.json()) as { scenarios?: Array<{ step: string; outcome: string; txOrCode: string }> };
    for (const sc of report.scenarios || []) {
      const isHash = /^[0-9a-f]{64}$/i.test(sc.txOrCode);
      const kind: FeedItem["kind"] = sc.outcome.includes("BLOCKED")
        ? "BLOCKED"
        : sc.outcome.includes("VERIFIED")
          ? "PQ_VERIFIED"
          : "APPROVED";
      seededProofEvents.push({
        kind,
        scenario: sc.step,
        amountFormatted: sc.outcome,
        detail: isHash ? "Verified live Stellar Testnet Protocol 30 transaction." : `Enforced on-chain: ${sc.txOrCode}`,
        txHash: isHash ? sc.txOrCode : undefined,
        explorerUrl: isHash ? `https://stellar.expert/explorer/testnet/tx/${sc.txOrCode}` : undefined,
      });
    }
  }
  renderActivityFeed();

  // Initialize CAP-84 interactive codec
  ($("codecContract") as HTMLInputElement).value = manifest.contracts.muxedBillingRouter.id;
  updateCap84Codec();
  ($("codecContract") as HTMLInputElement).addEventListener("input", updateCap84Codec);
  ($("codecTenant") as HTMLInputElement).addEventListener("input", updateCap84Codec);
  ($("codecDecodeInput") as HTMLInputElement).addEventListener("input", updateCap84Decoder);

  $("btnCopyW").addEventListener("click", async () => {
    const val = $("codecWOutput").textContent || "";
    if (val.startsWith("W")) {
      await navigator.clipboard.writeText(val).catch(() => {});
      setStatus(`Copied CAP-84 W-Address: ${midEllipsis(val, 14, 12)}`);
    }
  });
  $("btnDecodeSample").addEventListener("click", () => {
    const val = $("codecWOutput").textContent || "";
    ($("codecDecodeInput") as HTMLInputElement).value = val;
    updateCap84Decoder();
  });

  // Tab switching
  document.querySelectorAll<HTMLButtonElement>(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab!;
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $(`panel-${target}`).classList.add("active");
    });
  });

  // Zero-wallet live Testnet Soroban RPC guardrail simulator (5 live RPC triggers)
  $("btnSimValid").addEventListener("click", () => runLiveRpcGuardrailSim("valid"));
  $("btnSimNativeXlm").addEventListener("click", () => runLiveRpcGuardrailSim("nativeXlm"));
  $("btnSimOverlimit").addEventListener("click", () => runLiveRpcGuardrailSim("overlimit"));
  $("btnSimInjection").addEventListener("click", () => runLiveRpcGuardrailSim("injection"));
  $("btnSimRogueRouter").addEventListener("click", () => runLiveRpcGuardrailSim("rogueRouter"));

  // Freighter Wallet Connect & Judge 1-Click Try-It
  $("btnConnectWallet").addEventListener("click", connectFreighter);

  $("btnJudgeMint").addEventListener("click", async () => {
    setButtonsBusy(true);
    try {
      if (!walletAddress) await connectFreighter();
      if (!walletAddress) return;
      const signer = walletAddress;
      setStatus("Preparing DemoUSD.faucet_mint(10 dUSD) for Freighter signature...");
      const res = await signAndSubmitViaFreighter(manifest.contracts.demoUsd.id, "faucet_mint", [
        new sdk.Address(signer).toScVal(),
        sdk.nativeToScVal(10n * STROOPS, { type: "i128" }),
      ]);
      liveEvents.unshift({
        kind: "APPROVED",
        scenario: "Freighter Judge Try-It: Mint 10 dUSD",
        amountFormatted: "$10.00",
        detail: `Minted 10.00 dUSD to ${midEllipsis(signer, 6, 6)} on Stellar Testnet.`,
        txHash: res.hash,
        explorerUrl: res.explorerUrl,
        ledger: res.ledger,
      });
      renderActivityFeed();
      await refreshOnChainState();
      setStatus(`Minted 10 dUSD! Confirmed at ledger #${res.ledger}.`);
    } catch (err) {
      setStatus(err instanceof Error ? err.message : String(err), true);
    } finally {
      setButtonsBusy(false);
    }
  });

  $("btnJudgeDeposit").addEventListener("click", async () => {
    setButtonsBusy(true);
    try {
      if (!walletAddress) await connectFreighter();
      if (!walletAddress) return;
      const signer = walletAddress;
      setStatus("Preparing PolicyVault.deposit(10 dUSD) for Freighter signature...");
      const res = await signAndSubmitViaFreighter(manifest.contracts.policyVault.id, "deposit", [
        new sdk.Address(signer).toScVal(),
        sdk.nativeToScVal(10n * STROOPS, { type: "i128" }),
      ]);
      liveEvents.unshift({
        kind: "APPROVED",
        scenario: "Freighter Judge Try-It: Deposit 10 dUSD to PolicyVault",
        amountFormatted: "$10.00",
        detail: `Deposited 10.00 dUSD from ${midEllipsis(signer, 6, 6)} into PolicyVault.`,
        txHash: res.hash,
        explorerUrl: res.explorerUrl,
        ledger: res.ledger,
      });
      renderActivityFeed();
      await refreshOnChainState();
      setStatus(`Deposited 10 dUSD into PolicyVault at ledger #${res.ledger}!`);
    } catch (err) {
      setStatus(err instanceof Error ? err.message : String(err), true);
    } finally {
      setButtonsBusy(false);
    }
  });

  $("btnAddToken").addEventListener("click", async () => {
    try {
      const conn = await freighterApi.isConnected();
      if (!conn.isConnected) {
        setStatus("Freighter extension not detected. Install Freighter from freighter.app to add DemoUSD.", true);
        return;
      }
      const res = await freighterApi.addToken({
        contractId: manifest.contracts.demoUsd.id,
        networkPassphrase: TESTNET_PASSPHRASE,
      });
      if (res.error) throw new Error(res.error.message);
      setStatus("Added DemoUSD (SEP-41) to Freighter asset list.");
    } catch (err) {
      setStatus(err instanceof Error ? err.message : String(err), true);
    }
  });

  $("btnRefreshRpc").addEventListener("click", async () => {
    setButtonsBusy(true);
    try {
      setStatus("Querying Stellar Testnet Soroban RPC...");
      await refreshOnChainState();
      setStatus("Live Testnet state refreshed directly from Soroban RPC.");
    } catch (err) {
      setStatus(err instanceof Error ? err.message : String(err), true);
    } finally {
      setButtonsBusy(false);
    }
  });

  // Policy Admin actions
  $("btnUpdatePolicy").addEventListener("click", async () => {
    if (!walletAddress) await connectFreighter();
    if (!walletAddress) return;
    if (walletAddress !== manifest.accounts.admin) {
      setStatus(
        `Connected wallet is not vault admin (${midEllipsis(manifest.accounts.admin, 6, 6)}). Click 'Copy Exact stellar-cli Update Command' below.`,
        true
      );
      return;
    }
    const perTxNum = Number(($("inputPerTx") as HTMLInputElement).value);
    const winNum = Number(($("inputWindow") as HTMLInputElement).value);
    const wl = ($("inputWhitelist") as HTMLInputElement).value.trim();
    if (!Number.isFinite(perTxNum) || perTxNum <= 0 || !Number.isFinite(winNum) || winNum < perTxNum) {
      setStatus("Invalid policy limits: Max Per-Tx must be > 0 and 24h Limit must be >= Max Per-Tx.", true);
      return;
    }
    if (!sdk.StrKey.isValidContract(wl) && !sdk.StrKey.isValidEd25519PublicKey(wl)) {
      setStatus("Invalid whitelist address: enter a valid Stellar C... contract or G... address.", true);
      return;
    }
    setButtonsBusy(true);
    try {
      const perTx = BigInt(Math.round(perTxNum * 1e7));
      const win = BigInt(Math.round(winNum * 1e7));
      const latest = await rpcServer.getLatestLedger();
      setStatus("Signing PolicyVault.set_agent_policy via Freighter...");
      const res = await signAndSubmitViaFreighter(manifest.contracts.policyVault.id, "set_agent_policy", [
        new sdk.Address(manifest.accounts.agent).toScVal(),
        sdk.nativeToScVal(perTx, { type: "i128" }),
        sdk.nativeToScVal(win, { type: "i128" }),
        sdk.nativeToScVal(17_280, { type: "u32" }),
        sdk.nativeToScVal(latest.sequence + 500_000, { type: "u32" }),
        sdk.xdr.ScVal.scvVec([new sdk.Address(wl).toScVal()]),
        sdk.xdr.ScVal.scvBool(true),
      ]);
      liveEvents.unshift({
        kind: "APPROVED",
        scenario: "Admin Freighter Update: set_agent_policy",
        amountFormatted: formatStroops(perTx),
        detail: `Updated caps to ${formatStroops(perTx)}/tx, ${formatStroops(win)}/24h.`,
        txHash: res.hash,
        explorerUrl: res.explorerUrl,
        ledger: res.ledger,
      });
      renderActivityFeed();
      await refreshOnChainState();
      setStatus(`Policy updated on-chain at ledger #${res.ledger}!`);
    } catch (err) {
      setStatus(err instanceof Error ? err.message : String(err), true);
    } finally {
      setButtonsBusy(false);
    }
  });

  $("btnRevokeAgent").addEventListener("click", async () => {
    if (!walletAddress) await connectFreighter();
    if (walletAddress !== manifest.accounts.admin) {
      setStatus(`Only vault admin (${midEllipsis(manifest.accounts.admin, 6, 6)}) can revoke agent.`, true);
      return;
    }
    setButtonsBusy(true);
    try {
      setStatus("Signing PolicyVault.revoke_agent via Freighter...");
      const res = await signAndSubmitViaFreighter(manifest.contracts.policyVault.id, "revoke_agent", [
        new sdk.Address(manifest.accounts.agent).toScVal(),
      ]);
      liveEvents.unshift({
        kind: "BLOCKED",
        scenario: "Admin Freighter Action: revoke_agent",
        amountFormatted: "$0.00",
        detail: "Agent session key disabled on-chain.",
        txHash: res.hash,
        explorerUrl: res.explorerUrl,
        ledger: res.ledger,
      });
      renderActivityFeed();
      await refreshOnChainState();
      setStatus(`Agent revoked on-chain at ledger #${res.ledger}.`);
    } catch (err) {
      setStatus(err instanceof Error ? err.message : String(err), true);
    } finally {
      setButtonsBusy(false);
    }
  });

  $("btnCopyCli").addEventListener("click", async () => {
    const cmd = buildCliPolicyCommand();
    await navigator.clipboard.writeText(cmd).catch(() => {});
    setStatus("Copied exact stellar-cli set_agent_policy command to clipboard.");
  });

  // Sandbox hooks (only visible when local sandbox gateway is detected)
  $("btnSbRisk").addEventListener("click", () => runSandboxAction("risk"));
  $("btnSbAudit").addEventListener("click", () => runSandboxAction("audit"));
  $("btnSbOverlimit").addEventListener("click", () => runSandboxAction("overlimit"));
  $("btnSbInjection").addEventListener("click", () => runSandboxAction("injection"));
  $("btnSbPqToggle").addEventListener("click", () => runSandboxAction("pq"));

  await Promise.all([detectLocalGateway(), refreshOnChainState()]);
  setStatus("Connected directly to Stellar Testnet Soroban RPC (Protocol 30).");
}

bootstrap().catch((err) => {
  setStatus(`Bootstrap error: ${err instanceof Error ? err.message : String(err)}`, true);
});
