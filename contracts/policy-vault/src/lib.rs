#![no_std]

use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype,
    symbol_short, token, Address, Bytes, BytesN, Env, MuxedAddress, Symbol, Val, Vec,
};

const INSTANCE_LIFETIME_THRESHOLD: u32 = 17_280;
const INSTANCE_BUMP_AMOUNT: u32 = 518_400;
const PERSISTENT_LIFETIME_THRESHOLD: u32 = 17_280;
const PERSISTENT_BUMP_AMOUNT: u32 = 518_400;

/// NIST FIPS 204 domain separation context for OrbitGuard post-quantum admin actions.
const PQ_CONTEXT: &[u8] = b"OrbitGuard:PQ:v1";

/// Protocol 30 CAP-88 default sub-second burst guardrails applied automatically to every agent policy.
/// Under sub-second block times, multiple consecutive ledgers can share the exact same Unix timestamp.
const DEFAULT_MAX_TXS_PER_SECOND: u32 = 3;
const DEFAULT_MIN_LEDGER_GAP: u32 = 0;

#[contractclient(name = "BillingRouterClient")]
#[allow(dead_code)]
pub trait BillingRouterInterface {
    fn settle_received(
        env: Env,
        caller_vault: Address,
        payer: Address,
        destination: MuxedAddress,
        amount: i128,
        service_tag: Symbol,
    ) -> Val;
}

#[contracttype]
#[derive(Clone)]
pub enum VaultKey {
    Admin,
    Token,
    PqPubKey,
    Frozen,
    PqNonce,
    TotalApprovedTxs,
    TotalSpent,
    AgentPolicy(Address),
    BurstGuard(Address),
}

/// Protocol 30 CAP-88 dual-clock (ledger_sequence + timestamp) anti-retry-storm guardrail.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BurstGuard {
    pub agent: Address,
    pub max_txs_per_second: u32,
    pub min_ledger_gap: u32,
    pub last_timestamp: u64,
    pub last_ledger_seq: u32,
    pub same_second_tx_count: u32,
    pub total_agent_txs: u64,
    pub subsecond_bursts_observed: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentPolicy {
    pub agent: Address,
    pub max_per_tx: i128,
    pub window_limit: i128,
    pub window_ledgers: u32,
    pub window_spent: i128,
    pub window_start_ledger: u32,
    pub expires_at_ledger: u32,
    pub whitelist: Vec<Address>,
    pub active: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultStatus {
    pub admin: Address,
    pub token: Address,
    pub frozen: bool,
    pub pq_nonce: u64,
    pub pq_pubkey_sha256: BytesN<32>,
    pub total_approved_txs: u64,
    pub total_spent: i128,
    pub vault_balance: i128,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VaultError {
    VaultFrozen = 1,
    PolicyNotFound = 2,
    PolicyInactive = 3,
    PolicyExpired = 4,
    InvalidAmount = 5,
    ExceedsPerTxLimit = 6,
    ExceedsWindowLimit = 7,
    MerchantNotWhitelisted = 8,
    InsufficientVaultBalance = 9,
    InvalidNonce = 10,
    InvalidPolicyConfig = 11,
    Overflow = 12,
    SubSecondBurstLimitExceeded = 13,
    CooldownLedgerNotElapsed = 14,
}

#[contractevent(topics = ["orbitguard", "payment_approved"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaymentApprovedEvent {
    #[topic]
    pub agent: Address,
    #[topic]
    pub merchant: Address,
    pub muxed_tenant_id: Option<u64>,
    pub amount: i128,
    pub service_tag: Symbol,
    pub remaining_window: i128,
}

#[contractevent(topics = ["orbitguard", "pq_freeze"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuantumFreezeEvent {
    pub frozen: bool,
    pub pq_nonce: u64,
    pub ledger: u32,
}

#[contractevent(topics = ["orbitguard", "pq_key_rotated"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuantumKeyRotatedEvent {
    pub new_pubkey_sha256: BytesN<32>,
    pub pq_nonce: u64,
    pub ledger: u32,
}

#[contractevent(topics = ["orbitguard", "policy_updated"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyUpdatedEvent {
    #[topic]
    pub agent: Address,
    pub max_per_tx: i128,
    pub window_limit: i128,
    pub active: bool,
}

#[contractevent(topics = ["orbitguard", "burst_guard_updated"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BurstGuardUpdatedEvent {
    #[topic]
    pub agent: Address,
    pub max_txs_per_second: u32,
    pub min_ledger_gap: u32,
}

#[contract]
pub struct PolicyVault;

fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
}

fn hash_pq_pubkey(env: &Env, pq_pubkey: &BytesN<1952>) -> BytesN<32> {
    let raw = Bytes::from_slice(env, &pq_pubkey.to_array());
    env.crypto().sha256(&raw).into()
}

fn build_pq_message(env: &Env, action: Symbol, nonce: u64) -> Bytes {
    let mut msg = Bytes::new(env);
    if action == symbol_short!("freeze") {
        msg.extend_from_slice(b"ORBITGUARD:FREEZE:");
    } else if action == symbol_short!("unfreeze") {
        msg.extend_from_slice(b"ORBITGUARD:UNFREEZE:");
    } else {
        msg.extend_from_slice(b"ORBITGUARD:ACTION:");
    }
    let self_str = env.current_contract_address().to_string();
    msg.append(&self_str.to_bytes());
    msg.extend_from_slice(b":");
    msg.extend_from_slice(&nonce.to_be_bytes());
    msg
}

fn build_pq_rotate_message(env: &Env, new_pq_pubkey: &BytesN<1952>, nonce: u64) -> Bytes {
    let mut msg = Bytes::new(env);
    msg.extend_from_slice(b"ORBITGUARD:ROTATE_PQ:");
    let self_str = env.current_contract_address().to_string();
    msg.append(&self_str.to_bytes());
    msg.extend_from_slice(b":");
    let digest = hash_pq_pubkey(env, new_pq_pubkey);
    msg.extend_from_slice(&digest.to_array());
    msg.extend_from_slice(b":");
    msg.extend_from_slice(&nonce.to_be_bytes());
    msg
}

fn verify_pq_message(
    env: &Env,
    message: &Bytes,
    expected_nonce: u64,
    signature: &BytesN<3309>,
) -> Result<u64, VaultError> {
    let current_nonce: u64 = env
        .storage()
        .instance()
        .get(&VaultKey::PqNonce)
        .unwrap_or(0);
    if expected_nonce != current_nonce {
        return Err(VaultError::InvalidNonce);
    }

    let pq_pubkey: BytesN<1952> = env.storage().instance().get(&VaultKey::PqPubKey).unwrap();
    let context = Bytes::from_slice(env, PQ_CONTEXT);

    // Protocol 30 CAP-87 native host verification (NIST FIPS 204 ML-DSA-65).
    // Traps the transaction atomically if the signature is invalid.
    env.crypto()
        .ml_dsa_65_verify(&pq_pubkey, message, signature, &context);

    let next_nonce = current_nonce.checked_add(1).ok_or(VaultError::Overflow)?;
    env.storage().instance().set(&VaultKey::PqNonce, &next_nonce);
    Ok(next_nonce)
}

#[contractimpl]
impl PolicyVault {
    /// Atomic constructor: binds admin, settlement token, and NIST ML-DSA-65 post-quantum admin public key.
    pub fn __constructor(env: Env, admin: Address, token: Address, pq_pubkey: BytesN<1952>) {
        env.storage().instance().set(&VaultKey::Admin, &admin);
        env.storage().instance().set(&VaultKey::Token, &token);
        env.storage().instance().set(&VaultKey::PqPubKey, &pq_pubkey);
        env.storage().instance().set(&VaultKey::Frozen, &false);
        env.storage().instance().set(&VaultKey::PqNonce, &0u64);
        env.storage().instance().set(&VaultKey::TotalApprovedTxs, &0u64);
        env.storage().instance().set(&VaultKey::TotalSpent, &0i128);
        bump_instance(&env);
    }

    /// Deposit settlement tokens into the guardrail vault.
    pub fn deposit(env: Env, from: Address, amount: i128) -> Result<i128, VaultError> {
        from.require_auth();
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        bump_instance(&env);
        let token_addr: Address = env.storage().instance().get(&VaultKey::Token).unwrap();
        let token_client = token::Client::new(&env, &token_addr);
        let self_addr = env.current_contract_address();
        token_client.transfer(&from, &self_addr, &amount);
        Ok(token_client.balance(&self_addr))
    }

    /// Configure or update an AI agent's on-chain spending policy.
    #[allow(clippy::too_many_arguments)]
    pub fn set_agent_policy(
        env: Env,
        agent: Address,
        max_per_tx: i128,
        window_limit: i128,
        window_ledgers: u32,
        expires_at_ledger: u32,
        whitelist: Vec<Address>,
        active: bool,
    ) -> Result<AgentPolicy, VaultError> {
        let admin: Address = env.storage().instance().get(&VaultKey::Admin).unwrap();
        admin.require_auth();
        if max_per_tx <= 0 || window_limit < max_per_tx || window_ledgers == 0 {
            return Err(VaultError::InvalidPolicyConfig);
        }
        bump_instance(&env);

        let now = env.ledger().sequence();
        let key = VaultKey::AgentPolicy(agent.clone());
        let (window_spent, window_start_ledger) = match env
            .storage()
            .persistent()
            .get::<VaultKey, AgentPolicy>(&key)
        {
            Some(prev) if now < prev.window_start_ledger.saturating_add(window_ledgers) => {
                (prev.window_spent, prev.window_start_ledger)
            }
            _ => (0, now),
        };

        let policy = AgentPolicy {
            agent: agent.clone(),
            max_per_tx,
            window_limit,
            window_ledgers,
            window_spent,
            window_start_ledger,
            expires_at_ledger,
            whitelist,
            active,
        };

        env.storage().persistent().set(&key, &policy);
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_LIFETIME_THRESHOLD,
            PERSISTENT_BUMP_AMOUNT,
        );

        // Initialize Protocol 30 CAP-88 sub-second burst guard if not yet present;
        // preserve existing guard config & counters on policy updates to prevent counter-reset bypasses.
        let burst_key = VaultKey::BurstGuard(agent.clone());
        if env
            .storage()
            .persistent()
            .get::<VaultKey, BurstGuard>(&burst_key)
            .is_none()
        {
            let default_burst = BurstGuard {
                agent: agent.clone(),
                max_txs_per_second: DEFAULT_MAX_TXS_PER_SECOND,
                min_ledger_gap: DEFAULT_MIN_LEDGER_GAP,
                last_timestamp: 0,
                last_ledger_seq: 0,
                same_second_tx_count: 0,
                total_agent_txs: 0,
                subsecond_bursts_observed: 0,
            };
            env.storage().persistent().set(&burst_key, &default_burst);
        }
        env.storage().persistent().extend_ttl(
            &burst_key,
            PERSISTENT_LIFETIME_THRESHOLD,
            PERSISTENT_BUMP_AMOUNT,
        );

        PolicyUpdatedEvent {
            agent,
            max_per_tx,
            window_limit,
            active,
        }
        .publish(&env);

        Ok(policy)
    }

    /// Configure Protocol 30 CAP-88 dual-clock (ledger_sequence + timestamp) sub-second burst limits.
    /// Protects against AI agent retry storms spanning multiple sub-second ledgers within the same second.
    pub fn set_burst_guard(
        env: Env,
        agent: Address,
        max_txs_per_second: u32,
        min_ledger_gap: u32,
    ) -> Result<BurstGuard, VaultError> {
        let admin: Address = env.storage().instance().get(&VaultKey::Admin).unwrap();
        admin.require_auth();
        if max_txs_per_second == 0 {
            return Err(VaultError::InvalidPolicyConfig);
        }
        bump_instance(&env);

        let policy_key = VaultKey::AgentPolicy(agent.clone());
        if !env.storage().persistent().has(&policy_key) {
            return Err(VaultError::PolicyNotFound);
        }

        let burst_key = VaultKey::BurstGuard(agent.clone());
        let mut guard = env
            .storage()
            .persistent()
            .get::<VaultKey, BurstGuard>(&burst_key)
            .unwrap_or(BurstGuard {
                agent: agent.clone(),
                max_txs_per_second,
                min_ledger_gap,
                last_timestamp: 0,
                last_ledger_seq: 0,
                same_second_tx_count: 0,
                total_agent_txs: 0,
                subsecond_bursts_observed: 0,
            });
        guard.max_txs_per_second = max_txs_per_second;
        guard.min_ledger_gap = min_ledger_gap;

        env.storage().persistent().set(&burst_key, &guard);
        env.storage().persistent().extend_ttl(
            &burst_key,
            PERSISTENT_LIFETIME_THRESHOLD,
            PERSISTENT_BUMP_AMOUNT,
        );

        BurstGuardUpdatedEvent {
            agent,
            max_txs_per_second,
            min_ledger_gap,
        }
        .publish(&env);

        Ok(guard)
    }

    /// Immediately disable a single AI agent's session key without freezing the whole vault.
    pub fn revoke_agent(env: Env, agent: Address) -> Result<(), VaultError> {
        let admin: Address = env.storage().instance().get(&VaultKey::Admin).unwrap();
        admin.require_auth();
        bump_instance(&env);

        let key = VaultKey::AgentPolicy(agent.clone());
        let mut policy: AgentPolicy = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(VaultError::PolicyNotFound)?;
        policy.active = false;
        env.storage().persistent().set(&key, &policy);
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_LIFETIME_THRESHOLD,
            PERSISTENT_BUMP_AMOUNT,
        );

        PolicyUpdatedEvent {
            agent,
            max_per_tx: policy.max_per_tx,
            window_limit: policy.window_limit,
            active: false,
        }
        .publish(&env);

        Ok(())
    }

    /// Execute a guardrailed agent payment (non-custodial x402 / MPP settlement).
    /// Supports Protocol 30 CAP-84 MuxedAddress (W...) destinations and authenticated router attribution.
    pub fn execute_payment(
        env: Env,
        agent: Address,
        destination: MuxedAddress,
        amount: i128,
        service_tag: Symbol,
        settle_router: bool,
    ) -> Result<i128, VaultError> {
        agent.require_auth();
        bump_instance(&env);

        let frozen: bool = env
            .storage()
            .instance()
            .get(&VaultKey::Frozen)
            .unwrap_or(false);
        if frozen {
            return Err(VaultError::VaultFrozen);
        }

        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }

        let key = VaultKey::AgentPolicy(agent.clone());
        let mut policy: AgentPolicy = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(VaultError::PolicyNotFound)?;

        if !policy.active {
            return Err(VaultError::PolicyInactive);
        }

        let now = env.ledger().sequence();
        if now > policy.expires_at_ledger {
            return Err(VaultError::PolicyExpired);
        }

        if amount > policy.max_per_tx {
            return Err(VaultError::ExceedsPerTxLimit);
        }

        let merchant_addr = destination.address();
        if !policy.whitelist.contains(&merchant_addr) {
            return Err(VaultError::MerchantNotWhitelisted);
        }

        // Rolling ledger window reset
        if now >= policy.window_start_ledger.saturating_add(policy.window_ledgers) {
            policy.window_spent = 0;
            policy.window_start_ledger = now;
        }

        let new_window_spent = policy
            .window_spent
            .checked_add(amount)
            .ok_or(VaultError::Overflow)?;
        if new_window_spent > policy.window_limit {
            return Err(VaultError::ExceedsWindowLimit);
        }

        // Protocol 30 CAP-88 dual-clock (ledger_sequence + timestamp) anti-retry-storm guardrail
        let now_ts = env.ledger().timestamp();
        let burst_key = VaultKey::BurstGuard(agent.clone());
        let mut burst = env
            .storage()
            .persistent()
            .get::<VaultKey, BurstGuard>(&burst_key)
            .unwrap_or(BurstGuard {
                agent: agent.clone(),
                max_txs_per_second: DEFAULT_MAX_TXS_PER_SECOND,
                min_ledger_gap: DEFAULT_MIN_LEDGER_GAP,
                last_timestamp: 0,
                last_ledger_seq: 0,
                same_second_tx_count: 0,
                total_agent_txs: 0,
                subsecond_bursts_observed: 0,
            });

        let mut is_subsecond_burst = false;
        let next_same_second_count: u32 = if burst.total_agent_txs > 0 {
            if burst.min_ledger_gap > 0
                && now < burst.last_ledger_seq.saturating_add(burst.min_ledger_gap)
            {
                return Err(VaultError::CooldownLedgerNotElapsed);
            }
            if now_ts == burst.last_timestamp {
                if now > burst.last_ledger_seq {
                    is_subsecond_burst = true;
                }
                burst
                    .same_second_tx_count
                    .checked_add(1)
                    .ok_or(VaultError::Overflow)?
            } else {
                1
            }
        } else {
            1
        };

        if next_same_second_count > burst.max_txs_per_second {
            return Err(VaultError::SubSecondBurstLimitExceeded);
        }

        let token_addr: Address = env.storage().instance().get(&VaultKey::Token).unwrap();
        let token_client = token::Client::new(&env, &token_addr);
        let self_addr = env.current_contract_address();
        if token_client.balance(&self_addr) < amount {
            return Err(VaultError::InsufficientVaultBalance);
        }

        // Effects before interactions (CEI pattern)
        policy.window_spent = new_window_spent;
        let remaining_window = policy.window_limit - new_window_spent;
        env.storage().persistent().set(&key, &policy);
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_LIFETIME_THRESHOLD,
            PERSISTENT_BUMP_AMOUNT,
        );

        burst.last_timestamp = now_ts;
        burst.last_ledger_seq = now;
        burst.same_second_tx_count = next_same_second_count;
        burst.total_agent_txs = burst
            .total_agent_txs
            .checked_add(1)
            .ok_or(VaultError::Overflow)?;
        if is_subsecond_burst {
            burst.subsecond_bursts_observed = burst
                .subsecond_bursts_observed
                .checked_add(1)
                .ok_or(VaultError::Overflow)?;
        }
        env.storage().persistent().set(&burst_key, &burst);
        env.storage().persistent().extend_ttl(
            &burst_key,
            PERSISTENT_LIFETIME_THRESHOLD,
            PERSISTENT_BUMP_AMOUNT,
        );

        let prev_txs: u64 = env
            .storage()
            .instance()
            .get(&VaultKey::TotalApprovedTxs)
            .unwrap_or(0);
        let prev_spent: i128 = env
            .storage()
            .instance()
            .get(&VaultKey::TotalSpent)
            .unwrap_or(0);
        env.storage().instance().set(
            &VaultKey::TotalApprovedTxs,
            &prev_txs.checked_add(1).ok_or(VaultError::Overflow)?,
        );
        env.storage().instance().set(
            &VaultKey::TotalSpent,
            &prev_spent.checked_add(amount).ok_or(VaultError::Overflow)?,
        );

        // Interactions: transfer natively using CAP-84 MuxedAddress (W...)
        token_client.transfer(&self_addr, &destination, &amount);

        if settle_router {
            let router_client = BillingRouterClient::new(&env, &merchant_addr);
            router_client.settle_received(&self_addr, &agent, &destination, &amount, &service_tag);
        }

        PaymentApprovedEvent {
            agent,
            merchant: merchant_addr,
            muxed_tenant_id: destination.id(),
            amount,
            service_tag,
            remaining_window,
        }
        .publish(&env);

        Ok(remaining_window)
    }

    /// Protocol 30 CAP-87 Post-Quantum Emergency Kill-Switch.
    /// Verifies a NIST FIPS 204 ML-DSA-65 signature bound to this vault contract ID and monotonic nonce.
    /// Intentionally requires NO Ed25519 admin auth so an offline PQ key can freeze even if classical keys are compromised.
    pub fn emergency_freeze_pq(
        env: Env,
        expected_nonce: u64,
        signature: BytesN<3309>,
    ) -> Result<u64, VaultError> {
        bump_instance(&env);
        let msg = build_pq_message(&env, symbol_short!("freeze"), expected_nonce);
        let next_nonce = verify_pq_message(&env, &msg, expected_nonce, &signature)?;
        env.storage().instance().set(&VaultKey::Frozen, &true);

        QuantumFreezeEvent {
            frozen: true,
            pq_nonce: next_nonce,
            ledger: env.ledger().sequence(),
        }
        .publish(&env);

        Ok(next_nonce)
    }

    /// Protocol 30 CAP-87 Post-Quantum Unfreeze.
    pub fn unfreeze_pq(
        env: Env,
        expected_nonce: u64,
        signature: BytesN<3309>,
    ) -> Result<u64, VaultError> {
        bump_instance(&env);
        let msg = build_pq_message(&env, symbol_short!("unfreeze"), expected_nonce);
        let next_nonce = verify_pq_message(&env, &msg, expected_nonce, &signature)?;
        env.storage().instance().set(&VaultKey::Frozen, &false);

        QuantumFreezeEvent {
            frozen: false,
            pq_nonce: next_nonce,
            ledger: env.ledger().sequence(),
        }
        .publish(&env);

        Ok(next_nonce)
    }

    /// Protocol 30 CAP-87 Post-Quantum Key Rotation.
    /// Rotates the active NIST ML-DSA-65 public key using a signature from the currently active ML-DSA-65 key
    /// over `ORBITGUARD:ROTATE_PQ:<vault_id>:<sha256(new_pq_pubkey)>:<be_u64(nonce)>`.
    pub fn rotate_pq_key(
        env: Env,
        new_pq_pubkey: BytesN<1952>,
        expected_nonce: u64,
        signature: BytesN<3309>,
    ) -> Result<u64, VaultError> {
        bump_instance(&env);
        let msg = build_pq_rotate_message(&env, &new_pq_pubkey, expected_nonce);
        let next_nonce = verify_pq_message(&env, &msg, expected_nonce, &signature)?;
        env.storage()
            .instance()
            .set(&VaultKey::PqPubKey, &new_pq_pubkey);

        let new_pubkey_sha256 = hash_pq_pubkey(&env, &new_pq_pubkey);
        QuantumKeyRotatedEvent {
            new_pubkey_sha256,
            pq_nonce: next_nonce,
            ledger: env.ledger().sequence(),
        }
        .publish(&env);

        Ok(next_nonce)
    }

    /// Admin withdrawal of idle vault funds.
    pub fn withdraw_admin(env: Env, to: Address, amount: i128) -> Result<i128, VaultError> {
        let admin: Address = env.storage().instance().get(&VaultKey::Admin).unwrap();
        admin.require_auth();
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        bump_instance(&env);

        let token_addr: Address = env.storage().instance().get(&VaultKey::Token).unwrap();
        let token_client = token::Client::new(&env, &token_addr);
        let self_addr = env.current_contract_address();
        if token_client.balance(&self_addr) < amount {
            return Err(VaultError::InsufficientVaultBalance);
        }
        token_client.transfer(&self_addr, &to, &amount);
        Ok(token_client.balance(&self_addr))
    }

    /// Pure helper so SDK/UI clients can inspect the exact canonical message bytes for ML-DSA-65 freeze/unfreeze.
    pub fn build_pq_payload(env: Env, action: Symbol, nonce: u64) -> Bytes {
        build_pq_message(&env, action, nonce)
    }

    /// Pure helper so SDK/UI clients can inspect the exact canonical message bytes for ML-DSA-65 key rotation.
    pub fn build_pq_rotate_payload(env: Env, new_pq_pubkey: BytesN<1952>, nonce: u64) -> Bytes {
        build_pq_rotate_message(&env, &new_pq_pubkey, nonce)
    }

    pub fn get_status(env: Env) -> VaultStatus {
        bump_instance(&env);
        let token_addr: Address = env.storage().instance().get(&VaultKey::Token).unwrap();
        let pq_pubkey: BytesN<1952> = env.storage().instance().get(&VaultKey::PqPubKey).unwrap();
        let token_client = token::Client::new(&env, &token_addr);
        VaultStatus {
            admin: env.storage().instance().get(&VaultKey::Admin).unwrap(),
            token: token_addr,
            frozen: env
                .storage()
                .instance()
                .get(&VaultKey::Frozen)
                .unwrap_or(false),
            pq_nonce: env
                .storage()
                .instance()
                .get(&VaultKey::PqNonce)
                .unwrap_or(0),
            pq_pubkey_sha256: hash_pq_pubkey(&env, &pq_pubkey),
            total_approved_txs: env
                .storage()
                .instance()
                .get(&VaultKey::TotalApprovedTxs)
                .unwrap_or(0),
            total_spent: env
                .storage()
                .instance()
                .get(&VaultKey::TotalSpent)
                .unwrap_or(0),
            vault_balance: token_client.balance(&env.current_contract_address()),
        }
    }

    pub fn get_agent_policy(env: Env, agent: Address) -> Option<AgentPolicy> {
        bump_instance(&env);
        let key = VaultKey::AgentPolicy(agent);
        let val = env.storage().persistent().get(&key);
        if val.is_some() {
            env.storage().persistent().extend_ttl(
                &key,
                PERSISTENT_LIFETIME_THRESHOLD,
                PERSISTENT_BUMP_AMOUNT,
            );
        }
        val
    }

    /// Inspect Protocol 30 CAP-88 dual-clock sub-second burst guard state for an agent.
    pub fn get_burst_guard(env: Env, agent: Address) -> Option<BurstGuard> {
        bump_instance(&env);
        let key = VaultKey::BurstGuard(agent);
        let val = env.storage().persistent().get(&key);
        if val.is_some() {
            env.storage().persistent().extend_ttl(
                &key,
                PERSISTENT_LIFETIME_THRESHOLD,
                PERSISTENT_BUMP_AMOUNT,
            );
        }
        val
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use demo_usd::{DemoUsd, DemoUsdClient};
    use ml_dsa::{Keypair, MlDsa65, SigningKey};
    use muxed_billing_router::{MuxedBillingRouter, MuxedBillingRouterClient};
    use soroban_sdk::{
        testutils::{
            Address as _, AuthorizedFunction, AuthorizedInvocation, Ledger as _, MuxedAddress as _,
        },
        vec, IntoVal, String,
    };

    fn make_pq_key(seed_byte: u8, env: &Env) -> (SigningKey<MlDsa65>, BytesN<1952>) {
        let seed = [seed_byte; 32].into();
        let pq_sk = SigningKey::<MlDsa65>::from_seed(&seed);
        let pk_encoded = pq_sk.verifying_key().encode();
        let pk_bytes: [u8; 1952] = pk_encoded.as_slice().try_into().unwrap();
        (pq_sk, BytesN::from_array(env, &pk_bytes))
    }

    fn setup_fixture() -> (
        Env,
        Address,
        Address,
        Address,
        Address,
        Address,
        Address,
        Address,
        SigningKey<MlDsa65>,
    ) {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.sequence_number = 1000;
        });

        let admin = Address::generate(&env);
        let agent = Address::generate(&env);
        let treasury = Address::generate(&env);
        let attacker = Address::generate(&env);

        let token_id = env.register(
            DemoUsd,
            (
                admin.clone(),
                String::from_str(&env, "OrbitGuard Demo USD"),
                String::from_str(&env, "dUSD"),
                7u32,
            ),
        );
        let router_id = env.register(
            MuxedBillingRouter,
            (admin.clone(), treasury.clone(), token_id.clone()),
        );

        let (pq_sk, pq_pubkey) = make_pq_key(0x42, &env);

        let vault_id = env.register(PolicyVault, (admin.clone(), token_id.clone(), pq_pubkey));

        // Allowlist PolicyVault on MuxedBillingRouter
        let router = MuxedBillingRouterClient::new(&env, &router_id);
        router.set_authorized_vault(&vault_id, &true);

        let token = DemoUsdClient::new(&env, &token_id);
        let vault = PolicyVaultClient::new(&env, &vault_id);

        token.faucet_mint(&admin, &10_000_000_000); // 1000 dUSD
        vault.deposit(&admin, &500_0000000); // 500 dUSD in vault

        // Configure agent policy: $5 max/tx, $12 window limit per 100 ledgers, valid until ledger 5000
        vault.set_agent_policy(
            &agent,
            &5_0000000,
            &12_0000000,
            &100u32,
            &5000u32,
            &vec![&env, router_id.clone()],
            &true,
        );

        (
            env, admin, agent, treasury, attacker, token_id, router_id, vault_id, pq_sk,
        )
    }

    fn sign_bytes(env: &Env, pq_sk: &SigningKey<MlDsa65>, payload: &Bytes) -> BytesN<3309> {
        let mut raw = [0u8; 256];
        let len = payload.len() as usize;
        payload.copy_into_slice(&mut raw[..len]);
        let sig = pq_sk
            .expanded_key()
            .sign_deterministic(&raw[..len], PQ_CONTEXT)
            .expect("deterministic ML-DSA-65 sign");
        let sig_encoded = sig.encode();
        let sig_arr: [u8; 3309] = sig_encoded.as_slice().try_into().unwrap();
        BytesN::from_array(env, &sig_arr)
    }

    fn sign_pq(
        env: &Env,
        vault: &PolicyVaultClient,
        pq_sk: &SigningKey<MlDsa65>,
        action: Symbol,
        nonce: u64,
    ) -> BytesN<3309> {
        let payload = vault.build_pq_payload(&action, &nonce);
        sign_bytes(env, pq_sk, &payload)
    }

    #[test]
    fn test_guardrailed_payment_and_cap84_muxed_routing() {
        let (env, _admin, agent, treasury, _attacker, token_id, router_id, vault_id, _pq_kp) =
            setup_fixture();
        let token = DemoUsdClient::new(&env, &token_id);
        let router = MuxedBillingRouterClient::new(&env, &router_id);
        let vault = PolicyVaultClient::new(&env, &vault_id);

        let w_tenant_1001 = MuxedAddress::new(router_id.clone(), 1001u64);
        let rem = vault.execute_payment(
            &agent,
            &w_tenant_1001,
            &4_0000000,
            &symbol_short!("risk"),
            &true,
        );
        assert_eq!(rem, 8_0000000);
        assert_eq!(token.balance(&treasury), 4_0000000);

        let ledger = router.get_tenant_ledger(&1001u64).unwrap();
        assert_eq!(ledger.total_received, 4_0000000);
        assert_eq!(ledger.tx_count, 1);

        let status = vault.get_status();
        assert_eq!(status.total_approved_txs, 1);
        assert_eq!(status.total_spent, 4_0000000);
        assert_eq!(status.vault_balance, 496_0000000);
    }

    #[test]
    fn test_exact_env_auths_for_execute_payment_admin_ops_and_pq_freeze() {
        let (env, admin, agent, _treasury, _attacker, _token_id, router_id, vault_id, pq_sk) =
            setup_fixture();
        let vault = PolicyVaultClient::new(&env, &vault_id);
        let w_dest = MuxedAddress::new(router_id.clone(), 1001u64);

        // 1. execute_payment MUST require agent auth only at top level
        vault.execute_payment(&agent, &w_dest, &2_0000000, &symbol_short!("risk"), &true);
        assert_eq!(
            env.auths(),
            [(
                agent.clone(),
                AuthorizedInvocation {
                    function: AuthorizedFunction::Contract((
                        vault_id.clone(),
                        Symbol::new(&env, "execute_payment"),
                        (
                            &agent,
                            &w_dest,
                            2_0000000i128,
                            symbol_short!("risk"),
                            true
                        )
                            .into_val(&env),
                    )),
                    sub_invocations: std::vec![],
                }
            )]
        );

        // 2. revoke_agent MUST require admin auth
        vault.revoke_agent(&agent);
        assert_eq!(
            env.auths(),
            [(
                admin.clone(),
                AuthorizedInvocation {
                    function: AuthorizedFunction::Contract((
                        vault_id.clone(),
                        Symbol::new(&env, "revoke_agent"),
                        (&agent,).into_val(&env),
                    )),
                    sub_invocations: std::vec![],
                }
            )]
        );

        // 3. CAP-87 PQ freeze MUST work even with ZERO classical Ed25519 auths mocked
        env.set_auths(&[]);
        let freeze_sig = sign_pq(&env, &vault, &pq_sk, symbol_short!("freeze"), 0);
        let next_nonce = vault.emergency_freeze_pq(&0u64, &freeze_sig);
        assert_eq!(next_nonce, 1);
        assert!(vault.get_status().frozen);
        assert!(env.auths().is_empty());
    }

    #[test]
    fn test_blocks_per_tx_limit_and_prompt_injection_attacker() {
        let (env, _admin, agent, _treasury, attacker, _token_id, router_id, vault_id, _pq_kp) =
            setup_fixture();
        let vault = PolicyVaultClient::new(&env, &vault_id);

        let w_dest = MuxedAddress::new(router_id.clone(), 1001u64);
        assert_eq!(
            vault.try_execute_payment(&agent, &w_dest, &10_0000000, &symbol_short!("feed"), &true),
            Err(Ok(VaultError::ExceedsPerTxLimit))
        );

        let attacker_dest = MuxedAddress::from(attacker);
        assert_eq!(
            vault.try_execute_payment(
                &agent,
                &attacker_dest,
                &1_0000000,
                &symbol_short!("hack"),
                &false
            ),
            Err(Ok(VaultError::MerchantNotWhitelisted))
        );
    }

    #[test]
    fn test_rolling_window_limit_and_window_reset() {
        let (env, _admin, agent, _treasury, _attacker, _token_id, router_id, vault_id, _pq_kp) =
            setup_fixture();
        let vault = PolicyVaultClient::new(&env, &vault_id);
        let w_dest = MuxedAddress::new(router_id, 2002u64);

        vault.execute_payment(&agent, &w_dest, &5_0000000, &symbol_short!("api"), &true);
        vault.execute_payment(&agent, &w_dest, &5_0000000, &symbol_short!("api"), &true);

        assert_eq!(
            vault.try_execute_payment(&agent, &w_dest, &3_0000000, &symbol_short!("api"), &true),
            Err(Ok(VaultError::ExceedsWindowLimit))
        );

        env.ledger().with_mut(|li| {
            li.sequence_number = 1105;
        });
        let rem = vault.execute_payment(&agent, &w_dest, &5_0000000, &symbol_short!("api"), &true);
        assert_eq!(rem, 7_0000000);
    }

    #[test]
    fn test_expired_and_revoked_agent_blocked() {
        let (env, _admin, agent, _treasury, _attacker, _token_id, router_id, vault_id, _pq_kp) =
            setup_fixture();
        let vault = PolicyVaultClient::new(&env, &vault_id);
        let w_dest = MuxedAddress::new(router_id, 3003u64);

        vault.revoke_agent(&agent);
        assert_eq!(
            vault.try_execute_payment(&agent, &w_dest, &1_0000000, &symbol_short!("api"), &true),
            Err(Ok(VaultError::PolicyInactive))
        );

        vault.set_agent_policy(
            &agent,
            &5_0000000,
            &12_0000000,
            &100u32,
            &1050u32,
            &vec![&env, w_dest.address()],
            &true,
        );
        env.ledger().with_mut(|li| {
            li.sequence_number = 1051;
        });
        assert_eq!(
            vault.try_execute_payment(&agent, &w_dest, &1_0000000, &symbol_short!("api"), &true),
            Err(Ok(VaultError::PolicyExpired))
        );
    }

    #[test]
    fn test_cap87_ml_dsa_65_post_quantum_freeze_unfreeze_and_replay_protection() {
        let (env, _admin, agent, _treasury, _attacker, _token_id, router_id, vault_id, pq_kp) =
            setup_fixture();
        let vault = PolicyVaultClient::new(&env, &vault_id);
        let w_dest = MuxedAddress::new(router_id, 4004u64);

        let freeze_sig = sign_pq(&env, &vault, &pq_kp, symbol_short!("freeze"), 0);
        let next_nonce = vault.emergency_freeze_pq(&0u64, &freeze_sig);
        assert_eq!(next_nonce, 1);
        assert!(vault.get_status().frozen);

        assert_eq!(
            vault.try_execute_payment(&agent, &w_dest, &1_0000000, &symbol_short!("api"), &true),
            Err(Ok(VaultError::VaultFrozen))
        );

        assert_eq!(
            vault.try_emergency_freeze_pq(&0u64, &freeze_sig),
            Err(Ok(VaultError::InvalidNonce))
        );

        let unfreeze_sig = sign_pq(&env, &vault, &pq_kp, symbol_short!("unfreeze"), 1);
        let next_nonce_2 = vault.unfreeze_pq(&1u64, &unfreeze_sig);
        assert_eq!(next_nonce_2, 2);
        assert!(!vault.get_status().frozen);

        let rem = vault.execute_payment(&agent, &w_dest, &2_0000000, &symbol_short!("api"), &true);
        assert_eq!(rem, 10_0000000);
    }

    #[test]
    fn test_cap87_rotate_pq_key_activates_new_key() {
        let (env, _admin, _agent, _treasury, _attacker, _token_id, _router_id, vault_id, old_sk) =
            setup_fixture();
        let vault = PolicyVaultClient::new(&env, &vault_id);
        let old_hash = vault.get_status().pq_pubkey_sha256;

        let (new_sk, new_pk) = make_pq_key(0x99, &env);
        let rotate_payload = vault.build_pq_rotate_payload(&new_pk, &0u64);
        let rotate_sig = sign_bytes(&env, &old_sk, &rotate_payload);

        let next_nonce = vault.rotate_pq_key(&new_pk, &0u64, &rotate_sig);
        assert_eq!(next_nonce, 1);
        assert_ne!(vault.get_status().pq_pubkey_sha256, old_hash);

        // New key can now freeze the vault at nonce = 1
        let freeze_sig = sign_pq(&env, &vault, &new_sk, symbol_short!("freeze"), 1);
        assert_eq!(vault.emergency_freeze_pq(&1u64, &freeze_sig), 2);
        assert!(vault.get_status().frozen);
    }

    #[test]
    #[should_panic]
    fn test_cap87_rotate_pq_key_revokes_old_key() {
        let (env, _admin, _agent, _treasury, _attacker, _token_id, _router_id, vault_id, old_sk) =
            setup_fixture();
        let vault = PolicyVaultClient::new(&env, &vault_id);

        let (_new_sk, new_pk) = make_pq_key(0x99, &env);
        let rotate_payload = vault.build_pq_rotate_payload(&new_pk, &0u64);
        let rotate_sig = sign_bytes(&env, &old_sk, &rotate_payload);
        vault.rotate_pq_key(&new_pk, &0u64, &rotate_sig);

        // Old key attempting to freeze at nonce = 1 MUST trap inside ml_dsa_65_verify
        let stale_sig = sign_pq(&env, &vault, &old_sk, symbol_short!("freeze"), 1);
        vault.emergency_freeze_pq(&1u64, &stale_sig);
    }

    #[test]
    #[should_panic]
    fn test_cap87_rotate_pq_key_rejects_swapped_new_key() {
        let (env, _admin, _agent, _treasury, _attacker, _token_id, _router_id, vault_id, old_sk) =
            setup_fixture();
        let vault = PolicyVaultClient::new(&env, &vault_id);

        let (_intended_sk, intended_pk) = make_pq_key(0x77, &env);
        let (_attacker_sk, attacker_pk) = make_pq_key(0x88, &env);

        // Sign rotation targeting intended_pk, but submit attacker_pk -> MUST trap
        let rotate_payload = vault.build_pq_rotate_payload(&intended_pk, &0u64);
        let rotate_sig = sign_bytes(&env, &old_sk, &rotate_payload);
        vault.rotate_pq_key(&attacker_pk, &0u64, &rotate_sig);
    }

    #[test]
    #[should_panic]
    fn test_cap87_rejects_tampered_ml_dsa_65_signature() {
        let (env, _admin, _agent, _treasury, _attacker, _token_id, _router_id, vault_id, pq_kp) =
            setup_fixture();
        let vault = PolicyVaultClient::new(&env, &vault_id);

        let valid_sig = sign_pq(&env, &vault, &pq_kp, symbol_short!("freeze"), 0);
        let mut tampered = valid_sig.to_array();
        tampered[42] ^= 0xff;
        let bad_sig = BytesN::from_array(&env, &tampered);

        vault.emergency_freeze_pq(&0u64, &bad_sig);
    }

    #[test]
    fn test_admin_withdraw_and_insufficient_balance_guard() {
        let (env, admin, _agent, treasury, _attacker, token_id, _router_id, vault_id, _pq_kp) =
            setup_fixture();
        let token = DemoUsdClient::new(&env, &token_id);
        let vault = PolicyVaultClient::new(&env, &vault_id);

        assert_eq!(
            vault.try_withdraw_admin(&treasury, &999_0000000),
            Err(Ok(VaultError::InsufficientVaultBalance))
        );
        let remaining = vault.withdraw_admin(&admin, &100_0000000);
        assert_eq!(remaining, 400_0000000);
        assert_eq!(token.balance(&admin), 600_0000000);
    }

    #[test]
    fn test_invalid_policy_config_and_unknown_agent_and_zero_amount() {
        let (env, _admin, agent, _treasury, _attacker, _token_id, router_id, vault_id, _pq_kp) =
            setup_fixture();
        let vault = PolicyVaultClient::new(&env, &vault_id);
        let stranger = Address::generate(&env);
        let w_dest = MuxedAddress::new(router_id.clone(), 5005u64);

        assert_eq!(
            vault.try_set_agent_policy(
                &stranger,
                &50_0000000,
                &10_0000000,
                &100u32,
                &5000u32,
                &vec![&env, router_id],
                &true
            ),
            Err(Ok(VaultError::InvalidPolicyConfig))
        );

        assert_eq!(
            vault.try_execute_payment(&stranger, &w_dest, &1_0000000, &symbol_short!("api"), &true),
            Err(Ok(VaultError::PolicyNotFound))
        );

        assert_eq!(
            vault.try_execute_payment(&agent, &w_dest, &0, &symbol_short!("api"), &true),
            Err(Ok(VaultError::InvalidAmount))
        );
    }

    #[test]
    fn test_direct_merchant_payment_without_router_and_insufficient_vault_funds() {
        let (env, admin, agent, treasury, _attacker, token_id, _router_id, vault_id, _pq_kp) =
            setup_fixture();
        let token = DemoUsdClient::new(&env, &token_id);
        let vault = PolicyVaultClient::new(&env, &vault_id);

        vault.set_agent_policy(
            &agent,
            &600_0000000,
            &600_0000000,
            &100u32,
            &5000u32,
            &vec![&env, treasury.clone()],
            &true,
        );

        assert_eq!(
            vault.try_execute_payment(
                &agent,
                MuxedAddress::from(treasury.clone()),
                &550_0000000,
                &symbol_short!("direct"),
                &false
            ),
            Err(Ok(VaultError::InsufficientVaultBalance))
        );

        vault.execute_payment(
            &agent,
            MuxedAddress::from(treasury.clone()),
            &10_0000000,
            &symbol_short!("direct"),
            &false,
        );
        assert_eq!(token.balance(&treasury), 10_0000000);
        assert_eq!(vault.get_status().vault_balance, 490_0000000);

        let after_dep = vault.deposit(&admin, &10_0000000);
        assert_eq!(after_dep, 500_0000000);
    }

    #[test]
    fn test_multi_tenant_cap84_accumulation_through_vault() {
        let (env, _admin, agent, treasury, _attacker, token_id, router_id, vault_id, _pq_kp) =
            setup_fixture();
        let token = DemoUsdClient::new(&env, &token_id);
        let router = MuxedBillingRouterClient::new(&env, &router_id);
        let vault = PolicyVaultClient::new(&env, &vault_id);

        let w_1001 = MuxedAddress::new(router_id.clone(), 1001u64);
        let w_1002 = MuxedAddress::new(router_id.clone(), 1002u64);

        vault.execute_payment(&agent, &w_1001, &1_5000000, &symbol_short!("risk"), &true);
        vault.execute_payment(&agent, &w_1002, &2_5000000, &symbol_short!("audit"), &true);
        vault.execute_payment(&agent, &w_1001, &3_0000000, &symbol_short!("risk"), &true);

        assert_eq!(
            router.get_tenant_ledger(&1001u64).unwrap().total_received,
            4_5000000
        );
        assert_eq!(router.get_tenant_ledger(&1001u64).unwrap().tx_count, 2);
        assert_eq!(
            router.get_tenant_ledger(&1002u64).unwrap().total_received,
            2_5000000
        );
        assert_eq!(router.get_summary().tenant_count, 2);
        assert_eq!(token.balance(&treasury), 7_0000000);
        assert_eq!(token.balance(&router_id), 0);
    }

    #[test]
    fn test_cap88_subsecond_retry_storm_blocked_across_multiple_ledgers_same_timestamp() {
        let (env, _admin, agent, _treasury, _attacker, _token_id, router_id, vault_id, _pq_kp) =
            setup_fixture();
        let vault = PolicyVaultClient::new(&env, &vault_id);
        let w_dest = MuxedAddress::new(router_id, 7001u64);

        // Configure tight CAP-88 sub-second burst ceiling: max 2 txs per Unix second
        let guard = vault.set_burst_guard(&agent, &2u32, &0u32);
        assert_eq!(guard.max_txs_per_second, 2);
        assert_eq!(guard.min_ledger_gap, 0);

        // Simulate Protocol 30 CAP-88 sub-second block production:
        // Ledgers 1000, 1001, 1002 all close within the exact same Unix timestamp (1_766_000_000).
        env.ledger().with_mut(|li| {
            li.sequence_number = 1000;
            li.timestamp = 1_766_000_000;
        });
        vault.execute_payment(&agent, &w_dest, &1_0000000, &symbol_short!("api"), &true);

        env.ledger().with_mut(|li| {
            li.sequence_number = 1001;
            li.timestamp = 1_766_000_000; // same second, next sub-second ledger!
        });
        vault.execute_payment(&agent, &w_dest, &1_0000000, &symbol_short!("api"), &true);

        let after_two = vault.get_burst_guard(&agent).unwrap();
        assert_eq!(after_two.same_second_tx_count, 2);
        assert_eq!(after_two.subsecond_bursts_observed, 1);

        // 3rd retry in another sub-second ledger within the SAME second MUST be blocked!
        env.ledger().with_mut(|li| {
            li.sequence_number = 1002;
            li.timestamp = 1_766_000_000;
        });
        assert_eq!(
            vault.try_execute_payment(&agent, &w_dest, &1_0000000, &symbol_short!("api"), &true),
            Err(Ok(VaultError::SubSecondBurstLimitExceeded))
        );

        // Advancing timestamp to the next second resets the same-second burst counter
        env.ledger().with_mut(|li| {
            li.sequence_number = 1003;
            li.timestamp = 1_766_000_001;
        });
        let rem = vault.execute_payment(&agent, &w_dest, &1_0000000, &symbol_short!("api"), &true);
        assert_eq!(rem, 9_0000000);
        let after_reset = vault.get_burst_guard(&agent).unwrap();
        assert_eq!(after_reset.same_second_tx_count, 1);
        assert_eq!(after_reset.total_agent_txs, 3);
    }

    #[test]
    fn test_cap88_ledger_cooldown_enforced_and_admin_auth_verified() {
        let (env, admin, agent, _treasury, _attacker, _token_id, router_id, vault_id, _pq_kp) =
            setup_fixture();
        let vault = PolicyVaultClient::new(&env, &vault_id);
        let stranger = Address::generate(&env);
        let w_dest = MuxedAddress::new(router_id, 7002u64);

        // Invalid config (0 max_txs_per_second) and unknown agent rejected
        assert_eq!(
            vault.try_set_burst_guard(&agent, &0u32, &1u32),
            Err(Ok(VaultError::InvalidPolicyConfig))
        );
        assert_eq!(
            vault.try_set_burst_guard(&stranger, &2u32, &1u32),
            Err(Ok(VaultError::PolicyNotFound))
        );

        // Verify exact admin auth on set_burst_guard
        vault.set_burst_guard(&agent, &5u32, &2u32);
        assert_eq!(
            env.auths(),
            [(
                admin.clone(),
                AuthorizedInvocation {
                    function: AuthorizedFunction::Contract((
                        vault_id.clone(),
                        Symbol::new(&env, "set_burst_guard"),
                        (&agent, 5u32, 2u32).into_val(&env),
                    )),
                    sub_invocations: std::vec![],
                }
            )]
        );

        // Ledger 1000 succeeds
        env.ledger().with_mut(|li| {
            li.sequence_number = 1000;
            li.timestamp = 1_766_000_100;
        });
        vault.execute_payment(&agent, &w_dest, &1_0000000, &symbol_short!("api"), &true);

        // Ledger 1001 fails CooldownLedgerNotElapsed even when timestamp advances!
        env.ledger().with_mut(|li| {
            li.sequence_number = 1001;
            li.timestamp = 1_766_000_105;
        });
        assert_eq!(
            vault.try_execute_payment(&agent, &w_dest, &1_0000000, &symbol_short!("api"), &true),
            Err(Ok(VaultError::CooldownLedgerNotElapsed))
        );

        // Ledger 1002 satisfies min_ledger_gap == 2 and succeeds
        env.ledger().with_mut(|li| {
            li.sequence_number = 1002;
            li.timestamp = 1_766_000_106;
        });
        vault.execute_payment(&agent, &w_dest, &1_0000000, &symbol_short!("api"), &true);
        assert_eq!(vault.get_burst_guard(&agent).unwrap().total_agent_txs, 2);
    }

    mod prop_tests {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 200,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            /// Invariant 1 (200 cases): Per-tx caps, rolling ledger windows, conservation of funds,
            /// and overflow safety hold for all random payment sequences & extreme i128 values.
            #[test]
            fn prop_per_tx_and_rolling_window_invariants(
                max_per_tx in 100i128..=50_000_000i128,
                window_mult in 1i128..=6i128,
                window_ledgers in 2u32..=50u32,
                ops in prop::collection::vec(
                    (-5_000_000i128..=80_000_000i128, 0u32..=30u32),
                    1..=8
                ),
            ) {
                let window_limit = max_per_tx * window_mult;
                let (env, _admin, agent, treasury, _attacker, token_id, router_id, vault_id, _pq_kp) =
                    setup_fixture();
                let token = DemoUsdClient::new(&env, &token_id);
                let vault = PolicyVaultClient::new(&env, &vault_id);
                let w_dest = MuxedAddress::new(router_id.clone(), 9001u64);

                vault.set_agent_policy(
                    &agent,
                    &max_per_tx,
                    &window_limit,
                    &window_ledgers,
                    &99_999u32,
                    &vec![&env, router_id],
                    &true,
                );
                // Relax burst guard here so we exhaustively fuzz per-tx & rolling window invariants
                vault.set_burst_guard(&agent, &100u32, &0u32);

                let initial_vault_bal = vault.get_status().vault_balance;
                let mut cur_seq: u32 = 1000;
                let mut cur_ts: u64 = 1_766_000_000;
                let mut expected_total_spent: i128 = 0;
                let mut expected_win_start: u32 = 1000;
                let mut expected_win_spent: i128 = 0;

                for (amount, seq_step) in ops {
                    cur_seq = cur_seq.saturating_add(seq_step);
                    cur_ts = cur_ts.saturating_add(1);
                    env.ledger().with_mut(|li| {
                        li.sequence_number = cur_seq;
                        li.timestamp = cur_ts;
                    });

                    let res = vault.try_execute_payment(
                        &agent,
                        &w_dest,
                        &amount,
                        &symbol_short!("fuzz"),
                        &true,
                    );

                    if amount <= 0 {
                        prop_assert_eq!(res, Err(Ok(VaultError::InvalidAmount)));
                    } else if amount > max_per_tx {
                        prop_assert_eq!(res, Err(Ok(VaultError::ExceedsPerTxLimit)));
                    } else {
                        let mut sim_win_spent = expected_win_spent;
                        let mut sim_win_start = expected_win_start;
                        if cur_seq >= sim_win_start.saturating_add(window_ledgers) {
                            sim_win_spent = 0;
                            sim_win_start = cur_seq;
                        }
                        if sim_win_spent + amount > window_limit {
                            prop_assert_eq!(res, Err(Ok(VaultError::ExceedsWindowLimit)));
                        } else if initial_vault_bal - expected_total_spent < amount {
                            prop_assert_eq!(res, Err(Ok(VaultError::InsufficientVaultBalance)));
                        } else {
                            let rem = res.unwrap().unwrap();
                            expected_win_start = sim_win_start;
                            expected_win_spent = sim_win_spent + amount;
                            expected_total_spent += amount;
                            prop_assert_eq!(rem, window_limit - expected_win_spent);
                        }
                    }

                    // Global conservation & window ceiling invariants after EVERY step
                    let st = vault.get_status();
                    let pol = vault.get_agent_policy(&agent).unwrap();
                    prop_assert!(pol.window_spent <= pol.window_limit);
                    prop_assert_eq!(st.total_spent, expected_total_spent);
                    prop_assert_eq!(st.vault_balance, initial_vault_bal - expected_total_spent);
                    prop_assert_eq!(token.balance(&treasury), expected_total_spent);
                }

                // Extreme i128::MAX must never panic — always returns ExceedsPerTxLimit cleanly
                prop_assert_eq!(
                    vault.try_execute_payment(&agent, &w_dest, &i128::MAX, &symbol_short!("max"), &true),
                    Err(Ok(VaultError::ExceedsPerTxLimit))
                );
            }

            /// Invariant 2 (200 cases): Protocol 30 CAP-88 dual-clock (ledger_sequence + timestamp)
            /// sub-second burst guard & cooldown match an independent reference oracle 100%.
            #[test]
            fn prop_cap88_subsecond_burst_and_cooldown_invariants(
                max_txs_per_sec in 1u32..=5u32,
                min_ledger_gap in 0u32..=4u32,
                steps in prop::collection::vec((0u32..=3u32, 0u64..=2u64), 2..=10),
            ) {
                let (env, _admin, agent, _treasury, _attacker, _token_id, router_id, vault_id, _pq_kp) =
                    setup_fixture();
                let vault = PolicyVaultClient::new(&env, &vault_id);
                let w_dest = MuxedAddress::new(router_id.clone(), 9002u64);

                vault.set_agent_policy(
                    &agent,
                    &10_000_000i128,
                    &500_000_000i128,
                    &10_000u32,
                    &99_999u32,
                    &vec![&env, router_id],
                    &true,
                );
                vault.set_burst_guard(&agent, &max_txs_per_sec, &min_ledger_gap);

                // Independent reference state machine
                let mut cur_seq: u32 = 1000;
                let mut cur_ts: u64 = 1_766_000_000;
                let mut ref_total: u64 = 0;
                let mut ref_last_seq: u32 = 0;
                let mut ref_last_ts: u64 = 0;
                let mut ref_same_sec: u32 = 0;
                let mut ref_subsec_bursts: u64 = 0;

                for (seq_delta, ts_delta) in steps {
                    cur_seq = cur_seq.saturating_add(seq_delta);
                    cur_ts = cur_ts.saturating_add(ts_delta);
                    env.ledger().with_mut(|li| {
                        li.sequence_number = cur_seq;
                        li.timestamp = cur_ts;
                    });

                    let res = vault.try_execute_payment(
                        &agent,
                        &w_dest,
                        &1_000_000i128,
                        &symbol_short!("burst"),
                        &true,
                    );

                    if ref_total > 0 && min_ledger_gap > 0 && cur_seq < ref_last_seq.saturating_add(min_ledger_gap) {
                        prop_assert_eq!(res, Err(Ok(VaultError::CooldownLedgerNotElapsed)));
                    } else {
                        let next_count = if ref_total > 0 && cur_ts == ref_last_ts {
                            ref_same_sec + 1
                        } else {
                            1
                        };
                        if next_count > max_txs_per_sec {
                            prop_assert_eq!(res, Err(Ok(VaultError::SubSecondBurstLimitExceeded)));
                        } else {
                            prop_assert!(res.is_ok());
                            if ref_total > 0 && cur_ts == ref_last_ts && cur_seq > ref_last_seq {
                                ref_subsec_bursts += 1;
                            }
                            ref_last_seq = cur_seq;
                            ref_last_ts = cur_ts;
                            ref_same_sec = next_count;
                            ref_total += 1;
                        }
                    }

                    let g = vault.get_burst_guard(&agent).unwrap();
                    prop_assert!(g.same_second_tx_count <= max_txs_per_sec);
                    prop_assert_eq!(g.total_agent_txs, ref_total);
                    prop_assert_eq!(g.subsecond_bursts_observed, ref_subsec_bursts);
                }
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 150,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            /// Invariant 3 (150 cases): Whitelist isolation guarantees 0 funds ever reach any
            /// non-whitelisted destination across arbitrary amounts & muxed tenant IDs.
            #[test]
            fn prop_whitelist_isolation_never_leaks_to_unwhitelisted_destinations(
                tenant_id in any::<u64>(),
                amount in 1i128..=5_000_000i128,
                use_muxed_attacker in any::<bool>(),
            ) {
                let (env, _admin, agent, _treasury, attacker, token_id, _router_id, vault_id, _pq_kp) =
                    setup_fixture();
                let token = DemoUsdClient::new(&env, &token_id);
                let vault = PolicyVaultClient::new(&env, &vault_id);

                let dest = if use_muxed_attacker {
                    MuxedAddress::new(attacker.clone(), tenant_id)
                } else {
                    MuxedAddress::from(attacker.clone())
                };
                let before_vault = vault.get_status().vault_balance;

                let res = vault.try_execute_payment(
                    &agent,
                    &dest,
                    &amount,
                    &symbol_short!("exfil"),
                    &false,
                );
                prop_assert_eq!(res, Err(Ok(VaultError::MerchantNotWhitelisted)));
                prop_assert_eq!(token.balance(&attacker), 0);
                prop_assert_eq!(vault.get_status().vault_balance, before_vault);
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 64,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            /// Invariant 4 (64 cases): CAP-87 NIST FIPS 204 ML-DSA-65 verification rejects any
            /// mismatched nonce (VaultError::InvalidNonce) and traps on any 1-bit signature tamper
            /// for both freeze and key-rotation flows.
            #[test]
            fn prop_cap87_pq_nonce_and_tampered_signature_invariants(
                wrong_nonce in 1u64..=u64::MAX,
                flip_byte in 0usize..3309usize,
                flip_bit in 0u8..8u8,
                test_rotation in any::<bool>(),
            ) {
                let (env, _admin, _agent, _treasury, _attacker, _token_id, _router_id, vault_id, pq_sk) =
                    setup_fixture();
                let vault = PolicyVaultClient::new(&env, &vault_id);
                let initial_hash = vault.get_status().pq_pubkey_sha256;

                if test_rotation {
                    let (_new_sk, new_pk) = make_pq_key(0x55, &env);
                    let valid_payload = vault.build_pq_rotate_payload(&new_pk, &0u64);
                    let valid_sig = sign_bytes(&env, &pq_sk, &valid_payload);

                    // Wrong nonce must fail with InvalidNonce without mutating key or nonce
                    prop_assert_eq!(
                        vault.try_rotate_pq_key(&new_pk, &wrong_nonce, &valid_sig),
                        Err(Ok(VaultError::InvalidNonce))
                    );
                    prop_assert_eq!(vault.get_status().pq_nonce, 0);
                    prop_assert_eq!(vault.get_status().pq_pubkey_sha256, initial_hash);

                    // 1-bit tampered ML-DSA-65 signature MUST trap inside ml_dsa_65_verify
                    let mut raw = valid_sig.to_array();
                    raw[flip_byte] ^= 1u8 << flip_bit;
                    let bad_sig = BytesN::from_array(&env, &raw);
                    let trapped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        vault.rotate_pq_key(&new_pk, &0u64, &bad_sig);
                    }));
                    prop_assert!(trapped.is_err());
                } else {
                    let valid_sig = sign_pq(&env, &vault, &pq_sk, symbol_short!("freeze"), 0);

                    // Wrong nonce must return InvalidNonce without freezing vault
                    prop_assert_eq!(
                        vault.try_emergency_freeze_pq(&wrong_nonce, &valid_sig),
                        Err(Ok(VaultError::InvalidNonce))
                    );
                    prop_assert!(!vault.get_status().frozen);
                    prop_assert_eq!(vault.get_status().pq_nonce, 0);

                    // 1-bit tampered ML-DSA-65 signature MUST trap inside ml_dsa_65_verify
                    let mut raw = valid_sig.to_array();
                    raw[flip_byte] ^= 1u8 << flip_bit;
                    let bad_sig = BytesN::from_array(&env, &raw);
                    let trapped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        vault.emergency_freeze_pq(&0u64, &bad_sig);
                    }));
                    prop_assert!(trapped.is_err());
                }
            }
        }
    }
}
