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

        PolicyUpdatedEvent {
            agent,
            max_per_tx,
            window_limit,
            active,
        }
        .publish(&env);

        Ok(policy)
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
}
