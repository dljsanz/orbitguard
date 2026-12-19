#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, Address, Env,
    MuxedAddress, Symbol, Vec,
};

const INSTANCE_LIFETIME_THRESHOLD: u32 = 17_280;
const INSTANCE_BUMP_AMOUNT: u32 = 518_400;
const PERSISTENT_LIFETIME_THRESHOLD: u32 = 17_280;
const PERSISTENT_BUMP_AMOUNT: u32 = 518_400;

#[contracttype]
#[derive(Clone)]
pub enum BillingKey {
    Admin,
    Treasury,
    Token,
    TotalSettled,
    TotalTxCount,
    TenantIds,
    TenantLedger(u64),
    AuthorizedVault(Address),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantLedger {
    pub tenant_id: u64,
    pub total_received: i128,
    pub tx_count: u64,
    pub last_payer: Address,
    pub last_service: Symbol,
    pub last_ledger: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouterSummary {
    pub admin: Address,
    pub treasury: Address,
    pub token: Address,
    pub total_settled: i128,
    pub total_tx_count: u64,
    pub tenant_count: u32,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum BillingError {
    InvalidAmount = 1,
    WrongDestinationContract = 2,
    MissingMuxedTenantId = 3,
    InsufficientRouterBalance = 4,
    Overflow = 5,
    UnauthorizedCaller = 6,
}

#[contractevent(topics = ["orbitguard", "muxed_settled"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MuxedBillingSettledEvent {
    #[topic]
    pub tenant_id: u64,
    #[topic]
    pub payer: Address,
    pub caller_vault: Address,
    pub amount: i128,
    pub service_tag: Symbol,
    pub muxed_destination: MuxedAddress,
}

#[contractevent(topics = ["orbitguard", "vault_auth"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultAuthorizationUpdatedEvent {
    #[topic]
    pub vault: Address,
    pub allowed: bool,
}

#[contract]
pub struct MuxedBillingRouter;

fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
}

#[contractimpl]
impl MuxedBillingRouter {
    pub fn __constructor(env: Env, admin: Address, treasury: Address, token: Address) {
        env.storage().instance().set(&BillingKey::Admin, &admin);
        env.storage().instance().set(&BillingKey::Treasury, &treasury);
        env.storage().instance().set(&BillingKey::Token, &token);
        env.storage().instance().set(&BillingKey::TotalSettled, &0i128);
        env.storage().instance().set(&BillingKey::TotalTxCount, &0u64);
        env.storage()
            .instance()
            .set(&BillingKey::TenantIds, &Vec::<u64>::new(&env));
        bump_instance(&env);
    }

    /// Admin allowlists or revokes a trusted PolicyVault contract permitted to call `settle_received`.
    pub fn set_authorized_vault(env: Env, vault: Address, allowed: bool) {
        let admin: Address = env.storage().instance().get(&BillingKey::Admin).unwrap();
        admin.require_auth();
        bump_instance(&env);

        let key = BillingKey::AuthorizedVault(vault.clone());
        env.storage().persistent().set(&key, &allowed);
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_LIFETIME_THRESHOLD,
            PERSISTENT_BUMP_AMOUNT,
        );

        VaultAuthorizationUpdatedEvent { vault, allowed }.publish(&env);
    }

    pub fn is_authorized_vault(env: Env, vault: Address) -> bool {
        bump_instance(&env);
        let key = BillingKey::AuthorizedVault(vault);
        match env.storage().persistent().get::<BillingKey, bool>(&key) {
            Some(allowed) => {
                env.storage().persistent().extend_ttl(
                    &key,
                    PERSISTENT_LIFETIME_THRESHOLD,
                    PERSISTENT_BUMP_AMOUNT,
                );
                allowed
            }
            None => false,
        }
    }

    /// Settle tokens just transferred to this contract via a CAP-84 W... muxed address.
    /// Strictly requires an allowlisted `caller_vault` to authenticate (`caller_vault.require_auth()`),
    /// blocking untrusted callers from spoofing `payer` or polluting multi-tenant accounting ledgers.
    pub fn settle_received(
        env: Env,
        caller_vault: Address,
        payer: Address,
        destination: MuxedAddress,
        amount: i128,
        service_tag: Symbol,
    ) -> Result<TenantLedger, BillingError> {
        let auth_key = BillingKey::AuthorizedVault(caller_vault.clone());
        let is_allowed = env
            .storage()
            .persistent()
            .get::<BillingKey, bool>(&auth_key)
            .unwrap_or(false);
        if !is_allowed {
            return Err(BillingError::UnauthorizedCaller);
        }
        caller_vault.require_auth();

        if amount <= 0 {
            return Err(BillingError::InvalidAmount);
        }
        if destination.address() != env.current_contract_address() {
            return Err(BillingError::WrongDestinationContract);
        }
        let tenant_id = destination.id().ok_or(BillingError::MissingMuxedTenantId)?;

        bump_instance(&env);
        env.storage().persistent().extend_ttl(
            &auth_key,
            PERSISTENT_LIFETIME_THRESHOLD,
            PERSISTENT_BUMP_AMOUNT,
        );

        let token_addr: Address = env.storage().instance().get(&BillingKey::Token).unwrap();
        let treasury: Address = env.storage().instance().get(&BillingKey::Treasury).unwrap();
        let self_addr = env.current_contract_address();

        let token_client = token::Client::new(&env, &token_addr);
        if token_client.balance(&self_addr) < amount {
            return Err(BillingError::InsufficientRouterBalance);
        }

        // Update tenant attribution ledger
        let key = BillingKey::TenantLedger(tenant_id);
        let updated = match env.storage().persistent().get::<BillingKey, TenantLedger>(&key) {
            Some(prev) => TenantLedger {
                tenant_id,
                total_received: prev
                    .total_received
                    .checked_add(amount)
                    .ok_or(BillingError::Overflow)?,
                tx_count: prev.tx_count.checked_add(1).ok_or(BillingError::Overflow)?,
                last_payer: payer.clone(),
                last_service: service_tag.clone(),
                last_ledger: env.ledger().sequence(),
            },
            None => {
                let mut ids: Vec<u64> = env
                    .storage()
                    .instance()
                    .get(&BillingKey::TenantIds)
                    .unwrap_or_else(|| Vec::new(&env));
                ids.push_back(tenant_id);
                env.storage().instance().set(&BillingKey::TenantIds, &ids);
                TenantLedger {
                    tenant_id,
                    total_received: amount,
                    tx_count: 1,
                    last_payer: payer.clone(),
                    last_service: service_tag.clone(),
                    last_ledger: env.ledger().sequence(),
                }
            }
        };

        env.storage().persistent().set(&key, &updated);
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_LIFETIME_THRESHOLD,
            PERSISTENT_BUMP_AMOUNT,
        );

        let prev_total: i128 = env
            .storage()
            .instance()
            .get(&BillingKey::TotalSettled)
            .unwrap_or(0);
        let prev_count: u64 = env
            .storage()
            .instance()
            .get(&BillingKey::TotalTxCount)
            .unwrap_or(0);
        env.storage().instance().set(
            &BillingKey::TotalSettled,
            &prev_total.checked_add(amount).ok_or(BillingError::Overflow)?,
        );
        env.storage().instance().set(
            &BillingKey::TotalTxCount,
            &prev_count.checked_add(1).ok_or(BillingError::Overflow)?,
        );

        // Forward funds atomically to the unified merchant treasury
        token_client.transfer(&self_addr, &treasury, &amount);

        MuxedBillingSettledEvent {
            tenant_id,
            payer,
            caller_vault,
            amount,
            service_tag,
            muxed_destination: destination,
        }
        .publish(&env);

        Ok(updated)
    }

    pub fn get_tenant_ledger(env: Env, tenant_id: u64) -> Option<TenantLedger> {
        bump_instance(&env);
        let key = BillingKey::TenantLedger(tenant_id);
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

    pub fn get_tenant_ids(env: Env) -> Vec<u64> {
        bump_instance(&env);
        env.storage()
            .instance()
            .get(&BillingKey::TenantIds)
            .unwrap_or_else(|| Vec::new(&env))
    }

    pub fn get_summary(env: Env) -> RouterSummary {
        bump_instance(&env);
        let ids: Vec<u64> = env
            .storage()
            .instance()
            .get(&BillingKey::TenantIds)
            .unwrap_or_else(|| Vec::new(&env));
        RouterSummary {
            admin: env.storage().instance().get(&BillingKey::Admin).unwrap(),
            treasury: env.storage().instance().get(&BillingKey::Treasury).unwrap(),
            token: env.storage().instance().get(&BillingKey::Token).unwrap(),
            total_settled: env
                .storage()
                .instance()
                .get(&BillingKey::TotalSettled)
                .unwrap_or(0),
            total_tx_count: env
                .storage()
                .instance()
                .get(&BillingKey::TotalTxCount)
                .unwrap_or(0),
            tenant_count: ids.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use demo_usd::{DemoUsd, DemoUsdClient};
    use soroban_sdk::{
        symbol_short,
        testutils::{Address as _, AuthorizedFunction, AuthorizedInvocation, MuxedAddress as _},
        IntoVal, String,
    };

    #[test]
    fn test_muxed_multi_tenant_attribution_and_forwarding() {
        let env = Env::default();
        env.mock_all_auths();

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let vault = Address::generate(&env);
        let agent = Address::generate(&env);

        let token_id = env.register(
            DemoUsd,
            (
                admin.clone(),
                String::from_str(&env, "Demo USD"),
                String::from_str(&env, "dUSD"),
                7u32,
            ),
        );
        let token_client = DemoUsdClient::new(&env, &token_id);

        let router_id = env.register(
            MuxedBillingRouter,
            (admin.clone(), treasury.clone(), token_id.clone()),
        );
        let router_client = MuxedBillingRouterClient::new(&env, &router_id);

        router_client.set_authorized_vault(&vault, &true);
        assert!(router_client.is_authorized_vault(&vault));

        token_client.faucet_mint(&vault, &100_0000000);

        // Tenant 1001 pays via W... muxed contract address
        let w_1001 = MuxedAddress::new(router_id.clone(), 1001u64);
        token_client.transfer(&vault, &w_1001, &15_0000000);
        let l1 = router_client.settle_received(
            &vault,
            &agent,
            &w_1001,
            &15_0000000,
            &symbol_short!("risk"),
        );
        assert_eq!(l1.tenant_id, 1001);
        assert_eq!(l1.total_received, 15_0000000);
        assert_eq!(l1.tx_count, 1);

        // Tenant 1002 pays via another W... address targeting the same router
        let w_1002 = MuxedAddress::new(router_id.clone(), 1002u64);
        token_client.transfer(&vault, &w_1002, &25_0000000);
        let l2 = router_client.settle_received(
            &vault,
            &agent,
            &w_1002,
            &25_0000000,
            &symbol_short!("audit"),
        );
        assert_eq!(l2.tenant_id, 1002);
        assert_eq!(l2.total_received, 25_0000000);

        // Verify unified treasury received both payments cleanly and router holds 0
        assert_eq!(token_client.balance(&treasury), 40_0000000);
        assert_eq!(token_client.balance(&router_id), 0);

        let summary = router_client.get_summary();
        assert_eq!(summary.total_settled, 40_0000000);
        assert_eq!(summary.total_tx_count, 2);
        assert_eq!(summary.tenant_count, 2);
    }

    #[test]
    fn test_rejects_unauthorized_and_revoked_caller_vault() {
        let env = Env::default();
        env.mock_all_auths();

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let rogue_caller = Address::generate(&env);
        let agent = Address::generate(&env);

        let token_id = env.register(
            DemoUsd,
            (
                admin.clone(),
                String::from_str(&env, "Demo USD"),
                String::from_str(&env, "dUSD"),
                7u32,
            ),
        );
        let token_client = DemoUsdClient::new(&env, &token_id);
        let router_id = env.register(
            MuxedBillingRouter,
            (admin.clone(), treasury, token_id),
        );
        let router_client = MuxedBillingRouterClient::new(&env, &router_id);

        // Even if rogue caller transfers dust into router, settle_received must reject
        let w_9999 = MuxedAddress::new(router_id.clone(), 9999u64);
        token_client.faucet_mint(&rogue_caller, &10_0000000);
        token_client.transfer(&rogue_caller, &w_9999, &1_0000000);

        assert_eq!(
            router_client.try_settle_received(
                &rogue_caller,
                &agent,
                &w_9999,
                &1_0000000,
                &symbol_short!("spam")
            ),
            Err(Ok(BillingError::UnauthorizedCaller))
        );

        // Allowlist then revoke -> must reject after revocation
        router_client.set_authorized_vault(&rogue_caller, &true);
        router_client.set_authorized_vault(&rogue_caller, &false);
        assert!(!router_client.is_authorized_vault(&rogue_caller));
        assert_eq!(
            router_client.try_settle_received(
                &rogue_caller,
                &agent,
                &w_9999,
                &1_0000000,
                &symbol_short!("spam")
            ),
            Err(Ok(BillingError::UnauthorizedCaller))
        );
    }

    #[test]
    fn test_exact_auth_enforcement_for_admin_and_authorized_vault() {
        let env = Env::default();
        env.mock_all_auths();

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let vault = Address::generate(&env);
        let agent = Address::generate(&env);

        let token_id = env.register(
            DemoUsd,
            (
                admin.clone(),
                String::from_str(&env, "Demo USD"),
                String::from_str(&env, "dUSD"),
                7u32,
            ),
        );
        let token_client = DemoUsdClient::new(&env, &token_id);
        let router_id = env.register(
            MuxedBillingRouter,
            (admin.clone(), treasury, token_id),
        );
        let router_client = MuxedBillingRouterClient::new(&env, &router_id);

        // Assert exact admin auth on set_authorized_vault
        router_client.set_authorized_vault(&vault, &true);
        assert_eq!(
            env.auths(),
            [(
                admin.clone(),
                AuthorizedInvocation {
                    function: AuthorizedFunction::Contract((
                        router_id.clone(),
                        Symbol::new(&env, "set_authorized_vault"),
                        (&vault, true).into_val(&env),
                    )),
                    sub_invocations: std::vec![],
                }
            )]
        );

        // Assert exact caller_vault auth on settle_received
        let w_1001 = MuxedAddress::new(router_id.clone(), 1001u64);
        token_client.faucet_mint(&vault, &5_0000000);
        token_client.transfer(&vault, &w_1001, &2_0000000);
        router_client.settle_received(&vault, &agent, &w_1001, &2_0000000, &symbol_short!("risk"));
        assert_eq!(
            env.auths(),
            [(
                vault.clone(),
                AuthorizedInvocation {
                    function: AuthorizedFunction::Contract((
                        router_id.clone(),
                        Symbol::new(&env, "settle_received"),
                        (&vault, &agent, &w_1001, 2_0000000i128, symbol_short!("risk"))
                            .into_val(&env),
                    )),
                    sub_invocations: std::vec![],
                }
            )]
        );
    }

    #[test]
    #[should_panic]
    fn test_spoofing_authorized_vault_without_vault_auth_panics() {
        let env = Env::default();
        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let vault = Address::generate(&env);
        let agent = Address::generate(&env);

        let token_id = env.register(
            DemoUsd,
            (
                admin.clone(),
                String::from_str(&env, "Demo USD"),
                String::from_str(&env, "dUSD"),
                7u32,
            ),
        );
        let router_id = env.register(
            MuxedBillingRouter,
            (admin.clone(), treasury, token_id),
        );
        let router_client = MuxedBillingRouterClient::new(&env, &router_id);

        // Authorize vault as admin using mocked auths only for this setup step
        env.mock_all_auths();
        router_client.set_authorized_vault(&vault, &true);

        // Clear all mocked auths -> calling settle_received without vault auth MUST panic
        env.set_auths(&[]);
        let w_1001 = MuxedAddress::new(router_id.clone(), 1001u64);
        router_client.settle_received(&vault, &agent, &w_1001, &100, &symbol_short!("risk"));
    }

    #[test]
    fn test_rejects_unmuxed_or_wrong_destination() {
        let env = Env::default();
        env.mock_all_auths();

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let vault = Address::generate(&env);
        let agent = Address::generate(&env);
        let other_contract = Address::generate(&env);

        let token_id = env.register(
            DemoUsd,
            (
                admin.clone(),
                String::from_str(&env, "Demo USD"),
                String::from_str(&env, "dUSD"),
                7u32,
            ),
        );
        let router_id = env.register(MuxedBillingRouter, (admin, treasury, token_id));
        let router_client = MuxedBillingRouterClient::new(&env, &router_id);
        router_client.set_authorized_vault(&vault, &true);

        // Plain C... without muxed u64 ID
        let unmuxed = MuxedAddress::from(router_id.clone());
        assert_eq!(
            router_client.try_settle_received(
                &vault,
                &agent,
                &unmuxed,
                &100,
                &symbol_short!("risk")
            ),
            Err(Ok(BillingError::MissingMuxedTenantId))
        );

        // Wrong contract address
        let wrong_w = MuxedAddress::new(other_contract, 9999u64);
        assert_eq!(
            router_client.try_settle_received(
                &vault,
                &agent,
                &wrong_w,
                &100,
                &symbol_short!("risk")
            ),
            Err(Ok(BillingError::WrongDestinationContract))
        );
    }

    mod prop_tests {
        use super::*;
        use proptest::prelude::*;
        use std::collections::BTreeMap;

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 100,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            /// Invariant (100 cases): CAP-84 W-Address multi-tenant accounting conserves exact sums
            /// across arbitrary u64 tenant IDs and amounts while leaving 0 residual balance in router.
            #[test]
            fn prop_cap84_multi_tenant_attribution_conservation(
                payments in prop::collection::vec((any::<u64>(), 1i128..=25_000_000i128), 1..=8),
            ) {
                let env = Env::default();
                env.mock_all_auths();

                let admin = Address::generate(&env);
                let treasury = Address::generate(&env);
                let vault = Address::generate(&env);
                let rogue = Address::generate(&env);
                let agent = Address::generate(&env);

                let token_id = env.register(
                    DemoUsd,
                    (
                        admin.clone(),
                        String::from_str(&env, "Demo USD"),
                        String::from_str(&env, "dUSD"),
                        7u32,
                    ),
                );
                let router_id = env.register(
                    MuxedBillingRouter,
                    (admin.clone(), treasury.clone(), token_id.clone()),
                );
                let token = DemoUsdClient::new(&env, &token_id);
                let router = MuxedBillingRouterClient::new(&env, &router_id);
                router.set_authorized_vault(&vault, &true);

                let total_needed: i128 = payments.iter().map(|(_, a)| *a).sum();
                token.faucet_mint(&vault, &total_needed);

                let mut expected_by_tenant: BTreeMap<u64, (i128, u64)> = BTreeMap::new();
                for (tid, amt) in &payments {
                    let w_dest = MuxedAddress::new(router_id.clone(), *tid);

                    // Rogue caller must always be rejected before touching balances
                    prop_assert_eq!(
                        router.try_settle_received(&rogue, &agent, &w_dest, amt, &symbol_short!("spoof")),
                        Err(Ok(BillingError::UnauthorizedCaller))
                    );

                    token.transfer(&vault, &w_dest, amt);
                    router.settle_received(&vault, &agent, &w_dest, amt, &symbol_short!("api"));

                    let entry = expected_by_tenant.entry(*tid).or_insert((0, 0));
                    entry.0 += *amt;
                    entry.1 += 1;
                }

                let summary = router.get_summary();
                prop_assert_eq!(summary.total_settled, total_needed);
                prop_assert_eq!(summary.total_tx_count, payments.len() as u64);
                prop_assert_eq!(summary.tenant_count, expected_by_tenant.len() as u32);
                prop_assert_eq!(token.balance(&treasury), total_needed);
                prop_assert_eq!(token.balance(&router_id), 0);

                for (tid, (exp_sum, exp_cnt)) in expected_by_tenant {
                    let ledger = router.get_tenant_ledger(&tid).unwrap();
                    prop_assert_eq!(ledger.total_received, exp_sum);
                    prop_assert_eq!(ledger.tx_count, exp_cnt);
                }
            }
        }
    }
}
