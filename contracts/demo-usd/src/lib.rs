#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, Address, Env,
    MuxedAddress, String,
};

const INSTANCE_LIFETIME_THRESHOLD: u32 = 17_280;
const INSTANCE_BUMP_AMOUNT: u32 = 518_400;
const BALANCE_LIFETIME_THRESHOLD: u32 = 17_280;
const BALANCE_BUMP_AMOUNT: u32 = 518_400;
const MAX_FAUCET_MINT: i128 = 1_000_000_000_000; // 100,000 dUSD (7 decimals)

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Name,
    Symbol,
    Decimals,
    Balance(Address),
    Allowance(Address, Address),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AllowanceValue {
    pub amount: i128,
    pub expiration_ledger: u32,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum TokenError {
    InvalidAmount = 1,
    InsufficientBalance = 2,
    InsufficientAllowance = 3,
    FaucetCapExceeded = 4,
    Overflow = 5,
}

#[contractevent(topics = ["demo_usd", "transfer"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferEvent {
    #[topic]
    pub from: Address,
    #[topic]
    pub to: Address,
    pub to_muxed_id: Option<u64>,
    pub amount: i128,
}

#[contractevent(topics = ["demo_usd", "mint"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MintEvent {
    #[topic]
    pub to: Address,
    pub amount: i128,
}

#[contract]
pub struct DemoUsd;

fn read_balance(env: &Env, addr: &Address) -> i128 {
    let key = DataKey::Balance(addr.clone());
    if let Some(bal) = env.storage().persistent().get::<DataKey, i128>(&key) {
        env.storage()
            .persistent()
            .extend_ttl(&key, BALANCE_LIFETIME_THRESHOLD, BALANCE_BUMP_AMOUNT);
        bal
    } else {
        0
    }
}

fn write_balance(env: &Env, addr: &Address, amount: i128) {
    let key = DataKey::Balance(addr.clone());
    env.storage().persistent().set(&key, &amount);
    env.storage()
        .persistent()
        .extend_ttl(&key, BALANCE_LIFETIME_THRESHOLD, BALANCE_BUMP_AMOUNT);
}

fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
}

#[contractimpl]
impl DemoUsd {
    pub fn __constructor(env: Env, admin: Address, name: String, symbol: String, decimals: u32) {
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Name, &name);
        env.storage().instance().set(&DataKey::Symbol, &symbol);
        env.storage().instance().set(&DataKey::Decimals, &decimals);
        bump_instance(&env);
    }

    pub fn decimals(env: Env) -> u32 {
        bump_instance(&env);
        env.storage()
            .instance()
            .get(&DataKey::Decimals)
            .unwrap_or(7)
    }

    pub fn name(env: Env) -> String {
        bump_instance(&env);
        env.storage()
            .instance()
            .get(&DataKey::Name)
            .unwrap_or_else(|| String::from_str(&env, "OrbitGuard Demo USD"))
    }

    pub fn symbol(env: Env) -> String {
        bump_instance(&env);
        env.storage()
            .instance()
            .get(&DataKey::Symbol)
            .unwrap_or_else(|| String::from_str(&env, "dUSD"))
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        bump_instance(&env);
        read_balance(&env, &id)
    }

    pub fn allowance(env: Env, from: Address, spender: Address) -> i128 {
        bump_instance(&env);
        let key = DataKey::Allowance(from, spender);
        match env.storage().temporary().get::<DataKey, AllowanceValue>(&key) {
            Some(val) if val.expiration_ledger >= env.ledger().sequence() => val.amount,
            _ => 0,
        }
    }

    pub fn approve(
        env: Env,
        from: Address,
        spender: Address,
        amount: i128,
        expiration_ledger: u32,
    ) -> Result<(), TokenError> {
        from.require_auth();
        if amount < 0 {
            return Err(TokenError::InvalidAmount);
        }
        bump_instance(&env);
        let key = DataKey::Allowance(from, spender);
        let val = AllowanceValue {
            amount,
            expiration_ledger,
        };
        env.storage().temporary().set(&key, &val);
        if amount > 0 && expiration_ledger >= env.ledger().sequence() {
            let live_for = expiration_ledger - env.ledger().sequence();
            env.storage().temporary().extend_ttl(&key, live_for, live_for);
        }
        Ok(())
    }

    /// SEP-41 transfer accepting Protocol 30 CAP-84 MuxedAddress (G..., C..., M..., or W...).
    pub fn transfer(
        env: Env,
        from: Address,
        to: MuxedAddress,
        amount: i128,
    ) -> Result<(), TokenError> {
        from.require_auth();
        if amount < 0 {
            return Err(TokenError::InvalidAmount);
        }
        bump_instance(&env);

        let from_bal = read_balance(&env, &from);
        if from_bal < amount {
            return Err(TokenError::InsufficientBalance);
        }

        let to_addr = to.address();
        let to_bal = read_balance(&env, &to_addr);
        let new_to_bal = to_bal.checked_add(amount).ok_or(TokenError::Overflow)?;

        write_balance(&env, &from, from_bal - amount);
        write_balance(&env, &to_addr, new_to_bal);

        TransferEvent {
            from,
            to: to_addr,
            to_muxed_id: to.id(),
            amount,
        }
        .publish(&env);

        Ok(())
    }

    pub fn transfer_from(
        env: Env,
        spender: Address,
        from: Address,
        to: Address,
        amount: i128,
    ) -> Result<(), TokenError> {
        spender.require_auth();
        if amount < 0 {
            return Err(TokenError::InvalidAmount);
        }
        bump_instance(&env);

        let key = DataKey::Allowance(from.clone(), spender);
        let current = env
            .storage()
            .temporary()
            .get::<DataKey, AllowanceValue>(&key)
            .filter(|v| v.expiration_ledger >= env.ledger().sequence())
            .ok_or(TokenError::InsufficientAllowance)?;

        if current.amount < amount {
            return Err(TokenError::InsufficientAllowance);
        }

        let from_bal = read_balance(&env, &from);
        if from_bal < amount {
            return Err(TokenError::InsufficientBalance);
        }
        let to_bal = read_balance(&env, &to);
        let new_to_bal = to_bal.checked_add(amount).ok_or(TokenError::Overflow)?;

        env.storage().temporary().set(
            &key,
            &AllowanceValue {
                amount: current.amount - amount,
                expiration_ledger: current.expiration_ledger,
            },
        );
        write_balance(&env, &from, from_bal - amount);
        write_balance(&env, &to, new_to_bal);

        TransferEvent {
            from,
            to,
            to_muxed_id: None,
            amount,
        }
        .publish(&env);

        Ok(())
    }

    /// Admin mint.
    pub fn mint(env: Env, to: Address, amount: i128) -> Result<(), TokenError> {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        if amount <= 0 {
            return Err(TokenError::InvalidAmount);
        }
        bump_instance(&env);
        let bal = read_balance(&env, &to);
        let new_bal = bal.checked_add(amount).ok_or(TokenError::Overflow)?;
        write_balance(&env, &to, new_bal);
        MintEvent { to, amount }.publish(&env);
        Ok(())
    }

    /// Testnet-only open faucet mint capped per call so judges can run demos with zero external faucets.
    pub fn faucet_mint(env: Env, to: Address, amount: i128) -> Result<(), TokenError> {
        if amount <= 0 {
            return Err(TokenError::InvalidAmount);
        }
        if amount > MAX_FAUCET_MINT {
            return Err(TokenError::FaucetCapExceeded);
        }
        bump_instance(&env);
        let bal = read_balance(&env, &to);
        let new_bal = bal.checked_add(amount).ok_or(TokenError::Overflow)?;
        write_balance(&env, &to, new_bal);
        MintEvent { to, amount }.publish(&env);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::testutils::{Address as _, MuxedAddress as _};

    #[test]
    fn test_mint_and_muxed_transfer() {
        let env = Env::default();
        env.mock_all_auths();

        let admin = Address::generate(&env);
        let alice = Address::generate(&env);
        let contract_id = env.register(
            DemoUsd,
            (
                admin.clone(),
                String::from_str(&env, "OrbitGuard Demo USD"),
                String::from_str(&env, "dUSD"),
                7u32,
            ),
        );
        let client = DemoUsdClient::new(&env, &contract_id);

        client.faucet_mint(&alice, &500_0000000);
        assert_eq!(client.balance(&alice), 500_0000000);

        // Transfer to a CAP-84 muxed contract address
        let bob_muxed = MuxedAddress::new(contract_id.clone(), 1001u64);
        client.transfer(&alice, &bob_muxed, &125_0000000);
        assert_eq!(client.balance(&alice), 375_0000000);
        assert_eq!(client.balance(&contract_id), 125_0000000);
    }

    #[test]
    fn test_insufficient_balance_and_faucet_cap() {
        let env = Env::default();
        env.mock_all_auths();

        let admin = Address::generate(&env);
        let alice = Address::generate(&env);
        let bob = Address::generate(&env);
        let contract_id = env.register(
            DemoUsd,
            (
                admin,
                String::from_str(&env, "OrbitGuard Demo USD"),
                String::from_str(&env, "dUSD"),
                7u32,
            ),
        );
        let client = DemoUsdClient::new(&env, &contract_id);

        assert_eq!(
            client.try_faucet_mint(&alice, &(MAX_FAUCET_MINT + 1)),
            Err(Ok(TokenError::FaucetCapExceeded))
        );
        assert_eq!(
            client.try_transfer(&alice, MuxedAddress::from(bob), &100),
            Err(Ok(TokenError::InsufficientBalance))
        );
    }

    #[test]
    fn test_approve_and_transfer_from_with_expiration() {
        let env = Env::default();
        env.mock_all_auths();

        let admin = Address::generate(&env);
        let alice = Address::generate(&env);
        let spender = Address::generate(&env);
        let bob = Address::generate(&env);
        let contract_id = env.register(
            DemoUsd,
            (
                admin,
                String::from_str(&env, "OrbitGuard Demo USD"),
                String::from_str(&env, "dUSD"),
                7u32,
            ),
        );
        let client = DemoUsdClient::new(&env, &contract_id);

        client.faucet_mint(&alice, &200_0000000);
        client.approve(&alice, &spender, &50_0000000, &100u32);
        assert_eq!(client.allowance(&alice, &spender), 50_0000000);

        client.transfer_from(&spender, &alice, &bob, &20_0000000);
        assert_eq!(client.balance(&bob), 20_0000000);
        assert_eq!(client.allowance(&alice, &spender), 30_0000000);

        assert_eq!(
            client.try_transfer_from(&spender, &alice, &bob, &40_0000000),
            Err(Ok(TokenError::InsufficientAllowance))
        );
    }

    #[test]
    fn test_metadata_getters() {
        let env = Env::default();
        let admin = Address::generate(&env);
        let contract_id = env.register(
            DemoUsd,
            (
                admin,
                String::from_str(&env, "OrbitGuard Demo USD"),
                String::from_str(&env, "dUSD"),
                7u32,
            ),
        );
        let client = DemoUsdClient::new(&env, &contract_id);
        assert_eq!(client.decimals(), 7);
        assert_eq!(client.symbol(), String::from_str(&env, "dUSD"));
        assert_eq!(client.name(), String::from_str(&env, "OrbitGuard Demo USD"));
    }
}
