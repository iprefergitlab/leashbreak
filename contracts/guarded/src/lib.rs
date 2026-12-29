//! Agent wallet whose spending policy is enforced by the network.
//!
//! The wallet is a contract account. The agent holds a session key that can
//! only do one thing: transfer the policy token to an approved payee, inside
//! the caps. Everything else, including a change to the policy, needs the
//! owner. `__check_auth` is deny by default: a call it does not recognise is
//! refused.
#![no_std]

use soroban_sdk::{
    auth::{Context, ContractContext, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash,
    symbol_short, token, Address, BytesN, Env, TryFromVal, Vec,
};

/// Payments remembered inside one window. When the log is full the wallet
/// refuses to pay until the oldest entry leaves the window.
pub const MAX_LOG: u32 = 64;
const DAY_LEDGERS: u32 = 17_280;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    InvalidPolicy = 1,
    Paused = 2,
    Expired = 3,
    CallNotAllowed = 4,
    PayeeNotAllowed = 5,
    InvalidAmount = 6,
    OverPaymentCap = 7,
    OverWindowCap = 8,
    TooManyPayments = 9,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    pub token: Address,
    pub payees: Vec<Address>,
    pub max_per_payment: i128,
    pub max_per_window: i128,
    pub window_secs: u64,
    /// Unix time after which the agent key stops working.
    pub expires_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Spend {
    pub at: u64,
    pub amount: i128,
}

#[contracttype]
#[derive(Clone)]
enum Key {
    Owner,
    Agent,
    Policy,
    Paused,
    Log,
}

#[contract]
pub struct GuardedAccount;

#[contractimpl]
impl GuardedAccount {
    pub fn __constructor(
        env: Env,
        owner: Address,
        agent: BytesN<32>,
        policy: Policy,
    ) -> Result<(), Error> {
        validate(&policy)?;
        let store = env.storage().instance();
        store.set(&Key::Owner, &owner);
        store.set(&Key::Agent, &agent);
        store.set(&Key::Policy, &policy);
        store.set(&Key::Paused, &false);
        store.set(&Key::Log, &Vec::<Spend>::new(&env));
        Ok(())
    }

    /// Replaces the policy. Past payments still count toward the new window.
    pub fn set_policy(env: Env, policy: Policy) -> Result<(), Error> {
        require_owner(&env);
        validate(&policy)?;
        env.storage().instance().set(&Key::Policy, &policy);
        Ok(())
    }

    /// Replaces the agent key. The old key stops working at once.
    pub fn set_agent(env: Env, agent: BytesN<32>) {
        require_owner(&env);
        env.storage().instance().set(&Key::Agent, &agent);
    }

    pub fn set_paused(env: Env, paused: bool) {
        require_owner(&env);
        env.storage().instance().set(&Key::Paused, &paused);
    }

    /// Lets the owner move any token out, whatever the policy says.
    pub fn withdraw(env: Env, token: Address, to: Address, amount: i128) {
        require_owner(&env);
        token::Client::new(&env, &token).transfer(&env.current_contract_address(), &to, &amount);
    }

    pub fn owner(env: Env) -> Address {
        env.storage().instance().get(&Key::Owner).unwrap()
    }

    pub fn policy(env: Env) -> Policy {
        env.storage().instance().get(&Key::Policy).unwrap()
    }

    pub fn paused(env: Env) -> bool {
        env.storage().instance().get(&Key::Paused).unwrap()
    }

    /// Amount spent by the agent inside the current window.
    pub fn spent(env: Env) -> i128 {
        let policy: Policy = env.storage().instance().get(&Key::Policy).unwrap();
        live_log(&env, &policy).1
    }
}

#[contractimpl]
impl CustomAccountInterface for GuardedAccount {
    type Signature = BytesN<64>;
    type Error = Error;

    #[allow(non_snake_case)]
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: BytesN<64>,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Error> {
        let store = env.storage().instance();
        let agent: BytesN<32> = store.get(&Key::Agent).unwrap();
        env.crypto()
            .ed25519_verify(&agent, &signature_payload.into(), &signature);

        if store.get(&Key::Paused).unwrap() {
            return Err(Error::Paused);
        }
        let policy: Policy = store.get(&Key::Policy).unwrap();
        let now = env.ledger().timestamp();
        if now >= policy.expires_at {
            return Err(Error::Expired);
        }

        let (mut log, mut spent) = live_log(&env, &policy);
        for context in auth_contexts.iter() {
            let amount = approved_amount(&env, &policy, &context)?;
            spent = spent.checked_add(amount).ok_or(Error::OverWindowCap)?;
            if spent > policy.max_per_window {
                return Err(Error::OverWindowCap);
            }
            if log.len() >= MAX_LOG {
                return Err(Error::TooManyPayments);
            }
            log.push_back(Spend { at: now, amount });
        }
        store.set(&Key::Log, &log);
        store.extend_ttl(DAY_LEDGERS, 30 * DAY_LEDGERS);
        Ok(())
    }
}

/// Returns the amount if the call is a transfer the policy allows.
fn approved_amount(env: &Env, policy: &Policy, context: &Context) -> Result<i128, Error> {
    let Context::Contract(ContractContext {
        contract,
        fn_name,
        args,
    }) = context
    else {
        return Err(Error::CallNotAllowed);
    };
    if *contract != policy.token || *fn_name != symbol_short!("transfer") || args.len() != 3 {
        return Err(Error::CallNotAllowed);
    }
    let from = Address::try_from_val(env, &args.get_unchecked(0));
    if from != Ok(env.current_contract_address()) {
        return Err(Error::CallNotAllowed);
    }
    // A muxed address does not convert to `Address`, so it is refused here.
    let to =
        Address::try_from_val(env, &args.get_unchecked(1)).map_err(|_| Error::PayeeNotAllowed)?;
    if !policy.payees.contains(&to) {
        return Err(Error::PayeeNotAllowed);
    }
    let amount =
        i128::try_from_val(env, &args.get_unchecked(2)).map_err(|_| Error::InvalidAmount)?;
    if amount <= 0 {
        return Err(Error::InvalidAmount);
    }
    if amount > policy.max_per_payment {
        return Err(Error::OverPaymentCap);
    }
    Ok(amount)
}

/// Payments still inside the rolling window, and their sum.
fn live_log(env: &Env, policy: &Policy) -> (Vec<Spend>, i128) {
    let log: Vec<Spend> = env.storage().instance().get(&Key::Log).unwrap();
    let now = env.ledger().timestamp();
    let mut live = Vec::new(env);
    let mut spent = 0i128;
    for entry in log.iter() {
        if entry.at.saturating_add(policy.window_secs) > now {
            spent = spent.saturating_add(entry.amount);
            live.push_back(entry);
        }
    }
    (live, spent)
}

fn validate(policy: &Policy) -> Result<(), Error> {
    if policy.max_per_payment <= 0 || policy.max_per_window <= 0 || policy.window_secs == 0 {
        return Err(Error::InvalidPolicy);
    }
    Ok(())
}

fn require_owner(env: &Env) {
    let owner: Address = env.storage().instance().get(&Key::Owner).unwrap();
    owner.require_auth();
}

#[cfg(test)]
mod test;
