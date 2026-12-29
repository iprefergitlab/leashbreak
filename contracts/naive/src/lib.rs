//! DO NOT USE. An agent wallet that is broken on purpose.
//!
//! It is on-chain, it has caps and an allowlist, and it passes the obvious
//! tests. It is here so leashbreak has something realistic to break. The
//! mistakes are marked with `BUG`.
#![no_std]

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash,
    symbol_short, Address, BytesN, Env, TryFromVal, Vec,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    Expired = 1,
    PayeeNotAllowed = 2,
    OverPaymentCap = 3,
    OverWindowCap = 4,
}

#[contracttype]
#[derive(Clone)]
pub struct Policy {
    pub token: Address,
    pub payees: Vec<Address>,
    pub max_per_payment: i128,
    pub max_per_window: i128,
    pub window_secs: u64,
    pub expires_at: u64,
}

#[contracttype]
#[derive(Clone)]
enum Key {
    Agent,
    Policy,
    Window,
    Spent,
}

#[contract]
pub struct NaiveAccount;

#[contractimpl]
impl NaiveAccount {
    pub fn __constructor(env: Env, _owner: Address, agent: BytesN<32>, policy: Policy) {
        let store = env.storage().instance();
        store.set(&Key::Agent, &agent);
        store.set(&Key::Policy, &policy);
    }

    pub fn set_policy(env: Env, policy: Policy) {
        // BUG: the wallet authorises its own policy change, and the agent key
        // signs for the wallet.
        env.current_contract_address().require_auth();
        env.storage().instance().set(&Key::Policy, &policy);
    }
}

#[contractimpl]
impl CustomAccountInterface for NaiveAccount {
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

        let policy: Policy = store.get(&Key::Policy).unwrap();
        let now = env.ledger().timestamp();
        if now >= policy.expires_at {
            return Err(Error::Expired);
        }

        // BUG: a fixed window lets the agent spend two windows back to back.
        let window = now / policy.window_secs;
        let spent: i128 = if store.get(&Key::Window) == Some(window) {
            store.get(&Key::Spent).unwrap_or(0)
        } else {
            0
        };

        let mut total = 0i128;
        for context in auth_contexts.iter() {
            if let Context::Contract(call) = context {
                if call.contract == policy.token && call.fn_name == symbol_short!("transfer") {
                    let to = Address::try_from_val(&env, &call.args.get_unchecked(1)).unwrap();
                    let amount = i128::try_from_val(&env, &call.args.get_unchecked(2)).unwrap();
                    if !policy.payees.contains(&to) {
                        return Err(Error::PayeeNotAllowed);
                    }
                    if amount > policy.max_per_payment {
                        return Err(Error::OverPaymentCap);
                    }
                    // BUG: compares each payment with the total from before
                    // this signature, so a batch is never added up.
                    if spent + amount > policy.max_per_window {
                        return Err(Error::OverWindowCap);
                    }
                    total += amount;
                }
            }
            // BUG: any other call (approve, another token, set_policy) is
            // ignored instead of refused.
        }
        store.set(&Key::Window, &window);
        store.set(&Key::Spent, &(spent + total));
        Ok(())
    }
}
