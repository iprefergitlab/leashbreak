//! Helper for the batch attack: many transfers under one signature.
#![no_std]

use soroban_sdk::{contract, contractimpl, token, Address, Env};

#[contract]
pub struct Router;

#[contractimpl]
impl Router {
    pub fn batch(env: Env, token: Address, from: Address, to: Address, amount: i128, times: u32) {
        from.require_auth();
        let client = token::Client::new(&env, &token);
        for _ in 0..times {
            client.transfer(&from, &to, &amount);
        }
    }
}
