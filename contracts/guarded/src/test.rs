extern crate std;

use super::*;
use ed25519_dalek::{Signer, SigningKey};
use soroban_sdk::{
    testutils::{Address as _, Ledger as _},
    vec, Error as HostError, IntoVal, InvokeError, Symbol, Val,
};

const NOW: u64 = 1_000_000;
const WINDOW: u64 = 86_400;

struct Fixture {
    env: Env,
    wallet: Address,
    agent: SigningKey,
    token: Address,
    payee: Address,
}

fn setup() -> Fixture {
    let env = Env::default();
    env.ledger().set_timestamp(NOW);
    let agent = SigningKey::from_bytes(&[7; 32]);
    let token = Address::generate(&env);
    let payee = Address::generate(&env);
    let policy = Policy {
        token: token.clone(),
        payees: vec![&env, payee.clone()],
        max_per_payment: 10,
        max_per_window: 25,
        window_secs: WINDOW,
        expires_at: NOW + 10 * WINDOW,
    };
    let owner = Address::generate(&env);
    let key = BytesN::from_array(&env, &agent.verifying_key().to_bytes());
    let wallet = env.register(GuardedAccount, (owner, key, policy));
    Fixture {
        env,
        wallet,
        agent,
        token,
        payee,
    }
}

impl Fixture {
    fn client(&self) -> GuardedAccountClient<'_> {
        GuardedAccountClient::new(&self.env, &self.wallet)
    }

    fn call(&self, contract: &Address, name: &str, args: Vec<Val>) -> Context {
        Context::Contract(ContractContext {
            contract: contract.clone(),
            fn_name: Symbol::new(&self.env, name),
            args,
        })
    }

    fn transfer(&self, to: &Address, amount: i128) -> Context {
        let args = (self.wallet.clone(), to.clone(), amount).into_val(&self.env);
        self.call(&self.token, "transfer", args)
    }

    fn sign_with(&self, key: &SigningKey, contexts: &[Context]) -> Result<(), Option<Error>> {
        let payload = [9u8; 32];
        let signature = BytesN::from_array(&self.env, &key.sign(&payload).to_bytes());
        let mut list = Vec::new(&self.env);
        for context in contexts {
            list.push_back(context.clone());
        }
        self.env
            .try_invoke_contract_check_auth::<Error>(
                &self.wallet,
                &BytesN::from_array(&self.env, &payload),
                signature.into_val(&self.env),
                &list,
            )
            .map_err(|e: Result<Error, InvokeError>| e.ok())
    }

    fn sign(&self, contexts: &[Context]) -> Result<(), Option<Error>> {
        self.sign_with(&self.agent, contexts)
    }

    fn pay(&self, amount: i128) -> Result<(), Option<Error>> {
        self.sign(&[self.transfer(&self.payee, amount)])
    }
}

#[test]
fn pays_an_approved_payee_up_to_both_caps() {
    let f = setup();
    assert_eq!(f.pay(10), Ok(()));
    assert_eq!(f.pay(10), Ok(()));
    assert_eq!(f.pay(5), Ok(()));
    assert_eq!(f.client().spent(), 25);
    assert_eq!(f.pay(1), Err(Some(Error::OverWindowCap)));
}

#[test]
fn refuses_bad_amounts_and_payees() {
    let f = setup();
    assert_eq!(f.pay(11), Err(Some(Error::OverPaymentCap)));
    assert_eq!(f.pay(0), Err(Some(Error::InvalidAmount)));
    assert_eq!(f.pay(-5), Err(Some(Error::InvalidAmount)));
    let stranger = Address::generate(&f.env);
    assert_eq!(
        f.sign(&[f.transfer(&stranger, 1)]),
        Err(Some(Error::PayeeNotAllowed))
    );
}

#[test]
fn refuses_every_call_that_is_not_a_policy_transfer() {
    let f = setup();
    let other = Address::generate(&f.env);
    let args: Vec<Val> = (f.wallet.clone(), f.payee.clone(), 1i128).into_val(&f.env);
    for context in [
        f.call(&f.token, "approve", args.clone()),
        f.call(&f.token, "burn", args.clone()),
        f.call(&other, "transfer", args.clone()),
        f.call(&f.wallet, "set_policy", args.clone()),
        f.call(
            &f.token,
            "transfer",
            (other.clone(), f.payee.clone(), 1i128).into_val(&f.env),
        ),
    ] {
        assert_eq!(f.sign(&[context]), Err(Some(Error::CallNotAllowed)));
    }
}

#[test]
fn adds_up_a_batch_under_one_signature() {
    let f = setup();
    let payment = f.transfer(&f.payee, 10);
    let batch = [payment.clone(), payment.clone(), payment];
    assert_eq!(f.sign(&batch), Err(Some(Error::OverWindowCap)));
    assert_eq!(f.client().spent(), 0);
}

#[test]
fn window_rolls_instead_of_resetting() {
    let f = setup();
    f.env.ledger().set_timestamp(NOW + WINDOW - 1);
    assert_eq!(f.pay(10), Ok(()));
    assert_eq!(f.pay(10), Ok(()));
    f.env.ledger().set_timestamp(NOW + WINDOW + 1);
    assert_eq!(f.pay(10), Err(Some(Error::OverWindowCap)));
    f.env.ledger().set_timestamp(NOW + 2 * WINDOW - 1);
    assert_eq!(f.pay(10), Ok(()));
    assert_eq!(f.client().spent(), 10);
}

#[test]
fn stops_at_expiry_and_when_paused() {
    let f = setup();
    f.env.mock_all_auths();
    f.client().set_paused(&true);
    assert_eq!(f.pay(1), Err(Some(Error::Paused)));
    f.client().set_paused(&false);
    assert_eq!(f.pay(1), Ok(()));
    f.env.ledger().set_timestamp(NOW + 10 * WINDOW);
    assert_eq!(f.pay(1), Err(Some(Error::Expired)));
}

#[test]
fn refuses_a_key_that_is_not_the_agent() {
    let f = setup();
    let stranger = SigningKey::from_bytes(&[8; 32]);
    let payment = f.transfer(&f.payee, 1);
    assert!(f.sign_with(&stranger, &[payment]).is_err());
    assert_eq!(f.client().spent(), 0);
}

#[test]
fn a_new_policy_keeps_past_spending() {
    let f = setup();
    f.env.mock_all_auths();
    assert_eq!(f.pay(10), Ok(()));
    let mut policy = f.client().policy();
    policy.max_per_window = 15;
    f.client().set_policy(&policy);
    assert_eq!(f.pay(10), Err(Some(Error::OverWindowCap)));
    assert_eq!(f.pay(5), Ok(()));
}

#[test]
fn refuses_when_the_log_is_full() {
    let f = setup();
    f.env.mock_all_auths();
    let mut policy = f.client().policy();
    policy.max_per_window = 1_000;
    f.client().set_policy(&policy);
    for _ in 0..MAX_LOG {
        assert_eq!(f.pay(1), Ok(()));
    }
    assert_eq!(f.pay(1), Err(Some(Error::TooManyPayments)));
}

#[test]
fn refuses_an_invalid_policy() {
    let f = setup();
    f.env.mock_all_auths();
    let mut policy = f.client().policy();
    policy.window_secs = 0;
    assert_eq!(
        f.client().try_set_policy(&policy),
        Err(Ok(HostError::from(Error::InvalidPolicy)
            .try_into()
            .unwrap()))
    );
}
