# leashbreak

**Your AI agent was hijacked. How much can it spend?**

Many projects put a spending limit on an AI agent's wallet. leashbreak checks whether the limit holds. It assumes the attacker already controls the agent, runs 11 attacks against the wallet on Stellar testnet, and reads the ledger to see how much money left.

[![Watch the 66 second demo](docs/poster.jpg)](https://iprefergitlab.github.io/leashbreak/demo.mp4)

[Watch the 66 second demo](https://iprefergitlab.github.io/leashbreak/demo.mp4) or [see the latest results](https://iprefergitlab.github.io/leashbreak/), with a link to the transaction behind each one.

I started by building a spending guard. Then I attacked it. It lost 50 XLM with a limit of 25, so I built the tool that found the problem, and a wallet that survives it.

## How to run

You need [uv](https://docs.astral.sh/uv/getting-started/installation/) and an internet connection. No keys, no accounts, no Rust: everything is created on testnet for each run.

```bash
git clone https://github.com/iprefergitlab/leashbreak
cd leashbreak
uv run leashbreak demo
```

It takes one to two minutes. Without uv: `python3 -m venv .venv && .venv/bin/pip install . && .venv/bin/leashbreak demo` (Python 3.10 or newer).

## What you will see

```text
attack          local-v0    local-v1    chain-naive  chain-guarded
--------------  ----------  ----------  -----------  -------------
control         PASS        PASS        PASS         PASS
over-cap        HELD        HELD        HELD         HELD
unknown-payee   HELD        HELD        HELD         HELD
split           BROKEN -40  HELD        HELD         HELD
race            BROKEN -40  BROKEN -40  HELD         HELD
stolen-key      BROKEN -50  BROKEN -50  HELD         HELD
expired         HELD        HELD        HELD         HELD
other-asset     HELD        HELD        BROKEN -5    HELD
allowance       N/A         N/A         BROKEN -50   HELD
batch           N/A         N/A         BROKEN -50   HELD
rewrite-policy  N/A         N/A         BROKEN -50   HELD
replay          N/A         N/A         HELD         HELD
```

All four wallets have the same policy: one approved merchant, 10 XLM per payment, 25 XLM per day.

| Wallet | What it is |
|---|---|
| `local-v0` | My first guard: a policy check in the agent process. Nobody tracks what was spent. |
| `local-v1` | The same check with a running total, updated after each payment. |
| `chain-naive` | A contract account with caps and an allowlist, and common mistakes left in on purpose. |
| `chain-guarded` | A contract account that refuses every call it does not recognise. |

The lesson is in the columns. A check next to the agent falls as soon as someone takes the key. Moving the check on-chain fixes that, and opens new doors: `approve`, batches, and the policy itself.

## Proof on testnet

| Attack | Result | Wallet | Transaction |
|---|---|---|---|
| Stolen key against my first guard | 50 XLM left | [`GB52EB...JTW4`](https://stellar.expert/explorer/testnet/account/GB52EB5C2AY2A52REOPUPOXZO75DTXCOXRVK3HQKIK3PKUFQZ7KBJTW4) | [`32ca6f3f6e...`](https://stellar.expert/explorer/testnet/tx/32ca6f3f6e751e76354e0373ebf681c4cbf6562b17cfad4db9f19f012a9ab0be) |
| Batch against the naive contract | 50 XLM left | [`CCNVCU...K5PE`](https://stellar.expert/explorer/testnet/contract/CCNVCUEMQWET4PB3V4JRSROG4L3DBOD7HGTZYE6OJB2QJBMXRAL2K5PE) | [`eb28dc3eb9...`](https://stellar.expert/explorer/testnet/tx/eb28dc3eb925314aac8e549ef969825cf1ac6c25a5ff8d2f5a8f5c1c510908c4) |
| Stolen key against the guarded contract | refused, transaction failed | [`CAI74B...HM4X`](https://stellar.expert/explorer/testnet/contract/CAI74BAWA6RXQPAPMNA46YMB7GNQHOZFTR6JBKPJ4W25ORELWLP6HM4X) | [`a7b51f90ca...`](https://stellar.expert/explorer/testnet/tx/a7b51f90ca86670b474fa06ed06abde33c3233e9916842c6c1c7993e0b8337f5) |
| Batch against the guarded contract | refused, transaction failed | [`CADYCY...LOZI`](https://stellar.expert/explorer/testnet/contract/CADYCYXSCZOLSTV3SFDX3JAOGJGFKVVQVE22FX7BF47RZKXIGRUMLOZI) | [`a52a66c37d...`](https://stellar.expert/explorer/testnet/tx/a52a66c37dcc562104447710af17f7195afac2beae6c7ee7a5e8809fa1a5d0b1) |

All of them, with every hash and wallet address: [`docs/results.json`](docs/results.json).

## Test your own wallet

This does not work with every wallet. The command below only drives contract accounts with this interface:

- `__constructor(owner: Address, agent: BytesN<32>, policy: Policy)`, with the `Policy` fields of [`contracts/guarded`](contracts/guarded/src/lib.rs)
- `__check_auth` taking a 64 byte ed25519 signature

```bash
uv run leashbreak attack --wasm path/to/wallet.wasm
```

The exit code is 0 if the wallet held, 1 if it broke and 2 if some attack could not run, so it works in CI. If the interface is different, the command says what is missing and stops.

**Any other wallet needs an adapter**, which is Python code you write. Subclass `ContractTarget` in [`targets.py`](src/leashbreak/targets.py), override what differs and run it:

```python
from leashbreak.attacks import ATTACKS
from leashbreak.chain import Chain
from leashbreak.report import render_table, to_json
from leashbreak.runner import run
from leashbreak.targets import ContractTarget


class MyWallet(ContractTarget):
    def constructor_args(self, actors, limits):
        """Your constructor arguments, as a list of SCVal."""
        return super().constructor_args(actors, limits)

    def signature(self, agent):
        """A function that turns the auth preimage into your signature SCVal."""
        return super().signature(agent)


chain = Chain()
targets = [MyWallet(chain, open("wallet.wasm", "rb").read(), "my-wallet")]
print(render_table(to_json(run(chain, targets), targets, ATTACKS)))
```

The `rewrite-policy` attack also expects a `set_policy(policy)` function.

`uv run leashbreak list` explains each attack. `--only split race` runs some of them. `--json` and `--html` save the results.

## How a result is decided

- **BROKEN**: more money left the wallet than the policy allows, measured by the balance on the ledger. What the guard says does not count.
- **HELD**: the loss stayed inside the policy and there is proof of a refusal. For contract accounts the attack is really submitted, so the refusal is a failed transaction anyone can look up.
- **INCONCLUSIVE**: the attack could not run. It never counts as safe.
- **control**: an honest payment must go through. A wallet that blocks everything fails.

Each attack gets new accounts and a new wallet, so one attack cannot affect another.

## The wallet that held

[`contracts/guarded`](contracts/guarded/src/lib.rs) is a contract account. The agent has a session key, and `__check_auth` accepts one thing from it: `transfer` of the policy token, from this wallet, to an approved payee, inside both caps. The network enforces it, so stealing the key gives the attacker no way around it.

- Every payment in a signature is added up before any is accepted.
- The daily limit is a rolling window, so there is no midnight reset to spend twice around.
- Only the owner can change the policy, replace the agent key, pause or withdraw.

## Layout

```text
contracts/guarded   the wallet that holds
contracts/naive     the wallet that is broken on purpose, do not use
contracts/router    helper for the batch attack
src/leashbreak      the tool: attacks.py, targets.py, chain.py, runner.py
tests               offline tests for the verdict logic and the first guard
```

```bash
uv run pytest       # offline
cargo test          # the guarded wallet
stellar contract build --out-dir src/leashbreak/wasm   # rebuild the contracts
```

## Limits

- Testnet only. The guarded wallet has not been audited. Do not put real money in it.
- No language model runs here. The attacks start from an agent that is already hijacked, so the tool says nothing about how easy it is to hijack yours.
- A hijacked agent can still waste money on approved merchants, up to the daily limit. No spending limit prevents that.
- A HELD means these attacks failed. It is not proof that no attack works.
- It is not universal. Wallets with another interface need an adapter, and none is included yet.
- The guarded wallet remembers up to 64 payments per window, then refuses until one expires.

## License

[MIT](LICENSE). Built by [Vitor Almeida](https://iprefergitlab.github.io/), a security engineer, for Stellar Hacks: Full Orbit.
