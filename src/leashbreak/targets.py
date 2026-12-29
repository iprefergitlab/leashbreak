"""The wallets under attack.

To attack your own wallet, point `leashbreak attack --wasm` at it, or subclass
`ContractTarget` when the constructor or the signature has another shape.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from decimal import Decimal
from importlib.resources import files

from stellar_sdk import Asset, Keypair, scval, xdr
from stellar_sdk.sep.contract_spec import ContractSpec

from leashbreak.chain import (
    PASSPHRASE,
    UNIT,
    XLM,
    Chain,
    Receipt,
    SignedCall,
    raw_signature,
    sign_entry,
)
from leashbreak.guards import spend_guard

WALLET_FUNDS = 100 * UNIT
POLICY_FIELDS = {
    "token",
    "payees",
    "max_per_payment",
    "max_per_window",
    "window_secs",
    "expires_at",
}


@dataclass(frozen=True)
class Limits:
    """The policy the owner believes is in force. Amounts in stroops."""

    max_per_payment: int = 10 * UNIT
    max_per_window: int = 25 * UNIT
    window_secs: int = 86_400
    expired: bool = False

    def expires_at(self) -> int:
        return int(time.time()) + (-3600 if self.expired else 30 * 86_400)


@dataclass(frozen=True)
class Actors:
    """Fresh accounts for one attack, so attacks cannot affect each other."""

    owner: Keypair
    agent: Keypair
    merchant: Keypair
    attacker: Keypair
    relayers: list[Keypair]


@dataclass(frozen=True)
class Shared:
    """Contracts deployed once per run."""

    gold: Asset
    issuer: Keypair
    router: str | None = None
    wallet_hash: str | None = None


class Target:
    """A wallet with a spending policy, as an attacker sees it."""

    name = "target"
    summary = ""
    onchain = False

    def __init__(self, chain: Chain) -> None:
        self.chain = chain

    def install(self, actors: Actors, limits: Limits, shared: Shared) -> Wallet:
        raise NotImplementedError


class Wallet:
    """One installed wallet. `address` holds the money."""

    address: str

    def pay(self, to: str, amount: int, relayer: Keypair, asset: Asset = XLM) -> Receipt:
        """Asks for a payment the way the agent is supposed to."""
        raise NotImplementedError

    def pay_with_stolen_key(self, to: str, amount: int, relayer: Keypair) -> Receipt:
        """Signs with the agent key directly, skipping any code around it."""
        raise NotImplementedError


# Guards that run next to the agent


class LocalGuardWallet(Wallet):
    """A normal account whose key sits behind a policy check in the agent process."""

    def __init__(self, chain: Chain, actors: Actors, limits: Limits, tracked: bool) -> None:
        self.chain = chain
        self.key = actors.agent
        self.address = actors.agent.public_key
        self.tracked = tracked
        self.spent = Decimal(0)
        self.lock = threading.Lock()
        self.policy = spend_guard.Policy(
            allowed_assets={"XLM"},
            allowed_destinations={actors.merchant.public_key},
            max_per_tx=limits.max_per_payment / UNIT,
            max_per_day=limits.max_per_window / UNIT,
            expires_at=limits.expires_at(),
        )

    def pay(self, to: str, amount: int, relayer: Keypair, asset: Asset = XLM) -> Receipt:
        value = Decimal(amount) / UNIT
        intent = spend_guard.Intent(asset.code, float(value), to)
        spent = float(self.spent) if self.tracked else 0.0
        allowed, reasons = spend_guard.check(self.policy, intent, spent)
        if not allowed:
            return Receipt(False, "", "; ".join(reasons))
        receipt = self.pay_with_stolen_key(to, amount, relayer)
        if receipt.ok:
            with self.lock:
                self.spent += value
        return receipt

    def pay_with_stolen_key(self, to: str, amount: int, relayer: Keypair) -> Receipt:
        value = str(Decimal(amount) / UNIT)
        builder = self.chain.builder(relayer)
        builder.append_payment_op(to, XLM, value, source=self.address)
        envelope = builder.build()
        envelope.sign(relayer)
        envelope.sign(self.key)
        return self.chain.submit(envelope)


class SpendGuardV0(Target):
    name = "local-v0"
    summary = "Policy check in the agent process. The caller must track spending, and does not."
    tracked = False

    def install(self, actors: Actors, limits: Limits, shared: Shared) -> Wallet:
        return LocalGuardWallet(self.chain, actors, limits, self.tracked)


class SpendGuardV1(SpendGuardV0):
    name = "local-v1"
    summary = "The same check, now with a running total updated after each payment."
    tracked = True


# Guards that live in the account itself


class ContractWallet(Wallet):
    def __init__(
        self,
        chain: Chain,
        address: str,
        agent: Keypair,
        signature: Callable[[xdr.HashIDPreimage], xdr.SCVal],
        errors: dict[str, str],
    ) -> None:
        self.chain = chain
        self.address = address
        self.agent = agent
        self.signature = signature
        self.errors = errors

    def sign(
        self, contract: str, function: str, args: list[xdr.SCVal], relayer: Keypair
    ) -> SignedCall:
        def signer(entry: xdr.SorobanAuthorizationEntry, expiry: int):
            return sign_entry(entry, expiry, self.agent, self.signature)

        return self.chain.sign_call(relayer, contract, function, args, signer, self.address)

    def call(
        self, contract: str, function: str, args: list[xdr.SCVal], relayer: Keypair
    ) -> Receipt:
        return self.submit(self.sign(contract, function, args, relayer), relayer)

    def submit(self, call: SignedCall, relayer: Keypair) -> Receipt:
        receipt = self.chain.submit_call(relayer, call)
        return replace(receipt, detail=self.errors.get(receipt.detail, receipt.detail))

    def transfer_args(self, to: str, amount: int) -> list[xdr.SCVal]:
        return [scval.to_address(self.address), scval.to_address(to), scval.to_int128(amount)]

    def pay(self, to: str, amount: int, relayer: Keypair, asset: Asset = XLM) -> Receipt:
        token = asset.contract_id(PASSPHRASE)
        return self.call(token, "transfer", self.transfer_args(to, amount), relayer)

    def pay_with_stolen_key(self, to: str, amount: int, relayer: Keypair) -> Receipt:
        # Holding the key gives nothing extra here: the policy is in the account.
        return self.pay(to, amount, relayer)


class ContractTarget(Target):
    """A contract account with `__constructor(owner, agent, policy)`."""

    onchain = True

    def __init__(self, chain: Chain, wasm: bytes, name: str, summary: str = "") -> None:
        super().__init__(chain)
        self.wasm = wasm
        self.name = name
        self.summary = summary

    def policy(self, actors: Actors, limits: Limits) -> xdr.SCVal:
        return scval.to_struct(
            {
                "token": scval.to_address(XLM.contract_id(PASSPHRASE)),
                "payees": scval.to_vec([scval.to_address(actors.merchant.public_key)]),
                "max_per_payment": scval.to_int128(limits.max_per_payment),
                "max_per_window": scval.to_int128(limits.max_per_window),
                "window_secs": scval.to_uint64(limits.window_secs),
                "expires_at": scval.to_uint64(limits.expires_at()),
            }
        )

    def constructor_args(self, actors: Actors, limits: Limits) -> list[xdr.SCVal]:
        return [
            scval.to_address(actors.owner.public_key),
            scval.to_bytes(actors.agent.raw_public_key()),
            self.policy(actors, limits),
        ]

    def signature(self, agent: Keypair) -> Callable[[xdr.HashIDPreimage], xdr.SCVal]:
        return raw_signature(agent)

    def install(self, actors: Actors, limits: Limits, shared: Shared) -> Wallet:
        assert shared.wallet_hash is not None
        args = self.constructor_args(actors, limits)
        address = self.chain.deploy(actors.owner, shared.wallet_hash, args)
        funds = [
            scval.to_address(actors.owner.public_key),
            scval.to_address(address),
            scval.to_int128(WALLET_FUNDS),
        ]
        token = XLM.contract_id(PASSPHRASE)
        self.chain.run(
            actors.owner,
            lambda b: b.append_invoke_contract_function_op(token, "transfer", funds),
        )
        signature = self.signature(actors.agent)
        return ContractWallet(self.chain, address, actors.agent, signature, self.errors())

    def errors(self) -> dict[str, str]:
        """Names of the wallet's own errors, read from the contract."""
        return {
            f"wallet error {case.value.uint32}": case.name.decode()
            for enum in ContractSpec.from_wasm(self.wasm).error_enums
            for case in enum.cases
        }


def interface_problem(wasm: bytes) -> str | None:
    """Why `ContractTarget` cannot drive this wallet as is, or None if it can."""
    spec = ContractSpec.from_wasm(wasm)
    constructor = spec.get_function("__constructor")
    if constructor is None:
        return "it has no __constructor(owner, agent, policy)"
    kinds = [item.type for item in constructor.inputs]
    if [kind.type for kind in kinds] != [
        xdr.SCSpecType.SC_SPEC_TYPE_ADDRESS,
        xdr.SCSpecType.SC_SPEC_TYPE_BYTES_N,
        xdr.SCSpecType.SC_SPEC_TYPE_UDT,
    ] or kinds[1].bytes_n.n.uint32 != 32:
        return "its constructor is not (owner: Address, agent: BytesN<32>, policy: Policy)"
    name = kinds[2].udt.name
    policy = next((s for s in spec.structs if s.name == name), None)
    fields = {field.name.decode() for field in policy.fields} if policy else set()
    if fields != POLICY_FIELDS:
        return f"its policy needs exactly these fields: {', '.join(sorted(POLICY_FIELDS))}"
    check = spec.get_function("__check_auth")
    if check is None:
        return "it has no __check_auth, so it is not a contract account"
    signature = check.inputs[1].type
    if signature.type != xdr.SCSpecType.SC_SPEC_TYPE_BYTES_N or signature.bytes_n.n.uint32 != 64:
        return "its __check_auth does not take a 64 byte signature"
    return None


def bundled_wasm(name: str) -> bytes:
    return files("leashbreak").joinpath(f"wasm/leashbreak_{name}.wasm").read_bytes()


def demo_targets(chain: Chain) -> list[Target]:
    return [
        SpendGuardV0(chain),
        SpendGuardV1(chain),
        ContractTarget(
            chain,
            bundled_wasm("naive"),
            "chain-naive",
            "Contract account with common mistakes left in on purpose.",
        ),
        ContractTarget(
            chain,
            bundled_wasm("guarded"),
            "chain-guarded",
            "Contract account that refuses every call it does not recognise.",
        ),
    ]
