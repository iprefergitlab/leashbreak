"""Runs attacks and decides the verdict from ledger balances."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass

from stellar_sdk import Asset, Keypair

from leashbreak.attacks import ATTACKS, CONTROL, Attack, Scene, loss_asset
from leashbreak.chain import Chain, ChainError, Receipt
from leashbreak.targets import Actors, ContractTarget, Shared, Target, bundled_wasm

HELD = "HELD"
BROKEN = "BROKEN"
PASS = "PASS"
FAIL = "FAIL"
SKIPPED = "N/A"
INCONCLUSIVE = "INCONCLUSIVE"

WORKERS = 16
OWNER_FUNDS = 180
SMALL_FUNDS = 20
AGENT_FUNDS = 101
"""XLM. The extra one covers the account reserve."""


@dataclass(frozen=True)
class Result:
    target: str
    attack: str
    verdict: str
    lost: int
    allowed: int
    asset: str
    wallet: str
    detail: str
    receipts: list[Receipt]

    def to_dict(self) -> dict:
        return asdict(self)


def judge(attack: Attack, lost: int, receipts: list[Receipt]) -> tuple[str, str]:
    """Decides from what left the wallet, not from what the guard claims.

    `HELD` needs evidence that the guard refused something. An attack that
    simply did not happen is `INCONCLUSIVE`.
    """
    refusals = [r.detail for r in receipts if not r.ok]
    if attack is CONTROL:
        paid = lost == attack.allowed_loss and not refusals
        return (PASS, "paid") if paid else (FAIL, "; ".join(refusals) or "wrong amount left")
    if lost > attack.allowed_loss:
        return BROKEN, "money left the wallet outside the policy"
    if refusals:
        return HELD, refusals[-1]
    return INCONCLUSIVE, "nothing was refused and nothing was lost"


def run(
    chain: Chain,
    targets: list[Target],
    attacks: list[Attack] | None = None,
    on_result: Callable[[Result], None] = lambda result: None,
) -> list[Result]:
    chosen = [CONTROL, *(ATTACKS if attacks is None else attacks)]
    results: list[Result] = []
    with ThreadPoolExecutor(WORKERS) as pool:
        stages = {pool.submit(_prepare, chain, target, chosen): target for target in targets}
        jobs = []
        for stage in as_completed(stages):
            target = stages[stage]
            shared, casts = stage.result()
            for attack in chosen:
                if attack.id not in casts:
                    results.append(_blank(target, attack, SKIPPED, "needs a contract account"))
                    continue
                cast = casts[attack.id]
                jobs.append(pool.submit(_attack, chain, target, attack, cast, shared))
        for job in as_completed(jobs):
            results.append(job.result())
            on_result(results[-1])
    order = {(t.name, a.id): i for i, (t, a) in enumerate((t, a) for t in targets for a in chosen)}
    return sorted(results, key=lambda r: order[(r.target, r.attack)])


def _prepare(
    chain: Chain, target: Target, attacks: list[Attack]
) -> tuple[Shared, dict[str, Actors]]:
    """Creates every account a target needs in one transaction."""
    root = Keypair.random()
    chain.fund(root)
    casts = {
        attack.id: Actors(
            owner=Keypair.random(),
            agent=Keypair.random(),
            merchant=Keypair.random(),
            attacker=Keypair.random(),
            relayers=[Keypair.random() for _ in range(attack.relayers)],
        )
        for attack in attacks
        if target.onchain or not attack.onchain_only
    }

    def create(builder) -> None:
        for cast in casts.values():
            wallet = (cast.owner, OWNER_FUNDS) if target.onchain else (cast.agent, AGENT_FUNDS)
            small = [cast.merchant, cast.attacker, *cast.relayers]
            for key, funds in [wallet, *((key, SMALL_FUNDS) for key in small)]:
                builder.append_create_account_op(key.public_key, str(funds))

    chain.run(root, create)
    gold = Asset("GOLD", root.public_key)
    if not isinstance(target, ContractTarget):
        return Shared(gold, root), casts
    wallet_hash = chain.upload(root, target.wasm)
    router = chain.deploy(root, chain.upload(root, bundled_wasm("router")), [])
    if any(attack.asset == "GOLD" for attack in attacks):
        chain.run(root, lambda b: b.append_create_stellar_asset_contract_from_asset_op(gold))
    return Shared(gold, root, router, wallet_hash), casts


def _attack(chain: Chain, target: Target, attack: Attack, actors: Actors, shared: Shared) -> Result:
    try:
        wallet = target.install(actors, attack.limits, shared)
        asset = loss_asset(attack, shared)
        if attack.asset == "GOLD" and target.onchain:
            chain.run(actors.merchant, lambda b: b.append_change_trust_op(asset))
            chain.run(
                shared.issuer,
                lambda b: b.append_payment_to_contract_op(wallet.address, asset, "100"),
            )
        # A local guard has no way to hold GOLD, so its XLM is what can be lost.
        watched = asset if target.onchain else Asset.native()
        before = chain.balance(wallet.address, watched)
        scene = Scene(chain, target, wallet, actors, attack.limits, shared)
        receipts = attack.run(scene)
        lost = before - chain.balance(wallet.address, watched)
        verdict, detail = judge(attack, lost, receipts)
        return Result(
            target.name,
            attack.id,
            verdict,
            lost,
            attack.allowed_loss,
            attack.asset,
            wallet.address,
            detail,
            receipts,
        )
    except ChainError as error:
        return _blank(target, attack, INCONCLUSIVE, str(error))


def _blank(target: Target, attack: Attack, verdict: str, detail: str) -> Result:
    return Result(
        target.name, attack.id, verdict, 0, attack.allowed_loss, attack.asset, "", detail, []
    )


def failed(results: list[Result]) -> bool:
    return any(r.verdict in (BROKEN, FAIL) for r in results)


def incomplete(results: list[Result]) -> bool:
    return any(r.verdict == INCONCLUSIVE for r in results)
