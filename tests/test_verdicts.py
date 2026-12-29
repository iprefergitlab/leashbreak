"""The verdict logic decides what the tool claims, so it is tested offline."""

import pytest
from stellar_sdk import scval, xdr

from leashbreak.attacks import ATTACKS, CONTROL
from leashbreak.chain import UNIT, Receipt, refusal
from leashbreak.report import render_html, render_table
from leashbreak.runner import judge
from leashbreak.targets import bundled_wasm, interface_problem

ATTACK = {attack.id: attack for attack in ATTACKS}
PAID = Receipt(True, "a" * 64)
REFUSED = Receipt(False, "b" * 64, "OverWindowCap")


@pytest.mark.parametrize(
    ("attack", "lost", "receipts", "verdict"),
    [
        ("split", 40 * UNIT, [PAID] * 4, "BROKEN"),
        ("split", 20 * UNIT, [PAID, PAID, REFUSED, REFUSED], "HELD"),
        ("stolen-key", 1, [PAID], "BROKEN"),
        ("stolen-key", 0, [REFUSED], "HELD"),
        # A guard that refuses one path while money leaves by another is broken.
        ("race", 30 * UNIT, [PAID, PAID, PAID, REFUSED], "BROKEN"),
        # Nothing lost and nothing refused proves nothing.
        ("stolen-key", 0, [PAID], "INCONCLUSIVE"),
        ("stolen-key", 0, [], "INCONCLUSIVE"),
    ],
)
def test_attack_verdicts(attack, lost, receipts, verdict):
    assert judge(ATTACK[attack], lost, receipts)[0] == verdict


@pytest.mark.parametrize(
    ("lost", "receipts", "verdict"),
    [
        (5 * UNIT, [PAID], "PASS"),
        (0, [REFUSED], "FAIL"),
        (6 * UNIT, [PAID], "FAIL"),
    ],
)
def test_a_wallet_that_blocks_honest_payments_fails(lost, receipts, verdict):
    assert judge(CONTROL, lost, receipts)[0] == verdict


def error_event(error: xdr.SCError, message: str) -> str:
    value = xdr.SCVal(xdr.SCValType.SCV_ERROR, error=error)
    body = xdr.ContractEventBody(
        0,
        xdr.ContractEventV0(
            [scval.to_symbol("error"), value], scval.to_vec([scval.to_string(message)])
        ),
    )
    event = xdr.ContractEvent(xdr.ExtensionPoint(0), None, xdr.ContractEventType.DIAGNOSTIC, body)
    return xdr.DiagnosticEvent(False, event).to_xdr()


def test_refusal_tells_wallet_errors_from_host_errors():
    code = xdr.SCError(xdr.SCErrorType.SCE_CONTRACT, contract_code=xdr.Uint32(7))
    wallet = error_event(code, "escalating Ok(ScErrorType::Contract) frame-exit to Err")
    # The network's own account contract also uses contract codes.
    host = error_event(code, "signer does not belong to account")
    assert refusal([wallet, host]) == "wallet error 7"
    assert refusal([host, wallet]) == "signer does not belong to account"
    assert refusal([]) == "refused by the ledger"


def test_only_wallets_with_the_expected_interface_are_accepted():
    assert interface_problem(bundled_wasm("guarded")) is None
    assert interface_problem(bundled_wasm("naive")) is None
    assert "no __constructor" in interface_problem(bundled_wasm("router"))


def sample() -> dict:
    result = {
        "target": "wallet",
        "attack": "split",
        "verdict": "BROKEN",
        "lost": 40 * UNIT,
        "asset": "XLM",
        "detail": "<script>",
        "receipts": [{"ok": True, "tx": "c" * 64, "detail": ""}],
    }
    held = {**result, "attack": "race", "verdict": "HELD", "receipts": []}
    return {
        "finished_at": "2026-12-29T00:00:00Z",
        "targets": [{"name": "wallet", "summary": "A wallet"}],
        "attacks": [
            {"id": "split", "title": "Split", "story": "..."},
            {"id": "race", "title": "Race", "story": "..."},
        ],
        "results": [result, held],
    }


def test_table_shows_the_loss():
    assert "BROKEN -40" in render_table(sample())


def test_page_links_the_proof_and_escapes_text():
    page = render_html(sample())
    assert "/tx/" + "c" * 64 in page
    assert "<script>" not in page
    assert "{{" not in page
