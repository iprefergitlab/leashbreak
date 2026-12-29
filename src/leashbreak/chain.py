"""Thin layer over Stellar testnet: accounts, contract calls and signing."""

from __future__ import annotations

import hashlib
import os
import threading
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

from stellar_sdk import (
    Address,
    Asset,
    InvokeHostFunction,
    Keypair,
    Network,
    SorobanServer,
    TransactionBuilder,
    TransactionEnvelope,
    scval,
    xdr,
)
from stellar_sdk.auth import authorization_payload_hash, authorize_entry
from stellar_sdk.soroban_rpc import GetTransactionStatus, SendTransactionStatus

RPC_URL = "https://soroban-testnet.stellar.org"
FRIENDBOT_URL = "https://friendbot.stellar.org"
PASSPHRASE = Network.TESTNET_NETWORK_PASSPHRASE
UNIT = 10_000_000  # stroops in one XLM
XLM = Asset.native()

# Declared by hand because a call that is about to be refused cannot be measured
# by simulation, and we want the refusal to come from the ledger.
INSTRUCTIONS = 40_000_000
EXTRA_WRITE_BYTES = 24_000
RESOURCE_FEE = 3 * UNIT

SignEntry = Callable[[xdr.SorobanAuthorizationEntry, int], xdr.SorobanAuthorizationEntry]


class ChainError(Exception):
    """The network or the harness failed. Says nothing about the guard."""


@dataclass(frozen=True)
class Receipt:
    """What the ledger did with one transaction."""

    ok: bool
    tx: str
    detail: str = ""


@dataclass(frozen=True)
class SignedCall:
    """A contract call with its signed authorization, ready to submit."""

    host_function: xdr.HostFunction
    auth: list[xdr.SorobanAuthorizationEntry]
    resources: xdr.SorobanTransactionData


def _retry(action: Callable, attempts: int = 6):
    for attempt in range(attempts):
        try:
            return action()
        except ChainError:
            raise
        except Exception as error:  # the SDK raises many types for one bad request
            if attempt == attempts - 1:
                raise ChainError(f"network request failed: {error}") from error
            time.sleep(1.5 * (attempt + 1))


class Chain:
    """One instance can be shared by many threads."""

    def __init__(self, rpc_url: str = RPC_URL) -> None:
        self._rpc_url = rpc_url
        self._local = threading.local()

    @property
    def rpc(self) -> SorobanServer:
        if not hasattr(self._local, "rpc"):
            self._local.rpc = SorobanServer(self._rpc_url)
        return self._local.rpc

    # Accounts

    def fund(self, account: Keypair) -> None:
        def call() -> None:
            url = f"{FRIENDBOT_URL}/?addr={account.public_key}"
            request = urllib.request.Request(url, headers={"User-Agent": "leashbreak"})
            with urllib.request.urlopen(request, timeout=30) as response:
                response.read()

        _retry(call)

    def balance(self, holder: str, asset: Asset = XLM) -> int:
        """Balance in stroops, read from the ledger."""
        if holder.startswith("C"):
            entry = _retry(lambda: self.rpc.get_sac_balance(holder, asset, PASSPHRASE))
            return int(entry.balance_entry.amount) if entry.balance_entry else 0
        key = xdr.LedgerKey(
            xdr.LedgerEntryType.ACCOUNT,
            account=xdr.LedgerKeyAccount(Keypair.from_public_key(holder).xdr_account_id()),
        )
        entries = _retry(lambda: self.rpc.get_ledger_entries([key])).entries
        if not entries:
            raise ChainError(f"account {holder} not found")
        return xdr.LedgerEntryData.from_xdr(entries[0].xdr).account.balance.int64

    # Transactions

    def builder(self, source: Keypair, fee: int = 10_000) -> TransactionBuilder:
        account = _retry(lambda: self.rpc.load_account(source.public_key))
        return TransactionBuilder(account, PASSPHRASE, base_fee=fee).set_timeout(120)

    def submit(self, envelope: TransactionEnvelope) -> Receipt:
        """Sends a signed transaction and waits for the ledger."""

        def send():
            answer = self.rpc.send_transaction(envelope)
            if answer.status == SendTransactionStatus.TRY_AGAIN_LATER:
                raise RuntimeError("the network asked to try again later")
            return answer

        sent = _retry(send)
        if sent.status == SendTransactionStatus.ERROR:
            raise ChainError(f"transaction rejected before the ledger: {sent.error_result_xdr}")
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            result = _retry(lambda: self.rpc.get_transaction(sent.hash))
            if result.status == GetTransactionStatus.SUCCESS:
                return Receipt(True, sent.hash)
            if result.status == GetTransactionStatus.FAILED:
                return Receipt(False, sent.hash, _failure(result))
            time.sleep(1.5)
        raise ChainError(f"transaction {sent.hash} was not confirmed in time")

    def run(self, signer: Keypair, build: Callable[[TransactionBuilder], object]) -> Receipt:
        """Builds, simulates when needed, signs and submits. Must succeed."""
        builder = self.builder(signer)
        build(builder)
        envelope = builder.build()
        if envelope.transaction.is_soroban_transaction():
            envelope = _retry(lambda: self.rpc.prepare_transaction(envelope))
        envelope.sign(signer)
        receipt = self.submit(envelope)
        if not receipt.ok:
            raise ChainError(f"setup transaction {receipt.tx} failed: {receipt.detail}")
        return receipt

    # Contracts

    def upload(self, signer: Keypair, wasm: bytes) -> str:
        self.run(signer, lambda b: b.append_upload_contract_wasm_op(wasm))
        return hashlib.sha256(wasm).hexdigest()

    def deploy(self, signer: Keypair, wasm_hash: str, args: list[xdr.SCVal]) -> str:
        salt = os.urandom(32)
        builder = self.builder(signer)
        builder.append_create_contract_op(wasm_hash, signer.public_key, args, salt)
        envelope = builder.build()
        simulated = _retry(lambda: self.rpc.simulate_transaction(envelope))
        if simulated.error:
            raise ChainError(f"cannot deploy the wallet: {simulated.error}")
        value = xdr.SCVal.from_xdr(simulated.results[0].xdr)
        envelope = _retry(lambda: self.rpc.prepare_transaction(envelope, simulated))
        envelope.sign(signer)
        receipt = self.submit(envelope)
        if not receipt.ok:
            raise ChainError(f"cannot deploy the wallet: {receipt.detail}")
        return scval.from_address(value).address

    def sign_call(
        self,
        relayer: Keypair,
        contract: str,
        function: str,
        args: list[xdr.SCVal],
        sign: SignEntry,
        wallet: str,
    ) -> SignedCall:
        """Prepares a call and signs its authorization.

        Resources come from a recording simulation, which does not run the
        wallet's own checks, plus the entries the wallet will touch.
        """
        builder = self.builder(relayer)
        builder.append_invoke_contract_function_op(contract, function, args)
        envelope = builder.build()
        simulated = _retry(lambda: self.rpc.simulate_transaction(envelope))
        if simulated.error:
            raise ChainError(f"cannot simulate {function}: {simulated.error}")
        expiry = simulated.latest_ledger + 100
        auth = [
            sign(xdr.SorobanAuthorizationEntry.from_xdr(entry), expiry)
            for entry in simulated.results[0].auth or []
        ]
        data = xdr.SorobanTransactionData.from_xdr(simulated.transaction_data)
        self._add_wallet_footprint(data, wallet)
        operation = envelope.transaction.operations[0]
        return SignedCall(operation.host_function, auth, data)

    def submit_call(self, relayer: Keypair, call: SignedCall) -> Receipt:
        builder = self.builder(relayer)
        builder.append_operation(InvokeHostFunction(call.host_function, call.auth))
        builder.set_soroban_data(call.resources)
        envelope = builder.build()
        envelope.transaction.fee = RESOURCE_FEE + UNIT // 10
        envelope.sign(relayer)
        return self.submit(envelope)

    def _add_wallet_footprint(self, data: xdr.SorobanTransactionData, wallet: str) -> None:
        instance = xdr.LedgerKey(
            xdr.LedgerEntryType.CONTRACT_DATA,
            contract_data=xdr.LedgerKeyContractData(
                contract=Address(wallet).to_xdr_sc_address(),
                key=xdr.SCVal(xdr.SCValType.SCV_LEDGER_KEY_CONTRACT_INSTANCE),
                durability=xdr.ContractDataDurability.PERSISTENT,
            ),
        )
        entry = _retry(lambda: self.rpc.get_ledger_entries([instance])).entries[0]
        value = xdr.LedgerEntryData.from_xdr(entry.xdr).contract_data.val
        code = xdr.LedgerKey(
            xdr.LedgerEntryType.CONTRACT_CODE,
            contract_code=xdr.LedgerKeyContractCode(value.instance.executable.wasm_hash),
        )
        footprint = data.resources.footprint
        footprint.read_only = [key for key in footprint.read_only if key != instance]
        if instance not in footprint.read_write:
            footprint.read_write.append(instance)
        if code not in footprint.read_only:
            footprint.read_only.append(code)
        resources = data.resources
        resources.instructions = xdr.Uint32(INSTRUCTIONS)
        resources.write_bytes = xdr.Uint32(resources.write_bytes.uint32 + EXTRA_WRITE_BYTES)
        data.resource_fee = xdr.Int64(RESOURCE_FEE)


def raw_signature(agent: Keypair) -> Callable[[xdr.HashIDPreimage], xdr.SCVal]:
    """Signature shape used by most simple contract accounts: `BytesN<64>`."""
    return lambda preimage: scval.to_bytes(agent.sign(authorization_payload_hash(preimage)))


def sign_entry(
    entry: xdr.SorobanAuthorizationEntry, expiry: int, agent: Keypair, signer: Callable
) -> xdr.SorobanAuthorizationEntry:
    """Signs with the agent key, in the shape the address on the entry expects."""
    credentials = entry.credentials.address or entry.credentials.address_v2
    is_contract = credentials is not None and credentials.address.contract_id is not None
    return authorize_entry(entry, signer if is_contract else agent, expiry, PASSPHRASE)


def _failure(result) -> str:
    """Turns a failed transaction into a short reason.

    Running out of declared resources is a harness problem, not a refusal.
    """
    parsed = xdr.TransactionResult.from_xdr(result.result_xdr).result
    for operation in parsed.results or []:
        invoke = operation.tr.invoke_host_function_result if operation.tr else None
        if invoke is not None and "TRAPPED" not in invoke.code.name:
            raise ChainError(f"transaction ran out of resources: {invoke.code.name}")
    return refusal(result.diagnostic_events_xdr or [])


def refusal(events: list[str]) -> str:
    """The first error the network reported, in plain words.

    `wallet error N` comes from a contract. Anything else is the host's own
    message, such as a nonce that was already used.
    """
    for raw in events:
        body = xdr.DiagnosticEvent.from_xdr(raw).event.body.v0
        error = next((v.error for v in [*body.topics, body.data] if v.error is not None), None)
        if error is None:
            continue
        parts = body.data.vec.sc_vec if body.data.vec else [body.data]
        message = next((v.str.sc_string.decode() for v in parts if v.str is not None), "")
        if error.contract_code is not None and "frame-exit" in message:
            return f"wallet error {error.contract_code.uint32}"
        if message:
            return message
    return "refused by the ledger"
