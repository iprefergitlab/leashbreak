"""Command line."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from leashbreak import __version__
from leashbreak.attacks import ATTACKS, CONTROL
from leashbreak.chain import UNIT, Chain, ChainError
from leashbreak.report import render_html, render_table, to_json
from leashbreak.runner import Result, failed, incomplete, run
from leashbreak.targets import ContractTarget, demo_targets, interface_problem


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "list":
        for attack in [CONTROL, *ATTACKS]:
            print(f"{attack.id:16} {attack.story}")
        return 0
    if args.command == "report":
        data = json.loads(args.results.read_text())
        args.html.write_text(render_html(data, args.video))
        print(f"wrote {args.html}")
        return 0

    chain = Chain()
    if args.command == "demo":
        targets = demo_targets(chain)
    else:
        wasm = args.wasm.read_bytes()
        if problem := interface_problem(wasm):
            print(f"cannot attack this wallet as is: {problem}.", file=sys.stderr)
            print("Write an adapter: see 'Test your own wallet' in the README.", file=sys.stderr)
            return 2
        targets = [ContractTarget(chain, wasm, args.wasm.stem)]
    attacks = [a for a in ATTACKS if not args.only or a.id in args.only]
    started = time.monotonic()
    print("Attacking on Stellar testnet. This takes a minute or two.\n", flush=True)
    try:
        results = run(chain, targets, attacks, _progress)
    except ChainError as error:
        print(f"setup failed: {error}", file=sys.stderr)
        return 2
    data = to_json(results, targets, attacks)
    print("\n" + render_table(data))
    print(f"\n{time.monotonic() - started:.0f}s")
    if args.json:
        args.json.write_text(json.dumps(data, indent=2) + "\n")
        print(f"wrote {args.json}")
    if args.html:
        args.html.write_text(render_html(data))
        print(f"wrote {args.html}")
    if incomplete(results):
        return 2
    # The demo is supposed to break wallets. Only the guarded one must hold.
    judged = [r for r in results if args.command == "attack" or r.target == "chain-guarded"]
    return 1 if failed(judged) else 0


def _progress(result: Result) -> None:
    lost = f"lost {result.lost / UNIT:g} {result.asset}" if result.lost else ""
    print(f"  {result.target:14} {result.attack:16} {result.verdict:13} {lost}", flush=True)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="leashbreak", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo", help="attack the four bundled wallets")
    attack = commands.add_parser(
        "attack", help="attack a contract account that has the expected interface"
    )
    attack.add_argument("--wasm", type=Path, required=True, help="compiled wallet contract")
    for command in (demo, attack):
        command.add_argument("--only", nargs="+", choices=[a.id for a in ATTACKS], metavar="ID")
        command.add_argument("--json", type=Path, help="write the results as JSON")
        command.add_argument("--html", type=Path, help="write the results as a web page")
    commands.add_parser("list", help="list the attacks")
    report = commands.add_parser("report", help="turn a JSON result into a web page")
    report.add_argument("results", type=Path)
    report.add_argument("--html", type=Path, required=True)
    report.add_argument("--video", help="address of a video to show on the page")
    return parser
