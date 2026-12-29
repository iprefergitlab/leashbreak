"""Results as a table, as JSON and as a web page."""

from __future__ import annotations

import time
from html import escape
from importlib.resources import files

from leashbreak.attacks import CONTROL, Attack
from leashbreak.chain import UNIT
from leashbreak.runner import Result
from leashbreak.targets import Target

EXPLORER = "https://stellar.expert/explorer/testnet/tx"


def to_json(results: list[Result], targets: list[Target], attacks: list[Attack]) -> dict:
    return {
        "network": "stellar-testnet",
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "targets": [{"name": t.name, "summary": t.summary} for t in targets],
        "attacks": [{"id": a.id, "title": a.title, "story": a.story} for a in [CONTROL, *attacks]],
        "results": [r.to_dict() for r in results],
    }


def render_table(data: dict) -> str:
    names = [t["name"] for t in data["targets"]]
    cells = {(r["target"], r["attack"]): r for r in data["results"]}
    rows = [["attack", *names]]
    for attack in data["attacks"]:
        row = [attack["id"]]
        for name in names:
            result = cells[(name, attack["id"])]
            extra = f" -{result['lost'] / UNIT:g}" if result["verdict"] == "BROKEN" else ""
            row.append(result["verdict"] + extra)
        rows.append(row)
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = ["  ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)) for row in rows]
    return "\n".join([lines[0], "  ".join("-" * w for w in widths), *lines[1:]])


def render_html(data: dict, video: str | None = None) -> str:
    cells = {(r["target"], r["attack"]): r for r in data["results"]}
    names = [t["name"] for t in data["targets"]]
    head = "".join(f'<th scope="col">{escape(name)}</th>' for name in names)
    rows = "".join(
        f'<tr><th scope="row">{escape(a["title"])}<span>{escape(a["story"])}</span></th>'
        + "".join(_cell(cells[(name, a["id"])]) for name in names)
        + "</tr>"
        for a in data["attacks"]
    )
    wallets = "".join(
        f"<div><dt>{escape(t['name'])}</dt><dd>{escape(t['summary'])}</dd></div>"
        for t in data["targets"]
        if t["summary"]
    )
    player = (
        f'<video controls preload="none" poster="poster.jpg" src="{escape(video)}"></video>'
        if video
        else ""
    )
    page = files("leashbreak").joinpath("report.html").read_text()
    parts = {
        "HEAD": head,
        "ROWS": rows,
        "WALLETS": wallets,
        "VIDEO": player,
        "WHEN": escape(data["finished_at"]),
    }
    for key, value in parts.items():
        page = page.replace("{{" + key + "}}", value)
    return page


def _cell(result: dict) -> str:
    verdict = result["verdict"]
    if verdict == "N/A":
        return '<td class="na">not applicable</td>'
    label = verdict.capitalize()
    note = result["detail"]
    if verdict == "BROKEN":
        note = f"lost {result['lost'] / UNIT:g} {result['asset']}"
    # The proof is the payment that should not exist, or the refusal.
    wanted = verdict in ("BROKEN", "PASS")
    proof = [r["tx"] for r in result["receipts"] if r["tx"] and r["ok"] == wanted]
    if proof:
        link = f"{EXPLORER}/{escape(proof[-1])}"
        label = f'<a href="{link}">{label}</a>'
    elif verdict == "HELD":
        note += " (never signed)"
    return f'<td class="{verdict.lower()}">{label}<span>{escape(note)}</span></td>'
