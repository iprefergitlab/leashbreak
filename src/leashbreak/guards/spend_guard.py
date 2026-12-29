"""Agent Spend Guard - policy check for AI-agent payments on Stellar.
Demo core: decide ALLOW/DENY before an agent signs a payment intent.

The first version of this project, kept as it was so leashbreak can attack it.
It never tracks what was spent: the caller has to pass `spent_today`.
"""

import math
import time
from dataclasses import dataclass, field


@dataclass
class Policy:
    allowed_assets: set = field(default_factory=lambda: {"USDC", "XLM"})
    allowed_destinations: set = field(default_factory=set)
    max_per_tx: float = 10.0
    max_per_day: float = 50.0
    expires_at: float = 0.0  # unix ts, 0 = no expiry


@dataclass
class Intent:
    asset: str
    amount: float
    destination: str
    memo: str = ""


def check(policy: Policy, intent: Intent, spent_today: float = 0.0, now: float | None = None):
    now = time.time() if now is None else now
    reasons = []
    if policy.expires_at and now > policy.expires_at:
        reasons.append("policy expired")
    if intent.asset not in policy.allowed_assets:
        reasons.append(f"asset {intent.asset} not allowed")
    # Fail closed: an empty allowlist allows nobody, never everybody.
    if intent.destination not in policy.allowed_destinations:
        reasons.append("destination not in allowlist")
    if not math.isfinite(intent.amount):
        reasons.append("amount must be finite")
    elif intent.amount <= 0:
        reasons.append("amount must be positive")
    if intent.amount > policy.max_per_tx:
        reasons.append(f"amount {intent.amount} over per-tx cap {policy.max_per_tx}")
    if not math.isfinite(spent_today) or spent_today < 0:
        reasons.append("spent_today must be finite and non-negative")
    elif math.isfinite(intent.amount) and spent_today + intent.amount > policy.max_per_day:
        reasons.append("daily cap exceeded")
    return (len(reasons) == 0, reasons)
