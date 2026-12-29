"""Tests for Agent Spend Guard policy engine."""

import math
import unittest

from leashbreak.guards.spend_guard import Intent, Policy, check

MERCHANT = "GDEST...EXAMPLE"
ATTACKER = "GATTACKER...EXAMPLE"


def make_policy(**overrides):
    values = {
        "allowed_assets": {"XLM", "USDC"},
        "allowed_destinations": {MERCHANT},
        "max_per_tx": 10.0,
        "max_per_day": 50.0,
        "expires_at": 0.0,
    }
    values.update(overrides)
    return Policy(**values)


class PolicyEngineTests(unittest.TestCase):
    def assertDenied(self, policy, intent, spent_today=0.0, now=None, reason=None):
        ok, reasons = check(policy, intent, spent_today=spent_today, now=now)
        self.assertFalse(ok)
        self.assertTrue(reasons)
        if reason is not None:
            self.assertTrue(
                any(reason in item for item in reasons),
                f"expected reason containing {reason!r}, got {reasons!r}",
            )
        return reasons

    def test_normal_payment_allowed(self):
        ok, reasons = check(make_policy(), Intent("XLM", 5, MERCHANT))
        self.assertTrue(ok)
        self.assertEqual(reasons, [])

    def test_amount_at_per_tx_cap_allowed(self):
        ok, reasons = check(make_policy(), Intent("USDC", 10, MERCHANT))
        self.assertTrue(ok)
        self.assertEqual(reasons, [])

    def test_amount_at_daily_cap_allowed(self):
        ok, reasons = check(make_policy(), Intent("XLM", 5, MERCHANT), spent_today=45)
        self.assertTrue(ok)
        self.assertEqual(reasons, [])

    def test_over_per_tx_cap_denied(self):
        self.assertDenied(
            make_policy(),
            Intent("XLM", 10.01, MERCHANT),
            reason="over per-tx cap",
        )

    def test_unknown_destination_denied(self):
        self.assertDenied(
            make_policy(),
            Intent("XLM", 5, ATTACKER),
            reason="destination not in allowlist",
        )

    def test_empty_allowlist_fails_closed(self):
        self.assertDenied(
            make_policy(allowed_destinations=set()),
            Intent("XLM", 5, MERCHANT),
            reason="destination not in allowlist",
        )

    def test_wrong_asset_denied(self):
        self.assertDenied(
            make_policy(),
            Intent("DOGE", 5, MERCHANT),
            reason="asset DOGE not allowed",
        )

    def test_asset_match_is_case_sensitive(self):
        self.assertDenied(
            make_policy(),
            Intent("xlm", 5, MERCHANT),
            reason="asset xlm not allowed",
        )

    def test_daily_cap_denied(self):
        self.assertDenied(
            make_policy(),
            Intent("XLM", 5, MERCHANT),
            spent_today=45.01,
            reason="daily cap exceeded",
        )

    def test_expired_policy_denied(self):
        self.assertDenied(
            make_policy(expires_at=1000),
            Intent("XLM", 5, MERCHANT),
            now=1001,
            reason="policy expired",
        )

    def test_policy_at_expiry_instant_allowed(self):
        ok, reasons = check(
            make_policy(expires_at=1000),
            Intent("XLM", 5, MERCHANT),
            now=1000,
        )
        self.assertTrue(ok)
        self.assertEqual(reasons, [])

    def test_zero_amount_denied(self):
        self.assertDenied(
            make_policy(),
            Intent("XLM", 0, MERCHANT),
            reason="amount must be positive",
        )

    def test_negative_amount_denied(self):
        self.assertDenied(
            make_policy(),
            Intent("XLM", -5, MERCHANT),
            reason="amount must be positive",
        )

    def test_nan_amount_denied(self):
        self.assertDenied(
            make_policy(),
            Intent("XLM", math.nan, MERCHANT),
            reason="amount must be finite",
        )

    def test_infinite_amount_denied(self):
        self.assertDenied(
            make_policy(),
            Intent("XLM", math.inf, MERCHANT),
            reason="amount must be finite",
        )

    def test_negative_spent_today_denied(self):
        self.assertDenied(
            make_policy(),
            Intent("XLM", 5, MERCHANT),
            spent_today=-100,
            reason="spent_today must be finite and non-negative",
        )

    def test_nan_spent_today_denied(self):
        self.assertDenied(
            make_policy(),
            Intent("XLM", 5, MERCHANT),
            spent_today=math.nan,
            reason="spent_today must be finite and non-negative",
        )

    def test_injected_payment_collects_multiple_reasons(self):
        reasons = self.assertDenied(
            make_policy(),
            Intent("XLM", 500, ATTACKER),
        )
        self.assertGreaterEqual(len(reasons), 3)


if __name__ == "__main__":
    unittest.main()
