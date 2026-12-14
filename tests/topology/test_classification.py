"""Fictional metadata classification; no requests or routing are performed."""
import unittest


def classify(allowed, tier, deadline, available):
    """Classify supplied metadata, with no inference from absent information."""
    if tier not in allowed:
        return "not-allowed"
    if deadline is None or available is None:
        return "unknown"
    if deadline not in ("within", "expired") or type(available) is not bool:
        return "unknown"
    if deadline == "expired":
        return "deadline-expired"
    return "available" if available else "unavailable"


class FictionalTopology(unittest.TestCase):
    def test_configured_tier_and_metadata(self):
        allowed = frozenset({"regional"})
        cases = [
            ("regional", "within", True, "available"),
            ("regional", "within", False, "unavailable"),
            ("regional", "expired", True, "deadline-expired"),
            ("regional", None, True, "unknown"),
            ("regional", "within", None, "unknown"),
            ("regional", "invalid", True, "unknown"),
            ("regional", "within", 1, "unknown"),
            ("authority", "within", True, "not-allowed"),
            ("other", None, None, "not-allowed"),
        ]
        for tier, deadline, available, expected in cases:
            with self.subTest(tier=tier, deadline=deadline, available=available):
                self.assertEqual(classify(allowed, tier, deadline, available), expected)

    def test_regional_failure_does_not_expand_whitelist(self):
        allowed = frozenset({"regional"})
        self.assertEqual(classify(allowed, "regional", "within", False), "unavailable")
        self.assertEqual(classify(allowed, "authority", "within", True), "not-allowed")
        self.assertEqual(allowed, frozenset({"regional"}))


if __name__ == "__main__":
    unittest.main()
