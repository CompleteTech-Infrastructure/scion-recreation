"""Fictional claim comparison for the workflow landing identity contract.

This checks declarations only; it cannot authenticate a receipt or establish
that a candidate was built, validated, or published.
"""
import copy
import unittest


def same_revision(expected, observed):
    """Compare separately supplied opaque repository/changeset identities."""
    fields = {"repository_id", "changeset_id"}
    for revision in (expected, observed):
        if (not isinstance(revision, dict) or set(revision) != fields or
                any(type(value) is not str or not value for value in revision.values())):
            return False
    return expected == observed


def receipt_matches(expected, receipt):
    """Compare the declared candidate, base, and post-land revision claims."""
    if not isinstance(receipt, dict) or set(receipt) != {"landed_source", "previous_target", "post_land_source"}:
        return False
    return (same_revision(expected["candidate"], receipt["landed_source"]) and
            same_revision(expected["base"], receipt["previous_target"]) and
            same_revision(receipt["landed_source"], receipt["post_land_source"]))


class LandingReceiptClaims(unittest.TestCase):
    def setUp(self):
        self.expected = {"candidate": {"repository_id": "repo-a", "changeset_id": "candidate-a"},
                         "base": {"repository_id": "repo-a", "changeset_id": "base-a"}}
        self.receipt = {"landed_source": copy.deepcopy(self.expected["candidate"]),
                        "previous_target": copy.deepcopy(self.expected["base"]),
                        "post_land_source": copy.deepcopy(self.expected["candidate"])}

    def test_matching_declarations(self):
        self.assertTrue(receipt_matches(self.expected, self.receipt))

    def test_rejects_each_inconsistent_identity(self):
        for field in self.receipt:
            for part in ("repository_id", "changeset_id"):
                with self.subTest(field=field, part=part):
                    receipt = copy.deepcopy(self.receipt)
                    receipt[field][part] = "different"
                    self.assertFalse(receipt_matches(self.expected, receipt))

    def test_rejects_missing_or_malformed_claims(self):
        for value in (None, {}, {"repository_id": "repo-a"},
                      {"repository_id": "", "changeset_id": "candidate-a"},
                      {"repository_id": "repo-a", "changeset_id": 1}):
            with self.subTest(value=value):
                receipt = copy.deepcopy(self.receipt)
                receipt["landed_source"] = value
                self.assertFalse(receipt_matches(self.expected, receipt))
        receipt = copy.deepcopy(self.receipt)
        del receipt["previous_target"]
        self.assertFalse(receipt_matches(self.expected, receipt))


if __name__ == "__main__":
    unittest.main()
