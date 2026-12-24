"""Fictional, offline acceptance examples for the workflows.proto subject.

These labels are claims only: no authentication, policy evaluation, storage,
service implementation, or authorization is performed.
"""
import unittest


def matches_independent_approval(expected, author, receipt):
    """Compare a fictional approval to a fixed subject and author label."""
    fields = ("change_request", "patchset", "ordinal", "source_repository",
              "source", "policy_repository", "policy_version", "base_repository", "base")
    if set(expected) != set(fields) or set(receipt) != {"subject", "actor", "decision"}:
        return False
    subject = receipt["subject"]
    if not isinstance(subject, dict) or set(subject) != set(fields):
        return False
    for key in fields:
        value = expected[key]
        if key in ("ordinal", "policy_version"):
            if type(value) is not int or value < 0 or type(subject[key]) is not int:
                return False
        elif not isinstance(value, str) or not value:
            return False
        if type(subject[key]) is not type(value) or subject[key] != value:
            return False
    if not (expected["source_repository"] == expected["policy_repository"] == expected["base_repository"]):
        return False
    return (isinstance(author, str) and bool(author) and
            isinstance(receipt["actor"], str) and bool(receipt["actor"]) and
            receipt["actor"] != author and receipt["decision"] == "APPROVE")


class DecisionReceiptExamples(unittest.TestCase):
    def setUp(self):
        self.subject = dict(change_request="cr-a", patchset="patch-a", ordinal=0,
                            source_repository="repo-a", source="source-a",
                            policy_repository="repo-a", policy_version=0,
                            base_repository="repo-a", base="base-a")
        self.receipt = dict(subject=self.subject.copy(), actor="reviewer-b", decision="APPROVE")

    def test_independent_exact_subject(self):
        self.assertTrue(matches_independent_approval(self.subject, "author-a", self.receipt))

    def test_every_subject_member_is_bound(self):
        for key, value in self.subject.items():
            with self.subTest(key=key):
                self.receipt["subject"] = self.subject.copy()
                self.receipt["subject"][key] = value + 1 if type(value) is int else value + "-changed"
                self.assertFalse(matches_independent_approval(self.subject, "author-a", self.receipt))

    def test_actor_and_decision(self):
        for actor, decision in [("author-a", "APPROVE"), ("", "APPROVE"),
                                ("reviewer-b", "REQUEST_CHANGES"), ("reviewer-b", "ABSTAIN")]:
            with self.subTest(actor=actor, decision=decision):
                self.receipt.update(actor=actor, decision=decision)
                self.assertFalse(matches_independent_approval(self.subject, "author-a", self.receipt))
        self.assertFalse(matches_independent_approval(self.subject, "", self.receipt))

    def test_missing_and_malformed_members(self):
        for key in self.subject:
            with self.subTest(key=key):
                self.receipt["subject"] = self.subject.copy()
                del self.receipt["subject"][key]
                self.assertFalse(matches_independent_approval(self.subject, "author-a", self.receipt))
        self.receipt["subject"] = dict(self.subject, ordinal=False)
        self.assertFalse(matches_independent_approval(self.subject, "author-a", self.receipt))
        invalid = dict(self.subject, policy_repository="other")
        self.receipt["subject"] = invalid.copy()
        self.assertFalse(matches_independent_approval(invalid, "author-a", self.receipt))


if __name__ == "__main__":
    unittest.main()
