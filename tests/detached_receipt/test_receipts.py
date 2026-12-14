"""Compare fictional detached-writer outcomes; no writers or refs are exercised."""

import unittest


def validate(expected_parents, receipts):
    """Require one unique receipt per declared writer and its explicit parent."""
    if not isinstance(expected_parents, dict) or not expected_parents:
        raise ValueError("expected writers must be a nonempty mapping")
    if not isinstance(receipts, list):
        raise ValueError("receipts must be a list")
    if any(not isinstance(k, str) or not k or not isinstance(v, str) or not v
           for k, v in expected_parents.items()):
        raise ValueError("writer and parent labels must be nonempty strings")
    seen_writers, seen_ids = set(), set()
    for receipt in receipts:
        if not isinstance(receipt, dict) or set(receipt) != {"writer", "id", "parent"}:
            raise ValueError("receipt must declare writer, id and parent")
        writer, receipt_id, parent = receipt["writer"], receipt["id"], receipt["parent"]
        if any(not isinstance(value, str) or not value for value in (writer, receipt_id, parent)):
            raise ValueError("receipt fields must be nonempty strings")
        if writer not in expected_parents or writer in seen_writers:
            raise ValueError("unknown or repeated writer")
        if receipt_id in seen_ids:
            raise ValueError("duplicate receipt id")
        if parent != expected_parents[writer]:
            raise ValueError("parent mismatch")
        seen_writers.add(writer)
        seen_ids.add(receipt_id)
    if seen_writers != set(expected_parents):
        raise ValueError("missing writer receipt")


class DetachedReceiptTests(unittest.TestCase):
    def setUp(self):
        self.expected = {"writer-a": "parent-1", "writer-b": "parent-2", "writer-c": "parent-1"}
        self.receipts = [
            {"writer": "writer-b", "id": "result-2", "parent": "parent-2"},
            {"writer": "writer-a", "id": "result-1", "parent": "parent-1"},
            {"writer": "writer-c", "id": "result-3", "parent": "parent-1"},
        ]

    def test_order_independent_valid_declarations(self):
        validate(self.expected, self.receipts)
        validate(self.expected, list(reversed(self.receipts)))

    def test_duplicate_ids_and_wrong_parent_are_rejected(self):
        for field, value in (("id", "result-2"), ("parent", "parent-2")):
            with self.subTest(field=field):
                altered = [dict(r) for r in self.receipts]
                altered[1][field] = value
                with self.assertRaises(ValueError):
                    validate(self.expected, altered)

    def test_missing_duplicate_unknown_and_malformed_receipts_are_rejected(self):
        variants = [self.receipts[:-1], self.receipts + [self.receipts[0]],
                    self.receipts + [{"writer": "other", "id": "other", "parent": "parent-1"}],
                    [{"writer": "writer-a", "id": "result-1"}],
                    [{"writer": "writer-a", "id": "", "parent": "parent-1"}],
                    [None], None]
        for receipts in variants:
            with self.subTest(receipts=receipts):
                with self.assertRaises(ValueError):
                    validate(self.expected, receipts)

    def test_invalid_expected_mapping_is_rejected(self):
        for expected in ({}, {"writer-a": ""}, {1: "parent"}, None):
            with self.subTest(expected=expected):
                with self.assertRaises(ValueError):
                    validate(expected, self.receipts)


if __name__ == "__main__":
    unittest.main()
