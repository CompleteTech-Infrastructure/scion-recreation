import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

import verify_receipts as verifier

HERE = Path(__file__).resolve().parent


class ReceiptComparison(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((HERE / "fictional.json").read_text())

    def test_fixture_matches(self):
        verifier.validate(self.doc)
        result = subprocess.run([sys.executable, str(HERE / "verify_receipts.py"), str(HERE / "fictional.json")], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("recovery is not verified", result.stdout)

    def test_mismatches_fail_closed(self):
        cases = []
        for key, value in (("checkpoint", "other"), ("snapshot", "other"),
                           ("count", 9), ("count", True), ("sha256", "c" * 64),
                           ("status", "partial")):
            doc = copy.deepcopy(self.doc)
            doc["receipts"][0][key] = value
            cases.append(doc)
        for change in (lambda d: d["receipts"].pop(),
                       lambda d: d["receipts"].append(copy.deepcopy(d["receipts"][0])),
                       lambda d: d["receipts"].__setitem__(1, copy.deepcopy(d["receipts"][0])),
                       lambda d: d["manifest"][0].__setitem__("sha256", "A" * 64),
                       lambda d: d["manifest"][0].__setitem__("count", True),
                       lambda d: d["manifest"][0].__setitem__("extra", "x")):
            doc = copy.deepcopy(self.doc)
            change(doc)
            cases.append(doc)
        for doc in cases:
            with self.subTest(doc=doc), self.assertRaises(verifier.Invalid):
                verifier.validate(doc)

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaises(verifier.Invalid):
            json.loads('{"version": 1, "version": 1}', object_pairs_hook=verifier.no_duplicate_keys)

    def test_invalid_cli_returns_failure(self):
        result = subprocess.run([sys.executable, str(HERE / "verify_receipts.py"), str(HERE / "missing.json")], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("INVALID:", result.stderr)


if __name__ == "__main__":
    unittest.main()
