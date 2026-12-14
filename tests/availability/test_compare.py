import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import compare

HERE = Path(__file__).parent


class FictionalAvailability(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((HERE / "fictional.json").read_text())

    def test_entry_point_and_order(self):
        run = subprocess.run([sys.executable, str(HERE / "compare.py"), str(HERE / "fictional.json")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("durability and authenticity are not verified", run.stdout)
        self.doc["receipts"].reverse()
        compare.compare(self.doc)
        compare.compare({"version": 1, "scope": "example", "references": [], "receipts": []})

    def test_missing_duplicate_and_unexpected(self):
        cases = []
        d = copy.deepcopy(self.doc); d["receipts"].pop(); cases.append(d)
        d = copy.deepcopy(self.doc); d["receipts"].append(copy.deepcopy(d["receipts"][0])); cases.append(d)
        d = copy.deepcopy(self.doc); d["references"].append(copy.deepcopy(d["references"][0])); cases.append(d)
        d = copy.deepcopy(self.doc); d["receipts"][0]["id"] = "other"; cases.append(d)
        for doc in cases:
            with self.subTest(doc=doc), self.assertRaises(ValueError): compare.compare(doc)

    def test_ingest_and_mismatched_claims_do_not_suffice(self):
        for field, value in (("claim", "ingest"), ("status", "unknown"), ("scope", "other"), ("kind", "parent"), ("id", "parent-a")):
            d = copy.deepcopy(self.doc); d["receipts"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError): compare.compare(d)

    def test_malformed_fields_and_duplicate_json_key(self):
        for field, value in (("version", True), ("scope", ""), ("references", {}), ("receipts", None)):
            d = copy.deepcopy(self.doc); d[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError): compare.compare(d)
        d = copy.deepcopy(self.doc); d["receipts"][0]["extra"] = "x"
        with self.assertRaises(ValueError): compare.compare(d)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"; path.write_text('{"version":1,"version":1}')
            run = subprocess.run([sys.executable, str(HERE / "compare.py"), str(path)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 1)
            self.assertIn("duplicate JSON key", run.stderr)


if __name__ == "__main__": unittest.main()
