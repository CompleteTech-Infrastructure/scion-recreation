import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("check_receipt.py")
FACTS = {"repository": "repo-a", "source_revision": "source-a", "tx_revision": "tx-a",
         "merge_bases": ["base-a", "base-b"], "changed_paths": ["src/one", "docs/two"]}


def document():
    return {"version": 1, "facts": copy.deepcopy(FACTS),
            "receipt": {"type": "source-consumer-v1", **copy.deepcopy(FACTS)}}


def run(doc):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "input.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        return subprocess.run([sys.executable, str(SCRIPT), str(path)], capture_output=True, text=True)


class ReceiptTest(unittest.TestCase):
    def test_matching_sets_and_multiple_bases(self):
        doc = document()
        doc["receipt"]["changed_paths"].reverse()
        result = run(doc)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("provenance and computation are not verified", result.stdout)

    def test_each_fact_mismatch_rejected(self):
        for key, value in (("repository", "repo-b"), ("source_revision", "source-b"),
                           ("tx_revision", "tx-b"), ("merge_bases", ["base-a"]),
                           ("changed_paths", ["src/one"])):
            with self.subTest(key=key):
                doc = document()
                doc["receipt"][key] = value
                self.assertEqual(run(doc).returncode, 1)

    def test_missing_duplicate_and_wrong_type_rejected(self):
        for change in (lambda d: d["receipt"].pop("tx_revision"),
                       lambda d: d["receipt"].update(type="other"),
                       lambda d: d["receipt"].update(changed_paths=["src/one", "src/one"]),
                       lambda d: d["receipt"].update(merge_bases=["base-b", "base-a"])):
            doc = document()
            change(doc)
            self.assertEqual(run(doc).returncode, 1)

    def test_empty_sets_are_valid(self):
        doc = document()
        for side in ("facts", "receipt"):
            doc[side]["changed_paths"] = []
            doc[side]["merge_bases"] = []
        self.assertEqual(run(doc).returncode, 0)


if __name__ == "__main__":
    unittest.main()
