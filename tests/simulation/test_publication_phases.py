from pathlib import Path
import subprocess
import sys
import unittest

import publication_phases as checker

HERE = Path(__file__).resolve().parent


class PublicationPhases(unittest.TestCase):
    def setUp(self):
        self.doc = {"fictional": True, "approved": True, "phases": [],
                    "commit_receipt": "absent"}

    def test_all_prefixes_and_receipt_states(self):
        for count in range(len(checker.PHASES) + 1):
            for receipt in ("absent", "incomplete", "complete"):
                doc = dict(self.doc, phases=list(checker.PHASES[:count]), commit_receipt=receipt)
                allowed = (count >= 2 or receipt == "absent") and (count < 4 or receipt == "complete")
                with self.subTest(count=count, receipt=receipt):
                    if allowed:
                        self.assertEqual(checker.validate(doc), "acknowledged" if count == 4 else "uncertain")
                    else:
                        with self.assertRaises(checker.Invalid):
                            checker.validate(doc)

    def test_invalid_sequences_and_metadata(self):
        cases = [dict(self.doc, phases=p) for p in (
            ["metadata_commit"], ["blob_write", "blob_write"],
            ["blob_write", "event_enqueue"], list(checker.PHASES) + ["response"],
            ["unknown"], [None])]
        cases += [dict(self.doc, fictional=False), dict(self.doc, approved=False),
                  dict(self.doc, approved=1), dict(self.doc, commit_receipt="unknown"),
                  dict(self.doc, phases="blob_write"), dict(self.doc, extra=True)]
        for doc in cases:
            with self.subTest(doc=doc), self.assertRaises(checker.Invalid):
                checker.validate(doc)

    def test_cli(self):
        path = HERE / "publication_phases_fixture.json"
        result = subprocess.run([sys.executable, str(HERE / "publication_phases.py"), str(path)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("uncertain: fictional metadata only", result.stdout)
        result = subprocess.run([sys.executable, str(HERE / "publication_phases.py"), str(path) + ".missing"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("INVALID:", result.stderr)


if __name__ == "__main__":
    unittest.main()
