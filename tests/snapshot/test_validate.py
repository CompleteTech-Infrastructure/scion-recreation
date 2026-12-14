import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("validate.py")
BASE = {"version": "seed-v1", "scope": "fictional-audience", "objects": [
    {"name": "alpha", "digest": "sha256:" + "a" * 64},
    {"name": "beta", "digest": "sha256:" + "b" * 64},
]}


class ValidatorCLI(unittest.TestCase):
    def check(self, candidate, success=False, expected=BASE):
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "expected.json"
            second = Path(directory) / "candidate.json"
            first.write_text(json.dumps(expected), encoding="utf-8")
            second.write_text(candidate if isinstance(candidate, str) else json.dumps(candidate), encoding="utf-8")
            result = subprocess.run([sys.executable, str(SCRIPT), str(first), str(second)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0 if success else 1, result.stderr)

    def test_matching_order_independent(self):
        candidate = copy.deepcopy(BASE)
        candidate["objects"].reverse()
        self.check(candidate, success=True)

    def test_identity_and_scope_changes_fail(self):
        for field, value in [("version", "seed-v2"), ("scope", "other-audience")]:
            candidate = copy.deepcopy(BASE)
            candidate[field] = value
            self.check(candidate)
        for mutation in ("digest", "missing", "extra"):
            candidate = copy.deepcopy(BASE)
            if mutation == "digest":
                candidate["objects"][0]["digest"] = "sha256:" + "c" * 64
            elif mutation == "missing":
                candidate["objects"].pop()
            else:
                candidate["objects"].append({"name": "hidden", "digest": "sha256:" + "d" * 64})
            self.check(candidate)

    def test_malformed_and_ambiguous_inputs_fail(self):
        candidate = copy.deepcopy(BASE)
        candidate["objects"].append(copy.deepcopy(candidate["objects"][0]))
        self.check(candidate)
        candidate = copy.deepcopy(BASE)
        candidate["objects"][0]["digest"] = "sha256:ABC"
        self.check(candidate)
        candidate = copy.deepcopy(BASE)
        candidate["unknown"] = True
        self.check(candidate)
        self.check('{"version":"v1","version":"v2","scope":"a","objects":[]}')
        self.check('{broken')

    def test_invalid_expected_is_rejected(self):
        self.check(BASE, expected={"version": "v1", "scope": "", "objects": []})


if __name__ == "__main__":
    unittest.main()
