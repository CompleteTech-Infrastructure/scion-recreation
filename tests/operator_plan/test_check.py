import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

from check import validate

HERE = Path(__file__).resolve().parent


class OperatorPlanTests(unittest.TestCase):
    def setUp(self):
        self.plan = json.loads((HERE / "fictional.json").read_text())

    def test_valid_and_invalid_declarations(self):
        self.assertTrue(validate(self.plan))
        for field, value in [("version", True), ("version", 2),
                             ("route", ["node", "authority"]),
                             ("queue_limit", 0), ("queue_limit", True),
                             ("queue_limit", 2147483648),
                             ("pools", {"node": "same", "regional": "same", "authority": "a"}),
                             ("pools", {"node": "n", "regional": "r"})]:
            plan = copy.deepcopy(self.plan)
            plan[field] = value
            with self.subTest(field=field, value=value):
                self.assertFalse(validate(plan))
        self.assertFalse(validate({**self.plan, "extra": True}))

    def test_command_entry_point_and_duplicate_keys(self):
        run = subprocess.run([sys.executable, str(HERE / "check.py"), str(HERE / "fictional.json")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("fictional v1", run.stdout)
        self.assertEqual(subprocess.run([sys.executable, str(HERE / "check.py"), str(HERE / "missing.json")], capture_output=True).returncode, 1)
        from check import unique_object
        with self.assertRaises(ValueError):
            json.loads('{"version": 1, "version": 1}', object_pairs_hook=unique_object)


if __name__ == "__main__":
    unittest.main()
