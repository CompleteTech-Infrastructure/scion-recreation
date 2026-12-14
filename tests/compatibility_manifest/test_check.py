import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

import check

HERE = Path(__file__).parent


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.good = json.loads((HERE / "fictional.json").read_text())

    def test_valid_optional_codec(self):
        self.assertTrue(check.validate(self.good))

    def test_invalid_declarations(self):
        mutations = [
            lambda x: x.update(manifest_version=True),
            lambda x: x["tiers"].pop("node"),
            lambda x: x["tiers"]["regional"].update(envelope_version=2),
            lambda x: x["tiers"]["node"].update(codecs=["GZIP"]),
            lambda x: x["tiers"]["node"].update(codecs=["RAW", "RAW"]),
            lambda x: x["tiers"]["node"].update(codecs=["RAW", "OTHER"]),
            lambda x: x["tiers"]["node"].update(extra=True),
        ]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                value = copy.deepcopy(self.good)
                mutate(value)
                with self.assertRaises(ValueError):
                    check.validate(value)

    def test_entry_point(self):
        result = subprocess.run([sys.executable, str(HERE / "check.py"), str(HERE / "fictional.json")], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_duplicate_keys_rejected(self):
        with self.assertRaises(ValueError):
            json.loads('{"manifest_version":1,"manifest_version":1}', object_pairs_hook=check.unique_object)


if __name__ == "__main__":
    unittest.main()
