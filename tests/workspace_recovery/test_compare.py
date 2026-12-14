import copy
import json
from pathlib import Path
import unittest

from compare import compare


class RecoveryRecordTest(unittest.TestCase):
    def setUp(self):
        self.document = json.loads((Path(__file__).parent / "fictional.json").read_text())

    def test_matching_record(self):
        compare(self.document)

    def test_mismatches_fail(self):
        for field, value in (("base", "revision-b"), ("sparse", ["other"]),
                             ("state", "clean"), ("dirty", ["src/a", "shared"])):
            with self.subTest(field=field):
                doc = copy.deepcopy(self.document)
                doc["recovered"][field] = value
                with self.assertRaises(ValueError):
                    compare(doc)

    def test_empty_hints_remain_uncertain(self):
        for record in self.document.values():
            record["dirty"] = []
            record["state"] = "clean"
        self.document["recovered"]["state"] = "uncertain"
        compare(self.document)
        self.document["recovered"]["state"] = "clean"
        with self.assertRaises(ValueError):
            compare(self.document)


if __name__ == "__main__":
    unittest.main()
