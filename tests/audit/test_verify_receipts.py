import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

import verify_receipts as v

HERE = Path(__file__).resolve().parent


class ReceiptTest(unittest.TestCase):
    def setUp(self):
        self.records = json.loads((HERE / 'fictional.json').read_text())
        self.anchor = '99d50c0fb7ef3fd681529479a1d593c0d88ef98c67c514857b6a313bfe467cab'

    def test_cli_and_fixture(self):
        v.validate(self.records, 3, self.anchor)
        run = subprocess.run([sys.executable, str(HERE / 'verify_receipts.py'), str(HERE / 'fictional.json'), '--count', '3', '--anchor', self.anchor], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn('authenticity is not verified', run.stdout)

    def test_missing_altered_and_extra_fields_fail(self):
        changes = [lambda r: r.pop(1), lambda r: r.reverse(),
                   lambda r: r[0].__setitem__('decision', 'deny'),
                   lambda r: r[1].__setitem__('previous', '0' * 64),
                   lambda r: r[0].__setitem__('sequence', True),
                   lambda r: r[0].__setitem__('token', 'fictional-secret'),
                   lambda r: r[0].__setitem__('actor', 'actual-user')]
        for change in changes:
            records = copy.deepcopy(self.records)
            change(records)
            with self.subTest(change=change), self.assertRaises(v.Invalid):
                v.validate(records, 3, self.anchor)
        with self.assertRaises(v.Invalid):
            v.validate(self.records, 3, '0' * 64)

    def test_duplicate_keys(self):
        with self.assertRaises(v.Invalid):
            json.loads('{"actor":1,"actor":2}', object_pairs_hook=v.unique)


if __name__ == '__main__':
    unittest.main()
