import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

import check

HERE = Path(__file__).parent


class OverlayReceiptTest(unittest.TestCase):
    def setUp(self):
        self.cases = json.loads((HERE / 'fictional.json').read_text())
        self.expected = self.cases[0]['expected']
        self.receipt = self.cases[0]['receipt']

    def test_entry_point(self):
        run = subprocess.run([sys.executable, str(HERE / 'check.py'), str(HERE / 'fictional.json')], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn('mutated base: rejected', run.stdout)
        self.assertIn('no overlay or persistence verified', run.stdout)

    def test_rejects_wrong_or_missing_claims(self):
        for field, value in [('operation', 'write'), ('resulting_size', True),
                             ('resulting_size', -1), ('resulting_size', 1),
                             ('base_before', {'object': 'other', 'revision': 'rev-a'}),
                             ('base_after', {'object': 'base-a'}), ('base_after', {})]:
            receipt = copy.deepcopy(self.receipt)
            receipt[field] = value
            with self.subTest(field=field, value=value):
                self.assertFalse(check.check(self.expected, receipt))
        receipt = copy.deepcopy(self.receipt)
        del receipt['resulting_size']
        self.assertFalse(check.check(self.expected, receipt))

    def test_consistent_but_wrong_base_is_rejected(self):
        receipt = copy.deepcopy(self.receipt)
        receipt['base_before'] = receipt['base_after'] = {'object': 'other'}
        self.assertFalse(check.check(self.expected, receipt))

    def test_invalid_expectation(self):
        for size in (True, -1, '0'):
            with self.subTest(size=size), self.assertRaises(ValueError):
                check.check({'size': size, 'base': {'object': 'a'}}, self.receipt)


if __name__ == '__main__':
    unittest.main()
