import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import compare

HERE = Path(__file__).parent


class ReceiptComparison(unittest.TestCase):
    def setUp(self):
        self.cases = json.loads((HERE / 'fictional.json').read_text())

    def test_entry_point(self):
        run = subprocess.run([sys.executable, str(HERE / 'compare.py'), str(HERE / 'fictional.json')], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn('revision-mismatch', run.stdout)
        self.assertIn('no command, repository, or receipt authenticity verified', run.stdout)

    def test_empty_corpus_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'empty.json'
            path.write_text('[]')
            run = subprocess.run([sys.executable, str(HERE / 'compare.py'), str(path)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 1)
            self.assertIn('fixture must contain cases', run.stderr)

    def test_exact_tuple_and_categorization(self):
        for case in self.cases:
            with self.subTest(case=case['name']):
                self.assertEqual(compare.classify(case['desired'], case['observed']), case['expected'])
        desired = self.cases[0]['desired']
        observed = copy.deepcopy(self.cases[0]['observed'])
        for field, value, expected in [('operation', 'update', 'incompatible-request'), ('request', 'other', 'incompatible-request'), ('revision', 'revision-b', 'revision-mismatch'), ('status', 'failed', 'incomplete')]:
            candidate = dict(observed, **{field: value})
            with self.subTest(field=field):
                self.assertEqual(compare.classify(desired, candidate), expected)
        observed.pop('revision')
        self.assertEqual(compare.classify(desired, observed), 'invalid')

    def test_invalid_desired_tuple(self):
        with self.assertRaises(ValueError):
            compare.classify({'operation': 'update', 'request': 'r'}, None)


if __name__ == '__main__':
    unittest.main()
