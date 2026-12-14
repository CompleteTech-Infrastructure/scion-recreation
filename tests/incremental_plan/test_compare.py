import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

import compare

HERE = Path(__file__).parent


class PlanComparison(unittest.TestCase):
    def setUp(self):
        self.cases = json.loads((HERE / 'fictional.json').read_text())

    def test_entry_point(self):
        run = subprocess.run([sys.executable, str(HERE / 'compare.py'), str(HERE / 'fictional.json')], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn('no edits or publication performed', run.stdout)

    def test_declared_cases_and_missing_node(self):
        for case in self.cases:
            with self.subTest(case=case['name']):
                self.assertEqual(compare.compare(case['expected_nodes'], case['observed_nodes']), case['result'])
        case = self.cases[0]
        observed = copy.deepcopy(case['observed_nodes'])
        del observed['root']
        self.assertEqual(compare.compare(case['expected_nodes'], observed), 'node-set-mismatch')

    def test_malformed_declarations(self):
        expected = self.cases[0]['expected_nodes']
        for observed in ({}, {'edited': {'identity': '', 'mode': 'file'}}, {'edited': {'identity': 'id', 'mode': 'symlink'}}, None):
            with self.subTest(observed=observed):
                self.assertEqual(compare.compare(expected, observed), 'invalid')
        with self.assertRaises(ValueError):
            compare.compare({}, expected)


if __name__ == '__main__':
    unittest.main()
