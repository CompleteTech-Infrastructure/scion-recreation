import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

import check

HERE = Path(__file__).parent


class MetadataClaims(unittest.TestCase):
    def setUp(self):
        self.cases = json.loads((HERE / 'fictional.json').read_text())
        self.expected = self.cases[0]['expected']

    def test_real_entry_point(self):
        run = subprocess.run([sys.executable, str(HERE / 'check.py'), str(HERE / 'fictional.json')], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn('no history or provenance was read or verified', run.stdout)

    def test_wrong_revision_and_missing_or_extra_lines(self):
        for candidate in (dict(self.expected, revision='r3'), dict(self.expected, lines=[]), dict(self.expected, lines=self.expected['lines'] + [{'number': 3, 'revision': 'r2'}])):
            self.assertEqual(check.check(self.expected, candidate), 'mismatch')

    def test_malformed_claims(self):
        for lines in ([{'number': True, 'revision': 'r1'}], [{'number': 0, 'revision': 'r1'}], [{'number': 1, 'revision': ''}], [self.expected['lines'][0]] * 2, list(reversed(self.expected['lines']))):
            self.assertEqual(check.check(self.expected, dict(self.expected, lines=lines)), 'invalid')
        self.assertEqual(check.check(self.expected, None), 'invalid')
        self.assertEqual(check.check(self.expected, dict(self.expected, timestamp='')), 'invalid')
        with self.assertRaises(ValueError):
            check.check({}, copy.deepcopy(self.expected))


if __name__ == '__main__':
    unittest.main()
