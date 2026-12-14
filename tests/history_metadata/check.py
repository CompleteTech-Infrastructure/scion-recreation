#!/usr/bin/env python3
"""Compare hypothetical history metadata; no history or provenance is read.

This is a fixture contract, not a decoder for the wire API. Timestamps are
separately supplied claims; the current HistoryEntry and LineOrigin have no
 timestamp field. The caller supplies expected values independently.
"""
import json
import sys


def check(expected, returned):
    """Require exact revision and line provenance claims, including timestamp."""
    if not isinstance(expected, dict) or set(expected) != {'revision', 'timestamp', 'lines'}:
        raise ValueError('invalid expectation')
    def valid(value):
        if not isinstance(value, dict) or set(value) != {'revision', 'timestamp', 'lines'}:
            return False
        if any(type(value[k]) is not str or not value[k] for k in ('revision', 'timestamp')):
            return False
        lines = value['lines']
        if not isinstance(lines, list):
            return False
        numbers = []
        for line in lines:
            if not isinstance(line, dict) or set(line) != {'number', 'revision'}:
                return False
            if type(line['number']) is not int or line['number'] < 1:
                return False
            if type(line['revision']) is not str or not line['revision']:
                return False
            numbers.append(line['number'])
        return numbers == sorted(set(numbers))
    if not valid(expected):
        raise ValueError('invalid expectation')
    if not valid(returned):
        return 'invalid'
    return 'match' if expected == returned else 'mismatch'


def main(argv):
    if len(argv) != 2:
        print('usage: check.py fictional.json', file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding='utf-8') as stream:
            cases = json.load(stream)
        if not isinstance(cases, list) or not cases:
            raise ValueError('fixture must contain cases')
        for case in cases:
            result = check(case['expected'], case['returned'])
            print(f"{case['name']}: {result}")
            if result != case['classification']:
                return 1
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f'invalid fixture: {exc}', file=sys.stderr)
        return 1
    print('Fictional claims only; no history or provenance was read or verified.')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
