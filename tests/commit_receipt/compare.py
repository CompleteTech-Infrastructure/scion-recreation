#!/usr/bin/env python3
"""Compare fictional commit/update receipt claims; performs no repository operations."""
import json
import sys


def classify(desired, observed):
    """Classify the observed claim against the separately supplied desired tuple."""
    keys = {'operation', 'request', 'revision'}
    if not isinstance(desired, dict) or set(desired) != keys or any(type(v) is not str or not v for v in desired.values()):
        raise ValueError('invalid desired tuple')
    if desired['operation'] not in ('commit', 'update'):
        raise ValueError('invalid desired operation')
    if observed is None:
        return 'missing'
    if not isinstance(observed, dict) or set(observed) != keys | {'status'} or any(type(v) is not str or not v for v in observed.values()):
        return 'invalid'
    if observed['operation'] != desired['operation'] or observed['request'] != desired['request']:
        return 'incompatible-request'
    if observed['status'] != 'complete':
        return 'incomplete'
    if observed['revision'] != desired['revision']:
        return 'revision-mismatch'
    return 'match'


def main(argv):
    if len(argv) != 2:
        print('usage: compare.py fictional.json', file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding='utf-8') as f:
            data = json.load(f)
        if not isinstance(data, list) or not data:
            raise ValueError('fixture must contain cases')
        for case in data:
            result = classify(case['desired'], case['observed'])
            print(f"{case['name']}: {result}")
            if result != case['expected']:
                return 1
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f'invalid fixture: {exc}', file=sys.stderr)
        return 1
    print('Fictional claims only; no command, repository, or receipt authenticity verified.')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
