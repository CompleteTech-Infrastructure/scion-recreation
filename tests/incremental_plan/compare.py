#!/usr/bin/env python3
"""Compare fictional edit-plan metadata declarations, without applying edits."""
import json
import sys


def valid(nodes):
    return (isinstance(nodes, dict) and bool(nodes) and
            all(type(k) is str and k and isinstance(v, dict) and
                set(v) == {'identity', 'mode'} and
                type(v['identity']) is str and bool(v['identity']) and
                v['mode'] in ('file', 'executable', 'directory')
                for k, v in nodes.items()))


def compare(expected, observed):
    """Compare complete maps keyed by opaque node labels from a fixed plan."""
    if not valid(expected):
        raise ValueError('invalid expected declaration')
    if not valid(observed):
        return 'invalid'
    if set(expected) != set(observed):
        return 'node-set-mismatch'
    if any(expected[k]['identity'] != observed[k]['identity'] for k in expected):
        return 'identity-mismatch'
    if any(expected[k]['mode'] != observed[k]['mode'] for k in expected):
        return 'mode-mismatch'
    return 'match'


def main(argv):
    if len(argv) != 2:
        print('usage: compare.py fictional.json', file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding='utf-8') as f:
            cases = json.load(f)
        if not isinstance(cases, list) or not cases:
            raise ValueError('fixture must contain cases')
        for case in cases:
            result = compare(case['expected_nodes'], case['observed_nodes'])
            print(f"{case['name']}: {result}")
            if result != case['result']:
                return 1
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f'invalid fixture: {exc}', file=sys.stderr)
        return 1
    print('Fictional declarations only; no edits or publication performed.')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
