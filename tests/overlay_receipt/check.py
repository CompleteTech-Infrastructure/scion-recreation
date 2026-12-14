#!/usr/bin/env python3
"""Check fictional truncate receipt claims; does not perform filesystem operations."""
import json
import sys


def check(expected, receipt):
    """Compare a receipt to independent expected size and immutable base labels."""
    def labels(value):
        return (isinstance(value, dict) and bool(value)
                and all(type(k) is str and k and type(v) is str and v
                        for k, v in value.items()))

    if (not isinstance(expected, dict) or set(expected) != {'size', 'base'}
            or type(expected['size']) is not int or expected['size'] < 0
            or not labels(expected['base'])):
        raise ValueError('invalid expectation')
    if not isinstance(receipt, dict) or set(receipt) != {'operation', 'resulting_size', 'base_before', 'base_after'}:
        return False
    size = receipt['resulting_size']
    return (receipt['operation'] == 'truncate' and type(size) is int and size >= 0
            and size == expected['size'] and labels(receipt['base_before'])
            and labels(receipt['base_after'])
            and receipt['base_before'] == expected['base'] == receipt['base_after'])


def main(argv):
    if len(argv) != 2:
        print('usage: check.py fictional.json', file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding='utf-8') as f:
            cases = json.load(f)
        if not isinstance(cases, list) or not cases:
            raise ValueError('fixture must contain cases')
        for case in cases:
            result = check(case['expected'], case['receipt'])
            if type(case['conforms']) is not bool or result != case['conforms']:
                print(f"{case['name']}: unexpected result", file=sys.stderr)
                return 1
            print(f"{case['name']}: {'conforms' if result else 'rejected'}")
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f'invalid fixture: {exc}', file=sys.stderr)
        return 1
    print('Fictional claims only; no overlay or persistence verified.')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
