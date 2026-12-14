#!/usr/bin/env python3
"""Validate fictional audit receipt chains against an independently supplied anchor."""
import argparse
import hashlib
import json
import re
import sys


class Invalid(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Invalid(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate key')
        result[key] = value
    return result


def digest(record):
    return hashlib.sha256(json.dumps(record, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')).hexdigest()


def validate(records, count, anchor):
    require(type(count) is int and count > 0, 'invalid expected count')
    require(type(anchor) is str and re.fullmatch('[0-9a-f]{64}', anchor), 'invalid anchor')
    require(type(records) is list and len(records) == count, 'record count mismatch')
    previous = '0' * 64
    fields = {'sequence', 'actor', 'revision', 'trace', 'kind', 'decision', 'previous'}
    for index, record in enumerate(records, 1):
        require(type(record) is dict and set(record) == fields, 'unexpected or missing fields')
        require(type(record['sequence']) is int and record['sequence'] == index, 'sequence mismatch')
        for key in ('actor', 'revision', 'trace'):
            require(type(record[key]) is str and re.fullmatch(r'fictional-[a-z0-9-]{1,48}', record[key]), 'invalid fictional identifier')
        require(record['kind'] in ('policy', 'approval', 'permission'), 'invalid kind')
        require(record['decision'] in ('allow', 'deny'), 'invalid decision')
        require(record['previous'] == previous, 'chain mismatch')
        previous = digest(record)
    require(previous == anchor, 'anchor mismatch')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('records')
    p.add_argument('--count', required=True, type=int)
    p.add_argument('--anchor', required=True)
    args = p.parse_args()
    try:
        with open(args.records, encoding='utf-8') as source:
            validate(json.load(source, object_pairs_hook=unique), args.count, args.anchor)
    except (OSError, UnicodeError, ValueError, TypeError) as error:
        print('INVALID:', error, file=sys.stderr)
        return 1
    print('MATCH: fictional receipt chain matches supplied anchor; authenticity is not verified')
    return 0


if __name__ == '__main__':
    sys.exit(main())
