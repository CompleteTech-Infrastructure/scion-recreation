#!/usr/bin/env python3
"""Check a fictional operator declaration; does not inspect infrastructure."""
import json
import sys


def validate(plan):
    if not isinstance(plan, dict) or set(plan) != {"version", "pools", "route", "queue_limit"}:
        return False
    pools = plan["pools"]
    if type(plan["version"]) is not int or plan["version"] != 1:
        return False
    if not isinstance(pools, dict) or set(pools) != {"node", "regional", "authority"}:
        return False
    names = list(pools.values())
    if any(not isinstance(x, str) or not x.strip() or x != x.strip() for x in names):
        return False
    if len(set(names)) != 3:
        return False
    if plan["route"] != ["node", "regional", "authority"]:
        return False
    limit = plan["queue_limit"]
    return type(limit) is int and 0 < limit <= 2147483647


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def main():
    if len(sys.argv) != 2:
        print("usage: python3 tests/operator_plan/check.py <declaration.json>", file=sys.stderr)
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8") as source:
            plan = json.load(source, object_pairs_hook=unique_object)
        if not validate(plan):
            raise ValueError("invalid declaration")
    except (OSError, UnicodeError, ValueError, RecursionError) as error:
        print(f"invalid declaration: {error}", file=sys.stderr)
        return 1
    print("declaration matches fictional v1 checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
