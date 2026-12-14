#!/usr/bin/env python3
"""Compare fictional availability claims, not real storage evidence."""
import json
import re
import sys

LABEL = re.compile(r"[a-z][a-z0-9-]{0,63}\Z")


def exact(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise ValueError("unexpected object fields")


def label(value):
    if type(value) is not str or LABEL.fullmatch(value) is None:
        raise ValueError("invalid fictional label")
    return value


def compare(doc):
    """Match each separately supplied reference to one fictional availability claim."""
    exact(doc, ("version", "scope", "references", "receipts"))
    if type(doc["version"]) is not int or doc["version"] != 1:
        raise ValueError("unsupported version")
    scope = label(doc["scope"])
    refs, receipts = doc["references"], doc["receipts"]
    if type(refs) is not list or type(receipts) is not list or len(refs) > 1000 or len(receipts) > 1000:
        raise ValueError("invalid collection")
    expected = set()
    for ref in refs:
        exact(ref, ("kind", "id"))
        if ref["kind"] not in ("parent", "blob"):
            raise ValueError("invalid kind")
        key = (ref["kind"], label(ref["id"]))
        if key in expected:
            raise ValueError("duplicate reference")
        expected.add(key)
    seen = set()
    for receipt in receipts:
        exact(receipt, ("kind", "id", "scope", "claim", "status"))
        if receipt["kind"] not in ("parent", "blob"):
            raise ValueError("invalid kind")
        key = (receipt["kind"], label(receipt["id"]))
        if key in seen or key not in expected:
            raise ValueError("duplicate or unexpected receipt")
        if receipt["scope"] != scope or receipt["claim"] != "durable-availability" or receipt["status"] != "confirmed":
            raise ValueError("claim does not match")
        seen.add(key)
    if seen != expected:
        raise ValueError("missing receipt")


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def main(argv):
    if len(argv) != 2:
        print("usage: compare.py fictional.json", file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="utf-8") as stream:
            doc = json.load(stream, object_pairs_hook=unique_pairs)
        compare(doc)
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        print(f"NO MATCH: {exc}", file=sys.stderr)
        return 1
    print("MATCH: fictional claims agree; durability and authenticity are not verified")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
