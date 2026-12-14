#!/usr/bin/env python3
"""Compare fictional source-consumer claims with supplied fictional facts.

This does not fetch, authenticate, compute, or establish provenance of facts.
Labels below are illustrative, not canonical wire identifiers.
"""
import json
import re
import sys

LABEL = re.compile(r"[a-z][a-z0-9-]{0,63}\Z")
PATH = re.compile(r"[a-z][a-z0-9-]*(?:/[a-z][a-z0-9-]*)*\Z")


def object_with(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise ValueError("unexpected fields")


def label(value):
    if type(value) is not str or not LABEL.fullmatch(value):
        raise ValueError("invalid fictional identifier")
    return value


def paths(value):
    if type(value) is not list or len(value) > 1000:
        raise ValueError("invalid path set")
    if any(type(p) is not str or not PATH.fullmatch(p) for p in value):
        raise ValueError("invalid fictional path")
    if len(set(value)) != len(value):
        raise ValueError("duplicate path")
    return set(value)


def check(doc):
    object_with(doc, ("version", "facts", "receipt"))
    if type(doc["version"]) is not int or doc["version"] != 1:
        raise ValueError("unsupported version")
    facts, receipt = doc["facts"], doc["receipt"]
    keys = ("repository", "source_revision", "tx_revision", "merge_bases", "changed_paths")
    object_with(facts, keys)
    object_with(receipt, ("type", *keys))
    if receipt["type"] != "source-consumer-v1":
        raise ValueError("wrong receipt type")
    for key in ("repository", "source_revision", "tx_revision"):
        if label(facts[key]) != label(receipt[key]):
            raise ValueError(key + " mismatch")
    for obj in (facts, receipt):
        bases = obj["merge_bases"]
        if type(bases) is not list or len(bases) > 1000:
            raise ValueError("invalid merge bases")
        for base in bases:
            label(base)
        if len(set(bases)) != len(bases) or bases != sorted(bases):
            raise ValueError("merge bases must be distinct and ordered")
    if facts["merge_bases"] != receipt["merge_bases"]:
        raise ValueError("merge bases mismatch")
    if paths(facts["changed_paths"]) != paths(receipt["changed_paths"]):
        raise ValueError("changed paths mismatch")


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def main(argv):
    if len(argv) != 2:
        print("usage: check_receipt.py fictional.json", file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="utf-8") as stream:
            check(json.load(stream, object_pairs_hook=unique_pairs))
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        print(f"NO MATCH: {exc}", file=sys.stderr)
        return 1
    print("MATCH: fictional facts agree; provenance and computation are not verified")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
