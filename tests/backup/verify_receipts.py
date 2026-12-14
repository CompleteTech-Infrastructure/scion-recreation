#!/usr/bin/env python3
"""Compare fictional backup manifest and receipts, offline; see README.md."""

import argparse
import json
from pathlib import Path
import re
import sys


class Invalid(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Invalid(message)


def exact_object(value, keys, where):
    require(type(value) is dict and set(value) == set(keys),
            f"{where}: unexpected or missing fields")


def identifier(value):
    return type(value) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,63}", value) is not None


def digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def validate(document):
    exact_object(document, ("version", "checkpoint", "manifest", "receipts"), "document")
    require(type(document["version"]) is int and document["version"] == 1, "unsupported version")
    checkpoint = document["checkpoint"]
    require(identifier(checkpoint), "invalid checkpoint")
    manifest = document["manifest"]
    receipts = document["receipts"]
    require(type(manifest) is list and len(manifest) == 2, "manifest must contain two components")
    require(type(receipts) is list and len(receipts) == 2, "must contain two receipts")
    expected = {}
    for entry in manifest:
        exact_object(entry, ("component", "snapshot", "count", "sha256"), "manifest entry")
        component = entry["component"]
        require(component in ("metadata", "objects") and component not in expected,
                "invalid or duplicate manifest component")
        require(identifier(entry["snapshot"]), "invalid snapshot")
        require(type(entry["count"]) is int and 0 <= entry["count"] <= 1000000, "invalid count")
        require(digest(entry["sha256"]), "invalid digest")
        expected[component] = entry
    require(set(expected) == {"metadata", "objects"}, "missing component")
    seen = set()
    for receipt in receipts:
        exact_object(receipt, ("component", "checkpoint", "snapshot", "count", "sha256", "status"), "receipt")
        component = receipt["component"]
        require(type(component) is str and component in expected and component not in seen,
                "invalid or duplicate receipt component")
        seen.add(component)
        require(receipt["checkpoint"] == checkpoint, "checkpoint mismatch")
        require(receipt["status"] == "complete", "receipt is not complete")
        entry = expected[component]
        # Exact types matter: JSON true must not compare equal to integer 1.
        for key in ("snapshot", "count", "sha256"):
            require(type(receipt[key]) is type(entry[key]) and receipt[key] == entry[key],
                    f"{component}: {key} mismatch")
    require(seen == set(expected), "missing receipt")


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("document", type=Path, help="fictional JSON document to compare")
    args = parser.parse_args()
    try:
        with args.document.open(encoding="utf-8") as source:
            document = json.load(source, object_pairs_hook=no_duplicate_keys)
        validate(document)
    except (OSError, UnicodeError, ValueError) as error:
        print(f"INVALID: {error}", file=sys.stderr)
        return 1
    print("MATCH: fictional manifest and receipt claims agree; recovery is not verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
