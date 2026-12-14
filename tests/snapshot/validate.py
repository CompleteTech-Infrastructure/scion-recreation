#!/usr/bin/env python3
"""Compare fictional snapshot metadata to an independently supplied expectation.

This checks labels and identities only. It neither reads payloads nor authorizes
an audience. The expectation must come from a trusted source outside a manifest.
"""
import argparse
import json
import re
import sys


class Invalid(ValueError):
    pass


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Invalid("duplicate JSON key: " + key)
        result[key] = value
    return result


def read(path):
    with open(path, encoding="utf-8") as stream:
        return json.load(stream, object_pairs_hook=unique_object)


def validate(value):
    if not isinstance(value, dict) or set(value) != {"version", "scope", "objects"}:
        raise Invalid("expected exactly version, scope and objects")
    version, scope, objects = value["version"], value["scope"], value["objects"]
    if not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", version):
        raise Invalid("invalid version")
    if not isinstance(scope, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", scope):
        raise Invalid("invalid scope")
    if not isinstance(objects, list):
        raise Invalid("objects must be a list")
    identities = {}
    for obj in objects:
        if not isinstance(obj, dict) or set(obj) != {"name", "digest"}:
            raise Invalid("each object needs exactly name and digest")
        name, digest = obj["name"], obj["digest"]
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name):
            raise Invalid("invalid object name")
        if name in identities:
            raise Invalid("duplicate object name: " + name)
        if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise Invalid("invalid digest for " + name)
        identities[name] = digest
    return version, scope, identities


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("expected", help="independently supplied expected metadata JSON")
    parser.add_argument("candidate", help="metadata JSON to compare")
    args = parser.parse_args()
    try:
        expected = validate(read(args.expected))
        candidate = validate(read(args.candidate))
        if expected != candidate:
            raise Invalid("metadata does not exactly match expectation")
    except (OSError, ValueError) as error:
        print("INVALID: " + str(error), file=sys.stderr)
        return 1
    print("metadata matches expectation")
    return 0


if __name__ == "__main__":
    sys.exit(main())
