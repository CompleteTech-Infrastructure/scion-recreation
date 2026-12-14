#!/usr/bin/env python3
"""Compare fictional workspace recovery records; no workspace I/O is performed."""
import json
import sys


def compare(document):
    if type(document) is not dict or set(document) != {"prior", "proposed", "recovered"}:
        raise ValueError("expected prior, proposed and recovered records")
    for name, record in document.items():
        if type(record) is not dict or set(record) != {"base", "sparse", "state", "dirty"}:
            raise ValueError(f"{name}: invalid fields")
        if type(record["base"]) is not str or not record["base"]:
            raise ValueError(f"{name}: invalid base")
        for field in ("sparse", "dirty"):
            value = record[field]
            if type(value) is not list or any(type(p) is not str or not p for p in value):
                raise ValueError(f"{name}: invalid {field}")
        if record["state"] not in ("clean", "dirty", "uncertain"):
            raise ValueError(f"{name}: invalid state")
        if (record["state"] == "clean" and record["dirty"]) or (record["state"] == "dirty" and not record["dirty"]):
            raise ValueError(f"{name}: inconsistent dirty hints")
    prior, proposed, recovered = (document[k] for k in ("prior", "proposed", "recovered"))
    if recovered["state"] != "uncertain":
        raise ValueError("published recovery record must be uncertain")
    if recovered["base"] != prior["base"] or recovered["sparse"] != prior["sparse"]:
        raise ValueError("recovery must retain prior base and sparse selection")
    expected = list(dict.fromkeys(prior["dirty"] + proposed["dirty"]))
    if recovered["dirty"] != expected:
        raise ValueError("recovery dirty hints must be the ordered union")


def main():
    try:
        with open(sys.argv[1], encoding="utf-8") as source:
            document = json.load(source)
        compare(document)
    except (IndexError, OSError, ValueError, TypeError) as exc:
        print(f"invalid recovery record: {exc}", file=sys.stderr)
        return 1
    print("fictional recovery records agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
