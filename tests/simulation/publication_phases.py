"""Check a fictional, explicitly approved publication phase trace.

This checks supplied metadata only. It does not perform publication or establish
that any operation, receipt, storage or recovery actually exists.
"""
import json
import sys

PHASES = ("blob_write", "metadata_commit", "event_enqueue", "response")


class Invalid(ValueError):
    pass


def validate(doc):
    if not isinstance(doc, dict) or set(doc) != {"fictional", "approved", "phases", "commit_receipt"}:
        raise Invalid("expected fictional trace metadata")
    if doc["fictional"] is not True or doc["approved"] is not True:
        raise Invalid("trace must be fictional and explicitly approved")
    phases = doc["phases"]
    if not isinstance(phases, list) or any(not isinstance(p, str) for p in phases):
        raise Invalid("phases must be a list of names")
    if phases != list(PHASES[:len(phases)]):
        raise Invalid("phases must be an ordered prefix without repeats")
    receipt = doc["commit_receipt"]
    if receipt not in ("absent", "incomplete", "complete"):
        raise Invalid("unknown commit receipt state")
    if "metadata_commit" not in phases and receipt != "absent":
        raise Invalid("receipt cannot precede metadata commit")
    if "response" in phases and receipt != "complete":
        raise Invalid("response requires a complete commit receipt")
    return "acknowledged" if "response" in phases else "uncertain"


def main():
    try:
        if len(sys.argv) != 2:
            raise Invalid("usage: publication_phases.py TRACE.json")
        with open(sys.argv[1], encoding="utf-8") as stream:
            doc = json.load(stream)
        result = validate(doc)
    except (OSError, ValueError, TypeError) as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1
    print(f"{result}: fictional metadata only; publication is not verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
