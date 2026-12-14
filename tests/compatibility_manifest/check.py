#!/usr/bin/env python3
"""Check fictional declarations; this does not contact or inspect servers."""
import json
import sys
from pathlib import Path

TIERS = {"authority", "regional", "node"}
# objects.proto Capabilities specifies envelope_versions [1], RAW mandatory,
# GZIP optional. These values describe declarations, not runtime negotiation.
VERSION = 1
CODECS = {"RAW", "GZIP"}


def validate(manifest):
    if not isinstance(manifest, dict) or set(manifest) != {"manifest_version", "tiers"}:
        raise ValueError("expected manifest_version and tiers")
    if type(manifest["manifest_version"]) is not int or manifest["manifest_version"] != 1:
        raise ValueError("unsupported manifest version")
    tiers = manifest["tiers"]
    if not isinstance(tiers, dict) or set(tiers) != TIERS:
        raise ValueError("expected authority, regional and node declarations")
    for name, tier in tiers.items():
        if not isinstance(tier, dict) or set(tier) != {"envelope_version", "codecs"}:
            raise ValueError(f"{name}: invalid declaration fields")
        if type(tier["envelope_version"]) is not int or tier["envelope_version"] != VERSION:
            raise ValueError(f"{name}: unsupported envelope version")
        codecs = tier["codecs"]
        if (not isinstance(codecs, list) or not all(isinstance(c, str) for c in codecs)
                or len(codecs) != len(set(codecs)) or not set(codecs) <= CODECS or "RAW" not in codecs):
            raise ValueError(f"{name}: invalid codecs")
    return True


def main():
    if len(sys.argv) != 2:
        print("usage: check.py MANIFEST.json", file=sys.stderr)
        return 2
    try:
        with Path(sys.argv[1]).open(encoding="utf-8") as stream:
            manifest = json.load(stream, object_pairs_hook=unique_object)
        validate(manifest)
    except (OSError, ValueError) as exc:
        print(f"invalid manifest: {exc}", file=sys.stderr)
        return 1
    print("valid fictional compatibility declarations")
    return 0


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key: {key}")
        result[key] = value
    return result


if __name__ == "__main__":
    sys.exit(main())
