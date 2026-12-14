# Fictional snapshot metadata comparison

`python3 tests/snapshot/validate.py expected.json candidate.json` compares two
JSON documents with exactly `version`, `scope`, and `objects` fields. Objects
have a unique `name` and a lowercase `sha256:` digest. Object order is ignored;
version, scope, names, and digests must otherwise match exactly. Invalid or
mismatched input exits nonzero. Expected metadata must be independently supplied
and trusted; comparing a manifest against itself proves nothing.

Run `python3 -m unittest discover -s tests/snapshot -v`. Tests use fictional
labels and digest strings only. This tool does not hash payloads, generate seeds,
check grants, discover hidden content, or establish authorization or integrity
of real data. A digest or scope label is not permission to deliver an object.
