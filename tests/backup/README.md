# Fictional offline receipt comparison

This is an illustrative, local-only comparison of claims, not a backup or restore implementation. Run from the repository root with Python 3:

```
python3 tests/backup/verify_receipts.py tests/backup/fictional.json
python3 -m unittest discover -s tests/backup -p 'test_*.py'
```

The input is one JSON document. Version 1 assumes exactly two independently named components, `metadata` and `objects`, captured at the same named checkpoint. The manifest gives each a snapshot label, nonnegative count (at most one million), and lowercase 64-character SHA-256-shaped string. Each component must have exactly one `complete` receipt with the same checkpoint, snapshot, count and digest. Identifiers are lowercase ASCII letters, digits and hyphens, starting with a letter and at most 64 characters. Unknown fields, duplicate JSON keys, duplicate or missing components, wrong types, malformed fields and mismatches fail the comparison. Order is immaterial.

The example's labels and repeated hex digits are fictional claims, not hashes of actual data. The comparison does not calculate a digest, authenticate a receipt, establish atomicity, inspect data or prove object reachability. Matching claims cannot prove that either component exists or that they can be restored together. A real recovery acceptance requires separately defined snapshot semantics, trusted evidence, data integrity and a successful restore and consistency check in an authorized environment. This test supplies none of those and does not resolve the backup/restore requirement.
