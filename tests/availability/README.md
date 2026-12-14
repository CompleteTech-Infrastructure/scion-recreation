# Fictional availability claim comparison

This offline example illustrates a possible precondition for a detached change: every separately listed parent and blob has a matching claim of durable availability in the same fictional scope. It is an invented example contract, not the project's live protocol. Run:

```sh
python3 tests/availability/compare.py tests/availability/fictional.json
python3 -m unittest discover -s tests/availability -p 'test_*.py' -v
```

The document supplies an expected list of `(kind, id)` pairs and one receipt per pair. Both kinds are distinct even if labels match. Receipts must match the scope, kind and ID, and assert `durable-availability` with status `confirmed`. Missing, duplicate, extra, mismatched, malformed and ingest-only claims fail. Order does not matter; an empty reference set needs no receipts. The small labels, scope and states are invented and have no defined mapping to real IDs or lifetimes.

The comparison checks only consistency of caller-supplied claims. It does not authenticate an issuer, establish a retention pin, read data, validate a parent graph, test durability, authorize access, or publish anything. A matching example is not evidence of real availability. In particular, the existing private blob `IngestRecord` is at-ingest evidence and explicitly is not a retention pin; it cannot be treated as this hypothetical availability claim. Actual retention, lifecycle and publication semantics require separate design and integration. This aid does not complete #51.
