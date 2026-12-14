# Fictional audit receipt conformance

This offline example checks a strictly limited receipt shape and a SHA-256 chain against an independently supplied expected count and final anchor. It represents policy, approval and permission decisions with fictional actor, revision and trace labels. Exact fields reject extra token or content fields; this is not a general secret scanner. Sequence and hash links detect changes or omissions only relative to a trusted external count and anchor. An attacker who can replace both the chain and anchor can make a matching chain. The all-zero predecessor is an example genesis, not a production protocol.

Run from the repository root:

```
python3 tests/audit/verify_receipts.py tests/audit/fictional.json --count 3 --anchor 99d50c0fb7ef3fd681529479a1d593c0d88ef98c67c514857b6a313bfe467cab
python3 -m unittest discover -s tests/audit -p 'test_*.py'
```

The digest covers compact, sorted-key, ASCII-escaped JSON for each record, including its predecessor. The sample anchor is illustrative, stored alongside the sample for reproducibility, and is not an independent trust source. This does not implement logging, authorization, redaction, persistence, authenticated provenance, or an audit service; it does not fulfill issue #48's runtime criteria. Real audit verification requires a separately protected anchor and a specified production protocol. The repository's pinned toolchain and broader test requirements remain unchanged.
