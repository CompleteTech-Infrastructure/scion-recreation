# Fictional compatibility declarations

Run `python3 tests/compatibility_manifest/check.py tests/compatibility_manifest/fictional.json`
and `python3 -m unittest discover -s tests/compatibility_manifest -p 'test_*.py'`.

This versioned manifest checks three declared tiers against the envelope version
and codecs described by `api/proto/objects.proto` (`Capabilities` and
`StorageCodec`): version 1 and RAW are required, GZIP is optional. Optional
GZIP need not be declared by every tier. These are fictional static declarations,
not observations of implementations or a negotiation protocol. This check does
not contact servers, parse RPC traffic, or demonstrate authorization, cache hits,
range resumes, snapshot delivery, or completion of #111. Keep the constants in
sync with the checked-in schema if its contract changes.
