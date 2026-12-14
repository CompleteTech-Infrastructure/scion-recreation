# Fictional publication phase trace

`python3 -m unittest discover -s tests/simulation -p 'test_publication_phases.py' -v`

The checker accepts explicitly approved fictional metadata traces as ordered prefixes of blob write, metadata commit, event enqueue and response, the phases named in #68. A response requires a complete commit receipt; a receipt cannot precede metadata commit. Before response the classification is uncertain, including when a commit receipt is absent or incomplete. This is a chosen abstract model, not evidence that a real publisher implements these boundaries or receipt semantics. It does not simulate crashes, validate durability or reachability, exercise idempotent retries, or complete #68.
