# Fictional recovery-record comparison

Run `python3 tests/workspace_recovery/compare.py tests/workspace_recovery/fictional.json` and `python3 -m unittest discover -s tests/workspace_recovery -v`. The inputs are invented records. This checks the documented conservative published-journal relationship: prior base and sparse selection, uncertain state, and ordered union of dirty hints. It does not call the Go journal, perform workspace I/O, simulate a crash, prove durability, or complete #28.
