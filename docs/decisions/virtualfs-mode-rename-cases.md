# VFS mode and rename cases

These are documentary examples of the intended contract in [virtualfs.md](virtualfs.md), not executable tests or evidence that a mount exists. All operations below assume an authenticated session with current rights and freshness; authorization failures take precedence over protected details. The workspace metadata journal records metadata only: it does not itself mutate content or implement these cases.

| Scenario | Expected distinction | Contract |
|---|---|---|
| Change a live entry's regular/executable mode. | The entry keeps its identity; completed local changes are visible to handles of that live inode. Dirty/Uncertain metadata and intent precede mutation. | N02, N04, N09–N10 |
| Open a clean entry, then explicitly replace it through a base update; fchmod the old handle. | The old handle retains the old clean snapshot and fchmod returns EROFS, even for the same mode. A path-only chmod resolves the current entry instead. | N04a |
| Race a first mode change against an intersecting base update. | If mutation linearizes first, the update conflicts with EBUSY and preserves the old base; if the swap wins, the old handle's mutation returns EROFS. | N04a, N12 |
| Rename source over a destination while both have open handles. | The source keeps its identity at the new name. The replaced destination handle remains bound to its old inode, not the source. A local orphan remains private and is subject to current authorization. | N02, N13, N15–N16 |
| Rename across directories or request NOREPLACE for a visible destination. | The move is atomic with independently checked source and destination rights; NOREPLACE returns EEXIST without replacement. Cross-workspace rename returns EXDEV where disclosable. | N13–N14 |
| Publish a local rename. | The local atomic move is represented by sorted DELETE/SET leaf operations against parent zero, with final prefix-free validation; it is not a canonical rename opcode. | N14 |

These examples do not establish physical power-loss durability, Linux mount prerequisites, runtime behavior, or acceptance of CLI-01, FND-09, VFS-01 or R29. Real mount and backend qualification remain governed by the primary contract and execution board.
