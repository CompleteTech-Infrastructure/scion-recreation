# Private stored TREE point-mutation cursor v1

This original internal implementation serves #307, a prerequisite of #69/#177.
It preserves `tree_pages.md`; no external object, RPC, projection, or grant
format changes. It applies one SET or DELETE point mutation against a private
`TreeCandidateStore`, persisting candidate pages bottom-up with compare-if-absent.
Blob target validation, durable graph retention, job checkpointing, fencing, GC,
source-wide simultaneous changeset evaluation, publication, and authorization
remain separate mandatory dependencies.

`NewTreeMutationCursor` snapshots the typed `model.Operation` (exact byte path,
tag, and optional `BlobID`), validates the typed `TreePageID` root, non-nil
`TreeCandidateStore`, and bounded cumulative `TreeMutationLimits` before any
store I/O. `treepages.MutationStore` wraps a real private `treepages.Staging`
store to implement `TreeCandidateStore` using `GetCandidate` and `Stage`
(atomic compare-if-absent linking and existing-bytes equality checks). Neither a
known page ID nor a staged candidate grants access or proves transitive closure.

`Advance` executes at most one TREE-v1 work quantum (`Actions <= 4096`,
`Terminals <= 4096`, `PageBytes <= 42,917,888`, with `PageBytes >= 10,478`),
suspending mid-path, mid-suffix build, mid-normalization, or mid-ascent with
`Completed=false`, zero `CandidateRoot`, and `nil` error when the quantum is
exhausted. The next `Advance` resumes the in-process state machine while
retaining cumulative `TreeMutationUsage` counters across calls.

Every read reserves `1` action, `1` terminal, and `10,478` bytes (`MaxTreePageBytes`) in both job and quantum budgets, including repeated ancestor re-reads on ascent and normalization reads. Returned frames adjust read bytes to `len(frame)` for valid in-range frames, `10,478` on provider error or oversize (without decoding excess bytes), or actual returned length on frame-decode error, and charge `1` terminal if `Tag != 0`. Every write charges `1` action, `1` terminal if `Tag != 0`, and exact encoded frame bytes before calling `PutCandidate`, including compare-if-absent reuse. Inside `treepages.MutationStore`, `Staging.Stage` performs bounded internal temp-file write, compare-if-absent link, and read-back verification (constant-factor <= 3 page transfers per charged write action).

Memory stays bounded by one snapshotted `65,535`-byte path, a lazy stack of
`TreePageID`/offset frames (depth `<= 65,536`), a matching active-ancestor ID
set, and at most one decoded `UnlinkedTreePage`. Ancestors are re-read from the
store during ascent instead of retaining all decoded ancestor pages. No whole
frame map, repository preload, unbounded cache, global lock, or Go call-stack
recursion is used. Concurrent `Advance` calls fail immediately with
`ErrTreeMutationBusy`. Cancellation, provider errors, corruption, conflicts,
depth limits, and cumulative job-limit exhaustion are sticky and return a zero
`CandidateRoot`.

Real file-backed `treepages.Staging` tests cover empty/root trees, SET/DELETE,
splits/merges, directory pruning, executable/symlink modes, raw non-UTF8 paths,
255/256/511/512 anchors and max `65,535`-byte / `1,024`-component paths across
minimal quanta, missing/corrupt/denied/context failures, cumulative limits,
cancellation, unchanged input frames, reopen readback, deterministic root
parity with `SetTreeLeaf`/`DeleteTreeLeaf`, and bounded point I/O on a
synthetic `16,387,064` logical-entry shared-page DAG across `4` physical pages
(which proves bounded point I/O only, not physical scale).
