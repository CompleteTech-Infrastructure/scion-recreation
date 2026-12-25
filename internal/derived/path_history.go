package derived

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

// PathHistoryBudget admits canonical source payload bytes and cumulative
// before/after lookup page reads. Source validation/hash/snapshot passes are
// separate from page I/O, not a measured RSS or interruptible CPU guarantee.
type PathHistoryBudget struct {
	InputBytes uint64
	Lookup     TreeLookupBudget
}

// PathHistoryStep is one PRIVATE exact-path state transition, not a public
// history entry or durable index record. Missing sides are explicit; mode and
// typed blob identity remain distinct. No author/message metadata is copied.
type PathHistoryStep struct {
	Repository                  [16]byte
	Changeset, FirstParent      model.ChangesetID
	Path                        model.Path
	Before, After               model.Operation
	BeforePresent, AfterPresent bool
}

// DerivePathHistoryStep compares the source's complete tree to parent zero's
// complete tree. The supplied TREE-v1 mappings MUST be authoritative and their
// graphs validated/retained. Hash/repository/parent identity checks here cannot
// establish mapping provenance, source publication or graph retention.
// Additional parents remain ancestry, not tree-history inputs or copy sources.
//
// A nil step with nil error means unchanged exact leaf state. Missing parent
// mappings/pages fail; they never fabricate an absent ancestor. Root changesets
// have a genuinely absent before-state. Errors return no partial step. The two
// lookups share one read budget. Input frames must not change concurrently.
// This is not chain traversal, pagination, persistence, authorization or a
// rename/copy detector. Results, usage and errors must remain private.
func DerivePathHistoryStep(ctx context.Context, source model.Changeset, current metadata.DerivedResult, parent *metadata.DerivedResult, currentFrames, parentFrames map[TreePageID][]byte, path model.Path, budget PathHistoryBudget) (*PathHistoryStep, TreeLookupUsage, error) {
	var used TreeLookupUsage
	bad := func(err error) (*PathHistoryStep, TreeLookupUsage, error) { return nil, used, err }
	if ctx == nil || path.Validate() != nil || current.Identity.Validate() != nil || current.Value.Validate() != nil || current.Identity.Kind != "TREE" || current.Identity.Version != 1 ||
		budget.InputBytes == 0 || budget.InputBytes > model.MaxChangesetPayload || budget.Lookup.Pages == 0 || budget.Lookup.Pages > 4096 || budget.Lookup.ReadBytes == 0 || budget.Lookup.ReadBytes > 4096*MaxTreePageBytes {
		return bad(metadata.ErrInvalidArgument)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	if source.PayloadSize() > budget.InputBytes {
		return bad(metadata.ErrResourceExhausted)
	}
	id, err := model.HashChangeset(ctx, source)
	if err != nil {
		return bad(err)
	}
	if id != current.Identity.Changeset {
		return bad(metadata.ErrCorruptData)
	}
	input := source.Snapshot()
	if input.RepoID != current.Identity.Repository {
		return bad(metadata.ErrInvalidArgument)
	}
	step := &PathHistoryStep{Repository: input.RepoID, Changeset: id, Path: path}
	lookup := func(result metadata.DerivedResult, frames map[TreePageID][]byte) (model.Operation, bool, error) {
		if used.Pages == budget.Lookup.Pages || used.ReadBytes == budget.Lookup.ReadBytes {
			return model.Operation{}, false, metadata.ErrResourceExhausted
		}
		root, err := ParseTreePageID(result.Value.Bytes())
		if err != nil {
			return model.Operation{}, false, metadata.ErrInvalidArgument
		}
		row, usage, err := LookupTreeLeaf(ctx, root, frames, path, TreeLookupBudget{budget.Lookup.Pages - used.Pages, budget.Lookup.ReadBytes - used.ReadBytes})
		used.Pages += usage.Pages
		used.ReadBytes += usage.ReadBytes
		if err == ErrTreeLeafAbsent {
			return model.Operation{}, false, nil
		}
		return row, err == nil, err
	}
	if len(input.Parents) == 0 {
		if parent != nil {
			return bad(metadata.ErrInvalidArgument)
		}
	} else {
		if parent == nil {
			return bad(metadata.ErrFailedPrecondition)
		}
		want := metadata.DerivedIdentity{Repository: input.RepoID, Changeset: input.Parents[0], Kind: "TREE", Version: 1}
		if parent.Identity != want || parent.Value.Validate() != nil {
			return bad(metadata.ErrInvalidArgument)
		}
		step.FirstParent = input.Parents[0]
		step.Before, step.BeforePresent, err = lookup(*parent, parentFrames)
		if err != nil {
			return bad(err)
		}
	}
	step.After, step.AfterPresent, err = lookup(current, currentFrames)
	if err != nil {
		return bad(err)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	if step.BeforePresent == step.AfterPresent && (!step.BeforePresent || step.Before == step.After) {
		return nil, used, nil
	}
	return step, used, nil
}

// PathHistoryNode supplies private immutable source data and a caller-trusted
// complete TREE mapping/retained frame graph. This is not a provider interface
// or a validity receipt; neither this wrapper nor a map entry proves provenance.
type PathHistoryNode struct {
	Source model.Changeset
	Tree   metadata.DerivedResult
	Frames map[TreePageID][]byte
}

// PathHistoryChainBudget bounds a complete non-resumable first-parent walk.
// SourceBytes charges canonical payload once per visited changeset, not every
// validation/hash/snapshot pass or heap allocation. Lookup I/O is cumulative,
// including repeated reads of a shared tree as consecutive before/after states.
type PathHistoryChainBudget struct {
	Nodes, SourceBytes, Changes uint64
	Lookup                      TreeLookupBudget
}
type PathHistoryChainUsage struct {
	Nodes, SourceBytes uint64
	Lookup             TreeLookupUsage
}

// ReadFirstParentPathHistory returns PRIVATE changed steps newest first, only
// after reaching a parentless source. It continues through absent/no-op paths:
// a deletion does not erase earlier history and a re-add does not invent it.
// Missing ancestors, cycles, corruption, cancellation or any exhausted budget
// return no partial steps. Unrelated supplied nodes and additional parents are
// not traversed. All supplied maps/frame bytes must remain unchanged during use.
//
// This is bounded computation over supplied trusted mappings, not a durable
// index, stable pagination/cursor, resumable job or authorized public history.
// Large valid chains can exhaust these limits. Never represent that as an empty
// or complete history, or expose private work/error distinctions to readers.
func ReadFirstParentPathHistory(ctx context.Context, repository [16]byte, start model.ChangesetID, path model.Path, nodes map[model.ChangesetID]PathHistoryNode, budget PathHistoryChainBudget) ([]PathHistoryStep, PathHistoryChainUsage, error) {
	var used PathHistoryChainUsage
	bad := func(err error) ([]PathHistoryStep, PathHistoryChainUsage, error) { return nil, used, err }
	if ctx == nil || start.Validate() != nil || path.Validate() != nil || budget.Nodes == 0 || budget.Nodes > 4096 || budget.Changes == 0 || budget.Changes > budget.Nodes ||
		budget.SourceBytes == 0 || budget.SourceBytes > model.MaxChangesetPayload || budget.Lookup.Pages == 0 || budget.Lookup.Pages > 4096 || budget.Lookup.ReadBytes == 0 || budget.Lookup.ReadBytes > 4096*MaxTreePageBytes {
		return bad(metadata.ErrInvalidArgument)
	}
	seen := make(map[model.ChangesetID]bool)
	var steps []PathHistoryStep
	cursor := start
	for {
		if err := ctx.Err(); err != nil {
			return bad(err)
		}
		if seen[cursor] {
			return bad(metadata.ErrCorruptData)
		}
		if used.Nodes == budget.Nodes {
			return bad(metadata.ErrResourceExhausted)
		}
		used.Nodes++
		seen[cursor] = true
		node, ok := nodes[cursor]
		if !ok {
			return bad(metadata.ErrFailedPrecondition)
		}
		if node.Tree.Identity.Repository != repository || node.Tree.Identity.Changeset != cursor {
			return bad(metadata.ErrInvalidArgument)
		}
		size := node.Source.PayloadSize()
		if size == 0 {
			return bad(metadata.ErrInvalidArgument)
		}
		if size > budget.SourceBytes-used.SourceBytes {
			return bad(metadata.ErrResourceExhausted)
		}
		used.SourceBytes += size
		input := node.Source.Snapshot()
		var parent *metadata.DerivedResult
		var parentFrames map[TreePageID][]byte
		if len(input.Parents) != 0 {
			prior, ok := nodes[input.Parents[0]]
			if !ok {
				return bad(metadata.ErrFailedPrecondition)
			}
			parent, parentFrames = &prior.Tree, prior.Frames
		}
		if used.Lookup.Pages == budget.Lookup.Pages || used.Lookup.ReadBytes == budget.Lookup.ReadBytes {
			return bad(metadata.ErrResourceExhausted)
		}
		remaining := TreeLookupBudget{budget.Lookup.Pages - used.Lookup.Pages, budget.Lookup.ReadBytes - used.Lookup.ReadBytes}
		step, reads, err := DerivePathHistoryStep(ctx, node.Source, node.Tree, parent, node.Frames, parentFrames, path, PathHistoryBudget{size, remaining})
		used.Lookup.Pages += reads.Pages
		used.Lookup.ReadBytes += reads.ReadBytes
		if err != nil {
			return bad(err)
		}
		if step != nil {
			if uint64(len(steps)) == budget.Changes {
				return bad(metadata.ErrResourceExhausted)
			}
			steps = append(steps, *step)
		}
		if len(input.Parents) == 0 {
			if err := ctx.Err(); err != nil {
				return bad(err)
			}
			return steps, used, nil
		}
		cursor = input.Parents[0]
	}
}

// CanonicalPathHistoryBudget admits two separate phases: complete checked tree
// replay, then a cumulative bounded history walk. History.SourceBytes also caps
// aggregate retained decoded payload during the bridge. Re-decoding and owned
// model copies add bounded passes; these fields are not peak-memory guarantees.
type CanonicalPathHistoryBudget struct {
	Replay  TreeReplayBudget
	History PathHistoryChainBudget
}
type CanonicalPathHistoryUsage struct {
	Replay  TreeReplayUsage
	History PathHistoryChainUsage
}

// ReadCanonicalPathHistory derives private exact-path history from a complete
// root-to-start canonical first-parent chain. Tree mappings come only from this
// call's checked replay, never from caller-supplied mapping assertions. Both the
// selected start ID and repository are bound explicitly. Steps are newest first;
// absent/no-op states do not truncate earlier history. Any failure returns nil.
//
// Supplied byte integrity is not publication, durable retention or permission.
// Additional parents are ancestry only and still require external membership/
// publication checks. There is no provider, public delivery, pagination, resume,
// rename/copy detection or durable index. All inputs must remain stable. Usage
// and error distinctions are private and cannot bypass authorization filtering.
func ReadCanonicalPathHistory(ctx context.Context, repository [16]byte, start model.ChangesetID, path model.Path, sources []TreeSourceFrame, blobs map[model.BlobID][]byte, budget CanonicalPathHistoryBudget) ([]PathHistoryStep, CanonicalPathHistoryUsage, error) {
	return readCanonicalPathHistory(ctx, repository, start, path, sources, blobs, budget, false)
}

// ReadCanonicalDAGPathHistory verifies the complete supplied topological DAG,
// including every parent's repository membership, then reads only the selected
// target's first-parent history. The target may occur anywhere in the input;
// unrelated branches are verified but never unioned into that history. Every
// mapping comes from checked replay in this call. Missing ancestry fails.
//
// Replay budgets cover the whole supplied DAG. History.Nodes/Changes/Lookup
// cover only the selected walk; History.SourceBytes additionally caps retained
// decoded payload across ALL supplied sources before bridge allocation. These
// are separate phases, not a single work quantum or peak-memory measurement.
// Publication, retention and authorization remain external. Outputs are private,
// non-resumable and all-or-nothing, with the same limits as the chain API.
func ReadCanonicalDAGPathHistory(ctx context.Context, repository [16]byte, start model.ChangesetID, path model.Path, sources []TreeSourceFrame, blobs map[model.BlobID][]byte, budget CanonicalPathHistoryBudget) ([]PathHistoryStep, CanonicalPathHistoryUsage, error) {
	return readCanonicalPathHistory(ctx, repository, start, path, sources, blobs, budget, true)
}

func readCanonicalPathHistory(ctx context.Context, repository [16]byte, start model.ChangesetID, path model.Path, sources []TreeSourceFrame, blobs map[model.BlobID][]byte, budget CanonicalPathHistoryBudget, completeDAG bool) ([]PathHistoryStep, CanonicalPathHistoryUsage, error) {
	var used CanonicalPathHistoryUsage
	bad := func(err error) ([]PathHistoryStep, CanonicalPathHistoryUsage, error) { return nil, used, err }
	h := budget.History
	if ctx == nil || start.Validate() != nil || path.Validate() != nil || h.Nodes == 0 || h.Nodes > 4096 || h.Changes == 0 || h.Changes > h.Nodes || h.SourceBytes == 0 || h.SourceBytes > model.MaxChangesetPayload || h.Lookup.Pages == 0 || h.Lookup.Pages > 4096 || h.Lookup.ReadBytes == 0 || h.Lookup.ReadBytes > 4096*MaxTreePageBytes {
		return bad(metadata.ErrInvalidArgument)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	if len(sources) == 0 {
		return bad(metadata.ErrInvalidArgument)
	}
	if completeDAG {
		if len(sources) > 64 {
			return bad(metadata.ErrResourceExhausted)
		}
		found := false
		for _, source := range sources {
			if source.ID == start {
				found = true
				break
			}
		}
		if !found {
			return bad(metadata.ErrInvalidArgument)
		}
	} else {
		if sources[len(sources)-1].ID != start {
			return bad(metadata.ErrInvalidArgument)
		}
		if uint64(len(sources)) > h.Nodes {
			return bad(metadata.ErrResourceExhausted)
		}
	}
	replayFn := ReplayCanonicalTreeChain
	if completeDAG {
		replayFn = ReplayCanonicalTreeDAG
	}
	writes, pages, replay, err := replayFn(ctx, repository, sources, blobs, budget.Replay)
	used.Replay = replay
	if err != nil {
		return bad(err)
	}
	// Replay has verified exact frame lengths. Reserve aggregate owned source
	// payload before allocating the decoded bridge; headers are not payload.
	var payload uint64
	for _, source := range sources {
		if err := ctx.Err(); err != nil {
			return bad(err)
		}
		n := uint64(len(source.Frame) - 22)
		if n > h.SourceBytes-payload {
			return bad(metadata.ErrResourceExhausted)
		}
		payload += n
	}
	nodes := make(map[model.ChangesetID]PathHistoryNode, len(sources))
	for i, source := range sources {
		value, err := model.DecodeChangeset(ctx, bytes.NewReader(source.Frame), source.ID, budget.Replay.Step.Rewrite.InputBytes)
		if err != nil {
			return bad(err)
		}
		nodes[source.ID] = PathHistoryNode{Source: value, Tree: writes[i].Result, Frames: pages}
	}
	steps, history, err := ReadFirstParentPathHistory(ctx, repository, start, path, nodes, h)
	used.History = history
	if err != nil {
		return bad(err)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	return steps, used, nil
}

const (
	pathHistoryRecordMagic    = "CPHIST\x00V1\x00"
	pathHistoryCursorPrefix   = "ph1:"
	pathHistoryMaxPageEntries = 256
	pathHistoryMaxChainLimit  = 4096
)

// PathHistoryAction identifies an audited path-history index operation.
type PathHistoryAction uint8

const (
	PathHistoryActionIndex PathHistoryAction = iota + 1
	PathHistoryActionQuery
)

// PathHistoryAuthorizer is constructor-only trusted authorization composition.
// Implementations must enforce caller authentication, repository authorization,
// and policy currency before probing or returning indexed path history.
type PathHistoryAuthorizer interface {
	AuthorizePathHistory(ctx context.Context, scope metadata.Scope, start model.ChangesetID, path *model.Path, action PathHistoryAction) error
}

// PathHistoryIndexLimits bounds indexing, stored tree lookups, chain walks, and
// query pagination sizes. Zero values fail closed with ErrInvalidArgument.
type PathHistoryIndexLimits struct {
	MaxChangesetInputBytes uint64
	MaxOperationsPerCommit uint64
	MaxLookupPagesPerOp    uint64
	MaxLookupBytesPerOp    uint64
	MaxChainCommits        uint64
	MaxPageEntries         uint32
}

func (l PathHistoryIndexLimits) valid() bool {
	return l.MaxChangesetInputBytes > 0 && l.MaxChangesetInputBytes <= model.MaxChangesetPayload &&
		l.MaxOperationsPerCommit > 0 && l.MaxOperationsPerCommit <= 4096 &&
		l.MaxLookupPagesPerOp > 0 && l.MaxLookupPagesPerOp <= 4096 &&
		l.MaxLookupBytesPerOp >= MaxTreePageBytes && l.MaxLookupBytesPerOp <= 4096*MaxTreePageBytes &&
		l.MaxChainCommits > 0 && l.MaxChainCommits <= pathHistoryMaxChainLimit &&
		l.MaxPageEntries > 0 && l.MaxPageEntries <= pathHistoryMaxPageEntries
}

// PathHistoryQuery requests one paginated slice of first-parent path history.
type PathHistoryQuery struct {
	Start                 model.ChangesetID
	Path                  model.Path
	Cursor                string
	MaxEntries            uint32
	ExpectedPolicyVersion uint64
}

// PathHistoryIndexUsage reports private chain-walk and scanned-step counters.
type PathHistoryIndexUsage struct {
	CommitsWalked uint64
	StepsScanned  uint64
}

// PathHistoryPage holds one deterministically ordered newest-first page of
// indexed path transitions along the first-parent chain.
type PathHistoryPage struct {
	Entries    []PathHistoryStep
	NextCursor string
	Usage      PathHistoryIndexUsage
}

// PathHistoryIndexReceipt summarizes one idempotent IndexChangeset call.
type PathHistoryIndexReceipt struct {
	Repository  [16]byte
	Changeset   model.ChangesetID
	FirstParent model.ChangesetID
	Tree        TreePageID
	Recorded    int
	Reused      bool
	Lookup      TreeLookupUsage
}

type pathHistoryCommitRecord struct {
	repo        [16]byte
	changeset   model.ChangesetID
	hasParent   bool
	firstParent model.ChangesetID
	treeID      TreePageID
	steps       []PathHistoryStep
}

// PathHistoryIndex persistently records and paginates first-parent path-history
// transitions derived from authoritative TREE-v1 trees under an os.Root.
type PathHistoryIndex struct {
	mu     sync.Mutex
	root   *os.Root
	dir    string
	reader TreeCandidateReader
	auth   PathHistoryAuthorizer
	limits PathHistoryIndexLimits
	key    [32]byte
	seq    uint64
}

func pathHistoryValidScope(scope metadata.Scope) bool {
	return scope.Principal != "" && scope.Session != ""
}

// OpenPathHistoryIndex opens or initializes a checksummed atomic os.Root path
// history index over reader and auth.
func OpenPathHistoryIndex(
	ctx context.Context,
	dir string,
	reader TreeCandidateReader,
	auth PathHistoryAuthorizer,
	limits PathHistoryIndexLimits,
) (*PathHistoryIndex, error) {
	if ctx == nil || dir == "" || isNilInterfaceValue(reader) || isNilInterfaceValue(auth) || !limits.valid() {
		return nil, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, sub := range []string{dir, filepath.Join(dir, "commits"), filepath.Join(dir, "tmp")} {
		if err := os.MkdirAll(sub, 0o700); err != nil {
			return nil, err
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	idx := &PathHistoryIndex{
		root:   root,
		dir:    dir,
		reader: reader,
		auth:   auth,
		limits: limits,
	}
	if err := idx.cleanupTemp(); err != nil {
		_ = root.Close()
		return nil, err
	}
	if err := idx.loadOrCreateKey(); err != nil {
		_ = root.Close()
		return nil, err
	}
	return idx, nil
}

// Close releases the underlying os.Root handle.
func (idx *PathHistoryIndex) Close() error {
	if idx == nil {
		return nil
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if idx.root == nil {
		return nil
	}
	err := idx.root.Close()
	idx.root = nil
	return err
}

func (idx *PathHistoryIndex) cleanupTemp() error {
	tmpDir := filepath.Join(idx.dir, "tmp")
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		_ = idx.root.Remove(filepath.Join("tmp", e.Name()))
	}
	return nil
}

func (idx *PathHistoryIndex) loadOrCreateKey() error {
	const keyName = "cursor.key"
	if f, err := idx.root.Open(keyName); err == nil {
		defer f.Close()
		buf, readErr := io.ReadAll(io.LimitReader(f, 33))
		if readErr != nil || len(buf) != 32 {
			return metadata.ErrCorruptData
		}
		copy(idx.key[:], buf)
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	const tmpKey = "tmp/cursor.key.tmp"
	tf, err := idx.root.OpenFile(tmpKey, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	_, wErr := tf.Write(key[:])
	sErr := tf.Sync()
	cErr := tf.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		_ = idx.root.Remove(tmpKey)
		return metadata.ErrUnavailable
	}
	if err := idx.root.Link(tmpKey, keyName); err != nil {
		_ = idx.root.Remove(tmpKey)
		if errors.Is(err, os.ErrExist) {
			f, oErr := idx.root.Open(keyName)
			if oErr != nil {
				return oErr
			}
			defer f.Close()
			buf, rErr := io.ReadAll(io.LimitReader(f, 33))
			if rErr != nil || len(buf) != 32 {
				return metadata.ErrCorruptData
			}
			copy(idx.key[:], buf)
			return nil
		}
		return err
	}
	_ = idx.root.Remove(tmpKey)
	idx.key = key
	return nil
}

func pathHistoryCommitRel(repo [16]byte, cs model.ChangesetID) string {
	rawCS, _ := cs.TypedID().MarshalBinary()
	return filepath.Join("commits", hex.EncodeToString(repo[:])+"_"+hex.EncodeToString(rawCS))
}

func pathHistoryEncodeOp(dst []byte, present bool, op model.Operation) []byte {
	if !present {
		return append(dst, 0)
	}
	dst = append(dst, 1, byte(op.Tag()))
	target, _ := op.Target()
	rawTarget, _ := target.TypedID().MarshalBinary()
	return append(dst, rawTarget...)
}

func pathHistoryEncodeRecord(rec pathHistoryCommitRecord) ([]byte, error) {
	rawCS, err := rec.changeset.TypedID().MarshalBinary()
	if err != nil {
		return nil, metadata.ErrInvalidArgument
	}
	var rawParent [model.TypedIDSize]byte
	var hasParent byte
	if rec.hasParent {
		hasParent = 1
		rp, err := rec.firstParent.TypedID().MarshalBinary()
		if err != nil {
			return nil, metadata.ErrInvalidArgument
		}
		copy(rawParent[:], rp)
	}
	rawTree, err := rec.treeID.MarshalBinary()
	if err != nil {
		return nil, metadata.ErrInvalidArgument
	}

	buf := make([]byte, 0, len(pathHistoryRecordMagic)+16+model.TypedIDSize+1+model.TypedIDSize+TreePageIDSize+4+len(rec.steps)*96+32)
	buf = append(buf, pathHistoryRecordMagic...)
	buf = append(buf, rec.repo[:]...)
	buf = append(buf, rawCS...)
	buf = append(buf, hasParent)
	buf = append(buf, rawParent[:]...)
	buf = append(buf, rawTree...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(rec.steps)))
	for i, s := range rec.steps {
		if i > 0 && rec.steps[i-1].Path.Compare(s.Path) >= 0 {
			return nil, metadata.ErrInvalidArgument
		}
		p := s.Path.Bytes()
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(p)))
		buf = append(buf, p...)
		buf = pathHistoryEncodeOp(buf, s.BeforePresent, s.Before)
		buf = pathHistoryEncodeOp(buf, s.AfterPresent, s.After)
	}
	sum := sha256.Sum256(buf)
	buf = append(buf, sum[:]...)
	return buf, nil
}

func pathHistoryDecodeOp(b *[]byte, path model.Path) (model.Operation, bool, error) {
	if len(*b) < 1 {
		return model.Operation{}, false, metadata.ErrCorruptData
	}
	present := (*b)[0]
	*b = (*b)[1:]
	switch present {
	case 0:
		return model.Operation{}, false, nil
	case 1:
		if len(*b) < 1+model.TypedIDSize {
			return model.Operation{}, false, metadata.ErrCorruptData
		}
		tag := model.OperationTag((*b)[0])
		if tag == model.Delete {
			return model.Operation{}, false, metadata.ErrCorruptData
		}
		blob, err := model.ParseBlobID((*b)[1 : 1+model.TypedIDSize])
		if err != nil {
			return model.Operation{}, false, metadata.ErrCorruptData
		}
		*b = (*b)[1+model.TypedIDSize:]
		op, err := model.NewOperation(path, tag, &blob)
		if err != nil {
			return model.Operation{}, false, metadata.ErrCorruptData
		}
		return op, true, nil
	default:
		return model.Operation{}, false, metadata.ErrCorruptData
	}
}

func pathHistoryDecodeRecord(raw []byte) (pathHistoryCommitRecord, error) {
	var rec pathHistoryCommitRecord
	headerLen := len(pathHistoryRecordMagic) + 16 + model.TypedIDSize + 1 + model.TypedIDSize + TreePageIDSize + 4
	if len(raw) < headerLen+32 || string(raw[:len(pathHistoryRecordMagic)]) != pathHistoryRecordMagic {
		return rec, metadata.ErrCorruptData
	}
	body := raw[:len(raw)-32]
	wantSum := sha256.Sum256(body)
	if !bytes.Equal(wantSum[:], raw[len(raw)-32:]) {
		return rec, metadata.ErrCorruptData
	}
	b := body[len(pathHistoryRecordMagic):]
	copy(rec.repo[:], b[:16])
	b = b[16:]
	cs, err := model.ParseChangesetID(b[:model.TypedIDSize])
	if err != nil {
		return rec, metadata.ErrCorruptData
	}
	rec.changeset = cs
	b = b[model.TypedIDSize:]
	switch b[0] {
	case 0:
		rec.hasParent = false
	case 1:
		rec.hasParent = true
		fp, err := model.ParseChangesetID(b[1 : 1+model.TypedIDSize])
		if err != nil {
			return rec, metadata.ErrCorruptData
		}
		rec.firstParent = fp
	default:
		return rec, metadata.ErrCorruptData
	}
	b = b[1+model.TypedIDSize:]
	treeID, err := ParseTreePageID(b[:TreePageIDSize])
	if err != nil {
		return rec, metadata.ErrCorruptData
	}
	rec.treeID = treeID
	b = b[TreePageIDSize:]
	count := binary.BigEndian.Uint32(b[:4])
	b = b[4:]
	if count > 4096 {
		return rec, metadata.ErrCorruptData
	}
	rec.steps = make([]PathHistoryStep, 0, count)
	for i := uint32(0); i < count; i++ {
		if len(b) < 2 {
			return rec, metadata.ErrCorruptData
		}
		pLen := int(binary.BigEndian.Uint16(b[:2]))
		b = b[2:]
		if pLen == 0 || pLen > len(b) {
			return rec, metadata.ErrCorruptData
		}
		p, err := model.NewPath(b[:pLen])
		if err != nil {
			return rec, metadata.ErrCorruptData
		}
		b = b[pLen:]
		if i > 0 && rec.steps[i-1].Path.Compare(p) >= 0 {
			return rec, metadata.ErrCorruptData
		}
		beforeOp, beforePresent, err := pathHistoryDecodeOp(&b, p)
		if err != nil {
			return rec, metadata.ErrCorruptData
		}
		afterOp, afterPresent, err := pathHistoryDecodeOp(&b, p)
		if err != nil {
			return rec, metadata.ErrCorruptData
		}
		if beforePresent == afterPresent && (!beforePresent || beforeOp == afterOp) {
			return rec, metadata.ErrCorruptData
		}
		rec.steps = append(rec.steps, PathHistoryStep{
			Repository:    rec.repo,
			Changeset:     rec.changeset,
			FirstParent:   rec.firstParent,
			Path:          p,
			Before:        beforeOp,
			After:         afterOp,
			BeforePresent: beforePresent,
			AfterPresent:  afterPresent,
		})
	}
	if len(b) != 0 {
		return rec, metadata.ErrCorruptData
	}
	return rec, nil
}

func (idx *PathHistoryIndex) readRecord(repo [16]byte, cs model.ChangesetID) (pathHistoryCommitRecord, []byte, error) {
	rel := pathHistoryCommitRel(repo, cs)
	idx.mu.Lock()
	if idx.root == nil {
		idx.mu.Unlock()
		return pathHistoryCommitRecord{}, nil, metadata.ErrUnavailable
	}
	f, err := idx.root.Open(rel)
	idx.mu.Unlock()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return pathHistoryCommitRecord{}, nil, metadata.ErrFailedPrecondition
		}
		return pathHistoryCommitRecord{}, nil, err
	}
	defer f.Close()
	// Bound max commit record size cleanly.
	const maxRecordBytes = int64(model.MaxChangesetPayload) + 512*1024
	raw, err := io.ReadAll(io.LimitReader(f, maxRecordBytes+1))
	if err != nil {
		return pathHistoryCommitRecord{}, nil, err
	}
	if int64(len(raw)) > maxRecordBytes {
		return pathHistoryCommitRecord{}, nil, metadata.ErrCorruptData
	}
	rec, err := pathHistoryDecodeRecord(raw)
	if err != nil {
		return pathHistoryCommitRecord{}, nil, err
	}
	if rec.repo != repo || rec.changeset != cs {
		return pathHistoryCommitRecord{}, nil, metadata.ErrCorruptData
	}
	return rec, raw, nil
}

func (idx *PathHistoryIndex) writeRecordCompareIfAbsent(rec pathHistoryCommitRecord) (bool, error) {
	encoded, err := pathHistoryEncodeRecord(rec)
	if err != nil {
		return false, err
	}
	rel := pathHistoryCommitRel(rec.repo, rec.changeset)
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if idx.root == nil {
		return false, metadata.ErrUnavailable
	}
	if existingFile, err := idx.root.Open(rel); err == nil {
		existing, rErr := io.ReadAll(io.LimitReader(existingFile, int64(len(encoded))+1))
		_ = existingFile.Close()
		if rErr != nil || !bytes.Equal(existing, encoded) {
			return false, metadata.ErrCorruptData
		}
		return true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}

	idx.seq++
	tmpRel := filepath.Join("tmp", fmt.Sprintf("rec-%d", idx.seq))
	tf, err := idx.root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return false, err
	}
	_, wErr := tf.Write(encoded)
	sErr := tf.Sync()
	cErr := tf.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		_ = idx.root.Remove(tmpRel)
		return false, metadata.ErrUnavailable
	}
	if err := idx.root.Link(tmpRel, rel); err != nil {
		_ = idx.root.Remove(tmpRel)
		if errors.Is(err, os.ErrExist) {
			existingFile, oErr := idx.root.Open(rel)
			if oErr != nil {
				return false, oErr
			}
			existing, rErr := io.ReadAll(io.LimitReader(existingFile, int64(len(encoded))+1))
			_ = existingFile.Close()
			if rErr != nil || !bytes.Equal(existing, encoded) {
				return false, metadata.ErrCorruptData
			}
			return true, nil
		}
		return false, err
	}
	_ = idx.root.Remove(tmpRel)
	return false, nil
}

func (idx *PathHistoryIndex) encodeCursor(
	repo [16]byte,
	principal string,
	start model.ChangesetID,
	path model.Path,
	policyVersion uint64,
	snapshotTree TreePageID,
	nextCommit model.ChangesetID,
) string {
	pHash := sha256.Sum256([]byte(principal))
	pathHash := sha256.Sum256(path.Bytes())
	rawStart, _ := start.TypedID().MarshalBinary()
	rawTree, _ := snapshotTree.MarshalBinary()
	rawNext, _ := nextCommit.TypedID().MarshalBinary()

	body := make([]byte, 0, 16+32+model.TypedIDSize+32+8+TreePageIDSize+model.TypedIDSize+32)
	body = append(body, repo[:]...)
	body = append(body, pHash[:]...)
	body = append(body, rawStart...)
	body = append(body, pathHash[:]...)
	body = binary.BigEndian.AppendUint64(body, policyVersion)
	body = append(body, rawTree...)
	body = append(body, rawNext...)

	mac := hmac.New(sha256.New, idx.key[:])
	_, _ = mac.Write(body)
	sig := mac.Sum(nil)
	body = append(body, sig...)
	return pathHistoryCursorPrefix + hex.EncodeToString(body)
}

func (idx *PathHistoryIndex) decodeCursor(
	token string,
	repo [16]byte,
	principal string,
	start model.ChangesetID,
	path model.Path,
	policyVersion uint64,
	snapshotTree TreePageID,
) (model.ChangesetID, error) {
	if !strings.HasPrefix(token, pathHistoryCursorPrefix) {
		return model.ChangesetID{}, metadata.ErrInvalidArgument
	}
	raw, err := hex.DecodeString(token[len(pathHistoryCursorPrefix):])
	wantLen := 16 + 32 + model.TypedIDSize + 32 + 8 + TreePageIDSize + model.TypedIDSize + 32
	if err != nil || len(raw) != wantLen {
		return model.ChangesetID{}, metadata.ErrInvalidArgument
	}
	body := raw[:len(raw)-32]
	mac := hmac.New(sha256.New, idx.key[:])
	_, _ = mac.Write(body)
	if !hmac.Equal(mac.Sum(nil), raw[len(raw)-32:]) {
		return model.ChangesetID{}, metadata.ErrInvalidArgument
	}
	b := body
	if !bytes.Equal(b[:16], repo[:]) {
		return model.ChangesetID{}, metadata.ErrInvalidArgument
	}
	b = b[16:]
	pHash := sha256.Sum256([]byte(principal))
	if !bytes.Equal(b[:32], pHash[:]) {
		return model.ChangesetID{}, metadata.ErrInvalidArgument
	}
	b = b[32:]
	rawStart, _ := start.TypedID().MarshalBinary()
	if !bytes.Equal(b[:model.TypedIDSize], rawStart) {
		return model.ChangesetID{}, metadata.ErrInvalidArgument
	}
	b = b[model.TypedIDSize:]
	pathHash := sha256.Sum256(path.Bytes())
	if !bytes.Equal(b[:32], pathHash[:]) {
		return model.ChangesetID{}, metadata.ErrInvalidArgument
	}
	b = b[32:]
	if binary.BigEndian.Uint64(b[:8]) != policyVersion {
		return model.ChangesetID{}, metadata.ErrInvalidArgument
	}
	b = b[8:]
	rawTree, _ := snapshotTree.MarshalBinary()
	if !bytes.Equal(b[:TreePageIDSize], rawTree) {
		return model.ChangesetID{}, metadata.ErrInvalidArgument
	}
	b = b[TreePageIDSize:]
	nextCommit, err := model.ParseChangesetID(b[:model.TypedIDSize])
	if err != nil {
		return model.ChangesetID{}, metadata.ErrInvalidArgument
	}
	return nextCommit, nil
}

func (idx *PathHistoryIndex) isClosed() bool {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	return idx.root == nil
}

func (idx *PathHistoryIndex) validInitialized() bool {
	return idx != nil && !isNilInterfaceValue(idx.reader) && !isNilInterfaceValue(idx.auth) && idx.limits.valid()
}

// IndexChangeset authorizes, verifies exact first-parent vs current leaf
// transitions via TreeCandidateReader without scanning full directory trees,
// and persistently records the indexed steps compare-if-absent.
func (idx *PathHistoryIndex) IndexChangeset(
	ctx context.Context,
	scope metadata.Scope,
	source model.Changeset,
	currentTree metadata.DerivedResult,
	parentTree *metadata.DerivedResult,
) (PathHistoryIndexReceipt, error) {
	var receipt PathHistoryIndexReceipt
	if !idx.validInitialized() || ctx == nil || !pathHistoryValidScope(scope) ||
		currentTree.Identity.Validate() != nil || currentTree.Value.Validate() != nil ||
		currentTree.Identity.Kind != TreeDerivedKind || currentTree.Identity.Version != TreeDerivedVersion ||
		currentTree.Identity.Repository != scope.Repository {
		return receipt, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return receipt, err
	}
	if idx.isClosed() {
		return receipt, metadata.ErrUnavailable
	}
	if source.PayloadSize() == 0 || source.PayloadSize() > idx.limits.MaxChangesetInputBytes {
		return receipt, metadata.ErrResourceExhausted
	}
	csID, err := model.HashChangeset(ctx, source)
	if err != nil {
		return receipt, err
	}
	if csID != currentTree.Identity.Changeset {
		return receipt, metadata.ErrCorruptData
	}
	input := source.Snapshot()
	if input.RepoID != scope.Repository {
		return receipt, metadata.ErrInvalidArgument
	}
	if err := idx.auth.AuthorizePathHistory(ctx, scope, csID, nil, PathHistoryActionIndex); err != nil {
		return receipt, err
	}
	if err := ctx.Err(); err != nil {
		return receipt, err
	}
	if uint64(len(input.Operations)) > idx.limits.MaxOperationsPerCommit {
		return receipt, metadata.ErrResourceExhausted
	}

	currentRoot, err := ParseTreePageID(currentTree.Value.Bytes())
	if err != nil {
		return receipt, metadata.ErrInvalidArgument
	}

	var hasParent bool
	var firstParent model.ChangesetID
	var parentRoot TreePageID
	if len(input.Parents) == 0 {
		if parentTree != nil {
			return receipt, metadata.ErrInvalidArgument
		}
	} else {
		if parentTree == nil {
			return receipt, metadata.ErrFailedPrecondition
		}
		want := metadata.DerivedIdentity{
			Repository: scope.Repository,
			Changeset:  input.Parents[0],
			Kind:       TreeDerivedKind,
			Version:    TreeDerivedVersion,
		}
		if parentTree.Identity != want || parentTree.Value.Validate() != nil {
			return receipt, metadata.ErrInvalidArgument
		}
		parentRoot, err = ParseTreePageID(parentTree.Value.Bytes())
		if err != nil {
			return receipt, metadata.ErrInvalidArgument
		}
		hasParent = true
		firstParent = input.Parents[0]
	}

	lookupBudget := TreeLookupBudget{
		Pages:     idx.limits.MaxLookupPagesPerOp,
		ReadBytes: idx.limits.MaxLookupBytesPerOp,
	}
	var totalLookup TreeLookupUsage

	if len(input.Operations) == 0 {
		checkRoot := func(id TreePageID) error {
			frame, err := idx.reader.GetCandidate(ctx, id)
			if err != nil {
				return err
			}
			totalLookup.Pages++
			if len(frame) > MaxTreePageBytes {
				return ErrTreePage
			}
			totalLookup.ReadBytes += uint64(len(frame))
			_, err = DecodeTreePageAt(frame, id, nil, nil)
			return err
		}
		if hasParent {
			if err := checkRoot(parentRoot); err != nil {
				return receipt, err
			}
		}
		if err := checkRoot(currentRoot); err != nil {
			return receipt, err
		}
	}

	steps := make([]PathHistoryStep, 0, len(input.Operations))
	for _, op := range input.Operations {
		if err := ctx.Err(); err != nil {
			return receipt, err
		}
		var beforeOp model.Operation
		var beforePresent bool
		if hasParent {
			row, u, err := LookupStoredTreeLeaf(ctx, parentRoot, idx.reader, op.Path(), lookupBudget)
			totalLookup.Pages += u.Pages
			totalLookup.ReadBytes += u.ReadBytes
			if err != nil && !errors.Is(err, ErrTreeLeafAbsent) {
				return receipt, err
			}
			if err == nil {
				beforeOp = row
				beforePresent = true
			}
		}

		var afterOp model.Operation
		var afterPresent bool
		row, u, err := LookupStoredTreeLeaf(ctx, currentRoot, idx.reader, op.Path(), lookupBudget)
		totalLookup.Pages += u.Pages
		totalLookup.ReadBytes += u.ReadBytes
		if op.Tag() == model.Delete {
			if !errors.Is(err, ErrTreeLeafAbsent) {
				if err == nil {
					return receipt, metadata.ErrCorruptData
				}
				return receipt, err
			}
		} else {
			if err != nil {
				if errors.Is(err, ErrTreeLeafAbsent) {
					return receipt, metadata.ErrCorruptData
				}
				return receipt, err
			}
			if row != op {
				return receipt, metadata.ErrCorruptData
			}
			afterOp = row
			afterPresent = true
		}

		if beforePresent == afterPresent && (!beforePresent || beforeOp == afterOp) {
			continue
		}
		steps = append(steps, PathHistoryStep{
			Repository:    scope.Repository,
			Changeset:     csID,
			FirstParent:   firstParent,
			Path:          op.Path(),
			Before:        beforeOp,
			After:         afterOp,
			BeforePresent: beforePresent,
			AfterPresent:  afterPresent,
		})
	}

	reused, err := idx.writeRecordCompareIfAbsent(pathHistoryCommitRecord{
		repo:        scope.Repository,
		changeset:   csID,
		hasParent:   hasParent,
		firstParent: firstParent,
		treeID:      currentRoot,
		steps:       steps,
	})
	if err != nil {
		return receipt, err
	}
	return PathHistoryIndexReceipt{
		Repository:  scope.Repository,
		Changeset:   csID,
		FirstParent: firstParent,
		Tree:        currentRoot,
		Recorded:    len(steps),
		Reused:      reused,
		Lookup:      totalLookup,
	}, nil
}

// QueryPathHistory authorizes, validates policy currency and cursor binding,
// verifies completeness of the indexed first-parent ancestor chain down to a
// root changeset (failing closed on absent ancestors), and returns one bounded
// newest-first page of indexed transitions for the exact raw-byte Path.
func (idx *PathHistoryIndex) QueryPathHistory(
	ctx context.Context,
	scope metadata.Scope,
	req PathHistoryQuery,
) (PathHistoryPage, error) {
	var page PathHistoryPage
	bad := func(err error) (PathHistoryPage, error) {
		return PathHistoryPage{Usage: page.Usage}, err
	}
	if !idx.validInitialized() || ctx == nil || !pathHistoryValidScope(scope) ||
		req.Start.Validate() != nil || req.Path.Validate() != nil ||
		req.MaxEntries == 0 || req.MaxEntries > idx.limits.MaxPageEntries {
		return bad(metadata.ErrInvalidArgument)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	if err := idx.auth.AuthorizePathHistory(ctx, scope, req.Start, &req.Path, PathHistoryActionQuery); err != nil {
		return bad(err)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	if idx.isClosed() {
		return bad(metadata.ErrUnavailable)
	}
	if req.ExpectedPolicyVersion != scope.PolicyVersion {
		return bad(metadata.ErrFailedPrecondition)
	}

	startRec, _, err := idx.readRecord(scope.Repository, req.Start)
	if err != nil {
		return bad(err)
	}
	cur := req.Start
	if req.Cursor != "" {
		nextCommit, err := idx.decodeCursor(
			req.Cursor,
			scope.Repository,
			scope.Principal,
			req.Start,
			req.Path,
			req.ExpectedPolicyVersion,
			startRec.treeID,
		)
		if err != nil {
			return bad(err)
		}
		cur = nextCommit
	}

	seen := make(map[model.ChangesetID]bool)
	var entries []PathHistoryStep
	var nextCursorCommit model.ChangesetID

	for {
		if err := ctx.Err(); err != nil {
			return bad(err)
		}
		if seen[cur] {
			return bad(metadata.ErrCorruptData)
		}
		if page.Usage.CommitsWalked == idx.limits.MaxChainCommits {
			return bad(metadata.ErrResourceExhausted)
		}
		seen[cur] = true
		rec, _, err := idx.readRecord(scope.Repository, cur)
		if err != nil {
			return bad(err)
		}
		page.Usage.CommitsWalked++
		page.Usage.StepsScanned += uint64(len(rec.steps))

		pos := sort.Search(len(rec.steps), func(i int) bool {
			return rec.steps[i].Path.Compare(req.Path) >= 0
		})
		if pos < len(rec.steps) && rec.steps[pos].Path == req.Path {
			if uint32(len(entries)) < req.MaxEntries {
				entries = append(entries, rec.steps[pos])
			} else if nextCursorCommit == (model.ChangesetID{}) {
				nextCursorCommit = cur
			}
		}

		if !rec.hasParent {
			break
		}
		cur = rec.firstParent
	}

	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	page.Entries = entries
	if nextCursorCommit != (model.ChangesetID{}) {
		page.NextCursor = idx.encodeCursor(
			scope.Repository,
			scope.Principal,
			req.Start,
			req.Path,
			req.ExpectedPolicyVersion,
			startRec.treeID,
			nextCursorCommit,
		)
	}
	return page, nil
}
