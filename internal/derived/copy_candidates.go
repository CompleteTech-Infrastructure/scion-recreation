package derived

import (
	"bytes"
	"context"
	"sort"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

// ExactCopyBudget admits a private snapshot's rows and combined raw path bytes.
// Positive limits are required, capped at 4096 rows and 64 MiB. It does not
// measure process memory; map/slice overhead and temporary path copies remain.
type ExactCopyBudget struct{ Entries, PathBytes uint64 }

// ExactCopyIndex is an immutable, single-snapshot exact-content lookup. It is
// PRIVATE algorithmic state, not an authorized index or durable derived result.
// A source ID is caller-supplied attribution, not proof of publication or that
// the supplied rows are its complete tree. Callers must establish those facts.
// Similarity, rename inference, history ranking and pagination are not provided.
type ExactCopyIndex struct {
	source  model.ChangesetID
	paths   map[model.BlobID][]model.Path
	targets map[model.Path]model.BlobID
}

// NewExactCopyIndex requires strictly raw-byte-sorted canonical SET rows from
// one complete, caller-validated snapshot. It does not validate tree topology or
// fetch blobs. Modes do not change exact blob identity; symlinks are not followed.
// No original mutable input slice is retained. Errors return no partial index.
// Inputs must not mutate during construction. Current authorization must be
// enforced separately for every query/output; known blob IDs grant no access.
func NewExactCopyIndex(ctx context.Context, source model.ChangesetID, rows []model.Operation, budget ExactCopyBudget) (*ExactCopyIndex, error) {
	if ctx == nil {
		return nil, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if source.Validate() != nil || budget.Entries == 0 || budget.Entries > 4096 || budget.PathBytes == 0 || budget.PathBytes > 64<<20 {
		return nil, metadata.ErrInvalidArgument
	}
	if uint64(len(rows)) > budget.Entries {
		return nil, metadata.ErrResourceExhausted
	}
	var pathBytes uint64
	for i, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		id, present := row.Target()
		if row.Path().Validate() != nil || !present || id.Validate() != nil || (i > 0 && rows[i-1].Path().Compare(row.Path()) >= 0) {
			return nil, metadata.ErrInvalidArgument
		}
		n := uint64(len(row.Path().Bytes()))
		if n > budget.PathBytes-pathBytes {
			return nil, metadata.ErrResourceExhausted
		}
		pathBytes += n
	}
	index := &ExactCopyIndex{source: source, paths: make(map[model.BlobID][]model.Path), targets: make(map[model.Path]model.BlobID)}
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		id, _ := row.Target()
		index.paths[id] = append(index.paths[id], row.Path())
		index.targets[row.Path()] = id
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return index, nil
}

// ExactCopyMatches owns its Paths slice; each Path is an immutable canonical
// value. Paths are deterministically raw-byte sorted within one source snapshot.
// These are exact identity matches, not proven copies/renames or ranked similarity.
type ExactCopyMatches struct {
	Source model.ChangesetID
	Paths  []model.Path
}

// Lookup returns all exact matches or an error, never a truncated candidate set.
// maxResults must be 1..4096. The source path itself is included if present;
// callers apply query-specific exclusions and mode policy after lookup. Empty
// Paths means no supplied row matched, not a public nonexistence assertion.
//
// Every result, count, error distinction and timing signal is PRIVATE. Callers
// must authorize source and candidate paths before disclosure, including equal
// content at denied paths. No policy/filter callback or cross-boundary fallback
// exists here. Concurrent lookups are safe after successful construction.
func (index *ExactCopyIndex) Lookup(ctx context.Context, blob model.BlobID, maxResults uint64) (ExactCopyMatches, error) {
	var zero ExactCopyMatches
	if ctx == nil {
		return zero, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if index == nil || index.paths == nil || index.source.Validate() != nil || blob.Validate() != nil || maxResults == 0 || maxResults > 4096 {
		return zero, metadata.ErrInvalidArgument
	}
	paths := index.paths[blob]
	if uint64(len(paths)) > maxResults {
		return zero, metadata.ErrResourceExhausted
	}
	out := ExactCopyMatches{Source: index.source}
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		out.Paths = append(out.Paths, path)
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	return out, nil
}

// NewTreeExactCopyIndex builds a private exact index from a complete verified
// page enumeration. identity is the expected TREE-v1 repository/source key;
// tree must match it exactly and identify the supplied graph root. The caller
// must obtain tree from an authoritative complete mapping and supply retained
// frames. Matching caller-supplied fields is NOT provenance or durability proof.
//
// This checks page framing/context/topology and completeness under explicit
// enumeration budgets, but not source changeset bytes or file blobs. It neither
// authenticates nor authorizes anything. All rows, usage and subsequent index
// results remain private. Unreachable frames are ignored, input maps/frames must
// not mutate, and errors return nil index. Enumeration PathBytes charges assembly
// plus owned paths; index admission then checks the retained raw path bytes under
// that same numeric cap, not a cumulative allocator/RSS budget. No resume exists.
func NewTreeExactCopyIndex(ctx context.Context, identity metadata.DerivedIdentity, tree metadata.DerivedResult, frames map[TreePageID][]byte, budget TreeEntriesBudget) (*ExactCopyIndex, TreeGraphUsage, error) {
	var usage TreeGraphUsage
	if ctx == nil {
		return nil, usage, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, usage, err
	}
	if identity.Validate() != nil || identity.Kind != "TREE" || identity.Version != 1 || tree.Identity != identity || tree.Value.Validate() != nil {
		return nil, usage, metadata.ErrInvalidArgument
	}
	root, err := ParseTreePageID(tree.Value.Bytes())
	if err != nil {
		return nil, usage, err
	}
	rows, usage, err := ReadTreeEntries(ctx, root, frames, budget)
	if err != nil {
		return nil, usage, err
	}
	index, err := NewExactCopyIndex(ctx, identity.Changeset, rows, ExactCopyBudget{Entries: budget.Entries, PathBytes: budget.PathBytes})
	return index, usage, err
}

// NewStoredTreeExactCopyIndex builds a private exact index from a verified
// persistent stored TREE-v1 graph in reader under the same provenance and
// authorization caveats as NewTreeExactCopyIndex.
func NewStoredTreeExactCopyIndex(ctx context.Context, identity metadata.DerivedIdentity, tree metadata.DerivedResult, reader TreeCandidateReader, budget TreeEntriesBudget) (*ExactCopyIndex, TreeGraphUsage, error) {
	var usage TreeGraphUsage
	if ctx == nil {
		return nil, usage, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, usage, err
	}
	if identity.Validate() != nil || identity.Kind != "TREE" || identity.Version != 1 || tree.Identity != identity || tree.Value.Validate() != nil {
		return nil, usage, metadata.ErrInvalidArgument
	}
	root, err := ParseTreePageID(tree.Value.Bytes())
	if err != nil {
		return nil, usage, err
	}
	rows, usage, err := ReadStoredTreeEntries(ctx, root, reader, budget)
	if err != nil {
		return nil, usage, err
	}
	index, err := NewExactCopyIndex(ctx, identity.Changeset, rows, ExactCopyBudget{Entries: budget.Entries, PathBytes: budget.PathBytes})
	return index, usage, err
}

// CopiesOfPath selects the source blob identity from this same private snapshot
// and returns every other indexed path with that exact identity in raw-byte
// order. The source itself is excluded BEFORE result-budget admission; no list
// is truncated. Modes may differ. These are identity matches, not proof of
// copying/renaming, similarity ranking or historical relationships.
//
// maxResults must be 1..4096. A missing source row returns ErrNotFound rather
// than an empty match set; this distinction and all candidate paths/counts/timing
// are PRIVATE and require current source/candidate authorization before use.
// A successful empty set only means this index has no alternative path. Source
// provenance/completeness and authorization remain external prerequisites.
// Constructor retains a bounded second map of <=4096 immutable path/ID pairs;
// these maps share immutable values and permit concurrent read-only lookups.
func (index *ExactCopyIndex) CopiesOfPath(ctx context.Context, sourcePath model.Path, maxResults uint64) (ExactCopyMatches, error) {
	var zero ExactCopyMatches
	if ctx == nil {
		return zero, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if index == nil || index.paths == nil || index.targets == nil || index.source.Validate() != nil || sourcePath.Validate() != nil || maxResults == 0 || maxResults > 4096 {
		return zero, metadata.ErrInvalidArgument
	}
	blob, present := index.targets[sourcePath]
	if !present {
		return zero, metadata.ErrNotFound
	}
	paths := index.paths[blob]
	// Constructor guarantees one occurrence of sourcePath in this bucket.
	if uint64(len(paths)-1) > maxResults {
		return zero, metadata.ErrResourceExhausted
	}
	out := ExactCopyMatches{Source: index.source}
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		if path == sourcePath {
			continue
		}
		out.Paths = append(out.Paths, path)
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	return out, nil
}

// CanonicalCopyUsage exposes private phase accounting, not successful validation
// or an authorization signal. Replay and enumeration have independent budgets;
// total work is their sum, including each admitted replay step's phase limits.
type CanonicalCopyUsage struct {
	Replay      TreeReplayUsage
	Enumeration TreeGraphUsage
}

// NewCanonicalExactCopyIndex derives the selected source's tree from a complete
// supplied canonical DAG, then builds an immutable exact-content index. Every
// supplied source (including sources after target and other roots) must pass
// replay, canonical blob verification and same-repository ancestry closure.
// The target may occur anywhere in the topological input. Parent zero alone
// supplies each tree's base; nonzero parents are verified but never unioned.
// No caller-supplied mapping or page graph can substitute for that computation.
//
// This establishes local input-to-tree binding, NOT authoritative publication,
// retention, authorization, similarity or proof of copying. All usage, errors,
// counts and index results remain PRIVATE. Missing target returns ErrNotFound
// only after full replay succeeds. Inputs must remain stable. Errors return no
// index; replay's bounded intermediate pages are not retained by the result.
// Budgets are logical admission rather than an allocator/RSS guarantee.
func NewCanonicalExactCopyIndex(ctx context.Context, repository [16]byte, target model.ChangesetID, sources []TreeSourceFrame, blobs map[model.BlobID][]byte, replayBudget TreeReplayBudget, entriesBudget TreeEntriesBudget) (*ExactCopyIndex, CanonicalCopyUsage, error) {
	var usage CanonicalCopyUsage
	if ctx == nil || target.Validate() != nil {
		return nil, usage, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, usage, err
	}
	writes, pages, used, err := ReplayCanonicalTreeDAG(ctx, repository, sources, blobs, replayBudget)
	usage.Replay = used
	if err != nil {
		return nil, usage, err
	}
	for _, write := range writes {
		if err := ctx.Err(); err != nil {
			return nil, usage, err
		}
		if write.Result.Identity.Changeset != target {
			continue
		}
		identity := metadata.DerivedIdentity{Repository: repository, Changeset: target, Kind: "TREE", Version: 1}
		index, enumerated, err := NewTreeExactCopyIndex(ctx, identity, write.Result, pages, entriesBudget)
		usage.Enumeration = enumerated
		return index, usage, err
	}
	if err := ctx.Err(); err != nil {
		return nil, usage, err
	}
	return nil, usage, metadata.ErrNotFound
}

const (
	// CopyExactScore represents an exact BlobID match (100.00%).
	CopyExactScore uint32 = 10000
	// MaxCopySimilarityScore caps non-exact similarity scores strictly below CopyExactScore.
	MaxCopySimilarityScore uint32 = 9999

	MaxCopyCandidateEntries   uint64 = 4096
	MaxCopyCandidatePathBytes uint64 = 64 << 20
	MaxCopyCandidateBlobBytes uint64 = 128 << 20
	MaxCopyCandidateBlobSize  uint64 = 16 << 20
	MaxCopyShinglesPerBlob    int    = 256
	MaxCopyBucketFanout       int    = 4096
)

// CopyMatchKind classifies whether a copy candidate matched by exact blob
// identity or by bounded content similarity.
type CopyMatchKind uint8

const (
	CopyMatchExact CopyMatchKind = iota + 1
	CopyMatchSimilar
)

// CopyPathAuthorizer enforces current principal/session path visibility rules
// before exposing any queried target or candidate match. Returning (false, nil)
// silently excludes denied paths without revealing existence or identical content.
// Returning a non-nil error fails closed.
type CopyPathAuthorizer interface {
	AuthorizeCopyPath(ctx context.Context, scope metadata.Scope, path model.Path) (bool, error)
}

// CopyPathAuthorizerFunc adapts a function to CopyPathAuthorizer.
type CopyPathAuthorizerFunc func(ctx context.Context, scope metadata.Scope, path model.Path) (bool, error)

// AuthorizeCopyPath invokes f(ctx, scope, path).
func (f CopyPathAuthorizerFunc) AuthorizeCopyPath(ctx context.Context, scope metadata.Scope, path model.Path) (bool, error) {
	return f(ctx, scope, path)
}

// CopyBlobReader supplies verified canonical blob payload bytes for bounded
// similarity indexing and target content sketching.
type CopyBlobReader interface {
	ReadBlob(ctx context.Context, id model.BlobID) ([]byte, error)
}

// CopyBlobReaderFunc adapts a function to CopyBlobReader.
type CopyBlobReaderFunc func(ctx context.Context, id model.BlobID) ([]byte, error)

// ReadBlob invokes f(ctx, id).
func (f CopyBlobReaderFunc) ReadBlob(ctx context.Context, id model.BlobID) ([]byte, error) {
	return f(ctx, id)
}

// CopyCandidateBudget bounds exact and similarity candidate index construction
// and inverted-bucket fan-out.
type CopyCandidateBudget struct {
	Entries         uint64
	PathBytes       uint64
	Blobs           uint64
	BlobBytes       uint64
	MaxBlobSize     uint64
	ShinglesPerBlob int
	MaxBucketFanout int
}

// CopyCandidateBuildUsage reports bounded resource consumption during index build.
type CopyCandidateBuildUsage struct {
	Tree          TreeGraphUsage
	Entries       uint64
	PathBytes     uint64
	BlobsRead     uint64
	BlobBytes     uint64
	BucketsCapped uint64
}

// CopyCandidate is one authorized copy/move match ranked by Score, basename
// affinity, shared directory depth, and canonical raw path order.
type CopyCandidate struct {
	Path  model.Path
	Blob  model.BlobID
	Kind  CopyMatchKind
	Score uint32
}

// CopyCandidateQuery requests bounded, authorized copy/move candidates for TargetPath.
type CopyCandidateQuery struct {
	TargetPath     model.Path
	TargetBlob     model.BlobID
	TargetContent  []byte
	BlobReader     CopyBlobReader
	IncludeExact   bool
	IncludeSimilar bool
	MinScore       uint32
	MaxCandidates  int
	MaxFanout      int
}

// CopyCandidateResult returns authorized ranked candidates without exposing denied
// paths or hidden-match counts.
type CopyCandidateResult struct {
	Source       model.ChangesetID
	TargetPath   model.Path
	Candidates   []CopyCandidate
	Truncated    bool
	FanoutCapped bool
}

// CopyCandidateIndex indexes bounded exact and content-similarity candidates
// for one snapshot while enforcing per-query authorization and fan-out budgets.
type CopyCandidateIndex struct {
	source     model.ChangesetID
	budget     CopyCandidateBudget
	exactPaths map[model.BlobID][]model.Path
	targets    map[model.Path]model.BlobID
	sketches   map[model.BlobID][]uint64
	buckets    map[uint64][]model.BlobID
}

func validateCopyCandidateBudget(b CopyCandidateBudget, hasBlobs bool) bool {
	if b.Entries == 0 || b.Entries > MaxCopyCandidateEntries ||
		b.PathBytes == 0 || b.PathBytes > MaxCopyCandidatePathBytes ||
		b.MaxBlobSize > MaxCopyCandidateBlobSize ||
		b.MaxBucketFanout < 0 || b.MaxBucketFanout > MaxCopyBucketFanout ||
		b.ShinglesPerBlob < 0 || b.ShinglesPerBlob > MaxCopyShinglesPerBlob {
		return false
	}
	if hasBlobs {
		return b.Blobs >= 1 && b.Blobs <= MaxCopyCandidateEntries &&
			b.BlobBytes >= 1 && b.BlobBytes <= MaxCopyCandidateBlobBytes &&
			b.MaxBlobSize >= 1 &&
			b.ShinglesPerBlob >= 1 &&
			b.MaxBucketFanout >= 1
	}
	return b.Blobs == 0 && b.BlobBytes == 0 && b.ShinglesPerBlob == 0
}

// NewCopyCandidateIndex builds an immutable bounded exact+similarity index from
// strictly raw-byte-sorted canonical SET rows and optional verified blobs.
func NewCopyCandidateIndex(ctx context.Context, source model.ChangesetID, rows []model.Operation, blobs CopyBlobReader, budget CopyCandidateBudget) (*CopyCandidateIndex, CopyCandidateBuildUsage, error) {
	var usage CopyCandidateBuildUsage
	if ctx == nil {
		return nil, usage, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, usage, err
	}
	hasBlobs := !isNilInterfaceValue(blobs)
	if source.Validate() != nil || !validateCopyCandidateBudget(budget, hasBlobs) {
		return nil, usage, metadata.ErrInvalidArgument
	}
	if uint64(len(rows)) > budget.Entries {
		return nil, usage, metadata.ErrResourceExhausted
	}

	var pathBytes uint64
	for i, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, usage, err
		}
		id, present := row.Target()
		if row.Path().Validate() != nil || !present || id.Validate() != nil || (i > 0 && rows[i-1].Path().Compare(row.Path()) >= 0) {
			return nil, usage, metadata.ErrInvalidArgument
		}
		n := uint64(len(row.Path().Bytes()))
		if n > budget.PathBytes-pathBytes {
			return nil, usage, metadata.ErrResourceExhausted
		}
		pathBytes += n
	}

	exactPaths := make(map[model.BlobID][]model.Path)
	targets := make(map[model.Path]model.BlobID, len(rows))
	var uniqueBlobs []model.BlobID
	seenBlob := make(map[model.BlobID]bool)

	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, usage, err
		}
		id, _ := row.Target()
		p := row.Path()
		exactPaths[id] = append(exactPaths[id], p)
		targets[p] = id
		if !seenBlob[id] {
			seenBlob[id] = true
			uniqueBlobs = append(uniqueBlobs, id)
		}
	}
	usage.Entries = uint64(len(rows))
	usage.PathBytes = pathBytes

	var sketches map[model.BlobID][]uint64
	var buckets map[uint64][]model.BlobID
	if hasBlobs {
		if uint64(len(uniqueBlobs)) > budget.Blobs {
			return nil, usage, metadata.ErrResourceExhausted
		}
		sketches = make(map[model.BlobID][]uint64, len(uniqueBlobs))
		buckets = make(map[uint64][]model.BlobID)
		capped := make(map[uint64]bool)

		for _, id := range uniqueBlobs {
			if err := ctx.Err(); err != nil {
				return nil, usage, err
			}
			data, err := blobs.ReadBlob(ctx, id)
			if err != nil {
				return nil, usage, err
			}
			n := uint64(len(data))
			if n > budget.MaxBlobSize || n > budget.BlobBytes-usage.BlobBytes {
				return nil, usage, metadata.ErrResourceExhausted
			}
			usage.BlobsRead++
			usage.BlobBytes += n

			sketch := buildCopyContentSketch(data, budget.ShinglesPerBlob)
			sketches[id] = sketch
			for _, h := range sketch {
				if capped[h] {
					continue
				}
				if len(buckets[h]) >= budget.MaxBucketFanout {
					capped[h] = true
					usage.BucketsCapped++
					continue
				}
				buckets[h] = append(buckets[h], id)
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, usage, err
	}
	return &CopyCandidateIndex{
		source:     source,
		budget:     budget,
		exactPaths: exactPaths,
		targets:    targets,
		sketches:   sketches,
		buckets:    buckets,
	}, usage, nil
}

// NewTreeCopyCandidateIndex enumerates a verified TREE-v1 page graph from frames
// and builds an immutable CopyCandidateIndex.
func NewTreeCopyCandidateIndex(ctx context.Context, identity metadata.DerivedIdentity, tree metadata.DerivedResult, frames map[TreePageID][]byte, blobs CopyBlobReader, entriesBudget TreeEntriesBudget, budget CopyCandidateBudget) (*CopyCandidateIndex, CopyCandidateBuildUsage, error) {
	var usage CopyCandidateBuildUsage
	if ctx == nil {
		return nil, usage, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, usage, err
	}
	if identity.Validate() != nil || identity.Kind != "TREE" || identity.Version != 1 || tree.Identity != identity || tree.Value.Validate() != nil {
		return nil, usage, metadata.ErrInvalidArgument
	}
	root, err := ParseTreePageID(tree.Value.Bytes())
	if err != nil {
		return nil, usage, err
	}
	rows, treeUsage, err := ReadTreeEntries(ctx, root, frames, entriesBudget)
	usage.Tree = treeUsage
	if err != nil {
		return nil, usage, err
	}
	idx, buildUsage, err := NewCopyCandidateIndex(ctx, identity.Changeset, rows, blobs, budget)
	buildUsage.Tree = treeUsage
	return idx, buildUsage, err
}

// NewStoredTreeCopyCandidateIndex enumerates a verified persistent TREE-v1 graph
// in reader (#69) and builds an immutable CopyCandidateIndex.
func NewStoredTreeCopyCandidateIndex(ctx context.Context, identity metadata.DerivedIdentity, tree metadata.DerivedResult, reader TreeCandidateReader, blobs CopyBlobReader, entriesBudget TreeEntriesBudget, budget CopyCandidateBudget) (*CopyCandidateIndex, CopyCandidateBuildUsage, error) {
	var usage CopyCandidateBuildUsage
	if ctx == nil {
		return nil, usage, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, usage, err
	}
	if identity.Validate() != nil || identity.Kind != "TREE" || identity.Version != 1 || tree.Identity != identity || tree.Value.Validate() != nil {
		return nil, usage, metadata.ErrInvalidArgument
	}
	root, err := ParseTreePageID(tree.Value.Bytes())
	if err != nil {
		return nil, usage, err
	}
	rows, treeUsage, err := ReadStoredTreeEntries(ctx, root, reader, entriesBudget)
	usage.Tree = treeUsage
	if err != nil {
		return nil, usage, err
	}
	idx, buildUsage, err := NewCopyCandidateIndex(ctx, identity.Changeset, rows, blobs, budget)
	buildUsage.Tree = treeUsage
	return idx, buildUsage, err
}

// QueryCandidates returns deterministically ranked exact and similarity copy
// candidates for q.TargetPath, authorizing both TargetPath and every inspected
// candidate before exposing results and capping candidate fan-out via q.MaxFanout
// and q.MaxCandidates.
func (index *CopyCandidateIndex) QueryCandidates(ctx context.Context, scope metadata.Scope, auth CopyPathAuthorizer, q CopyCandidateQuery) (CopyCandidateResult, error) {
	var zero CopyCandidateResult
	if ctx == nil || scope.Principal == "" || scope.Session == "" || isNilInterfaceValue(auth) {
		return zero, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if index == nil || index.exactPaths == nil || index.targets == nil || index.source.Validate() != nil {
		return zero, metadata.ErrInvalidArgument
	}
	if q.TargetPath.Validate() != nil ||
		(!q.IncludeExact && !q.IncludeSimilar) ||
		q.MinScore == 0 || q.MinScore > CopyExactScore ||
		q.MaxCandidates <= 0 || q.MaxCandidates > int(MaxCopyCandidateEntries) ||
		q.MaxFanout <= 0 || q.MaxFanout > MaxCopyBucketFanout {
		return zero, metadata.ErrInvalidArgument
	}
	if q.TargetBlob != (model.BlobID{}) && q.TargetBlob.Validate() != nil {
		return zero, metadata.ErrInvalidArgument
	}
	maxTargetBlobSize := index.budget.MaxBlobSize
	if maxTargetBlobSize == 0 {
		maxTargetBlobSize = MaxCopyCandidateBlobSize
	}
	if uint64(len(q.TargetContent)) > maxTargetBlobSize {
		return zero, metadata.ErrResourceExhausted
	}

	// Authorize TargetPath BEFORE probing whether TargetPath exists in index.
	targetAllowed, err := auth.AuthorizeCopyPath(ctx, scope, q.TargetPath)
	if err != nil {
		return zero, err
	}
	if !targetAllowed {
		return zero, metadata.ErrPermissionDenied
	}

	targetBlob := q.TargetBlob
	blobFromTargetPath := false
	if targetBlob == (model.BlobID{}) {
		b, ok := index.targets[q.TargetPath]
		if !ok {
			return zero, metadata.ErrNotFound
		}
		targetBlob = b
		blobFromTargetPath = true
	} else if b, ok := index.targets[q.TargetPath]; ok && b == targetBlob {
		blobFromTargetPath = true
	}

	var targetSketch []uint64
	hasTargetSketch := false
	if q.IncludeSimilar && q.MinScore < CopyExactScore && len(index.sketches) > 0 {
		switch {
		case q.TargetContent != nil:
			hashed, err := model.HashBlob(ctx, uint64(len(q.TargetContent)), bytes.NewReader(q.TargetContent))
			if err != nil {
				return zero, err
			}
			if hashed != targetBlob {
				return zero, metadata.ErrInvalidArgument
			}
			if index.budget.ShinglesPerBlob > 0 {
				targetSketch = buildCopyContentSketch(q.TargetContent, index.budget.ShinglesPerBlob)
				hasTargetSketch = true
			}
		case blobFromTargetPath:
			// TargetPath was authorized above and legitimately holds targetBlob.
			if s, ok := index.sketches[targetBlob]; ok {
				targetSketch = s
				hasTargetSketch = true
			}
		case !isNilInterfaceValue(q.BlobReader) && index.budget.ShinglesPerBlob > 0:
			data, err := q.BlobReader.ReadBlob(ctx, targetBlob)
			if err != nil {
				return zero, err
			}
			if uint64(len(data)) > maxTargetBlobSize {
				return zero, metadata.ErrResourceExhausted
			}
			hashed, err := model.HashBlob(ctx, uint64(len(data)), bytes.NewReader(data))
			if err != nil {
				return zero, err
			}
			if hashed != targetBlob {
				return zero, metadata.ErrCorruptData
			}
			targetSketch = buildCopyContentSketch(data, index.budget.ShinglesPerBlob)
			hasTargetSketch = true
		}
	}

	var authorized []CopyCandidate
	inspected := 0
	fanoutHit := false

	if q.IncludeExact {
		for _, candPath := range index.exactPaths[targetBlob] {
			if err := ctx.Err(); err != nil {
				return zero, err
			}
			if candPath == q.TargetPath {
				continue
			}
			if inspected >= q.MaxFanout {
				fanoutHit = true
				break
			}
			inspected++
			allowed, err := auth.AuthorizeCopyPath(ctx, scope, candPath)
			if err != nil {
				return zero, err
			}
			if !allowed {
				continue
			}
			authorized = append(authorized, CopyCandidate{
				Path:  candPath,
				Blob:  targetBlob,
				Kind:  CopyMatchExact,
				Score: CopyExactScore,
			})
		}
	}

	if q.IncludeSimilar && q.MinScore < CopyExactScore && hasTargetSketch && len(targetSketch) > 0 && !fanoutHit {
		seenCandBlob := make(map[model.BlobID]bool)
		type scoredSimBlob struct {
			blob  model.BlobID
			score uint32
		}
		var scored []scoredSimBlob
		for _, h := range targetSketch {
			if err := ctx.Err(); err != nil {
				return zero, err
			}
			for _, candBlob := range index.buckets[h] {
				if candBlob == targetBlob || seenCandBlob[candBlob] {
					continue
				}
				seenCandBlob[candBlob] = true
				score := copySketchSimilarity(targetSketch, index.sketches[candBlob])
				if score >= q.MinScore {
					scored = append(scored, scoredSimBlob{blob: candBlob, score: score})
				}
			}
		}
		sort.Slice(scored, func(i, j int) bool {
			if scored[i].score != scored[j].score {
				return scored[i].score > scored[j].score
			}
			return compareBlobID(scored[i].blob, scored[j].blob) < 0
		})

		for _, sb := range scored {
			for _, candPath := range index.exactPaths[sb.blob] {
				if err := ctx.Err(); err != nil {
					return zero, err
				}
				if candPath == q.TargetPath {
					continue
				}
				if inspected >= q.MaxFanout {
					fanoutHit = true
					break
				}
				inspected++
				allowed, err := auth.AuthorizeCopyPath(ctx, scope, candPath)
				if err != nil {
					return zero, err
				}
				if !allowed {
					continue
				}
				authorized = append(authorized, CopyCandidate{
					Path:  candPath,
					Blob:  sb.blob,
					Kind:  CopyMatchSimilar,
					Score: sb.score,
				})
			}
			if fanoutHit {
				break
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return zero, err
	}

	targetBase := copyPathBase(q.TargetPath)
	sort.Slice(authorized, func(i, j int) bool {
		a, b := authorized[i], authorized[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		aBaseMatch := bytes.Equal(copyPathBase(a.Path), targetBase)
		bBaseMatch := bytes.Equal(copyPathBase(b.Path), targetBase)
		if aBaseMatch != bBaseMatch {
			return aBaseMatch
		}
		aPref := copySharedDirComponents(a.Path, q.TargetPath)
		bPref := copySharedDirComponents(b.Path, q.TargetPath)
		if aPref != bPref {
			return aPref > bPref
		}
		return a.Path.Compare(b.Path) < 0
	})

	// Do not leak existence of denied-only copies when zero authorized candidates exist.
	fanoutCapped := fanoutHit && len(authorized) > 0
	truncated := fanoutCapped
	if len(authorized) > q.MaxCandidates {
		authorized = authorized[:q.MaxCandidates]
		truncated = true
	}
	return CopyCandidateResult{
		Source:       index.source,
		TargetPath:   q.TargetPath,
		Candidates:   authorized,
		Truncated:    truncated,
		FanoutCapped: fanoutCapped,
	}, nil
}

func buildCopyContentSketch(data []byte, maxShingles int) []uint64 {
	if len(data) == 0 || maxShingles <= 0 {
		return nil
	}
	if len(data) < 4 {
		return []uint64{copyHashWindow(data)}
	}
	// Deterministic bounded bottom-K KMV sketch over 4-byte sliding windows.
	seen := make(map[uint64]struct{}, min(len(data), maxShingles*2))
	top := make([]uint64, 0, maxShingles)
	for i := 0; i+4 <= len(data); i++ {
		h := copyHashWindow(data[i : i+4])
		if len(top) == maxShingles && h >= top[len(top)-1] {
			continue
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		pos := sort.Search(len(top), func(k int) bool { return top[k] >= h })
		if len(top) < maxShingles {
			top = append(top, 0)
			copy(top[pos+1:], top[pos:])
			top[pos] = h
		} else {
			delete(seen, top[len(top)-1])
			copy(top[pos+1:], top[pos:len(top)-1])
			top[pos] = h
		}
	}
	return top
}

func copyHashWindow(b []byte) uint64 {
	var h uint64 = 14695981039346656037
	for _, c := range b {
		h ^= uint64(c)
		h *= 1099511628211
	}
	// SplitMix64 finalizer for uniform bottom-K distribution.
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	return h
}

func copySketchSimilarity(a, b []uint64) uint32 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	var inter uint64
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if a[i] == b[j] {
			inter++
			i++
			j++
		} else if a[i] < b[j] {
			i++
		} else {
			j++
		}
	}
	if inter == 0 {
		return 0
	}
	union := uint64(len(a)) + uint64(len(b)) - inter
	score := uint32((inter * uint64(CopyExactScore)) / union)
	if score == 0 {
		score = 1
	}
	if score > MaxCopySimilarityScore {
		score = MaxCopySimilarityScore
	}
	return score
}

func compareBlobID(a, b model.BlobID) int {
	da := a.TypedID().Digest()
	db := b.TypedID().Digest()
	return bytes.Compare(da[:], db[:])
}

func copyPathBase(p model.Path) []byte {
	b := p.Bytes()
	if idx := bytes.LastIndexByte(b, '/'); idx >= 0 {
		return b[idx+1:]
	}
	return b
}

func copyPathDir(b []byte) []byte {
	if idx := bytes.LastIndexByte(b, '/'); idx >= 0 {
		return b[:idx]
	}
	return nil
}

func copySharedDirComponents(a, b model.Path) int {
	da := copyPathDir(a.Bytes())
	db := copyPathDir(b.Bytes())
	if len(da) == 0 || len(db) == 0 {
		return 0
	}
	limit := min(len(da), len(db))
	shared := 0
	for i := 0; i < limit; i++ {
		if da[i] != db[i] {
			return shared
		}
		if da[i] == '/' {
			shared++
		}
	}
	if len(da) == len(db) || (len(da) > limit && da[limit] == '/') || (len(db) > limit && db[limit] == '/') {
		shared++
	}
	return shared
}
