package search

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/observability"
	"canopy.local/canopy/internal/storage/metadata"
)

// PathSnapshot is a PRIVATE immutable exact-revision file-path snapshot. It is
// not an authorized search result, persistent index or freshness watermark.
// Rebuilding another revision creates another value; it cannot mutate this one.
// Repository membership is checked by canonical replay, not publication or ACLs.
type PathSnapshot struct {
	repository [16]byte
	source     model.ChangesetID
	rows       []model.Operation
	lengths    []uint64
}
type PathSnapshotBudget struct {
	Replay   derived.TreeReplayBudget
	Snapshot derived.TreeEntriesBudget
}
type PathSnapshotUsage struct {
	Replay   derived.TreeReplayUsage
	Snapshot derived.TreeGraphUsage
}

// BuildCanonicalPathSnapshot verifies every source/parent/blob in the supplied
// topological DAG, then enumerates the selected computed tree. Deletes and
// first-parent merge semantics therefore come from canonical tree computation,
// not event arrival order. Full replay/enumeration have separate bounded quanta.
// Inputs must be stable during the call. Any failure returns no snapshot.
// Durable outbox consumption, incremental updates, revision watermarks, indexing
// services and permission-aware delivery remain separate requirements.
func BuildCanonicalPathSnapshot(ctx context.Context, repository [16]byte, source model.ChangesetID, sources []derived.TreeSourceFrame, blobs map[model.BlobID][]byte, budget PathSnapshotBudget) (*PathSnapshot, PathSnapshotUsage, error) {
	var used PathSnapshotUsage
	bad := func(err error) (*PathSnapshot, PathSnapshotUsage, error) { return nil, used, err }
	if ctx == nil || source.Validate() != nil || len(sources) == 0 {
		return bad(metadata.ErrInvalidArgument)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	if len(sources) > 64 {
		return bad(metadata.ErrResourceExhausted)
	}
	found := false
	for _, input := range sources {
		if input.ID == source {
			found = true
			break
		}
	}
	if !found {
		return bad(metadata.ErrInvalidArgument)
	}
	writes, pages, replay, err := derived.ReplayCanonicalTreeDAG(ctx, repository, sources, blobs, budget.Replay)
	used.Replay = replay
	if err != nil {
		return bad(err)
	}
	var root derived.TreePageID
	for _, write := range writes {
		if write.Result.Identity.Changeset != source {
			continue
		}
		root, err = derived.ParseTreePageID(write.Result.Value.Bytes())
		if err != nil {
			return bad(err)
		}
		break
	}
	rows, usage, err := derived.ReadTreeEntries(ctx, root, pages, budget.Snapshot)
	used.Snapshot = usage
	if err != nil {
		return bad(err)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	// Cache lengths without adding a public model accessor. This extra pass
	// copies each admitted path once; enumeration already bounds their sum.
	lengths := make([]uint64, len(rows))
	for i, row := range rows {
		if err := ctx.Err(); err != nil {
			return bad(err)
		}
		lengths[i] = uint64(len(row.Path().Bytes()))
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	return &PathSnapshot{repository: repository, source: source, rows: rows, lengths: lengths}, used, nil
}

// PathPrefixBudget bounds a full private scan, not a public search protocol.
// Bytes reserves path length plus prefix length per row before copying/comparing;
// it is a conservative work bound, not measured allocation or RSS. Matches is
// an all-or-nothing output bound, never silent truncation or pagination.
type PathPrefixBudget struct{ Paths, Bytes, Matches uint64 }
type PathPrefixUsage struct{ Paths, Bytes uint64 }

// Prefix matches a literal raw-byte prefix (not a directory/glob/regex query).
// Empty prefix selects all files; case and non-UTF8 bytes remain literal. Rows
// retain canonical ordering and explicit regular/executable/symlink modes.
// The expected repository/source must match this snapshot exactly. This guards
// against accidental stale-revision use, not authorization or current freshness.
// Output, timing, counts and errors must stay private until separately authorized.
func (s *PathSnapshot) Prefix(ctx context.Context, repository [16]byte, source model.ChangesetID, prefix []byte, budget PathPrefixBudget) ([]model.Operation, PathPrefixUsage, error) {
	var used PathPrefixUsage
	bad := func(err error) ([]model.Operation, PathPrefixUsage, error) { return nil, used, err }
	if ctx == nil || s == nil || s.source.Validate() != nil || repository != s.repository || source != s.source || len(prefix) > 65535 ||
		budget.Paths == 0 || budget.Paths > 4096 || budget.Bytes == 0 || budget.Bytes > 64<<20 || budget.Matches == 0 || budget.Matches > 4096 {
		return bad(metadata.ErrInvalidArgument)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	var out []model.Operation
	for i, row := range s.rows {
		if err := ctx.Err(); err != nil {
			return bad(err)
		}
		// Reserve before Path.Bytes makes its owned copy.
		cost := s.lengths[i] + uint64(len(prefix))
		if used.Paths == budget.Paths || cost > budget.Bytes-used.Bytes {
			return bad(metadata.ErrResourceExhausted)
		}
		used.Paths++
		used.Bytes += cost
		if !bytes.HasPrefix(row.Path().Bytes(), prefix) {
			continue
		}
		if uint64(len(out)) == budget.Matches {
			return bad(metadata.ErrResourceExhausted)
		}
		out = append(out, row)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	return out, used, nil
}

// PathIndexOperation identifies a protected incremental path-index action.
type PathIndexOperation string

const (
	PathIndexOpIngest    PathIndexOperation = "search_path_ingest"
	PathIndexOpQuery     PathIndexOperation = "search_path_query"
	PathIndexOpWatermark PathIndexOperation = "search_path_watermark"
)

// PathIndexAuthorizer is trusted constructor-only composition that validates
// principal, session, repository, current policy, and index operation.
type PathIndexAuthorizer interface {
	AuthorizeSearchIndex(ctx context.Context, scope metadata.Scope, op PathIndexOperation) error
}

// PathReadAuthorizer enforces per-path read/list authorization (R34) so hidden
// paths are omitted without leaking existence, counts, or pagination signals.
type PathReadAuthorizer interface {
	AuthorizeSearchPath(ctx context.Context, scope metadata.Scope, p model.Path) (bool, error)
}

// PathIndexLimits configures finite memory and work bounds for IncrementalPathIndex.
type PathIndexLimits struct {
	MaxLivePaths              int
	MaxTombstones             int
	MaxPendingEvents          int
	MaxEventReceipts          int
	MaxOperationsPerChangeset uint64
	MaxQueryMatches           int
}

// DefaultPathIndexLimits returns bounded finite limits for incremental path indexing.
func DefaultPathIndexLimits() PathIndexLimits {
	return PathIndexLimits{
		MaxLivePaths:              65536,
		MaxTombstones:             16384,
		MaxPendingEvents:          1024,
		MaxEventReceipts:          16384,
		MaxOperationsPerChangeset: 4096,
		MaxQueryMatches:           4096,
	}
}

func (l PathIndexLimits) validate() error {
	if l.MaxLivePaths < 1 || l.MaxLivePaths > 1<<20 ||
		l.MaxTombstones < 1 || l.MaxTombstones > 1<<20 ||
		l.MaxPendingEvents < 1 || l.MaxPendingEvents > 16384 ||
		l.MaxEventReceipts < 1 || l.MaxEventReceipts > 1<<20 ||
		l.MaxOperationsPerChangeset == 0 || l.MaxOperationsPerChangeset > model.MaxOperations ||
		l.MaxQueryMatches < 1 || l.MaxQueryMatches > 4096 {
		return metadata.ErrInvalidArgument
	}
	return nil
}

// PathIndexConfig configures an incremental deterministic normalized path index.
type PathIndexConfig struct {
	Repository [16]byte
	Auth       PathIndexAuthorizer
	PathAuth   PathReadAuthorizer
	Recorder   *observability.Recorder // optional
	Limits     PathIndexLimits
	Clock      func() int64 // optional Unix nanoseconds clock
}

// NormalizeSearchPath deterministically normalizes a canonical path by
// folding valid UTF-8 runes to lowercase while preserving raw non-UTF8 bytes
// intact and validating canonical path constraints.
func NormalizeSearchPath(raw []byte) (string, error) {
	if err := model.ValidatePath(raw); err != nil {
		return "", metadata.ErrInvalidArgument
	}
	return normalizeBytesDeterministic(raw), nil
}

func normalizeBytesDeterministic(raw []byte) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRune(raw[i:])
		if r == utf8.RuneError && size == 1 {
			b.WriteByte(raw[i])
			i++
			continue
		}
		b.WriteRune(unicode.ToLower(r))
		i += size
	}
	return b.String()
}

func normalizeQueryFilter(raw string, preserveTrailingSlash bool) (string, error) {
	if len(raw) > int(model.MaxPathBytes) || strings.IndexByte(raw, 0) >= 0 {
		return "", metadata.ErrInvalidArgument
	}
	if raw == "" {
		return "", nil
	}
	hadTrailing := strings.HasSuffix(raw, "/")
	trimmed := strings.Trim(raw, "/")
	if trimmed == "" {
		return "", metadata.ErrInvalidArgument
	}
	parts := strings.Split(trimmed, "/")
	cleaned := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		if seg == "." || seg == ".." {
			return "", metadata.ErrInvalidArgument
		}
		cleaned = append(cleaned, normalizeBytesDeterministic([]byte(seg)))
	}
	if len(cleaned) == 0 {
		return "", metadata.ErrInvalidArgument
	}
	out := strings.Join(cleaned, "/")
	if preserveTrailingSlash && hadTrailing {
		out += "/"
	}
	return out, nil
}

func splitNormalizedMetadata(normPath string) (dir, base, ext string) {
	if slash := strings.LastIndexByte(normPath, '/'); slash >= 0 {
		dir = normPath[:slash]
		base = normPath[slash+1:]
	} else {
		base = normPath
	}
	if dot := strings.LastIndexByte(base, '.'); dot > 0 {
		ext = base[dot:]
	}
	return dir, base, ext
}

// IndexedPathMetadata captures one live indexed path together with its
// deterministic normalized fields, file mode, blob identity, and watermark provenance.
type IndexedPathMetadata struct {
	Path             model.Path
	NormalizedPath   string
	Directory        string
	Basename         string
	Extension        string
	Mode             model.OperationTag
	Blob             model.BlobID
	Revision         uint64
	Changeset        model.ChangesetID
	PublicationID    metadata.PublicationID
	EventID          metadata.EventID
	UpdatedUnixNanos int64
}

// PathIndexWatermark reports monotonic freshness and revision state without
// exposing unauthorized live-path or deleted-path counts.
type PathIndexWatermark struct {
	Repository              [16]byte
	AppliedRevision         uint64
	AppliedChangeset        model.ChangesetID
	AppliedPublicationID    metadata.PublicationID
	AppliedEventID          metadata.EventID
	HighestObservedRevision uint64
	KnownHeadRevision       uint64
	SourceUnixNanos         int64
	PendingOutOfOrder       int
	LagRevisions            uint64
	Fresh                   bool
	BaselineTreeRoot        *derived.TreePageID
}

// PathIndexStats reports privileged index-wide counters for watermark/ingest callers.
type PathIndexStats struct {
	Watermark          PathIndexWatermark
	LivePaths          int
	Tombstones         int
	ProcessedEvents    uint64
	DeduplicatedEvents uint64
	StaleIgnoredEvents uint64
	BufferedEvents     int
	ConflictsRejected  uint64
}

// PathIndexEvent represents one verified publication changeset delivery to be
// indexed idempotently at its causal Revision sequence.
type PathIndexEvent struct {
	ID                    metadata.EventID
	Publication           metadata.Publication
	Revision              uint64
	ParentRevision        uint64
	ExpectedPrevChangeset *model.ChangesetID
	SourceUnixNanos       int64
	Changeset             model.Changeset
}

// PathConsumeOutcome describes how one PathIndexEvent affected the index.
type PathConsumeOutcome uint8

const (
	OutcomeApplied PathConsumeOutcome = iota + 1
	OutcomeBufferedOutOfOrder
	OutcomeDeduplicated
	OutcomeStaleIgnored
)

// PathConsumeResult summarizes the effect of ConsumeEvent.
type PathConsumeResult struct {
	Outcome      PathConsumeOutcome
	DrainedCount int
	Watermark    PathIndexWatermark
}

// SeedTreeRequest bootstraps the index from an existing verified persistent
// TREE v1 snapshot (#69) at a monotonic Revision watermark.
type SeedTreeRequest struct {
	Revision        uint64
	Publication     metadata.Publication
	Root            derived.TreePageID
	Reader          derived.TreeCandidateReader
	Budget          derived.TreeEntriesBudget
	SourceUnixNanos int64
}

// OutboxEventResolver maps a durable outbox item (#39) to its full verified
// changeset and revision metadata.
type OutboxEventResolver interface {
	ResolveOutboxEvent(ctx context.Context, scope metadata.Scope, item metadata.OutboxItem) (PathIndexEvent, error)
}

// OutboxConsumeSummary combines durable outbox consumption metrics (#39) with
// incremental path-index application results. Buffered out-of-order events are
// never durably checkpointed or acked until contiguously applied.
type OutboxConsumeSummary struct {
	Outbox             metadata.ConsumeResult
	AppliedNow         int
	DrainedBuffered    int
	BufferedOutOfOrder int
	IndexDeduplicated  int
	StaleIgnored       int
	Watermark          PathIndexWatermark
}

// PathQuery describes bounded, permission-filtered normalized path search criteria.
type PathQuery struct {
	Prefix      string
	Contains    string
	Extension   string
	Mode        model.OperationTag
	Blob        *model.BlobID
	AfterPath   *model.Path
	Limit       int
	MinRevision uint64
}

// PathSearchResult holds permission-filtered entries and honest revision freshness.
type PathSearchResult struct {
	Entries       []IndexedPathMetadata
	Watermark     PathIndexWatermark
	HasMore       bool
	NextAfterPath *model.Path
}

type pathMetaEntry struct {
	rawKey    string
	normPath  string
	directory string
	basename  string
	extension string
	path      model.Path
	mode      model.OperationTag
	blob      model.BlobID
	revision  uint64
	changeset model.ChangesetID
	pubID     metadata.PublicationID
	eventID   metadata.EventID
	updatedNs int64
}

func (e *pathMetaEntry) toExported() IndexedPathMetadata {
	return IndexedPathMetadata{
		Path:             e.path,
		NormalizedPath:   e.normPath,
		Directory:        e.directory,
		Basename:         e.basename,
		Extension:        e.extension,
		Mode:             e.mode,
		Blob:             e.blob,
		Revision:         e.revision,
		Changeset:        e.changeset,
		PublicationID:    e.pubID,
		EventID:          e.eventID,
		UpdatedUnixNanos: e.updatedNs,
	}
}

type pathTombstone struct {
	revision  uint64
	changeset model.ChangesetID
	pubID     metadata.PublicationID
	eventID   metadata.EventID
}

type pathEventReceipt struct {
	eventID   metadata.EventID
	pubID     metadata.PublicationID
	changeset model.ChangesetID
	revision  uint64
}

type pendingPathEvent struct {
	event    PathIndexEvent
	snapshot model.ChangesetInput
	receipt  pathEventReceipt
}

// IncrementalPathIndex consumes published changesets idempotently into a
// deterministic normalized path & metadata search index with tombstoned deletes,
// out-of-order buffering, monotonic revision watermarks, and per-path ACL enforcement.
type IncrementalPathIndex struct {
	repo     [16]byte
	auth     PathIndexAuthorizer
	pathAuth PathReadAuthorizer
	recorder *observability.Recorder
	limits   PathIndexLimits
	clock    func() int64

	mu                      sync.RWMutex
	livePaths               map[string]*pathMetaEntry
	tombstones              map[string]pathTombstone
	sortedEntries           []*pathMetaEntry
	dirty                   bool
	pendingByRev            map[uint64]pendingPathEvent
	pendingByEvent          map[metadata.EventID]uint64
	pendingAckItems         map[uint64]metadata.OutboxItem
	receiptsByEvent         map[metadata.EventID]pathEventReceipt
	receiptsByRev           map[uint64]pathEventReceipt
	seeded                  bool
	baselineRevision        uint64
	baselineTreeRoot        *derived.TreePageID
	appliedRevision         uint64
	appliedChangeset        model.ChangesetID
	appliedPubID            metadata.PublicationID
	appliedEventID          metadata.EventID
	highestObservedRevision uint64
	knownHeadRevision       uint64
	lastSourceUnixNs        int64
	processedEvents         uint64
	deduplicatedEvents      uint64
	staleIgnoredEvents      uint64
	conflictsRejected       uint64
}

// NewIncrementalPathIndex validates configuration and creates an isolated,
// concurrency-safe incremental path index for one repository.
func NewIncrementalPathIndex(cfg PathIndexConfig) (*IncrementalPathIndex, error) {
	if isSearchNilDep(cfg.Auth) || isSearchNilDep(cfg.PathAuth) || cfg.Limits.validate() != nil {
		return nil, metadata.ErrFailedPrecondition
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() int64 { return time.Now().UnixNano() }
	}
	return &IncrementalPathIndex{
		repo:            cfg.Repository,
		auth:            cfg.Auth,
		pathAuth:        cfg.PathAuth,
		recorder:        cfg.Recorder,
		limits:          cfg.Limits,
		clock:           clk,
		livePaths:       make(map[string]*pathMetaEntry),
		tombstones:      make(map[string]pathTombstone),
		pendingByRev:    make(map[uint64]pendingPathEvent),
		pendingByEvent:  make(map[metadata.EventID]uint64),
		pendingAckItems: make(map[uint64]metadata.OutboxItem),
		receiptsByEvent: make(map[metadata.EventID]pathEventReceipt),
		receiptsByRev:   make(map[uint64]pathEventReceipt),
	}, nil
}

func isSearchNilDep(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Ptr, reflect.Interface, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return rv.IsNil()
	default:
		return false
	}
}

func (idx *IncrementalPathIndex) authorizeOp(ctx context.Context, scope metadata.Scope, op PathIndexOperation) error {
	if ctx == nil {
		return metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if idx == nil || scope.Repository != idx.repo || scope.Principal == "" || scope.Session == "" {
		return metadata.ErrPermissionDenied
	}
	if err := idx.auth.AuthorizeSearchIndex(ctx, scope, op); err != nil {
		return err
	}
	return nil
}

func (idx *IncrementalPathIndex) watermarkLocked() PathIndexWatermark {
	head := max(idx.appliedRevision, idx.highestObservedRevision, idx.knownHeadRevision)
	lag := head - idx.appliedRevision
	var rootCopy *derived.TreePageID
	if idx.baselineTreeRoot != nil {
		cp := *idx.baselineTreeRoot
		rootCopy = &cp
	}
	return PathIndexWatermark{
		Repository:              idx.repo,
		AppliedRevision:         idx.appliedRevision,
		AppliedChangeset:        idx.appliedChangeset,
		AppliedPublicationID:    idx.appliedPubID,
		AppliedEventID:          idx.appliedEventID,
		HighestObservedRevision: idx.highestObservedRevision,
		KnownHeadRevision:       idx.knownHeadRevision,
		SourceUnixNanos:         idx.lastSourceUnixNs,
		PendingOutOfOrder:       len(idx.pendingByRev),
		LagRevisions:            lag,
		Fresh:                   (idx.appliedRevision > 0 || idx.seeded) && len(idx.pendingByRev) == 0 && lag == 0,
		BaselineTreeRoot:        rootCopy,
	}
}

func (idx *IncrementalPathIndex) recordTelemetry(op observability.Operation, err error, startNs int64, fresh bool) {
	if idx.recorder == nil {
		return
	}
	endNs := idx.clock()
	var dur time.Duration
	if endNs >= startNs {
		dur = time.Duration(endNs - startNs)
	}
	outcome := searchObservabilityOutcome(err)
	_ = idx.recorder.Record(observability.Search, op, outcome, dur, nil)
	if op == observability.Write {
		if err != nil || !fresh {
			_ = idx.recorder.SetHealth(observability.Search, observability.Degraded)
		} else {
			_ = idx.recorder.SetHealth(observability.Search, observability.Healthy)
		}
	}
}

func searchObservabilityOutcome(err error) observability.Outcome {
	switch {
	case err == nil:
		return observability.Success
	case errors.Is(err, metadata.ErrUnauthenticated):
		return observability.Unauthenticated
	case errors.Is(err, metadata.ErrPermissionDenied):
		return observability.PermissionDenied
	case errors.Is(err, metadata.ErrNotFound):
		return observability.NotFound
	case errors.Is(err, metadata.ErrConflict):
		return observability.Conflict
	case errors.Is(err, metadata.ErrCorruptData), errors.Is(err, derived.ErrTreePage):
		return observability.CorruptData
	case errors.Is(err, metadata.ErrInvalidArgument):
		return observability.InvalidArgument
	case errors.Is(err, metadata.ErrFailedPrecondition):
		return observability.FailedPrecondition
	case errors.Is(err, metadata.ErrResourceExhausted):
		return observability.ResourceExhausted
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, metadata.ErrDeadlineExceeded):
		return observability.DeadlineExceeded
	default:
		return observability.Unavailable
	}
}

// SeedFromStoredTree initializes the incremental index from a verified
// persistent TREE v1 snapshot (#69) at a durable publication revision watermark.
func (idx *IncrementalPathIndex) SeedFromStoredTree(ctx context.Context, scope metadata.Scope, req SeedTreeRequest) (PathIndexWatermark, error) {
	startNs := int64(0)
	if idx != nil && idx.clock != nil {
		startNs = idx.clock()
	}
	if err := idx.authorizeOp(ctx, scope, PathIndexOpIngest); err != nil {
		if idx != nil {
			idx.recordTelemetry(observability.Write, err, startNs, false)
		}
		return PathIndexWatermark{}, err
	}
	if req.Revision == 0 || req.SourceUnixNanos < 0 ||
		req.Publication.Repository != idx.repo ||
		metadata.ValidateOutboxItem(metadata.OutboxItem{ID: req.Publication.Event, Publication: req.Publication}) != nil ||
		req.Root.Validate() != nil || isSearchNilDep(req.Reader) {
		err := metadata.ErrInvalidArgument
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return PathIndexWatermark{}, err
	}
	rows, _, err := derived.ReadStoredTreeEntries(ctx, req.Root, req.Reader, req.Budget)
	if err != nil {
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return PathIndexWatermark{}, err
	}
	if len(rows) > idx.limits.MaxLivePaths {
		err = metadata.ErrResourceExhausted
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return PathIndexWatermark{}, err
	}

	built := make(map[string]*pathMetaEntry, len(rows))
	for _, op := range rows {
		blob, ok := op.Target()
		if !ok || op.Tag() == model.Delete {
			err = metadata.ErrCorruptData
			idx.recordTelemetry(observability.Write, err, startNs, false)
			return PathIndexWatermark{}, err
		}
		rawBytes := op.Path().Bytes()
		norm, err := NormalizeSearchPath(rawBytes)
		if err != nil {
			idx.recordTelemetry(observability.Write, err, startNs, false)
			return PathIndexWatermark{}, err
		}
		dir, base, ext := splitNormalizedMetadata(norm)
		key := string(rawBytes)
		built[key] = &pathMetaEntry{
			rawKey:    key,
			normPath:  norm,
			directory: dir,
			basename:  base,
			extension: ext,
			path:      op.Path(),
			mode:      op.Tag(),
			blob:      blob,
			revision:  req.Revision,
			changeset: req.Publication.Changeset,
			pubID:     req.Publication.ID,
			eventID:   req.Publication.Event,
			updatedNs: req.SourceUnixNanos,
		}
	}

	receipt := pathEventReceipt{
		eventID:   req.Publication.Event,
		pubID:     req.Publication.ID,
		changeset: req.Publication.Changeset,
		revision:  req.Revision,
	}

	idx.mu.Lock()
	defer idx.mu.Unlock()
	if idx.seeded || idx.appliedRevision > 0 || len(idx.pendingByRev) > 0 || len(idx.receiptsByEvent) > 0 {
		if idx.seeded && idx.baselineRevision == req.Revision &&
			idx.baselineTreeRoot != nil && *idx.baselineTreeRoot == req.Root {
			if existing, ok := idx.receiptsByRev[req.Revision]; ok && existing == receipt {
				wm := idx.watermarkLocked()
				idx.recordTelemetry(observability.Write, nil, startNs, wm.Fresh)
				return wm, nil
			}
		}
		idx.conflictsRejected++
		err = metadata.ErrConflict
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return PathIndexWatermark{}, err
	}

	rootCopy := req.Root
	idx.livePaths = built
	idx.tombstones = make(map[string]pathTombstone)
	idx.dirty = true
	idx.seeded = true
	idx.baselineRevision = req.Revision
	idx.baselineTreeRoot = &rootCopy
	idx.appliedRevision = req.Revision
	idx.appliedChangeset = req.Publication.Changeset
	idx.appliedPubID = req.Publication.ID
	idx.appliedEventID = req.Publication.Event
	idx.highestObservedRevision = max(idx.highestObservedRevision, req.Revision)
	idx.lastSourceUnixNs = max(idx.lastSourceUnixNs, req.SourceUnixNanos)
	idx.receiptsByEvent[receipt.eventID] = receipt
	idx.receiptsByRev[receipt.revision] = receipt
	idx.processedEvents++
	wm := idx.watermarkLocked()
	idx.recordTelemetry(observability.Write, nil, startNs, wm.Fresh)
	return wm, nil
}

// ConsumeEvent validates and hashes the changeset against Publication.Changeset,
// enforces event/revision idempotency, buffers out-of-order events without
// regressing watermarks or resurrecting deletes, and applies contiguous updates.
func (idx *IncrementalPathIndex) ConsumeEvent(ctx context.Context, scope metadata.Scope, event PathIndexEvent) (PathConsumeResult, error) {
	startNs := int64(0)
	if idx != nil && idx.clock != nil {
		startNs = idx.clock()
	}
	if err := idx.authorizeOp(ctx, scope, PathIndexOpIngest); err != nil {
		if idx != nil {
			idx.recordTelemetry(observability.Write, err, startNs, false)
		}
		return PathConsumeResult{}, err
	}

	if err := idx.validateEventInput(ctx, event); err != nil {
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return PathConsumeResult{}, err
	}

	snap := event.Changeset.Snapshot()
	if uint64(len(snap.Operations)) > idx.limits.MaxOperationsPerChangeset {
		err := metadata.ErrResourceExhausted
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return PathConsumeResult{}, err
	}
	digestID, err := model.HashChangeset(ctx, event.Changeset)
	if err != nil {
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return PathConsumeResult{}, err
	}
	if digestID != event.Publication.Changeset {
		err = metadata.ErrCorruptData
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return PathConsumeResult{}, err
	}

	receipt := pathEventReceipt{
		eventID:   event.ID,
		pubID:     event.Publication.ID,
		changeset: event.Publication.Changeset,
		revision:  event.Revision,
	}

	idx.mu.Lock()
	defer idx.mu.Unlock()

	if prev, ok := idx.receiptsByEvent[event.ID]; ok {
		if prev == receipt {
			idx.deduplicatedEvents++
			wm := idx.watermarkLocked()
			idx.recordTelemetry(observability.Write, nil, startNs, wm.Fresh)
			return PathConsumeResult{Outcome: OutcomeDeduplicated, Watermark: wm}, nil
		}
		idx.conflictsRejected++
		err = metadata.ErrConflict
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return PathConsumeResult{}, err
	}
	if prevRev, ok := idx.receiptsByRev[event.Revision]; ok {
		if prevRev == receipt {
			idx.deduplicatedEvents++
			wm := idx.watermarkLocked()
			idx.recordTelemetry(observability.Write, nil, startNs, wm.Fresh)
			return PathConsumeResult{Outcome: OutcomeDeduplicated, Watermark: wm}, nil
		}
		idx.conflictsRejected++
		err = metadata.ErrConflict
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return PathConsumeResult{}, err
	}
	if pending, ok := idx.pendingByRev[event.Revision]; ok {
		if pending.receipt == receipt {
			idx.deduplicatedEvents++
			wm := idx.watermarkLocked()
			idx.recordTelemetry(observability.Write, nil, startNs, wm.Fresh)
			return PathConsumeResult{Outcome: OutcomeDeduplicated, Watermark: wm}, nil
		}
		idx.conflictsRejected++
		err = metadata.ErrConflict
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return PathConsumeResult{}, err
	}
	if pendRev, ok := idx.pendingByEvent[event.ID]; ok {
		pending, exists := idx.pendingByRev[pendRev]
		if exists && pending.receipt == receipt {
			idx.deduplicatedEvents++
			wm := idx.watermarkLocked()
			idx.recordTelemetry(observability.Write, nil, startNs, wm.Fresh)
			return PathConsumeResult{Outcome: OutcomeDeduplicated, Watermark: wm}, nil
		}
		idx.conflictsRejected++
		err = metadata.ErrConflict
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return PathConsumeResult{}, err
	}
	if len(idx.receiptsByEvent)+len(idx.pendingByRev) >= idx.limits.MaxEventReceipts {
		err = metadata.ErrResourceExhausted
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return PathConsumeResult{}, err
	}

	// Historical revision <= AppliedRevision (e.g. strictly older than baseline
	// or superseded by monotonic watermark) records the verified receipt and
	// never mutates live paths or regresses freshness.
	if event.Revision <= idx.appliedRevision {
		idx.receiptsByEvent[receipt.eventID] = receipt
		idx.receiptsByRev[receipt.revision] = receipt
		if event.Revision > idx.highestObservedRevision {
			idx.highestObservedRevision = event.Revision
		}
		idx.staleIgnoredEvents++
		wm := idx.watermarkLocked()
		idx.recordTelemetry(observability.Write, nil, startNs, wm.Fresh)
		return PathConsumeResult{Outcome: OutcomeStaleIgnored, Watermark: wm}, nil
	}

	if idx.appliedRevision == math.MaxUint64 {
		err = metadata.ErrResourceExhausted
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return PathConsumeResult{}, err
	}
	if event.Revision > idx.appliedRevision+1 {
		if len(idx.pendingByRev) >= idx.limits.MaxPendingEvents {
			err = metadata.ErrResourceExhausted
			idx.recordTelemetry(observability.Write, err, startNs, false)
			return PathConsumeResult{}, err
		}
		idx.pendingByRev[event.Revision] = pendingPathEvent{
			event:    event,
			snapshot: snap,
			receipt:  receipt,
		}
		idx.pendingByEvent[event.ID] = event.Revision
		if event.Revision > idx.highestObservedRevision {
			idx.highestObservedRevision = event.Revision
		}
		wm := idx.watermarkLocked()
		idx.recordTelemetry(observability.Write, nil, startNs, wm.Fresh)
		return PathConsumeResult{Outcome: OutcomeBufferedOutOfOrder, Watermark: wm}, nil
	}

	if err := idx.applySnapshotLocked(event, snap, receipt); err != nil {
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return PathConsumeResult{}, err
	}

	drained := 0
	for {
		nextRev := idx.appliedRevision + 1
		queued, ok := idx.pendingByRev[nextRev]
		if !ok {
			break
		}
		if err := idx.applySnapshotLocked(queued.event, queued.snapshot, queued.receipt); err != nil {
			if errors.Is(err, metadata.ErrConflict) {
				delete(idx.pendingByRev, nextRev)
				delete(idx.pendingByEvent, queued.event.ID)
				delete(idx.pendingAckItems, nextRev)
				idx.recomputeHighestObservedLocked()
			}
			wm := idx.watermarkLocked()
			idx.recordTelemetry(observability.Write, err, startNs, wm.Fresh)
			return PathConsumeResult{Outcome: OutcomeApplied, DrainedCount: drained, Watermark: wm}, err
		}
		delete(idx.pendingByRev, nextRev)
		delete(idx.pendingByEvent, queued.event.ID)
		drained++
	}

	wm := idx.watermarkLocked()
	idx.recordTelemetry(observability.Write, nil, startNs, wm.Fresh)
	return PathConsumeResult{
		Outcome:      OutcomeApplied,
		DrainedCount: drained,
		Watermark:    wm,
	}, nil
}

func (idx *IncrementalPathIndex) validateEventInput(ctx context.Context, event PathIndexEvent) error {
	item := metadata.OutboxItem{ID: event.ID, Publication: event.Publication}
	if err := metadata.ValidateOutboxItem(item); err != nil {
		return err
	}
	if event.Publication.Repository != idx.repo || event.Revision == 0 || event.SourceUnixNanos < 0 {
		return metadata.ErrInvalidArgument
	}
	if event.ParentRevision != 0 && event.ParentRevision != event.Revision-1 {
		return metadata.ErrInvalidArgument
	}
	if event.ExpectedPrevChangeset != nil && event.ExpectedPrevChangeset.Validate() != nil {
		return metadata.ErrInvalidArgument
	}
	if err := event.Changeset.Validate(); err != nil {
		return metadata.ErrInvalidArgument
	}
	if event.Changeset.Snapshot().RepoID != idx.repo {
		return metadata.ErrInvalidArgument
	}
	return ctx.Err()
}

func (idx *IncrementalPathIndex) recomputeHighestObservedLocked() {
	highest := idx.appliedRevision
	for rev := range idx.pendingByRev {
		if rev > highest {
			highest = rev
		}
	}
	idx.highestObservedRevision = highest
}

func (idx *IncrementalPathIndex) applySnapshotLocked(event PathIndexEvent, snap model.ChangesetInput, receipt pathEventReceipt) error {
	if prev, ok := idx.receiptsByEvent[receipt.eventID]; ok && prev != receipt {
		idx.conflictsRejected++
		return metadata.ErrConflict
	}
	if prevRev, ok := idx.receiptsByRev[receipt.revision]; ok && prevRev != receipt {
		idx.conflictsRejected++
		return metadata.ErrConflict
	}
	if event.ExpectedPrevChangeset != nil && (idx.appliedRevision == 0 || *event.ExpectedPrevChangeset != idx.appliedChangeset) {
		idx.conflictsRejected++
		return metadata.ErrConflict
	}

	// Preflight capacity and normalization before mutating any state.
	liveDelta := 0
	newTombstones := 0
	prepared := make([]*pathMetaEntry, len(snap.Operations))
	for i, op := range snap.Operations {
		rawBytes := op.Path().Bytes()
		key := string(rawBytes)
		_, currentlyLive := idx.livePaths[key]
		if existingTomb, hasTomb := idx.tombstones[key]; hasTomb && event.Revision <= existingTomb.revision {
			idx.conflictsRejected++
			return metadata.ErrConflict
		}
		if curLive, ok := idx.livePaths[key]; ok && event.Revision <= curLive.revision {
			idx.conflictsRejected++
			return metadata.ErrConflict
		}
		if op.Tag() == model.Delete {
			if currentlyLive {
				liveDelta--
			}
			if _, hasTomb := idx.tombstones[key]; !hasTomb {
				newTombstones++
			}
			continue
		}
		blob, ok := op.Target()
		if !ok {
			return metadata.ErrInvalidArgument
		}
		norm, err := NormalizeSearchPath(rawBytes)
		if err != nil {
			return err
		}
		if !currentlyLive {
			liveDelta++
		}
		dir, base, ext := splitNormalizedMetadata(norm)
		prepared[i] = &pathMetaEntry{
			rawKey:    key,
			normPath:  norm,
			directory: dir,
			basename:  base,
			extension: ext,
			path:      op.Path(),
			mode:      op.Tag(),
			blob:      blob,
			revision:  event.Revision,
			changeset: event.Publication.Changeset,
			pubID:     event.Publication.ID,
			eventID:   event.ID,
			updatedNs: event.SourceUnixNanos,
		}
	}

	if len(idx.livePaths)+liveDelta > idx.limits.MaxLivePaths {
		return metadata.ErrResourceExhausted
	}
	if len(idx.tombstones)+newTombstones > idx.limits.MaxTombstones {
		idx.pruneOldTombstonesLocked(len(idx.tombstones) + newTombstones - idx.limits.MaxTombstones)
		if len(idx.tombstones)+newTombstones > idx.limits.MaxTombstones {
			return metadata.ErrResourceExhausted
		}
	}

	for i, op := range snap.Operations {
		key := string(op.Path().Bytes())
		if op.Tag() == model.Delete {
			delete(idx.livePaths, key)
			idx.tombstones[key] = pathTombstone{
				revision:  event.Revision,
				changeset: event.Publication.Changeset,
				pubID:     event.Publication.ID,
				eventID:   event.ID,
			}
			continue
		}
		delete(idx.tombstones, key)
		idx.livePaths[key] = prepared[i]
	}

	idx.dirty = true
	idx.appliedRevision = event.Revision
	if event.Revision > idx.highestObservedRevision {
		idx.highestObservedRevision = event.Revision
	}
	idx.appliedChangeset = event.Publication.Changeset
	idx.appliedPubID = event.Publication.ID
	idx.appliedEventID = event.ID
	if event.SourceUnixNanos > idx.lastSourceUnixNs {
		idx.lastSourceUnixNs = event.SourceUnixNanos
	}
	idx.receiptsByEvent[receipt.eventID] = receipt
	idx.receiptsByRev[receipt.revision] = receipt
	idx.processedEvents++
	return nil
}

// pruneOldTombstonesLocked evicts tombstones strictly older than appliedRevision
// because appliedRevision monotonically fences all events <= appliedRevision.
func (idx *IncrementalPathIndex) pruneOldTombstonesLocked(need int) {
	if need <= 0 {
		return
	}
	type candidate struct {
		key string
		rev uint64
	}
	var old []candidate
	for k, t := range idx.tombstones {
		if t.revision <= idx.appliedRevision {
			old = append(old, candidate{key: k, rev: t.revision})
		}
	}
	slices.SortFunc(old, func(a, b candidate) int {
		if a.rev != b.rev {
			return cmp.Compare(a.rev, b.rev)
		}
		return cmp.Compare(a.key, b.key)
	})
	for i := 0; i < len(old) && i < need; i++ {
		delete(idx.tombstones, old[i].key)
	}
}

// ConsumeBatch consumes a bounded batch of events sequentially.
func (idx *IncrementalPathIndex) ConsumeBatch(ctx context.Context, scope metadata.Scope, events []PathIndexEvent) ([]PathConsumeResult, error) {
	if idx == nil {
		return nil, metadata.ErrFailedPrecondition
	}
	if err := idx.authorizeOp(ctx, scope, PathIndexOpIngest); err != nil {
		return nil, err
	}
	if len(events) > idx.limits.MaxPendingEvents {
		return nil, metadata.ErrResourceExhausted
	}
	out := make([]PathConsumeResult, 0, len(events))
	for _, ev := range events {
		res, err := idx.ConsumeEvent(ctx, scope, ev)
		if err != nil {
			return out, err
		}
		out = append(out, res)
	}
	return out, nil
}

// ConsumeOutboxPage fetches one bounded outbox page from port, resolves and
// ingests events into the incremental index, and only checkpoints/acks events
// in outbox (#39) and port once they are contiguously applied (never acking
// unapplied volatile-buffered events across crash or page boundaries).
func (idx *IncrementalPathIndex) ConsumeOutboxPage(
	ctx context.Context,
	scope metadata.Scope,
	port metadata.Port,
	outbox *metadata.DurableOutbox,
	consumerID string,
	query metadata.OutboxQuery,
	resolver OutboxEventResolver,
) (OutboxConsumeSummary, error) {
	var summary OutboxConsumeSummary
	if idx == nil || isSearchNilDep(port) || outbox == nil || isSearchNilDep(resolver) {
		return summary, metadata.ErrFailedPrecondition
	}
	startNs := idx.clock()
	if err := idx.authorizeOp(ctx, scope, PathIndexOpIngest); err != nil {
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return summary, err
	}
	if consumerID == "" || len(consumerID) > metadata.MaxOutboxConsumerIDBytes || len(query.Cursor) > metadata.MaxOutboxCursorBytes {
		err := metadata.ErrInvalidArgument
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return summary, err
	}
	if err := query.Validate(); err != nil {
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return summary, err
	}

	page, err := port.ListOutbox(ctx, scope, query)
	if err != nil {
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return summary, err
	}
	if len(page.Items) > int(query.Limit) || len(page.NextCursor) > metadata.MaxOutboxCursorBytes {
		err = metadata.ErrCorruptData
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return summary, err
	}
	for _, item := range page.Items {
		if metadata.ValidateOutboxItem(item) != nil || item.Publication.Repository != scope.Repository {
			err = metadata.ErrCorruptData
			idx.recordTelemetry(observability.Write, err, startNs, false)
			return summary, err
		}
	}
	summary.Outbox.Listed = len(page.Items)
	summary.Outbox.NextCursor = strings.Clone(page.NextCursor)

	ackApplied := func(rev uint64, item metadata.OutboxItem, outcome PathConsumeOutcome) error {
		shard, err := metadata.OutboxPartition(scope.Repository, item.ID)
		if err != nil {
			return err
		}
		alreadyAcked := false
		cp, cpErr := outbox.GetCheckpoint(ctx, scope, consumerID, shard)
		if cpErr != nil && !errors.Is(cpErr, metadata.ErrNotFound) {
			return cpErr
		}
		if cpErr == nil {
			for _, e := range cp.Entries {
				if e.Event == item.ID {
					if e.Changeset != item.Publication.Changeset || e.PublicationID != item.Publication.ID {
						return metadata.ErrConflict
					}
					alreadyAcked = e.PortAcked
					break
				}
			}
		}
		if !alreadyAcked {
			meta := fmt.Appendf(nil, "rev=%d;outcome=%d", rev, outcome)
			if err := outbox.PersistAndCheckpoint(ctx, scope,
				[]metadata.OutboxEventInput{{Publication: item.Publication}},
				&metadata.CheckpointUpdate{
					ConsumerID: consumerID,
					Partition:  shard,
					Processed: []metadata.CheckpointEntry{{
						Event:         item.ID,
						Changeset:     item.Publication.Changeset,
						PublicationID: item.Publication.ID,
						PortAcked:     false,
						Metadata:      meta,
					}},
					AckEvents: false,
				},
			); err != nil {
				return err
			}
			summary.Outbox.Processed++
		} else {
			summary.Outbox.Deduplicated++
		}
		if err := port.AckOutbox(ctx, scope, item.ID); err != nil {
			return err
		}
		if !alreadyAcked {
			if _, err := outbox.CommitCheckpoint(ctx, scope, metadata.CheckpointUpdate{
				ConsumerID: consumerID,
				Partition:  shard,
				Processed: []metadata.CheckpointEntry{{
					Event:         item.ID,
					Changeset:     item.Publication.Changeset,
					PublicationID: item.Publication.ID,
					PortAcked:     true,
				}},
				AckEvents: true,
			}); err != nil {
				return err
			}
		}
		summary.Outbox.Acked++
		return nil
	}

	drainBufferedAcks := func(appliedRev uint64) error {
		type bufferedEntry struct {
			rev  uint64
			item metadata.OutboxItem
		}
		idx.mu.RLock()
		var ready []bufferedEntry
		for r, it := range idx.pendingAckItems {
			if r <= appliedRev {
				ready = append(ready, bufferedEntry{rev: r, item: it})
			}
		}
		idx.mu.RUnlock()
		slices.SortFunc(ready, func(a, b bufferedEntry) int {
			return cmp.Compare(a.rev, b.rev)
		})
		for _, entry := range ready {
			if err := ackApplied(entry.rev, entry.item, OutcomeApplied); err != nil {
				return err
			}
			idx.mu.Lock()
			delete(idx.pendingAckItems, entry.rev)
			idx.mu.Unlock()
		}
		return nil
	}

	for _, item := range page.Items {
		if err := ctx.Err(); err != nil {
			idx.mu.RLock()
			summary.Watermark = idx.watermarkLocked()
			idx.mu.RUnlock()
			return summary, err
		}
		ev, resErr := resolver.ResolveOutboxEvent(ctx, scope, item)
		if resErr != nil {
			idx.mu.RLock()
			summary.Watermark = idx.watermarkLocked()
			idx.mu.RUnlock()
			idx.recordTelemetry(observability.Write, resErr, startNs, false)
			return summary, resErr
		}
		if ev.ID != item.ID || ev.Publication != item.Publication {
			idx.mu.RLock()
			summary.Watermark = idx.watermarkLocked()
			idx.mu.RUnlock()
			idx.recordTelemetry(observability.Write, metadata.ErrConflict, startNs, false)
			return summary, metadata.ErrConflict
		}
		consRes, consErr := idx.ConsumeEvent(ctx, scope, ev)
		if consErr != nil {
			idx.mu.RLock()
			summary.Watermark = idx.watermarkLocked()
			idx.mu.RUnlock()
			return summary, consErr
		}
		switch consRes.Outcome {
		case OutcomeBufferedOutOfOrder:
			idx.mu.Lock()
			idx.pendingAckItems[ev.Revision] = item
			idx.mu.Unlock()
			summary.BufferedOutOfOrder++
		case OutcomeApplied:
			summary.AppliedNow += 1 + consRes.DrainedCount
			summary.DrainedBuffered += consRes.DrainedCount
			if err := ackApplied(ev.Revision, item, OutcomeApplied); err != nil {
				idx.mu.RLock()
				summary.Watermark = idx.watermarkLocked()
				idx.mu.RUnlock()
				return summary, err
			}
			if err := drainBufferedAcks(consRes.Watermark.AppliedRevision); err != nil {
				idx.mu.RLock()
				summary.Watermark = idx.watermarkLocked()
				idx.mu.RUnlock()
				return summary, err
			}
		case OutcomeDeduplicated:
			if ev.Revision > consRes.Watermark.AppliedRevision {
				idx.mu.Lock()
				idx.pendingAckItems[ev.Revision] = item
				idx.mu.Unlock()
				summary.BufferedOutOfOrder++
				continue
			}
			summary.IndexDeduplicated++
			if err := ackApplied(ev.Revision, item, OutcomeDeduplicated); err != nil {
				idx.mu.RLock()
				summary.Watermark = idx.watermarkLocked()
				idx.mu.RUnlock()
				return summary, err
			}
		case OutcomeStaleIgnored:
			summary.StaleIgnored++
			if err := ackApplied(ev.Revision, item, OutcomeStaleIgnored); err != nil {
				idx.mu.RLock()
				summary.Watermark = idx.watermarkLocked()
				idx.mu.RUnlock()
				return summary, err
			}
		}
	}

	idx.mu.RLock()
	summary.Watermark = idx.watermarkLocked()
	idx.mu.RUnlock()
	if err := drainBufferedAcks(summary.Watermark.AppliedRevision); err != nil {
		idx.recordTelemetry(observability.Write, err, startNs, false)
		return summary, err
	}
	return summary, nil
}

// ReportKnownHead monotonically updates the highest known upstream revision
// without ever regressing freshness on stale/out-of-order notifications.
func (idx *IncrementalPathIndex) ReportKnownHead(ctx context.Context, scope metadata.Scope, headRevision uint64, headUnixNanos int64) (PathIndexWatermark, error) {
	if err := idx.authorizeOp(ctx, scope, PathIndexOpWatermark); err != nil {
		return PathIndexWatermark{}, err
	}
	if headUnixNanos < 0 {
		return PathIndexWatermark{}, metadata.ErrInvalidArgument
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if headRevision > idx.knownHeadRevision {
		idx.knownHeadRevision = headRevision
	}
	if headUnixNanos > idx.lastSourceUnixNs {
		idx.lastSourceUnixNs = headUnixNanos
	}
	return idx.watermarkLocked(), nil
}

// VerifyAgainstStoredTree asserts exact path/mode/blob equivalence between the
// current applied incremental index and a persisted TREE v1 snapshot (#69).
func (idx *IncrementalPathIndex) VerifyAgainstStoredTree(
	ctx context.Context,
	scope metadata.Scope,
	root derived.TreePageID,
	reader derived.TreeCandidateReader,
	budget derived.TreeEntriesBudget,
) error {
	if err := idx.authorizeOp(ctx, scope, PathIndexOpWatermark); err != nil {
		return err
	}
	if root.Validate() != nil || isSearchNilDep(reader) {
		return metadata.ErrInvalidArgument
	}
	rows, _, err := derived.ReadStoredTreeEntries(ctx, root, reader, budget)
	if err != nil {
		return err
	}
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	if len(rows) != len(idx.livePaths) {
		return metadata.ErrCorruptData
	}
	for _, op := range rows {
		blob, ok := op.Target()
		if !ok || op.Tag() == model.Delete {
			return metadata.ErrCorruptData
		}
		entry, exists := idx.livePaths[string(op.Path().Bytes())]
		if !exists || entry.mode != op.Tag() || entry.blob != blob {
			return metadata.ErrCorruptData
		}
	}
	return nil
}

func (idx *IncrementalPathIndex) snapshotSortedLocked() []*pathMetaEntry {
	if !idx.dirty {
		return idx.sortedEntries
	}
	entries := make([]*pathMetaEntry, 0, len(idx.livePaths))
	for _, e := range idx.livePaths {
		entries = append(entries, e)
	}
	slices.SortFunc(entries, func(a, b *pathMetaEntry) int {
		if a.normPath != b.normPath {
			return cmp.Compare(a.normPath, b.normPath)
		}
		return cmp.Compare(a.rawKey, b.rawKey)
	})
	idx.sortedEntries = entries
	idx.dirty = false
	return idx.sortedEntries
}

// SearchPaths performs bounded, deterministic normalized path & metadata search
// enforcing repository scope, policy authorization, MinRevision freshness, and
// per-path read authorization (R34) without leaking unauthorized path counts.
func (idx *IncrementalPathIndex) SearchPaths(ctx context.Context, scope metadata.Scope, query PathQuery) (PathSearchResult, error) {
	startNs := int64(0)
	if idx != nil && idx.clock != nil {
		startNs = idx.clock()
	}
	if err := idx.authorizeOp(ctx, scope, PathIndexOpQuery); err != nil {
		if idx != nil {
			idx.recordTelemetry(observability.Query, err, startNs, false)
		}
		return PathSearchResult{}, err
	}

	limit := query.Limit
	if limit <= 0 || limit > idx.limits.MaxQueryMatches {
		err := metadata.ErrInvalidArgument
		idx.recordTelemetry(observability.Query, err, startNs, false)
		return PathSearchResult{}, err
	}
	normPrefix, err := normalizeQueryFilter(query.Prefix, true)
	if err != nil {
		idx.recordTelemetry(observability.Query, err, startNs, false)
		return PathSearchResult{}, err
	}
	if len(query.Contains) > int(model.MaxPathBytes) || strings.IndexByte(query.Contains, 0) >= 0 {
		err = metadata.ErrInvalidArgument
		idx.recordTelemetry(observability.Query, err, startNs, false)
		return PathSearchResult{}, err
	}
	normContains := ""
	if query.Contains != "" {
		normContains = normalizeBytesDeterministic([]byte(query.Contains))
	}
	normExt := ""
	if query.Extension != "" {
		if len(query.Extension) > 256 || strings.IndexByte(query.Extension, 0) >= 0 || strings.IndexByte(query.Extension, '/') >= 0 {
			err = metadata.ErrInvalidArgument
			idx.recordTelemetry(observability.Query, err, startNs, false)
			return PathSearchResult{}, err
		}
		normExt = normalizeBytesDeterministic([]byte(query.Extension))
		if !strings.HasPrefix(normExt, ".") {
			normExt = "." + normExt
		}
	}
	switch query.Mode {
	case 0, model.SetRegular, model.SetExecutable, model.SetSymlink:
	default:
		err = metadata.ErrInvalidArgument
		idx.recordTelemetry(observability.Query, err, startNs, false)
		return PathSearchResult{}, err
	}
	if query.Blob != nil && query.Blob.Validate() != nil {
		err = metadata.ErrInvalidArgument
		idx.recordTelemetry(observability.Query, err, startNs, false)
		return PathSearchResult{}, err
	}
	var afterNorm, afterRaw string
	hasAfter := false
	if query.AfterPath != nil {
		if query.AfterPath.Validate() != nil {
			err = metadata.ErrInvalidArgument
			idx.recordTelemetry(observability.Query, err, startNs, false)
			return PathSearchResult{}, err
		}
		afterRaw = string(query.AfterPath.Bytes())
		afterNorm = normalizeBytesDeterministic(query.AfterPath.Bytes())
		hasAfter = true
	}

	idx.mu.Lock()
	entries := idx.snapshotSortedLocked()
	wm := idx.watermarkLocked()
	idx.mu.Unlock()

	if query.MinRevision > 0 && wm.AppliedRevision < query.MinRevision {
		err = metadata.ErrFailedPrecondition
		idx.recordTelemetry(observability.Query, err, startNs, wm.Fresh)
		return PathSearchResult{Watermark: wm}, err
	}

	out := make([]IndexedPathMetadata, 0, min(limit, 32))
	hasMore := false
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			idx.recordTelemetry(observability.Query, err, startNs, wm.Fresh)
			return PathSearchResult{}, err
		}
		if hasAfter {
			if e.normPath < afterNorm || (e.normPath == afterNorm && e.rawKey <= afterRaw) {
				continue
			}
		}
		if normPrefix != "" && !strings.HasPrefix(e.normPath, normPrefix) {
			continue
		}
		if normContains != "" && !strings.Contains(e.normPath, normContains) {
			continue
		}
		if normExt != "" && e.extension != normExt {
			continue
		}
		if query.Mode != 0 && e.mode != query.Mode {
			continue
		}
		if query.Blob != nil && e.blob != *query.Blob {
			continue
		}
		// Enforce per-path ACL before including in results OR setting HasMore,
		// so unauthorized paths never leak existence or cursor signals.
		allowed, authErr := idx.pathAuth.AuthorizeSearchPath(ctx, scope, e.path)
		if authErr != nil {
			idx.recordTelemetry(observability.Query, authErr, startNs, wm.Fresh)
			return PathSearchResult{}, authErr
		}
		if !allowed {
			continue
		}
		if len(out) == limit {
			hasMore = true
			break
		}
		out = append(out, e.toExported())
	}

	var nextAfter *model.Path
	if hasMore && len(out) > 0 {
		p := out[len(out)-1].Path
		nextAfter = &p
	}
	idx.recordTelemetry(observability.Query, nil, startNs, wm.Fresh)
	return PathSearchResult{
		Entries:       out,
		Watermark:     wm,
		HasMore:       hasMore,
		NextAfterPath: nextAfter,
	}, nil
}

// LookupPath performs a permission-checked exact lookup for one canonical path.
// Per-path authorization executes BEFORE consulting live/tombstone state so
// unauthorized callers cannot distinguish absent, deleted, and hidden paths.
func (idx *IncrementalPathIndex) LookupPath(ctx context.Context, scope metadata.Scope, p model.Path) (IndexedPathMetadata, PathIndexWatermark, bool, error) {
	startNs := int64(0)
	if idx != nil && idx.clock != nil {
		startNs = idx.clock()
	}
	if err := idx.authorizeOp(ctx, scope, PathIndexOpQuery); err != nil {
		if idx != nil {
			idx.recordTelemetry(observability.Query, err, startNs, false)
		}
		return IndexedPathMetadata{}, PathIndexWatermark{}, false, err
	}
	if p.Validate() != nil {
		err := metadata.ErrInvalidArgument
		idx.recordTelemetry(observability.Query, err, startNs, false)
		return IndexedPathMetadata{}, PathIndexWatermark{}, false, err
	}
	allowed, err := idx.pathAuth.AuthorizeSearchPath(ctx, scope, p)
	if err != nil {
		idx.recordTelemetry(observability.Query, err, startNs, false)
		return IndexedPathMetadata{}, PathIndexWatermark{}, false, err
	}
	if !allowed {
		idx.recordTelemetry(observability.Query, metadata.ErrPermissionDenied, startNs, false)
		return IndexedPathMetadata{}, PathIndexWatermark{}, false, metadata.ErrPermissionDenied
	}

	idx.mu.RLock()
	wm := idx.watermarkLocked()
	e, ok := idx.livePaths[string(p.Bytes())]
	idx.mu.RUnlock()
	idx.recordTelemetry(observability.Query, nil, startNs, wm.Fresh)
	if !ok {
		return IndexedPathMetadata{}, wm, false, nil
	}
	return e.toExported(), wm, true, nil
}

// Watermark returns the current monotonic revision freshness watermark.
func (idx *IncrementalPathIndex) Watermark(ctx context.Context, scope metadata.Scope) (PathIndexWatermark, error) {
	if err := idx.authorizeOp(ctx, scope, PathIndexOpWatermark); err != nil {
		return PathIndexWatermark{}, err
	}
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	return idx.watermarkLocked(), nil
}

// Stats returns privileged index counters for ingestion/watermark callers.
func (idx *IncrementalPathIndex) Stats(ctx context.Context, scope metadata.Scope) (PathIndexStats, error) {
	if err := idx.authorizeOp(ctx, scope, PathIndexOpWatermark); err != nil {
		return PathIndexStats{}, err
	}
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	return PathIndexStats{
		Watermark:          idx.watermarkLocked(),
		LivePaths:          len(idx.livePaths),
		Tombstones:         len(idx.tombstones),
		ProcessedEvents:    idx.processedEvents,
		DeduplicatedEvents: idx.deduplicatedEvents,
		StaleIgnoredEvents: idx.staleIgnoredEvents,
		BufferedEvents:     len(idx.pendingByRev),
		ConflictsRejected:  idx.conflictsRejected,
	}, nil
}
