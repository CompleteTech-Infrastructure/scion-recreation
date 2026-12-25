package search

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/observability"
	"canopy.local/canopy/internal/storage/blob"
	"canopy.local/canopy/internal/storage/metadata"
)

// ContentClass is a private bounded-index admission policy, not a universal
// binary detector or public protocol. Classification follows successful hash
// verification. Symlink precedes size, then NUL, then invalid UTF-8.
type ContentClass uint8

const (
	ContentText ContentClass = iota + 1
	ContentSymlink
	ContentTooLarge
	ContentBinary
	ContentInvalidUTF8
)

type ContentEntry struct {
	Operation model.Operation
	Class     ContentClass
	Text      string
}
type ContentSnapshot struct {
	repository [16]byte
	source     model.ChangesetID
	entries    []ContentEntry
	fileBytes  uint64
}
type ContentBudget struct{ Files, FrameBytes, FileBytes, TextBytes uint64 }
type ContentUsage struct{ Files, FrameBytes, TextBytes uint64 }

type contentStage struct {
	limit uint64
	data  []byte
}

func (s *contentStage) Write(p []byte) (int, error) {
	keep := min(uint64(len(p)), s.limit-uint64(len(s.data)))
	s.data = append(s.data, p[:int(keep)]...)
	return len(p), nil
}

// BuildContentSnapshot consumes only a canonical PathSnapshot, re-verifying
// every referenced blob against its exact typed identity. Full frames are
// admitted before decoding; repeated references count repeatedly. A private
// staging writer retains at most FileBytes, discarding excess while the decoder
// still verifies the entire frame. Oversize is a classification, not truncated
// text; malformed/missing frames are errors, never classification shortcuts.
//
// Files <=4096, aggregate frame/text bytes <=1MiB. Staging, owned text copies
// and decoder buffer are separate bounded allocations, not a measured RSS cap.
// Inputs must remain stable during construction. Any failure returns nil.
// No durable index, freshness/outbox state, publication or authorization is
// established. Content and classifications must not bypass permission checks.
func BuildContentSnapshot(ctx context.Context, paths *PathSnapshot, blobs map[model.BlobID][]byte, budget ContentBudget) (*ContentSnapshot, ContentUsage, error) {
	snapshot, used, err := buildContentSnapshot(ctx, paths, nil, blobs, budget)
	return snapshot, used.Admission, err
}

type ContentReuseUsage struct {
	Admission ContentUsage
	Reused    uint64
}
type contentReuseKey struct {
	blob    model.BlobID
	symlink bool
}

// BuildContentSnapshotReusing avoids decoding already verified immutable blob
// content from a previous private snapshot in the SAME repository and with the
// SAME FileBytes policy. Exact blob ID and symlink-vs-file mode select reuse;
// path, revision and regular/executable mode come from the new canonical paths.
// Deleted paths are absent because only the new snapshot's rows are visited.
// Previous revision need not be an ancestor: immutable content identity, not
// event order, justifies reuse. This does not update either input snapshot.
//
// On failed builds, Files counts attempted rows admitted before blob lookup,
// including a missing-frame row (fresh builds now share this accounting).
// FrameBytes charges newly decoded references only; Files and TextBytes charge
// all new rows, including reused data. Reused counts rows, not unique objects.
// New references are not added to the reuse map during this build. The previous
// <=4096 rows bound map setup; all text still fits the new aggregate text cap.
// Missing raw bytes are allowed ONLY for a verified reuse hit. Supplied bytes
// for a hit are not consulted. The new PathSnapshot must already have passed
// full canonical replay, so this saves content decoding, not tree verification
// or network fetches. Nil previous is equivalent to a fresh content build.
// This remains private computation, not an authorization or retention receipt.
func BuildContentSnapshotReusing(ctx context.Context, paths *PathSnapshot, previous *ContentSnapshot, blobs map[model.BlobID][]byte, budget ContentBudget) (*ContentSnapshot, ContentReuseUsage, error) {
	return buildContentSnapshot(ctx, paths, previous, blobs, budget)
}

func buildContentSnapshot(ctx context.Context, paths *PathSnapshot, previous *ContentSnapshot, blobs map[model.BlobID][]byte, budget ContentBudget) (*ContentSnapshot, ContentReuseUsage, error) {
	var usage ContentReuseUsage
	used := &usage.Admission
	bad := func(err error) (*ContentSnapshot, ContentReuseUsage, error) { return nil, usage, err }
	if ctx == nil || paths == nil || paths.source.Validate() != nil || budget.Files == 0 || budget.Files > 4096 || budget.FrameBytes == 0 || budget.FrameBytes > 1<<20 || budget.FileBytes > 1<<20 || budget.TextBytes > 1<<20 {
		return bad(metadata.ErrInvalidArgument)
	}
	if previous != nil && (previous.source.Validate() != nil || previous.repository != paths.repository || previous.fileBytes != budget.FileBytes) {
		return bad(metadata.ErrInvalidArgument)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	var reusable map[contentReuseKey]ContentEntry
	if previous != nil {
		reusable = make(map[contentReuseKey]ContentEntry, len(previous.entries))
		for _, entry := range previous.entries {
			if err := ctx.Err(); err != nil {
				return bad(err)
			}
			id, ok := entry.Operation.Target()
			if !ok {
				return bad(metadata.ErrInvalidArgument)
			}
			reusable[contentReuseKey{id, entry.Operation.Tag() == model.SetSymlink}] = entry
		}
	}
	var entries []ContentEntry
	for _, row := range paths.rows {
		if err := ctx.Err(); err != nil {
			return bad(err)
		}
		id, ok := row.Target()
		if !ok {
			return bad(metadata.ErrInvalidArgument)
		}
		if used.Files == budget.Files {
			return bad(metadata.ErrResourceExhausted)
		}
		used.Files++
		if entry, ok := reusable[contentReuseKey{id, row.Tag() == model.SetSymlink}]; ok {
			n := uint64(len(entry.Text))
			if n > budget.TextBytes-used.TextBytes {
				return bad(metadata.ErrResourceExhausted)
			}
			used.TextBytes += n
			usage.Reused++
			entry.Operation = row
			entries = append(entries, entry)
			continue
		}
		frame, ok := blobs[id]
		if !ok {
			return bad(metadata.ErrFailedPrecondition)
		}
		if uint64(len(frame)) > budget.FrameBytes-used.FrameBytes {
			return bad(metadata.ErrResourceExhausted)
		}
		used.FrameBytes += uint64(len(frame))
		stage := &contentStage{limit: budget.FileBytes}
		n, err := model.DecodeBlob(ctx, bytes.NewReader(frame), id, stage, budget.FrameBytes)
		if err != nil {
			return bad(err)
		}
		entry := ContentEntry{Operation: row}
		switch {
		case row.Tag() == model.SetSymlink:
			entry.Class = ContentSymlink
		case n > budget.FileBytes:
			entry.Class = ContentTooLarge
		case bytes.IndexByte(stage.data, 0) >= 0:
			entry.Class = ContentBinary
		case !utf8.Valid(stage.data):
			entry.Class = ContentInvalidUTF8
		default:
			if n > budget.TextBytes-used.TextBytes {
				return bad(metadata.ErrResourceExhausted)
			}
			used.TextBytes += n
			entry.Class = ContentText
			entry.Text = string(stage.data)
		}
		entries = append(entries, entry)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	return &ContentSnapshot{repository: paths.repository, source: paths.source, entries: entries, fileBytes: budget.FileBytes}, usage, nil
}

// Entries returns a private owned slice; immutable strings/operations preserve
// exact source content without aliasing caller frame bytes. It is not a public
// result or permission grant, including entries excluded from text search.
func (s *ContentSnapshot) Entries() []ContentEntry {
	if s == nil {
		return nil
	}
	return append([]ContentEntry(nil), s.entries...)
}

type ContentQueryBudget struct{ Work, Matches uint64 }

// Contains returns files containing a nonempty literal UTF-8 byte string, once
// per file, in path order. There is no normalization, tokenization or regex.
// Expected source/repository must match exactly. Work reserves text-length
// times needle-length before each bounded library search; cancellation is
// checked between searches, not inside strings.Contains. No partial results.
func (s *ContentSnapshot) Contains(ctx context.Context, repository [16]byte, source model.ChangesetID, needle string, budget ContentQueryBudget) ([]model.Operation, uint64, error) {
	var used uint64
	bad := func(err error) ([]model.Operation, uint64, error) { return nil, used, err }
	if ctx == nil || s == nil || s.source.Validate() != nil || repository != s.repository || source != s.source || len(needle) == 0 || len(needle) > 65535 || !utf8.ValidString(needle) || strings.IndexByte(needle, 0) >= 0 || budget.Work == 0 || budget.Work > 64<<20 || budget.Matches == 0 || budget.Matches > 4096 {
		return bad(metadata.ErrInvalidArgument)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	var out []model.Operation
	for _, entry := range s.entries {
		if err := ctx.Err(); err != nil {
			return bad(err)
		}
		if entry.Class != ContentText {
			continue
		}
		cost := uint64(len(entry.Text)) * uint64(len(needle))
		if cost > budget.Work-used {
			return bad(metadata.ErrResourceExhausted)
		}
		used += cost
		if !strings.Contains(entry.Text, needle) {
			continue
		}
		if uint64(len(out)) == budget.Matches {
			return bad(metadata.ErrResourceExhausted)
		}
		out = append(out, entry.Operation)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	return out, used, nil
}

// ContentBlobStream delivers one canonical blob frame for bounded streaming
// verification and content classification. When UseEnvelope is true, decoding
// enforces OBJ-04 streaming admission limits via blob.DecodeBlobEnvelope (#53).
type ContentBlobStream struct {
	Reader       io.ReadCloser
	Compression  authz.AdmissionCompression
	PayloadBytes uint64
	EncodedBytes uint64
	UseEnvelope  bool
}

// ContentBlobSource opens bounded streaming canonical blob readers by immutable
// BlobID without buffering full blobs in caller maps.
type ContentBlobSource interface {
	OpenBlobStream(ctx context.Context, scope metadata.Scope, id model.BlobID) (ContentBlobStream, error)
}

// ContentAdmissionProvider supplies per-blob authz.AdmissionPermit and normalized
// AdmissionObject metadata when streams use DecodeBlobEnvelope (#53).
type ContentAdmissionProvider interface {
	AdmitBlobStream(ctx context.Context, scope metadata.Scope, id model.BlobID, stream ContentBlobStream) (*authz.AdmissionPermit, authz.AdmissionObject, error)
}

// ContentIndexLimits configures finite streaming, staging, text, and query caps.
type ContentIndexLimits struct {
	MaxFiles           int
	MaxFileBytes       uint64
	MaxVerifyBlobBytes uint64
	MaxTotalTextBytes  uint64
	MaxQueryMatches    int
	MaxQueryWorkBytes  uint64
}

// DefaultContentIndexLimits returns conservative finite limits for incremental
// content indexing and bounded search.
func DefaultContentIndexLimits() ContentIndexLimits {
	return ContentIndexLimits{
		MaxFiles:           4096,
		MaxFileBytes:       256 << 10,
		MaxVerifyBlobBytes: 16 << 20,
		MaxTotalTextBytes:  16 << 20,
		MaxQueryMatches:    256,
		MaxQueryWorkBytes:  16 << 20,
	}
}

func (l ContentIndexLimits) validate() error {
	if l.MaxFiles < 1 || l.MaxFiles > 65536 ||
		l.MaxFileBytes > 1<<20 ||
		l.MaxVerifyBlobBytes < l.MaxFileBytes || l.MaxVerifyBlobBytes > 64<<20 ||
		l.MaxTotalTextBytes == 0 || l.MaxTotalTextBytes > 64<<20 ||
		l.MaxQueryMatches < 1 || l.MaxQueryMatches > 4096 ||
		l.MaxQueryWorkBytes == 0 || l.MaxQueryWorkBytes > 64<<20 {
		return metadata.ErrInvalidArgument
	}
	return nil
}

// ContentIndexConfig configures an incremental bounded content search index.
type ContentIndexConfig struct {
	Repository [16]byte
	Auth       PathIndexAuthorizer
	PathAuth   PathReadAuthorizer
	BlobSource ContentBlobSource
	Admission  ContentAdmissionProvider // required only for UseEnvelope streams (#53)
	Recorder   *observability.Recorder  // optional
	Limits     ContentIndexLimits
	Clock      func() int64 // optional
}

// IndexedContentMetadata captures one indexed path's classification, verified
// size, exact source identity, and (only for ContentText) owned UTF-8 text.
type IndexedContentMetadata struct {
	Path             model.Path
	NormalizedPath   string
	Directory        string
	Basename         string
	Extension        string
	Mode             model.OperationTag
	Blob             model.BlobID
	Class            ContentClass
	PayloadBytes     uint64
	Text             string
	Revision         uint64
	Changeset        model.ChangesetID
	PublicationID    metadata.PublicationID
	EventID          metadata.EventID
	UpdatedUnixNanos int64
}

// ContentSyncResult summarizes one incremental sync against IncrementalPathIndex.
type ContentSyncResult struct {
	Watermark    PathIndexWatermark
	LiveFiles    int
	ReusedBlobs  int
	DecodedBlobs int
	RemovedPaths int
	TextFiles    int
	BinaryFiles  int
	TooLarge     int
	InvalidUTF8  int
	Symlinks     int
}

// ContentIndexStats reports privileged index-wide content classification counts.
type ContentIndexStats struct {
	Watermark        PathIndexWatermark
	LiveFiles        int
	TotalTextBytes   uint64
	TextFiles        int
	BinaryFiles      int
	TooLarge         int
	InvalidUTF8      int
	Symlinks         int
	TotalSyncs       uint64
	ReusedBlobsTotal uint64
	DecodedBlobs     uint64
}

// ContentSearchQuery describes a bounded, permission-aware content search.
type ContentSearchQuery struct {
	Needle          string
	CaseInsensitive bool
	PathPrefix      string
	Extension       string
	Mode            model.OperationTag
	AfterPath       *model.Path
	Limit           int
	WorkBudget      uint64
	MinRevision     uint64
}

// ContentSearchHit represents one permission-verified text match with bounded snippet.
type ContentSearchHit struct {
	Entry   IndexedContentMetadata
	Line    int
	Column  int
	Snippet string
}

// ContentSearchResult returns authorized matches, consumed work, and honest freshness.
type ContentSearchResult struct {
	Hits          []ContentSearchHit
	Watermark     PathIndexWatermark
	WorkUsed      uint64
	HasMore       bool
	NextAfterPath *model.Path
}

type contentCachedValue struct {
	class        ContentClass
	payloadBytes uint64
	text         string
}

type contentIndexedEntry struct {
	pathMetaEntry
	class        ContentClass
	payloadBytes uint64
	text         string
}

func (e *contentIndexedEntry) toExported(includeText bool) IndexedContentMetadata {
	txt := ""
	if includeText && e.class == ContentText {
		txt = e.text
	}
	return IndexedContentMetadata{
		Path:             e.path,
		NormalizedPath:   e.normPath,
		Directory:        e.directory,
		Basename:         e.basename,
		Extension:        e.extension,
		Mode:             e.mode,
		Blob:             e.blob,
		Class:            e.class,
		PayloadBytes:     e.payloadBytes,
		Text:             txt,
		Revision:         e.revision,
		Changeset:        e.changeset,
		PublicationID:    e.pubID,
		EventID:          e.eventID,
		UpdatedUnixNanos: e.updatedNs,
	}
}

// boundedContentStage implements streaming io.Writer with a hard cap on retained
// staging bytes while still tracking exact verified payload size.
type boundedContentStage struct {
	maxFileBytes uint64
	totalBytes   uint64
	overflow     bool
	hasNUL       bool
	data         []byte
}

func (s *boundedContentStage) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.totalBytes += uint64(len(p))
	if s.overflow {
		return len(p), nil
	}
	if s.totalBytes > s.maxFileBytes {
		s.overflow = true
		// Release retained staging bytes once oversized classification is fixed.
		s.data = nil
		return len(p), nil
	}
	if !s.hasNUL && bytes.IndexByte(p, 0) >= 0 {
		s.hasNUL = true
		// Binary payloads do not retain decoded text.
		s.data = nil
		return len(p), nil
	}
	if !s.hasNUL {
		s.data = append(s.data, p...)
	}
	return len(p), nil
}

// envelopePayloadStage skips the verified 22-byte CANOPY\x00OBJ\x00 frame header
// written by blob.DecodeBlobEnvelope (#53) before feeding payload chunks into
// boundedContentStage.
type envelopePayloadStage struct {
	headerLeft int
	inner      *boundedContentStage
}

func (w *envelopePayloadStage) Write(p []byte) (int, error) {
	rem := p
	if w.headerLeft > 0 {
		if len(rem) <= w.headerLeft {
			w.headerLeft -= len(rem)
			return len(p), nil
		}
		rem = rem[w.headerLeft:]
		w.headerLeft = 0
	}
	if _, err := w.inner.Write(rem); err != nil {
		return 0, err
	}
	return len(p), nil
}

// IncrementalContentIndex indexes verified text files, binary/oversized/invalid-UTF8
// classifications, symlinks, and exact revision metadata synced from IncrementalPathIndex
// (#85) using bounded streaming blob decoding (#53) and per-path R34 ACLs.
type IncrementalContentIndex struct {
	repo       [16]byte
	auth       PathIndexAuthorizer
	pathAuth   PathReadAuthorizer
	blobSource ContentBlobSource
	admission  ContentAdmissionProvider
	recorder   *observability.Recorder
	limits     ContentIndexLimits
	clock      func() int64

	syncMu sync.Mutex

	mu               sync.RWMutex
	entries          map[string]*contentIndexedEntry
	sortedEntries    []*contentIndexedEntry
	reusable         map[contentReuseKey]contentCachedValue
	watermark        PathIndexWatermark
	synced           bool
	totalTextBytes   uint64
	classCounts      [6]int
	totalSyncs       uint64
	reusedBlobsTotal uint64
	decodedBlobs     uint64
}

// NewIncrementalContentIndex validates configuration and creates an isolated,
// concurrency-safe incremental content search index.
func NewIncrementalContentIndex(cfg ContentIndexConfig) (*IncrementalContentIndex, error) {
	if isSearchNilDep(cfg.Auth) || isSearchNilDep(cfg.PathAuth) || isSearchNilDep(cfg.BlobSource) || cfg.Limits.validate() != nil {
		return nil, metadata.ErrFailedPrecondition
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() int64 { return time.Now().UnixNano() }
	}
	return &IncrementalContentIndex{
		repo:       cfg.Repository,
		auth:       cfg.Auth,
		pathAuth:   cfg.PathAuth,
		blobSource: cfg.BlobSource,
		admission:  cfg.Admission,
		recorder:   cfg.Recorder,
		limits:     cfg.Limits,
		clock:      clk,
		entries:    make(map[string]*contentIndexedEntry),
		reusable:   make(map[contentReuseKey]contentCachedValue),
	}, nil
}

func (c *IncrementalContentIndex) authorizeOp(ctx context.Context, scope metadata.Scope, op PathIndexOperation) error {
	if ctx == nil {
		return metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c == nil || scope.Repository != c.repo || scope.Principal == "" || scope.Session == "" {
		return metadata.ErrPermissionDenied
	}
	return c.auth.AuthorizeSearchIndex(ctx, scope, op)
}

func (c *IncrementalContentIndex) recordTelemetry(op observability.Operation, err error, startNs int64, fresh bool) {
	if c.recorder == nil {
		return
	}
	endNs := c.clock()
	var dur time.Duration
	if endNs >= startNs {
		dur = time.Duration(endNs - startNs)
	}
	_ = c.recorder.Record(observability.Search, op, searchObservabilityOutcome(err), dur, nil)
	if op == observability.Write {
		if err != nil || !fresh {
			_ = c.recorder.SetHealth(observability.Search, observability.Degraded)
		} else {
			_ = c.recorder.SetHealth(observability.Search, observability.Healthy)
		}
	}
}

// SyncFromPathIndex synchronizes the content index cleanly to pathIdx's current
// committed path snapshot & watermark (#85), reusing immutable verified blob
// classifications across unchanged (Blob, symlink-mode) pairs and streaming new
// blobs under ContentIndexLimits and OBJ-04 (#53) resource limits.
func (c *IncrementalContentIndex) SyncFromPathIndex(ctx context.Context, scope metadata.Scope, pathIdx *IncrementalPathIndex) (ContentSyncResult, error) {
	startNs := int64(0)
	if c != nil && c.clock != nil {
		startNs = c.clock()
	}
	if err := c.authorizeOp(ctx, scope, PathIndexOpIngest); err != nil {
		if c != nil {
			c.recordTelemetry(observability.Write, err, startNs, false)
		}
		return ContentSyncResult{}, err
	}
	if pathIdx == nil || pathIdx.repo != c.repo {
		err := metadata.ErrInvalidArgument
		c.recordTelemetry(observability.Write, err, startNs, false)
		return ContentSyncResult{}, err
	}
	if err := pathIdx.authorizeOp(ctx, scope, PathIndexOpWatermark); err != nil {
		c.recordTelemetry(observability.Write, err, startNs, false)
		return ContentSyncResult{}, err
	}

	c.syncMu.Lock()
	defer c.syncMu.Unlock()

	pathIdx.mu.Lock()
	pathEntries := pathIdx.snapshotSortedLocked()
	wm := pathIdx.watermarkLocked()
	pathIdx.mu.Unlock()

	c.mu.RLock()
	prevSynced := c.synced
	prevWatermark := c.watermark
	prevEntries := c.entries
	prevReusable := c.reusable
	c.mu.RUnlock()

	if prevSynced && (wm.AppliedRevision < prevWatermark.AppliedRevision ||
		(wm.AppliedRevision == prevWatermark.AppliedRevision && wm.AppliedChangeset != prevWatermark.AppliedChangeset)) {
		err := metadata.ErrConflict
		c.recordTelemetry(observability.Write, err, startNs, false)
		return ContentSyncResult{}, err
	}
	if len(pathEntries) > c.limits.MaxFiles {
		err := metadata.ErrResourceExhausted
		c.recordTelemetry(observability.Write, err, startNs, false)
		return ContentSyncResult{}, err
	}

	// Fast no-op sync when path index stayed on the exact same applied revision/changeset.
	if prevSynced && wm.AppliedRevision == prevWatermark.AppliedRevision &&
		wm.AppliedChangeset == prevWatermark.AppliedChangeset && len(pathEntries) == len(prevEntries) {
		same := true
		for _, pe := range pathEntries {
			ce, ok := prevEntries[pe.rawKey]
			if !ok || ce.blob != pe.blob || ce.mode != pe.mode {
				same = false
				break
			}
		}
		if same {
			c.mu.Lock()
			c.watermark = wm
			counts := c.classCounts
			c.mu.Unlock()
			c.recordTelemetry(observability.Write, nil, startNs, wm.Fresh)
			return ContentSyncResult{
				Watermark:   wm,
				LiveFiles:   len(pathEntries),
				TextFiles:   counts[ContentText],
				BinaryFiles: counts[ContentBinary],
				TooLarge:    counts[ContentTooLarge],
				InvalidUTF8: counts[ContentInvalidUTF8],
				Symlinks:    counts[ContentSymlink],
			}, nil
		}
	}

	nextEntries := make(map[string]*contentIndexedEntry, len(pathEntries))
	nextSorted := make([]*contentIndexedEntry, 0, len(pathEntries))
	nextReusable := make(map[contentReuseKey]contentCachedValue, len(pathEntries))

	var totalText uint64
	var reusedCount, decodedCount int
	var counts [6]int

	for _, pe := range pathEntries {
		if err := ctx.Err(); err != nil {
			c.recordTelemetry(observability.Write, err, startNs, false)
			return ContentSyncResult{}, err
		}
		rkey := contentReuseKey{blob: pe.blob, symlink: pe.mode == model.SetSymlink}
		var val contentCachedValue
		if cached, ok := nextReusable[rkey]; ok {
			val = cached
			reusedCount++
		} else if cached, ok := prevReusable[rkey]; ok {
			val = cached
			reusedCount++
		} else {
			var decErr error
			val, decErr = c.streamAndClassifyBlob(ctx, scope, pe.blob, pe.mode == model.SetSymlink)
			if decErr != nil {
				c.recordTelemetry(observability.Write, decErr, startNs, false)
				return ContentSyncResult{}, decErr
			}
			decodedCount++
		}

		if val.class == ContentText {
			n := uint64(len(val.text))
			if n > c.limits.MaxTotalTextBytes-totalText {
				err := metadata.ErrResourceExhausted
				c.recordTelemetry(observability.Write, err, startNs, false)
				return ContentSyncResult{}, err
			}
			totalText += n
		}
		counts[val.class]++
		nextReusable[rkey] = val

		entry := &contentIndexedEntry{
			pathMetaEntry: *pe,
			class:         val.class,
			payloadBytes:  val.payloadBytes,
			text:          val.text,
		}
		nextEntries[pe.rawKey] = entry
		nextSorted = append(nextSorted, entry)
	}

	removedCount := 0
	for k := range prevEntries {
		if _, alive := nextEntries[k]; !alive {
			removedCount++
		}
	}

	c.mu.Lock()
	c.entries = nextEntries
	c.sortedEntries = nextSorted
	c.reusable = nextReusable
	c.watermark = wm
	c.synced = true
	c.totalTextBytes = totalText
	c.classCounts = counts
	c.totalSyncs++
	c.reusedBlobsTotal += uint64(reusedCount)
	c.decodedBlobs += uint64(decodedCount)
	c.mu.Unlock()

	c.recordTelemetry(observability.Write, nil, startNs, wm.Fresh)
	return ContentSyncResult{
		Watermark:    wm,
		LiveFiles:    len(nextSorted),
		ReusedBlobs:  reusedCount,
		DecodedBlobs: decodedCount,
		RemovedPaths: removedCount,
		TextFiles:    counts[ContentText],
		BinaryFiles:  counts[ContentBinary],
		TooLarge:     counts[ContentTooLarge],
		InvalidUTF8:  counts[ContentInvalidUTF8],
		Symlinks:     counts[ContentSymlink],
	}, nil
}

func (c *IncrementalContentIndex) streamAndClassifyBlob(ctx context.Context, scope metadata.Scope, id model.BlobID, isSymlink bool) (contentCachedValue, error) {
	stream, err := c.blobSource.OpenBlobStream(ctx, scope, id)
	if err != nil {
		return contentCachedValue{}, err
	}
	if stream.Reader == nil {
		return contentCachedValue{}, metadata.ErrFailedPrecondition
	}
	defer func() { _ = stream.Reader.Close() }()

	if stream.PayloadBytes > c.limits.MaxVerifyBlobBytes {
		return contentCachedValue{}, metadata.ErrResourceExhausted
	}

	stage := &boundedContentStage{maxFileBytes: c.limits.MaxFileBytes}
	var payloadLen uint64
	if stream.UseEnvelope {
		if isSearchNilDep(c.admission) {
			return contentCachedValue{}, metadata.ErrFailedPrecondition
		}
		permit, spec, admErr := c.admission.AdmitBlobStream(ctx, scope, id, stream)
		if admErr != nil {
			return contentCachedValue{}, admErr
		}
		if permit != nil {
			defer permit.Release()
		}
		if spec.PayloadBytes > c.limits.MaxVerifyBlobBytes {
			return contentCachedValue{}, metadata.ErrResourceExhausted
		}
		payloadLen, err = blob.DecodeBlobEnvelope(ctx, permit, &envelopePayloadStage{
			headerLeft: 22,
			inner:      stage,
		}, stream.Reader, id, spec)
	} else {
		payloadLen, err = model.DecodeBlob(ctx, stream.Reader, id, stage, c.limits.MaxVerifyBlobBytes)
	}
	if err != nil {
		return contentCachedValue{}, classifyBlobDecodeErr(err)
	}
	if err := ctx.Err(); err != nil {
		return contentCachedValue{}, err
	}

	out := contentCachedValue{payloadBytes: payloadLen}
	switch {
	case isSymlink:
		out.class = ContentSymlink
	case payloadLen > c.limits.MaxFileBytes || stage.overflow:
		out.class = ContentTooLarge
	case stage.hasNUL:
		out.class = ContentBinary
	case !utf8.Valid(stage.data):
		out.class = ContentInvalidUTF8
	default:
		out.class = ContentText
		out.text = string(stage.data)
	}
	return out, nil
}

func classifyBlobDecodeErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	for _, sentinel := range []error{
		metadata.ErrInvalidArgument,
		metadata.ErrUnauthenticated,
		metadata.ErrPermissionDenied,
		metadata.ErrNotFound,
		metadata.ErrConflict,
		metadata.ErrFailedPrecondition,
		metadata.ErrResourceExhausted,
		metadata.ErrUnavailable,
		metadata.ErrDeadlineExceeded,
		metadata.ErrCorruptData,
		metadata.ErrOutcomeUnknown,
	} {
		if errors.Is(err, sentinel) {
			return err
		}
	}
	if errors.Is(err, blob.ErrInvalidArgument) || errors.Is(err, authz.ErrAdmissionInvalid) {
		return errors.Join(metadata.ErrInvalidArgument, err)
	}
	if errors.Is(err, blob.ErrResourceExhausted) || errors.Is(err, authz.ErrAdmissionLimit) || strings.Contains(err.Error(), "exceeds caller budget") {
		return errors.Join(metadata.ErrResourceExhausted, err)
	}
	if errors.Is(err, blob.ErrCorruptData) {
		return errors.Join(metadata.ErrCorruptData, err)
	}
	return errors.Join(metadata.ErrCorruptData, err)
}

// SearchContent performs permission-aware, budget-bounded literal or
// case-insensitive UTF-8 search across indexed ContentText files.
// Unauthorized paths are filtered BEFORE scanning text or setting HasMore
// so hidden files cannot leak existence via results, counts, work budget, or cursor.
func (c *IncrementalContentIndex) SearchContent(ctx context.Context, scope metadata.Scope, query ContentSearchQuery) (ContentSearchResult, error) {
	startNs := int64(0)
	if c != nil && c.clock != nil {
		startNs = c.clock()
	}
	if err := c.authorizeOp(ctx, scope, PathIndexOpQuery); err != nil {
		if c != nil {
			c.recordTelemetry(observability.Query, err, startNs, false)
		}
		return ContentSearchResult{}, err
	}

	if len(query.Needle) == 0 || len(query.Needle) > 65535 || !utf8.ValidString(query.Needle) || strings.IndexByte(query.Needle, 0) >= 0 {
		err := metadata.ErrInvalidArgument
		c.recordTelemetry(observability.Query, err, startNs, false)
		return ContentSearchResult{}, err
	}
	limit := query.Limit
	if limit <= 0 || limit > c.limits.MaxQueryMatches {
		err := metadata.ErrInvalidArgument
		c.recordTelemetry(observability.Query, err, startNs, false)
		return ContentSearchResult{}, err
	}
	workBudget := query.WorkBudget
	if workBudget == 0 {
		workBudget = c.limits.MaxQueryWorkBytes
	}
	if workBudget > c.limits.MaxQueryWorkBytes {
		err := metadata.ErrInvalidArgument
		c.recordTelemetry(observability.Query, err, startNs, false)
		return ContentSearchResult{}, err
	}
	normPrefix, err := normalizeQueryFilter(query.PathPrefix, true)
	if err != nil {
		c.recordTelemetry(observability.Query, err, startNs, false)
		return ContentSearchResult{}, err
	}
	normExt := ""
	if query.Extension != "" {
		if len(query.Extension) > 256 || strings.IndexByte(query.Extension, 0) >= 0 || strings.IndexByte(query.Extension, '/') >= 0 {
			err = metadata.ErrInvalidArgument
			c.recordTelemetry(observability.Query, err, startNs, false)
			return ContentSearchResult{}, err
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
		c.recordTelemetry(observability.Query, err, startNs, false)
		return ContentSearchResult{}, err
	}
	var afterNorm, afterRaw string
	hasAfter := false
	if query.AfterPath != nil {
		if query.AfterPath.Validate() != nil {
			err = metadata.ErrInvalidArgument
			c.recordTelemetry(observability.Query, err, startNs, false)
			return ContentSearchResult{}, err
		}
		afterRaw = string(query.AfterPath.Bytes())
		afterNorm = normalizeBytesDeterministic(query.AfterPath.Bytes())
		hasAfter = true
	}

	c.mu.RLock()
	entries := c.sortedEntries
	wm := c.watermark
	c.mu.RUnlock()

	if query.MinRevision > 0 && wm.AppliedRevision < query.MinRevision {
		err = metadata.ErrFailedPrecondition
		c.recordTelemetry(observability.Query, err, startNs, wm.Fresh)
		return ContentSearchResult{Watermark: wm}, err
	}

	normNeedle := ""
	if query.CaseInsensitive {
		normNeedle = normalizeBytesDeterministic([]byte(query.Needle))
	}

	hits := make([]ContentSearchHit, 0, min(limit, 32))
	var workUsed uint64
	hasMore := false

	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			c.recordTelemetry(observability.Query, err, startNs, wm.Fresh)
			return ContentSearchResult{}, err
		}
		if e.class != ContentText {
			continue
		}
		if hasAfter {
			if e.normPath < afterNorm || (e.normPath == afterNorm && e.rawKey <= afterRaw) {
				continue
			}
		}
		if normPrefix != "" && !strings.HasPrefix(e.normPath, normPrefix) {
			continue
		}
		if normExt != "" && e.extension != normExt {
			continue
		}
		if query.Mode != 0 && e.mode != query.Mode {
			continue
		}

		// Authorize BEFORE reserving text-scan work or checking limit/HasMore.
		allowed, authErr := c.pathAuth.AuthorizeSearchPath(ctx, scope, e.path)
		if authErr != nil {
			c.recordTelemetry(observability.Query, authErr, startNs, wm.Fresh)
			return ContentSearchResult{}, authErr
		}
		if !allowed {
			continue
		}

		cost := uint64(len(e.text)) * uint64(len(query.Needle))
		if cost == 0 {
			cost = uint64(len(query.Needle))
		}
		if cost > workBudget-workUsed {
			err = metadata.ErrResourceExhausted
			c.recordTelemetry(observability.Query, err, startNs, wm.Fresh)
			return ContentSearchResult{}, err
		}
		workUsed += cost

		lineNum, colNum, snippet, matched := matchContentLine(e.text, query.Needle, normNeedle, query.CaseInsensitive)
		if !matched {
			continue
		}
		if len(hits) == limit {
			hasMore = true
			break
		}
		hits = append(hits, ContentSearchHit{
			Entry:   e.toExported(false),
			Line:    lineNum,
			Column:  colNum,
			Snippet: snippet,
		})
	}

	var nextAfter *model.Path
	if hasMore && len(hits) > 0 {
		p := hits[len(hits)-1].Entry.Path
		nextAfter = &p
	}
	c.recordTelemetry(observability.Query, nil, startNs, wm.Fresh)
	return ContentSearchResult{
		Hits:          hits,
		Watermark:     wm,
		WorkUsed:      workUsed,
		HasMore:       hasMore,
		NextAfterPath: nextAfter,
	}, nil
}

func matchContentLine(text, needle, normNeedle string, caseInsensitive bool) (lineNum, colNum int, snippet string, matched bool) {
	if !caseInsensitive {
		idx := strings.Index(text, needle)
		if idx < 0 {
			return 0, 0, "", false
		}
		lineStart := strings.LastIndexByte(text[:idx], '\n') + 1
		lineEnd := strings.IndexByte(text[idx:], '\n')
		if lineEnd < 0 {
			lineEnd = len(text)
		} else {
			lineEnd += idx
		}
		lineNum = 1 + strings.Count(text[:lineStart], "\n")
		colNum = 1 + idx - lineStart
		return lineNum, colNum, boundSnippet(text[lineStart:lineEnd], 256), true
	}

	if strings.IndexByte(normNeedle, '\n') >= 0 {
		normText := normalizeBytesDeterministic([]byte(text))
		idx := strings.Index(normText, normNeedle)
		if idx < 0 {
			return 0, 0, "", false
		}
		lineStart := strings.LastIndexByte(normText[:idx], '\n') + 1
		lineNum = 1 + strings.Count(normText[:lineStart], "\n")
		colNum = 1 + idx - lineStart
		return lineNum, colNum, boundSnippet(nthLine(text, lineNum), 256), true
	}

	offset := 0
	line := 1
	for offset <= len(text) {
		end := strings.IndexByte(text[offset:], '\n')
		var lineText string
		if end < 0 {
			lineText = text[offset:]
		} else {
			lineText = text[offset : offset+end]
		}
		normLine := normalizeBytesDeterministic([]byte(lineText))
		if col := strings.Index(normLine, normNeedle); col >= 0 {
			return line, col + 1, boundSnippet(lineText, 256), true
		}
		if end < 0 {
			break
		}
		offset += end + 1
		line++
	}
	return 0, 0, "", false
}

func nthLine(text string, targetLine int) string {
	offset := 0
	line := 1
	for offset <= len(text) {
		end := strings.IndexByte(text[offset:], '\n')
		if line == targetLine {
			if end < 0 {
				return text[offset:]
			}
			return text[offset : offset+end]
		}
		if end < 0 {
			break
		}
		offset += end + 1
		line++
	}
	return ""
}

func boundSnippet(s string, maxBytes int) string {
	s = strings.TrimSuffix(s, "\r")
	if len(s) <= maxBytes {
		return strings.Clone(s)
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	if cut == 0 {
		cut = maxBytes
	}
	return strings.Clone(s[:cut])
}

// InspectPath returns classification and metadata (including owned text when
// ContentText) for one path after enforcing PathReadAuthorizer BEFORE checking state.
func (c *IncrementalContentIndex) InspectPath(ctx context.Context, scope metadata.Scope, p model.Path) (IndexedContentMetadata, PathIndexWatermark, bool, error) {
	startNs := int64(0)
	if c != nil && c.clock != nil {
		startNs = c.clock()
	}
	if err := c.authorizeOp(ctx, scope, PathIndexOpQuery); err != nil {
		if c != nil {
			c.recordTelemetry(observability.Query, err, startNs, false)
		}
		return IndexedContentMetadata{}, PathIndexWatermark{}, false, err
	}
	if p.Validate() != nil {
		err := metadata.ErrInvalidArgument
		c.recordTelemetry(observability.Query, err, startNs, false)
		return IndexedContentMetadata{}, PathIndexWatermark{}, false, err
	}
	allowed, err := c.pathAuth.AuthorizeSearchPath(ctx, scope, p)
	if err != nil {
		c.recordTelemetry(observability.Query, err, startNs, false)
		return IndexedContentMetadata{}, PathIndexWatermark{}, false, err
	}
	if !allowed {
		c.recordTelemetry(observability.Query, metadata.ErrPermissionDenied, startNs, false)
		return IndexedContentMetadata{}, PathIndexWatermark{}, false, metadata.ErrPermissionDenied
	}

	c.mu.RLock()
	wm := c.watermark
	e, ok := c.entries[string(p.Bytes())]
	c.mu.RUnlock()
	c.recordTelemetry(observability.Query, nil, startNs, wm.Fresh)
	if !ok {
		return IndexedContentMetadata{}, wm, false, nil
	}
	return e.toExported(true), wm, true, nil
}

// Stats returns privileged index classification and streaming counters.
func (c *IncrementalContentIndex) Stats(ctx context.Context, scope metadata.Scope) (ContentIndexStats, error) {
	if err := c.authorizeOp(ctx, scope, PathIndexOpWatermark); err != nil {
		return ContentIndexStats{}, err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ContentIndexStats{
		Watermark:        c.watermark,
		LiveFiles:        len(c.sortedEntries),
		TotalTextBytes:   c.totalTextBytes,
		TextFiles:        c.classCounts[ContentText],
		BinaryFiles:      c.classCounts[ContentBinary],
		TooLarge:         c.classCounts[ContentTooLarge],
		InvalidUTF8:      c.classCounts[ContentInvalidUTF8],
		Symlinks:         c.classCounts[ContentSymlink],
		TotalSyncs:       c.totalSyncs,
		ReusedBlobsTotal: c.reusedBlobsTotal,
		DecodedBlobs:     c.decodedBlobs,
	}, nil
}
