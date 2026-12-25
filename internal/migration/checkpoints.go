//go:build darwin || linux

package migration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/observability"
	"canopy.local/canopy/internal/storage/metadata"
)

const (
	ImportOpCheckpointRead  ImportOperation = "checkpoint_read"
	ImportOpCheckpointWrite ImportOperation = "checkpoint_write"
	ImportOpCatchup         ImportOperation = "catchup"

	checkpointLogMagic        = "CNPYCKPT"
	checkpointLogVersion      = uint16(1)
	checkpointHeaderSize      = 14 // magic(8) + version(2) + payloadLen(4)
	checkpointDigestSize      = 32
	maxCheckpointFileBytes    = 64 << 20
	maxCheckpointPayloadBytes = 64 << 10
	maxCheckpointEntries      = 10000
	maxSourceRefNameBytes     = 1024
)

// CheckpointLimits bounds durable watermark storage and catch-up batch polling.
type CheckpointLimits struct {
	MaxCheckpoints  int
	MaxLogBytes     int64
	MaxRecordBytes  int
	MaxBatchCommits int
	MaxPolls        int
}

// DefaultCheckpointLimits returns bounded finite checkpoint and catch-up limits.
func DefaultCheckpointLimits() CheckpointLimits {
	return CheckpointLimits{
		MaxCheckpoints:  1024,
		MaxLogBytes:     maxCheckpointFileBytes,
		MaxRecordBytes:  maxCheckpointPayloadBytes + checkpointHeaderSize + checkpointDigestSize,
		MaxBatchCommits: 256,
		MaxPolls:        128,
	}
}

func (l CheckpointLimits) validate() error {
	if l.MaxCheckpoints < 1 || l.MaxCheckpoints > maxCheckpointEntries ||
		l.MaxLogBytes <= 0 || l.MaxLogBytes > maxCheckpointFileBytes ||
		l.MaxRecordBytes <= checkpointHeaderSize+checkpointDigestSize ||
		l.MaxRecordBytes > maxCheckpointPayloadBytes+checkpointHeaderSize+checkpointDigestSize ||
		int64(l.MaxRecordBytes) > l.MaxLogBytes ||
		l.MaxBatchCommits < 1 || l.MaxBatchCommits > 4096 ||
		l.MaxPolls < 1 || l.MaxPolls > 4096 {
		return ErrImportInvalid
	}
	return nil
}

// IngestionWatermark records one durable monotonically fenced source position
// and its corresponding verified native publication identity.
type IngestionWatermark struct {
	Repository           [16]byte
	SourceRef            string
	Generation           uint64
	WatermarkSeq         uint64
	SourceTipSeq         uint64
	WatermarkCommit      SourceObjectRef
	NativeID             model.ChangesetID
	PublicationID        metadata.PublicationID
	EventID              metadata.EventID
	ObservedSourceUnixNs int64
	UpdatedUnixNs        int64
	BatchDigest          [32]byte
}

func validSourceRefName(ref string) bool {
	if len(ref) == 0 || len(ref) > maxSourceRefNameBytes || strings.TrimSpace(ref) != ref {
		return false
	}
	for i := 0; i < len(ref); i++ {
		if ref[i] < 0x20 || ref[i] == 0x7f {
			return false
		}
	}
	return true
}

func (w IngestionWatermark) Validate() error {
	if !validSourceRefName(w.SourceRef) ||
		w.Generation == 0 ||
		w.WatermarkSeq == 0 ||
		w.SourceTipSeq < w.WatermarkSeq ||
		w.WatermarkCommit.Validate() != nil ||
		w.WatermarkCommit.Kind != SourceKindCommit ||
		w.NativeID.Validate() != nil ||
		len(w.PublicationID) == 0 || len(w.PublicationID) > 4096 ||
		len(w.EventID) == 0 || len(w.EventID) > 4096 ||
		w.ObservedSourceUnixNs < 0 ||
		w.UpdatedUnixNs < 0 {
		return ErrImportInvalid
	}
	return nil
}

func cloneWatermark(w IngestionWatermark) IngestionWatermark {
	out := w
	out.WatermarkCommit = w.WatermarkCommit.Clone()
	return out
}

func checkpointKey(repo [16]byte, sourceRef string) string {
	return hex.EncodeToString(repo[:]) + ":" + sourceRef
}

func sourceRefsEqual(a, b SourceObjectRef) bool {
	return a.System == b.System &&
		a.Kind == b.Kind &&
		a.Algorithm == b.Algorithm &&
		bytes.Equal(a.OID, b.OID)
}

func watermarksMatchForReplay(a, b IngestionWatermark) bool {
	return a.Repository == b.Repository &&
		a.SourceRef == b.SourceRef &&
		a.Generation == b.Generation &&
		a.WatermarkSeq == b.WatermarkSeq &&
		sourceRefsEqual(a.WatermarkCommit, b.WatermarkCommit) &&
		a.NativeID == b.NativeID &&
		a.PublicationID == b.PublicationID &&
		a.EventID == b.EventID &&
		a.BatchDigest == b.BatchDigest
}

// CheckpointStore durably persists monotonically fenced ingestion watermarks in
// a locked private 0700 directory using checksummed append-only log frames.
type CheckpointStore struct {
	mu         sync.Mutex
	root       *os.Root
	lockFile   *os.File
	logFile    *os.File
	limits     CheckpointLimits
	syncFn     func(*os.File) error
	totalBytes int64
	tainted    error
	closed     bool
	watermarks map[string]IngestionWatermark
}

// OpenCheckpointStore opens or initializes a locked 0700 checkpoint directory
// and replays/verifies every persisted watermark frame.
func OpenCheckpointStore(dir string, limits CheckpointLimits) (*CheckpointStore, error) {
	return openCheckpointStore(dir, limits, nil)
}

func openCheckpointStore(dir string, limits CheckpointLimits, syncFn func(*os.File) error) (*CheckpointStore, error) {
	if dir == "" || limits.validate() != nil {
		return nil, ErrImportInvalid
	}
	dirFile, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, errors.Join(ErrImportUnavailable, err)
	}
	defer func() { _ = dirFile.Close() }()

	linfo, err := os.Lstat(dir)
	if err != nil {
		return nil, errors.Join(ErrImportUnavailable, err)
	}
	dinfo, err := dirFile.Stat()
	if err != nil {
		return nil, errors.Join(ErrImportUnavailable, err)
	}
	if !secureJournalInfo(linfo, os.ModeDir|0700, true) ||
		!secureJournalInfo(dinfo, os.ModeDir|0700, true) ||
		!os.SameFile(linfo, dinfo) {
		return nil, ErrImportInvalid
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.Join(ErrImportUnavailable, err)
	}
	cleanRoot := true
	defer func() {
		if cleanRoot {
			_ = root.Close()
		}
	}()

	dotInfo, err := root.Lstat(".")
	if err != nil || !secureJournalInfo(dotInfo, os.ModeDir|0700, true) || !os.SameFile(dinfo, dotInfo) {
		return nil, ErrImportInvalid
	}

	lockFile, newLock, err := openJournalFile(root, "CKPT.LOCK")
	if err != nil {
		return nil, err
	}
	cleanLock := true
	defer func() {
		if cleanLock {
			_ = lockFile.Close()
		}
	}()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(ErrImportConflict, err)
	}
	if newLock {
		if err := dirFile.Sync(); err != nil {
			return nil, errors.Join(ErrImportUnavailable, err)
		}
	}

	logFile, newLog, err := openJournalFile(root, "checkpoints.log")
	if err != nil {
		return nil, err
	}
	cleanLog := true
	defer func() {
		if cleanLog {
			_ = logFile.Close()
		}
	}()
	if newLog {
		if err := dirFile.Sync(); err != nil {
			return nil, errors.Join(ErrImportUnavailable, err)
		}
	}

	cs := &CheckpointStore{
		root:       root,
		lockFile:   lockFile,
		logFile:    logFile,
		limits:     limits,
		syncFn:     syncFn,
		watermarks: make(map[string]IngestionWatermark),
	}
	if err := cs.replay(); err != nil {
		return nil, err
	}
	cleanRoot, cleanLock, cleanLog = false, false, false
	return cs, nil
}

// Close releases file handles and the exclusive directory lock cleanly.
func (s *CheckpointStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var errs []error
	if s.logFile != nil {
		errs = append(errs, s.logFile.Close())
	}
	if s.lockFile != nil {
		_ = syscall.Flock(int(s.lockFile.Fd()), syscall.LOCK_UN)
		errs = append(errs, s.lockFile.Close())
	}
	if s.root != nil {
		errs = append(errs, s.root.Close())
	}
	return errors.Join(errs...)
}

// GetWatermark returns the latest durable watermark for (repo, sourceRef).
func (s *CheckpointStore) GetWatermark(repo [16]byte, sourceRef string) (IngestionWatermark, bool, error) {
	if s == nil || !validSourceRefName(sourceRef) {
		return IngestionWatermark{}, false, ErrImportInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return IngestionWatermark{}, false, ErrImportInvalid
	}
	if s.tainted != nil {
		return IngestionWatermark{}, false, s.tainted
	}
	wm, ok := s.watermarks[checkpointKey(repo, sourceRef)]
	if !ok {
		return IngestionWatermark{}, false, nil
	}
	return cloneWatermark(wm), true, nil
}

// AdvanceWatermark atomically checks generation/sequence monotonicity and
// appends a checksummed, fsynced checkpoint record.
func (s *CheckpointStore) AdvanceWatermark(next IngestionWatermark) (IngestionWatermark, error) {
	if s == nil {
		return IngestionWatermark{}, ErrImportInvalid
	}
	if err := next.Validate(); err != nil {
		return IngestionWatermark{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return IngestionWatermark{}, ErrImportInvalid
	}
	if s.tainted != nil {
		return IngestionWatermark{}, s.tainted
	}

	key := checkpointKey(next.Repository, next.SourceRef)
	prev, exists := s.watermarks[key]
	if exists {
		if watermarksMatchForReplay(prev, next) {
			return cloneWatermark(prev), nil
		}
		if prev.Generation == math.MaxUint64 || prev.WatermarkSeq == math.MaxUint64 {
			return IngestionWatermark{}, ErrImportLimit
		}
		if next.Generation != prev.Generation+1 || next.WatermarkSeq <= prev.WatermarkSeq {
			return IngestionWatermark{}, ErrImportConflict
		}
	} else {
		if len(s.watermarks) >= s.limits.MaxCheckpoints {
			return IngestionWatermark{}, ErrImportLimit
		}
		if next.Generation != 1 {
			return IngestionWatermark{}, ErrImportConflict
		}
	}

	payload := encodeCheckpointRecord(next)
	if len(payload) > maxCheckpointPayloadBytes {
		return IngestionWatermark{}, ErrImportLimit
	}
	frameSize := int64(checkpointHeaderSize) + int64(len(payload)) + checkpointDigestSize
	if frameSize > int64(s.limits.MaxRecordBytes) || s.totalBytes+frameSize > s.limits.MaxLogBytes {
		return IngestionWatermark{}, ErrImportLimit
	}

	var hdr [checkpointHeaderSize]byte
	copy(hdr[:8], checkpointLogMagic)
	binary.BigEndian.PutUint16(hdr[8:10], checkpointLogVersion)
	binary.BigEndian.PutUint32(hdr[10:14], uint32(len(payload)))
	h := sha256.New()
	h.Write(hdr[:])
	h.Write(payload)
	digest := h.Sum(nil)

	frame := make([]byte, 0, int(frameSize))
	frame = append(frame, hdr[:]...)
	frame = append(frame, payload...)
	frame = append(frame, digest...)

	prevOffset := s.totalBytes
	if _, err := s.logFile.Seek(prevOffset, io.SeekStart); err != nil {
		return IngestionWatermark{}, errors.Join(ErrImportUnavailable, err)
	}
	if err := importWriteAll(s.logFile, frame); err != nil {
		s.rollbackAppend(prevOffset)
		return IngestionWatermark{}, errors.Join(ErrImportOutcomeUnknown, err, s.tainted)
	}
	if err := s.syncLocked(); err != nil {
		s.rollbackAppend(prevOffset)
		return IngestionWatermark{}, errors.Join(ErrImportOutcomeUnknown, err, s.tainted)
	}
	s.totalBytes = prevOffset + frameSize
	stored := cloneWatermark(next)
	s.watermarks[key] = stored
	return cloneWatermark(stored), nil
}

func (s *CheckpointStore) syncLocked() error {
	if s.syncFn != nil {
		return s.syncFn(s.logFile)
	}
	return s.logFile.Sync()
}

func (s *CheckpointStore) rollbackAppend(prev int64) {
	truncErr := s.logFile.Truncate(prev)
	syncErr := s.syncLocked()
	_, seekErr := s.logFile.Seek(prev, io.SeekStart)
	if truncErr != nil || syncErr != nil || seekErr != nil {
		s.tainted = ErrImportCorrupt
	}
}

func (s *CheckpointStore) replay() error {
	info, err := s.logFile.Stat()
	if err != nil {
		return errors.Join(ErrImportUnavailable, err)
	}
	if info.Size() > s.limits.MaxLogBytes {
		return ErrImportLimit
	}
	if _, err := s.logFile.Seek(0, io.SeekStart); err != nil {
		return errors.Join(ErrImportUnavailable, err)
	}
	var offset int64
	for offset < info.Size() {
		var hdr [checkpointHeaderSize]byte
		if _, err := io.ReadFull(s.logFile, hdr[:]); err != nil {
			return ErrImportCorrupt
		}
		if string(hdr[:8]) != checkpointLogMagic {
			return ErrImportCorrupt
		}
		ver := binary.BigEndian.Uint16(hdr[8:10])
		plen := binary.BigEndian.Uint32(hdr[10:14])
		frameSize := int64(checkpointHeaderSize) + int64(plen) + checkpointDigestSize
		if ver != checkpointLogVersion || int(plen) > maxCheckpointPayloadBytes ||
			frameSize > int64(s.limits.MaxRecordBytes) || offset+frameSize > info.Size() {
			return ErrImportCorrupt
		}
		buf := make([]byte, int(plen)+checkpointDigestSize)
		if _, err := io.ReadFull(s.logFile, buf); err != nil {
			return ErrImportCorrupt
		}
		h := sha256.New()
		h.Write(hdr[:])
		h.Write(buf[:plen])
		if !bytes.Equal(buf[plen:], h.Sum(nil)) {
			return ErrImportCorrupt
		}
		rec, err := decodeCheckpointRecord(buf[:plen])
		if err != nil {
			return ErrImportCorrupt
		}
		key := checkpointKey(rec.Repository, rec.SourceRef)
		if prev, exists := s.watermarks[key]; exists {
			if rec.Generation != prev.Generation+1 || rec.WatermarkSeq <= prev.WatermarkSeq {
				return ErrImportCorrupt
			}
		} else {
			if len(s.watermarks) >= s.limits.MaxCheckpoints || rec.Generation != 1 {
				return ErrImportCorrupt
			}
		}
		s.watermarks[key] = rec
		offset += frameSize
	}
	s.totalBytes = offset
	return nil
}

// IncrementalSourceCommit pairs one monotonic positive source sequence number
// with the commit task to be imported.
type IncrementalSourceCommit struct {
	Seq  uint64
	Task ImportCommitTask
}

// SourceTailBatch describes one bounded page of source changes returned after a watermark.
type SourceTailBatch struct {
	SourceTipSeq        uint64
	SourceTipCommit     *SourceObjectRef
	SourceHeadUnixNanos int64
	Commits             []IncrementalSourceCommit
	HasMore             bool
}

// IncrementalSourceFeed reads accepted source changes strictly beyond a durable watermark.
type IncrementalSourceFeed interface {
	FetchAfter(ctx context.Context, repo [16]byte, sourceRef string, afterSeq uint64, watermarkCommit *SourceObjectRef, limit int) (SourceTailBatch, error)
}

// CatchupLagMetrics summarizes durable watermark progress, commit/time lag, and recovery counters.
type CatchupLagMetrics struct {
	Repository              [16]byte
	SourceRef               string
	Generation              uint64
	WatermarkSeq            uint64
	SourceTipSeq            uint64
	CommitLag               uint64
	WatermarkAgeMillis      int64
	HeadLagMillis           int64
	ClockSkewOrRegressed    bool
	BatchesProcessed        uint64
	CommitsAccepted         uint64
	CommitsImported         uint64
	CommitsSkippedDuplicate uint64
	CommitsPartialRecovered uint64
	CheckpointAdvances      uint64
	Failures                uint64
}

// CatchupBatchResult summarizes one CatchupOnce or Tail execution.
type CatchupBatchResult struct {
	Watermark    IngestionWatermark
	BatchCommits int
	HasMore      bool
	CaughtUp     bool
	Metrics      CatchupLagMetrics
}

// CatchupConfig configures resumable watermark-backed catch-up and tailing.
type CatchupConfig struct {
	Repository  [16]byte
	SourceRef   string
	Auth        ImportAuthorizer
	Feed        IncrementalSourceFeed
	Scheduler   *ImportScheduler
	Mappings    MappingRecorder
	Publisher   ChangesetPublisher
	Checkpoints *CheckpointStore
	Recorder    *observability.Recorder
	Limits      CheckpointLimits
	Clock       func() int64
}

// IncrementalCatchup resumes ingestion from durable watermarks, processes new
// and retried commits idempotently without duplicating effects or skipping
// accepted commits, and tracks lag metrics.
type IncrementalCatchup struct {
	repo        [16]byte
	sourceRef   string
	auth        ImportAuthorizer
	feed        IncrementalSourceFeed
	scheduler   *ImportScheduler
	mappings    MappingRecorder
	publisher   ChangesetPublisher
	checkpoints *CheckpointStore
	recorder    *observability.Recorder
	limits      CheckpointLimits
	clock       func() int64

	mu                 sync.Mutex
	running            bool
	lastTipSeq         uint64
	lastObservedUnixNs int64
	batchesProcessed   uint64
	commitsAccepted    uint64
	commitsImported    uint64
	commitsSkippedDup  uint64
	commitsRecovered   uint64
	checkpointAdvances uint64
	failures           uint64
}

// NewIncrementalCatchup validates dependencies and builds a bounded catch-up coordinator.
func NewIncrementalCatchup(cfg CatchupConfig) (*IncrementalCatchup, error) {
	if !validSourceRefName(cfg.SourceRef) ||
		importNilDep(cfg.Auth) ||
		importNilDep(cfg.Feed) ||
		cfg.Scheduler == nil ||
		cfg.Checkpoints == nil ||
		cfg.Limits.validate() != nil {
		return nil, ErrImportInvalid
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() int64 { return time.Now().UnixNano() }
	}
	return &IncrementalCatchup{
		repo:        cfg.Repository,
		sourceRef:   cfg.SourceRef,
		auth:        cfg.Auth,
		feed:        cfg.Feed,
		scheduler:   cfg.Scheduler,
		mappings:    cfg.Mappings,
		publisher:   cfg.Publisher,
		checkpoints: cfg.Checkpoints,
		recorder:    cfg.Recorder,
		limits:      cfg.Limits,
		clock:       clk,
	}, nil
}

// CatchupOnce fetches up to MaxBatchCommits after the durable watermark, runs
// idempotent parent-causal import, and advances the durable watermark only over
// the strictly contiguous verified-acknowledged prefix.
func (c *IncrementalCatchup) CatchupOnce(ctx context.Context, scope metadata.Scope) (CatchupBatchResult, error) {
	if c == nil || ctx == nil {
		return CatchupBatchResult{}, ErrImportInvalid
	}
	if err := ctx.Err(); err != nil {
		return CatchupBatchResult{}, err
	}
	if scope.Repository != c.repo || len(scope.Principal) == 0 || len(scope.Session) == 0 {
		return CatchupBatchResult{}, ErrImportUnauthorized
	}
	if err := c.authorize(ctx, scope, ImportOpCatchup); err != nil {
		return CatchupBatchResult{}, err
	}
	if err := c.authorize(ctx, scope, ImportOpCheckpointRead); err != nil {
		return CatchupBatchResult{}, err
	}

	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return CatchupBatchResult{}, ErrImportConflict
	}
	c.running = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.running = false
		c.mu.Unlock()
	}()

	startNs := c.clock()
	res, err := c.runOnceLocked(ctx, scope)
	c.recordTelemetry(err, startNs, c.clock(), res.Metrics.CommitLag == 0 && !res.HasMore)
	return res, err
}

// Tail executes bounded CatchupOnce cycles (up to Limits.MaxPolls) until
// caught up or an error occurs, returning ErrImportLimit if MaxPolls is
// exhausted before catching up.
func (c *IncrementalCatchup) Tail(ctx context.Context, scope metadata.Scope) (CatchupBatchResult, error) {
	if c == nil || ctx == nil {
		return CatchupBatchResult{}, ErrImportInvalid
	}
	var last CatchupBatchResult
	for poll := 0; poll < c.limits.MaxPolls; poll++ {
		if err := ctx.Err(); err != nil {
			return last, err
		}
		res, err := c.CatchupOnce(ctx, scope)
		last = res
		if err != nil {
			return last, err
		}
		if res.CaughtUp || (!res.HasMore && res.BatchCommits == 0) {
			return last, nil
		}
	}
	return last, ErrImportLimit
}

// Metrics returns a point-in-time lag and catch-up counter snapshot.
func (c *IncrementalCatchup) Metrics(ctx context.Context, scope metadata.Scope) (CatchupLagMetrics, error) {
	if c == nil || ctx == nil {
		return CatchupLagMetrics{}, ErrImportInvalid
	}
	if err := ctx.Err(); err != nil {
		return CatchupLagMetrics{}, err
	}
	if scope.Repository != c.repo || len(scope.Principal) == 0 || len(scope.Session) == 0 {
		return CatchupLagMetrics{}, ErrImportUnauthorized
	}
	if err := c.authorize(ctx, scope, ImportOpCheckpointRead); err != nil {
		return CatchupLagMetrics{}, err
	}
	wm, _, err := c.checkpoints.GetWatermark(c.repo, c.sourceRef)
	if err != nil {
		return CatchupLagMetrics{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.computeMetricsLocked(wm), nil
}

func (c *IncrementalCatchup) runOnceLocked(ctx context.Context, scope metadata.Scope) (CatchupBatchResult, error) {
	fail := func(err error, wm IngestionWatermark, hasMore bool) (CatchupBatchResult, error) {
		c.mu.Lock()
		c.failures++
		m := c.computeMetricsLocked(wm)
		c.mu.Unlock()
		return CatchupBatchResult{Watermark: wm, HasMore: hasMore, Metrics: m}, err
	}

	prev, hasPrev, err := c.checkpoints.GetWatermark(c.repo, c.sourceRef)
	if err != nil {
		return fail(err, IngestionWatermark{}, false)
	}
	var wmCommitPtr *SourceObjectRef
	if hasPrev {
		cp := prev.WatermarkCommit.Clone()
		wmCommitPtr = &cp
	}

	batch, err := c.feed.FetchAfter(ctx, c.repo, c.sourceRef, prev.WatermarkSeq, wmCommitPtr, c.limits.MaxBatchCommits)
	if err != nil {
		return fail(classifyImportErr(err, ErrImportUnavailable), prev, false)
	}
	if len(batch.Commits) > c.limits.MaxBatchCommits {
		return fail(ErrImportLimit, prev, batch.HasMore)
	}
	if batch.SourceTipCommit != nil {
		if batch.SourceTipCommit.Validate() != nil || batch.SourceTipCommit.Kind != SourceKindCommit {
			return fail(ErrImportInvalid, prev, batch.HasMore)
		}
	}
	if batch.SourceHeadUnixNanos < 0 || batch.SourceTipSeq < prev.WatermarkSeq {
		return fail(ErrImportConflict, prev, batch.HasMore)
	}
	var maxBatchSeq uint64
	for _, entry := range batch.Commits {
		if entry.Seq > maxBatchSeq {
			maxBatchSeq = entry.Seq
		}
	}
	effectiveTip := batch.SourceTipSeq
	if maxBatchSeq > effectiveTip {
		effectiveTip = maxBatchSeq
	}
	c.mu.Lock()
	if effectiveTip > c.lastTipSeq {
		c.lastTipSeq = effectiveTip
	}
	if batch.SourceHeadUnixNanos > c.lastObservedUnixNs {
		c.lastObservedUnixNs = batch.SourceHeadUnixNanos
	}
	c.mu.Unlock()

	ordered := append([]IncrementalSourceCommit(nil), batch.Commits...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return ordered[i].Seq < ordered[j].Seq
	})

	type pendingCatchupItem struct {
		commit   IncrementalSourceCommit
		wasAcked bool
	}

	if hasPrev && (prev.WatermarkSeq == math.MaxUint64 || prev.Generation == math.MaxUint64) {
		return fail(ErrImportLimit, prev, batch.HasMore)
	}

	dedupedNew := make([]pendingCatchupItem, 0, len(ordered))
	seenInBatch := make(map[uint64][32]byte, len(ordered))
	seenSourceOID := make(map[string]uint64, len(ordered))
	expectedNextSeq := prev.WatermarkSeq + 1
	var skippedDup, partialRec, acceptedNew uint64
	needDrain := false

	for _, entry := range ordered {
		if entry.Seq == 0 || entry.Task.Scope.Repository != c.repo || entry.Task.Source.Kind != SourceKindCommit {
			return fail(ErrImportInvalid, prev, batch.HasMore)
		}
		if entry.Task.Scope != scope {
			return fail(ErrImportUnauthorized, prev, batch.HasMore)
		}
		cloned, err := validateAndCloneTask(entry.Task, c.scheduler.limits)
		if err != nil {
			return fail(err, prev, batch.HasMore)
		}
		td := computeTaskDigest(cloned)
		oidKey := sourceKey(c.repo, cloned.Source)

		if prevDigest, dupSeq := seenInBatch[entry.Seq]; dupSeq {
			if prevDigest != td {
				return fail(ErrImportConflict, prev, batch.HasMore)
			}
			skippedDup++
			continue
		}
		if priorSeq, dupOID := seenSourceOID[oidKey]; dupOID && priorSeq != entry.Seq {
			return fail(ErrImportConflict, prev, batch.HasMore)
		}
		seenInBatch[entry.Seq] = td
		seenSourceOID[oidKey] = entry.Seq

		if entry.Seq <= prev.WatermarkSeq {
			// Replayed watermark commit must match the exact watermarked source commit.
			if hasPrev && entry.Seq == prev.WatermarkSeq && !sourceRefsEqual(cloned.Source, prev.WatermarkCommit) {
				return fail(ErrImportConflict, prev, batch.HasMore)
			}
			// Duplicate commit at/below watermark must match already-committed durable state;
			// never silently skip an unimported or altered source commit.
			if err := c.verifyAlreadyCommitted(ctx, cloned); err != nil {
				return fail(err, prev, batch.HasMore)
			}
			if !c.scheduler.IsAcknowledged(c.repo, cloned.Source) {
				if err := c.scheduler.EnqueueCommit(ctx, entry.Task); err != nil {
					return fail(err, prev, batch.HasMore)
				}
				needDrain = true
			}
			skippedDup++
			continue
		}
		if entry.Seq != expectedNextSeq {
			return fail(ErrImportMissingParent, prev, batch.HasMore)
		}
		if expectedNextSeq == math.MaxUint64 {
			return fail(ErrImportLimit, prev, batch.HasMore)
		}
		expectedNextSeq++

		if c.scheduler.IsAcknowledged(c.repo, cloned.Source) {
			if err := c.scheduler.EnqueueCommit(ctx, entry.Task); err != nil {
				return fail(err, prev, batch.HasMore)
			}
			skippedDup++
			dedupedNew = append(dedupedNew, pendingCatchupItem{
				commit:   IncrementalSourceCommit{Seq: entry.Seq, Task: cloned},
				wasAcked: true,
			})
			continue
		}

		recovered, err := c.isPartiallyImported(ctx, cloned)
		if err != nil {
			return fail(err, prev, batch.HasMore)
		}
		if recovered {
			partialRec++
		} else {
			acceptedNew++
		}
		if err := c.scheduler.EnqueueCommit(ctx, entry.Task); err != nil {
			return fail(err, prev, batch.HasMore)
		}
		needDrain = true
		dedupedNew = append(dedupedNew, pendingCatchupItem{
			commit:   IncrementalSourceCommit{Seq: entry.Seq, Task: cloned},
			wasAcked: false,
		})
	}

	var drainErr error
	if needDrain || len(dedupedNew) > 0 {
		drainErr = c.scheduler.Drain(ctx)
	}

	// Verify strictly contiguous acknowledged prefix (never skip over an unacked commit).
	acks := make(map[string]AcknowledgedCommit)
	for _, a := range c.scheduler.Acknowledged() {
		acks[sourceKey(a.Repository, a.Source)] = a
	}
	var prefixEnd *IncrementalSourceCommit
	var prefixAck AcknowledgedCommit
	var newlyImported uint64
	h := sha256.New()
	h.Write([]byte("CANOPY\x00CHECKPOINT-BATCH\x00V1\x00"))
	h.Write(c.repo[:])
	_, _ = h.Write([]byte(c.sourceRef))
	for i := range dedupedNew {
		item := &dedupedNew[i]
		ack, ok := acks[sourceKey(c.repo, item.commit.Task.Source)]
		if !ok || ack.NativeID.Validate() != nil || ack.PublicationID == "" || ack.EventID == "" {
			break
		}
		if !importNilDep(c.publisher) {
			pub, pubErr := c.publisher.GetPublication(ctx, scope, ack.NativeID)
			if pubErr != nil || pub.Repository != c.repo || pub.Changeset != ack.NativeID {
				break
			}
		}
		if !importNilDep(c.mappings) {
			m, mapErr := c.mappings.GetBySource(ctx, c.repo, item.commit.Task.Source)
			if mapErr != nil || m.NativeID != ack.NativeID.TypedID() {
				break
			}
		}
		if !item.wasAcked {
			newlyImported++
		}
		h.Write(binary.BigEndian.AppendUint64(nil, item.commit.Seq))
		h.Write(item.commit.Task.Source.OID)
		prefixEnd = &item.commit
		prefixAck = ack
	}

	curWM := prev
	var advanced uint64
	if prefixEnd != nil && prefixEnd.Seq > prev.WatermarkSeq {
		if err := c.authorize(ctx, scope, ImportOpCheckpointWrite); err != nil {
			if drainErr != nil {
				return fail(errors.Join(drainErr, err), curWM, batch.HasMore)
			}
			return fail(err, curWM, batch.HasMore)
		}
		nowNs := c.clock()
		if nowNs < 0 {
			nowNs = 0
		}
		tip := effectiveTip
		if prefixEnd.Seq > tip {
			tip = prefixEnd.Seq
		}
		var batchDigest [32]byte
		copy(batchDigest[:], h.Sum(nil))
		nextWM := IngestionWatermark{
			Repository:           c.repo,
			SourceRef:            c.sourceRef,
			Generation:           prev.Generation + 1,
			WatermarkSeq:         prefixEnd.Seq,
			SourceTipSeq:         tip,
			WatermarkCommit:      prefixEnd.Task.Source.Clone(),
			NativeID:             prefixAck.NativeID,
			PublicationID:        prefixAck.PublicationID,
			EventID:              prefixAck.EventID,
			ObservedSourceUnixNs: batch.SourceHeadUnixNanos,
			UpdatedUnixNs:        nowNs,
			BatchDigest:          batchDigest,
		}
		stored, advErr := c.checkpoints.AdvanceWatermark(nextWM)
		if advErr != nil {
			if drainErr != nil {
				return fail(errors.Join(drainErr, advErr), curWM, batch.HasMore)
			}
			return fail(advErr, curWM, batch.HasMore)
		}
		curWM = stored
		advanced = 1
	}

	c.mu.Lock()
	if drainErr == nil {
		c.batchesProcessed++
	}
	c.commitsAccepted += acceptedNew
	c.commitsImported += newlyImported
	c.commitsSkippedDup += skippedDup
	c.commitsRecovered += partialRec
	c.checkpointAdvances += advanced
	c.mu.Unlock()

	if drainErr != nil {
		return fail(drainErr, curWM, batch.HasMore)
	}
	if !batch.HasMore && effectiveTip > curWM.WatermarkSeq {
		return fail(ErrImportMissingParent, curWM, false)
	}
	if !batch.HasMore && batch.SourceTipCommit != nil && curWM.WatermarkSeq > 0 && effectiveTip == curWM.WatermarkSeq &&
		!sourceRefsEqual(*batch.SourceTipCommit, curWM.WatermarkCommit) {
		return fail(ErrImportConflict, curWM, false)
	}

	c.mu.Lock()
	m := c.computeMetricsLocked(curWM)
	c.mu.Unlock()

	return CatchupBatchResult{
		Watermark:    curWM,
		BatchCommits: len(ordered),
		HasMore:      batch.HasMore,
		CaughtUp:     !batch.HasMore && m.CommitLag == 0,
		Metrics:      m,
	}, nil
}

func (c *IncrementalCatchup) verifyAlreadyCommitted(ctx context.Context, task ImportCommitTask) error {
	if c.scheduler.IsAcknowledged(c.repo, task.Source) {
		return c.scheduler.EnqueueCommit(ctx, task)
	}
	if !importNilDep(c.mappings) && !importNilDep(c.publisher) {
		m, err := c.mappings.GetBySource(ctx, c.repo, task.Source)
		if err != nil {
			if errors.Is(err, ErrMappingNotFound) {
				return ErrImportMissingParent
			}
			return classifyImportErr(err, ErrImportUnavailable)
		}
		csID, err := model.NewChangesetID(m.NativeID)
		if err != nil {
			return ErrImportCorrupt
		}
		pub, err := c.publisher.GetPublication(ctx, task.Scope, csID)
		if err != nil {
			return classifyImportErr(err, ErrImportMissingParent)
		}
		if pub.Repository != c.repo || pub.Changeset != csID {
			return ErrImportCorrupt
		}
		return nil
	}
	return ErrImportMissingParent
}

func (c *IncrementalCatchup) isPartiallyImported(ctx context.Context, task ImportCommitTask) (bool, error) {
	if importNilDep(c.mappings) {
		return false, nil
	}
	m, err := c.mappings.GetBySource(ctx, c.repo, task.Source)
	if errors.Is(err, ErrMappingNotFound) {
		return false, nil
	}
	if err != nil {
		return false, classifyImportErr(err, ErrImportUnavailable)
	}
	if m.Repository != c.repo {
		return false, ErrImportCorrupt
	}
	if !importNilDep(c.publisher) {
		csID, err := model.NewChangesetID(m.NativeID)
		if err != nil {
			return false, ErrImportCorrupt
		}
		if _, err := c.publisher.GetPublication(ctx, task.Scope, csID); err != nil {
			if errors.Is(err, metadata.ErrNotFound) {
				return false, ErrImportCorrupt
			}
			return false, classifyImportErr(err, ErrImportUnavailable)
		}
	}
	return true, nil
}

func (c *IncrementalCatchup) computeMetricsLocked(wm IngestionWatermark) CatchupLagMetrics {
	tip := c.lastTipSeq
	if wm.SourceTipSeq > tip {
		tip = wm.SourceTipSeq
	}
	if wm.WatermarkSeq > tip {
		tip = wm.WatermarkSeq
	}
	var commitLag uint64
	if tip > wm.WatermarkSeq {
		commitLag = tip - wm.WatermarkSeq
	}

	nowNs := c.clock()
	var skew bool
	var wmAgeMs, headLagMs int64
	if wm.UpdatedUnixNs > 0 {
		if nowNs < wm.UpdatedUnixNs {
			skew = true
		} else {
			wmAgeMs = (nowNs - wm.UpdatedUnixNs) / int64(time.Millisecond)
		}
	}
	obsNs := c.lastObservedUnixNs
	if wm.ObservedSourceUnixNs > obsNs {
		obsNs = wm.ObservedSourceUnixNs
	}
	if obsNs > 0 {
		if nowNs < obsNs {
			skew = true
		} else {
			headLagMs = (nowNs - obsNs) / int64(time.Millisecond)
		}
	}

	return CatchupLagMetrics{
		Repository:              c.repo,
		SourceRef:               c.sourceRef,
		Generation:              wm.Generation,
		WatermarkSeq:            wm.WatermarkSeq,
		SourceTipSeq:            tip,
		CommitLag:               commitLag,
		WatermarkAgeMillis:      wmAgeMs,
		HeadLagMillis:           headLagMs,
		ClockSkewOrRegressed:    skew,
		BatchesProcessed:        c.batchesProcessed,
		CommitsAccepted:         c.commitsAccepted,
		CommitsImported:         c.commitsImported,
		CommitsSkippedDuplicate: c.commitsSkippedDup,
		CommitsPartialRecovered: c.commitsRecovered,
		CheckpointAdvances:      c.checkpointAdvances,
		Failures:                c.failures,
	}
}

func (c *IncrementalCatchup) authorize(ctx context.Context, scope metadata.Scope, op ImportOperation) error {
	if err := c.auth.AuthorizeImport(ctx, scope, op); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return errors.Join(ErrImportUnauthorized, err)
	}
	return nil
}

func (c *IncrementalCatchup) recordTelemetry(err error, startNs, endNs int64, caughtUp bool) {
	if c.recorder == nil {
		return
	}
	var dur time.Duration
	if endNs >= startNs {
		dur = time.Duration(endNs - startNs)
	}
	outcome := observabilityOutcomeForImportErr(err)
	_ = c.recorder.Record(observability.Migration, observability.Migrate, outcome, dur, nil)
	if err != nil {
		_ = c.recorder.SetHealth(observability.Migration, observability.Degraded)
	} else if caughtUp {
		_ = c.recorder.SetHealth(observability.Migration, observability.Healthy)
	}
}

func observabilityOutcomeForImportErr(err error) observability.Outcome {
	switch {
	case err == nil:
		return observability.Success
	case errors.Is(err, ErrImportUnauthorized), errors.Is(err, metadata.ErrPermissionDenied):
		return observability.PermissionDenied
	case errors.Is(err, ErrImportConflict), errors.Is(err, metadata.ErrConflict):
		return observability.Conflict
	case errors.Is(err, ErrImportCorrupt), errors.Is(err, metadata.ErrCorruptData):
		return observability.CorruptData
	case errors.Is(err, ErrImportInvalid), errors.Is(err, metadata.ErrInvalidArgument):
		return observability.InvalidArgument
	case errors.Is(err, ErrImportMissingParent), errors.Is(err, ErrImportCycle), errors.Is(err, metadata.ErrFailedPrecondition):
		return observability.FailedPrecondition
	case errors.Is(err, ErrImportLimit), errors.Is(err, metadata.ErrResourceExhausted):
		return observability.ResourceExhausted
	case errors.Is(err, context.DeadlineExceeded):
		return observability.DeadlineExceeded
	default:
		return observability.Unavailable
	}
}

func encodeCheckpointRecord(w IngestionWatermark) []byte {
	nativeRaw, _ := w.NativeID.TypedID().MarshalBinary()
	b := make([]byte, 0, 256)
	b = append(b, w.Repository[:]...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(w.SourceRef)))
	b = append(b, w.SourceRef...)
	b = binary.BigEndian.AppendUint64(b, w.Generation)
	b = binary.BigEndian.AppendUint64(b, w.WatermarkSeq)
	b = binary.BigEndian.AppendUint64(b, w.SourceTipSeq)
	b = binary.BigEndian.AppendUint32(b, uint32(len(w.WatermarkCommit.System)))
	b = append(b, w.WatermarkCommit.System...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(w.WatermarkCommit.Kind)))
	b = append(b, w.WatermarkCommit.Kind...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(w.WatermarkCommit.Algorithm)))
	b = append(b, w.WatermarkCommit.Algorithm...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(w.WatermarkCommit.OID)))
	b = append(b, w.WatermarkCommit.OID...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(nativeRaw)))
	b = append(b, nativeRaw...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(w.PublicationID)))
	b = append(b, w.PublicationID...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(w.EventID)))
	b = append(b, w.EventID...)
	b = binary.BigEndian.AppendUint64(b, uint64(w.ObservedSourceUnixNs))
	b = binary.BigEndian.AppendUint64(b, uint64(w.UpdatedUnixNs))
	b = append(b, w.BatchDigest[:]...)
	return b
}

func decodeCheckpointRecord(raw []byte) (IngestionWatermark, error) {
	pos := 0
	readU32 := func() (uint32, error) {
		if pos+4 > len(raw) {
			return 0, ErrImportCorrupt
		}
		v := binary.BigEndian.Uint32(raw[pos : pos+4])
		pos += 4
		return v, nil
	}
	readU64 := func() (uint64, error) {
		if pos+8 > len(raw) {
			return 0, ErrImportCorrupt
		}
		v := binary.BigEndian.Uint64(raw[pos : pos+8])
		pos += 8
		return v, nil
	}
	readBytes := func(maxLen uint32) ([]byte, error) {
		n, err := readU32()
		if err != nil || n > maxLen || pos+int(n) > len(raw) {
			return nil, ErrImportCorrupt
		}
		out := bytes.Clone(raw[pos : pos+int(n)])
		pos += int(n)
		return out, nil
	}

	var w IngestionWatermark
	if pos+16 > len(raw) {
		return IngestionWatermark{}, ErrImportCorrupt
	}
	copy(w.Repository[:], raw[pos:pos+16])
	pos += 16

	refRaw, err := readBytes(maxSourceRefNameBytes)
	if err != nil {
		return IngestionWatermark{}, err
	}
	w.SourceRef = string(refRaw)
	if w.Generation, err = readU64(); err != nil {
		return IngestionWatermark{}, err
	}
	if w.WatermarkSeq, err = readU64(); err != nil {
		return IngestionWatermark{}, err
	}
	if w.SourceTipSeq, err = readU64(); err != nil {
		return IngestionWatermark{}, err
	}

	sysRaw, err := readBytes(maxSourceSystemBytes)
	if err != nil {
		return IngestionWatermark{}, err
	}
	kindRaw, err := readBytes(32)
	if err != nil {
		return IngestionWatermark{}, err
	}
	algoRaw, err := readBytes(32)
	if err != nil {
		return IngestionWatermark{}, err
	}
	oidRaw, err := readBytes(64)
	if err != nil {
		return IngestionWatermark{}, err
	}
	w.WatermarkCommit = SourceObjectRef{
		System:    string(sysRaw),
		Kind:      SourceObjectKind(kindRaw),
		Algorithm: SourceHashAlgorithm(algoRaw),
		OID:       oidRaw,
	}

	natRaw, err := readBytes(64)
	if err != nil {
		return IngestionWatermark{}, err
	}
	if w.NativeID, err = model.ParseChangesetID(natRaw); err != nil {
		return IngestionWatermark{}, ErrImportCorrupt
	}
	pubRaw, err := readBytes(4096)
	if err != nil {
		return IngestionWatermark{}, err
	}
	w.PublicationID = metadata.PublicationID(pubRaw)
	evtRaw, err := readBytes(4096)
	if err != nil {
		return IngestionWatermark{}, err
	}
	w.EventID = metadata.EventID(evtRaw)

	obsU, err := readU64()
	if err != nil {
		return IngestionWatermark{}, err
	}
	updU, err := readU64()
	if err != nil {
		return IngestionWatermark{}, err
	}
	w.ObservedSourceUnixNs = int64(obsU)
	w.UpdatedUnixNs = int64(updU)
	if pos+32 != len(raw) {
		return IngestionWatermark{}, ErrImportCorrupt
	}
	copy(w.BatchDigest[:], raw[pos:pos+32])
	if err := w.Validate(); err != nil {
		return IngestionWatermark{}, ErrImportCorrupt
	}
	return w, nil
}
