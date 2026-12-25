//go:build darwin || linux

package blob

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math"
	"reflect"
	"sort"
	"sync"
	"time"

	"canopy.local/canopy/internal/model"
)

var (
	// ErrConflict indicates a repository or lifecycle state conflict for a tracked blob.
	ErrConflict = errors.New("blob: conflict")
	// ErrFailedPrecondition indicates a lifecycle or retention lease precondition was not met.
	ErrFailedPrecondition = errors.New("blob: failed precondition")
)

// StageState identifies the lifecycle phase of a tracked blob in staging/storage.
type StageState uint8

const (
	StageUploading StageState = iota + 1
	StageUploaded
	StagePublished
)

// StageAction identifies a lifecycle action passed to StageAuthorizer.
type StageAction string

const (
	StageActionBegin    StageAction = "blobStageBegin"
	StageActionComplete StageAction = "blobStageComplete"
	StageActionPin      StageAction = "blobStagePin"
	StageActionTransfer StageAction = "blobStageTransfer"
	StageActionSweep    StageAction = "blobStageSweep"
	StageActionInspect  StageAction = "blobStageInspect"
)

const (
	DefaultMaxTrackedBlobs  = 65536
	DefaultMaxPinsPerBlob   = 64
	DefaultMaxSweepBatch    = 256
	DefaultMaxConcurrentOps = 64
	DefaultMaxGracePeriod   = 24 * time.Hour
	DefaultMaxLeaseTTL      = 10 * time.Minute
)

// StageScope binds an upload lifecycle operation to an authenticated principal,
// session, repository, and policy version.
type StageScope struct {
	Repository    [16]byte
	Principal     string
	Session       string
	PolicyVersion uint64
}

func (s StageScope) validate() error {
	if s.Principal == "" || len(s.Principal) > 256 || s.Session == "" || len(s.Session) > 128 {
		return ErrInvalidArgument
	}
	return nil
}

// StageAuthorizer validates authentication and authorization before and during
// lifecycle state transitions.
type StageAuthorizer interface {
	Authorize(ctx context.Context, scope StageScope, action StageAction, id model.BlobID) error
}

// ReachabilityChecker queries durable metadata to confirm whether a blob is
// referenced by any published object in repo. Any uncertainty or non-nil error
// keeps the blob protected from deletion.
type ReachabilityChecker interface {
	IsReachable(ctx context.Context, repo [16]byte, id model.BlobID) (bool, error)
}

// BlobDeleter removes an unreferenced, expired blob from backing storage.
type BlobDeleter interface {
	Delete(ctx context.Context, id model.BlobID) error
}

// StageClock returns current authoritative UTC time.
type StageClock func() (time.Time, error)

// StageOptions bounds tracked entries, retention pins, sweep batches, and durations.
type StageOptions struct {
	MaxTrackedBlobs  int
	MaxPinsPerBlob   int
	MaxSweepBatch    int
	MaxConcurrentOps int
	MaxGracePeriod   time.Duration
	MaxLeaseTTL      time.Duration
	MaxUploadTTL     time.Duration
}

// DefaultStageOptions returns bounded defaults suitable for local lifecycle tracking.
func DefaultStageOptions() StageOptions {
	return StageOptions{
		MaxTrackedBlobs:  DefaultMaxTrackedBlobs,
		MaxPinsPerBlob:   DefaultMaxPinsPerBlob,
		MaxSweepBatch:    DefaultMaxSweepBatch,
		MaxConcurrentOps: DefaultMaxConcurrentOps,
		MaxGracePeriod:   DefaultMaxGracePeriod,
		MaxLeaseTTL:      DefaultMaxLeaseTTL,
		MaxUploadTTL:     DefaultMaxGracePeriod,
	}
}

// StageStatus is a snapshot of a tracked blob's lifecycle state.
type StageStatus struct {
	ID                 model.BlobID
	Repository         [16]byte
	State              StageState
	PayloadBytes       uint64
	GraceUntilMillis   int64
	ActivePins         int
	Deleting           bool
	PublishedChangeset model.ChangesetID
}

// SweepResult summarizes one bounded SweepExpired pass.
type SweepResult struct {
	Checked          int
	Deleted          int
	SkippedGrace     int
	SkippedPinned    int
	SkippedReachable int
}

type retentionPin struct {
	id            string
	expiresMillis int64
}

type stageKey struct {
	repo [16]byte
	id   model.BlobID
}

type stageEntry struct {
	id            model.BlobID
	repo          [16]byte
	seq           uint64
	state         StageState
	hasSize       bool
	payloadBytes  uint64
	uploadUntilMS int64
	graceUntilMS  int64
	pins          map[string]retentionPin
	published     bool
	publishedCS   model.ChangesetID
	epoch         uint64
	deleting      bool
	deleteDone    chan struct{}
}

func (e *stageEntry) activePinCount(nowMS int64) int {
	n := 0
	for k, p := range e.pins {
		if nowMS >= p.expiresMillis {
			delete(e.pins, k)
			continue
		}
		n++
	}
	return n
}

func (e *stageEntry) status(nowMS int64) StageStatus {
	return StageStatus{
		ID:                 e.id,
		Repository:         e.repo,
		State:              e.state,
		PayloadBytes:       e.payloadBytes,
		GraceUntilMillis:   e.graceUntilMS,
		ActivePins:         e.activePinCount(nowMS),
		Deleting:           e.deleting,
		PublishedChangeset: e.publishedCS,
	}
}

// StagingLifecycle tracks uploaded-but-unpublished blobs per repository, enforces
// bounded upload TTLs, grace periods and active retention pins, and coordinates
// reference-safe cleanup sweeps so concurrent cleanup cannot delete any shared or
// acknowledged reachable object.
type StagingLifecycle struct {
	mu           sync.Mutex
	entries      map[stageKey]*stageEntry
	byBlob       map[model.BlobID]map[[16]byte]*stageEntry
	blobDeleting map[model.BlobID]chan struct{}
	knownRepos   map[[16]byte]struct{}
	publishedSeq uint64
	auth         StageAuthorizer
	reach        ReachabilityChecker
	deleter      BlobDeleter
	clock        StageClock
	opts         StageOptions
	opsSem       chan struct{}
	closed       bool
}

func nilDep(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	}
	return false
}

// NewStagingLifecycle constructs a bounded StagingLifecycle with mandatory dependencies.
func NewStagingLifecycle(auth StageAuthorizer, reach ReachabilityChecker, deleter BlobDeleter, clock StageClock, opts StageOptions) (*StagingLifecycle, error) {
	if nilDep(auth) || nilDep(reach) || nilDep(deleter) || clock == nil {
		return nil, ErrInvalidArgument
	}
	if opts.MaxTrackedBlobs <= 0 || opts.MaxPinsPerBlob <= 0 || opts.MaxSweepBatch <= 0 ||
		opts.MaxConcurrentOps <= 0 || opts.MaxGracePeriod <= 0 || opts.MaxLeaseTTL <= 0 ||
		opts.MaxUploadTTL < 0 {
		return nil, ErrInvalidArgument
	}
	if opts.MaxUploadTTL == 0 {
		opts.MaxUploadTTL = opts.MaxGracePeriod
	}
	return &StagingLifecycle{
		entries:      make(map[stageKey]*stageEntry),
		byBlob:       make(map[model.BlobID]map[[16]byte]*stageEntry),
		blobDeleting: make(map[model.BlobID]chan struct{}),
		knownRepos:   make(map[[16]byte]struct{}),
		auth:         auth,
		reach:        reach,
		deleter:      deleter,
		clock:        clock,
		opts:         opts,
		opsSem:       make(chan struct{}, opts.MaxConcurrentOps),
	}, nil
}

// Close closes the lifecycle coordinator and rejects subsequent operations with ErrClosed.
func (l *StagingLifecycle) Close() error {
	if l == nil {
		return ErrInvalidArgument
	}
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	return nil
}

func (l *StagingLifecycle) acquireOp(ctx context.Context) error {
	if l == nil || ctx == nil {
		return ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case l.opsSem <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-l.opsSem
			return err
		}
		l.mu.Lock()
		closed := l.closed
		l.mu.Unlock()
		if closed {
			<-l.opsSem
			return ErrClosed
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *StagingLifecycle) releaseOp() {
	<-l.opsSem
}

func (l *StagingLifecycle) nowMillis(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now, err := l.clock()
	if err != nil || now.IsZero() {
		return 0, ErrUnavailable
	}
	ms := now.UnixMilli()
	if ms <= 0 {
		return 0, ErrUnavailable
	}
	return ms, nil
}

func checkedAddMillis(baseMS int64, d time.Duration) (int64, error) {
	if d < 0 {
		return 0, ErrInvalidArgument
	}
	addMS := d.Milliseconds()
	if d > 0 && addMS == 0 {
		addMS = 1
	}
	if addMS > math.MaxInt64-baseMS {
		return 0, ErrResourceExhausted
	}
	return baseMS + addMS, nil
}

func newLeaseID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", ErrUnavailable
	}
	return hex.EncodeToString(raw[:]), nil
}

func (l *StagingLifecycle) addEntryLocked(key stageKey, e *stageEntry) {
	l.entries[key] = e
	repoMap := l.byBlob[key.id]
	if repoMap == nil {
		repoMap = make(map[[16]byte]*stageEntry)
		l.byBlob[key.id] = repoMap
	}
	repoMap[key.repo] = e
	if len(l.knownRepos) < l.opts.MaxTrackedBlobs {
		l.knownRepos[key.repo] = struct{}{}
	}
}

func (l *StagingLifecycle) deleteEntryLocked(key stageKey) {
	delete(l.entries, key)
	if repoMap := l.byBlob[key.id]; repoMap != nil {
		delete(repoMap, key.repo)
		if len(repoMap) == 0 {
			delete(l.byBlob, key.id)
		}
	}
}

// reclaimOnePublishedLocked evicts the oldest published staging entry when capacity is needed,
// relying on durable metadata (ReachabilityChecker) for subsequent reachability checks.
func (l *StagingLifecycle) reclaimOnePublishedLocked() bool {
	var oldestKey stageKey
	var oldestSeq uint64
	found := false
	for k, e := range l.entries {
		if e.published && !e.deleting {
			if !found || e.seq < oldestSeq {
				oldestKey = k
				oldestSeq = e.seq
				found = true
			}
		}
	}
	if !found {
		return false
	}
	l.deleteEntryLocked(oldestKey)
	return true
}

func (l *StagingLifecycle) nextSeqLocked() uint64 {
	l.publishedSeq++
	return l.publishedSeq
}

// BeginStage registers an in-progress upload for id in scope.Repository with a
// bounded upload TTL, waiting on any active physical deletion of id first.
func (l *StagingLifecycle) BeginStage(ctx context.Context, scope StageScope, id model.BlobID) error {
	if l == nil || scope.validate() != nil || id.Validate() != nil {
		return ErrInvalidArgument
	}
	if err := l.acquireOp(ctx); err != nil {
		return err
	}
	defer l.releaseOp()

	if err := l.auth.Authorize(ctx, scope, StageActionBegin, id); err != nil {
		return err
	}
	nowMS, err := l.nowMillis(ctx)
	if err != nil {
		return err
	}
	uploadUntil, err := checkedAddMillis(nowMS, l.opts.MaxUploadTTL)
	if err != nil {
		return err
	}

	key := stageKey{repo: scope.Repository, id: id}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return ErrClosed
		}
		if wait, deleting := l.blobDeleting[id]; deleting {
			l.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		e, exists := l.entries[key]
		if exists && e.deleting {
			wait := e.deleteDone
			l.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if !exists {
			if len(l.entries) >= l.opts.MaxTrackedBlobs && !l.reclaimOnePublishedLocked() {
				l.mu.Unlock()
				return ErrResourceExhausted
			}
			e = &stageEntry{
				id:            id,
				repo:          scope.Repository,
				seq:           l.nextSeqLocked(),
				state:         StageUploading,
				uploadUntilMS: uploadUntil,
				pins:          make(map[string]retentionPin),
				epoch:         1,
			}
			l.addEntryLocked(key, e)
			l.mu.Unlock()
			return nil
		}
		if !e.published {
			e.state = StageUploading
			if uploadUntil > e.uploadUntilMS {
				e.uploadUntilMS = uploadUntil
			}
		}
		e.epoch++
		l.mu.Unlock()
		return nil
	}
}

// MarkUploaded transitions id to StageUploaded (preserving StagePublished if
// already reachable) and establishes at least gracePeriod protection from now.
func (l *StagingLifecycle) MarkUploaded(ctx context.Context, scope StageScope, id model.BlobID, payloadBytes uint64, gracePeriod time.Duration) (StageStatus, error) {
	if l == nil || scope.validate() != nil || id.Validate() != nil ||
		model.ValidatePayloadLength(model.BlobKind, payloadBytes) != nil ||
		gracePeriod <= 0 || gracePeriod > l.opts.MaxGracePeriod {
		return StageStatus{}, ErrInvalidArgument
	}
	if err := l.acquireOp(ctx); err != nil {
		return StageStatus{}, err
	}
	defer l.releaseOp()

	if err := l.auth.Authorize(ctx, scope, StageActionComplete, id); err != nil {
		return StageStatus{}, err
	}
	nowMS, err := l.nowMillis(ctx)
	if err != nil {
		return StageStatus{}, err
	}
	graceUntil, err := checkedAddMillis(nowMS, gracePeriod)
	if err != nil {
		return StageStatus{}, err
	}

	key := stageKey{repo: scope.Repository, id: id}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return StageStatus{}, ErrClosed
	}
	if _, physDel := l.blobDeleting[id]; physDel {
		return StageStatus{}, ErrUnavailable
	}
	e, exists := l.entries[key]
	if exists {
		if e.deleting {
			return StageStatus{}, ErrUnavailable
		}
		if e.hasSize && e.payloadBytes != payloadBytes {
			return StageStatus{}, ErrCorruptData
		}
	} else {
		if len(l.entries) >= l.opts.MaxTrackedBlobs && !l.reclaimOnePublishedLocked() {
			return StageStatus{}, ErrResourceExhausted
		}
		e = &stageEntry{
			id:   id,
			repo: scope.Repository,
			seq:  l.nextSeqLocked(),
			pins: make(map[string]retentionPin),
		}
		l.addEntryLocked(key, e)
	}
	e.hasSize = true
	e.payloadBytes = payloadBytes
	if graceUntil > e.graceUntilMS {
		e.graceUntilMS = graceUntil
	}
	if !e.published {
		e.state = StageUploaded
	}
	e.epoch++
	return e.status(nowMS), nil
}

// RetentionLease is an active pin protecting a staged blob through publication commit.
// Either Transfer (upon durable metadata commit) or Release (on abort) must be called.
type RetentionLease struct {
	lifecycle *StagingLifecycle
	scope     StageScope
	blobID    model.BlobID
	leaseID   string
	expiresMS int64

	mu       sync.Mutex
	finished bool
}

// AcquireRetention acquires an unexpired pin preventing cleanup of id during publication preflight/commit.
func (l *StagingLifecycle) AcquireRetention(ctx context.Context, scope StageScope, id model.BlobID, ttl time.Duration) (*RetentionLease, error) {
	if l == nil || scope.validate() != nil || id.Validate() != nil || ttl <= 0 || ttl > l.opts.MaxLeaseTTL {
		return nil, ErrInvalidArgument
	}
	if err := l.acquireOp(ctx); err != nil {
		return nil, err
	}
	defer l.releaseOp()

	if err := l.auth.Authorize(ctx, scope, StageActionPin, id); err != nil {
		return nil, err
	}
	nowMS, err := l.nowMillis(ctx)
	if err != nil {
		return nil, err
	}
	expMS, err := checkedAddMillis(nowMS, ttl)
	if err != nil {
		return nil, err
	}
	leaseID, err := newLeaseID()
	if err != nil {
		return nil, err
	}

	key := stageKey{repo: scope.Repository, id: id}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, ErrClosed
	}
	e, exists := l.entries[key]
	if !exists || e.deleting {
		return nil, ErrNotFound
	}
	if e.state == StageUploading {
		return nil, ErrFailedPrecondition
	}
	if e.activePinCount(nowMS) >= l.opts.MaxPinsPerBlob {
		return nil, ErrResourceExhausted
	}
	e.pins[leaseID] = retentionPin{id: leaseID, expiresMillis: expMS}
	e.epoch++
	return &RetentionLease{
		lifecycle: l,
		scope:     scope,
		blobID:    id,
		leaseID:   leaseID,
		expiresMS: expMS,
	}, nil
}

// Transfer atomically converts an unexpired RetentionLease into acknowledged
// StagePublished reachability bound to changesetID. Expired or fenced leases fail closed.
func (r *RetentionLease) Transfer(ctx context.Context, changesetID model.ChangesetID) error {
	if r == nil || r.lifecycle == nil || ctx == nil || changesetID.Validate() != nil {
		return ErrInvalidArgument
	}
	l := r.lifecycle
	if err := l.acquireOp(ctx); err != nil {
		return err
	}
	defer l.releaseOp()

	r.mu.Lock()
	if r.finished {
		r.mu.Unlock()
		return ErrFailedPrecondition
	}
	r.mu.Unlock()

	if err := l.auth.Authorize(ctx, r.scope, StageActionTransfer, r.blobID); err != nil {
		return err
	}
	nowMS, err := l.nowMillis(ctx)
	if err != nil {
		return err
	}

	key := stageKey{repo: r.scope.Repository, id: r.blobID}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ErrClosed
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finished {
		return ErrFailedPrecondition
	}
	e, exists := l.entries[key]
	if !exists || e.deleting {
		return ErrNotFound
	}
	pin, hasPin := e.pins[r.leaseID]
	if !hasPin || nowMS >= pin.expiresMillis {
		delete(e.pins, r.leaseID)
		r.finished = true
		return ErrFailedPrecondition
	}
	delete(e.pins, r.leaseID)
	e.published = true
	e.state = StagePublished
	e.publishedCS = changesetID
	e.seq = l.nextSeqLocked()
	e.epoch++
	r.finished = true
	return nil
}

// Release releases the transient retention pin without deleting the underlying blob.
func (r *RetentionLease) Release() {
	if r == nil || r.lifecycle == nil {
		return
	}
	r.mu.Lock()
	if r.finished {
		r.mu.Unlock()
		return
	}
	r.finished = true
	r.mu.Unlock()

	l := r.lifecycle
	key := stageKey{repo: r.scope.Repository, id: r.blobID}
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.entries[key]; ok {
		delete(e.pins, r.leaseID)
		e.epoch++
	}
}

// Status returns a point-in-time snapshot of id after authorization.
func (l *StagingLifecycle) Status(ctx context.Context, scope StageScope, id model.BlobID) (StageStatus, error) {
	if l == nil || scope.validate() != nil || id.Validate() != nil {
		return StageStatus{}, ErrInvalidArgument
	}
	if err := l.acquireOp(ctx); err != nil {
		return StageStatus{}, err
	}
	defer l.releaseOp()

	if err := l.auth.Authorize(ctx, scope, StageActionInspect, id); err != nil {
		return StageStatus{}, err
	}
	nowMS, err := l.nowMillis(ctx)
	if err != nil {
		return StageStatus{}, err
	}

	key := stageKey{repo: scope.Repository, id: id}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return StageStatus{}, ErrClosed
	}
	e, exists := l.entries[key]
	if !exists {
		return StageStatus{}, ErrNotFound
	}
	return e.status(nowMS), nil
}

// SweepExpired evaluates up to maxBatch unpublished staged entries in repo and
// deletes only those whose grace/upload period has expired, have zero active
// pins, and are verified unreachable by ReachabilityChecker without racing
// concurrent publications or cross-repository references.
func (l *StagingLifecycle) SweepExpired(ctx context.Context, scope StageScope, maxBatch int) (SweepResult, error) {
	var res SweepResult
	if l == nil || scope.validate() != nil || maxBatch <= 0 || maxBatch > l.opts.MaxSweepBatch {
		return res, ErrInvalidArgument
	}
	if err := l.acquireOp(ctx); err != nil {
		return res, err
	}
	defer l.releaseOp()

	if err := l.auth.Authorize(ctx, scope, StageActionSweep, model.BlobID{}); err != nil {
		return res, err
	}
	nowMS, err := l.nowMillis(ctx)
	if err != nil {
		return res, err
	}

	type candidate struct {
		id    model.BlobID
		epoch uint64
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return res, ErrClosed
	}
	keys := make([]string, 0, len(l.entries))
	byKey := make(map[string]model.BlobID, len(l.entries))
	for k := range l.entries {
		if k.repo == scope.Repository {
			d := k.id.TypedID().Digest()
			dk := string(d[:])
			keys = append(keys, dk)
			byKey[dk] = k.id
		}
	}
	sort.Strings(keys)
	cands := make([]candidate, 0, min(len(keys), maxBatch))
	for _, dk := range keys {
		if len(cands) >= maxBatch {
			break
		}
		id := byKey[dk]
		sKey := stageKey{repo: scope.Repository, id: id}
		e := l.entries[sKey]
		res.Checked++
		if e.deleting {
			res.SkippedPinned++
			continue
		}
		if e.published {
			res.SkippedReachable++
			continue
		}
		if e.activePinCount(nowMS) > 0 {
			res.SkippedPinned++
			continue
		}
		if e.state == StageUploading {
			if nowMS < e.uploadUntilMS {
				res.SkippedPinned++
				continue
			}
			// Expired upload grace still respects any previously-granted uploaded grace window.
			if nowMS < e.graceUntilMS {
				res.SkippedGrace++
				continue
			}
		} else if nowMS < e.graceUntilMS {
			res.SkippedGrace++
			continue
		}
		cands = append(cands, candidate{id: id, epoch: e.epoch})
	}
	l.mu.Unlock()

	for _, cand := range cands {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		reachable, err := l.reach.IsReachable(ctx, scope.Repository, cand.id)
		if err != nil {
			return res, err
		}
		sKey := stageKey{repo: scope.Repository, id: cand.id}
		if reachable {
			l.mu.Lock()
			if e, ok := l.entries[sKey]; ok && !e.deleting {
				e.published = true
				e.state = StagePublished
				e.seq = l.nextSeqLocked()
				e.epoch++
			}
			l.mu.Unlock()
			res.SkippedReachable++
			continue
		}

		// Collect other known repositories so reclaimed published entries in another
		// repo still protect physical backing storage before deleting.
		l.mu.Lock()
		var otherRepos [][16]byte
		if len(l.byBlob[cand.id]) <= 1 {
			for r := range l.knownRepos {
				if r != scope.Repository {
					otherRepos = append(otherRepos, r)
				}
			}
		}
		l.mu.Unlock()

		otherReachable := false
		for _, r := range otherRepos {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			rReach, err := l.reach.IsReachable(ctx, r, cand.id)
			if err != nil {
				return res, err
			}
			if rReach {
				otherReachable = true
				break
			}
		}

		checkMS, err := l.nowMillis(ctx)
		if err != nil {
			return res, err
		}

		// Re-verify epoch, pins, reachability flag, and grace/upload TTL under l.mu.
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return res, ErrClosed
		}
		e, ok := l.entries[sKey]
		if !ok || e.deleting {
			l.mu.Unlock()
			continue
		}
		if e.published {
			l.mu.Unlock()
			res.SkippedReachable++
			continue
		}
		stillActiveUpload := e.state == StageUploading && checkMS < e.uploadUntilMS
		if e.epoch != cand.epoch || stillActiveUpload || e.activePinCount(checkMS) > 0 {
			l.mu.Unlock()
			res.SkippedPinned++
			continue
		}
		if checkMS < e.graceUntilMS {
			l.mu.Unlock()
			res.SkippedGrace++
			continue
		}

		// Keep backing blob intact if another repository still references or reaches it.
		if otherReachable || len(l.byBlob[cand.id]) > 1 {
			l.deleteEntryLocked(sKey)
			l.mu.Unlock()
			res.Deleted++
			continue
		}
		if _, physBusy := l.blobDeleting[cand.id]; physBusy {
			l.mu.Unlock()
			res.SkippedPinned++
			continue
		}

		doneCh := make(chan struct{})
		e.deleting = true
		e.deleteDone = doneCh
		l.blobDeleting[cand.id] = doneCh
		l.mu.Unlock()

		delErr := l.deleter.Delete(ctx, cand.id)

		l.mu.Lock()
		delete(l.blobDeleting, cand.id)
		if delErr != nil {
			if cur, exists := l.entries[sKey]; exists {
				cur.deleting = false
				cur.deleteDone = nil
				cur.epoch++
			}
			l.mu.Unlock()
			close(doneCh)
			return res, errors.Join(ErrOutcomeUnknown, delErr)
		}
		l.deleteEntryLocked(sKey)
		l.mu.Unlock()
		close(doneCh)
		res.Deleted++
	}
	return res, nil
}
