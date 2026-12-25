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

type stageEntry struct {
	id           model.BlobID
	repo         [16]byte
	state        StageState
	payloadBytes uint64
	graceUntilMS int64
	pins         map[string]retentionPin
	published    bool
	publishedCS  model.ChangesetID
	epoch        uint64
	deleting     bool
	deleteDone   chan struct{}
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

// StagingLifecycle tracks uploaded-but-unpublished blobs, enforces grace periods
// and active retention pins, and coordinates reference-safe cleanup sweeps so
// concurrent cleanup cannot delete an acknowledged reachable object.
type StagingLifecycle struct {
	mu      sync.Mutex
	entries map[model.BlobID]*stageEntry
	auth    StageAuthorizer
	reach   ReachabilityChecker
	deleter BlobDeleter
	clock   StageClock
	opts    StageOptions
	opsSem  chan struct{}
	closed  bool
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
		opts.MaxConcurrentOps <= 0 || opts.MaxGracePeriod <= 0 || opts.MaxLeaseTTL <= 0 {
		return nil, ErrInvalidArgument
	}
	return &StagingLifecycle{
		entries: make(map[model.BlobID]*stageEntry),
		auth:    auth,
		reach:   reach,
		deleter: deleter,
		clock:   clock,
		opts:    opts,
		opsSem:  make(chan struct{}, opts.MaxConcurrentOps),
	}, nil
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

// BeginStage registers an in-progress upload for id, waiting on any active
// deletion of the same BlobID before protecting it under StageUploading.
func (l *StagingLifecycle) BeginStage(ctx context.Context, scope StageScope, id model.BlobID) error {
	if scope.validate() != nil || id.Validate() != nil {
		return ErrInvalidArgument
	}
	if err := l.acquireOp(ctx); err != nil {
		return err
	}
	defer l.releaseOp()

	if err := l.auth.Authorize(ctx, scope, StageActionBegin, id); err != nil {
		return err
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return ErrClosed
		}
		e, exists := l.entries[id]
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
			if len(l.entries) >= l.opts.MaxTrackedBlobs {
				l.mu.Unlock()
				return ErrResourceExhausted
			}
			l.entries[id] = &stageEntry{
				id:    id,
				repo:  scope.Repository,
				state: StageUploading,
				pins:  make(map[string]retentionPin),
				epoch: 1,
			}
			l.mu.Unlock()
			return nil
		}
		if e.repo != scope.Repository {
			l.mu.Unlock()
			return ErrConflict
		}
		if !e.published {
			e.state = StageUploading
		}
		e.epoch++
		l.mu.Unlock()
		return nil
	}
}

// MarkUploaded transitions id to StageUploaded (preserving StagePublished if
// already reachable) and establishes at least gracePeriod protection from now.
func (l *StagingLifecycle) MarkUploaded(ctx context.Context, scope StageScope, id model.BlobID, payloadBytes uint64, gracePeriod time.Duration) (StageStatus, error) {
	if scope.validate() != nil || id.Validate() != nil ||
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

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return StageStatus{}, ErrClosed
	}
	e, exists := l.entries[id]
	if exists {
		if e.deleting {
			return StageStatus{}, ErrUnavailable
		}
		if e.repo != scope.Repository {
			return StageStatus{}, ErrConflict
		}
		if e.payloadBytes != 0 && e.payloadBytes != payloadBytes {
			return StageStatus{}, ErrCorruptData
		}
	} else {
		if len(l.entries) >= l.opts.MaxTrackedBlobs {
			return StageStatus{}, ErrResourceExhausted
		}
		e = &stageEntry{
			id:   id,
			repo: scope.Repository,
			pins: make(map[string]retentionPin),
		}
		l.entries[id] = e
	}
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
	if scope.validate() != nil || id.Validate() != nil || ttl <= 0 || ttl > l.opts.MaxLeaseTTL {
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

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, ErrClosed
	}
	e, exists := l.entries[id]
	if !exists || e.deleting {
		return nil, ErrNotFound
	}
	if e.repo != scope.Repository {
		return nil, ErrConflict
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
	if r == nil || ctx == nil || changesetID.Validate() != nil {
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
	e, exists := l.entries[r.blobID]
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
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.entries[r.blobID]; ok {
		delete(e.pins, r.leaseID)
		e.epoch++
	}
}

// Status returns a point-in-time snapshot of id after authorization.
func (l *StagingLifecycle) Status(ctx context.Context, scope StageScope, id model.BlobID) (StageStatus, error) {
	if scope.validate() != nil || id.Validate() != nil {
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

	l.mu.Lock()
	defer l.mu.Unlock()
	e, exists := l.entries[id]
	if !exists || e.repo != scope.Repository {
		return StageStatus{}, ErrNotFound
	}
	return e.status(nowMS), nil
}

// SweepExpired evaluates up to maxBatch unpublished staged entries in repo and
// deletes only those whose grace period has expired, have zero active pins, and
// are verified unreachable by ReachabilityChecker without racing publications.
func (l *StagingLifecycle) SweepExpired(ctx context.Context, scope StageScope, maxBatch int) (SweepResult, error) {
	var res SweepResult
	if scope.validate() != nil || maxBatch <= 0 || maxBatch > l.opts.MaxSweepBatch {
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
	keys := make([]string, 0, len(l.entries))
	byKey := make(map[string]model.BlobID, len(l.entries))
	for id, e := range l.entries {
		if e.repo == scope.Repository {
			d := id.TypedID().Digest()
			k := string(d[:])
			keys = append(keys, k)
			byKey[k] = id
		}
	}
	sort.Strings(keys)
	cands := make([]candidate, 0, min(len(keys), maxBatch))
	for _, k := range keys {
		if len(cands) >= maxBatch {
			break
		}
		id := byKey[k]
		e := l.entries[id]
		res.Checked++
		if e.deleting {
			res.SkippedPinned++
			continue
		}
		if e.published {
			res.SkippedReachable++
			continue
		}
		if e.state == StageUploading || e.activePinCount(nowMS) > 0 {
			res.SkippedPinned++
			continue
		}
		if nowMS < e.graceUntilMS {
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
		if reachable {
			l.mu.Lock()
			if e, ok := l.entries[cand.id]; ok && !e.deleting {
				e.published = true
				e.state = StagePublished
				e.epoch++
			}
			l.mu.Unlock()
			res.SkippedReachable++
			continue
		}
		checkMS, err := l.nowMillis(ctx)
		if err != nil {
			return res, err
		}

		// Re-verify epoch, pins, reachability flag, and grace under l.mu before fencing deletion.
		l.mu.Lock()
		e, ok := l.entries[cand.id]
		if !ok || e.deleting {
			l.mu.Unlock()
			continue
		}
		if e.published {
			l.mu.Unlock()
			res.SkippedReachable++
			continue
		}
		if e.epoch != cand.epoch || e.state == StageUploading || e.activePinCount(checkMS) > 0 {
			l.mu.Unlock()
			res.SkippedPinned++
			continue
		}
		if checkMS < e.graceUntilMS {
			l.mu.Unlock()
			res.SkippedGrace++
			continue
		}
		doneCh := make(chan struct{})
		e.deleting = true
		e.deleteDone = doneCh
		l.mu.Unlock()

		delErr := l.deleter.Delete(ctx, cand.id)

		l.mu.Lock()
		if delErr != nil {
			if cur, exists := l.entries[cand.id]; exists {
				cur.deleting = false
				cur.deleteDone = nil
				cur.epoch++
			}
			l.mu.Unlock()
			close(doneCh)
			return res, errors.Join(ErrOutcomeUnknown, delErr)
		}
		delete(l.entries, cand.id)
		l.mu.Unlock()
		close(doneCh)
		res.Deleted++
	}
	return res, nil
}
