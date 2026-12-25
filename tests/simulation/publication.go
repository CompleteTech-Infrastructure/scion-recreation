package simulation

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"canopy.local/canopy/internal/changesets"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/blob"
	"canopy.local/canopy/internal/storage/metadata"
	"canopy.local/canopy/internal/storage/objects"
)

// PubSimCrashPoint enumerates every publication crash boundary required by TST-01.
type PubSimCrashPoint string

const (
	PubSimCrashNone                 PubSimCrashPoint = "none"
	PubSimCrashBeforeBlobWrite      PubSimCrashPoint = "before_blob_write"
	PubSimCrashAfterBlobWrite       PubSimCrashPoint = "after_blob_write"
	PubSimCrashBeforeChangesetWrite PubSimCrashPoint = "before_changeset_write"
	PubSimCrashAfterChangesetWrite  PubSimCrashPoint = "after_changeset_write"
	PubSimCrashBeforeMetadataCommit PubSimCrashPoint = "before_metadata_commit"
	PubSimCrashAfterMetadataCommit  PubSimCrashPoint = "after_metadata_commit"
	PubSimCrashBeforeEventEnqueue   PubSimCrashPoint = "before_event_enqueue"
	PubSimCrashAfterEventEnqueue    PubSimCrashPoint = "after_event_enqueue"
	PubSimCrashBeforeResponse       PubSimCrashPoint = "before_response"
	PubSimCrashAfterResponse        PubSimCrashPoint = "after_response"
)

// AllPubSimCrashPoints returns all crash points in publication execution order.
func AllPubSimCrashPoints() []PubSimCrashPoint {
	return []PubSimCrashPoint{
		PubSimCrashBeforeBlobWrite,
		PubSimCrashAfterBlobWrite,
		PubSimCrashBeforeChangesetWrite,
		PubSimCrashAfterChangesetWrite,
		PubSimCrashBeforeMetadataCommit,
		PubSimCrashAfterMetadataCommit,
		PubSimCrashBeforeEventEnqueue,
		PubSimCrashAfterEventEnqueue,
		PubSimCrashBeforeResponse,
		PubSimCrashAfterResponse,
	}
}

// PubSimAttemptOutcome classifies one simulated publish attempt.
type PubSimAttemptOutcome uint8

const (
	PubSimOutcomeAcknowledged PubSimAttemptOutcome = iota + 1
	PubSimOutcomeUncertain
	PubSimOutcomeFailed
)

// PubSimScenarioResult summarizes injected crash + recovery execution for one crash point.
type PubSimAttemptReport struct {
	Point       PubSimCrashPoint
	Outcome     PubSimAttemptOutcome
	Publication metadata.Publication
	ChangesetID model.ChangesetID
	Triggered   bool
	Err         error
}

type pubSimCrashInjectedError struct {
	point PubSimCrashPoint
	after bool
}

func (e pubSimCrashInjectedError) Error() string {
	return fmt.Sprintf("pubsim crash injected at %s (after=%v)", e.point, e.after)
}

func (e pubSimCrashInjectedError) Unwrap() error {
	if e.after {
		return metadata.ErrOutcomeUnknown
	}
	return metadata.ErrUnavailable
}

type pubSimAllowReceipts struct{}

func (pubSimAllowReceipts) Authorize(context.Context, model.BlobID, string) error { return nil }

type pubSimAllowObjects struct{}

func (pubSimAllowObjects) Authorize(context.Context, model.ChangesetID, string) error { return nil }

type pubSimAllowTree struct{}

func (pubSimAllowTree) ValidateFinalTree(context.Context, metadata.Scope, changesets.TreeInput, changesets.TreeBudget) error {
	return nil
}

type pubSimAllowPublishAuth struct{}

func (pubSimAllowPublishAuth) AuthorizePublish(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error {
	return nil
}

type pubSimFaultHook struct {
	mu        sync.Mutex
	armed     bool
	point     PubSimCrashPoint
	triggered bool
}

func (h *pubSimFaultHook) arm(pt PubSimCrashPoint) {
	h.mu.Lock()
	h.armed = pt != PubSimCrashNone
	h.point = pt
	h.triggered = false
	h.mu.Unlock()
}

func (h *pubSimFaultHook) disarm() {
	h.mu.Lock()
	h.armed = false
	h.point = PubSimCrashNone
	h.mu.Unlock()
}

func (h *pubSimFaultHook) maybeCrash(pt PubSimCrashPoint, after bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.armed && !h.triggered && h.point == pt {
		h.triggered = true
		h.armed = false
		return pubSimCrashInjectedError{point: pt, after: after}
	}
	return nil
}

func (h *pubSimFaultHook) didTrigger() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.triggered
}

// pubSimMetadataStore simulates durable metadata, outbox enqueue, idempotency,
// and crash-restart persistence with fault hooks around metadata commit, outbox
// enqueue, and response delivery.
type pubSimMetadataStore struct {
	mu       sync.Mutex
	pubs     map[model.ChangesetID]metadata.Publication
	byMut    map[string]metadata.PublicationStatus
	byEvent  map[metadata.EventID]metadata.Publication
	outbox   map[metadata.EventID]metadata.OutboxItem
	acked    map[metadata.EventID]bool
	nextSeq  int64
	hooks    *pubSimFaultHook
	outboxMu sync.Mutex
	order    []metadata.EventID
}

func pubSimNewMetadataStore(hooks *pubSimFaultHook) *pubSimMetadataStore {
	return &pubSimMetadataStore{
		pubs:    make(map[model.ChangesetID]metadata.Publication),
		byMut:   make(map[string]metadata.PublicationStatus),
		byEvent: make(map[metadata.EventID]metadata.Publication),
		outbox:  make(map[metadata.EventID]metadata.OutboxItem),
		acked:   make(map[metadata.EventID]bool),
		hooks:   hooks,
	}
}

func pubSimMutKey(s metadata.Scope, key string) string {
	return fmt.Sprintf("%x\x00%s\x00%s", s.Repository, s.Principal, key)
}

func (m *pubSimMetadataStore) Publish(ctx context.Context, s metadata.Scope, r metadata.PublishRequest) (metadata.Publication, error) {
	if ctx == nil {
		return metadata.Publication{}, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return metadata.Publication{}, err
	}
	if err := r.Validate(s); err != nil {
		return metadata.Publication{}, err
	}
	wantDigest, err := metadata.PublicationRequestDigest(ctx, s, r)
	if err != nil {
		return metadata.Publication{}, err
	}
	if r.Mutation.RequestDigest != wantDigest {
		return metadata.Publication{}, metadata.ErrInvalidArgument
	}

	if err := m.hooks.maybeCrash(PubSimCrashBeforeMetadataCommit, false); err != nil {
		return metadata.Publication{}, err
	}

	m.mu.Lock()
	mk := pubSimMutKey(s, r.Mutation.Key)
	if st, ok := m.byMut[mk]; ok {
		if st.State == metadata.WriteCommitted {
			if st.Result.Changeset != r.ID || st.Result.Event != r.Event {
				m.mu.Unlock()
				return metadata.Publication{}, metadata.ErrConflict
			}
			res := st.Result
			m.mu.Unlock()
			return res, nil
		}
		if st.State == metadata.WriteFailed {
			failErr := st.Failure
			m.mu.Unlock()
			return metadata.Publication{}, failErr
		}
	}
	for _, p := range r.Changeset.Snapshot().Parents {
		if _, ok := m.pubs[p]; !ok {
			m.mu.Unlock()
			return metadata.Publication{}, metadata.ErrFailedPrecondition
		}
	}
	if existing, ok := m.pubs[r.ID]; ok {
		m.byMut[mk] = metadata.PublicationStatus{State: metadata.WriteCommitted, Result: existing}
		m.mu.Unlock()
		return existing, nil
	}
	if bound, ok := m.byEvent[r.Event]; ok && bound.Changeset != r.ID {
		m.mu.Unlock()
		return metadata.Publication{}, metadata.ErrConflict
	}

	m.nextSeq++
	pub := metadata.Publication{
		Repository: s.Repository,
		Changeset:  r.ID,
		ID:         metadata.PublicationID(fmt.Sprintf("pub-%d", m.nextSeq)),
		Event:      r.Event,
	}
	// Simulate durable metadata commit point.
	m.pubs[r.ID] = pub
	m.byEvent[r.Event] = pub
	m.byMut[mk] = metadata.PublicationStatus{State: metadata.WriteCommitted, Result: pub}
	m.mu.Unlock()

	if err := m.hooks.maybeCrash(PubSimCrashAfterMetadataCommit, true); err != nil {
		return metadata.Publication{}, err
	}
	if err := m.hooks.maybeCrash(PubSimCrashBeforeEventEnqueue, true); err != nil {
		return metadata.Publication{}, err
	}

	m.outboxMu.Lock()
	if _, exists := m.outbox[pub.Event]; !exists {
		m.outbox[pub.Event] = metadata.OutboxItem{ID: pub.Event, Publication: pub}
		m.order = append(m.order, pub.Event)
	}
	m.outboxMu.Unlock()

	if err := m.hooks.maybeCrash(PubSimCrashAfterEventEnqueue, true); err != nil {
		return metadata.Publication{}, err
	}
	if err := m.hooks.maybeCrash(PubSimCrashBeforeResponse, true); err != nil {
		return metadata.Publication{}, err
	}
	return pub, nil
}

func (m *pubSimMetadataStore) GetPublication(_ context.Context, s metadata.Scope, id model.ChangesetID) (metadata.Publication, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	pub, ok := m.pubs[id]
	if !ok || pub.Repository != s.Repository {
		return metadata.Publication{}, metadata.ErrNotFound
	}
	return pub, nil
}

func (m *pubSimMetadataStore) GetPublicationStatus(_ context.Context, s metadata.Scope, key string) (metadata.PublicationStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.byMut[pubSimMutKey(s, key)]
	if !ok {
		return metadata.PublicationStatus{}, metadata.ErrNotFound
	}
	return st, nil
}

func (m *pubSimMetadataStore) CASRef(context.Context, metadata.Scope, metadata.RefCAS) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrUnavailable
}

func (m *pubSimMetadataStore) GetRef(context.Context, metadata.Scope, string) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrNotFound
}

func (m *pubSimMetadataStore) ListOutbox(_ context.Context, s metadata.Scope, q metadata.OutboxQuery) (metadata.OutboxPage, error) {
	if err := q.Validate(); err != nil {
		return metadata.OutboxPage{}, err
	}
	m.outboxMu.Lock()
	defer m.outboxMu.Unlock()
	var items []metadata.OutboxItem
	for _, eid := range m.order {
		if m.acked[eid] {
			continue
		}
		it := m.outbox[eid]
		if it.Publication.Repository != s.Repository {
			continue
		}
		items = append(items, it)
		if uint32(len(items)) >= q.Limit {
			break
		}
	}
	return metadata.OutboxPage{Items: items}, nil
}

func (m *pubSimMetadataStore) isAcked(id metadata.EventID) bool {
	m.outboxMu.Lock()
	defer m.outboxMu.Unlock()
	return m.acked[id]
}

func (m *pubSimMetadataStore) AckOutbox(_ context.Context, s metadata.Scope, id metadata.EventID) error {
	m.outboxMu.Lock()
	defer m.outboxMu.Unlock()
	it, ok := m.outbox[id]
	if !ok || it.Publication.Repository != s.Repository {
		return metadata.ErrNotFound
	}
	m.acked[id] = true
	return nil
}

func (m *pubSimMetadataStore) CASDerived(context.Context, metadata.Scope, metadata.DerivedWrite) (metadata.DerivedResult, error) {
	return metadata.DerivedResult{}, metadata.ErrUnavailable
}

func (m *pubSimMetadataStore) PutDerived(context.Context, metadata.Scope, metadata.DerivedWrite) (metadata.DerivedResult, error) {
	return metadata.DerivedResult{}, metadata.ErrUnavailable
}

func (m *pubSimMetadataStore) GetDerived(context.Context, metadata.Scope, metadata.DerivedIdentity) (metadata.DerivedResult, error) {
	return metadata.DerivedResult{}, metadata.ErrNotFound
}

type pubSimBlobBridge struct {
	store     *blob.IngestStore
	staging   *blob.StagingLifecycle
	deleter   *pubSimBlobDeleter
	stageAuth blob.StageScope
	hooks     *pubSimFaultHook
}

func (b *pubSimBlobBridge) upload(ctx context.Context, id model.BlobID, payload []byte) error {
	if err := b.hooks.maybeCrash(PubSimCrashBeforeBlobWrite, false); err != nil {
		return err
	}
	if b.staging != nil {
		if err := b.staging.BeginStage(ctx, b.stageAuth, id); err != nil && !errors.Is(err, blob.ErrConflict) {
			return err
		}
	}
	var frame bytes.Buffer
	if err := model.EncodeBlob(ctx, &frame, uint64(len(payload)), bytes.NewReader(payload)); err != nil {
		return err
	}
	if _, err := b.store.Put(ctx, id, uint64(len(payload)), bytes.NewReader(frame.Bytes())); err != nil {
		return err
	}
	if b.staging != nil {
		_, _ = b.staging.MarkUploaded(ctx, b.stageAuth, id, uint64(len(payload)), time.Minute)
	}
	if err := b.hooks.maybeCrash(PubSimCrashAfterBlobWrite, false); err != nil {
		return err
	}
	return nil
}

func (b *pubSimBlobBridge) VerifyBlobDurable(ctx context.Context, _ metadata.Scope, id model.BlobID) error {
	if b.deleter != nil && b.deleter.isDeleted(id) {
		return metadata.ErrFailedPrecondition
	}
	rec, err := b.store.Lookup(ctx, id)
	if err != nil {
		return err
	}
	if rec == (blob.IngestRecord{}) {
		return metadata.ErrFailedPrecondition
	}
	return nil
}

type pubSimChangesetWriter struct {
	store *objects.Changesets
	hooks *pubSimFaultHook
}

func (w *pubSimChangesetWriter) PutChangeset(ctx context.Context, _ metadata.Scope, id model.ChangesetID, r io.Reader) error {
	if err := w.hooks.maybeCrash(PubSimCrashBeforeChangesetWrite, false); err != nil {
		return err
	}
	res, err := w.store.Put(ctx, id, r)
	if err != nil {
		return err
	}
	if res.ID != id {
		return metadata.ErrCorruptData
	}
	if err := w.hooks.maybeCrash(PubSimCrashAfterChangesetWrite, false); err != nil {
		return err
	}
	return nil
}

// PubSimHarness orchestrates durable local blob storage, object changeset storage,
// staging lifecycle tracking, and metadata publication across simulated crashes
// and restarts without global locks.
type PubSimHarness struct {
	repo       [16]byte
	rootDir    string
	blobDir    string
	objDir     string
	gen        blob.Generation
	hooks      *pubSimFaultHook
	meta       *pubSimMetadataStore
	deleter    *pubSimBlobDeleter
	staging    *blob.StagingLifecycle
	ingest     *blob.IngestStore
	csStore    *objects.Changesets
	authorizer blob.StageAuthorizer
	now        atomic.Int64

	ackMu        sync.Mutex
	acknowledged map[model.ChangesetID]pubSimAckEntry
}

type pubSimAckEntry struct {
	pub     metadata.Publication
	blobs   []model.BlobID
	key     string
	payload []byte
}

type pubSimStageAuth struct{}

func (pubSimStageAuth) Authorize(context.Context, blob.StageScope, blob.StageAction, model.BlobID) error {
	return nil
}

type pubSimReachability struct {
	meta *pubSimMetadataStore
	repo [16]byte
	cs   *objects.Changesets
}

func (r *pubSimReachability) IsReachable(ctx context.Context, repo [16]byte, id model.BlobID) (bool, error) {
	if r.meta == nil {
		return false, metadata.ErrUnavailable
	}
	r.meta.mu.Lock()
	pubs := make([]metadata.Publication, 0, len(r.meta.pubs))
	for _, p := range r.meta.pubs {
		if p.Repository == repo {
			pubs = append(pubs, p)
		}
	}
	r.meta.mu.Unlock()
	for _, p := range pubs {
		cs, err := r.cs.Get(ctx, p.Changeset)
		if err != nil {
			return false, err
		}
		for _, op := range cs.Snapshot().Operations {
			if bid, ok := op.Target(); ok && bid == id {
				return true, nil
			}
		}
	}
	return false, nil
}

func (r *pubSimReachability) IsReachableAnywhere(ctx context.Context, id model.BlobID) (bool, error) {
	return r.IsReachable(ctx, r.repo, id)
}

type pubSimBlobDeleter struct {
	mu      sync.Mutex
	deleted map[model.BlobID]int
}

func (d *pubSimBlobDeleter) Delete(_ context.Context, id model.BlobID) error {
	d.mu.Lock()
	if d.deleted == nil {
		d.deleted = make(map[model.BlobID]int)
	}
	d.deleted[id]++
	d.mu.Unlock()
	return nil
}

func (d *pubSimBlobDeleter) isDeleted(id model.BlobID) bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.deleted[id] > 0
}

// NewPubSimHarness constructs an isolated on-disk publication simulation harness.
func NewPubSimHarness(ctx context.Context, rootDir string, repo [16]byte) (*PubSimHarness, error) {
	if ctx == nil || rootDir == "" {
		return nil, metadata.ErrInvalidArgument
	}
	blobDir := filepath.Join(rootDir, "blobs")
	objDir := filepath.Join(rootDir, "changesets")
	if err := os.MkdirAll(blobDir, 0700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(objDir, 0700); err != nil {
		return nil, err
	}
	_ = os.Chmod(blobDir, 0700)
	_ = os.Chmod(objDir, 0700)

	gen, err := blob.InitializeIngestRoot(ctx, blobDir)
	if err != nil {
		return nil, err
	}

	hooks := &pubSimFaultHook{}
	meta := pubSimNewMetadataStore(hooks)

	h := &PubSimHarness{
		repo:         repo,
		rootDir:      rootDir,
		blobDir:      blobDir,
		objDir:       objDir,
		gen:          gen,
		hooks:        hooks,
		meta:         meta,
		deleter:      &pubSimBlobDeleter{deleted: make(map[model.BlobID]int)},
		authorizer:   pubSimStageAuth{},
		acknowledged: make(map[model.ChangesetID]pubSimAckEntry),
	}
	h.now.Store(1700000000)
	if err := h.reopenStores(ctx); err != nil {
		return nil, err
	}
	return h, nil
}

func (m *pubSimMetadataStore) repairOutboxOnRestart() {
	m.mu.Lock()
	committed := make([]metadata.Publication, 0, len(m.pubs))
	for _, pub := range m.pubs {
		committed = append(committed, pub)
	}
	m.mu.Unlock()

	m.outboxMu.Lock()
	for _, pub := range committed {
		if _, exists := m.outbox[pub.Event]; !exists {
			m.outbox[pub.Event] = metadata.OutboxItem{ID: pub.Event, Publication: pub}
			m.order = append(m.order, pub.Event)
		}
	}
	m.outboxMu.Unlock()
}

func (h *PubSimHarness) reopenStores(ctx context.Context) error {
	h.closeStores()
	h.meta.repairOutboxOnRestart()
	recOpts := blob.ReceiptOptions{
		Blob:           blob.Options{MaxPayload: 1 << 20, MaxEncodedBytes: 2 << 20, MaxConcurrentOps: 32, RecoveryBatch: 64},
		MaxStoredBytes: 64 << 20,
		MaxObjects:     4096,
		MaxRecords:     4096,
	}
	ingest, err := blob.OpenIngestStore(ctx, h.blobDir, h.gen, recOpts, pubSimAllowReceipts{})
	if err != nil {
		return err
	}
	csStore, err := objects.OpenChangesets(h.objDir, objects.Options{
		MaxPayload:       model.MaxChangesetPayload,
		MaxConcurrentOps: 32,
		RecoveryBatch:    64,
	}, pubSimAllowObjects{})
	if err != nil {
		_ = ingest.Close()
		return err
	}
	for {
		done, rerr := csStore.RecoverTemps(ctx)
		if rerr != nil {
			_ = csStore.Close()
			_ = ingest.Close()
			return rerr
		}
		if done {
			break
		}
	}
	staging, err := blob.NewStagingLifecycle(
		h.authorizer,
		&pubSimReachability{meta: h.meta, repo: h.repo, cs: csStore},
		h.deleter,
		func() (time.Time, error) { return time.Unix(h.now.Load(), 0).UTC(), nil },
		blob.DefaultStageOptions(),
	)
	if err != nil {
		_ = csStore.Close()
		_ = ingest.Close()
		return err
	}
	h.ingest = ingest
	h.csStore = csStore
	h.staging = staging
	return nil
}

func (h *PubSimHarness) closeStores() {
	if h.staging != nil {
		_ = h.staging.Close()
		h.staging = nil
	}
	if h.csStore != nil {
		_ = h.csStore.Close()
		h.csStore = nil
	}
	if h.ingest != nil {
		_ = h.ingest.Close()
		h.ingest = nil
	}
}

// Close closes all underlying blob/object/staging stores cleanly.
func (h *PubSimHarness) Close() {
	if h == nil {
		return
	}
	h.hooks.disarm()
	h.closeStores()
}

// PublishWithInjectedCrash uploads the referenced blob, runs detached publication
// with one crash injected at crashAt, simulates process restart if crashed, and
// returns the explicit attempt report.
func (h *PubSimHarness) PublishWithInjectedCrash(
	ctx context.Context,
	scope metadata.Scope,
	key string,
	event metadata.EventID,
	pathBytes []byte,
	blobPayload []byte,
	parents []model.ChangesetID,
	crashAt PubSimCrashPoint,
) (PubSimAttemptReport, error) {
	bid, err := model.HashBlob(ctx, uint64(len(blobPayload)), bytes.NewReader(blobPayload))
	if err != nil {
		return PubSimAttemptReport{}, err
	}
	p, err := model.NewPath(pathBytes)
	if err != nil {
		return PubSimAttemptReport{}, err
	}
	op, err := model.NewOperation(p, model.SetRegular, &bid)
	if err != nil {
		return PubSimAttemptReport{}, err
	}
	author, err := model.NewMetadata([]byte(scope.Principal+"@local"), h.now.Load(), 0)
	if err != nil {
		return PubSimAttemptReport{}, err
	}
	csInput := model.ChangesetInput{
		RepoID:     scope.Repository,
		Author:     author,
		Parents:    append([]model.ChangesetID(nil), parents...),
		Operations: []model.Operation{op},
		Message:    []byte("sim-commit-" + key),
	}
	ownedCS, err := model.NewChangeset(csInput)
	if err != nil {
		return PubSimAttemptReport{}, err
	}
	csID, err := model.HashChangeset(ctx, ownedCS)
	if err != nil {
		return PubSimAttemptReport{}, err
	}

	h.hooks.arm(crashAt)
	defer h.hooks.disarm()

	bridge := &pubSimBlobBridge{
		store:     h.ingest,
		staging:   h.staging,
		deleter:   h.deleter,
		stageAuth: blob.StageScope{Repository: scope.Repository, Principal: scope.Principal, Session: scope.Session},
		hooks:     h.hooks,
	}
	if err := bridge.upload(ctx, bid, blobPayload); err != nil {
		triggered := h.hooks.didTrigger()
		var outcome = PubSimOutcomeFailed
		if errors.Is(err, metadata.ErrOutcomeUnknown) {
			outcome = PubSimOutcomeUncertain
		}
		if err2 := h.reopenStores(ctx); err2 != nil {
			return PubSimAttemptReport{}, err2
		}
		return PubSimAttemptReport{Point: crashAt, Outcome: outcome, ChangesetID: csID, Triggered: triggered, Err: err}, nil
	}

	mode := changesets.BaseRoot
	if len(parents) > 0 {
		mode = changesets.BaseDetached
	}
	budget := changesets.Budget{
		MaxPayloadBytes: 1 << 20,
		MaxParents:      16,
		MaxOperations:   64,
		MaxAliasBytes:   256,
		MaxDuration:     5 * time.Second,
		Tree: changesets.TreeBudget{
			MaxPages:       64,
			MaxEntries:     1024,
			MaxReadBytes:   65536,
			MaxMemoryBytes: 65536,
			MaxSteps:       1024,
			MaxQueue:       256,
		},
	}
	ports := changesets.PublishPorts{
		Authorize:  pubSimAllowPublishAuth{},
		Blobs:      bridge,
		Changesets: &pubSimChangesetWriter{store: h.csStore, hooks: h.hooks},
		Metadata:   h.meta,
		Parents:    h.meta,
		Trees:      pubSimAllowTree{},
	}
	res, err := changesets.PublishDetached(ctx, scope, changesets.PublishInput{
		MutationKey: key,
		Event:       event,
		Changeset:   csInput,
		Base:        changesets.BaseExpectation{Mode: mode},
	}, budget, ports)
	if err != nil {
		triggered := h.hooks.didTrigger()
		outcome := PubSimOutcomeFailed
		if errors.Is(err, metadata.ErrOutcomeUnknown) {
			outcome = PubSimOutcomeUncertain
		}
		if crashAt == PubSimCrashBeforeResponse || crashAt == PubSimCrashAfterEventEnqueue || crashAt == PubSimCrashBeforeEventEnqueue {
			outcome = PubSimOutcomeUncertain
		}
		if err2 := h.reopenStores(ctx); err2 != nil {
			return PubSimAttemptReport{}, err2
		}
		return PubSimAttemptReport{Point: crashAt, Outcome: outcome, ChangesetID: csID, Triggered: triggered, Err: err}, nil
	}

	if err := h.hooks.maybeCrash(PubSimCrashAfterResponse, true); err != nil {
		triggered := h.hooks.didTrigger()
		// Response was already produced/observed right at client boundary; mark acknowledged
		// and simulate immediate daemon crash+restart afterward.
		h.recordAck(res.Publication, bid, key, blobPayload)
		if err2 := h.reopenStores(ctx); err2 != nil {
			return PubSimAttemptReport{}, err2
		}
		return PubSimAttemptReport{Point: crashAt, Outcome: PubSimOutcomeAcknowledged, Publication: res.Publication, ChangesetID: res.ID, Triggered: triggered, Err: err}, nil
	}

	h.recordAck(res.Publication, bid, key, blobPayload)
	return PubSimAttemptReport{
		Point:       crashAt,
		Outcome:     PubSimOutcomeAcknowledged,
		Publication: res.Publication,
		ChangesetID: res.ID,
	}, nil
}

// RecoverOrRetry resolves an interrupted/uncertain attempt using the exact same
// MutationKey and EventID via changesets.RecoverPublication, ensuring idempotency.
func (h *PubSimHarness) RecoverOrRetry(
	ctx context.Context,
	scope metadata.Scope,
	key string,
	event metadata.EventID,
	pathBytes []byte,
	blobPayload []byte,
	parents []model.ChangesetID,
) (metadata.Publication, error) {
	h.hooks.disarm()
	bid, err := model.HashBlob(ctx, uint64(len(blobPayload)), bytes.NewReader(blobPayload))
	if err != nil {
		return metadata.Publication{}, err
	}
	p, err := model.NewPath(pathBytes)
	if err != nil {
		return metadata.Publication{}, err
	}
	op, err := model.NewOperation(p, model.SetRegular, &bid)
	if err != nil {
		return metadata.Publication{}, err
	}
	author, err := model.NewMetadata([]byte(scope.Principal+"@local"), h.now.Load(), 0)
	if err != nil {
		return metadata.Publication{}, err
	}
	csInput := model.ChangesetInput{
		RepoID:     scope.Repository,
		Author:     author,
		Parents:    append([]model.ChangesetID(nil), parents...),
		Operations: []model.Operation{op},
		Message:    []byte("sim-commit-" + key),
	}
	ownedCS, err := model.NewChangeset(csInput)
	if err != nil {
		return metadata.Publication{}, err
	}
	bridge := &pubSimBlobBridge{
		store:     h.ingest,
		staging:   h.staging,
		deleter:   h.deleter,
		stageAuth: blob.StageScope{Repository: scope.Repository, Principal: scope.Principal, Session: scope.Session},
		hooks:     h.hooks,
	}
	if err := bridge.upload(ctx, bid, blobPayload); err != nil {
		return metadata.Publication{}, err
	}
	id, err := model.HashChangeset(ctx, ownedCS)
	if err != nil {
		return metadata.Publication{}, err
	}
	var encoded bytes.Buffer
	if err := model.EncodeChangeset(ctx, &encoded, ownedCS); err != nil {
		return metadata.Publication{}, err
	}
	if _, err := h.csStore.Put(ctx, id, bytes.NewReader(encoded.Bytes())); err != nil {
		return metadata.Publication{}, err
	}

	pub, err := changesets.RecoverPublication(ctx, h.meta, scope, key, event, ownedCS, changesets.RecoveryOptions{
		MaxAttempts:    4,
		MaxDuration:    5 * time.Second,
		AttemptTimeout: time.Second,
		Backoff:        time.Millisecond,
	})
	if err != nil {
		return metadata.Publication{}, err
	}
	// Ensure outbox reflects the committed publication before recording acknowledgement.
	h.meta.repairOutboxOnRestart()

	h.recordAck(pub, bid, key, blobPayload)
	return pub, nil
}

func (h *PubSimHarness) recordAck(pub metadata.Publication, bid model.BlobID, key string, payload []byte) {
	h.ackMu.Lock()
	h.acknowledged[pub.Changeset] = pubSimAckEntry{
		pub:     pub,
		blobs:   []model.BlobID{bid},
		key:     key,
		payload: append([]byte(nil), payload...),
	}
	h.ackMu.Unlock()
}

// VerifyEveryAcknowledgedReachable checks that every acknowledged changeset is
// present in Metadata, decodable from Objects store, and every referenced blob
// survives OpenCanonical + SweepExpired protection against premature deletion.
func (h *PubSimHarness) VerifyEveryAcknowledgedReachable(ctx context.Context, scope metadata.Scope) error {
	h.ackMu.Lock()
	acked := make([]pubSimAckEntry, 0, len(h.acknowledged))
	for _, e := range h.acknowledged {
		acked = append(acked, e)
	}
	h.ackMu.Unlock()

	outboxLimit := uint32(len(acked) + 32)
	if outboxLimit > 256 {
		outboxLimit = 256
	}
	outboxPage, err := h.meta.ListOutbox(ctx, scope, metadata.OutboxQuery{Limit: outboxLimit})
	if err != nil {
		return fmt.Errorf("ListOutbox failed: %w", err)
	}
	outboxEvents := make(map[metadata.EventID]metadata.Publication, len(outboxPage.Items))
	for _, it := range outboxPage.Items {
		outboxEvents[it.ID] = it.Publication
	}

	for _, entry := range acked {
		pub, err := h.meta.GetPublication(ctx, scope, entry.pub.Changeset)
		if err != nil || pub != entry.pub {
			return fmt.Errorf("missing or mismatched publication for %v: got=%+v err=%v", entry.pub.Changeset, pub, err)
		}
		if outPub, ok := outboxEvents[entry.pub.Event]; !ok && !h.meta.isAcked(entry.pub.Event) {
			return fmt.Errorf("missing outbox event %s for acknowledged changeset %v", entry.pub.Event, entry.pub.Changeset)
		} else if ok && outPub != entry.pub {
			return fmt.Errorf("outbox publication mismatch for %s: got=%+v want=%+v", entry.pub.Event, outPub, entry.pub)
		}
		cs, err := h.csStore.Get(ctx, entry.pub.Changeset)
		if err != nil {
			return fmt.Errorf("missing canonical changeset %v: %w", entry.pub.Changeset, err)
		}
		gotID, err := model.HashChangeset(ctx, cs)
		if err != nil || gotID != entry.pub.Changeset {
			return fmt.Errorf("corrupt changeset %v: hash=%v err=%v", entry.pub.Changeset, gotID, err)
		}
		for _, bid := range entry.blobs {
			if h.deleter.isDeleted(bid) {
				return fmt.Errorf("acknowledged blob %v was deleted", bid)
			}
			rec, err := h.ingest.Lookup(ctx, bid)
			if err != nil || rec == (blob.IngestRecord{}) {
				return fmt.Errorf("missing ingest receipt for blob %v: %w", bid, err)
			}
		}
	}

	// Advance clock past staging grace TTL and run SweepExpired BEFORE reopening stores so
	// StagingLifecycle actively evaluates every staged upload: no acknowledged blob may be deleted!
	h.now.Add(int64((blob.DefaultMaxGracePeriod + time.Hour) / time.Second))
	if _, err := h.staging.SweepExpired(ctx, blob.StageScope{
		Repository: scope.Repository,
		Principal:  scope.Principal,
		Session:    scope.Session,
	}, 256); err != nil {
		return fmt.Errorf("SweepExpired failed: %w", err)
	}
	for _, entry := range acked {
		for _, bid := range entry.blobs {
			if h.deleter.isDeleted(bid) {
				return fmt.Errorf("sweep deleted reachable acknowledged blob %v", bid)
			}
			if rec, err := h.ingest.Lookup(ctx, bid); err != nil || rec == (blob.IngestRecord{}) {
				return fmt.Errorf("sweep invalidated reachable acknowledged blob %v: %w", bid, err)
			}
		}
	}

	// Verify exact byte-for-byte canonical blob payloads on disk by closing IngestStore,
	// checking canonical blob decoding via Filesystem, and cleanly reopening all stores.
	h.closeStores()
	fs, err := blob.OpenFilesystem(h.blobDir, blob.Options{MaxPayload: 1 << 20, MaxEncodedBytes: 2 << 20, MaxConcurrentOps: 16, RecoveryBatch: 64})
	if err != nil {
		return fmt.Errorf("OpenFilesystem for canonical audit failed: %w", err)
	}
	for {
		done, rerr := fs.RecoverTemps(ctx)
		if rerr != nil {
			_ = fs.Close()
			return fmt.Errorf("Filesystem RecoverTemps failed: %w", rerr)
		}
		if done {
			break
		}
	}
	for _, entry := range acked {
		for _, bid := range entry.blobs {
			rc, err := fs.OpenCanonical(ctx, bid)
			if err != nil {
				_ = fs.Close()
				return fmt.Errorf("missing canonical blob %v: %w", bid, err)
			}
			var decoded bytes.Buffer
			_, decErr := model.DecodeBlob(ctx, rc, bid, &decoded, 1<<20)
			closeErr := rc.Close()
			if decErr != nil || closeErr != nil {
				_ = fs.Close()
				return fmt.Errorf("decode canonical blob %v: dec=%v close=%v", bid, decErr, closeErr)
			}
			if !bytes.Equal(decoded.Bytes(), entry.payload) {
				_ = fs.Close()
				return fmt.Errorf("blob %v content mismatch", bid)
			}
		}
	}
	if err := fs.Close(); err != nil {
		return fmt.Errorf("close audit filesystem failed: %w", err)
	}
	if err := h.reopenStores(ctx); err != nil {
		return fmt.Errorf("reopen stores after canonical audit failed: %w", err)
	}
	return nil
}

// IsBlobSwept reports whether StagingLifecycle swept the given blob as expired and unreachable.
func (h *PubSimHarness) IsBlobSwept(id model.BlobID) bool {
	return h.deleter.isDeleted(id)
}

// StageUnpublishedOrphanBlob stages and ingests a blob without committing metadata,
// simulating an abandoned pre-commit upload whose grace period can later be swept.
func (h *PubSimHarness) StageUnpublishedOrphanBlob(ctx context.Context, scope metadata.Scope, payload []byte) (model.BlobID, error) {
	bid, err := model.HashBlob(ctx, uint64(len(payload)), bytes.NewReader(payload))
	if err != nil {
		return model.BlobID{}, err
	}
	bridge := &pubSimBlobBridge{
		store:     h.ingest,
		staging:   h.staging,
		deleter:   h.deleter,
		stageAuth: blob.StageScope{Repository: scope.Repository, Principal: scope.Principal, Session: scope.Session},
		hooks:     h.hooks,
	}
	if err := bridge.upload(ctx, bid, payload); err != nil {
		return model.BlobID{}, err
	}
	return bid, nil
}

// DrainAndCountOutbox acks all unacknowledged outbox items for scope and verifies no duplicate event IDs appear.
func (h *PubSimHarness) DrainAndCountOutbox(ctx context.Context, scope metadata.Scope) ([]metadata.OutboxItem, error) {
	seen := make(map[metadata.EventID]struct{})
	var drained []metadata.OutboxItem
	for {
		page, err := h.meta.ListOutbox(ctx, scope, metadata.OutboxQuery{Limit: 256})
		if err != nil {
			return nil, err
		}
		if len(page.Items) == 0 {
			break
		}
		for _, it := range page.Items {
			if _, dup := seen[it.ID]; dup {
				return nil, fmt.Errorf("duplicate outbox item %s", it.ID)
			}
			seen[it.ID] = struct{}{}
			if err := h.meta.AckOutbox(ctx, scope, it.ID); err != nil {
				return nil, err
			}
			drained = append(drained, it)
		}
	}
	return drained, nil
}

// VerifyConflictingKeyReuse asserts reusing key with a divergent changeset fails with ErrConflict.
func (h *PubSimHarness) VerifyConflictingKeyReuse(ctx context.Context, scope metadata.Scope, key string, event metadata.EventID, conflictPath []byte, parents []model.ChangesetID) error {
	author, err := model.NewMetadata([]byte(scope.Principal+"@local"), h.now.Load(), 0)
	if err != nil {
		return err
	}
	p, err := model.NewPath(conflictPath)
	if err != nil {
		return err
	}
	op, err := model.NewOperation(p, model.Delete, nil)
	if err != nil {
		return err
	}
	otherCS, err := model.NewChangeset(model.ChangesetInput{
		RepoID:     scope.Repository,
		Author:     author,
		Parents:    append([]model.ChangesetID(nil), parents...),
		Operations: []model.Operation{op},
		Message:    []byte("conflict-" + key),
	})
	if err != nil {
		return err
	}
	_, err = changesets.PublishWithRecovery(ctx, h.meta, scope, key, event, otherCS, changesets.RecoveryOptions{
		MaxAttempts: 2, MaxDuration: time.Second, AttemptTimeout: time.Second,
	})
	if !errors.Is(err, metadata.ErrConflict) {
		return fmt.Errorf("expected ErrConflict for key reuse, got %v", err)
	}
	return nil
}

// RunPublicationCrashSimulation executes C1 and C2 assertions across all crash boundaries.
func RunPublicationCrashSimulation(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	repo := [16]byte{0x68, 0x01, 0x02}
	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "sess-sim", PolicyVersion: 0}

	dir, err := os.MkdirTemp("", "pubsim-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	h, err := NewPubSimHarness(ctx, dir, repo)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	var parent []model.ChangesetID
	for idx, pt := range AllPubSimCrashPoints() {
		key := fmt.Sprintf("key-%02d-%s", idx, pt)
		event := metadata.EventID(fmt.Sprintf("evt-%02d-%s", idx, pt))
		pathBytes := []byte(fmt.Sprintf("sim/%02d_%s.txt", idx, pt))
		payload := make([]byte, 128)
		_, _ = rand.Read(payload)

		rep, err := h.PublishWithInjectedCrash(ctx, scope, key, event, pathBytes, payload, parent, pt)
		if err != nil {
			t.Fatalf("crash simulation setup failed at %s: %v", pt, err)
		}

		if pt != PubSimCrashNone && !rep.Triggered {
			t.Fatalf("crash hook at %s never triggered (outcome=%v err=%v)", pt, rep.Outcome, rep.Err)
		}

		// C1/C2: Pre-metadata stage crashes classify definitively as failed; any crash at/after
		// the Metadata.Publish boundary classifies uncertain (ErrOutcomeUnknown) to the caller
		// and recovers deterministically via idempotency without duplication or loss.
		switch pt {
		case PubSimCrashBeforeBlobWrite, PubSimCrashAfterBlobWrite, PubSimCrashBeforeChangesetWrite, PubSimCrashAfterChangesetWrite:
			if rep.Outcome != PubSimOutcomeFailed {
				t.Fatalf("point %s expected failed outcome, got %v (err=%v)", pt, rep.Outcome, rep.Err)
			}
		case PubSimCrashBeforeMetadataCommit, PubSimCrashAfterMetadataCommit, PubSimCrashBeforeEventEnqueue, PubSimCrashAfterEventEnqueue, PubSimCrashBeforeResponse:
			if rep.Outcome != PubSimOutcomeUncertain {
				t.Fatalf("point %s expected uncertain outcome, got %v (err=%v)", pt, rep.Outcome, rep.Err)
			}
		case PubSimCrashAfterResponse:
			if rep.Outcome != PubSimOutcomeAcknowledged {
				t.Fatalf("point %s expected acknowledged outcome, got %v", pt, rep.Outcome)
			}
		}

		pub, err := h.RecoverOrRetry(ctx, scope, key, event, pathBytes, payload, parent)
		if err != nil {
			t.Fatalf("RecoverOrRetry failed at %s: %v", pt, err)
		}
		if pub.Changeset != rep.ChangesetID {
			t.Fatalf("point %s changeset mismatch: got=%v want=%v", pt, pub.Changeset, rep.ChangesetID)
		}

		// Idempotent replay with identical key returns exact same Publication even after subsequent commits.
		pubReplay, err := h.RecoverOrRetry(ctx, scope, key, event, pathBytes, payload, parent)
		if err != nil || pubReplay != pub {
			t.Fatalf("point %s replay diverged: replay=%+v want=%+v err=%v", pt, pubReplay, pub, err)
		}

		// Reusing the exact same key for a DIFFERENT payload MUST fail with ErrConflict without corrupting pub.
		otherAuthor, err := model.NewMetadata([]byte(scope.Principal+"@local"), h.now.Load(), 0)
		if err != nil {
			t.Fatal(err)
		}
		otherPath, err := model.NewPath([]byte(fmt.Sprintf("sim/conflict-%02d.txt", idx)))
		if err != nil {
			t.Fatal(err)
		}
		otherOp, err := model.NewOperation(otherPath, model.Delete, nil)
		if err != nil {
			t.Fatal(err)
		}
		otherCS, err := model.NewChangeset(model.ChangesetInput{
			RepoID:     repo,
			Author:     otherAuthor,
			Parents:    parent,
			Operations: []model.Operation{otherOp},
			Message:    []byte("conflicting-payload-" + key),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := changesets.PublishWithRecovery(ctx, h.meta, scope, key, event, otherCS, changesets.RecoveryOptions{
			MaxAttempts: 2, MaxDuration: time.Second, AttemptTimeout: time.Second,
		}); !errors.Is(err, metadata.ErrConflict) {
			t.Fatalf("point %s key reuse with divergent payload allowed: err=%v", pt, err)
		}

		parent = []model.ChangesetID{pub.Changeset}
	}

	if err := h.VerifyEveryAcknowledgedReachable(ctx, scope); err != nil {
		t.Fatalf("post-crash reachability audit failed: %v", err)
	}
}
