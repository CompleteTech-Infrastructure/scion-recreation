package changesets

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/blob"
	"canopy.local/canopy/internal/storage/metadata"
	"canopy.local/canopy/internal/storage/objects"
)

type publishAuthFake func(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error

func (f publishAuthFake) AuthorizePublish(ctx context.Context, s metadata.Scope, in model.ChangesetInput, id model.ChangesetID) error {
	return f(ctx, s, in, id)
}

type allowReceiptsFake struct{}

func (allowReceiptsFake) Authorize(context.Context, model.BlobID, string) error { return nil }

type allowObjectsFake struct{}

func (allowObjectsFake) Authorize(context.Context, model.ChangesetID, string) error { return nil }

// localPublishMetadata is an atomic local metadata.Port test store verifying
// publication, mutation idempotency, outbox atomicity, and zero ref mutations.
type localPublishMetadata struct {
	mu          sync.Mutex
	pubs        map[model.ChangesetID]metadata.Publication
	byMut       map[string]metadata.PublicationStatus
	byEvent     map[metadata.EventID]metadata.Publication
	outbox      []metadata.OutboxItem
	acked       map[metadata.EventID]bool
	refs        map[string]metadata.RefValue
	casCalls    atomic.Int64
	getRefCalls atomic.Int64
	hook        func(stage string) error
	hookCtx     func(ctx context.Context, stage string) error
	seq         int
}

func newLocalPublishMetadata() *localPublishMetadata {
	return &localPublishMetadata{
		pubs:    make(map[model.ChangesetID]metadata.Publication),
		byMut:   make(map[string]metadata.PublicationStatus),
		byEvent: make(map[metadata.EventID]metadata.Publication),
		acked:   make(map[metadata.EventID]bool),
		refs:    make(map[string]metadata.RefValue),
	}
}

func (m *localPublishMetadata) Publish(ctx context.Context, s metadata.Scope, r metadata.PublishRequest) (metadata.Publication, error) {
	if err := r.Validate(s); err != nil {
		return metadata.Publication{}, err
	}
	intent, err := metadata.NewPublicationIntent(ctx, s, r)
	if err != nil {
		return metadata.Publication{}, err
	}
	if m.hook != nil {
		if err := m.hook("publish-before-tx"); err != nil {
			return metadata.Publication{}, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	mk := s.Principal + "\x00" + r.Mutation.Key
	if st, ok := m.byMut[mk]; ok {
		if st.Result.Changeset != r.ID {
			return metadata.Publication{}, metadata.ErrConflict
		}
		if st.State == metadata.WriteCommitted {
			return st.Result, nil
		}
		return metadata.Publication{}, st.Failure
	}
	// Verify all parents are published in the same repository inside the tx.
	for _, p := range r.Changeset.Snapshot().Parents {
		if _, ok := m.pubs[p]; !ok {
			return metadata.Publication{}, metadata.ErrFailedPrecondition
		}
	}
	if existing, ok := m.pubs[r.ID]; ok {
		st := metadata.PublicationStatus{State: metadata.WriteCommitted, Result: existing}
		m.byMut[mk] = st
		return existing, nil
	}
	if bound, ok := m.byEvent[r.Event]; ok && bound.Changeset != r.ID {
		return metadata.Publication{}, metadata.ErrConflict
	}
	_ = intent
	m.seq++
	pub := metadata.Publication{
		Repository: s.Repository,
		Changeset:  r.ID,
		ID:         metadata.PublicationID(fmt.Sprintf("pub-%d", m.seq)),
		Event:      r.Event,
	}
	if m.hook != nil {
		if err := m.hook("publish-before-commit"); err != nil {
			return metadata.Publication{}, err
		}
	}
	// Atomic commit of publication + mutation status + outbox item.
	m.pubs[r.ID] = pub
	m.byEvent[r.Event] = pub
	m.byMut[mk] = metadata.PublicationStatus{State: metadata.WriteCommitted, Result: pub}
	m.outbox = append(m.outbox, metadata.OutboxItem{ID: pub.Event, Publication: pub})
	if m.hook != nil {
		if err := m.hook("publish-after-commit-unknown"); err != nil {
			return metadata.Publication{}, err
		}
	}
	if m.hookCtx != nil {
		if err := m.hookCtx(ctx, "publish-after-commit-unknown"); err != nil {
			return metadata.Publication{}, err
		}
	}
	return pub, nil
}

func (m *localPublishMetadata) GetPublication(_ context.Context, _ metadata.Scope, id model.ChangesetID) (metadata.Publication, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	pub, ok := m.pubs[id]
	if !ok {
		return metadata.Publication{}, metadata.ErrNotFound
	}
	return pub, nil
}

func (m *localPublishMetadata) GetPublicationStatus(_ context.Context, s metadata.Scope, key string) (metadata.PublicationStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.byMut[s.Principal+"\x00"+key]
	if !ok {
		return metadata.PublicationStatus{}, metadata.ErrNotFound
	}
	return st, nil
}

func (m *localPublishMetadata) CASRef(context.Context, metadata.Scope, metadata.RefCAS) (metadata.RefValue, error) {
	m.casCalls.Add(1)
	return metadata.RefValue{}, errors.New("CASRef must never be called by PublishDetached")
}

func (m *localPublishMetadata) GetRef(context.Context, metadata.Scope, string) (metadata.RefValue, error) {
	m.getRefCalls.Add(1)
	return metadata.RefValue{}, errors.New("GetRef must never be called by PublishDetached")
}

func (m *localPublishMetadata) PutDerived(context.Context, metadata.Scope, metadata.DerivedWrite) (metadata.DerivedResult, error) {
	return metadata.DerivedResult{}, metadata.ErrFailedPrecondition
}

func (m *localPublishMetadata) GetDerived(context.Context, metadata.Scope, metadata.DerivedIdentity) (metadata.DerivedResult, error) {
	return metadata.DerivedResult{}, metadata.ErrNotFound
}

func (m *localPublishMetadata) ListOutbox(_ context.Context, _ metadata.Scope, q metadata.OutboxQuery) (metadata.OutboxPage, error) {
	if err := q.Validate(); err != nil {
		return metadata.OutboxPage{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var items []metadata.OutboxItem
	for _, it := range m.outbox {
		if !m.acked[it.ID] {
			items = append(items, it)
		}
		if len(items) == int(q.Limit) {
			break
		}
	}
	return metadata.OutboxPage{Items: items}, nil
}

func (m *localPublishMetadata) AckOutbox(_ context.Context, _ metadata.Scope, id metadata.EventID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.byEvent[id]; !ok {
		return metadata.ErrNotFound
	}
	m.acked[id] = true
	return nil
}

func setupRealBlobAndObjectStores(t *testing.T) (*blob.IngestStore, *objects.Changesets) {
	t.Helper()
	ctx := context.Background()
	blobDir := filepath.Join(t.TempDir(), "blobs")
	if err := os.MkdirAll(blobDir, 0700); err != nil {
		t.Fatal(err)
	}
	gen, err := blob.InitializeIngestRoot(ctx, blobDir)
	if err != nil {
		t.Fatal(err)
	}
	ro := blob.ReceiptOptions{
		Blob:           blob.Options{MaxPayload: 1 << 20, MaxEncodedBytes: 2 << 20, MaxConcurrentOps: 8, RecoveryBatch: 64},
		MaxStoredBytes: 64 << 20,
		MaxObjects:     1024,
		MaxRecords:     1024,
	}
	ingest, err := blob.OpenIngestStore(ctx, blobDir, gen, ro, allowReceiptsFake{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ingest.Close() })

	objDir := filepath.Join(t.TempDir(), "objects")
	if err := os.MkdirAll(objDir, 0700); err != nil {
		t.Fatal(err)
	}
	objOpts := objects.Options{MaxPayload: 1 << 20, MaxConcurrentOps: 8, RecoveryBatch: 64}
	objStore, err := objects.OpenChangesets(objDir, objOpts, allowObjectsFake{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := objStore.RecoverTemps(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = objStore.Close() })
	return ingest, objStore
}

func encodeBlobFrameForPublish(t *testing.T, payload []byte) (model.BlobID, []byte) {
	t.Helper()
	ctx := context.Background()
	id, err := model.HashBlob(ctx, uint64(len(payload)), bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := model.EncodeBlob(ctx, &buf, uint64(len(payload)), bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	return id, buf.Bytes()
}

func TestPublishDetachedRealDiskEndToEndRootAndChild(t *testing.T) {
	ctx := context.Background()
	scope, _, budget := fixture()
	ingest, objStore := setupRealBlobAndObjectStores(t)
	meta := newLocalPublishMetadata()
	meta.refs["refs/heads/main"] = metadata.RefValue{}

	// Persist real durable blobs via blob.IngestStore before PublishDetached.
	p1Bytes := []byte("file one bytes\n")
	blob1, frame1 := encodeBlobFrameForPublish(t, p1Bytes)
	if _, err := ingest.Put(ctx, blob1, uint64(len(p1Bytes)), bytes.NewReader(frame1)); err != nil {
		t.Fatal(err)
	}
	p2Bytes := []byte("child edit bytes\n")
	blob2, frame2 := encodeBlobFrameForPublish(t, p2Bytes)
	if _, err := ingest.Put(ctx, blob2, uint64(len(p2Bytes)), bytes.NewReader(frame2)); err != nil {
		t.Fatal(err)
	}

	p1, _ := model.NewPath([]byte("dir/a.txt"))
	p2, _ := model.NewPath([]byte("dir/b.txt"))
	op1, _ := model.NewOperation(p1, model.SetRegular, &blob1)
	op2, _ := model.NewOperation(p2, model.SetExecutable, &blob2)
	// Duplicate reference to blob1 verifies deduplication in collectUniqueBlobs.
	op1dup, _ := model.NewOperation(p2, model.SetRegular, &blob1)

	ports := PublishPorts{
		Authorize:  publishAuthFake(func(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error { return nil }),
		Blobs:      BlobReceiptChecker(ingest),
		Changesets: ObjectsStoreWriter(objStore),
		Metadata:   meta,
		Trees:      treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error { return nil }),
	}

	rootIn := model.ChangesetInput{
		RepoID:     scope.Repository,
		Author:     model.Metadata{},
		Message:    []byte("root"),
		Operations: []model.Operation{op1, op1dup},
	}
	res1, err := PublishDetached(ctx, scope, PublishInput{
		MutationKey: "pub/root/1",
		Event:       "evt-root-1",
		Changeset:   rootIn,
		Base:        BaseExpectation{Mode: BaseRoot},
	}, budget, ports)
	if err != nil {
		t.Fatalf("PublishDetached root: %v", err)
	}
	if res1.DurableBlobs != 1 || res1.Publication.Changeset != res1.ID || res1.Publication.Event != "evt-root-1" {
		t.Fatalf("unexpected root result: %+v", res1)
	}

	// Child detached changeset builds on root parent.
	childIn := model.ChangesetInput{
		RepoID:     scope.Repository,
		Parents:    []model.ChangesetID{res1.ID},
		Message:    []byte("child"),
		Operations: []model.Operation{op2},
	}
	res2, err := PublishDetached(ctx, scope, PublishInput{
		MutationKey: "pub/child/1",
		Event:       "evt-child-1",
		Changeset:   childIn,
		Base:        BaseExpectation{Mode: BaseDetached},
	}, budget, ports)
	if err != nil {
		t.Fatalf("PublishDetached child: %v", err)
	}

	// Verify real persisted changeset object readable, metadata publication, atomic outbox, and zero ref calls.
	if _, err := objStore.Get(ctx, res1.ID); err != nil {
		t.Fatalf("objStore.Get root: %v", err)
	}
	if _, err := objStore.Get(ctx, res2.ID); err != nil {
		t.Fatalf("objStore.Get child: %v", err)
	}
	outbox, err := meta.ListOutbox(ctx, scope, metadata.OutboxQuery{Limit: 10})
	if err != nil || len(outbox.Items) != 2 || outbox.Items[0].Publication != res1.Publication || outbox.Items[1].Publication != res2.Publication {
		t.Fatalf("outbox mismatch: items=%+v err=%v", outbox.Items, err)
	}
	if meta.casCalls.Load() != 0 || meta.getRefCalls.Load() != 0 || meta.refs["refs/heads/main"] != (metadata.RefValue{}) {
		t.Fatalf("ref access/mutation occurred during detached publish")
	}

	// Replay with same MutationKey returns exact Publication without adding duplicate outbox entry.
	replay, err := PublishDetached(ctx, scope, PublishInput{
		MutationKey: "pub/child/1",
		Event:       "evt-child-1",
		Changeset:   childIn,
		Base:        BaseExpectation{Mode: BaseDetached},
	}, budget, ports)
	if err != nil || replay.Publication != res2.Publication {
		t.Fatalf("idempotent replay mismatch: err=%v replay=%+v", err, replay)
	}
	outboxAfter, _ := meta.ListOutbox(ctx, scope, metadata.OutboxQuery{Limit: 10})
	if len(outboxAfter.Items) != 2 {
		t.Fatalf("duplicate outbox entry emitted on replay: %d", len(outboxAfter.Items))
	}
}

func TestPublishDetachedFaultsAtEveryStageNeverAcknowledgeLostOrMutateRef(t *testing.T) {
	ctx := context.Background()
	scope, _, budget := fixture()
	ingest, objStore := setupRealBlobAndObjectStores(t)

	durablePayload := []byte("durable")
	blobDurable, frameDurable := encodeBlobFrameForPublish(t, durablePayload)
	if _, err := ingest.Put(ctx, blobDurable, uint64(len(durablePayload)), bytes.NewReader(frameDurable)); err != nil {
		t.Fatal(err)
	}
	blobMissing, _ := encodeBlobFrameForPublish(t, []byte("missing-never-ingested"))

	pA, _ := model.NewPath([]byte("a"))
	opDurable, _ := model.NewOperation(pA, model.SetRegular, &blobDurable)
	opMissing, _ := model.NewOperation(pA, model.SetRegular, &blobMissing)

	// 1. Authz rejection must happen BEFORE parent/tree/blob/object/metadata access.
	{
		meta := newLocalPublishMetadata()
		var touched []string
		ports := PublishPorts{
			Authorize: publishAuthFake(func(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error {
				return metadata.ErrPermissionDenied
			}),
			Blobs: blobDurabilityFake(func(context.Context, metadata.Scope, model.BlobID) error {
				touched = append(touched, "blob")
				return nil
			}),
			Changesets: changesetWriterFake(func(context.Context, metadata.Scope, model.ChangesetID, io.Reader) error {
				touched = append(touched, "object")
				return nil
			}),
			Metadata: meta,
			Parents: parentFake(func(context.Context, metadata.Scope, model.ChangesetID) (metadata.Publication, error) {
				touched = append(touched, "parent")
				return metadata.Publication{}, nil
			}),
			Trees: treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error {
				touched = append(touched, "tree")
				return nil
			}),
		}
		_, err := PublishDetached(ctx, scope, PublishInput{
			MutationKey: "fault-authz",
			Event:       "evt-authz",
			Changeset:   model.ChangesetInput{RepoID: scope.Repository, Parents: []model.ChangesetID{parentID(1)}, Operations: []model.Operation{opDurable}},
			Base:        BaseExpectation{Mode: BaseDetached},
		}, budget, ports)
		if !errors.Is(err, metadata.ErrPermissionDenied) || len(touched) != 0 || meta.casCalls.Load() != 0 {
			t.Fatalf("authz failure leaked/probed: err=%v touched=%v", err, touched)
		}
	}

	// 2. Missing parent fails before blob/object/metadata commit.
	{
		meta := newLocalPublishMetadata()
		objectCalled := false
		ports := PublishPorts{
			Authorize: publishAuthFake(func(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error { return nil }),
			Blobs:     BlobReceiptChecker(ingest),
			Changesets: changesetWriterFake(func(context.Context, metadata.Scope, model.ChangesetID, io.Reader) error {
				objectCalled = true
				return nil
			}),
			Metadata: meta,
			Trees:    treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error { return nil }),
		}
		_, err := PublishDetached(ctx, scope, PublishInput{
			MutationKey: "fault-parent",
			Event:       "evt-parent",
			Changeset:   model.ChangesetInput{RepoID: scope.Repository, Parents: []model.ChangesetID{parentID(99)}, Operations: []model.Operation{opDurable}},
			Base:        BaseExpectation{Mode: BaseDetached},
		}, budget, ports)
		if !errors.Is(err, metadata.ErrNotFound) || objectCalled || len(meta.outbox) != 0 || meta.casCalls.Load() != 0 {
			t.Fatalf("missing parent fault failed: err=%v objectCalled=%v outbox=%d", err, objectCalled, len(meta.outbox))
		}
	}

	// 3. Missing durable blob fails before object write or metadata commit.
	{
		meta := newLocalPublishMetadata()
		objectCalled := false
		ports := PublishPorts{
			Authorize: publishAuthFake(func(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error { return nil }),
			Blobs:     BlobReceiptChecker(ingest),
			Changesets: changesetWriterFake(func(context.Context, metadata.Scope, model.ChangesetID, io.Reader) error {
				objectCalled = true
				return nil
			}),
			Metadata: meta,
			Trees:    treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error { return nil }),
		}
		_, err := PublishDetached(ctx, scope, PublishInput{
			MutationKey: "fault-blob",
			Event:       "evt-blob",
			Changeset:   model.ChangesetInput{RepoID: scope.Repository, Operations: []model.Operation{opMissing}},
			Base:        BaseExpectation{Mode: BaseRoot},
		}, budget, ports)
		if !errors.Is(err, metadata.ErrNotFound) || objectCalled || len(meta.pubs) != 0 || len(meta.outbox) != 0 {
			t.Fatalf("missing blob fault failed: err=%v objectCalled=%v", err, objectCalled)
		}
	}

	// 4. Changeset object write failure (e.g. fsync/unknown) stops before metadata publish.
	for _, simErr := range []error{objects.ErrUnavailable, objects.ErrOutcomeUnknown} {
		meta := newLocalPublishMetadata()
		ports := PublishPorts{
			Authorize:  publishAuthFake(func(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error { return nil }),
			Blobs:      BlobReceiptChecker(ingest),
			Changesets: changesetWriterFake(func(context.Context, metadata.Scope, model.ChangesetID, io.Reader) error { return simErr }),
			Metadata:   meta,
			Trees:      treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error { return nil }),
		}
		res, err := PublishDetached(ctx, scope, PublishInput{
			MutationKey: "fault-obj",
			Event:       "evt-obj",
			Changeset:   model.ChangesetInput{RepoID: scope.Repository, Operations: []model.Operation{opDurable}},
			Base:        BaseExpectation{Mode: BaseRoot},
		}, budget, ports)
		wantErr := metadata.ErrUnavailable
		if errors.Is(simErr, objects.ErrOutcomeUnknown) {
			wantErr = metadata.ErrOutcomeUnknown
		}
		if !errors.Is(err, wantErr) || res != (PublishResult{}) || len(meta.pubs) != 0 || len(meta.outbox) != 0 {
			t.Fatalf("object fault %v: got res=%+v err=%v", simErr, res, err)
		}
	}

	// 5. Metadata pre-commit fault leaves zero publication and zero outbox.
	{
		meta := newLocalPublishMetadata()
		meta.hook = func(stage string) error {
			if stage == "publish-before-commit" {
				return metadata.ErrUnavailable
			}
			return nil
		}
		ports := PublishPorts{
			Authorize:  publishAuthFake(func(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error { return nil }),
			Blobs:      BlobReceiptChecker(ingest),
			Changesets: ObjectsStoreWriter(objStore),
			Metadata:   meta,
			Trees:      treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error { return nil }),
		}
		res, err := PublishDetached(ctx, scope, PublishInput{
			MutationKey: "fault-meta-pre",
			Event:       "evt-meta-pre",
			Changeset:   model.ChangesetInput{RepoID: scope.Repository, Operations: []model.Operation{opDurable}},
			Base:        BaseExpectation{Mode: BaseRoot},
		}, budget, ports)
		if !errors.Is(err, metadata.ErrUnavailable) || res != (PublishResult{}) || len(meta.pubs) != 0 || len(meta.outbox) != 0 || meta.casCalls.Load() != 0 {
			t.Fatalf("pre-commit fault failed: res=%+v err=%v", res, err)
		}
	}

	// 6. Metadata post-commit ambiguous fault returns ErrOutcomeUnknown + zero result (never false success),
	// and same-key retry resolves cleanly without duplicate outbox item.
	{
		meta := newLocalPublishMetadata()
		failOnce := true
		meta.hook = func(stage string) error {
			if stage == "publish-after-commit-unknown" && failOnce {
				failOnce = false
				return metadata.ErrOutcomeUnknown
			}
			return nil
		}
		ports := PublishPorts{
			Authorize:  publishAuthFake(func(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error { return nil }),
			Blobs:      BlobReceiptChecker(ingest),
			Changesets: ObjectsStoreWriter(objStore),
			Metadata:   meta,
			Trees:      treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error { return nil }),
		}
		in := PublishInput{
			MutationKey: "fault-meta-ambig",
			Event:       "evt-meta-ambig",
			Changeset:   model.ChangesetInput{RepoID: scope.Repository, Operations: []model.Operation{opDurable}},
			Base:        BaseExpectation{Mode: BaseRoot},
		}
		res, err := PublishDetached(ctx, scope, in, budget, ports)
		if !errors.Is(err, metadata.ErrOutcomeUnknown) || res != (PublishResult{}) || meta.casCalls.Load() != 0 {
			t.Fatalf("ambiguous commit must fail ErrOutcomeUnknown with zero result: res=%+v err=%v", res, err)
		}
		recovered, err := PublishDetached(ctx, scope, in, budget, ports)
		if err != nil || recovered.Publication.Event != "evt-meta-ambig" || len(meta.outbox) != 1 || meta.casCalls.Load() != 0 {
			t.Fatalf("same-key retry recovery failed: res=%+v err=%v outbox=%d", recovered, err, len(meta.outbox))
		}
	}

	// 7. Reject ref-expectation BaseModes (BaseAliasAbsent / BaseAliasPresent) on detached publish.
	{
		meta := newLocalPublishMetadata()
		gen := uint64(1)
		ports := PublishPorts{
			Authorize:  publishAuthFake(func(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error { return nil }),
			Blobs:      BlobReceiptChecker(ingest),
			Changesets: ObjectsStoreWriter(objStore),
			Metadata:   meta,
			Trees:      treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error { return nil }),
		}
		for _, mode := range []BaseExpectation{
			{Mode: BaseAliasAbsent, Alias: "refs/heads/main"},
			{Mode: BaseAliasPresent, Alias: "refs/heads/main", ExpectedTarget: parentID(1), ExpectedGeneration: &gen},
		} {
			if _, err := PublishDetached(ctx, scope, PublishInput{
				MutationKey: "reject-alias",
				Event:       "evt-alias",
				Changeset:   model.ChangesetInput{RepoID: scope.Repository, Parents: []model.ChangesetID{parentID(1)}},
				Base:        mode,
			}, budget, ports); !errors.Is(err, metadata.ErrInvalidArgument) {
				t.Fatalf("BaseMode %v err=%v, want ErrInvalidArgument", mode.Mode, err)
			}
		}
		if meta.casCalls.Load() != 0 || meta.getRefCalls.Load() != 0 {
			t.Fatal("ref methods called on detached publish")
		}
	}

	// 8. Corrupt metadata.Publication response fails ErrCorruptData with zero result; concurrent detached publishes pass -race.
	{
		badMeta := &corruptPubMetadata{localPublishMetadata: newLocalPublishMetadata()}
		ports := PublishPorts{
			Authorize:  publishAuthFake(func(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error { return nil }),
			Blobs:      BlobReceiptChecker(ingest),
			Changesets: ObjectsStoreWriter(objStore),
			Metadata:   badMeta,
			Trees:      treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error { return nil }),
		}
		res, err := PublishDetached(ctx, scope, PublishInput{
			MutationKey: "corrupt-pub-reply",
			Event:       "evt-corrupt-pub",
			Changeset:   model.ChangesetInput{RepoID: scope.Repository, Operations: []model.Operation{opDurable}},
			Base:        BaseExpectation{Mode: BaseRoot},
		}, budget, ports)
		if !errors.Is(err, metadata.ErrCorruptData) || res != (PublishResult{}) {
			t.Fatalf("corrupt publication response err=%v res=%+v", err, res)
		}

		// Concurrent -race safety with shared real blob/object/meta ports.
		concMeta := newLocalPublishMetadata()
		concPorts := PublishPorts{
			Authorize:  publishAuthFake(func(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error { return nil }),
			Blobs:      BlobReceiptChecker(ingest),
			Changesets: ObjectsStoreWriter(objStore),
			Metadata:   concMeta,
			Trees:      treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error { return nil }),
		}
		const workers = 8
		errs := make(chan error, workers)
		for i := 0; i < workers; i++ {
			go func(idx int) {
				_, e := PublishDetached(ctx, scope, PublishInput{
					MutationKey: fmt.Sprintf("conc-key-%d", idx),
					Event:       metadata.EventID(fmt.Sprintf("conc-evt-%d", idx)),
					Changeset:   model.ChangesetInput{RepoID: scope.Repository, Message: []byte{byte(idx)}, Operations: []model.Operation{opDurable}},
					Base:        BaseExpectation{Mode: BaseRoot},
				}, budget, concPorts)
				errs <- e
			}(i)
		}
		for i := 0; i < workers; i++ {
			if e := <-errs; e != nil {
				t.Fatalf("concurrent PublishDetached err=%v", e)
			}
		}
		if concMeta.casCalls.Load() != 0 || concMeta.getRefCalls.Load() != 0 {
			t.Fatal("ref call under concurrent publish")
		}
	}
}

func TestPublishDetachedSnapshotIsolationStage0DigestAndCommitCancelUnknown(t *testing.T) {
	ctx := context.Background()
	scope, _, budget := fixture()
	ingest, objStore := setupRealBlobAndObjectStores(t)

	durablePayload := []byte("snapshot-isolation-blob")
	blobDurable, frameDurable := encodeBlobFrameForPublish(t, durablePayload)
	if _, err := ingest.Put(ctx, blobDurable, uint64(len(durablePayload)), bytes.NewReader(frameDurable)); err != nil {
		t.Fatal(err)
	}
	otherPayload := []byte("mutated-after-preowned")
	blobOther, _ := encodeBlobFrameForPublish(t, otherPayload)

	pA, _ := model.NewPath([]byte("a.txt"))
	opOrig, _ := model.NewOperation(pA, model.SetRegular, &blobDurable)
	opMutated, _ := model.NewOperation(pA, model.SetRegular, &blobOther)

	// 1. Mutating caller input slices inside AuthorizePublish (both authz arg and original input)
	// cannot cause AuthorizePublish, Validate, or PutChangeset to observe different payloads.
	{
		meta := newLocalPublishMetadata()
		origCS := model.ChangesetInput{
			RepoID:     scope.Repository,
			Message:    []byte("immutable-msg"),
			Operations: []model.Operation{opOrig},
		}
		wantOwned, err := model.NewChangeset(origCS)
		if err != nil {
			t.Fatal(err)
		}
		wantID, err := model.HashChangeset(ctx, wantOwned)
		if err != nil {
			t.Fatal(err)
		}
		callerInput := model.ChangesetInput{
			RepoID:     scope.Repository,
			Message:    append([]byte(nil), origCS.Message...),
			Operations: []model.Operation{opOrig},
		}
		var seenMsg string
		ports := PublishPorts{
			Authorize: publishAuthFake(func(_ context.Context, _ metadata.Scope, authArg model.ChangesetInput, authID model.ChangesetID) error {
				if authID != wantID {
					return fmt.Errorf("unexpected authID %v != %v", authID, wantID)
				}
				// Mutate both the authorizer argument copy and the caller's slices.
				authArg.Message[0] = 'X'
				authArg.Operations[0] = opMutated
				callerInput.Message[0] = 'Y'
				callerInput.Operations[0] = opMutated
				return nil
			}),
			Blobs:      BlobReceiptChecker(ingest),
			Changesets: ObjectsStoreWriter(objStore),
			Metadata:   meta,
			Trees: treeFake(func(_ context.Context, _ metadata.Scope, ti TreeInput, _ TreeBudget) error {
				seenMsg = string(ti.Changeset.Snapshot().Message)
				return nil
			}),
		}
		res, err := PublishDetached(ctx, scope, PublishInput{
			MutationKey: "snapshot-iso-1",
			Event:       "evt-snapshot-iso-1",
			Changeset:   callerInput,
			Base:        BaseExpectation{Mode: BaseRoot},
		}, budget, ports)
		if err != nil || res.ID != wantID || seenMsg != "immutable-msg" {
			t.Fatalf("snapshot isolation failed: err=%v res.ID=%v wantID=%v seenMsg=%q", err, res.ID, wantID, seenMsg)
		}
	}

	// 2. Invalid PublishRequest / PublicationRequestDigest fails in Stage 0 BEFORE
	// AuthorizePublish, Parents, Trees, VerifyBlobDurable, or PutChangeset is called.
	{
		for _, tc := range []struct {
			name string
			key  string
			evt  metadata.EventID
			repo [16]byte
		}{
			{"oversized-key", strings.Repeat("k", metadata.MaxMutationKeyBytes+1), "evt-ok", scope.Repository},
			{"oversized-event", "key-ok", metadata.EventID(strings.Repeat("e", metadata.MaxPublicationEventBytes+1)), scope.Repository},
			{"wrong-repo", "key-ok", "evt-ok", [16]byte{0x99}},
		} {
			meta := newLocalPublishMetadata()
			var calls []string
			ports := PublishPorts{
				Authorize: publishAuthFake(func(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error {
					calls = append(calls, "auth")
					return nil
				}),
				Blobs: blobDurabilityFake(func(context.Context, metadata.Scope, model.BlobID) error {
					calls = append(calls, "blob")
					return nil
				}),
				Changesets: changesetWriterFake(func(context.Context, metadata.Scope, model.ChangesetID, io.Reader) error {
					calls = append(calls, "object")
					return nil
				}),
				Metadata: meta,
				Trees: treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error {
					calls = append(calls, "tree")
					return nil
				}),
			}
			_, err := PublishDetached(ctx, scope, PublishInput{
				MutationKey: tc.key,
				Event:       tc.evt,
				Changeset:   model.ChangesetInput{RepoID: tc.repo, Message: []byte("stage0"), Operations: []model.Operation{opOrig}},
				Base:        BaseExpectation{Mode: BaseRoot},
			}, budget, ports)
			if !errors.Is(err, metadata.ErrInvalidArgument) || len(calls) != 0 {
				t.Fatalf("%s: err=%v calls=%v, want ErrInvalidArgument with zero downstream calls", tc.name, err, calls)
			}
		}
	}

	// 3. Cancellation or deadline expiry during/immediately after Metadata.Publish
	// ALWAYS wraps metadata.ErrOutcomeUnknown (even if Publish returned nil or DeadlineExceeded),
	// returns zero PublishResult, and recovers cleanly on retry.
	{
		// 3a: Metadata.Publish commits and cancels outer ctx before returning nil.
		meta := newLocalPublishMetadata()
		cctx, cancel := context.WithCancel(ctx)
		cancelOnce := true
		meta.hook = func(stage string) error {
			if stage == "publish-after-commit-unknown" && cancelOnce {
				cancelOnce = false
				cancel()
			}
			return nil
		}
		ports := PublishPorts{
			Authorize:  publishAuthFake(func(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error { return nil }),
			Blobs:      BlobReceiptChecker(ingest),
			Changesets: ObjectsStoreWriter(objStore),
			Metadata:   meta,
			Trees:      treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error { return nil }),
		}
		in := PublishInput{
			MutationKey: "post-publish-cancel-nil",
			Event:       "evt-post-publish-cancel-nil",
			Changeset:   model.ChangesetInput{RepoID: scope.Repository, Message: []byte("cancel-nil"), Operations: []model.Operation{opOrig}},
			Base:        BaseExpectation{Mode: BaseRoot},
		}
		res, err := PublishDetached(cctx, scope, in, budget, ports)
		if !errors.Is(err, metadata.ErrOutcomeUnknown) || !errors.Is(err, context.Canceled) || res != (PublishResult{}) {
			t.Fatalf("post-publish canceled nil err=%v res=%+v, want ErrOutcomeUnknown+Canceled", err, res)
		}
		rec, err := PublishDetached(ctx, scope, in, budget, ports)
		if err != nil || rec.Publication.Event != in.Event || len(meta.outbox) != 1 {
			t.Fatalf("retry after post-publish cancel failed: err=%v rec=%+v outbox=%d", err, rec, len(meta.outbox))
		}

		// 3b: Metadata.Publish commits and returns context.DeadlineExceeded.
		metaDL := newLocalPublishMetadata()
		dlOnce := true
		metaDL.hook = func(stage string) error {
			if stage == "publish-after-commit-unknown" && dlOnce {
				dlOnce = false
				return context.DeadlineExceeded
			}
			return nil
		}
		portsDL := PublishPorts{
			Authorize:  publishAuthFake(func(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error { return nil }),
			Blobs:      BlobReceiptChecker(ingest),
			Changesets: ObjectsStoreWriter(objStore),
			Metadata:   metaDL,
			Trees:      treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error { return nil }),
		}
		inDL := PublishInput{
			MutationKey: "post-publish-dl",
			Event:       "evt-post-publish-dl",
			Changeset:   model.ChangesetInput{RepoID: scope.Repository, Message: []byte("dl-commit"), Operations: []model.Operation{opOrig}},
			Base:        BaseExpectation{Mode: BaseRoot},
		}
		resDL, err := PublishDetached(ctx, scope, inDL, budget, portsDL)
		if !errors.Is(err, metadata.ErrOutcomeUnknown) || !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, metadata.ErrDeadlineExceeded) || resDL != (PublishResult{}) {
			t.Fatalf("post-publish DeadlineExceeded err=%v res=%+v, want ErrOutcomeUnknown+DeadlineExceeded", err, resDL)
		}
		recDL, err := PublishDetached(ctx, scope, inDL, budget, portsDL)
		if err != nil || recDL.Publication.Event != inDL.Event || len(metaDL.outbox) != 1 {
			t.Fatalf("retry after post-publish deadline failed: err=%v rec=%+v outbox=%d", err, recDL, len(metaDL.outbox))
		}

		// 3c: budget.MaxDuration expires inside Metadata.Publish right after commit.
		metaBudget := newLocalPublishMetadata()
		waitOnce := true
		metaBudget.hookCtx = func(pctx context.Context, stage string) error {
			if stage == "publish-after-commit-unknown" && waitOnce {
				waitOnce = false
				<-pctx.Done()
			}
			return nil
		}
		shortBudget := budget
		shortBudget.MaxDuration = 200 * time.Millisecond
		portsBudget := PublishPorts{
			Authorize:  publishAuthFake(func(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error { return nil }),
			Blobs:      BlobReceiptChecker(ingest),
			Changesets: ObjectsStoreWriter(objStore),
			Metadata:   metaBudget,
			Trees:      treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error { return nil }),
		}
		inBudget := PublishInput{
			MutationKey: "post-publish-budget-exp",
			Event:       "evt-post-publish-budget-exp",
			Changeset:   model.ChangesetInput{RepoID: scope.Repository, Message: []byte("budget-exp"), Operations: []model.Operation{opOrig}},
			Base:        BaseExpectation{Mode: BaseRoot},
		}
		resBudget, err := PublishDetached(ctx, scope, inBudget, shortBudget, portsBudget)
		if !errors.Is(err, metadata.ErrOutcomeUnknown) || !errors.Is(err, metadata.ErrDeadlineExceeded) || resBudget != (PublishResult{}) {
			t.Fatalf("post-publish budget expiry err=%v res=%+v, want ErrOutcomeUnknown+ErrDeadlineExceeded", err, resBudget)
		}
		recBudget, err := PublishDetached(ctx, scope, inBudget, budget, portsBudget)
		if err != nil || recBudget.Publication.Event != inBudget.Event || len(metaBudget.outbox) != 1 {
			t.Fatalf("retry after budget expiry failed: err=%v rec=%+v outbox=%d", err, recBudget, len(metaBudget.outbox))
		}
	}
}

type corruptPubMetadata struct{ *localPublishMetadata }

func (m *corruptPubMetadata) Publish(ctx context.Context, s metadata.Scope, r metadata.PublishRequest) (metadata.Publication, error) {
	pub, err := m.localPublishMetadata.Publish(ctx, s, r)
	if err != nil {
		return pub, err
	}
	pub.Event = "" // Corrupt empty Event must fail closed.
	return pub, nil
}

type blobDurabilityFake func(context.Context, metadata.Scope, model.BlobID) error

func (f blobDurabilityFake) VerifyBlobDurable(ctx context.Context, s metadata.Scope, id model.BlobID) error {
	return f(ctx, s, id)
}

type changesetWriterFake func(context.Context, metadata.Scope, model.ChangesetID, io.Reader) error

func (f changesetWriterFake) PutChangeset(ctx context.Context, s metadata.Scope, id model.ChangesetID, r io.Reader) error {
	return f(ctx, s, id, r)
}
