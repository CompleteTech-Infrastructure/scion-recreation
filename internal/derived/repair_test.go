package derived_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

type repairTestMetadata struct {
	mu          sync.Mutex
	derived     map[metadata.DerivedIdentity]metadata.DerivedWrite
	quarantined map[metadata.DerivedIdentity]bool
	putCalls    atomic.Int64
	getCalls    atomic.Int64
	failGet     map[metadata.DerivedIdentity]error
}

func repairTestNewMetadata() *repairTestMetadata {
	return &repairTestMetadata{
		derived:     make(map[metadata.DerivedIdentity]metadata.DerivedWrite),
		quarantined: make(map[metadata.DerivedIdentity]bool),
		failGet:     make(map[metadata.DerivedIdentity]error),
	}
}

func (m *repairTestMetadata) Publish(context.Context, metadata.Scope, metadata.PublishRequest) (metadata.Publication, error) {
	return metadata.Publication{}, metadata.ErrUnavailable
}
func (m *repairTestMetadata) GetPublication(context.Context, metadata.Scope, model.ChangesetID) (metadata.Publication, error) {
	return metadata.Publication{}, metadata.ErrNotFound
}
func (m *repairTestMetadata) GetPublicationStatus(context.Context, metadata.Scope, string) (metadata.PublicationStatus, error) {
	return metadata.PublicationStatus{}, metadata.ErrNotFound
}
func (m *repairTestMetadata) CASRef(context.Context, metadata.Scope, metadata.RefCAS) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrUnavailable
}
func (m *repairTestMetadata) GetRef(context.Context, metadata.Scope, string) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrNotFound
}
func (m *repairTestMetadata) ListOutbox(context.Context, metadata.Scope, metadata.OutboxQuery) (metadata.OutboxPage, error) {
	return metadata.OutboxPage{}, metadata.ErrUnavailable
}
func (m *repairTestMetadata) AckOutbox(context.Context, metadata.Scope, metadata.EventID) error {
	return metadata.ErrUnavailable
}

func (m *repairTestMetadata) GetDerived(_ context.Context, _ metadata.Scope, id metadata.DerivedIdentity) (metadata.DerivedResult, error) {
	m.getCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err, ok := m.failGet[id]; ok {
		return metadata.DerivedResult{}, err
	}
	if m.quarantined[id] {
		return metadata.DerivedResult{}, metadata.ErrCorruptData
	}
	w, ok := m.derived[id]
	if !ok {
		return metadata.DerivedResult{}, metadata.ErrNotFound
	}
	return w.Result, nil
}

func (m *repairTestMetadata) PutDerived(_ context.Context, _ metadata.Scope, write metadata.DerivedWrite) (metadata.DerivedResult, error) {
	m.putCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	id := write.Result.Identity
	if m.quarantined[id] {
		return metadata.DerivedResult{}, metadata.ErrCorruptData
	}
	if prev, ok := m.derived[id]; ok {
		if err := metadata.CompareDerivedWrite(prev, write); err != nil {
			m.quarantined[id] = true
			return metadata.DerivedResult{}, metadata.ErrCorruptData
		}
		return prev.Result, nil
	}
	m.derived[id] = write
	return write.Result, nil
}

func (m *repairTestMetadata) deleteForTest(id metadata.DerivedIdentity) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.derived, id)
}

func (m *repairTestMetadata) setRawResultForTest(w metadata.DerivedWrite) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.derived[w.Result.Identity] = w
}

type repairTestChangesetLoader struct {
	mu       sync.Mutex
	raw      map[model.ChangesetID][]byte
	items    map[model.ChangesetID]model.Changeset
	getCalls atomic.Int64
}

func repairTestNewChangesetLoader() *repairTestChangesetLoader {
	return &repairTestChangesetLoader{
		raw:   make(map[model.ChangesetID][]byte),
		items: make(map[model.ChangesetID]model.Changeset),
	}
}

func (l *repairTestChangesetLoader) add(t *testing.T, cs model.Changeset) model.ChangesetID {
	t.Helper()
	ctx := context.Background()
	id, err := model.HashChangeset(ctx, cs)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := model.EncodeChangeset(ctx, &buf, cs); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.items[id] = cs
	l.raw[id] = buf.Bytes()
	return id
}

func (l *repairTestChangesetLoader) GetPublishedChangeset(_ context.Context, _ metadata.Scope, id model.ChangesetID) (model.Changeset, error) {
	l.getCalls.Add(1)
	l.mu.Lock()
	defer l.mu.Unlock()
	cs, ok := l.items[id]
	if !ok {
		return model.Changeset{}, metadata.ErrNotFound
	}
	return cs, nil
}

func (l *repairTestChangesetLoader) snapshotRaw(id model.ChangesetID) []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.raw[id]...)
}

type repairTestTreeStore struct {
	mu    sync.Mutex
	pages map[derived.TreePageID][]byte
}

func repairTestNewTreeStore() *repairTestTreeStore {
	return &repairTestTreeStore{pages: make(map[derived.TreePageID][]byte)}
}

func (s *repairTestTreeStore) GetCandidate(_ context.Context, id derived.TreePageID) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.pages[id]
	if !ok {
		return nil, derived.ErrTreePageMissing
	}
	return append([]byte(nil), b...), nil
}

func (s *repairTestTreeStore) PutCandidate(_ context.Context, id derived.TreePageID, frame []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.pages[id]; ok {
		if !bytes.Equal(cur, frame) {
			return metadata.ErrCorruptData
		}
		return nil
	}
	s.pages[id] = append([]byte(nil), frame...)
	return nil
}

func (s *repairTestTreeStore) corruptPageByte(id derived.TreePageID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := append([]byte(nil), s.pages[id]...)
	if len(b) > 0 {
		b[len(b)-1] ^= 0xff
	}
	s.pages[id] = b
}

func (s *repairTestTreeStore) deletePage(id derived.TreePageID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pages, id)
}

type repairTestAuth struct {
	deny map[string]error
}

func (a *repairTestAuth) AuthorizeRepair(_ context.Context, scope metadata.Scope, _ derived.RepairAction, _ derived.Key) error {
	if err, ok := a.deny[scope.Principal]; ok {
		return err
	}
	return nil
}

type repairTestSink struct {
	mu      sync.Mutex
	records []derived.QuarantineEvidence
	failErr error
}

func (s *repairTestSink) RecordQuarantine(_ context.Context, _ metadata.Scope, ev derived.QuarantineEvidence) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failErr != nil {
		return s.failErr
	}
	s.records = append(s.records, ev)
	return nil
}

func repairTestBlobID(b byte) model.BlobID {
	tid, _ := model.NewTypedID(model.BlobKind, [32]byte{b, 0x77})
	id, _ := model.NewBlobID(tid)
	return id
}

func repairTestChangeset(t *testing.T, repo [16]byte, parents []model.ChangesetID, path string, tag model.OperationTag, blobByte byte, msg string) model.Changeset {
	t.Helper()
	p, err := model.NewPath([]byte(path))
	if err != nil {
		t.Fatal(err)
	}
	var target *model.BlobID
	if tag != model.Delete {
		b := repairTestBlobID(blobByte)
		target = &b
	}
	op, err := model.NewOperation(p, tag, target)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := model.NewChangeset(model.ChangesetInput{
		RepoID:     repo,
		Parents:    parents,
		Message:    []byte(msg),
		Operations: []model.Operation{op},
	})
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func repairTestBudget() derived.WorkBudget {
	return derived.WorkBudget{
		Steps:       1 << 20,
		MemoryBytes: 64 << 20,
		ReadBytes:   64 << 20,
		WriteBytes:  64 << 20,
		Objects:     10000,
		QueueDepth:  1024,
		Duration:    5 * time.Second,
	}
}

func repairTestEntriesBudget() derived.TreeEntriesBudget {
	return derived.TreeEntriesBudget{
		Entries:   4096,
		PathBytes: 1 << 20,
		Graph: derived.TreeGraphBudget{
			Visits:       4096,
			PageBytes:    42917888,
			ContextBytes: 1 << 20,
		},
	}
}

func repairTestStoredTreeBudget() derived.StoredTreeChangesetBudget {
	return derived.StoredTreeChangesetBudget{
		Limits: derived.TreeMutationLimits{
			Actions:   4096,
			Terminals: 4096,
			PageBytes: 4096 * derived.MaxTreePageBytes,
			MaxDepth:  65536,
		},
		Quantum: derived.TreeMutationQuantum{
			Actions:   64,
			Terminals: 64,
			PageBytes: 64 * derived.MaxTreePageBytes,
		},
		Operations: 4096,
		InputBytes: model.MaxChangesetPayload,
	}
}

func repairTestTreeV2Adapter(comp *derived.PersistentTreeComputer) derived.Computer {
	return derived.ComputeFunc(func(ctx context.Context, in derived.NodeInput) (derived.ComputeOutput, error) {
		in.Identity.Kind = "TREE"
		in.Identity.Version = 1
		in.Registration.Key = derived.Key{Kind: "TREE", Version: 1}
		in.Registration.Output = derived.OutputType{DerivedFormat: "TREE", Version: 1}
		for i := range in.CausalResults {
			in.CausalResults[i].Identity.Kind = "TREE"
			in.CausalResults[i].Identity.Version = 1
		}
		return comp.Compute(ctx, in)
	})
}

func repairTestSetupTreeStack(t *testing.T) (
	metadata.Scope,
	*derived.Registry,
	*repairTestMetadata,
	*repairTestChangesetLoader,
	*repairTestTreeStore,
	*derived.Evaluator,
	*derived.RepairManager,
	*repairTestAuth,
	*repairTestSink,
) {
	t.Helper()
	repo := [16]byte{0x82, 0x08}
	scope := metadata.Scope{Repository: repo, Principal: "repair-op", Session: "sess-1", PolicyVersion: 1}
	treeV1 := derived.Key{Kind: "TREE", Version: 1}
	treeV2 := derived.Key{Kind: "TREE", Version: 2}
	reg, err := derived.NewRegistry([]derived.Registration{
		{
			Key:    treeV1,
			Output: derived.OutputType{DerivedFormat: "TREE", Version: 1},
			Input:  derived.InputContract{Name: "tree-v1", Version: 1},
			Budget: derived.WorkBudget{
				Steps: 1000, MemoryBytes: 1 << 20, ReadBytes: 1 << 20, WriteBytes: 1 << 20, Objects: 64, QueueDepth: 32, Duration: time.Second,
			},
		},
		{
			Key:    treeV2,
			Output: derived.OutputType{DerivedFormat: "TREE", Version: 1},
			Input:  derived.InputContract{Name: "tree-v1", Version: 1},
			Budget: derived.WorkBudget{
				Steps: 1000, MemoryBytes: 1 << 20, ReadBytes: 1 << 20, WriteBytes: 1 << 20, Objects: 64, QueueDepth: 32, Duration: time.Second,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	meta := repairTestNewMetadata()
	loader := repairTestNewChangesetLoader()
	store := repairTestNewTreeStore()

	compV1, err := derived.NewPersistentTreeComputer(derived.PersistentTreeConfig{
		Store:  store,
		Budget: repairTestStoredTreeBudget(),
	})
	if err != nil {
		t.Fatal(err)
	}
	compV2Raw, err := derived.NewPersistentTreeComputer(derived.PersistentTreeConfig{
		Store:  store,
		Budget: repairTestStoredTreeBudget(),
	})
	if err != nil {
		t.Fatal(err)
	}

	comps := map[derived.Key]derived.Computer{
		treeV1: compV1,
		treeV2: repairTestTreeV2Adapter(compV2Raw),
	}
	eval, err := derived.NewEvaluator(derived.EvalConfig{
		Registry:  reg,
		Computers: comps,
		Workers:   4,
		Budget:    repairTestBudget(),
	}, derived.EvalPorts{
		Metadata:     meta,
		Changesets:   loader,
		CausalInputs: derived.ParentZeroCausalInputs,
	})
	if err != nil {
		t.Fatal(err)
	}

	verifier, err := derived.NewTreePageArtifactVerifier(store, repairTestEntriesBudget())
	if err != nil {
		t.Fatal(err)
	}
	auth := &repairTestAuth{deny: map[string]error{"eve": metadata.ErrPermissionDenied}}
	sink := &repairTestSink{}

	rm, err := derived.NewRepairManager(derived.RepairConfig{
		Registry: reg,
	}, derived.RepairPorts{
		Evaluator:        eval,
		Metadata:         meta,
		Changesets:       loader,
		ArtifactVerifier: verifier,
		Authorizer:       auth,
		CausalInputs:     derived.ParentZeroCausalInputs,
		Computers:        comps,
		QuarantineSink:   sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	return scope, reg, meta, loader, store, eval, rm, auth, sink
}

func TestRepairDetectsMissingAndRebuildsRecursiveLineage(t *testing.T) {
	ctx := context.Background()
	scope, _, meta, loader, store, eval, rm, _, _ := repairTestSetupTreeStack(t)
	treeV1 := derived.Key{Kind: "TREE", Version: 1}

	cs1 := repairTestChangeset(t, scope.Repository, nil, "dir/a.txt", model.SetRegular, 1, "root")
	id1 := loader.add(t, cs1)
	cs2 := repairTestChangeset(t, scope.Repository, []model.ChangesetID{id1}, "dir/b.txt", model.SetExecutable, 2, "child1")
	id2 := loader.add(t, cs2)
	cs3 := repairTestChangeset(t, scope.Repository, []model.ChangesetID{id2}, "dir/a.txt", model.Delete, 0, "child2")
	id3 := loader.add(t, cs3)

	raw1Before := loader.snapshotRaw(id1)
	raw2Before := loader.snapshotRaw(id2)
	raw3Before := loader.snapshotRaw(id3)

	// Materialize full lineage once to obtain authoritative deterministic root hashes.
	did3 := metadata.DerivedIdentity{Repository: scope.Repository, Changeset: id3, Kind: "TREE", Version: 1}
	origRes, _, err := eval.Evaluate(ctx, scope, did3, derived.ScheduleLazy)
	if err != nil {
		t.Fatalf("initial Evaluate: %v", err)
	}
	wantRes3 := origRes

	// Delete metadata entries for root + child1 + child2 to simulate missing derived outputs.
	did1 := metadata.DerivedIdentity{Repository: scope.Repository, Changeset: id1, Kind: "TREE", Version: 1}
	did2 := metadata.DerivedIdentity{Repository: scope.Repository, Changeset: id2, Kind: "TREE", Version: 1}
	meta.deleteForTest(did1)
	meta.deleteForTest(did2)
	meta.deleteForTest(did3)

	if _, err := rm.ReadVerified(ctx, scope, treeV1, id3); !errors.Is(err, metadata.ErrNotFound) {
		t.Fatalf("expected ErrNotFound before repair, got %v", err)
	}

	insp, err := rm.Inspect(ctx, scope, derived.InspectRequest{
		Key:                 treeV1,
		Targets:             []model.ChangesetID{id3},
		IncludeParents:      true,
		VerifyDeterministic: true,
	})
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if insp.Checked != 3 || insp.Healthy != 0 || len(insp.Findings) != 3 {
		t.Fatalf("unexpected inspect report: %+v", insp)
	}
	for i, f := range insp.Findings {
		if f.Issue != derived.RepairIssueMissing {
			t.Fatalf("finding %d expected RepairIssueMissing, got %+v", i, f)
		}
	}

	rep, err := rm.Repair(ctx, scope, derived.RepairRequest{
		Key:            treeV1,
		Targets:        []model.ChangesetID{id3},
		Mode:           derived.ScheduleLazy,
		IncludeParents: true,
	})
	if err != nil {
		t.Fatalf("Repair: %v", err)
	}
	if rep.RebuiltCount != 3 || rep.BlockedCount != 0 || len(rep.Results) != 3 {
		t.Fatalf("unexpected repair report: %+v", rep)
	}

	got3, err := rm.ReadVerified(ctx, scope, treeV1, id3)
	if err != nil {
		t.Fatalf("ReadVerified after repair: %v", err)
	}
	if got3 != wantRes3 {
		t.Fatalf("rebuilt DerivedResult mismatch: got=%+v want=%+v", got3, wantRes3)
	}

	// Verify final stored TREE entries match authoritative canonical operations (dir/b.txt only).
	rootPage, err := derived.ParseTreePageID(got3.Value.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	entries, _, err := derived.ReadStoredTreeEntries(ctx, rootPage, store, repairTestEntriesBudget())
	if err != nil {
		t.Fatalf("ReadStoredTreeEntries: %v", err)
	}
	if len(entries) != 1 || string(entries[0].Path().Bytes()) != "dir/b.txt" {
		t.Fatalf("unexpected rebuilt entries: %+v", entries)
	}

	// C2: Immutable source changesets must be completely unchanged byte-for-byte.
	if !bytes.Equal(raw1Before, loader.snapshotRaw(id1)) ||
		!bytes.Equal(raw2Before, loader.snapshotRaw(id2)) ||
		!bytes.Equal(raw3Before, loader.snapshotRaw(id3)) {
		t.Fatal("immutable source changesets altered during repair")
	}
}

func TestRepairDetectsCorruptTreePageNeverServesMismatchAndRebuildsFenced(t *testing.T) {
	ctx := context.Background()
	scope, _, meta, loader, store, eval, rm, _, sink := repairTestSetupTreeStack(t)
	treeV1 := derived.Key{Kind: "TREE", Version: 1}
	treeV2 := derived.Key{Kind: "TREE", Version: 2}

	cs1 := repairTestChangeset(t, scope.Repository, nil, "src/one.txt", model.SetRegular, 10, "c1")
	id1 := loader.add(t, cs1)
	cs2 := repairTestChangeset(t, scope.Repository, []model.ChangesetID{id1}, "src/two.txt", model.SetRegular, 11, "c2")
	id2 := loader.add(t, cs2)

	did2 := metadata.DerivedIdentity{Repository: scope.Repository, Changeset: id2, Kind: "TREE", Version: 1}
	res2, _, err := eval.Evaluate(ctx, scope, did2, derived.ScheduleLazy)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	page2, err := derived.ParseTreePageID(res2.Value.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	// Corrupt 1 byte inside cs2's TREE root page frame in storage!
	store.corruptPageByte(page2)

	// C2: ReadVerified MUST reject the digest-mismatched index and NEVER serve it as valid.
	if _, err := rm.ReadVerified(ctx, scope, treeV1, id2); !errors.Is(err, derived.ErrRepairDigestMismatch) {
		t.Fatalf("expected ErrRepairDigestMismatch on corrupted page, got %v", err)
	}
	// Repeat read stays quarantined fail-closed without clearing quarantine.
	if _, err := rm.ReadVerified(ctx, scope, treeV1, id2); !errors.Is(err, derived.ErrRepairQuarantined) {
		t.Fatalf("expected ErrRepairQuarantined on subsequent read, got %v", err)
	}

	// Repair without RepairKey must NOT overwrite corrupt/quarantined mapping or serve corrupt index.
	if _, err := rm.Repair(ctx, scope, derived.RepairRequest{
		Key:            treeV1,
		Targets:        []model.ChangesetID{id2},
		Mode:           derived.ScheduleLazy,
		IncludeParents: true,
	}); !errors.Is(err, derived.ErrRepairQuarantined) {
		t.Fatalf("expected ErrRepairQuarantined when no fenced RepairKey provided, got %v", err)
	}

	// Sharing corrupted storeV1 during fenced v2 repair must fail closed without overwriting corrupt page2.
	if _, err := rm.Repair(ctx, scope, derived.RepairRequest{
		Key:            treeV1,
		RepairKey:      treeV2,
		Targets:        []model.ChangesetID{id2},
		Mode:           derived.ScheduleLazy,
		IncludeParents: true,
	}); !errors.Is(err, metadata.ErrCorruptData) {
		t.Fatalf("expected ErrCorruptData when fenced repair reuses corrupted page store, got %v", err)
	}
	_ = meta
	_ = sink
}

func TestRepairDetectsCorruptBackingPageInIsolatedFencedStore(t *testing.T) {
	ctx := context.Background()
	scope, reg, meta, loader, storeV1, evalV1, _, auth, sink := repairTestSetupTreeStack(t)
	treeV1 := derived.Key{Kind: "TREE", Version: 1}
	treeV2 := derived.Key{Kind: "TREE", Version: 2}

	// Use an isolated backing store for fenced v2 so existing corrupted bytes in storeV1 are preserved
	// untouched (evidence preservation) while v2 rebuilds cleanly and verifies every page!
	storeV2 := repairTestNewTreeStore()
	compV1, err := derived.NewPersistentTreeComputer(derived.PersistentTreeConfig{
		Store:  storeV1,
		Budget: repairTestStoredTreeBudget(),
	})
	if err != nil {
		t.Fatal(err)
	}
	compV2Raw, err := derived.NewPersistentTreeComputer(derived.PersistentTreeConfig{
		Store:  storeV2,
		Budget: repairTestStoredTreeBudget(),
	})
	if err != nil {
		t.Fatal(err)
	}
	comps := map[derived.Key]derived.Computer{treeV1: compV1, treeV2: repairTestTreeV2Adapter(compV2Raw)}
	eval, err := derived.NewEvaluator(derived.EvalConfig{
		Registry:  reg,
		Computers: comps,
		Workers:   4,
		Budget:    repairTestBudget(),
	}, derived.EvalPorts{
		Metadata:     meta,
		Changesets:   loader,
		CausalInputs: derived.ParentZeroCausalInputs,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Version-routed verifier: v1 checks storeV1, v2 checks storeV2!
	verV1, err := derived.NewTreePageArtifactVerifier(storeV1, repairTestEntriesBudget())
	if err != nil {
		t.Fatal(err)
	}
	verV2, err := derived.NewTreePageArtifactVerifier(storeV2, repairTestEntriesBudget())
	if err != nil {
		t.Fatal(err)
	}
	verifier := derived.VerifyArtifactFunc(func(vctx context.Context, vscope metadata.Scope, res metadata.DerivedResult) error {
		if res.Identity.Version == 2 {
			return verV2.VerifyArtifact(vctx, vscope, res)
		}
		return verV1.VerifyArtifact(vctx, vscope, res)
	})
	rm, err := derived.NewRepairManager(derived.RepairConfig{Registry: reg}, derived.RepairPorts{
		Evaluator:        eval,
		Metadata:         meta,
		Changesets:       loader,
		ArtifactVerifier: verifier,
		Authorizer:       auth,
		CausalInputs:     derived.ParentZeroCausalInputs,
		Computers:        comps,
		QuarantineSink:   sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = evalV1

	cs1 := repairTestChangeset(t, scope.Repository, nil, "a.txt", model.SetRegular, 20, "one")
	id1 := loader.add(t, cs1)
	cs2 := repairTestChangeset(t, scope.Repository, []model.ChangesetID{id1}, "b.txt", model.SetRegular, 21, "two")
	id2 := loader.add(t, cs2)

	did2 := metadata.DerivedIdentity{Repository: scope.Repository, Changeset: id2, Kind: "TREE", Version: 1}
	origRes, _, err := eval.Evaluate(ctx, scope, did2, derived.ScheduleLazy)
	if err != nil {
		t.Fatal(err)
	}
	page2, err := derived.ParseTreePageID(origRes.Value.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	// Delete cs1's backing page OR corrupt cs2's backing page inside storeV1.
	storeV1.corruptPageByte(page2)

	// ReadVerified MUST reject corrupt v1 page bytes.
	if _, err := rm.ReadVerified(ctx, scope, treeV1, id2); !errors.Is(err, derived.ErrRepairDigestMismatch) {
		t.Fatalf("expected ErrRepairDigestMismatch, got %v", err)
	}

	rep, err := rm.Repair(ctx, scope, derived.RepairRequest{
		Key:            treeV1,
		RepairKey:      treeV2,
		Targets:        []model.ChangesetID{id2},
		Mode:           derived.ScheduleEager,
		IncludeParents: true,
	})
	if err != nil {
		t.Fatalf("Repair(v1 -> v2): %v", err)
	}
	if rep.FencedCount != 1 || rep.HealthyCount != 1 || rep.QuarantinedNow != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// v1 remains permanently quarantined and never served as valid.
	if _, err := rm.ReadVerified(ctx, scope, treeV1, id2); !errors.Is(err, derived.ErrRepairQuarantined) {
		t.Fatalf("expected v1 quarantined after fenced repair, got %v", err)
	}
	// Fenced v2 passes full ReadVerified + ReadStoredTreeEntries against storeV2.
	v2Res, err := rm.ReadVerified(ctx, scope, treeV2, id2)
	if err != nil {
		t.Fatalf("ReadVerified(v2): %v", err)
	}
	v2Page, err := derived.ParseTreePageID(v2Res.Value.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	rows, _, err := derived.ReadStoredTreeEntries(ctx, v2Page, storeV2, repairTestEntriesBudget())
	if err != nil || len(rows) != 2 {
		t.Fatalf("ReadStoredTreeEntries(v2) failed: rows=%d err=%v", len(rows), err)
	}

	// Confirm quarantine evidence captured without overwriting storeV1 or source changesets.
	qList, err := rm.Quarantined(ctx, scope)
	if err != nil || len(qList) != 1 || qList[0].Identity != did2 {
		t.Fatalf("unexpected quarantined evidence list: %+v err=%v", qList, err)
	}
	if _, err := storeV1.GetCandidate(ctx, page2); err != nil {
		t.Fatalf("corrupted evidence page should remain preserved in storeV1: %v", err)
	}
}

func TestRepairDetectsDeterministicMismatchAndCorruptSource(t *testing.T) {
	ctx := context.Background()
	scope, _, meta, loader, _, eval, rm, _, sink := repairTestSetupTreeStack(t)
	treeV1 := derived.Key{Kind: "TREE", Version: 1}
	treeV2 := derived.Key{Kind: "TREE", Version: 2}

	csA := repairTestChangeset(t, scope.Repository, nil, "a.txt", model.SetRegular, 1, "A")
	idA := loader.add(t, csA)
	csB := repairTestChangeset(t, scope.Repository, nil, "b.txt", model.SetRegular, 2, "B")
	idB := loader.add(t, csB)

	didA := metadata.DerivedIdentity{Repository: scope.Repository, Changeset: idA, Kind: "TREE", Version: 1}
	didB := metadata.DerivedIdentity{Repository: scope.Repository, Changeset: idB, Kind: "TREE", Version: 1}

	resA, _, err := eval.Evaluate(ctx, scope, didA, derived.ScheduleLazy)
	if err != nil {
		t.Fatal(err)
	}

	// Tamper metadata for didB to point to csA's valid TREE page (page digest alone looks valid,
	// yet deterministic recomputation for csB produces a completely different page!).
	meta.setRawResultForTest(metadata.DerivedWrite{
		Result: metadata.DerivedResult{
			Identity: didB,
			Value:    resA.Value,
		},
	})

	insp, err := rm.Inspect(ctx, scope, derived.InspectRequest{
		Key:                 treeV1,
		Targets:             []model.ChangesetID{idB},
		VerifyDeterministic: true,
	})
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if len(insp.Findings) != 1 || insp.Findings[0].Issue != derived.RepairIssueDigestMismatch || !insp.Findings[0].HasExpected {
		t.Fatalf("expected deterministic mismatch finding, got %+v", insp)
	}
	if insp.Findings[0].StoredValue != resA.Value || insp.Findings[0].ExpectedValue == resA.Value {
		t.Fatalf("unexpected expected/stored values in finding: %+v", insp.Findings[0])
	}
	if len(sink.records) != 1 || !sink.records[0].HasExpected {
		t.Fatalf("expected quarantine evidence persisted with ExpectedValue, got %+v", sink.records)
	}

	// ReadVerified MUST fail closed after quarantine.
	if _, err := rm.ReadVerified(ctx, scope, treeV1, idB); !errors.Is(err, derived.ErrRepairQuarantined) {
		t.Fatalf("expected ErrRepairQuarantined on misbound derived entry, got %v", err)
	}

	// Corrupt authoritative source changeset (loader serves csA under idB's key).
	loader.mu.Lock()
	loader.items[idB] = csA
	loader.mu.Unlock()

	if _, err := rm.Inspect(ctx, scope, derived.InspectRequest{
		Key:     treeV2,
		Targets: []model.ChangesetID{idB},
	}); !errors.Is(err, derived.ErrRepairCorruptSource) {
		t.Fatalf("expected ErrRepairCorruptSource for tampered source changeset, got %v", err)
	}
}

func TestRepairCustomIndexKindAuthzAndConcurrency(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x99, 0x01}
	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "s1", PolicyVersion: 1}
	deniedScope := metadata.Scope{Repository: repo, Principal: "eve", Session: "s2", PolicyVersion: 1}

	k1 := derived.Key{Kind: "CUSTOM_SEARCH", Version: 1}
	k2 := derived.Key{Kind: "CUSTOM_SEARCH", Version: 2}
	reg, err := derived.NewRegistry([]derived.Registration{
		{
			Key:    k1,
			Output: derived.OutputType{DerivedFormat: "CUSTOM_FMT", Version: 1},
			Input:  derived.InputContract{Name: "custom", Version: 1},
			Budget: derived.WorkBudget{
				Steps: 10, MemoryBytes: 1024, ReadBytes: 1024, WriteBytes: 1024, Objects: 4, QueueDepth: 4, Duration: time.Second,
			},
		},
		{
			Key:    k2,
			Output: derived.OutputType{DerivedFormat: "CUSTOM_FMT", Version: 1},
			Input:  derived.InputContract{Name: "custom", Version: 1},
			Budget: derived.WorkBudget{
				Steps: 10, MemoryBytes: 1024, ReadBytes: 1024, WriteBytes: 1024, Objects: 4, QueueDepth: 4, Duration: time.Second,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	meta := repairTestNewMetadata()
	loader := repairTestNewChangesetLoader()
	var artifactMu sync.Mutex
	artifacts := make(map[metadata.DerivedValueID][32]byte)

	makeComputer := func(ver uint32) derived.Computer {
		return derived.ComputeFunc(func(_ context.Context, in derived.NodeInput) (derived.ComputeOutput, error) {
			h := sha256.New()
			var buf [4]byte
			binary.BigEndian.PutUint32(buf[:], ver)
			h.Write(buf[:])
			rawCS, _ := in.Identity.Changeset.TypedID().MarshalBinary()
			h.Write(rawCS)
			for _, p := range in.CausalResults {
				h.Write(p.Value.Bytes())
			}
			sum := sha256.Sum256(h.Sum(nil))
			var raw [39]byte
			copy(raw[:7], []byte{0x43, 0x54, 0x50, 0, 0, 1, 1})
			copy(raw[7:], sum[:])
			vid, err := metadata.NewDerivedValueID(raw[:])
			if err != nil {
				return derived.ComputeOutput{}, err
			}
			artifactMu.Lock()
			artifacts[vid] = sum
			artifactMu.Unlock()
			return derived.ComputeOutput{Value: vid, Steps: 1, Memory: 64, Read: 64, Write: 64}, nil
		})
	}

	comps := map[derived.Key]derived.Computer{
		k1: makeComputer(1),
		k2: makeComputer(2),
	}
	eval, err := derived.NewEvaluator(derived.EvalConfig{
		Registry:  reg,
		Computers: comps,
		Workers:   4,
		Budget:    repairTestBudget(),
	}, derived.EvalPorts{
		Metadata:     meta,
		Changesets:   loader,
		CausalInputs: derived.ParentZeroCausalInputs,
	})
	if err != nil {
		t.Fatal(err)
	}

	verifier := derived.VerifyArtifactFunc(func(_ context.Context, _ metadata.Scope, res metadata.DerivedResult) error {
		artifactMu.Lock()
		gotDigest, ok := artifacts[res.Value]
		artifactMu.Unlock()
		if !ok {
			return metadata.ErrNotFound
		}
		if !bytes.Equal(gotDigest[:], res.Value.Bytes()[7:]) {
			return derived.ErrRepairDigestMismatch
		}
		return nil
	})
	auth := &repairTestAuth{deny: map[string]error{"eve": metadata.ErrPermissionDenied}}
	rm, err := derived.NewRepairManager(derived.RepairConfig{Registry: reg}, derived.RepairPorts{
		Evaluator:        eval,
		Metadata:         meta,
		Changesets:       loader,
		ArtifactVerifier: verifier,
		Authorizer:       auth,
		CausalInputs:     derived.ParentZeroCausalInputs,
		Computers:        comps,
	})
	if err != nil {
		t.Fatal(err)
	}

	cs1 := repairTestChangeset(t, repo, nil, "idx/root.txt", model.SetRegular, 1, "root")
	id1 := loader.add(t, cs1)
	cs2 := repairTestChangeset(t, repo, []model.ChangesetID{id1}, "idx/child.txt", model.SetRegular, 2, "child")
	id2 := loader.add(t, cs2)

	// Denied principal fails before touching metadata or source changesets.
	beforeMeta := meta.getCalls.Load()
	beforeCS := loader.getCalls.Load()
	if _, err := rm.Inspect(ctx, deniedScope, derived.InspectRequest{Key: k1, Targets: []model.ChangesetID{id2}}); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied on Inspect, got %v", err)
	}
	if _, err := rm.Repair(ctx, deniedScope, derived.RepairRequest{Key: k1, Targets: []model.ChangesetID{id2}, Mode: derived.ScheduleLazy}); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied on Repair, got %v", err)
	}
	if _, err := rm.ReadVerified(ctx, deniedScope, k1, id2); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied on ReadVerified, got %v", err)
	}
	if meta.getCalls.Load() != beforeMeta || loader.getCalls.Load() != beforeCS {
		t.Fatal("denied caller probed metadata or changesets")
	}

	// Repair missing custom-index lineage first.
	rep1, err := rm.Repair(ctx, scope, derived.RepairRequest{
		Key:            k1,
		Targets:        []model.ChangesetID{id2},
		Mode:           derived.ScheduleLazy,
		IncludeParents: true,
	})
	if err != nil || rep1.RebuiltCount != 2 {
		t.Fatalf("custom Repair failed: %+v err=%v", rep1, err)
	}

	// Inject digest mismatch on id1 artifact digest (missing vs mismatched digest).
	res1, err := rm.ReadVerified(ctx, scope, k1, id1)
	if err != nil {
		t.Fatal(err)
	}
	artifactMu.Lock()
	artifacts[res1.Value] = [32]byte{0xde, 0xad}
	artifactMu.Unlock()

	// Concurrent ReadVerified + Repair into fenced k2 under -race.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = rm.ReadVerified(ctx, scope, k1, id1)
		}()
	}
	rep2, err := rm.Repair(ctx, scope, derived.RepairRequest{
		Key:            k1,
		RepairKey:      k2,
		Targets:        []model.ChangesetID{id2},
		Mode:           derived.ScheduleLazy,
		IncludeParents: true,
	})
	wg.Wait()
	if err != nil || rep2.QuarantinedNow == 0 {
		t.Fatalf("concurrent fenced repair failed: %+v err=%v", rep2, err)
	}

	if _, err := rm.ReadVerified(ctx, scope, k2, id2); err != nil {
		t.Fatalf("ReadVerified(k2, id2) failed: %v", err)
	}
	if _, err := rm.ReadVerified(ctx, scope, k1, id1); !errors.Is(err, metadata.ErrCorruptData) {
		t.Fatalf("expected k1 id1 quarantined, got %v", err)
	}
}

func TestRepairMissingArtifactSinkFailureAndRebuildInterop(t *testing.T) {
	ctx := context.Background()
	scope, reg, meta, loader, storeV1, eval, rm, auth, sink := repairTestSetupTreeStack(t)
	treeV1 := derived.Key{Kind: "TREE", Version: 1}
	treeV2 := derived.Key{Kind: "TREE", Version: 2}

	cs1 := repairTestChangeset(t, scope.Repository, nil, "missing-page.txt", model.SetRegular, 33, "mp")
	id1 := loader.add(t, cs1)
	did1 := metadata.DerivedIdentity{Repository: scope.Repository, Changeset: id1, Kind: "TREE", Version: 1}

	res1, _, err := eval.Evaluate(ctx, scope, did1, derived.ScheduleLazy)
	if err != nil {
		t.Fatal(err)
	}
	page1, err := derived.ParseTreePageID(res1.Value.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	// Delete backing page frame while metadata mapping still points to page1.
	storeV1.deletePage(page1)

	// Inspect should detect RepairIssueMissingArtifact.
	// First verify failing QuarantineSink fails closed without clearing/masking error.
	sink.mu.Lock()
	sink.failErr = metadata.ErrUnavailable
	sink.mu.Unlock()
	if _, err := rm.ReadVerified(ctx, scope, treeV1, id1); !errors.Is(err, metadata.ErrUnavailable) || !errors.Is(err, derived.ErrRepairDigestMismatch) {
		t.Fatalf("expected joined ErrUnavailable + ErrRepairDigestMismatch when QuarantineSink fails, got %v", err)
	}
	sink.mu.Lock()
	sink.failErr = nil
	sink.mu.Unlock()

	insp, err := rm.Inspect(ctx, scope, derived.InspectRequest{
		Key:     treeV1,
		Targets: []model.ChangesetID{id1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(insp.Findings) != 1 || insp.Findings[0].Issue != derived.RepairIssueMissingArtifact {
		t.Fatalf("expected RepairIssueMissingArtifact, got %+v", insp)
	}
	if _, err := rm.ReadVerified(ctx, scope, treeV1, id1); !errors.Is(err, derived.ErrRepairQuarantined) {
		t.Fatalf("expected ErrRepairQuarantined for missing artifact, got %v", err)
	}

	// Verify NewRepairRebuildAuthorizer + RebuildManager interoperability on healthy version activation.
	_ = auth
	rebuildAuthAdapter, err := derived.NewRepairRebuildAuthorizer(&repairTestRebuildAuth{})
	if err != nil {
		t.Fatal(err)
	}
	if err := rebuildAuthAdapter.AuthorizeRepair(ctx, scope, derived.RepairActionRead, treeV2); err != nil {
		t.Fatalf("NewRepairRebuildAuthorizer failed: %v", err)
	}

	storeV2 := repairTestNewTreeStore()
	compV2Raw, err := derived.NewPersistentTreeComputer(derived.PersistentTreeConfig{
		Store:  storeV2,
		Budget: repairTestStoredTreeBudget(),
	})
	if err != nil {
		t.Fatal(err)
	}
	evalV2, err := derived.NewEvaluator(derived.EvalConfig{
		Registry:  reg,
		Computers: map[derived.Key]derived.Computer{treeV2: repairTestTreeV2Adapter(compV2Raw)},
		Workers:   2,
		Budget:    repairTestBudget(),
	}, derived.EvalPorts{
		Metadata:     meta,
		Changesets:   loader,
		CausalInputs: derived.ParentZeroCausalInputs,
	})
	if err != nil {
		t.Fatal(err)
	}
	rbMgr, err := derived.NewRebuildManager(derived.RebuildConfig{
		Registry:        reg,
		InitialVersions: map[string]uint32{"TREE": 1},
	}, derived.RebuildPorts{
		Evaluator:    evalV2,
		OldEvaluator: eval,
		Metadata:     meta,
		Authorizer:   &repairTestRebuildAuth{},
		Comparator:   derived.ExactValueShadowComparator,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rbMgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "repair-v2",
		OldKey:    treeV1,
		NewKey:    treeV2,
		Targets:   []model.ChangesetID{id1},
		Mode:      derived.ScheduleLazy,
	}); err != nil {
		t.Fatal(err)
	}
	st, err := rbMgr.RunRebuild(ctx, scope, "repair-v2", 1)
	if err != nil || st.Phase != derived.RebuildVerified {
		t.Fatalf("RunRebuild failed: st=%+v err=%v", st, err)
	}
	if _, err := rbMgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID:             "repair-v2",
		Kind:                  "TREE",
		ExpectedActiveVersion: 1,
		NewVersion:            2,
	}); err != nil {
		t.Fatal(err)
	}
	activeKey, err := rbMgr.ActiveVersion(ctx, scope, "TREE")
	if err != nil || activeKey != treeV2 {
		t.Fatalf("expected active TREE v2, got %+v err=%v", activeKey, err)
	}
}

type repairTestRebuildAuth struct{}

func (*repairTestRebuildAuth) AuthorizeRebuild(context.Context, metadata.Scope, derived.RebuildAction, derived.Key) error {
	return nil
}

func TestRepairBlocksMissingChildOnQuarantinedParentAndRejectsUnverifiedDependent(t *testing.T) {
	ctx := context.Background()
	scope, _, meta, loader, storeV1, eval, rm, _, _ := repairTestSetupTreeStack(t)
	treeV1 := derived.Key{Kind: "TREE", Version: 1}

	cs1 := repairTestChangeset(t, scope.Repository, nil, "p.txt", model.SetRegular, 40, "p")
	id1 := loader.add(t, cs1)
	cs2 := repairTestChangeset(t, scope.Repository, []model.ChangesetID{id1}, "c.txt", model.SetRegular, 41, "c")
	id2 := loader.add(t, cs2)

	did1 := metadata.DerivedIdentity{Repository: scope.Repository, Changeset: id1, Kind: "TREE", Version: 1}
	did2 := metadata.DerivedIdentity{Repository: scope.Repository, Changeset: id2, Kind: "TREE", Version: 1}

	res1, _, err := eval.Evaluate(ctx, scope, did1, derived.ScheduleLazy)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := eval.Evaluate(ctx, scope, did2, derived.ScheduleLazy); err != nil {
		t.Fatal(err)
	}
	page1, err := derived.ParseTreePageID(res1.Value.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	// Finding 2 (a+b): Corrupt parent backing page without priming m.quarantined, while child has valid page2.
	// Inspect(IncludeParents: false, VerifyDeterministic: true) MUST catch parent via collectResults VerifyArtifact
	// and MUST NOT mark child as Healthy.
	storeV1.corruptPageByte(page1)
	insp, err := rm.Inspect(ctx, scope, derived.InspectRequest{
		Key:                 treeV1,
		Targets:             []model.ChangesetID{id2},
		IncludeParents:      false,
		VerifyDeterministic: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if insp.Healthy != 0 || len(insp.Findings) != 1 || insp.Findings[0].Issue != derived.RepairIssueQuarantined {
		t.Fatalf("expected unverified dependent flagged non-healthy when parent corrupt, got %+v", insp)
	}

	// Also verify missing parent causes VerifyDeterministic to refuse marking child Healthy.
	meta.deleteForTest(did1)
	inspMissingParent, err := rm.Inspect(ctx, scope, derived.InspectRequest{
		Key:                 treeV1,
		Targets:             []model.ChangesetID{id2},
		IncludeParents:      true,
		VerifyDeterministic: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if inspMissingParent.Healthy != 0 || len(inspMissingParent.Findings) != 2 {
		t.Fatalf("expected child not marked Healthy when parent is missing, got %+v", inspMissingParent)
	}

	// Finding 1: Delete child metadata so child is RepairIssueMissing while parent is quarantined in metadata,
	// and run Repair(IncludeParents: false) WITHOUT RepairKey -> MUST fail closed with BlockedCount=1 and ErrRepairQuarantined.
	meta.mu.Lock()
	meta.quarantined[did1] = true
	meta.mu.Unlock()
	meta.deleteForTest(did2)

	rep, repErr := rm.Repair(ctx, scope, derived.RepairRequest{
		Key:            treeV1,
		Targets:        []model.ChangesetID{id2},
		Mode:           derived.ScheduleLazy,
		IncludeParents: false,
	})
	if !errors.Is(repErr, derived.ErrRepairQuarantined) {
		t.Fatalf("expected ErrRepairQuarantined when missing child has quarantined ancestor, got err=%v rep=%+v", repErr, rep)
	}
	if rep.BlockedCount != 1 || len(rep.Results) != 1 || rep.Results[0].Outcome != derived.RepairOutcomeBlockedQuarantined {
		t.Fatalf("expected BlockedCount=1 RepairOutcomeBlockedQuarantined, got %+v", rep)
	}
}
