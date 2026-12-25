package derived_test

import (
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

type rebuildTestMetadata struct {
	mu           sync.Mutex
	derived      map[metadata.DerivedIdentity]metadata.DerivedWrite
	corruptReads map[metadata.DerivedIdentity]bool
	failGetErr   map[metadata.DerivedIdentity]error
}

func newRebuildTestMetadata() *rebuildTestMetadata {
	return &rebuildTestMetadata{
		derived:      make(map[metadata.DerivedIdentity]metadata.DerivedWrite),
		corruptReads: make(map[metadata.DerivedIdentity]bool),
		failGetErr:   make(map[metadata.DerivedIdentity]error),
	}
}

func (m *rebuildTestMetadata) Publish(context.Context, metadata.Scope, metadata.PublishRequest) (metadata.Publication, error) {
	return metadata.Publication{}, metadata.ErrUnavailable
}
func (m *rebuildTestMetadata) GetPublication(context.Context, metadata.Scope, model.ChangesetID) (metadata.Publication, error) {
	return metadata.Publication{}, metadata.ErrNotFound
}
func (m *rebuildTestMetadata) GetPublicationStatus(context.Context, metadata.Scope, string) (metadata.PublicationStatus, error) {
	return metadata.PublicationStatus{}, metadata.ErrNotFound
}
func (m *rebuildTestMetadata) CASRef(context.Context, metadata.Scope, metadata.RefCAS) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrUnavailable
}
func (m *rebuildTestMetadata) GetRef(context.Context, metadata.Scope, string) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrNotFound
}
func (m *rebuildTestMetadata) ListOutbox(context.Context, metadata.Scope, metadata.OutboxQuery) (metadata.OutboxPage, error) {
	return metadata.OutboxPage{}, metadata.ErrUnavailable
}
func (m *rebuildTestMetadata) AckOutbox(context.Context, metadata.Scope, metadata.EventID) error {
	return metadata.ErrUnavailable
}

func (m *rebuildTestMetadata) GetDerived(_ context.Context, _ metadata.Scope, id metadata.DerivedIdentity) (metadata.DerivedResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err, ok := m.failGetErr[id]; ok {
		return metadata.DerivedResult{}, err
	}
	if m.corruptReads[id] {
		return metadata.DerivedResult{}, metadata.ErrCorruptData
	}
	w, ok := m.derived[id]
	if !ok {
		return metadata.DerivedResult{}, metadata.ErrNotFound
	}
	return w.Result, nil
}

func (m *rebuildTestMetadata) PutDerived(_ context.Context, _ metadata.Scope, write metadata.DerivedWrite) (metadata.DerivedResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := write.Result.Identity
	if m.corruptReads[id] {
		return metadata.DerivedResult{}, metadata.ErrCorruptData
	}
	if prev, ok := m.derived[id]; ok {
		if err := metadata.CompareDerivedWrite(prev, write); err != nil {
			m.corruptReads[id] = true
			return metadata.DerivedResult{}, metadata.ErrCorruptData
		}
		return prev.Result, nil
	}
	m.derived[id] = write
	return write.Result, nil
}

type rebuildTestChangesets struct {
	mu      sync.Mutex
	commits map[model.ChangesetID]model.Changeset
}

func newRebuildTestChangesets() *rebuildTestChangesets {
	return &rebuildTestChangesets{commits: make(map[model.ChangesetID]model.Changeset)}
}

func (l *rebuildTestChangesets) add(t *testing.T, repo [16]byte, tag byte, parents ...model.ChangesetID) model.ChangesetID {
	t.Helper()
	cs, err := model.NewChangeset(model.ChangesetInput{
		RepoID:  repo,
		Parents: parents,
		Message: []byte{tag},
	})
	if err != nil {
		t.Fatalf("NewChangeset: %v", err)
	}
	id, err := model.HashChangeset(context.Background(), cs)
	if err != nil {
		t.Fatalf("HashChangeset: %v", err)
	}
	l.mu.Lock()
	l.commits[id] = cs
	l.mu.Unlock()
	return id
}

func (l *rebuildTestChangesets) GetPublishedChangeset(_ context.Context, _ metadata.Scope, id model.ChangesetID) (model.Changeset, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cs, ok := l.commits[id]
	if !ok {
		return model.Changeset{}, metadata.ErrNotFound
	}
	return cs, nil
}

type testAuthorizer struct {
	mu   sync.Mutex
	deny map[derived.RebuildAction]error
}

func newTestAuthorizer() *testAuthorizer {
	return &testAuthorizer{deny: make(map[derived.RebuildAction]error)}
}

func (a *testAuthorizer) AuthorizeRebuild(_ context.Context, _ metadata.Scope, action derived.RebuildAction, _ derived.Key) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err, ok := a.deny[action]; ok {
		return err
	}
	return nil
}

func testScope(repoSeed byte) metadata.Scope {
	var repo [16]byte
	repo[0] = repoSeed
	repo[15] = 0x55
	return metadata.Scope{
		Repository: repo,
		Principal:  "user-a",
		Session:    "sess-1",
	}
}

func rebuildTestBudget() derived.WorkBudget {
	return derived.WorkBudget{
		Steps:       100,
		MemoryBytes: 4096,
		ReadBytes:   4096,
		WriteBytes:  4096,
		Objects:     64,
		QueueDepth:  32,
		Duration:    time.Second,
	}
}

func derivedValFromHash(parts ...[]byte) metadata.DerivedValueID {
	h := sha256.New()
	for _, p := range parts {
		var l [4]byte
		binary.LittleEndian.PutUint32(l[:], uint32(len(p)))
		_, _ = h.Write(l[:])
		_, _ = h.Write(p)
	}
	var raw [39]byte
	copy(raw[:7], []byte{0x43, 0x54, 0x50, 0, 0, 1, 1})
	copy(raw[7:], h.Sum(nil))
	v, err := metadata.NewDerivedValueID(raw[:])
	if err != nil {
		panic(err)
	}
	return v
}

func deterministicDAGComputer(salt byte) derived.Computer {
	return derived.ComputeFunc(func(_ context.Context, in derived.NodeInput) (derived.ComputeOutput, error) {
		d := in.Identity.Changeset.TypedID().Digest()
		var parts [][]byte
		parts = append(parts, []byte{salt}, d[:])
		for _, cr := range in.CausalResults {
			parts = append(parts, cr.Value.Bytes())
		}
		for _, dr := range in.DepResults {
			parts = append(parts, dr.Value.Bytes())
		}
		return derived.ComputeOutput{
			Value:  derivedValFromHash(parts...),
			Steps:  1,
			Memory: 64,
			Read:   64,
			Write:  64,
		}, nil
	})
}

func TestRebuildSideBySideAndExplicitActivation(t *testing.T) {
	ctx := context.Background()
	scope := testScope(0x11)
	meta := newRebuildTestMetadata()
	csLoader := newRebuildTestChangesets()
	auth := newTestAuthorizer()

	c1 := csLoader.add(t, scope.Repository, 1)
	c2 := csLoader.add(t, scope.Repository, 2, c1)
	c3 := csLoader.add(t, scope.Repository, 3, c2)

	v1 := derived.Key{Kind: "idx", Version: 1}
	v2 := derived.Key{Kind: "idx", Version: 2}
	reg, err := derived.NewRegistry([]derived.Registration{
		{
			Key:    v1,
			Output: derived.OutputType{DerivedFormat: "TREE", Version: 1},
			Input:  derived.InputContract{Name: "tree-contract", Version: 1},
			Budget: rebuildTestBudget(),
		},
		{
			Key:    v2,
			Output: derived.OutputType{DerivedFormat: "TREE", Version: 2},
			Input:  derived.InputContract{Name: "tree-contract", Version: 2},
			Budget: rebuildTestBudget(),
		},
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	eval, err := derived.NewEvaluator(
		derived.EvalConfig{
			Registry: reg,
			Computers: map[derived.Key]derived.Computer{
				v1: deterministicDAGComputer(0x01),
				v2: deterministicDAGComputer(0x01),
			},
			Workers:       2,
			Budget:        rebuildTestBudget(),
			MaxNodes:      64,
			MaxTrackedIDs: 64,
		},
		derived.EvalPorts{
			Metadata:     meta,
			Changesets:   csLoader,
			CausalInputs: derived.AllParentsCausalInputs,
		},
	)
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}

	mgr, err := derived.NewRebuildManager(
		derived.RebuildConfig{
			Registry:        reg,
			InitialVersions: map[string]uint32{"idx": 1},
		},
		derived.RebuildPorts{
			Evaluator:  eval,
			Metadata:   meta,
			Authorizer: auth,
		},
	)
	if err != nil {
		t.Fatalf("NewRebuildManager: %v", err)
	}

	// Pre-populate v1 baseline via active reads so old clients have v1 materialized.
	oldRes, _, err := mgr.ReadActive(ctx, scope, "idx", c3, derived.ScheduleEager)
	if err != nil {
		t.Fatalf("ReadActive initial v1: %v", err)
	}
	if oldRes.Identity.Version != 1 {
		t.Fatalf("initial active version = %d, want 1", oldRes.Identity.Version)
	}

	// Start side-by-side rebuild of v2 beside active v1.
	st, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-1",
		OldKey:    v1,
		NewKey:    v2,
		Targets:   []model.ChangesetID{c1, c2, c3, c2}, // c2 deduplicated
		Mode:      derived.ScheduleLazy,
	})
	if err != nil {
		t.Fatalf("StartRebuild: %v", err)
	}
	if st.Phase != derived.RebuildPlanned || st.TotalTargets != 3 {
		t.Fatalf("StartRebuild status = %+v, want planned with 3 targets", st)
	}

	// Step 1 of 3: partial build must keep active version on v1 and reject Activate.
	st, err = mgr.RunRebuildStep(ctx, scope, "rb-1", 1)
	if err != nil {
		t.Fatalf("RunRebuildStep 1: %v", err)
	}
	if st.Phase != derived.RebuildBuilding || st.CompletedTargets != 1 || st.ComparedTargets != 1 {
		t.Fatalf("step 1 status = %+v", st)
	}
	if activeKey, err := mgr.ActiveVersion(ctx, scope, "idx"); err != nil || activeKey != v1 {
		t.Fatalf("ActiveVersion during partial build = (%+v, %v), want %+v", activeKey, err, v1)
	}
	if _, err := mgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID:             "rb-1",
		Kind:                  "idx",
		ExpectedActiveVersion: 1,
		NewVersion:            2,
	}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("Activate partial rebuild err = %v, want ErrFailedPrecondition", err)
	}

	// Complete remaining steps via RunRebuild.
	st, err = mgr.RunRebuild(ctx, scope, "rb-1", 1)
	if err != nil {
		t.Fatalf("RunRebuild finish: %v", err)
	}
	if st.Phase != derived.RebuildVerified || st.CompletedTargets != 3 || st.ComparedTargets != 3 || st.MismatchCount != 0 {
		t.Fatalf("RunRebuild final status = %+v", st)
	}
	// Before explicit activation, ReadActive still serves v1.
	stillOld, _, err := mgr.ReadActive(ctx, scope, "idx", c3, derived.ScheduleLazy)
	if err != nil || stillOld.Identity.Version != 1 {
		t.Fatalf("ReadActive before Activate = (%+v, %v), want v1", stillOld, err)
	}

	// Explicit activation flips ReadActive to v2 while ReadVersion(v1) continues unchanged.
	act, err := mgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID:             "rb-1",
		Kind:                  "idx",
		ExpectedActiveVersion: 1,
		NewVersion:            2,
	})
	if err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if act.Version != 2 || act.Kind != "idx" {
		t.Fatalf("Activate returned %+v", act)
	}
	newActiveRes, _, err := mgr.ReadActive(ctx, scope, "idx", c3, derived.ScheduleLazy)
	if err != nil || newActiveRes.Identity.Version != 2 || newActiveRes.Value != oldRes.Value {
		t.Fatalf("ReadActive after Activate = (%+v, %v), want v2 matching value", newActiveRes, err)
	}
	pinnedOld, _, err := mgr.ReadVersion(ctx, scope, v1, c3, derived.ScheduleLazy)
	if err != nil || pinnedOld.Identity.Version != 1 || pinnedOld.Value != oldRes.Value {
		t.Fatalf("ReadVersion(v1) after Activate = (%+v, %v), want v1 unchanged", pinnedOld, err)
	}

	got, err := mgr.GetRebuild(ctx, scope, "rb-1")
	if err != nil || got.Phase != derived.RebuildActivated {
		t.Fatalf("GetRebuild = (%+v, %v), want RebuildActivated", got, err)
	}
	list, err := mgr.ListRebuilds(ctx, scope)
	if err != nil || len(list) != 1 || list[0].ID != "rb-1" {
		t.Fatalf("ListRebuilds = (%+v, %v)", list, err)
	}
}

func TestRebuildMismatchBlocksActivationAndLeavesOldClientsIntact(t *testing.T) {
	ctx := context.Background()
	scope := testScope(0x22)
	meta := newRebuildTestMetadata()
	csLoader := newRebuildTestChangesets()
	auth := newTestAuthorizer()

	c1 := csLoader.add(t, scope.Repository, 1)
	c2 := csLoader.add(t, scope.Repository, 2, c1)

	v1 := derived.Key{Kind: "idx", Version: 1}
	v2 := derived.Key{Kind: "idx", Version: 2}
	v3 := derived.Key{Kind: "idx", Version: 3}
	reg, err := derived.NewRegistry([]derived.Registration{
		{Key: v1, Output: derived.OutputType{DerivedFormat: "TREE", Version: 1}, Input: derived.InputContract{Name: "c", Version: 1}, Budget: rebuildTestBudget()},
		{Key: v2, Output: derived.OutputType{DerivedFormat: "TREE", Version: 2}, Input: derived.InputContract{Name: "c", Version: 2}, Budget: rebuildTestBudget()},
		{Key: v3, Output: derived.OutputType{DerivedFormat: "TREE", Version: 3}, Input: derived.InputContract{Name: "c", Version: 3}, Budget: rebuildTestBudget()},
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	// Make v2 diverge specifically on c2; v3 matches v1.
	eval, err := derived.NewEvaluator(
		derived.EvalConfig{
			Registry: reg,
			Computers: map[derived.Key]derived.Computer{
				v1: deterministicDAGComputer(0x01),
				v2: derived.ComputeFunc(func(c context.Context, in derived.NodeInput) (derived.ComputeOutput, error) {
					salt := byte(0x01)
					if in.Identity.Changeset == c2 {
						salt = 0x09
					}
					return deterministicDAGComputer(salt).Compute(c, in)
				}),
				v3: deterministicDAGComputer(0x01),
			},
			Workers: 2, Budget: rebuildTestBudget(), MaxNodes: 64, MaxTrackedIDs: 64,
		},
		derived.EvalPorts{Metadata: meta, Changesets: csLoader, CausalInputs: derived.AllParentsCausalInputs},
	)
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}

	mgr, err := derived.NewRebuildManager(
		derived.RebuildConfig{
			Registry:          reg,
			InitialVersions:   map[string]uint32{"idx": 1},
			MaxActiveRebuilds: 1,
		},
		derived.RebuildPorts{Evaluator: eval, Metadata: meta, Authorizer: auth},
	)
	if err != nil {
		t.Fatalf("NewRebuildManager: %v", err)
	}

	v1Res, _, err := mgr.ReadActive(ctx, scope, "idx", c2, derived.ScheduleEager)
	if err != nil {
		t.Fatalf("ReadActive v1: %v", err)
	}

	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-bad",
		OldKey:    v1,
		NewKey:    v2,
		Targets:   []model.ChangesetID{c1, c2},
		Mode:      derived.ScheduleEager,
	}); err != nil {
		t.Fatalf("StartRebuild bad: %v", err)
	}

	st, err := mgr.RunRebuild(ctx, scope, "rb-bad", 2)
	if !errors.Is(err, derived.ErrRebuildShadowMismatch) {
		t.Fatalf("RunRebuild mismatch err = %v, want ErrRebuildShadowMismatch", err)
	}
	if st.Phase != derived.RebuildMismatched || st.MismatchCount != 1 || len(st.Mismatches) != 1 || st.Mismatches[0].Changeset != c2 {
		t.Fatalf("mismatch status = %+v", st)
	}

	// Subsequent step and activation remain blocked.
	if _, err := mgr.RunRebuildStep(ctx, scope, "rb-bad", 1); !errors.Is(err, derived.ErrRebuildShadowMismatch) {
		t.Fatalf("re-stepping mismatched rebuild err = %v, want ErrRebuildShadowMismatch", err)
	}
	if _, err := mgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID:             "rb-bad",
		Kind:                  "idx",
		ExpectedActiveVersion: 1,
		NewVersion:            2,
	}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("Activate mismatched rebuild err = %v, want ErrFailedPrecondition", err)
	}

	// Old clients still receive v1 cleanly.
	afterBad, _, err := mgr.ReadActive(ctx, scope, "idx", c2, derived.ScheduleEager)
	if err != nil || afterBad.Identity.Version != 1 || afterBad.Value != v1Res.Value {
		t.Fatalf("ReadActive after mismatch = (%+v, %v)", afterBad, err)
	}

	// Active slot was released on terminal RebuildMismatched, so v3 can be started immediately.
	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-good",
		OldKey:    v1,
		NewKey:    v3,
		Targets:   []model.ChangesetID{c1, c2},
		Mode:      derived.ScheduleEager,
	}); err != nil {
		t.Fatalf("StartRebuild v3 after mismatch: %v", err)
	}
	if st3, err := mgr.RunRebuild(ctx, scope, "rb-good", 2); err != nil || st3.Phase != derived.RebuildVerified {
		t.Fatalf("RunRebuild v3 = (%+v, %v)", st3, err)
	}
}

func TestRebuildPartialFailedAndAbortedCannotActivate(t *testing.T) {
	ctx := context.Background()
	scope := testScope(0x33)
	meta := newRebuildTestMetadata()
	csLoader := newRebuildTestChangesets()
	auth := newTestAuthorizer()

	c1 := csLoader.add(t, scope.Repository, 1)
	c2 := csLoader.add(t, scope.Repository, 2, c1)

	v1 := derived.Key{Kind: "idx", Version: 1}
	v2 := derived.Key{Kind: "idx", Version: 2}
	reg, err := derived.NewRegistry([]derived.Registration{
		{Key: v1, Output: derived.OutputType{DerivedFormat: "TREE", Version: 1}, Input: derived.InputContract{Name: "c", Version: 1}, Budget: rebuildTestBudget()},
		{Key: v2, Output: derived.OutputType{DerivedFormat: "TREE", Version: 2}, Input: derived.InputContract{Name: "c", Version: 2}, Budget: rebuildTestBudget()},
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	eval, err := derived.NewEvaluator(
		derived.EvalConfig{
			Registry: reg,
			Computers: map[derived.Key]derived.Computer{
				v1: deterministicDAGComputer(0x01),
				v2: deterministicDAGComputer(0x01),
			},
			Workers: 1, Budget: rebuildTestBudget(), MaxNodes: 32, MaxTrackedIDs: 32,
		},
		derived.EvalPorts{Metadata: meta, Changesets: csLoader, CausalInputs: derived.AllParentsCausalInputs},
	)
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}
	mgr, err := derived.NewRebuildManager(
		derived.RebuildConfig{Registry: reg, InitialVersions: map[string]uint32{"idx": 1}},
		derived.RebuildPorts{Evaluator: eval, Metadata: meta, Authorizer: auth},
	)
	if err != nil {
		t.Fatalf("NewRebuildManager: %v", err)
	}

	// Case 1: Missing old baseline (not yet persisted for v1) causes failure, blocking Activate.
	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-missing-old",
		OldKey:    v1,
		NewKey:    v2,
		Targets:   []model.ChangesetID{c1, c2},
		Mode:      derived.ScheduleLazy,
	}); err != nil {
		t.Fatalf("StartRebuild missing-old: %v", err)
	}
	if st, err := mgr.RunRebuildStep(ctx, scope, "rb-missing-old", 1); !errors.Is(err, metadata.ErrNotFound) || st.Phase != derived.RebuildFailed {
		t.Fatalf("missing old baseline step = (%+v, %v), want ErrNotFound + RebuildFailed", st, err)
	}
	if _, err := mgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID: "rb-missing-old", Kind: "idx", ExpectedActiveVersion: 1, NewVersion: 2,
	}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("Activate failed rebuild err = %v", err)
	}

	// Seed v1 baseline so shadow baseline exists, then test AbortRebuild after partial progress.
	if _, _, err := mgr.ReadActive(ctx, scope, "idx", c2, derived.ScheduleEager); err != nil {
		t.Fatalf("seed v1: %v", err)
	}
	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-abort",
		OldKey:    v1,
		NewKey:    v2,
		Targets:   []model.ChangesetID{c1, c2},
		Mode:      derived.ScheduleLazy,
	}); err != nil {
		t.Fatalf("StartRebuild abort: %v", err)
	}
	if _, err := mgr.RunRebuildStep(ctx, scope, "rb-abort", 1); err != nil {
		t.Fatalf("step 1 before abort: %v", err)
	}
	if st, err := mgr.AbortRebuild(ctx, scope, "rb-abort"); err != nil || st.Phase != derived.RebuildAborted {
		t.Fatalf("AbortRebuild = (%+v, %v)", st, err)
	}
	if _, err := mgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID: "rb-abort", Kind: "idx", ExpectedActiveVersion: 1, NewVersion: 2,
	}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("Activate aborted rebuild err = %v", err)
	}

	// Case 3a: Pre-cancelled context fails preflight cleanly without mutating job state; still cannot activate.
	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-cancel",
		OldKey:    v1,
		NewKey:    v2,
		Targets:   []model.ChangesetID{c1, c2},
		Mode:      derived.ScheduleLazy,
	}); err != nil {
		t.Fatalf("StartRebuild cancel: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := mgr.RunRebuildStep(cctx, scope, "rb-cancel", 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-cancelled step err = %v, want Canceled", err)
	}
	if _, err := mgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID: "rb-cancel", Kind: "idx", ExpectedActiveVersion: 1, NewVersion: 2,
	}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("Activate unstepped rebuild err = %v", err)
	}

	// Case 3b: Mid-step error after partial progress transitions rebuild to RebuildFailed and blocks Activate.
	if st, err := mgr.RunRebuildStep(ctx, scope, "rb-cancel", 1); err != nil || st.Phase != derived.RebuildBuilding {
		t.Fatalf("partial step 1 = (%+v, %v), want RebuildBuilding", st, err)
	}
	meta.mu.Lock()
	meta.failGetErr[metadata.DerivedIdentity{Repository: scope.Repository, Changeset: c2, Kind: v2.Kind, Version: v2.Version}] = metadata.ErrCorruptData
	meta.mu.Unlock()
	if st, err := mgr.RunRebuildStep(ctx, scope, "rb-cancel", 1); !errors.Is(err, metadata.ErrCorruptData) || st.Phase != derived.RebuildFailed {
		t.Fatalf("mid-step corrupt err = (%+v, %v), want ErrCorruptData + RebuildFailed", st, err)
	}
	if _, err := mgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID: "rb-cancel", Kind: "idx", ExpectedActiveVersion: 1, NewVersion: 2,
	}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("Activate mid-step failed rebuild err = %v", err)
	}

	if active, err := mgr.ActiveVersion(ctx, scope, "idx"); err != nil || active != v1 {
		t.Fatalf("ActiveVersion after failures = (%+v, %v), want v1", active, err)
	}
}

func TestRebuildLegacyClientAndNewIndexKindWithoutCoupling(t *testing.T) {
	ctx := context.Background()
	scope := testScope(0x44)
	meta := newRebuildTestMetadata()
	csLoader := newRebuildTestChangesets()
	auth := newTestAuthorizer()

	c1 := csLoader.add(t, scope.Repository, 1)

	v1 := derived.Key{Kind: "idx", Version: 1}
	v2 := derived.Key{Kind: "idx", Version: 2}
	v3 := derived.Key{Kind: "idx", Version: 3}
	newSym := derived.Key{Kind: "sym", Version: 1}
	newSym2 := derived.Key{Kind: "sym", Version: 2}
	reg, err := derived.NewRegistry([]derived.Registration{
		{Key: v1, Output: derived.OutputType{DerivedFormat: "TREE", Version: 1}, Input: derived.InputContract{Name: "c", Version: 1}, Budget: rebuildTestBudget()},
		{Key: v2, Output: derived.OutputType{DerivedFormat: "SYMINDEX", Version: 2}, Input: derived.InputContract{Name: "c", Version: 2}, Budget: rebuildTestBudget()},
		{Key: v3, Output: derived.OutputType{DerivedFormat: "SYMINDEX", Version: 3}, Input: derived.InputContract{Name: "c", Version: 3}, Budget: rebuildTestBudget()},
		{Key: newSym, Output: derived.OutputType{DerivedFormat: "SYMBOL", Version: 1}, Input: derived.InputContract{Name: "sym", Version: 1}, Budget: rebuildTestBudget()},
		{Key: newSym2, Output: derived.OutputType{DerivedFormat: "SYMBOL", Version: 2}, Input: derived.InputContract{Name: "sym", Version: 2}, Budget: rebuildTestBudget()},
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	var oldEvalCalls atomic.Int64
	oldEval, err := derived.NewEvaluator(
		derived.EvalConfig{
			Registry: reg,
			Computers: map[derived.Key]derived.Computer{
				v1: derived.ComputeFunc(func(c context.Context, in derived.NodeInput) (derived.ComputeOutput, error) {
					oldEvalCalls.Add(1)
					return deterministicDAGComputer(0x01).Compute(c, in)
				}),
			},
			Workers: 1, Budget: rebuildTestBudget(), MaxNodes: 32, MaxTrackedIDs: 32,
		},
		derived.EvalPorts{Metadata: meta, Changesets: csLoader, CausalInputs: derived.AllParentsCausalInputs},
	)
	if err != nil {
		t.Fatalf("NewEvaluator old: %v", err)
	}

	newEval, err := derived.NewEvaluator(
		derived.EvalConfig{
			Registry: reg,
			Computers: map[derived.Key]derived.Computer{
				v2:      deterministicDAGComputer(0x02), // different format/salt verified via custom ShadowComparator
				v3:      deterministicDAGComputer(0x02),
				newSym:  deterministicDAGComputer(0x07),
				newSym2: deterministicDAGComputer(0x08),
			},
			Workers: 1, Budget: rebuildTestBudget(), MaxNodes: 32, MaxTrackedIDs: 32,
		},
		derived.EvalPorts{Metadata: meta, Changesets: csLoader, CausalInputs: derived.AllParentsCausalInputs},
	)
	if err != nil {
		t.Fatalf("NewEvaluator new: %v", err)
	}

	mgr, err := derived.NewRebuildManager(
		derived.RebuildConfig{Registry: reg, InitialVersions: map[string]uint32{"idx": 1}},
		derived.RebuildPorts{
			Evaluator:    newEval,
			OldEvaluator: oldEval,
			Metadata:     meta,
			Authorizer:   auth,
			Comparator: derived.ShadowCompareFunc(func(_ context.Context, _ metadata.Scope, cs model.ChangesetID, oldRes, newRes metadata.DerivedResult) (bool, string, error) {
				// Semantic equivalence check for differing index encodings.
				d1 := c1.TypedID().Digest()
				wantV1 := derivedValFromHash([]byte{0x01}, d1[:])
				wantV23 := derivedValFromHash([]byte{0x02}, d1[:])
				validOld := oldRes.Value == wantV1 || oldRes.Value == wantV23
				return cs == c1 && validOld && newRes.Value == wantV23, "semantic mismatch", nil
			}),
		},
	)
	if err != nil {
		t.Fatalf("NewRebuildManager: %v", err)
	}

	// Legacy explicit ReadVersion(v1) routes through OldEvaluator.
	legacyRes, _, err := mgr.ReadVersion(ctx, scope, v1, c1, derived.ScheduleLazy)
	if err != nil {
		t.Fatalf("ReadVersion(v1): %v", err)
	}
	if oldEvalCalls.Load() != 1 {
		t.Fatalf("OldEvaluator calls = %d, want 1", oldEvalCalls.Load())
	}

	// Upgrading existing active kind without OldKey or with cross-kind OldKey must fail closed.
	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-no-old",
		NewKey:    v2,
		Targets:   []model.ChangesetID{c1},
		Mode:      derived.ScheduleEager,
	}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("StartRebuild without OldKey on active kind err = %v, want ErrFailedPrecondition", err)
	}
	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-cross-kind-old",
		OldKey:    newSym,
		NewKey:    v2,
		Targets:   []model.ChangesetID{c1},
		Mode:      derived.ScheduleEager,
	}); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("StartRebuild with cross-kind OldKey on active kind err = %v, want ErrConflict", err)
	}

	// Rebuild idx v2 beside v1 and activate.
	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-v2",
		OldKey:    v1,
		NewKey:    v2,
		Targets:   []model.ChangesetID{c1},
		Mode:      derived.ScheduleEager,
	}); err != nil {
		t.Fatalf("StartRebuild v2: %v", err)
	}
	if st, err := mgr.RunRebuild(ctx, scope, "rb-v2", 1); err != nil || st.Phase != derived.RebuildVerified {
		t.Fatalf("RunRebuild v2 = (%+v, %v)", st, err)
	}
	if _, err := mgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID: "rb-v2", Kind: "idx", ExpectedActiveVersion: 1, NewVersion: 2,
	}); err != nil {
		t.Fatalf("Activate v2: %v", err)
	}

	// Legacy pinned client still gets exact v1 output after activation.
	legacyAfter, _, err := mgr.ReadVersion(ctx, scope, v1, c1, derived.ScheduleLazy)
	if err != nil || legacyAfter != legacyRes {
		t.Fatalf("ReadVersion(v1) after Activate = (%+v, %v), want %+v", legacyAfter, err, legacyRes)
	}

	// Brand-new index kind ("sym") builds and activates independently without touching "idx".
	if _, err := mgr.ActiveVersion(ctx, scope, "sym"); !errors.Is(err, metadata.ErrNotFound) {
		t.Fatalf("unactivated sym ActiveVersion err = %v, want ErrNotFound", err)
	}
	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-sym",
		NewKey:    newSym,
		Targets:   []model.ChangesetID{c1},
		Mode:      derived.ScheduleLazy,
	}); err != nil {
		t.Fatalf("StartRebuild new kind sym: %v", err)
	}
	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-sym-race",
		NewKey:    newSym2,
		Targets:   []model.ChangesetID{c1},
		Mode:      derived.ScheduleLazy,
	}); err != nil {
		t.Fatalf("StartRebuild concurrent new kind sym2: %v", err)
	}
	if st, err := mgr.RunRebuild(ctx, scope, "rb-sym", 1); err != nil || st.Phase != derived.RebuildVerified {
		t.Fatalf("RunRebuild sym = (%+v, %v)", st, err)
	}
	if st, err := mgr.RunRebuild(ctx, scope, "rb-sym-race", 1); err != nil || st.Phase != derived.RebuildVerified {
		t.Fatalf("RunRebuild sym2 = (%+v, %v)", st, err)
	}
	if _, err := mgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID: "rb-sym", Kind: "sym", ExpectedActiveVersion: 0, NewVersion: 1,
	}); err != nil {
		t.Fatalf("Activate sym: %v", err)
	}
	// Unshadowed concurrent initial build cannot activate once another version is active.
	if _, err := mgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID: "rb-sym-race", Kind: "sym", ExpectedActiveVersion: 1, NewVersion: 2,
	}); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("Activate unshadowed sym2 over active sym1 err = %v, want ErrConflict", err)
	}
	if k, err := mgr.ActiveVersion(ctx, scope, "idx"); err != nil || k != v2 {
		t.Fatalf("idx active version = (%+v, %v), want v2", k, err)
	}
	if k, err := mgr.ActiveVersion(ctx, scope, "sym"); err != nil || k != newSym {
		t.Fatalf("sym active version = (%+v, %v), want sym v1", k, err)
	}

	// Upgrade idx v2 -> v3 and confirm ReadVersion(v2) routes through Evaluator (not OldEvaluator).
	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-v3", OldKey: v2, NewKey: v3, Targets: []model.ChangesetID{c1}, Mode: derived.ScheduleEager,
	}); err != nil {
		t.Fatalf("StartRebuild v3: %v", err)
	}
	if st, err := mgr.RunRebuild(ctx, scope, "rb-v3", 1); err != nil || st.Phase != derived.RebuildVerified {
		t.Fatalf("RunRebuild v3 = (%+v, %v)", st, err)
	}
	if _, err := mgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID: "rb-v3", Kind: "idx", ExpectedActiveVersion: 2, NewVersion: 3,
	}); err != nil {
		t.Fatalf("Activate v3: %v", err)
	}
	v2AfterV3, _, err := mgr.ReadVersion(ctx, scope, v2, c1, derived.ScheduleLazy)
	if err != nil || v2AfterV3.Identity.Version != 2 {
		t.Fatalf("ReadVersion(v2) after Activate(v3) = (%+v, %v), want v2 via Evaluator", v2AfterV3, err)
	}
	if _, _, err := mgr.ReadVersion(ctx, scope, v1, c1, derived.ScheduleLazy); err != nil {
		t.Fatalf("ReadVersion(v1) after Activate(v3): %v", err)
	}
}

func TestRebuildAuthValidationOptimisticConflictAndBounds(t *testing.T) {
	ctx := context.Background()
	scope := testScope(0x55)
	meta := newRebuildTestMetadata()
	csLoader := newRebuildTestChangesets()
	auth := newTestAuthorizer()

	c1 := csLoader.add(t, scope.Repository, 1)
	v1 := derived.Key{Kind: "idx", Version: 1}
	v2 := derived.Key{Kind: "idx", Version: 2}
	v3 := derived.Key{Kind: "idx", Version: 3}
	reg, err := derived.NewRegistry([]derived.Registration{
		{Key: v1, Output: derived.OutputType{DerivedFormat: "TREE", Version: 1}, Input: derived.InputContract{Name: "c", Version: 1}, Budget: rebuildTestBudget()},
		{Key: v2, Output: derived.OutputType{DerivedFormat: "TREE", Version: 2}, Input: derived.InputContract{Name: "c", Version: 2}, Budget: rebuildTestBudget()},
		{Key: v3, Output: derived.OutputType{DerivedFormat: "TREE", Version: 3}, Input: derived.InputContract{Name: "c", Version: 3}, Budget: rebuildTestBudget()},
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	eval, err := derived.NewEvaluator(
		derived.EvalConfig{
			Registry:  reg,
			Computers: map[derived.Key]derived.Computer{v1: deterministicDAGComputer(1), v2: deterministicDAGComputer(1), v3: deterministicDAGComputer(1)},
			Workers:   1, Budget: rebuildTestBudget(), MaxNodes: 32, MaxTrackedIDs: 32,
		},
		derived.EvalPorts{Metadata: meta, Changesets: csLoader, CausalInputs: derived.AllParentsCausalInputs},
	)
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}

	// Nil/typed-nil checks on NewRebuildManager and nil receiver.
	var typedNilMeta *rebuildTestMetadata
	var typedNilAuth *testAuthorizer
	if _, err := derived.NewRebuildManager(derived.RebuildConfig{Registry: reg}, derived.RebuildPorts{Evaluator: eval, Metadata: typedNilMeta, Authorizer: auth}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("typed nil Metadata err = %v", err)
	}
	if _, err := derived.NewRebuildManager(derived.RebuildConfig{Registry: reg}, derived.RebuildPorts{Evaluator: eval, Metadata: meta, Authorizer: typedNilAuth}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("typed nil Authorizer err = %v", err)
	}
	var nilMgr *derived.RebuildManager
	if _, err := nilMgr.ActiveVersion(ctx, scope, "idx"); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("nil receiver ActiveVersion err = %v", err)
	}

	mgr, err := derived.NewRebuildManager(
		derived.RebuildConfig{
			Registry:          reg,
			InitialVersions:   map[string]uint32{"idx": 1},
			MaxActiveRebuilds: 1,
			MaxTracked:        1,
		},
		derived.RebuildPorts{Evaluator: eval, Metadata: meta, Authorizer: auth},
	)
	if err != nil {
		t.Fatalf("NewRebuildManager: %v", err)
	}
	if _, _, err := mgr.ReadActive(ctx, scope, "idx", c1, derived.ScheduleEager); err != nil {
		t.Fatalf("seed v1: %v", err)
	}

	// Auth denials on Start/Read/Step/Activate/Abort.
	auth.deny[derived.RebuildActionRead] = metadata.ErrPermissionDenied
	if _, err := mgr.ListRebuilds(ctx, scope); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("ListRebuilds denied err = %v", err)
	}
	if _, err := mgr.ActiveVersion(ctx, scope, "idx"); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("ActiveVersion denied err = %v", err)
	}
	delete(auth.deny, derived.RebuildActionRead)

	auth.deny[derived.RebuildActionStart] = metadata.ErrPermissionDenied
	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-auth", OldKey: v1, NewKey: v2, Targets: []model.ChangesetID{c1}, Mode: derived.ScheduleLazy,
	}); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("StartRebuild denied err = %v", err)
	}
	delete(auth.deny, derived.RebuildActionStart)

	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-1", OldKey: v1, NewKey: v2, Targets: []model.ChangesetID{c1}, Mode: derived.ScheduleLazy,
	}); err != nil {
		t.Fatalf("StartRebuild rb-1: %v", err)
	}
	// Unauthorized GetRebuild / AbortRebuild / RunRebuildStep deny before disclosing ErrNotFound or poisoning rb-1.
	auth.deny[derived.RebuildActionRead] = metadata.ErrPermissionDenied
	if _, err := mgr.GetRebuild(ctx, scope, "rb-1"); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("GetRebuild existing denied err = %v", err)
	}
	if _, err := mgr.GetRebuild(ctx, scope, "rb-nonexistent"); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("GetRebuild missing denied err = %v, want ErrPermissionDenied", err)
	}
	delete(auth.deny, derived.RebuildActionRead)

	auth.deny[derived.RebuildActionAbort] = metadata.ErrPermissionDenied
	if _, err := mgr.AbortRebuild(ctx, scope, "rb-1"); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("AbortRebuild existing denied err = %v", err)
	}
	if _, err := mgr.AbortRebuild(ctx, scope, "rb-nonexistent"); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("AbortRebuild missing denied err = %v, want ErrPermissionDenied", err)
	}
	delete(auth.deny, derived.RebuildActionAbort)

	auth.deny[derived.RebuildActionStep] = metadata.ErrPermissionDenied
	if _, err := mgr.RunRebuildStep(ctx, scope, "rb-1", 1); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("RunRebuildStep existing denied err = %v", err)
	}
	if _, err := mgr.RunRebuildStep(ctx, scope, "rb-nonexistent", 1); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("RunRebuildStep missing denied err = %v, want ErrPermissionDenied", err)
	}
	delete(auth.deny, derived.RebuildActionStep)

	// Denied step above must leave rb-1 intact in RebuildPlanned (not RebuildFailed).
	if st, err := mgr.GetRebuild(ctx, scope, "rb-1"); err != nil || st.Phase != derived.RebuildPlanned {
		t.Fatalf("rb-1 phase after denied step = (%+v, %v), want RebuildPlanned", st, err)
	}

	// MaxActiveRebuilds = 1 rejects concurrent active rb-2.
	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-2", OldKey: v1, NewKey: v3, Targets: []model.ChangesetID{c1}, Mode: derived.ScheduleLazy,
	}); !errors.Is(err, metadata.ErrResourceExhausted) {
		t.Fatalf("StartRebuild exceeding MaxActiveRebuilds err = %v, want ErrResourceExhausted", err)
	}

	if _, err := mgr.RunRebuild(ctx, scope, "rb-1", 1); err != nil {
		t.Fatalf("RunRebuild rb-1: %v", err)
	}
	// Stale ExpectedActiveVersion fails with ErrConflict.
	if _, err := mgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID: "rb-1", Kind: "idx", ExpectedActiveVersion: 99, NewVersion: 2,
	}); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("Activate wrong ExpectedActiveVersion err = %v, want ErrConflict", err)
	}
	if _, err := mgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID: "rb-1", Kind: "idx", ExpectedActiveVersion: 1, NewVersion: 2,
	}); err != nil {
		t.Fatalf("Activate rb-1: %v", err)
	}
	// Double activation fails with ErrConflict.
	if _, err := mgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID: "rb-1", Kind: "idx", ExpectedActiveVersion: 2, NewVersion: 2,
	}); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("double Activate err = %v, want ErrConflict", err)
	}

	// Eviction of terminal rb-1 allows rb-3 when MaxTracked == 1.
	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-3", OldKey: v2, NewKey: v3, Targets: []model.ChangesetID{c1}, Mode: derived.ScheduleLazy,
	}); err != nil {
		t.Fatalf("StartRebuild rb-3 after eviction: %v", err)
	}
}

func TestRebuildConcurrentReadsAndBusyStep(t *testing.T) {
	ctx := context.Background()
	scope := testScope(0x66)
	meta := newRebuildTestMetadata()
	csLoader := newRebuildTestChangesets()
	auth := newTestAuthorizer()

	c1 := csLoader.add(t, scope.Repository, 1)
	v1 := derived.Key{Kind: "idx", Version: 1}
	v2 := derived.Key{Kind: "idx", Version: 2}
	reg, err := derived.NewRegistry([]derived.Registration{
		{Key: v1, Output: derived.OutputType{DerivedFormat: "TREE", Version: 1}, Input: derived.InputContract{Name: "c", Version: 1}, Budget: rebuildTestBudget()},
		{Key: v2, Output: derived.OutputType{DerivedFormat: "TREE", Version: 2}, Input: derived.InputContract{Name: "c", Version: 2}, Budget: rebuildTestBudget()},
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	stepEntered := make(chan struct{})
	releaseStep := make(chan struct{})
	var blockOnce sync.Once

	oldEval, err := derived.NewEvaluator(
		derived.EvalConfig{
			Registry: reg,
			Computers: map[derived.Key]derived.Computer{
				v1: deterministicDAGComputer(1),
			},
			Workers: 2, Budget: rebuildTestBudget(), MaxNodes: 32, MaxTrackedIDs: 32,
		},
		derived.EvalPorts{Metadata: meta, Changesets: csLoader, CausalInputs: derived.AllParentsCausalInputs},
	)
	if err != nil {
		t.Fatalf("NewEvaluator old: %v", err)
	}
	eval, err := derived.NewEvaluator(
		derived.EvalConfig{
			Registry: reg,
			Computers: map[derived.Key]derived.Computer{
				v2: derived.ComputeFunc(func(c context.Context, in derived.NodeInput) (derived.ComputeOutput, error) {
					blockOnce.Do(func() {
						close(stepEntered)
						<-releaseStep
					})
					return deterministicDAGComputer(1).Compute(c, in)
				}),
			},
			Workers: 2, Budget: rebuildTestBudget(), MaxNodes: 32, MaxTrackedIDs: 32,
		},
		derived.EvalPorts{Metadata: meta, Changesets: csLoader, CausalInputs: derived.AllParentsCausalInputs},
	)
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}
	mgr, err := derived.NewRebuildManager(
		derived.RebuildConfig{Registry: reg, InitialVersions: map[string]uint32{"idx": 1}},
		derived.RebuildPorts{Evaluator: eval, OldEvaluator: oldEval, Metadata: meta, Authorizer: auth},
	)
	if err != nil {
		t.Fatalf("NewRebuildManager: %v", err)
	}
	if _, _, err := mgr.ReadActive(ctx, scope, "idx", c1, derived.ScheduleEager); err != nil {
		t.Fatalf("seed v1: %v", err)
	}
	if _, err := mgr.StartRebuild(ctx, scope, derived.RebuildRequest{
		RebuildID: "rb-race", OldKey: v1, NewKey: v2, Targets: []model.ChangesetID{c1}, Mode: derived.ScheduleEager,
	}); err != nil {
		t.Fatalf("StartRebuild: %v", err)
	}

	stepDone := make(chan error, 1)
	go func() {
		_, err := mgr.RunRebuildStep(ctx, scope, "rb-race", 1)
		stepDone <- err
	}()

	<-stepEntered
	// Concurrent step on same rebuild returns ErrRebuildBusy.
	if _, err := mgr.RunRebuildStep(ctx, scope, "rb-race", 1); !errors.Is(err, derived.ErrRebuildBusy) {
		t.Fatalf("concurrent RunRebuildStep err = %v, want ErrRebuildBusy", err)
	}

	// Concurrent active & legacy reads succeed safely while build is in flight.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, _, err := mgr.ReadActive(ctx, scope, "idx", c1, derived.ScheduleLazy)
			if err != nil || res.Identity.Version != 1 {
				t.Errorf("concurrent ReadActive = (%+v, %v), want v1", res, err)
			}
			legacy, _, err := mgr.ReadVersion(ctx, scope, v1, c1, derived.ScheduleLazy)
			if err != nil || legacy.Identity.Version != 1 {
				t.Errorf("concurrent ReadVersion(v1) = (%+v, %v)", legacy, err)
			}
		}()
	}
	wg.Wait()
	close(releaseStep)
	if err := <-stepDone; err != nil {
		t.Fatalf("stepDone err = %v", err)
	}
	if _, err := mgr.Activate(ctx, scope, derived.ActivateRequest{
		RebuildID: "rb-race", Kind: "idx", ExpectedActiveVersion: 1, NewVersion: 2,
	}); err != nil {
		t.Fatalf("Activate: %v", err)
	}
}
