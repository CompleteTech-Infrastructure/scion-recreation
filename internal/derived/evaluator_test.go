package derived

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

type fakeEvalMetadata struct {
	mu           sync.Mutex
	derived      map[metadata.DerivedIdentity]metadata.DerivedWrite
	corruptReads map[metadata.DerivedIdentity]bool
	permissive   bool // simulates a backend without atomic disagreement detection to test Evaluator's own guard
	putDelay     time.Duration
}

func newFakeEvalMetadata() *fakeEvalMetadata {
	return &fakeEvalMetadata{
		derived:      make(map[metadata.DerivedIdentity]metadata.DerivedWrite),
		corruptReads: make(map[metadata.DerivedIdentity]bool),
	}
}

func (m *fakeEvalMetadata) Publish(context.Context, metadata.Scope, metadata.PublishRequest) (metadata.Publication, error) {
	return metadata.Publication{}, metadata.ErrUnavailable
}
func (m *fakeEvalMetadata) GetPublication(context.Context, metadata.Scope, model.ChangesetID) (metadata.Publication, error) {
	return metadata.Publication{}, metadata.ErrNotFound
}
func (m *fakeEvalMetadata) GetPublicationStatus(context.Context, metadata.Scope, string) (metadata.PublicationStatus, error) {
	return metadata.PublicationStatus{}, metadata.ErrNotFound
}
func (m *fakeEvalMetadata) CASRef(context.Context, metadata.Scope, metadata.RefCAS) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrUnavailable
}
func (m *fakeEvalMetadata) GetRef(context.Context, metadata.Scope, string) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrNotFound
}
func (m *fakeEvalMetadata) ListOutbox(context.Context, metadata.Scope, metadata.OutboxQuery) (metadata.OutboxPage, error) {
	return metadata.OutboxPage{}, metadata.ErrUnavailable
}
func (m *fakeEvalMetadata) AckOutbox(context.Context, metadata.Scope, metadata.EventID) error {
	return metadata.ErrUnavailable
}

func (m *fakeEvalMetadata) GetDerived(_ context.Context, _ metadata.Scope, id metadata.DerivedIdentity) (metadata.DerivedResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.corruptReads[id] {
		return metadata.DerivedResult{}, metadata.ErrCorruptData
	}
	w, ok := m.derived[id]
	if !ok {
		return metadata.DerivedResult{}, metadata.ErrNotFound
	}
	return w.Result, nil
}

func (m *fakeEvalMetadata) PutDerived(_ context.Context, _ metadata.Scope, write metadata.DerivedWrite) (metadata.DerivedResult, error) {
	if m.putDelay > 0 {
		time.Sleep(m.putDelay)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id := write.Result.Identity
	if m.corruptReads[id] {
		return metadata.DerivedResult{}, metadata.ErrCorruptData
	}
	if prev, ok := m.derived[id]; ok {
		if !m.permissive {
			if err := metadata.CompareDerivedWrite(prev, write); err != nil {
				m.corruptReads[id] = true
				return metadata.DerivedResult{}, metadata.ErrCorruptData
			}
		}
		return prev.Result, nil
	}
	m.derived[id] = write
	return write.Result, nil
}

type fakeChangesetLoader struct {
	mu      sync.Mutex
	commits map[model.ChangesetID]model.Changeset
}

func (l *fakeChangesetLoader) GetPublishedChangeset(_ context.Context, _ metadata.Scope, id model.ChangesetID) (model.Changeset, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cs, ok := l.commits[id]
	if !ok {
		return model.Changeset{}, metadata.ErrNotFound
	}
	return cs, nil
}

func makeTestChangeset(t *testing.T, repo [16]byte, tag byte, parents ...model.ChangesetID) (model.ChangesetID, model.Changeset) {
	t.Helper()
	cs, err := model.NewChangeset(model.ChangesetInput{
		RepoID:  repo,
		Parents: parents,
		Message: []byte{tag},
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := model.HashChangeset(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	return id, cs
}

func derivedValueFromHash(seed []byte) metadata.DerivedValueID {
	sum := sha256.Sum256(seed)
	var raw [39]byte
	copy(raw[:7], []byte{0x43, 0x54, 0x50, 0, 0, 1, 1})
	copy(raw[7:], sum[:])
	v, err := metadata.NewDerivedValueID(raw[:])
	if err != nil {
		panic(err)
	}
	return v
}

func TestEvaluatorLazyAndEagerTopologicalScheduling(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{9}
	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "sess-1", PolicyVersion: 0}

	b := WorkBudget{
		Steps: 10000, MemoryBytes: 1 << 20, ReadBytes: 1 << 20, WriteBytes: 1 << 20,
		Objects: 1000, QueueDepth: 256, Duration: 5 * time.Second,
	}
	keyBase := Key{Kind: "TREE", Version: 1}
	keySummary := Key{Kind: "SUMMARY", Version: 1}
	reg, err := NewRegistry([]Registration{
		{Key: keyBase, Output: OutputType{DerivedFormat: "TREE", Version: 1}, Input: InputContract{Name: "tree", Version: 1}, Budget: b},
		{Key: keySummary, Dependencies: []Key{keyBase}, Output: OutputType{DerivedFormat: "SUMMARY", Version: 1}, Input: InputContract{Name: "summary", Version: 1}, Budget: b},
	})
	if err != nil {
		t.Fatal(err)
	}

	c0ID, c0 := makeTestChangeset(t, repo, 0)
	c1ID, c1 := makeTestChangeset(t, repo, 1, c0ID)
	c2ID, c2 := makeTestChangeset(t, repo, 2, c1ID)
	c3ID, c3 := makeTestChangeset(t, repo, 3, c1ID)
	loader := &fakeChangesetLoader{commits: map[model.ChangesetID]model.Changeset{
		c0ID: c0, c1ID: c1, c2ID: c2, c3ID: c3,
	}}
	meta := newFakeEvalMetadata()

	// Pre-populate cached TREE for c0ID so Lazy avoids touching c0 if unneeded!
	c0BaseID := metadata.DerivedIdentity{Repository: repo, Changeset: c0ID, Kind: "TREE", Version: 1}
	c0BaseVal := derivedValueFromHash([]byte("c0-base"))
	if _, err := meta.PutDerived(ctx, scope, metadata.DerivedWrite{
		Result: metadata.DerivedResult{Identity: c0BaseID, Value: c0BaseVal},
	}); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	evaluatedOrder := make([]metadata.DerivedIdentity, 0)
	completedSet := make(map[metadata.DerivedIdentity]bool)
	completedSet[c0BaseID] = true

	comp := func(kind string) Computer {
		return ComputeFunc(func(_ context.Context, in NodeInput) (ComputeOutput, error) {
			mu.Lock()
			defer mu.Unlock()
			// Assert EVERY prerequisite was completed BEFORE this node ran!
			for _, d := range in.DepResults {
				if !completedSet[d.Identity] {
					t.Fatalf("dependency %+v not evaluated before %+v", d.Identity, in.Identity)
				}
			}
			for _, c := range in.CausalResults {
				if !completedSet[c.Identity] {
					t.Fatalf("causal parent %+v not evaluated before %+v", c.Identity, in.Identity)
				}
			}
			var buf []byte
			buf = append(buf, kind...)
			cb, _ := in.Identity.Changeset.TypedID().MarshalBinary()
			buf = append(buf, cb...)
			for _, d := range in.DepResults {
				buf = append(buf, d.Value.Bytes()...)
			}
			for _, c := range in.CausalResults {
				buf = append(buf, c.Value.Bytes()...)
			}
			val := derivedValueFromHash(buf)
			completedSet[in.Identity] = true
			evaluatedOrder = append(evaluatedOrder, in.Identity)
			return ComputeOutput{Value: val, Steps: 2, Memory: 128, Read: 64, Write: 64}, nil
		})
	}

	eval, err := NewEvaluator(EvalConfig{
		Registry:  reg,
		Computers: map[Key]Computer{keyBase: comp("TREE"), keySummary: comp("SUMMARY")},
		Workers:   4,
		Budget:    b,
	}, EvalPorts{Metadata: meta, Changesets: loader})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Lazy evaluation of (c2, SUMMARY): skips c0 TREE (cached), evaluates minimal c2 TREE + causal SUMMARY chain,
	// without touching unrelated c3 or c2/c1 sibling kinds.
	targetLazy := metadata.DerivedIdentity{Repository: repo, Changeset: c2ID, Kind: "SUMMARY", Version: 1}
	resLazy, usageLazy, err := eval.Evaluate(ctx, scope, targetLazy, ScheduleLazy)
	if err != nil || resLazy.Identity != targetLazy || usageLazy.CacheHits == 0 {
		t.Fatalf("lazy evaluate failed: res=%+v usage=%+v err=%v", resLazy, usageLazy, err)
	}
	c3Base := metadata.DerivedIdentity{Repository: repo, Changeset: c3ID, Kind: "TREE", Version: 1}
	c3Sum := metadata.DerivedIdentity{Repository: repo, Changeset: c3ID, Kind: "SUMMARY", Version: 1}
	if _, err := meta.GetDerived(ctx, scope, c3Sum); err != metadata.ErrNotFound {
		t.Fatalf("lazy evaluated unrelated branch c3: err=%v", err)
	}

	// 2. Eager evaluation of c3 TREE proactively evaluates sibling registered kind SUMMARY on c3 as well.
	eagerRes, eagerUsage, err := eval.Evaluate(ctx, scope, c3Base, ScheduleEager)
	if err != nil || eagerRes.Identity != c3Base || eagerUsage.EvaluatedNodes != 2 {
		t.Fatalf("eager evaluate failed: res=%+v usage=%+v err=%v", eagerRes, eagerUsage, err)
	}
	if _, err := meta.GetDerived(ctx, scope, c3Sum); err != nil {
		t.Fatalf("eager evaluate did not proactively materialize sibling kind SUMMARY on c3: err=%v", err)
	}

	// 3. Budget exhaustion aborts cleanly with ErrResourceExhausted.
	tightBudget := b
	tightBudget.Steps = 2
	tightEval, err := NewEvaluator(EvalConfig{
		Registry:  reg,
		Computers: map[Key]Computer{keyBase: comp("TREE"), keySummary: comp("SUMMARY")},
		Workers:   2,
		Budget:    tightBudget,
	}, EvalPorts{Metadata: meta, Changesets: loader})
	if err != nil {
		t.Fatal(err)
	}
	c4ID, c4 := makeTestChangeset(t, repo, 4, c3ID)
	loader.commits[c4ID] = c4
	if _, _, err := tightEval.Evaluate(ctx, scope, metadata.DerivedIdentity{Repository: repo, Changeset: c4ID, Kind: "SUMMARY", Version: 1}, ScheduleLazy); !errors.Is(err, metadata.ErrResourceExhausted) {
		t.Fatalf("tight budget allowed evaluation: err=%v", err)
	}
}

func TestEvaluatorDeepHistoryAvoidsStackExhaustion(t *testing.T) {
	// 20,000-node linear causal history evaluated iteratively via ScheduleLazy
	// without call-stack recursion, verified against an independent iterative oracle.
	const depth = 20000
	ctx := context.Background()
	repo := [16]byte{15}
	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "sess-deep", PolicyVersion: 0}

	budget := WorkBudget{
		Steps: 100000, MemoryBytes: 64 << 20, ReadBytes: 64 << 20, WriteBytes: 64 << 20,
		Objects: 30000, QueueDepth: 30000, Duration: 15 * time.Second,
	}
	key := Key{Kind: "TREE", Version: 1}
	reg, err := NewRegistry([]Registration{{
		Key:    key,
		Output: OutputType{DerivedFormat: "TREE", Version: 1},
		Input:  InputContract{Name: "tree", Version: 1},
		Budget: budget,
	}})
	if err != nil {
		t.Fatal(err)
	}

	commits := make(map[model.ChangesetID]model.Changeset, depth)
	ids := make([]model.ChangesetID, depth)
	var prev []model.ChangesetID
	oracleVal := make([]byte, 0, 64)
	for i := 0; i < depth; i++ {
		var msg [4]byte
		binary.BigEndian.PutUint32(msg[:], uint32(i))
		cs, err := model.NewChangeset(model.ChangesetInput{RepoID: repo, Parents: prev, Message: msg[:]})
		if err != nil {
			t.Fatal(err)
		}
		id, err := model.HashChangeset(ctx, cs)
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = id
		commits[id] = cs
		prev = []model.ChangesetID{id}

		// Independent iterative oracle digest calculation.
		var seed []byte
		seed = append(seed, msg[:]...)
		if i > 0 {
			seed = append(seed, oracleVal...)
		}
		oracleVal = derivedValueFromHash(seed).Bytes()
	}

	meta := newFakeEvalMetadata()
	loader := &fakeChangesetLoader{commits: commits}
	eval, err := NewEvaluator(EvalConfig{
		Registry: reg,
		Computers: map[Key]Computer{
			key: ComputeFunc(func(_ context.Context, in NodeInput) (ComputeOutput, error) {
				seed := append([]byte(nil), in.Changeset.Snapshot().Message...)
				if len(in.CausalResults) > 0 {
					seed = append(seed, in.CausalResults[0].Value.Bytes()...)
				}
				return ComputeOutput{Value: derivedValueFromHash(seed), Steps: 1, Memory: 32}, nil
			}),
		},
		Workers:  4,
		Budget:   budget,
		MaxNodes: depth + 100,
	}, EvalPorts{Metadata: meta, Changesets: loader})
	if err != nil {
		t.Fatal(err)
	}

	target := metadata.DerivedIdentity{Repository: repo, Changeset: ids[depth-1], Kind: "TREE", Version: 1}
	res, usage, err := eval.Evaluate(ctx, scope, target, ScheduleLazy)
	if err != nil {
		t.Fatal(err)
	}
	if usage.EvaluatedNodes != depth || usage.PeakQueueDepth != depth {
		t.Fatalf("unexpected deep usage: %+v", usage)
	}
	if wantID, err := metadata.NewDerivedValueID(oracleVal); err != nil || res.Value != wantID {
		t.Fatalf("deep result mismatch: got=%v want=%v err=%v", res.Value, wantID, err)
	}
}

func TestEvaluatorDuplicateWorkersCannotPublishInconsistentOutputs(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{22}
	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "sess-dup", PolicyVersion: 0}

	budget := WorkBudget{
		Steps: 10000, MemoryBytes: 1 << 20, ReadBytes: 1 << 20, WriteBytes: 1 << 20,
		Objects: 1000, QueueDepth: 128, Duration: 5 * time.Second,
	}
	key := Key{Kind: "TREE", Version: 1}
	reg, err := NewRegistry([]Registration{{
		Key:    key,
		Output: OutputType{DerivedFormat: "TREE", Version: 1},
		Input:  InputContract{Name: "tree", Version: 1},
		Budget: budget,
	}})
	if err != nil {
		t.Fatal(err)
	}

	c0ID, c0 := makeTestChangeset(t, repo, 1)
	c1ID, c1 := makeTestChangeset(t, repo, 2, c0ID)
	loader := &fakeChangesetLoader{commits: map[model.ChangesetID]model.Changeset{c0ID: c0, c1ID: c1}}

	// 1. Identical concurrent workers deduplicate cleanly and produce one consistent result.
	metaOK := newFakeEvalMetadata()
	metaOK.putDelay = 5 * time.Millisecond
	var computeCalls atomic.Int64
	evalOK, err := NewEvaluator(EvalConfig{
		Registry: reg,
		Computers: map[Key]Computer{
			key: ComputeFunc(func(_ context.Context, in NodeInput) (ComputeOutput, error) {
				computeCalls.Add(1)
				time.Sleep(5 * time.Millisecond)
				return ComputeOutput{Value: derivedValueFromHash(in.Changeset.Snapshot().Message), Steps: 1}, nil
			}),
		},
		Workers: 4,
		Budget:  budget,
	}, EvalPorts{Metadata: metaOK, Changesets: loader})
	if err != nil {
		t.Fatal(err)
	}

	target0 := metadata.DerivedIdentity{Repository: repo, Changeset: c0ID, Kind: "TREE", Version: 1}
	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for g := 0; g < 12; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := evalOK.Evaluate(ctx, scope, target0, ScheduleEager); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if computeCalls.Load() != 1 {
		t.Fatalf("expected coalesced computation across concurrent duplicates, got %d compute calls", computeCalls.Load())
	}

	// 2. Divergent output from duplicate worker (even with a permissive backend) is
	// rejected with ErrCorruptData, quarantined, and never overwrites committed value.
	metaPerm := newFakeEvalMetadata()
	metaPerm.permissive = true
	evalDiv, err := NewEvaluator(EvalConfig{
		Registry: reg,
		Computers: map[Key]Computer{
			key: ComputeFunc(func(_ context.Context, in NodeInput) (ComputeOutput, error) {
				return ComputeOutput{Value: derivedValueFromHash(in.Changeset.Snapshot().Message), Steps: 1}, nil
			}),
		},
		Workers: 2,
		Budget:  budget,
	}, EvalPorts{Metadata: metaPerm, Changesets: loader})
	if err != nil {
		t.Fatal(err)
	}

	target1 := metadata.DerivedIdentity{Repository: repo, Changeset: c1ID, Kind: "TREE", Version: 1}
	res1, _, err := evalDiv.Evaluate(ctx, scope, target1, ScheduleLazy)
	if err != nil {
		t.Fatal(err)
	}
	origWrite := metaPerm.derived[target1]

	// Second worker attempts to publish conflicting Value for target1.
	badVal := derivedValueFromHash([]byte("conflicting-output"))
	if _, err := evalDiv.PublishCandidate(ctx, scope, metadata.DerivedWrite{
		Result:  metadata.DerivedResult{Identity: target1, Value: badVal},
		Parents: origWrite.Parents,
	}); !errors.Is(err, metadata.ErrCorruptData) {
		t.Fatalf("inconsistent duplicate worker value accepted: err=%v", err)
	}
	// Committed backend value remained origWrite (never overwritten), AND evaluator quarantined target1!
	if metaPerm.derived[target1].Result != res1 {
		t.Fatalf("backend overwritten by inconsistent worker: got=%v want=%v", metaPerm.derived[target1].Result, res1)
	}
	if _, _, err := evalDiv.Evaluate(ctx, scope, target1, ScheduleLazy); !errors.Is(err, metadata.ErrCorruptData) {
		t.Fatalf("quarantined key remained readable: err=%v", err)
	}

	// Third worker attempts same Value but tampered Parents order/content on target0.
	orig0 := metaPerm.derived[target0]
	if _, err := evalDiv.PublishCandidate(ctx, scope, metadata.DerivedWrite{
		Result:  orig0.Result,
		Parents: []metadata.DerivedResult{origWrite.Result}, // bogus parent!
	}); !errors.Is(err, metadata.ErrCorruptData) {
		t.Fatalf("inconsistent parent binding accepted: err=%v", err)
	}
}

func TestEvaluatorCancellationCyclesAndErrorIsolation(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{33}
	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "sess-err", PolicyVersion: 0}

	budget := WorkBudget{
		Steps: 1000, MemoryBytes: 1 << 20, ReadBytes: 1 << 20, WriteBytes: 1 << 20,
		Objects: 100, QueueDepth: 64, Duration: time.Second,
	}
	key := Key{Kind: "TREE", Version: 1}
	reg, err := NewRegistry([]Registration{{
		Key:    key,
		Output: OutputType{DerivedFormat: "TREE", Version: 1},
		Input:  InputContract{Name: "tree", Version: 1},
		Budget: budget,
	}})
	if err != nil {
		t.Fatal(err)
	}
	c0ID, c0 := makeTestChangeset(t, repo, 1)
	c1ID, c1 := makeTestChangeset(t, repo, 2, c0ID)
	loader := &fakeChangesetLoader{commits: map[model.ChangesetID]model.Changeset{c0ID: c0, c1ID: c1}}
	meta := newFakeEvalMetadata()

	// Causal cycle injection triggers ErrDependencyCycle cleanly without recursion/hang.
	evalCycle, err := NewEvaluator(EvalConfig{
		Registry:  reg,
		Computers: map[Key]Computer{key: ComputeFunc(func(_ context.Context, _ NodeInput) (ComputeOutput, error) { return ComputeOutput{}, nil })},
		Workers:   2,
		Budget:    budget,
	}, EvalPorts{
		Metadata:   meta,
		Changesets: loader,
		CausalInputs: func(_ context.Context, s metadata.Scope, id metadata.DerivedIdentity, _ model.Changeset, _ Registration) ([]metadata.DerivedIdentity, error) {
			next := c0ID
			if id.Changeset == c0ID {
				next = c1ID
			}
			return []metadata.DerivedIdentity{{Repository: s.Repository, Changeset: next, Kind: id.Kind, Version: id.Version}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	target := metadata.DerivedIdentity{Repository: repo, Changeset: c1ID, Kind: "TREE", Version: 1}
	if _, _, err := evalCycle.Evaluate(ctx, scope, target, ScheduleLazy); !errors.Is(err, ErrDependencyCycle) {
		t.Fatalf("expected cycle error, got %v", err)
	}

	// Cancelled context fails before touching stores.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := evalCycle.Evaluate(cctx, scope, target, ScheduleLazy); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, _, err := evalCycle.Evaluate(nil, scope, target, ScheduleLazy); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for nil ctx, got %v", err)
	}
}

func TestEvaluatorLeaderCancelConcurrentPublishRaceAndValidation(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{44}
	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "sess-r2", PolicyVersion: 0}

	budget := WorkBudget{
		Steps: 10000, MemoryBytes: 1 << 20, ReadBytes: 1 << 20, WriteBytes: 1 << 20,
		Objects: 1000, QueueDepth: 16, Duration: 5 * time.Second,
	}
	key := Key{Kind: "TREE", Version: 1}
	reg, err := NewRegistry([]Registration{{
		Key:    key,
		Output: OutputType{DerivedFormat: "TREE", Version: 1},
		Input:  InputContract{Name: "tree", Version: 1},
		Budget: budget,
	}})
	if err != nil {
		t.Fatal(err)
	}
	c0ID, c0 := makeTestChangeset(t, repo, 10)
	c1ID, c1 := makeTestChangeset(t, repo, 11, c0ID)

	// 1. Typed-nil port / computer and nil Evaluator receiver fail closed with ErrInvalidArgument.
	var typedNilMeta *fakeEvalMetadata
	var typedNilLoader *fakeChangesetLoader
	var typedNilComp ComputeFunc
	if _, err := NewEvaluator(EvalConfig{Registry: reg, Computers: map[Key]Computer{key: ComputeFunc(func(context.Context, NodeInput) (ComputeOutput, error) { return ComputeOutput{}, nil })}, Workers: 2, Budget: budget}, EvalPorts{Metadata: typedNilMeta, Changesets: &fakeChangesetLoader{}}); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("typed-nil Metadata accepted: %v", err)
	}
	if _, err := NewEvaluator(EvalConfig{Registry: reg, Computers: map[Key]Computer{key: ComputeFunc(func(context.Context, NodeInput) (ComputeOutput, error) { return ComputeOutput{}, nil })}, Workers: 2, Budget: budget}, EvalPorts{Metadata: newFakeEvalMetadata(), Changesets: typedNilLoader}); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("typed-nil Changesets accepted: %v", err)
	}
	if _, err := NewEvaluator(EvalConfig{Registry: reg, Computers: map[Key]Computer{key: typedNilComp}, Workers: 2, Budget: budget}, EvalPorts{Metadata: newFakeEvalMetadata(), Changesets: &fakeChangesetLoader{}}); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("typed-nil Computer accepted: %v", err)
	}
	var nilEval *Evaluator
	target0 := metadata.DerivedIdentity{Repository: repo, Changeset: c0ID, Kind: "TREE", Version: 1}
	if _, _, err := nilEval.Evaluate(ctx, scope, target0, ScheduleLazy); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("nil Evaluate got %v", err)
	}
	if _, err := nilEval.PublishCandidate(ctx, scope, metadata.DerivedWrite{}); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("nil PublishCandidate got %v", err)
	}

	// 2. Mismatched Changeset returned by Changesets.GetPublishedChangeset fails with ErrCorruptData.
	badLoader := &fakeChangesetLoader{commits: map[model.ChangesetID]model.Changeset{c0ID: c1}}
	evalBadCS, err := NewEvaluator(EvalConfig{
		Registry: reg,
		Computers: map[Key]Computer{key: ComputeFunc(func(context.Context, NodeInput) (ComputeOutput, error) {
			return ComputeOutput{Value: derivedValueFromHash([]byte("x")), Steps: 1}, nil
		})},
		Workers: 2,
		Budget:  budget,
	}, EvalPorts{Metadata: newFakeEvalMetadata(), Changesets: badLoader})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := evalBadCS.Evaluate(ctx, scope, target0, ScheduleLazy); !errors.Is(err, metadata.ErrCorruptData) {
		t.Fatalf("mismatched changeset hash got %v, want ErrCorruptData", err)
	}

	// 3. Leader cancellation during single-flight computation does NOT poison healthy concurrent waiter.
	entered := make(chan struct{})
	var enteredOnce sync.Once
	release := make(chan struct{})
	loader := &fakeChangesetLoader{commits: map[model.ChangesetID]model.Changeset{c0ID: c0, c1ID: c1}}
	metaFlight := newFakeEvalMetadata()
	evalFlight, err := NewEvaluator(EvalConfig{
		Registry: reg,
		Computers: map[Key]Computer{
			key: ComputeFunc(func(compCtx context.Context, in NodeInput) (ComputeOutput, error) {
				enteredOnce.Do(func() { close(entered) })
				select {
				case <-release:
				case <-compCtx.Done():
					return ComputeOutput{}, compCtx.Err()
				}
				// Mutating input slices inside Computer must NOT corrupt parents.
				if len(in.CausalResults) > 0 {
					in.CausalResults[0] = metadata.DerivedResult{}
				}
				return ComputeOutput{Value: derivedValueFromHash(in.Changeset.Snapshot().Message), Steps: 1}, nil
			}),
		},
		Workers: 4,
		Budget:  budget,
	}, EvalPorts{Metadata: metaFlight, Changesets: loader})
	if err != nil {
		t.Fatal(err)
	}

	leaderCtx, leaderCancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	var leaderErr, waiterErr error
	var waiterRes metadata.DerivedResult
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _, leaderErr = evalFlight.Evaluate(leaderCtx, scope, target0, ScheduleLazy)
	}()
	<-entered
	go func() {
		defer wg.Done()
		waiterRes, _, waiterErr = evalFlight.Evaluate(ctx, scope, target0, ScheduleLazy)
	}()
	// Wait briefly so waiter joins inflight, then cancel leader before releasing compute.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		evalFlight.mu.Lock()
		fl := evalFlight.inflight[target0]
		wCount := 0
		if fl != nil {
			wCount = fl.waiters
		}
		evalFlight.mu.Unlock()
		if wCount >= 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	leaderCancel()
	close(release)
	wg.Wait()
	if !errors.Is(leaderErr, context.Canceled) {
		t.Fatalf("expected canceled leader error, got %v", leaderErr)
	}
	if waiterErr != nil || waiterRes.Identity != target0 {
		t.Fatalf("healthy concurrent waiter poisoned by leader cancel: res=%+v err=%v", waiterRes, waiterErr)
	}

	// 4. Concurrent PublishCandidate fencing prevents divergent writes (both Value mismatch and
	// same-Value + differing-Parents) from reaching PutDerived simultaneously.
	valA := derivedValueFromHash([]byte("val-A"))
	valB := derivedValueFromHash([]byte("val-B"))
	parentA := metadata.DerivedResult{Identity: target0, Value: valA}
	parentB := metadata.DerivedResult{Identity: target0, Value: valB}
	target1 := metadata.DerivedIdentity{Repository: repo, Changeset: c1ID, Kind: "TREE", Version: 1}

	for _, tc := range []struct {
		name   string
		write1 metadata.DerivedWrite
		write2 metadata.DerivedWrite
	}{
		{
			name:   "divergent_value",
			write1: metadata.DerivedWrite{Result: metadata.DerivedResult{Identity: target1, Value: valA}, Parents: []metadata.DerivedResult{parentA}},
			write2: metadata.DerivedWrite{Result: metadata.DerivedResult{Identity: target1, Value: valB}, Parents: []metadata.DerivedResult{parentA}},
		},
		{
			name:   "same_value_divergent_parents",
			write1: metadata.DerivedWrite{Result: metadata.DerivedResult{Identity: target1, Value: valA}, Parents: []metadata.DerivedResult{parentA}},
			write2: metadata.DerivedWrite{Result: metadata.DerivedResult{Identity: target1, Value: valA}, Parents: []metadata.DerivedResult{parentB}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metaRace := newFakeEvalMetadata()
			metaRace.permissive = true
			putEntered := make(chan struct{})
			var putOnce sync.Once
			putRelease := make(chan struct{})
			var putCalls atomic.Int64
			metaWrapper := &blockingPutMetadata{
				inner: metaRace,
				onPut: func() {
					putCalls.Add(1)
					putOnce.Do(func() { close(putEntered) })
					<-putRelease
				},
			}
			evalRace, err := NewEvaluator(EvalConfig{
				Registry: reg,
				Computers: map[Key]Computer{key: ComputeFunc(func(context.Context, NodeInput) (ComputeOutput, error) {
					return ComputeOutput{Value: valA, Steps: 1}, nil
				})},
				Workers: 2,
				Budget:  budget,
			}, EvalPorts{Metadata: metaWrapper, Changesets: loader})
			if err != nil {
				t.Fatal(err)
			}

			var err1, err2 error
			var rwg sync.WaitGroup
			rwg.Add(2)
			go func() {
				defer rwg.Done()
				_, err1 = evalRace.PublishCandidate(ctx, scope, tc.write1)
			}()
			<-putEntered
			go func() {
				defer rwg.Done()
				_, err2 = evalRace.PublishCandidate(ctx, scope, tc.write2)
			}()
			// Wait until goroutine 2 observes activePublish and fails/quarantines BEFORE releasing put1.
			dl := time.Now().Add(2 * time.Second)
			for time.Now().Before(dl) {
				if err := evalRace.checkQuarantined(target1); err != nil {
					break
				}
				time.Sleep(time.Millisecond)
			}
			close(putRelease)
			rwg.Wait()
			if putCalls.Load() != 1 {
				t.Fatalf("%s: conflicting concurrent write reached PutDerived (%d calls, want 1)", tc.name, putCalls.Load())
			}
			if !errors.Is(err1, metadata.ErrCorruptData) && !errors.Is(err2, metadata.ErrCorruptData) {
				t.Fatalf("%s: expected ErrCorruptData on conflicting write, got err1=%v err2=%v", tc.name, err1, err2)
			}
		})
	}
}

type blockingPutMetadata struct {
	inner *fakeEvalMetadata
	onPut func()
}

func (b *blockingPutMetadata) Publish(ctx context.Context, s metadata.Scope, r metadata.PublishRequest) (metadata.Publication, error) {
	return b.inner.Publish(ctx, s, r)
}
func (b *blockingPutMetadata) GetPublication(ctx context.Context, s metadata.Scope, id model.ChangesetID) (metadata.Publication, error) {
	return b.inner.GetPublication(ctx, s, id)
}
func (b *blockingPutMetadata) GetPublicationStatus(ctx context.Context, s metadata.Scope, k string) (metadata.PublicationStatus, error) {
	return b.inner.GetPublicationStatus(ctx, s, k)
}
func (b *blockingPutMetadata) CASRef(ctx context.Context, s metadata.Scope, r metadata.RefCAS) (metadata.RefValue, error) {
	return b.inner.CASRef(ctx, s, r)
}
func (b *blockingPutMetadata) GetRef(ctx context.Context, s metadata.Scope, n string) (metadata.RefValue, error) {
	return b.inner.GetRef(ctx, s, n)
}
func (b *blockingPutMetadata) ListOutbox(ctx context.Context, s metadata.Scope, q metadata.OutboxQuery) (metadata.OutboxPage, error) {
	return b.inner.ListOutbox(ctx, s, q)
}
func (b *blockingPutMetadata) AckOutbox(ctx context.Context, s metadata.Scope, e metadata.EventID) error {
	return b.inner.AckOutbox(ctx, s, e)
}
func (b *blockingPutMetadata) GetDerived(ctx context.Context, s metadata.Scope, id metadata.DerivedIdentity) (metadata.DerivedResult, error) {
	return b.inner.GetDerived(ctx, s, id)
}
func (b *blockingPutMetadata) PutDerived(ctx context.Context, s metadata.Scope, w metadata.DerivedWrite) (metadata.DerivedResult, error) {
	if b.onPut != nil {
		b.onPut()
	}
	return b.inner.PutDerived(ctx, s, w)
}
