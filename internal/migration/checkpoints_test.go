//go:build darwin || linux

package migration

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/observability"
	"canopy.local/canopy/internal/storage/metadata"
)

type checkpointTestFeed struct {
	mu           sync.Mutex
	commits      []IncrementalSourceCommit
	tipSeq       uint64
	tipCommit    *SourceObjectRef
	headNs       int64
	maxBatch     int
	failErr      error
	replayWindow uint64
	forceNoMore  bool
	calls        int
	lastAfter    uint64
}

func (f *checkpointTestFeed) FetchAfter(
	ctx context.Context,
	_ [16]byte,
	_ string,
	afterSeq uint64,
	_ *SourceObjectRef,
	limit int,
) (SourceTailBatch, error) {
	if err := ctx.Err(); err != nil {
		return SourceTailBatch{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastAfter = afterSeq
	if f.failErr != nil {
		return SourceTailBatch{}, f.failErr
	}
	if f.maxBatch > 0 && f.maxBatch < limit {
		limit = f.maxBatch
	}
	var out []IncrementalSourceCommit
	var hasMore bool
	floor := afterSeq
	if f.replayWindow > 0 {
		if f.replayWindow > afterSeq {
			floor = 0
		} else {
			floor = afterSeq - f.replayWindow
		}
	}
	for _, c := range f.commits {
		if c.Seq > floor || (f.replayWindow > 0 && afterSeq > 0 && c.Seq == afterSeq) {
			if len(out) >= limit {
				hasMore = true
				break
			}
			out = append(out, c)
		}
	}
	if f.forceNoMore {
		hasMore = false
	}
	var tipCommitCopy *SourceObjectRef
	if f.tipCommit != nil {
		cp := f.tipCommit.Clone()
		tipCommitCopy = &cp
	}
	return SourceTailBatch{
		SourceTipSeq:        f.tipSeq,
		SourceTipCommit:     tipCommitCopy,
		SourceHeadUnixNanos: f.headNs,
		Commits:             out,
		HasMore:             hasMore,
	}, nil
}

type failingCheckpointPublisher struct {
	inner         *fakeChangesetPublisher
	failOIDHex    string
	failErr       error
	failOnce      bool
	mu            sync.Mutex
	failTriggered bool
}

func (p *failingCheckpointPublisher) PublishChangeset(ctx context.Context, scope metadata.Scope, req metadata.PublishRequest) (metadata.Publication, error) {
	p.mu.Lock()
	shouldFail := p.failErr != nil && string(req.Changeset.Snapshot().Message) == p.failOIDHex && (!p.failOnce || !p.failTriggered)
	if shouldFail {
		p.failTriggered = true
	}
	p.mu.Unlock()
	if shouldFail {
		return metadata.Publication{}, p.failErr
	}
	return p.inner.PublishChangeset(ctx, scope, req)
}

func (p *failingCheckpointPublisher) GetPublication(ctx context.Context, scope metadata.Scope, id model.ChangesetID) (metadata.Publication, error) {
	return p.inner.GetPublication(ctx, scope, id)
}

func mustMkdir0700(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func openTestCheckpointStore(t *testing.T, dir string, limits CheckpointLimits) *CheckpointStore {
	t.Helper()
	cs, err := OpenCheckpointStore(mustMkdir0700(t, dir), limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func makeTestChangesetID(t *testing.T, repo [16]byte, label string) model.ChangesetID {
	t.Helper()
	cs, err := model.NewChangeset(model.ChangesetInput{RepoID: repo, Message: []byte(label)})
	if err != nil {
		t.Fatal(err)
	}
	id, err := model.HashChangeset(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func makeRawCommitTask(t *testing.T, scope metadata.Scope, label string, parents []SourceObjectRef, payload []byte) ImportCommitTask {
	t.Helper()
	task := makeCommitTask(t, scope.Repository, label, parents, []ImportFileSpec{
		{Path: mustPath(t, "src/"+label+".txt"), Tag: model.SetRegular, Blob: BytesBlobSource(payload)},
	})
	task.Scope = scope
	return task
}

func TestCheckpointStoreDurabilityLockAndMonotonicFencing(t *testing.T) {
	repo := [16]byte{0x61}
	ref := "refs/heads/main"
	cs := makeTestChangesetID(t, repo, "wm-cs-1")
	cs2 := makeTestChangesetID(t, repo, "wm-cs-2")
	oid1 := makeGitCommitOID("ckpt-c1")
	oid2 := makeGitCommitOID("ckpt-c2")

	// Reject insecure dir permissions & symlinks.
	badDir := filepath.Join(t.TempDir(), "wide-mode")
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCheckpointStore(badDir, DefaultCheckpointLimits()); !errors.Is(err, ErrImportInvalid) {
		t.Fatalf("expected ErrImportInvalid for 0755 dir, got %v", err)
	}
	targetDir := filepath.Join(t.TempDir(), "real-dir")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(t.TempDir(), "link-dir")
	if err := os.Symlink(targetDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCheckpointStore(linkDir, DefaultCheckpointLimits()); err == nil {
		t.Fatal("expected symlink checkpoint dir to fail")
	}

	dir := filepath.Join(t.TempDir(), "ckpts")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := OpenCheckpointStore(dir, DefaultCheckpointLimits())
	if err != nil {
		t.Fatal(err)
	}

	// Concurrent lock is rejected with ErrImportConflict.
	if _, err := OpenCheckpointStore(dir, DefaultCheckpointLimits()); !errors.Is(err, ErrImportConflict) {
		t.Fatalf("concurrent OpenCheckpointStore: got %v, want ErrImportConflict", err)
	}

	wm1 := IngestionWatermark{
		Repository:           repo,
		SourceRef:            ref,
		Generation:           1,
		WatermarkSeq:         1,
		SourceTipSeq:         3,
		WatermarkCommit:      oid1,
		NativeID:             cs,
		PublicationID:        "pub-1",
		EventID:              "evt-1",
		ObservedSourceUnixNs: 1000,
		UpdatedUnixNs:        2000,
	}
	if _, err := store.AdvanceWatermark(wm1); err != nil {
		t.Fatal(err)
	}
	// Exact replay succeeds idempotently.
	if _, err := store.AdvanceWatermark(wm1); err != nil {
		t.Fatalf("idempotent replay failed: %v", err)
	}
	// Stale generation or regressed sequence fails ErrImportConflict.
	badGen := wm1
	badGen.WatermarkSeq = 2
	badGen.WatermarkCommit = oid2
	if _, err := store.AdvanceWatermark(badGen); !errors.Is(err, ErrImportConflict) {
		t.Fatalf("same generation conflict: got %v, want ErrImportConflict", err)
	}
	regressedSeq := wm1
	regressedSeq.Generation = 2
	regressedSeq.WatermarkCommit = oid2
	if _, err := store.AdvanceWatermark(regressedSeq); !errors.Is(err, ErrImportConflict) {
		t.Fatalf("regressed sequence accepted: got %v, want ErrImportConflict", err)
	}

	// Advance cleanly to generation 2, restart store, and confirm persistence.
	wm2 := IngestionWatermark{
		Repository:           repo,
		SourceRef:            ref,
		Generation:           2,
		WatermarkSeq:         2,
		SourceTipSeq:         2,
		WatermarkCommit:      oid2,
		NativeID:             cs2,
		PublicationID:        "pub-2",
		EventID:              "evt-2",
		ObservedSourceUnixNs: 3000,
		UpdatedUnixNs:        4000,
	}
	if _, err := store.AdvanceWatermark(wm2); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenCheckpointStore(dir, DefaultCheckpointLimits())
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := reopened.GetWatermark(repo, ref)
	if err != nil || !ok || got.WatermarkSeq != 2 || got.Generation != 2 || got.NativeID != cs2 {
		t.Fatalf("reopened GetWatermark mismatch: ok=%t err=%v got=%+v", ok, err, got)
	}
	_ = reopened.Close()

	// Fsync failure rolls back cleanly without corrupting log; corruption fails closed on reopen.
	failSync := false
	faultStore, err := openCheckpointStore(dir, DefaultCheckpointLimits(), func(f *os.File) error {
		if failSync {
			return errors.New("injected fsync failure")
		}
		return f.Sync()
	})
	if err != nil {
		t.Fatal(err)
	}
	failSync = true
	wm3 := wm2
	wm3.Generation = 3
	wm3.WatermarkSeq = 3
	wm3.SourceTipSeq = 3
	if _, err := faultStore.AdvanceWatermark(wm3); !errors.Is(err, ErrImportOutcomeUnknown) {
		t.Fatalf("sync failure returned %v, want ErrImportOutcomeUnknown", err)
	}
	failSync = false
	_ = faultStore.Close()

	// Guard uint64 generation/sequence wrap cleanly on an untainted store.
	maxStore := openTestCheckpointStore(t, filepath.Join(t.TempDir(), "ckpt-max"), DefaultCheckpointLimits())
	maxRef := "refs/heads/max"
	maxStore.mu.Lock()
	maxStore.watermarks[checkpointKey(repo, maxRef)] = IngestionWatermark{
		Repository:      repo,
		SourceRef:       maxRef,
		Generation:      math.MaxUint64,
		WatermarkSeq:    2,
		SourceTipSeq:    2,
		WatermarkCommit: oid2.Clone(),
		NativeID:        cs2,
		PublicationID:   "pub-max",
		EventID:         "evt-max",
	}
	maxStore.mu.Unlock()
	nextMax := wm3
	nextMax.SourceRef = maxRef
	nextMax.Generation = 1
	if _, err := maxStore.AdvanceWatermark(nextMax); !errors.Is(err, ErrImportLimit) {
		t.Fatalf("max uint64 generation wrap returned %v, want ErrImportLimit", err)
	}

	// Corrupt trailing byte and verify reopen rejects with ErrImportCorrupt.
	logPath := filepath.Join(dir, "checkpoints.log")
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(logPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCheckpointStore(dir, DefaultCheckpointLimits()); !errors.Is(err, ErrImportCorrupt) {
		t.Fatalf("corrupted checkpoints.log opened: got %v, want ErrImportCorrupt", err)
	}
}

func TestIncrementalCatchupResumeAndLagMetrics(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x62}
	scope := metadata.Scope{Repository: repo, Principal: "mig-svc", Session: "sess-1", PolicyVersion: 1}
	sourceRef := "refs/heads/main"

	auth := &testImportAuth{}
	bfs := openTestBlobFS(t)
	uploader := &LocalBlobUploader{FS: bfs}
	pub := newFakePublisher()
	_, mappings := openTestMappingStore(t, MappingStoreHardLimits())
	jDir := mustMkdir0700(t, filepath.Join(t.TempDir(), "ack-journal"))
	ckptDir := filepath.Join(t.TempDir(), "ckpt-store")

	t1 := makeRawCommitTask(t, scope, "cat-c1", nil, []byte("payload-1"))
	t2 := makeRawCommitTask(t, scope, "cat-c2", []SourceObjectRef{t1.Source}, []byte("payload-2"))
	t3 := makeRawCommitTask(t, scope, "cat-c3", []SourceObjectRef{t2.Source}, []byte("payload-3"))
	t4 := makeRawCommitTask(t, scope, "cat-c4", []SourceObjectRef{t3.Source}, []byte("payload-4"))

	var clockNs atomic.Int64
	clockNs.Store(1000 * int64(time.Millisecond))

	feed := &checkpointTestFeed{
		commits: []IncrementalSourceCommit{
			{Seq: 1, Task: t1},
			{Seq: 2, Task: t2},
			{Seq: 3, Task: t3},
		},
		tipSeq:   3,
		headNs:   900 * int64(time.Millisecond),
		maxBatch: 2,
	}

	// Phase 1: ingest batch 1 (seq 1..2 of 3) with explicit lag remaining.
	j1, err := OpenImportAckJournal(jDir, DefaultImportLimits())
	if err != nil {
		t.Fatal(err)
	}
	sched1, err := NewImportScheduler(auth, uploader, pub, mappings, j1, DefaultImportLimits())
	if err != nil {
		t.Fatal(err)
	}
	cStore1 := openTestCheckpointStore(t, ckptDir, DefaultCheckpointLimits())
	rec, err := observability.NewRecorder(64)
	if err != nil {
		t.Fatal(err)
	}
	catch1, err := NewIncrementalCatchup(CatchupConfig{
		Repository:  repo,
		SourceRef:   sourceRef,
		Auth:        auth,
		Feed:        feed,
		Scheduler:   sched1,
		Mappings:    mappings,
		Publisher:   pub,
		Checkpoints: cStore1,
		Recorder:    rec,
		Limits:      DefaultCheckpointLimits(),
		Clock:       clockNs.Load,
	})
	if err != nil {
		t.Fatal(err)
	}

	res1, err := catch1.CatchupOnce(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	if res1.Watermark.WatermarkSeq != 2 || res1.Watermark.Generation != 1 || !res1.HasMore || res1.CaughtUp {
		t.Fatalf("unexpected phase-1 batch result: %+v", res1)
	}
	if res1.Metrics.CommitLag != 1 || res1.Metrics.HeadLagMillis != 100 || res1.Metrics.CommitsImported != 2 {
		t.Fatalf("unexpected phase-1 lag metrics: %+v", res1.Metrics)
	}
	_ = j1.Close()
	_ = cStore1.Close()

	// Phase 2: simulate restart + new commit 4 appended to source; Tail resumes from watermark=2.
	clockNs.Store(1500 * int64(time.Millisecond))
	feed.mu.Lock()
	feed.commits = append(feed.commits, IncrementalSourceCommit{Seq: 4, Task: t4})
	feed.tipSeq = 4
	feed.headNs = 1400 * int64(time.Millisecond)
	feed.mu.Unlock()

	j2, err := OpenImportAckJournal(jDir, DefaultImportLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j2.Close() })
	sched2, err := NewImportScheduler(auth, uploader, pub, mappings, j2, DefaultImportLimits())
	if err != nil {
		t.Fatal(err)
	}
	cStore2 := openTestCheckpointStore(t, ckptDir, DefaultCheckpointLimits())

	catch2, err := NewIncrementalCatchup(CatchupConfig{
		Repository:  repo,
		SourceRef:   sourceRef,
		Auth:        auth,
		Feed:        feed,
		Scheduler:   sched2,
		Mappings:    mappings,
		Publisher:   pub,
		Checkpoints: cStore2,
		Recorder:    rec,
		Limits:      DefaultCheckpointLimits(),
		Clock:       clockNs.Load,
	})
	if err != nil {
		t.Fatal(err)
	}

	resTail, err := catch2.Tail(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	if !resTail.CaughtUp || resTail.Watermark.WatermarkSeq != 4 || resTail.Watermark.Generation != 2 || resTail.Metrics.CommitLag != 0 {
		t.Fatalf("unexpected Tail catchup result: %+v", resTail)
	}
	if len(pub.Order()) != 4 {
		t.Fatalf("expected 4 unique published changesets, got %d", len(pub.Order()))
	}
	snap := rec.Snapshot()
	var migHealthy bool
	for _, h := range snap.Health {
		if h.Component == observability.Migration && h.State == observability.Healthy {
			migHealthy = true
			break
		}
	}
	if !migHealthy {
		t.Fatalf("expected Migration component healthy in snapshot: %+v", snap.Health)
	}
	// Clock skew regression clamps to >= 0 and sets ClockSkewOrRegressed.
	clockNs.Store(1000 * int64(time.Millisecond))
	mSkew, err := catch2.Metrics(ctx, scope)
	if err != nil || !mSkew.ClockSkewOrRegressed || mSkew.HeadLagMillis != 0 || mSkew.WatermarkAgeMillis != 0 {
		t.Fatalf("clock regression metrics wrong: err=%v metrics=%+v", err, mSkew)
	}
}

func TestIncrementalCatchupDuplicatesPartialImportsAndNoSkippedChanges(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x63}
	scope := metadata.Scope{Repository: repo, Principal: "mig-dup", Session: "sess-dup", PolicyVersion: 1}
	sourceRef := "refs/heads/main"

	auth := &testImportAuth{}
	bfs := openTestBlobFS(t)
	uploader := &LocalBlobUploader{FS: bfs}
	basePub := newFakePublisher()
	pub := &failingCheckpointPublisher{
		inner:      basePub,
		failOIDHex: "import dup-c4\n",
		failErr:    ErrImportUnavailable,
		failOnce:   true,
	}
	_, mappings := openTestMappingStore(t, MappingStoreHardLimits())
	jDir := mustMkdir0700(t, filepath.Join(t.TempDir(), "ack-dup"))
	ckptDir := filepath.Join(t.TempDir(), "ckpt-dup")

	t1 := makeRawCommitTask(t, scope, "dup-c1", nil, []byte("d-1"))
	t2 := makeRawCommitTask(t, scope, "dup-c2", []SourceObjectRef{t1.Source}, []byte("d-2"))
	t3 := makeRawCommitTask(t, scope, "dup-c3", []SourceObjectRef{t2.Source}, []byte("d-3"))
	t4 := makeRawCommitTask(t, scope, "dup-c4", []SourceObjectRef{t3.Source}, []byte("d-4"))
	t5 := makeRawCommitTask(t, scope, "dup-c5", []SourceObjectRef{t4.Source}, []byte("d-5"))

	// Seed a partially imported state for seq=2: published + mapped in mappings,
	// WITHOUT being written to ImportAckJournal or CheckpointStore yet!
	if err := func() error {
		seedJ, err := OpenImportAckJournal(mustMkdir0700(t, filepath.Join(t.TempDir(), "seed-j")), DefaultImportLimits())
		if err != nil {
			return err
		}
		defer seedJ.Close()
		seedSched, err := NewImportScheduler(auth, uploader, basePub, mappings, seedJ, DefaultImportLimits())
		if err != nil {
			return err
		}
		if err := seedSched.EnqueueCommit(ctx, t1); err != nil {
			return err
		}
		if err := seedSched.EnqueueCommit(ctx, t2); err != nil {
			return err
		}
		return seedSched.Drain(ctx)
	}(); err != nil {
		t.Fatal(err)
	}

	// Open real journal seeded ONLY with seq=1 (simulating crash after seq=2
	// committed+mapped before seq=2 reached ImportAckJournal/CheckpointStore).
	j, err := OpenImportAckJournal(jDir, DefaultImportLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	sched, err := NewImportScheduler(auth, uploader, pub, mappings, j, DefaultImportLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := sched.EnqueueCommit(ctx, t1); err != nil {
		t.Fatal(err)
	}
	if err := sched.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	cStore := openTestCheckpointStore(t, ckptDir, DefaultCheckpointLimits())

	// Feed intentionally replays seq=1 (already in journal + below/at watermark),
	// seq=2 (partially imported in pub+mappings, missing from journal), and 3..5.
	// Also seq=4 fails once during Drain, leaving seq=5 blocked.
	feed := &checkpointTestFeed{
		commits: []IncrementalSourceCommit{
			{Seq: 1, Task: t1},
			{Seq: 1, Task: t1}, // duplicate inside same batch
			{Seq: 2, Task: t2},
			{Seq: 3, Task: t3},
			{Seq: 4, Task: t4},
			{Seq: 5, Task: t5},
		},
		tipSeq: 5,
		headNs: 1000,
	}
	rec, err := observability.NewRecorder(64)
	if err != nil {
		t.Fatal(err)
	}
	catch, err := NewIncrementalCatchup(CatchupConfig{
		Repository:  repo,
		SourceRef:   sourceRef,
		Auth:        auth,
		Feed:        feed,
		Scheduler:   sched,
		Mappings:    mappings,
		Publisher:   pub,
		Checkpoints: cStore,
		Recorder:    rec,
		Limits:      DefaultCheckpointLimits(),
		Clock:       func() int64 { return 2000 },
	})
	if err != nil {
		t.Fatal(err)
	}

	resFail, err := catch.CatchupOnce(ctx, scope)
	if !errors.Is(err, ErrImportUnavailable) {
		t.Fatalf("expected ErrImportUnavailable when commit 4 failed, got %v", err)
	}
	// Contiguous verified prefix MUST stop at seq=3 (never skip seq=4 to seq=5!),
	// and partial-batch checkpoint/import counters MUST reflect durable prefix progress.
	if resFail.Watermark.WatermarkSeq != 3 || resFail.Watermark.Generation != 1 {
		t.Fatalf("contiguous prefix failed after partial batch: got %+v", resFail.Watermark)
	}
	if resFail.Metrics.CheckpointAdvances != 1 || resFail.Metrics.CommitsImported != 2 ||
		resFail.Metrics.CommitsPartialRecovered != 1 || resFail.Metrics.CommitsSkippedDuplicate != 2 ||
		resFail.Metrics.Failures != 1 {
		t.Fatalf("unexpected partial-batch failure metrics: %+v", resFail.Metrics)
	}
	if len(basePub.Order()) != 3 {
		t.Fatalf("expected 3 unique publications (no duplicates for 1 or 2), got %d", len(basePub.Order()))
	}

	// Reopen scheduler cleanly after partial-batch failure and resume from durable watermark=3.
	_ = j.Close()
	jResumed, err := OpenImportAckJournal(jDir, DefaultImportLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = jResumed.Close() })
	schedResumed, err := NewImportScheduler(auth, uploader, pub, mappings, jResumed, DefaultImportLimits())
	if err != nil {
		t.Fatal(err)
	}

	// Replay overlapping duplicate seq=3 alongside 4..5.
	feed.mu.Lock()
	feed.replayWindow = 1
	feed.commits = []IncrementalSourceCommit{
		{Seq: 3, Task: t3},
		{Seq: 4, Task: t4},
		{Seq: 5, Task: t5},
	}
	feed.mu.Unlock()
	catchResumed, err := NewIncrementalCatchup(CatchupConfig{
		Repository:  repo,
		SourceRef:   sourceRef,
		Auth:        auth,
		Feed:        feed,
		Scheduler:   schedResumed,
		Mappings:    mappings,
		Publisher:   pub,
		Checkpoints: cStore,
		Recorder:    rec,
		Limits:      DefaultCheckpointLimits(),
		Clock:       func() int64 { return 3000 },
	})
	if err != nil {
		t.Fatal(err)
	}
	resOK, err := catchResumed.CatchupOnce(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	if !resOK.CaughtUp || resOK.Watermark.WatermarkSeq != 5 || resOK.Watermark.Generation != 2 ||
		resOK.Metrics.CommitsSkippedDuplicate != 1 || resOK.Metrics.CommitsImported != 2 ||
		resOK.Metrics.CheckpointAdvances != 1 {
		t.Fatalf("resumed catchup mismatch: %+v", resOK)
	}
	if len(basePub.Order()) != 5 {
		t.Fatalf("expected exact 5 publications with zero duplicates, got %d", len(basePub.Order()))
	}

	// Diverged already-imported commit replayed at entry.Seq == prev.WatermarkSeq MUST fail closed.
	feed.mu.Lock()
	feed.commits = []IncrementalSourceCommit{{Seq: 5, Task: t4}}
	feed.tipCommit = nil
	feed.mu.Unlock()
	if _, err := catchResumed.CatchupOnce(ctx, scope); !errors.Is(err, ErrImportConflict) {
		t.Fatalf("diverged commit at watermark seq=5 accepted: got %v, want ErrImportConflict", err)
	}

	// Diverged SourceTipCommit at watermark tip MUST fail closed with ErrImportConflict.
	badTip := t4.Source.Clone()
	feed.mu.Lock()
	feed.commits = nil
	feed.tipSeq = 5
	feed.tipCommit = &badTip
	feed.forceNoMore = false
	feed.mu.Unlock()
	if _, err := catchResumed.CatchupOnce(ctx, scope); !errors.Is(err, ErrImportConflict) {
		t.Fatalf("diverged SourceTipCommit accepted: got %v, want ErrImportConflict", err)
	}

	// Conflicting duplicate commit at already-watermarked seq=5 MUST fail closed with ErrImportConflict.
	tampered := makeRawCommitTask(t, scope, "dup-c5-tampered", []SourceObjectRef{t4.Source}, []byte("tampered"))
	tampered.Source = t5.Source.Clone()
	tampered.MutationKey = t5.MutationKey
	feed.mu.Lock()
	feed.commits = []IncrementalSourceCommit{{Seq: 5, Task: tampered}}
	feed.tipCommit = nil
	feed.mu.Unlock()
	if _, err := catchResumed.CatchupOnce(ctx, scope); !errors.Is(err, ErrImportConflict) {
		t.Fatalf("conflicting duplicate commit accepted: got %v, want ErrImportConflict", err)
	}

	// Empty/truncated feed claiming HasMore=false while SourceTipSeq > WatermarkSeq MUST fail closed.
	feed.mu.Lock()
	feed.commits = nil
	feed.tipSeq = 6
	feed.forceNoMore = true
	feed.mu.Unlock()
	if _, err := catchResumed.CatchupOnce(ctx, scope); !errors.Is(err, ErrImportMissingParent) {
		t.Fatalf("truncated tail without HasMore accepted: got %v, want ErrImportMissingParent", err)
	}

	// Sequence gap (seq=7 skipping seq=6) MUST fail closed without advancing watermark.
	t7 := makeRawCommitTask(t, scope, "dup-c7", []SourceObjectRef{t5.Source}, []byte("d-7"))
	feed.mu.Lock()
	feed.commits = []IncrementalSourceCommit{{Seq: 7, Task: t7}}
	feed.tipSeq = 7
	feed.forceNoMore = false
	feed.mu.Unlock()
	if _, err := catchResumed.CatchupOnce(ctx, scope); !errors.Is(err, ErrImportMissingParent) {
		t.Fatalf("sequence gap skipped seq=6: got %v, want ErrImportMissingParent", err)
	}
	if wmCheck, ok, err := cStore.GetWatermark(repo, sourceRef); err != nil || !ok || wmCheck.WatermarkSeq != 5 {
		t.Fatalf("watermark advanced across gap: ok=%t err=%v wm=%+v", ok, err, wmCheck)
	}

	// Tail exhausting MaxPolls before catching up MUST fail with ErrImportLimit.
	t6 := makeRawCommitTask(t, scope, "dup-c6", []SourceObjectRef{t5.Source}, []byte("d-6"))
	t7b := makeRawCommitTask(t, scope, "dup-c7b", []SourceObjectRef{t6.Source}, []byte("d-7b"))
	boundedLimits := DefaultCheckpointLimits()
	boundedLimits.MaxBatchCommits = 1
	boundedLimits.MaxPolls = 1
	feed.mu.Lock()
	feed.replayWindow = 0
	feed.commits = []IncrementalSourceCommit{{Seq: 6, Task: t6}, {Seq: 7, Task: t7b}}
	feed.tipSeq = 7
	feed.maxBatch = 1
	feed.mu.Unlock()
	catchBounded, err := NewIncrementalCatchup(CatchupConfig{
		Repository:  repo,
		SourceRef:   sourceRef,
		Auth:        auth,
		Feed:        feed,
		Scheduler:   schedResumed,
		Mappings:    mappings,
		Publisher:   pub,
		Checkpoints: cStore,
		Limits:      boundedLimits,
	})
	if err != nil {
		t.Fatal(err)
	}
	if tailRes, err := catchBounded.Tail(ctx, scope); !errors.Is(err, ErrImportLimit) || tailRes.Watermark.WatermarkSeq != 6 {
		t.Fatalf("expected ErrImportLimit at seq=6 when MaxPolls=1 exhausted, got err=%v wm=%+v", err, tailRes.Watermark)
	}
}

func TestIncrementalCatchupAuthorizationBoundaryAndConcurrency(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x64}
	scope := metadata.Scope{Repository: repo, Principal: "mig-auth", Session: "sess-a", PolicyVersion: 1}
	sourceRef := "refs/heads/main"

	auth := &testImportAuth{}
	bfs := openTestBlobFS(t)
	uploader := &LocalBlobUploader{FS: bfs}
	pub := newFakePublisher()
	j := openTestAckJournal(t, mustMkdir0700(t, filepath.Join(t.TempDir(), "ack")), DefaultImportLimits())
	sched, err := NewImportScheduler(auth, uploader, pub, nil, j, DefaultImportLimits())
	if err != nil {
		t.Fatal(err)
	}
	cStore := openTestCheckpointStore(t, filepath.Join(t.TempDir(), "ckpt"), DefaultCheckpointLimits())
	feed := &checkpointTestFeed{tipSeq: 0, headNs: 0}

	catch, err := NewIncrementalCatchup(CatchupConfig{
		Repository:  repo,
		SourceRef:   sourceRef,
		Auth:        auth,
		Feed:        feed,
		Scheduler:   sched,
		Checkpoints: cStore,
		Limits:      DefaultCheckpointLimits(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Wrong repo / empty principal / denied op fail closed.
	wrongRepo := scope
	wrongRepo.Repository[0] ^= 0xff
	if _, err := catch.CatchupOnce(ctx, wrongRepo); !errors.Is(err, ErrImportUnauthorized) {
		t.Fatalf("wrong repo admitted: %v", err)
	}
	if _, err := catch.CatchupOnce(ctx, metadata.Scope{Repository: repo}); !errors.Is(err, ErrImportUnauthorized) {
		t.Fatalf("empty principal admitted: %v", err)
	}
	auth.mu.Lock()
	auth.denied = map[ImportOperation]error{ImportOpCatchup: metadata.ErrPermissionDenied}
	auth.mu.Unlock()
	if _, err := catch.CatchupOnce(ctx, scope); !errors.Is(err, ErrImportUnauthorized) {
		t.Fatalf("denied catchup admitted: %v", err)
	}
	auth.mu.Lock()
	auth.denied = map[ImportOperation]error{ImportOpCheckpointRead: metadata.ErrPermissionDenied}
	auth.mu.Unlock()
	if _, err := catch.Metrics(ctx, scope); !errors.Is(err, ErrImportUnauthorized) {
		t.Fatalf("denied metrics read admitted: %v", err)
	}
	auth.mu.Lock()
	auth.denied = nil
	auth.mu.Unlock()

	// Concurrent AdvanceWatermark + GetWatermark on CheckpointStore stay race-free.
	cStoreConc := openTestCheckpointStore(t, filepath.Join(t.TempDir(), "ckpt-conc"), DefaultCheckpointLimits())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := uint64(1); i <= 10; i++ {
			_, _ = cStoreConc.AdvanceWatermark(IngestionWatermark{
				Repository:      repo,
				SourceRef:       sourceRef,
				Generation:      i,
				WatermarkSeq:    i,
				SourceTipSeq:    10,
				WatermarkCommit: makeGitCommitOID("conc"),
				NativeID:        makeTestChangesetID(t, repo, "conc-cs"),
				PublicationID:   "pub",
				EventID:         "evt",
			})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_, _, _ = cStoreConc.GetWatermark(repo, sourceRef)
		}
	}()
	wg.Wait()
}
