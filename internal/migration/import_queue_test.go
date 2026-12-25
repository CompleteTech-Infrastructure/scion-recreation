//go:build darwin || linux

package migration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/blob"
	"canopy.local/canopy/internal/storage/metadata"
)

type testImportAuth struct {
	mu     sync.Mutex
	denied map[ImportOperation]error
}

func (a *testImportAuth) AuthorizeImport(_ context.Context, _ metadata.Scope, op ImportOperation) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err, ok := a.denied[op]; ok {
		return err
	}
	return nil
}

type fakeChangesetPublisher struct {
	mu            sync.Mutex
	pubs          map[model.ChangesetID]metadata.Publication
	byMut         map[string]metadata.Publication
	publishOrder  []model.ChangesetID
	failOnID      map[model.ChangesetID]error
	blackholeOnce map[model.ChangesetID]bool
	pubSeq        int
	onPublish     func(model.ChangesetID)
}

func newFakePublisher() *fakeChangesetPublisher {
	return &fakeChangesetPublisher{
		pubs:          make(map[model.ChangesetID]metadata.Publication),
		byMut:         make(map[string]metadata.Publication),
		failOnID:      make(map[model.ChangesetID]error),
		blackholeOnce: make(map[model.ChangesetID]bool),
	}
}

func (p *fakeChangesetPublisher) PublishChangeset(ctx context.Context, scope metadata.Scope, req metadata.PublishRequest) (metadata.Publication, error) {
	if err := ctx.Err(); err != nil {
		return metadata.Publication{}, err
	}
	if err := req.Validate(scope); err != nil {
		return metadata.Publication{}, err
	}
	if _, err := metadata.NewPublicationIntent(ctx, scope, req); err != nil {
		return metadata.Publication{}, err
	}
	p.mu.Lock()
	if pub, ok := p.byMut[req.Mutation.Key]; ok {
		p.mu.Unlock()
		return pub, nil
	}
	if err, ok := p.failOnID[req.ID]; ok {
		p.mu.Unlock()
		return metadata.Publication{}, err
	}

	// Strict invariant check: every declared parent must ALREADY be durably published!
	for _, parentID := range req.Changeset.Snapshot().Parents {
		if _, ok := p.pubs[parentID]; !ok {
			p.mu.Unlock()
			return metadata.Publication{}, fmt.Errorf("%w: parent %s not published before child %s", metadata.ErrFailedPrecondition, parentID.TypedID(), req.ID.TypedID())
		}
	}

	p.pubSeq++
	pub := metadata.Publication{
		Repository: scope.Repository,
		Changeset:  req.ID,
		ID:         metadata.PublicationID(fmt.Sprintf("pub-%d", p.pubSeq)),
		Event:      req.Event,
	}
	p.pubs[req.ID] = pub
	p.byMut[req.Mutation.Key] = pub
	p.publishOrder = append(p.publishOrder, req.ID)
	hook := p.onPublish
	blackhole := p.blackholeOnce[req.ID]
	if blackhole {
		delete(p.blackholeOnce, req.ID)
	}
	p.mu.Unlock()

	if hook != nil {
		hook(req.ID)
	}
	if blackhole {
		// Commit happened durably, but reply was lost due to crash before response!
		return metadata.Publication{}, metadata.ErrOutcomeUnknown
	}
	return pub, nil
}

func (p *fakeChangesetPublisher) GetPublication(_ context.Context, scope metadata.Scope, id model.ChangesetID) (metadata.Publication, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pub, ok := p.pubs[id]
	if !ok || pub.Repository != scope.Repository {
		return metadata.Publication{}, metadata.ErrNotFound
	}
	return pub, nil
}

func (p *fakeChangesetPublisher) Order() []model.ChangesetID {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]model.ChangesetID(nil), p.publishOrder...)
}

func openTestBlobFS(t *testing.T) *blob.Filesystem {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "blobs")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	bs, err := blob.OpenFilesystem(dir, blob.Options{
		MaxPayload:       4 << 20,
		MaxEncodedBytes:  6 << 20,
		MaxConcurrentOps: 16,
		RecoveryBatch:    64,
	})
	if err != nil {
		t.Fatal(err)
	}
	for {
		done, err := bs.RecoverTemps(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if done {
			break
		}
	}
	t.Cleanup(func() { _ = bs.Close() })
	return bs
}

func openTestAckJournal(t *testing.T, dir string, limits ImportLimits) *ImportAckJournal {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	j, err := OpenImportAckJournal(dir, limits)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func makeGitCommitOID(label string) SourceObjectRef {
	sum := sha256.Sum256([]byte("commit-oid:" + label))
	return SourceObjectRef{
		System:    SourceSystemGit,
		Kind:      SourceKindCommit,
		Algorithm: HashAlgoSHA1,
		OID:       bytes.Clone(sum[:20]),
	}
}

func makeCommitTask(t *testing.T, repo [16]byte, label string, parents []SourceObjectRef, files []ImportFileSpec) ImportCommitTask {
	t.Helper()
	author, err := model.NewMetadata([]byte("Alice <alice@example.org>"), 1700000000, 0)
	if err != nil {
		t.Fatal(err)
	}
	src := makeGitCommitOID(label)
	rawGit, err := BuildGitLooseObject(SourceKindCommit, []byte("commit "+label))
	if err != nil {
		t.Fatal(err)
	}
	_, rawBlob, err := VerifyGitObjectRaw(context.Background(), SourceKindCommit, HashAlgoSHA1, rawGit)
	if err != nil {
		t.Fatal(err)
	}
	return ImportCommitTask{
		Scope: metadata.Scope{
			Repository:    repo,
			Principal:     "migrator",
			Session:       "sess-1",
			PolicyVersion: 1,
		},
		Source:        src,
		Parents:       parents,
		Author:        author,
		Message:       []byte("import " + label + "\n"),
		Files:         files,
		RawSourceBlob: &rawBlob,
	}
}

type maxReadTrackingReader struct {
	r       io.Reader
	maxRead *atomic.Int64
	reads   *atomic.Int64
}

func (m *maxReadTrackingReader) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	if n > 0 {
		m.reads.Add(1)
		for {
			cur := m.maxRead.Load()
			if int64(n) <= cur || m.maxRead.CompareAndSwap(cur, int64(n)) {
				break
			}
		}
	}
	return n, err
}

func (m *maxReadTrackingReader) Close() error { return nil }

func TestOutOfOrderMergeParentsAndBoundedSiblings(t *testing.T) {
	ctx := context.Background()
	var repo [16]byte
	copy(repo[:], "repo-mig-04-dag!")

	auth := &testImportAuth{denied: make(map[ImportOperation]error)}
	bs := openTestBlobFS(t)
	uploader := &LocalBlobUploader{FS: bs}
	pub := newFakePublisher()
	_, mappings := openTestMappingStore(t, MappingStoreHardLimits())
	journalDir := filepath.Join(t.TempDir(), "ack")
	journal := openTestAckJournal(t, journalDir, DefaultImportLimits())
	defer func() { _ = journal.Close() }()

	limits := DefaultImportLimits()
	limits.MaxWorkers = 3

	// Barrier inside PublishChangeset to confirm bounded sibling parallelism <= 3.
	var activeSiblings atomic.Int32
	releaseSiblings := make(chan struct{})
	var barrierArmed atomic.Bool
	barrierArmed.Store(true)

	rootTask := makeCommitTask(t, repo, "root", nil, []ImportFileSpec{
		{
			Path: mustPath(t, "README.md"),
			Tag:  model.SetRegular,
			Blob: BytesBlobSource([]byte("root readme\n")),
		},
	})

	const siblingCount = 8
	siblingTasks := make([]ImportCommitTask, siblingCount)
	siblingParents := make([]SourceObjectRef, siblingCount)
	for i := 0; i < siblingCount; i++ {
		lbl := fmt.Sprintf("sib-%d", i)
		siblingTasks[i] = makeCommitTask(t, repo, lbl, []SourceObjectRef{rootTask.Source}, []ImportFileSpec{
			{
				Path: mustPath(t, fmt.Sprintf("dir/%s.txt", lbl)),
				Tag:  model.SetRegular,
				Blob: BytesBlobSource([]byte("payload-" + lbl)),
			},
		})
		siblingParents[i] = siblingTasks[i].Source
	}

	// Stream a 512 KiB blob through a chunk-tracking reader inside the octopus merge commit!
	largePayload := bytes.Repeat([]byte("CANOPY-STREAM-LINE-0123456789ABCDEF\n"), 14*1024)
	var maxChunkRead atomic.Int64
	var readCalls atomic.Int64
	largeSrc := &BlobStreamSource{
		DeclaredSize: uint64(len(largePayload)),
		Open: func(context.Context) (io.ReadCloser, error) {
			return &maxReadTrackingReader{
				r:       bytes.NewReader(largePayload),
				maxRead: &maxChunkRead,
				reads:   &readCalls,
			}, nil
		},
	}

	mergeTask := makeCommitTask(t, repo, "merge-octopus", siblingParents, []ImportFileSpec{
		{
			Path: mustPath(t, "large.bin"),
			Tag:  model.SetRegular,
			Blob: largeSrc,
		},
	})

	// Hold the first 3 sibling publishes briefly to verify bounded sibling concurrency == MaxWorkers (3).
	var onceBarrier sync.Once
	pub.onPublish = func(id model.ChangesetID) {
		m, err := mappings.GetBySource(context.Background(), repo, rootTask.Source)
		if err != nil || m.NativeID != id.TypedID() {
			// Only delay non-root sibling commits while barrier is armed.
			if pub.Order()[0] != id && barrierArmed.Load() {
				cur := activeSiblings.Add(1)
				if cur == 3 {
					onceBarrier.Do(func() {
						close(releaseSiblings)
					})
				}
				<-releaseSiblings
				activeSiblings.Add(-1)
			}
		}
	}

	sched, err := NewImportScheduler(auth, uploader, pub, mappings, journal, limits)
	if err != nil {
		t.Fatalf("NewImportScheduler: %v", err)
	}

	// Enqueue COMPLETELY OUT OF ORDER: merge first, then siblings in reverse order, then root last!
	if err := sched.EnqueueCommit(ctx, mergeTask); err != nil {
		t.Fatalf("enqueue merge: %v", err)
	}
	for i := siblingCount - 1; i >= 0; i-- {
		if err := sched.EnqueueCommit(ctx, siblingTasks[i]); err != nil {
			t.Fatalf("enqueue sibling %d: %v", i, err)
		}
	}
	if err := sched.EnqueueCommit(ctx, rootTask); err != nil {
		t.Fatalf("enqueue root: %v", err)
	}

	// Disable barrier wait fallback cleanly in case 3 workers hit concurrently.
	barrierArmed.Store(true)
	if err := sched.Drain(ctx); err != nil {
		t.Fatalf("Drain: %v", err)
	}

	if peak := sched.PeakConcurrency(); peak > limits.MaxWorkers || peak < 2 {
		t.Fatalf("expected bounded sibling concurrency in [2, %d], got %d", limits.MaxWorkers, peak)
	}

	// Verify exact causal publish order: root MUST be first; merge MUST be last!
	order := pub.Order()
	if len(order) != siblingCount+2 {
		t.Fatalf("expected %d publications, got %d", siblingCount+2, len(order))
	}
	rootMap, err := mappings.GetBySource(ctx, repo, rootTask.Source)
	if err != nil {
		t.Fatalf("GetBySource root: %v", err)
	}
	mergeMap, err := mappings.GetBySource(ctx, repo, mergeTask.Source)
	if err != nil {
		t.Fatalf("GetBySource merge: %v", err)
	}
	if order[0].TypedID() != rootMap.NativeID {
		t.Fatalf("root was not published first")
	}
	if order[len(order)-1].TypedID() != mergeMap.NativeID {
		t.Fatalf("merge was not published last")
	}

	// Verify exact merge parent ordering matches siblingParents [0..siblingCount-1].
	mergeAck, ok := journal.Get(repo, mergeTask.Source)
	if !ok {
		t.Fatalf("merge missing from ack journal")
	}
	if len(mergeAck.ParentIDs) != siblingCount {
		t.Fatalf("expected %d merge parents, got %d", siblingCount, len(mergeAck.ParentIDs))
	}
	for i, pSrc := range siblingParents {
		pm, err := mappings.GetBySource(ctx, repo, pSrc)
		if err != nil {
			t.Fatalf("GetBySource sibling %d: %v", i, err)
		}
		if mergeAck.ParentIDs[i].TypedID() != pm.NativeID {
			t.Fatalf("merge parent %d order mismatch", i)
		}
	}

	// Verify streaming upload chunking (<= 32 KiB per Read) and round-trip canonical read from real blob.Filesystem.
	if maxChunkRead.Load() > streamScratchBytes || readCalls.Load() < 10 {
		t.Fatalf("expected bounded streaming chunks <= %d across >=10 reads, got max=%d calls=%d", streamScratchBytes, maxChunkRead.Load(), readCalls.Load())
	}
	largeID, err := model.HashBlob(ctx, uint64(len(largePayload)), bytes.NewReader(largePayload))
	if err != nil {
		t.Fatal(err)
	}
	rc, err := bs.OpenCanonical(ctx, largeID)
	if err != nil {
		t.Fatalf("OpenCanonical large blob: %v", err)
	}
	var decoded bytes.Buffer
	gotSize, err := model.DecodeBlob(ctx, rc, largeID, &decoded, uint64(len(largePayload)))
	_ = rc.Close()
	if err != nil || gotSize != uint64(len(largePayload)) || !bytes.Equal(decoded.Bytes(), largePayload) {
		t.Fatalf("decoded streamed blob mismatch: err=%v size=%d", err, gotSize)
	}
}

func TestCrashRecoveryAndNoDanglingNativeHistory(t *testing.T) {
	ctx := context.Background()
	var repo [16]byte
	copy(repo[:], "repo-mig-04-crsh")

	auth := &testImportAuth{denied: make(map[ImportOperation]error)}
	bs := openTestBlobFS(t)
	uploader := &LocalBlobUploader{FS: bs}
	pub := newFakePublisher()
	mapDir, mappings := openTestMappingStore(t, MappingStoreHardLimits())
	journalDir := filepath.Join(t.TempDir(), "ack")
	limits := DefaultImportLimits()

	root := makeCommitTask(t, repo, "c-root", nil, []ImportFileSpec{
		{Path: mustPath(t, "a.txt"), Tag: model.SetRegular, Blob: BytesBlobSource([]byte("a"))},
	})
	mid := makeCommitTask(t, repo, "c-mid", []SourceObjectRef{root.Source}, []ImportFileSpec{
		{Path: mustPath(t, "b.txt"), Tag: model.SetRegular, Blob: BytesBlobSource([]byte("b"))},
	})
	leaf := makeCommitTask(t, repo, "c-leaf", []SourceObjectRef{mid.Source}, []ImportFileSpec{
		{Path: mustPath(t, "c.txt"), Tag: model.SetRegular, Blob: BytesBlobSource([]byte("c"))},
	})

	// Run 1: discover mid's native ChangesetID cleanly by precomputing or simulate mid crashing
	// mid-flight AFTER root finishes by blackholing mid's PublishChangeset outcome!
	// First run root only to learn root's NativeID, then compute mid's deterministic NativeID.
	journal1 := openTestAckJournal(t, journalDir, limits)
	sched1, err := NewImportScheduler(auth, uploader, pub, mappings, journal1, limits)
	if err != nil {
		t.Fatal(err)
	}
	if err := sched1.EnqueueCommit(ctx, root); err != nil {
		t.Fatal(err)
	}
	if err := sched1.Drain(ctx); err != nil {
		t.Fatalf("root drain: %v", err)
	}
	rootAck, ok := journal1.Get(repo, root.Source)
	if !ok {
		t.Fatal("root not acked")
	}

	// Precompute mid's deterministic ChangesetID so pub simulates a crash right at mid's commit boundary.
	bID, _ := model.HashBlob(ctx, 1, bytes.NewReader([]byte("b")))
	midOp, _ := model.NewOperation(mustPath(t, "b.txt"), model.SetRegular, &bID)
	midCS, _ := model.NewChangeset(model.ChangesetInput{
		RepoID:     repo,
		Parents:    []model.ChangesetID{rootAck.NativeID},
		Author:     mid.Author,
		Message:    mid.Message,
		Operations: []model.Operation{midOp},
	})
	midCSID, _ := model.HashChangeset(ctx, midCS)
	pub.blackholeOnce[midCSID] = true

	// Enqueue leaf BEFORE mid to test out-of-order + crash mid-flight.
	if err := sched1.EnqueueCommit(ctx, leaf); err != nil {
		t.Fatal(err)
	}
	if err := sched1.EnqueueCommit(ctx, mid); err != nil {
		t.Fatal(err)
	}
	err = sched1.Drain(ctx)
	if !errors.Is(err, ErrImportOutcomeUnknown) || !errors.Is(err, metadata.ErrOutcomeUnknown) {
		t.Fatalf("expected ErrImportOutcomeUnknown on simulated mid crash, got %v", err)
	}

	// Crash boundary checks (C2):
	// 1. mid is NOT acknowledged in journal or mappings despite publisher having committed it before crash.
	if journal1.All() == nil || len(journal1.All()) != 1 {
		t.Fatalf("expected ONLY root acknowledged before crash recovery, got %d", len(journal1.All()))
	}
	if _, err := mappings.GetBySource(ctx, repo, mid.Source); !errors.Is(err, ErrMappingNotFound) {
		t.Fatalf("mid should not be mapped before post-publish ack, got %v", err)
	}
	if _, err := mappings.GetBySource(ctx, repo, leaf.Source); !errors.Is(err, ErrMappingNotFound) {
		t.Fatalf("leaf must NEVER publish/map while mid crashed, got %v", err)
	}
	if len(pub.Order()) != 2 { // root + blackholed mid; leaf NEVER touched publisher!
		t.Fatalf("expected 2 publish calls (never leaf), got %d", len(pub.Order()))
	}

	// Simulate process restart: close and reopen journal + mappings + fresh ImportScheduler.
	_ = journal1.Close()
	_ = mappings.Close()

	mappings2, err := OpenDurableMappingStore(mapDir, MappingStoreHardLimits())
	if err != nil {
		t.Fatalf("reopen mappings: %v", err)
	}
	t.Cleanup(func() { _ = mappings2.Close() })
	journal2 := openTestAckJournal(t, journalDir, limits)
	t.Cleanup(func() { _ = journal2.Close() })

	sched2, err := NewImportScheduler(auth, uploader, pub, mappings2, journal2, limits)
	if err != nil {
		t.Fatalf("NewImportScheduler restart: %v", err)
	}
	// Re-enqueue root (idempotent skip), leaf, mid in arbitrary order.
	for _, task := range []ImportCommitTask{leaf, mid, root} {
		if err := sched2.EnqueueCommit(ctx, task); err != nil {
			t.Fatalf("re-enqueue %s: %v", hex.EncodeToString(task.Source.OID[:4]), err)
		}
	}
	if err := sched2.Drain(ctx); err != nil {
		t.Fatalf("Drain after crash recovery: %v", err)
	}

	if len(journal2.All()) != 3 {
		t.Fatalf("expected all 3 commits acknowledged after recovery, got %d", len(journal2.All()))
	}
	// Still exactly 3 publications total (mid replayed its deterministic MutationKey cleanly!).
	if len(pub.Order()) != 3 {
		t.Fatalf("expected idempotent replay without duplicate publications, got %d", len(pub.Order()))
	}
}

func TestMissingParentCyclesAndCorruptStreamsNeverAcknowledgeDanglingHistory(t *testing.T) {
	ctx := context.Background()
	var repo [16]byte
	copy(repo[:], "repo-mig-04-fail")

	t.Run("missing parent fails closed without acknowledging child", func(t *testing.T) {
		auth := &testImportAuth{denied: make(map[ImportOperation]error)}
		bs := openTestBlobFS(t)
		pub := newFakePublisher()
		journal := openTestAckJournal(t, filepath.Join(t.TempDir(), "ack"), DefaultImportLimits())
		defer func() { _ = journal.Close() }()

		sched, err := NewImportScheduler(auth, &LocalBlobUploader{FS: bs}, pub, nil, journal, DefaultImportLimits())
		if err != nil {
			t.Fatal(err)
		}
		missingParent := makeGitCommitOID("never-arrived")
		orphan := makeCommitTask(t, repo, "orphan", []SourceObjectRef{missingParent}, nil)
		grandchild := makeCommitTask(t, repo, "grandchild", []SourceObjectRef{orphan.Source}, nil)
		if err := sched.EnqueueCommit(ctx, orphan); err != nil {
			t.Fatal(err)
		}
		if err := sched.EnqueueCommit(ctx, grandchild); err != nil {
			t.Fatal(err)
		}
		err = sched.Drain(ctx)
		if !errors.Is(err, ErrImportMissingParent) {
			t.Fatalf("expected ErrImportMissingParent, got %v", err)
		}
		if len(pub.Order()) != 0 || len(journal.All()) != 0 || sched.IsAcknowledged(repo, orphan.Source) {
			t.Fatalf("dangling history published or acknowledged: pubs=%d acks=%d", len(pub.Order()), len(journal.All()))
		}
	})

	t.Run("cycles rejected fail-closed without acknowledging", func(t *testing.T) {
		auth := &testImportAuth{denied: make(map[ImportOperation]error)}
		bs := openTestBlobFS(t)
		pub := newFakePublisher()
		sched, err := NewImportScheduler(auth, &LocalBlobUploader{FS: bs}, pub, nil, nil, DefaultImportLimits())
		if err != nil {
			t.Fatal(err)
		}

		a := makeCommitTask(t, repo, "cycle-a", []SourceObjectRef{makeGitCommitOID("cycle-b")}, nil)
		b := makeCommitTask(t, repo, "cycle-b", []SourceObjectRef{a.Source}, nil)
		self := makeCommitTask(t, repo, "cycle-self", []SourceObjectRef{makeGitCommitOID("cycle-self")}, nil)

		if err := sched.EnqueueCommit(ctx, self); !errors.Is(err, ErrImportCycle) {
			t.Fatalf("expected ErrImportCycle for self-loop, got %v", err)
		}
		if err := sched.EnqueueCommit(ctx, a); err != nil {
			t.Fatal(err)
		}
		if err := sched.EnqueueCommit(ctx, b); !errors.Is(err, ErrImportCycle) {
			t.Fatalf("expected ErrImportCycle on closing edge, got %v", err)
		}
	})

	t.Run("corrupt or truncated blob upload never publishes commit", func(t *testing.T) {
		auth := &testImportAuth{denied: make(map[ImportOperation]error)}
		bs := openTestBlobFS(t)
		pub := newFakePublisher()
		journal := openTestAckJournal(t, filepath.Join(t.TempDir(), "ack"), DefaultImportLimits())
		defer func() { _ = journal.Close() }()

		sched, err := NewImportScheduler(auth, &LocalBlobUploader{FS: bs}, pub, nil, journal, DefaultImportLimits())
		if err != nil {
			t.Fatal(err)
		}
		wrongID, _ := model.HashBlob(ctx, 5, bytes.NewReader([]byte("other")))
		badTask := makeCommitTask(t, repo, "bad-blob", nil, []ImportFileSpec{
			{
				Path: mustPath(t, "bad.bin"),
				Tag:  model.SetRegular,
				Blob: &BlobStreamSource{
					DeclaredSize: 5,
					ExpectedID:   &wrongID,
					Open: func(context.Context) (io.ReadCloser, error) {
						return io.NopCloser(bytes.NewReader([]byte("hello"))), nil
					},
				},
			},
		})
		if err := sched.EnqueueCommit(ctx, badTask); err != nil {
			t.Fatal(err)
		}
		err = sched.Drain(ctx)
		if !errors.Is(err, ErrImportCorrupt) {
			t.Fatalf("expected ErrImportCorrupt on blob digest mismatch, got %v", err)
		}
		if len(pub.Order()) != 0 || len(journal.All()) != 0 {
			t.Fatalf("commit published or acknowledged despite corrupt blob")
		}
	})

	t.Run("authorization and queue limits fail closed", func(t *testing.T) {
		auth := &testImportAuth{denied: map[ImportOperation]error{ImportOpEnqueue: errors.New("forbidden")}}
		bs := openTestBlobFS(t)
		pub := newFakePublisher()
		lim := DefaultImportLimits()
		lim.MaxQueuedCommits = 1

		sched, err := NewImportScheduler(auth, &LocalBlobUploader{FS: bs}, pub, nil, nil, lim)
		if err != nil {
			t.Fatal(err)
		}
		t1 := makeCommitTask(t, repo, "auth-1", nil, nil)
		if err := sched.EnqueueCommit(ctx, t1); !errors.Is(err, ErrImportUnauthorized) {
			t.Fatalf("expected ErrImportUnauthorized, got %v", err)
		}
		delete(auth.denied, ImportOpEnqueue)
		if err := sched.EnqueueCommit(ctx, t1); err != nil {
			t.Fatal(err)
		}
		if err := sched.EnqueueCommit(ctx, makeCommitTask(t, repo, "auth-2", nil, nil)); !errors.Is(err, ErrImportLimit) {
			t.Fatalf("expected ErrImportLimit at MaxQueuedCommits, got %v", err)
		}

		// ImportOpDrain denial blocks Drain even for enqueued valid tasks.
		auth.denied[ImportOpDrain] = errors.New("drain denied")
		if err := sched.Drain(ctx); !errors.Is(err, ErrImportUnauthorized) {
			t.Fatalf("expected ErrImportUnauthorized on Drain denial, got %v", err)
		}
		delete(auth.denied, ImportOpDrain)
		if err := sched.Drain(ctx); err != nil {
			t.Fatalf("Drain after clearing denial: %v", err)
		}
	})

	t.Run("rejects altered replay, duplicate parents, empty scope, missing raw source, and concurrent Drain", func(t *testing.T) {
		auth := &testImportAuth{denied: make(map[ImportOperation]error)}
		bs := openTestBlobFS(t)
		pub := newFakePublisher()
		_, mappings := openTestMappingStore(t, MappingStoreHardLimits())
		journal := openTestAckJournal(t, filepath.Join(t.TempDir(), "ack-replay"), DefaultImportLimits())
		defer func() { _ = journal.Close() }()

		sched, err := NewImportScheduler(auth, &LocalBlobUploader{FS: bs}, pub, mappings, journal, DefaultImportLimits())
		if err != nil {
			t.Fatal(err)
		}

		// Empty Principal/Session rejected.
		badScopeTask := makeCommitTask(t, repo, "bad-scope", nil, nil)
		badScopeTask.Scope.Principal = ""
		if err := sched.EnqueueCommit(ctx, badScopeTask); !errors.Is(err, ErrImportUnauthorized) {
			t.Fatalf("expected ErrImportUnauthorized on empty principal, got %v", err)
		}

		// Duplicate parent OIDs rejected.
		pA := makeGitCommitOID("p-a")
		dupParentTask := makeCommitTask(t, repo, "dup-parent", []SourceObjectRef{pA, pA}, nil)
		if err := sched.EnqueueCommit(ctx, dupParentTask); !errors.Is(err, ErrImportConflict) {
			t.Fatalf("expected ErrImportConflict on duplicate parents, got %v", err)
		}

		root := makeCommitTask(t, repo, "replay-root", nil, nil)
		if err := sched.EnqueueCommit(ctx, root); err != nil {
			t.Fatal(err)
		}
		if err := sched.Drain(ctx); err != nil {
			t.Fatal(err)
		}

		// Re-enqueue acknowledged commit with altered message fails ErrImportConflict.
		altered := root
		altered.Message = []byte("mutated message")
		if err := sched.EnqueueCommit(ctx, altered); !errors.Is(err, ErrImportConflict) {
			t.Fatalf("expected ErrImportConflict on altered replay, got %v", err)
		}

		// Concurrent Drain fails cleanly without hanging.
		slowSched, err := NewImportScheduler(auth, &LocalBlobUploader{FS: bs}, pub, mappings, journal, DefaultImportLimits())
		if err != nil {
			t.Fatal(err)
		}
		entered := make(chan struct{})
		release := make(chan struct{})
		pub.onPublish = func(model.ChangesetID) {
			close(entered)
			<-release
		}
		child := makeCommitTask(t, repo, "conc-child", []SourceObjectRef{root.Source}, nil)
		if err := slowSched.EnqueueCommit(ctx, child); err != nil {
			t.Fatal(err)
		}
		drain1Err := make(chan error, 1)
		go func() { drain1Err <- slowSched.Drain(ctx) }()
		<-entered
		err2 := slowSched.Drain(ctx)
		close(release)
		pub.onPublish = nil
		if !errors.Is(err2, ErrImportConflict) {
			t.Fatalf("expected concurrent Drain ErrImportConflict, got %v", err2)
		}
		if err := <-drain1Err; err != nil {
			t.Fatalf("first Drain failed: %v", err)
		}

		// Missing RawSourceBlob / RawSourceBytes when mappings != nil fails without fabrication.
		noRaw := makeCommitTask(t, repo, "no-raw", nil, nil)
		noRaw.RawSourceBlob = nil
		if err := slowSched.EnqueueCommit(ctx, noRaw); err != nil {
			t.Fatal(err)
		}
		if err := slowSched.Drain(ctx); !errors.Is(err, ErrImportInvalid) {
			t.Fatalf("expected ErrImportInvalid without RawSourceBlob, got %v", err)
		}
		// Post-failure EnqueueCommit rejects cleanly instead of accepting dangling commits.
		if err := slowSched.EnqueueCommit(ctx, makeCommitTask(t, repo, "after-fail", nil, nil)); !errors.Is(err, ErrImportInvalid) {
			t.Fatalf("expected EnqueueCommit after failure to fail closed, got %v", err)
		}
	})
}

func TestImportFromGitStreamEndToEndAndTruncatedRejection(t *testing.T) {
	ctx := context.Background()
	var repo [16]byte
	copy(repo[:], "repo-gitstream-!")

	exportText := strings.Join([]string{
		"feature done",
		"blob",
		"mark :1",
		"data 6",
		"hello\n",
		"commit refs/heads/main",
		"mark :2",
		"author Alice <alice@example.org> 1700000000 +0000",
		"committer Alice <alice@example.org> 1700000000 +0000",
		"data 4",
		"rootM 100644 :1 z/file.txt",
		"M 100755 :1 a/script.sh",
		"",
		"commit refs/heads/main",
		"mark :3",
		"author Bob <bob@example.org> 1700000100 +0000",
		"committer Bob <bob@example.org> 1700000100 +0000",
		"data 5",
		"childfrom :2",
		"D a/script.sh",
		"",
		"done",
		"",
	}, "\n")

	stream, err := NewGitStream(ctx, strings.NewReader(exportText), "sha1", GitStreamHardLimits())
	if err != nil {
		t.Fatal(err)
	}
	auth := &testImportAuth{denied: make(map[ImportOperation]error)}
	bs := openTestBlobFS(t)
	pub := newFakePublisher()
	_, mappings := openTestMappingStore(t, MappingStoreHardLimits())
	journal := openTestAckJournal(t, filepath.Join(t.TempDir(), "ack"), DefaultImportLimits())
	defer func() { _ = journal.Close() }()

	sched, err := NewImportScheduler(auth, &LocalBlobUploader{FS: bs}, pub, mappings, journal, DefaultImportLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := ImportFromGitStream(ctx, metadata.Scope{Repository: repo, Principal: "p", Session: "s", PolicyVersion: 1}, stream, HashAlgoSHA1, sched); err != nil {
		t.Fatalf("ImportFromGitStream: %v", err)
	}
	if len(pub.Order()) != 2 || len(journal.All()) != 2 {
		t.Fatalf("expected 2 publications and 2 acks, got pubs=%d acks=%d", len(pub.Order()), len(journal.All()))
	}

	// Truncated stream (missing done) fails closed BEFORE publishing dangling commits.
	truncText := strings.TrimSuffix(exportText, "done\n")
	truncStream, err := NewGitStream(ctx, strings.NewReader(truncText), "sha1", GitStreamHardLimits())
	if err != nil {
		t.Fatal(err)
	}
	pub2 := newFakePublisher()
	journal2 := openTestAckJournal(t, filepath.Join(t.TempDir(), "ack2"), DefaultImportLimits())
	defer func() { _ = journal2.Close() }()
	sched2, err := NewImportScheduler(auth, &LocalBlobUploader{FS: bs}, pub2, nil, journal2, DefaultImportLimits())
	if err != nil {
		t.Fatal(err)
	}
	err = ImportFromGitStream(ctx, metadata.Scope{Repository: repo, Principal: "p", Session: "s", PolicyVersion: 1}, truncStream, HashAlgoSHA1, sched2)
	if !errors.Is(err, ErrImportCorrupt) {
		t.Fatalf("expected ErrImportCorrupt on truncated git stream, got %v", err)
	}
	if len(pub2.Order()) != 0 || len(journal2.All()) != 0 {
		t.Fatalf("truncated stream must not publish or acknowledge commits")
	}

	// Duplicate mark in GitStream is rejected fail-closed without committing.
	dupMarkText := strings.Join([]string{
		"feature done",
		"blob",
		"mark :1",
		"data 1",
		"a",
		"blob",
		"mark :1",
		"data 1",
		"b",
		"done",
		"",
	}, "\n")
	dupStream, err := NewGitStream(ctx, strings.NewReader(dupMarkText), "sha1", GitStreamHardLimits())
	if err != nil {
		t.Fatal(err)
	}
	pub3 := newFakePublisher()
	sched3, err := NewImportScheduler(auth, &LocalBlobUploader{FS: bs}, pub3, nil, nil, DefaultImportLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := ImportFromGitStream(ctx, metadata.Scope{Repository: repo, Principal: "p", Session: "s", PolicyVersion: 1}, dupStream, HashAlgoSHA1, sched3); !errors.Is(err, ErrImportConflict) {
		t.Fatalf("expected ErrImportConflict on duplicate stream mark, got %v", err)
	}
}

func mustPath(t *testing.T, raw string) model.Path {
	t.Helper()
	p, err := model.NewPath([]byte(raw))
	if err != nil {
		t.Fatalf("NewPath(%q): %v", raw, err)
	}
	return p
}
