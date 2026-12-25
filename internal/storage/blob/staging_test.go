//go:build darwin || linux

package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"canopy.local/canopy/internal/model"
)

type stageTestAuth struct {
	mu   sync.Mutex
	deny map[StageAction]bool
}

func (a *stageTestAuth) Authorize(ctx context.Context, _ StageScope, act StageAction, _ model.BlobID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deny[act] {
		return ErrUnavailable
	}
	return nil
}

type stageTestReach struct {
	mu        sync.Mutex
	reachable map[model.BlobID]bool
	err       error
	onCheck   func(model.BlobID)
}

func (r *stageTestReach) IsReachable(ctx context.Context, _ [16]byte, id model.BlobID) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if r.onCheck != nil {
		r.onCheck(id)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return false, r.err
	}
	return r.reachable[id], nil
}

func (r *stageTestReach) IsReachableAnywhere(ctx context.Context, id model.BlobID) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return false, r.err
	}
	return r.reachable[id], nil
}

type stageTestDeleter struct {
	mu       sync.Mutex
	deleted  map[model.BlobID]int
	err      error
	onDelete func(model.BlobID)
}

func (d *stageTestDeleter) Delete(ctx context.Context, id model.BlobID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.onDelete != nil {
		d.onDelete(id)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err != nil {
		return d.err
	}
	d.deleted[id]++
	return nil
}

func stageBlobID(t *testing.T, payload []byte) model.BlobID {
	t.Helper()
	id, err := model.HashBlob(context.Background(), uint64(len(payload)), bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func stageChangesetID(t *testing.T, seed string) model.ChangesetID {
	t.Helper()
	tid, err := model.NewTypedID(model.ChangesetKind, sha256.Sum256([]byte(seed)))
	if err != nil {
		t.Fatal(err)
	}
	cs, err := model.NewChangesetID(tid)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func newTestStagingLifecycle(t *testing.T, opts StageOptions) (*StagingLifecycle, *stageTestAuth, *stageTestReach, *stageTestDeleter, *atomic.Int64) {
	t.Helper()
	auth := &stageTestAuth{deny: make(map[StageAction]bool)}
	reach := &stageTestReach{reachable: make(map[model.BlobID]bool)}
	del := &stageTestDeleter{deleted: make(map[model.BlobID]int)}
	now := &atomic.Int64{}
	now.Store(1700000000000)
	l, err := NewStagingLifecycle(auth, reach, del, func() (time.Time, error) {
		return time.UnixMilli(now.Load()), nil
	}, opts)
	if err != nil {
		t.Fatal(err)
	}
	return l, auth, reach, del, now
}

func TestStagingLifecycleGracePeriodAndBatchedSweep(t *testing.T) {
	l, _, _, del, now := newTestStagingLifecycle(t, DefaultStageOptions())
	scope := StageScope{Repository: [16]byte{1}, Principal: "alice", Session: "s1"}

	b1 := stageBlobID(t, []byte("unpublished-1"))
	b2 := stageBlobID(t, []byte("unpublished-2"))

	if err := l.BeginStage(context.Background(), scope, b1); err != nil {
		t.Fatal(err)
	}
	// While uploading, cleanup cannot delete even if time advances arbitrarily.
	now.Add(100000)
	res, err := l.SweepExpired(context.Background(), scope, 10)
	if err != nil || res.Deleted != 0 || res.SkippedPinned != 1 {
		t.Fatalf("Sweep during upload: %+v err=%v", res, err)
	}

	st, err := l.MarkUploaded(context.Background(), scope, b1, 13, 5*time.Second)
	if err != nil || st.State != StageUploaded {
		t.Fatalf("MarkUploaded b1: %+v err=%v", st, err)
	}
	if _, err := l.MarkUploaded(context.Background(), scope, b2, 13, 10*time.Second); err != nil {
		t.Fatal(err)
	}

	// Before b1's 5s grace expires, nothing is deleted.
	now.Add(4999)
	res, err = l.SweepExpired(context.Background(), scope, 10)
	if err != nil || res.Deleted != 0 || res.SkippedGrace != 2 {
		t.Fatalf("Sweep before grace: %+v err=%v", res, err)
	}

	// At +5s, b1 expires while b2 still has grace remaining.
	now.Add(1)
	res, err = l.SweepExpired(context.Background(), scope, 10)
	if err != nil || res.Deleted != 1 || res.SkippedGrace != 1 {
		t.Fatalf("Sweep after b1 grace: %+v err=%v", res, err)
	}
	if del.deleted[b1] != 1 || del.deleted[b2] != 0 {
		t.Fatalf("unexpected deletes: %+v", del.deleted)
	}
	if _, err := l.Status(context.Background(), scope, b1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted blob status: %v", err)
	}

	// Extend grace / re-upload b2 resets grace window cleanly.
	if _, err := l.MarkUploaded(context.Background(), scope, b2, 13, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	now.Add(6000) // old grace would have expired (+11s), new grace holds until +15s
	res, err = l.SweepExpired(context.Background(), scope, 10)
	if err != nil || res.Deleted != 0 || res.SkippedGrace != 1 {
		t.Fatalf("Sweep after grace renewal: %+v err=%v", res, err)
	}

	now.Add(4000)
	res, err = l.SweepExpired(context.Background(), scope, 10)
	if err != nil || res.Deleted != 1 {
		t.Fatalf("Sweep after renewed grace expiry: %+v err=%v", res, err)
	}

	// Verify incremental batched cleanup respects maxBatch across calls.
	for _, name := range []string{"batch-1", "batch-2", "batch-3"} {
		if _, err := l.MarkUploaded(context.Background(), scope, stageBlobID(t, []byte(name)), 8, time.Second); err != nil {
			t.Fatal(err)
		}
	}
	now.Add(1500)
	res, err = l.SweepExpired(context.Background(), scope, 2)
	if err != nil || res.Deleted != 2 {
		t.Fatalf("First batched sweep expected 2 deleted, got %+v err=%v", res, err)
	}
	res, err = l.SweepExpired(context.Background(), scope, 2)
	if err != nil || res.Deleted != 1 {
		t.Fatalf("Second batched sweep expected 1 deleted, got %+v err=%v", res, err)
	}
	res, err = l.SweepExpired(context.Background(), scope, 2)
	if err != nil || res.Deleted != 0 {
		t.Fatalf("Third batched sweep expected 0 deleted, got %+v err=%v", res, err)
	}
}

func TestStagingRetentionPinsTransferAndReachabilitySafety(t *testing.T) {
	l, _, reach, del, now := newTestStagingLifecycle(t, DefaultStageOptions())
	scope := StageScope{Repository: [16]byte{2}, Principal: "alice", Session: "s1"}
	bPinned := stageBlobID(t, []byte("pinned-blob"))
	bAborted := stageBlobID(t, []byte("aborted-blob"))
	bExternal := stageBlobID(t, []byte("external-reachable"))
	cs := stageChangesetID(t, "cs-1")

	for _, id := range []model.BlobID{bPinned, bAborted, bExternal} {
		if _, err := l.MarkUploaded(context.Background(), scope, id, 16, 2*time.Second); err != nil {
			t.Fatal(err)
		}
	}

	// Pin bPinned and bAborted before grace expires.
	leasePub, err := l.AcquireRetention(context.Background(), scope, bPinned, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	leaseAbort, err := l.AcquireRetention(context.Background(), scope, bAborted, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	reach.mu.Lock()
	reach.reachable[bExternal] = true
	reach.mu.Unlock()

	now.Add(3000) // all grace windows expired

	// ReachabilityChecker error must fail closed WITHOUT deleting any blob.
	reach.mu.Lock()
	reach.err = ErrUnavailable
	reach.mu.Unlock()
	if _, err := l.SweepExpired(context.Background(), scope, 10); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable on reachability failure, got %v", err)
	}
	if len(del.deleted) != 0 {
		t.Fatalf("reachability failure deleted blobs: %+v", del.deleted)
	}

	reach.mu.Lock()
	reach.err = nil
	reach.mu.Unlock()
	res, err := l.SweepExpired(context.Background(), scope, 10)
	if err != nil || res.Deleted != 0 || res.SkippedPinned != 2 || res.SkippedReachable != 1 {
		t.Fatalf("pinned/reachable sweep mismatch: %+v err=%v", res, err)
	}

	// Transfer commits publication reachability for bPinned; Release drops bAborted pin.
	if err := leasePub.Transfer(context.Background(), cs); err != nil {
		t.Fatalf("Transfer: %v", err)
	}
	leaseAbort.Release()

	res, err = l.SweepExpired(context.Background(), scope, 10)
	if err != nil || res.Deleted != 1 || res.SkippedReachable != 2 {
		t.Fatalf("post-transfer sweep mismatch: %+v err=%v", res, err)
	}
	if del.deleted[bAborted] != 1 || del.deleted[bPinned] != 0 || del.deleted[bExternal] != 0 {
		t.Fatalf("wrong blobs deleted: %+v", del.deleted)
	}

	// Expired RetentionLease MUST fail closed on Transfer rather than pretending retention succeeded.
	bLate := stageBlobID(t, []byte("late-transfer"))
	if _, err := l.MarkUploaded(context.Background(), scope, bLate, 13, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	lateLease, err := l.AcquireRetention(context.Background(), scope, bLate, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	now.Add(500)
	if err := lateLease.Transfer(context.Background(), cs); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("expired lease Transfer succeeded: %v", err)
	}
}

func TestStagingConcurrentCleanupVsPublicationRaces(t *testing.T) {
	t.Run("PinWinsMidReachabilityCheck", func(t *testing.T) {
		l, _, reach, del, now := newTestStagingLifecycle(t, DefaultStageOptions())
		scope := StageScope{Repository: [16]byte{3}, Principal: "alice", Session: "s1"}
		id := stageBlobID(t, []byte("race-pin-wins"))
		cs := stageChangesetID(t, "cs-race-1")
		if _, err := l.MarkUploaded(context.Background(), scope, id, 13, time.Second); err != nil {
			t.Fatal(err)
		}
		now.Add(2000)

		var hookOnce sync.Once
		reach.onCheck = func(checked model.BlobID) {
			if checked != id {
				return
			}
			hookOnce.Do(func() {
				// Simulate concurrent publisher acquiring retention + committing publication
				// AFTER IsReachable observes false and BEFORE SweepExpired re-acquires l.mu.
				lease, err := l.AcquireRetention(context.Background(), scope, id, time.Minute)
				if err != nil {
					t.Errorf("concurrent AcquireRetention failed: %v", err)
					return
				}
				if err := lease.Transfer(context.Background(), cs); err != nil {
					t.Errorf("concurrent Transfer failed: %v", err)
				}
			})
		}
		res, err := l.SweepExpired(context.Background(), scope, 10)
		if err != nil || res.Deleted != 0 || res.SkippedReachable != 1 || del.deleted[id] != 0 {
			t.Fatalf("cleanup deleted concurrently published blob: res=%+v del=%d err=%v", res, del.deleted[id], err)
		}
	})

	t.Run("DeleteFenceBlocksConcurrentAcquireAndWaitsReupload", func(t *testing.T) {
		l, _, _, del, now := newTestStagingLifecycle(t, DefaultStageOptions())
		scope := StageScope{Repository: [16]byte{4}, Principal: "alice", Session: "s1"}
		id := stageBlobID(t, []byte("race-delete-wins"))
		if _, err := l.MarkUploaded(context.Background(), scope, id, 17, time.Second); err != nil {
			t.Fatal(err)
		}
		now.Add(2000)

		reuploadDone := make(chan error, 1)
		var hookOnce sync.Once
		del.onDelete = func(target model.BlobID) {
			if target != id {
				return
			}
			hookOnce.Do(func() {
				// AcquireRetention during active deletion MUST fail closed so publish never acknowledges.
				if _, err := l.AcquireRetention(context.Background(), scope, id, time.Minute); !errors.Is(err, ErrNotFound) {
					t.Errorf("AcquireRetention succeeded during delete fence: %v", err)
				}
				// Re-staging the same ID waits until deletion completes rather than racing disk I/O.
				go func() {
					reuploadDone <- l.BeginStage(context.Background(), scope, id)
				}()
			})
		}
		res, err := l.SweepExpired(context.Background(), scope, 10)
		if err != nil || res.Deleted != 1 {
			t.Fatalf("SweepExpired failed: %+v err=%v", res, err)
		}
		if err := <-reuploadDone; err != nil {
			t.Fatalf("BeginStage after deletion failed: %v", err)
		}
	})

	t.Run("DeleteFailureKeepsBlobTrackedAndRecoverable", func(t *testing.T) {
		l, _, _, del, now := newTestStagingLifecycle(t, DefaultStageOptions())
		scope := StageScope{Repository: [16]byte{5}, Principal: "alice", Session: "s1"}
		id := stageBlobID(t, []byte("delete-fails"))
		if _, err := l.MarkUploaded(context.Background(), scope, id, 12, time.Second); err != nil {
			t.Fatal(err)
		}
		now.Add(2000)
		del.err = errors.New("disk I/O failed")
		if _, err := l.SweepExpired(context.Background(), scope, 10); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("expected ErrOutcomeUnknown on delete failure, got %v", err)
		}
		st, err := l.Status(context.Background(), scope, id)
		if err != nil || st.Deleting {
			t.Fatalf("failed delete left corrupt status: %+v err=%v", st, err)
		}
		del.err = nil
		res, err := l.SweepExpired(context.Background(), scope, 10)
		if err != nil || res.Deleted != 1 {
			t.Fatalf("retry sweep after transient delete failure: %+v err=%v", res, err)
		}
	})

	t.Run("ParallelHammerNeverDeletesPublished", func(t *testing.T) {
		l, _, _, del, now := newTestStagingLifecycle(t, DefaultStageOptions())
		scope := StageScope{Repository: [16]byte{6}, Principal: "alice", Session: "s1"}
		const total = 24
		ids := make([]model.BlobID, total)
		for i := 0; i < total; i++ {
			ids[i] = stageBlobID(t, []byte{byte(i), 'h', 'a', 'm', 'm', 'e', 'r'})
			if _, err := l.MarkUploaded(context.Background(), scope, ids[i], 7, time.Second); err != nil {
				t.Fatal(err)
			}
		}
		now.Add(2000)

		published := make([]atomic.Bool, total)
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for step := 0; step < 5; step++ {
					_, _ = l.SweepExpired(context.Background(), scope, 8)
				}
			}()
		}
		for i := 0; i < total; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				lease, err := l.AcquireRetention(context.Background(), scope, ids[idx], time.Minute)
				if err != nil {
					return // lost race cleanly before acknowledgement
				}
				cs := stageChangesetID(t, string(rune('a'+idx)))
				if err := lease.Transfer(context.Background(), cs); err == nil {
					published[idx].Store(true)
				} else {
					lease.Release()
				}
			}(i)
		}
		wg.Wait()

		for i := 0; i < total; i++ {
			if published[i].Load() && del.deleted[ids[i]] != 0 {
				t.Fatalf("acknowledged published blob %d was deleted!", i)
			}
		}
	})
}

func TestStagingLifecycleWithFilesystem(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	fs, err := OpenFilesystem(dir, Options{MaxPayload: 1 << 20, MaxEncodedBytes: 2 << 20, MaxConcurrentOps: 4, RecoveryBatch: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	if done, err := fs.RecoverTemps(context.Background()); err != nil || !done {
		t.Fatalf("RecoverTemps: done=%v err=%v", done, err)
	}

	// Backing Filesystem stores blobs as read-only 0400 files in dir; deleter unlinks unreferenced files.
	fsDeleter := stageFuncDeleter(func(_ context.Context, id model.BlobID) error {
		return os.Remove(dir + "/" + blobName(id))
	})
	auth := &stageTestAuth{deny: make(map[StageAction]bool)}
	reach := &stageTestReach{reachable: make(map[model.BlobID]bool)}
	now := &atomic.Int64{}
	now.Store(1700000000000)
	l, err := NewStagingLifecycle(auth, reach, fsDeleter, func() (time.Time, error) {
		return time.UnixMilli(now.Load()), nil
	}, DefaultStageOptions())
	if err != nil {
		t.Fatal(err)
	}

	scope := StageScope{Repository: [16]byte{8}, Principal: "alice", Session: "s1"}
	keepPayload := []byte("keep-published-blob-payload")
	dropPayload := []byte("drop-abandoned-blob-payload")
	keepID, keepFrame := streamFrame(t, keepPayload)
	dropID, dropFrame := streamFrame(t, dropPayload)

	for _, tc := range []struct {
		id    model.BlobID
		frame []byte
		pay   uint64
	}{
		{keepID, keepFrame, uint64(len(keepPayload))},
		{dropID, dropFrame, uint64(len(dropPayload))},
	} {
		if err := l.BeginStage(context.Background(), scope, tc.id); err != nil {
			t.Fatal(err)
		}
		if _, err := fs.Put(context.Background(), tc.id, tc.pay, bytes.NewReader(tc.frame)); err != nil {
			t.Fatal(err)
		}
		if _, err := l.MarkUploaded(context.Background(), scope, tc.id, tc.pay, 5*time.Second); err != nil {
			t.Fatal(err)
		}
	}

	lease, err := l.AcquireRetention(context.Background(), scope, keepID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.Transfer(context.Background(), stageChangesetID(t, "cs-keep")); err != nil {
		t.Fatal(err)
	}

	now.Add(6000)
	res, err := l.SweepExpired(context.Background(), scope, 16)
	if err != nil || res.Deleted != 1 || res.SkippedReachable != 1 {
		t.Fatalf("Filesystem sweep mismatch: %+v err=%v", res, err)
	}
	rc, err := fs.OpenCanonical(context.Background(), keepID)
	if err != nil {
		t.Fatalf("OpenCanonical keepID failed: %v", err)
	}
	got, err := io.ReadAll(rc)
	rc.Close()
	if err != nil || !bytes.Equal(got, keepFrame) {
		t.Fatalf("keepID bytes corrupted: len=%d err=%v", len(got), err)
	}
	if _, err := fs.OpenCanonical(context.Background(), dropID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected dropID deleted from Filesystem, got err=%v", err)
	}
}

type stageFuncDeleter func(context.Context, model.BlobID) error

func (f stageFuncDeleter) Delete(ctx context.Context, id model.BlobID) error { return f(ctx, id) }

func TestStagingValidationAuthzAndBounds(t *testing.T) {
	var nilAuth *stageTestAuth
	var nilReach *stageTestReach
	var nilDel *stageTestDeleter
	validAuth := &stageTestAuth{}
	validReach := &stageTestReach{}
	validDel := &stageTestDeleter{}
	validClock := func() (time.Time, error) { return time.UnixMilli(1), nil }
	if _, err := NewStagingLifecycle(nilAuth, validReach, validDel, validClock, DefaultStageOptions()); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("typed-nil auth accepted: %v", err)
	}
	if _, err := NewStagingLifecycle(validAuth, nilReach, validDel, validClock, DefaultStageOptions()); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("typed-nil reach accepted: %v", err)
	}
	if _, err := NewStagingLifecycle(validAuth, validReach, nilDel, validClock, DefaultStageOptions()); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("typed-nil deleter accepted: %v", err)
	}

	opts := DefaultStageOptions()
	opts.MaxTrackedBlobs = 1
	opts.MaxPinsPerBlob = 1
	l, auth, _, _, _ := newTestStagingLifecycle(t, opts)
	scope := StageScope{Repository: [16]byte{9}, Principal: "alice", Session: "s1"}
	b1 := stageBlobID(t, []byte("b1"))
	b2 := stageBlobID(t, []byte("b2"))

	if _, err := l.MarkUploaded(context.Background(), scope, b1, 2, time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := l.MarkUploaded(context.Background(), scope, b2, 2, time.Second); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("MaxTrackedBlobs exceeded without ErrResourceExhausted: %v", err)
	}
	lease1, err := l.AcquireRetention(context.Background(), scope, b1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer lease1.Release()
	if _, err := l.AcquireRetention(context.Background(), scope, b1, time.Second); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("MaxPinsPerBlob exceeded without ErrResourceExhausted: %v", err)
	}

	auth.mu.Lock()
	auth.deny[StageActionSweep] = true
	auth.mu.Unlock()
	if _, err := l.SweepExpired(context.Background(), scope, 1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("denied SweepExpired did not fail closed: %v", err)
	}
}

type stageRepoReach struct {
	mu        sync.Mutex
	reachable map[[16]byte]map[model.BlobID]bool
	globalErr error
}

func (r *stageRepoReach) IsReachable(ctx context.Context, repo [16]byte, id model.BlobID) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reachable[repo][id], nil
}

func (r *stageRepoReach) IsReachableAnywhere(ctx context.Context, id model.BlobID) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.globalErr != nil {
		return false, r.globalErr
	}
	for _, m := range r.reachable {
		if m[id] {
			return true, nil
		}
	}
	return false, nil
}

func TestStagingMultiRepoSharedBlobPublishedReclaimUploadTTLZeroByteAndClose(t *testing.T) {
	// 1. Multi-repo shared content-addressed blobs (including 0-byte blob) do not conflict,
	// leak cross-repo existence, or delete backing storage while another repo still references/reaches it.
	auth := &stageTestAuth{deny: make(map[StageAction]bool)}
	reach := &stageRepoReach{reachable: make(map[[16]byte]map[model.BlobID]bool)}
	del := &stageTestDeleter{deleted: make(map[model.BlobID]int)}
	now := &atomic.Int64{}
	now.Store(1700000000000)
	opts := DefaultStageOptions()
	opts.MaxTrackedBlobs = 4
	opts.MaxUploadTTL = 2 * time.Second
	l, err := NewStagingLifecycle(auth, reach, del, func() (time.Time, error) {
		return time.UnixMilli(now.Load()), nil
	}, opts)
	if err != nil {
		t.Fatal(err)
	}

	repoA := StageScope{Repository: [16]byte{0x0a}, Principal: "alice", Session: "sa"}
	repoB := StageScope{Repository: [16]byte{0x0b}, Principal: "bob", Session: "sb"}
	emptyID := stageBlobID(t, []byte{})
	sharedID := stageBlobID(t, []byte("shared-license"))
	csB := stageChangesetID(t, "cs-repo-b")

	// Repo A stages and marks 0-byte blob uploaded; re-marking 0-byte blob with non-zero size must fail ErrCorruptData.
	if err := l.BeginStage(context.Background(), repoA, emptyID); err != nil {
		t.Fatal(err)
	}
	if _, err := l.MarkUploaded(context.Background(), repoA, emptyID, 0, time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := l.MarkUploaded(context.Background(), repoA, emptyID, 5, time.Second); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("expected ErrCorruptData overwriting 0-byte blob size, got %v", err)
	}

	// Repo B must NOT observe ErrConflict or existence from Repo A for the identical emptyID/sharedID.
	if _, err := l.Status(context.Background(), repoB, emptyID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-repo Status leaked existence: %v", err)
	}
	if err := l.BeginStage(context.Background(), repoB, emptyID); err != nil {
		t.Fatalf("cross-repo BeginStage failed: %v", err)
	}
	if _, err := l.MarkUploaded(context.Background(), repoB, emptyID, 0, 5*time.Second); err != nil {
		t.Fatalf("cross-repo MarkUploaded failed: %v", err)
	}
	leaseB, err := l.AcquireRetention(context.Background(), repoB, emptyID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := leaseB.Transfer(context.Background(), csB); err != nil {
		t.Fatal(err)
	}
	reach.mu.Lock()
	reach.reachable[repoB.Repository] = map[model.BlobID]bool{emptyID: true}
	reach.mu.Unlock()

	// Repo A's grace expires -> logical sweep deletes repoA's entry without physically deleting shared emptyID!
	now.Add(2000)
	resA, err := l.SweepExpired(context.Background(), repoA, 10)
	if err != nil || resA.Deleted != 1 || del.deleted[emptyID] != 0 {
		t.Fatalf("shared backing blob deleted while repoB active: res=%+v del=%+v err=%v", resA, del.deleted, err)
	}

	// 2. Sequential publication of > MaxTrackedBlobs (4) blobs reclaims old StagePublished entries without ErrResourceExhausted,
	// AND Repo B's reclaimed published emptyID remains protected from later Repo A physical delete via cross-repo ReachabilityChecker.
	for i := 0; i < 8; i++ {
		id := stageBlobID(t, []byte{byte(i), 'p', 'u', 'b'})
		if _, err := l.MarkUploaded(context.Background(), repoB, id, 4, time.Second); err != nil {
			t.Fatalf("MarkUploaded %d after published reclaim failed: %v", i, err)
		}
		lease, err := l.AcquireRetention(context.Background(), repoB, id, time.Minute)
		if err != nil {
			t.Fatalf("AcquireRetention %d failed: %v", i, err)
		}
		if err := lease.Transfer(context.Background(), stageChangesetID(t, string(rune('a'+i)))); err != nil {
			t.Fatalf("Transfer %d failed: %v", i, err)
		}
		reach.mu.Lock()
		reach.reachable[repoB.Repository][id] = true
		reach.mu.Unlock()
	}

	// Re-stage & expire emptyID in repoA AFTER repoB's published entry was reclaimed: physical deleter STILL skipped!
	if _, err := l.MarkUploaded(context.Background(), repoA, emptyID, 0, time.Second); err != nil {
		t.Fatal(err)
	}
	now.Add(1500)
	if resA2, err := l.SweepExpired(context.Background(), repoA, 10); err != nil || resA2.Deleted != 1 || del.deleted[emptyID] != 0 {
		t.Fatalf("shared backing blob deleted after repoB published entry reclaimed: res=%+v del=%+v err=%v", resA2, del.deleted, err)
	}

	// 2b. Fresh lifecycle (simulating restart or unseen repoB beyond MaxTrackedBlobs):
	// repoB NEVER touched freshL, yet global reachability protects shared backing blob X from repoA sweep!
	freshReach := &stageRepoReach{
		reachable: map[[16]byte]map[model.BlobID]bool{
			repoB.Repository: {sharedID: true},
		},
	}
	freshDel := &stageTestDeleter{deleted: make(map[model.BlobID]int)}
	freshL, err := NewStagingLifecycle(auth, freshReach, freshDel, func() (time.Time, error) {
		return time.UnixMilli(now.Load()), nil
	}, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer freshL.Close()
	if _, err := freshL.MarkUploaded(context.Background(), repoA, sharedID, 14, time.Second); err != nil {
		t.Fatal(err)
	}
	now.Add(1500)
	if resFresh, err := freshL.SweepExpired(context.Background(), repoA, 10); err != nil || resFresh.Deleted != 1 || freshDel.deleted[sharedID] != 0 {
		t.Fatalf("fresh lifecycle deleted shared blob referenced by unseen repoB: res=%+v del=%+v err=%v", resFresh, freshDel.deleted, err)
	}
	// Global reachability failure must fail closed without deleting backing storage.
	otherID := stageBlobID(t, []byte("uncertain-global"))
	if _, err := freshL.MarkUploaded(context.Background(), repoA, otherID, 16, time.Second); err != nil {
		t.Fatal(err)
	}
	now.Add(1500)
	freshReach.mu.Lock()
	freshReach.globalErr = ErrUnavailable
	freshReach.mu.Unlock()
	if _, err := freshL.SweepExpired(context.Background(), repoA, 10); !errors.Is(err, ErrUnavailable) || freshDel.deleted[otherID] != 0 {
		t.Fatalf("global reachability error did not fail closed: del=%+v err=%v", freshDel.deleted, err)
	}

	// 3. Abandoned BeginStage upload expires after MaxUploadTTL (2s) and is physically deleted when unreferenced anywhere.
	if err := l.BeginStage(context.Background(), repoA, sharedID); err != nil {
		t.Fatal(err)
	}
	resUpload, err := l.SweepExpired(context.Background(), repoA, 10)
	if err != nil || resUpload.Deleted != 0 || resUpload.SkippedPinned != 1 {
		t.Fatalf("active upload before MaxUploadTTL swept unexpectedly: %+v err=%v", resUpload, err)
	}
	now.Add(2500)
	resUpload, err = l.SweepExpired(context.Background(), repoA, 10)
	if err != nil || resUpload.Deleted != 1 || del.deleted[sharedID] != 1 {
		t.Fatalf("abandoned BeginStage upload not swept after MaxUploadTTL: %+v del=%+v err=%v", resUpload, del.deleted, err)
	}

	// 4. Nil-receiver safety across all methods + Close() rejects subsequent ops with ErrClosed.
	var nilL *StagingLifecycle
	if err := nilL.BeginStage(context.Background(), repoA, sharedID); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil BeginStage: %v", err)
	}
	if _, err := nilL.MarkUploaded(context.Background(), repoA, sharedID, 1, time.Second); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil MarkUploaded: %v", err)
	}
	if _, err := nilL.AcquireRetention(context.Background(), repoA, sharedID, time.Second); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil AcquireRetention: %v", err)
	}
	if _, err := nilL.Status(context.Background(), repoA, sharedID); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil Status: %v", err)
	}
	if _, err := nilL.SweepExpired(context.Background(), repoA, 1); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil SweepExpired: %v", err)
	}
	if err := nilL.Close(); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil Close: %v", err)
	}

	if err := l.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("idempotent Close failed: %v", err)
	}
	if err := l.BeginStage(context.Background(), repoA, sharedID); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed on BeginStage after Close, got %v", err)
	}
	if _, err := l.MarkUploaded(context.Background(), repoA, sharedID, 1, time.Second); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed on MarkUploaded after Close, got %v", err)
	}
	if _, err := l.AcquireRetention(context.Background(), repoA, sharedID, time.Second); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed on AcquireRetention after Close, got %v", err)
	}
	if _, err := l.Status(context.Background(), repoA, sharedID); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed on Status after Close, got %v", err)
	}
	if _, err := l.SweepExpired(context.Background(), repoA, 1); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed on SweepExpired after Close, got %v", err)
	}
}
