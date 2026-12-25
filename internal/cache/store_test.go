//go:build darwin || linux

package cache

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"canopy.local/canopy/internal/model"
)

func makeCanonicalBlob(t *testing.T, payload []byte) (model.BlobID, []byte) {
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

func makeCanonicalChangeset(t *testing.T, msg []byte) (model.ChangesetID, []byte) {
	t.Helper()
	ctx := context.Background()
	cs, err := model.NewChangeset(model.ChangesetInput{
		RepoID:  [16]byte{3},
		Message: msg,
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := model.HashChangeset(ctx, cs)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := model.EncodeChangeset(ctx, &buf, cs); err != nil {
		t.Fatal(err)
	}
	return id, buf.Bytes()
}

func newPrivateCacheDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "cache-root")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCacheVerifiedObjectsAndSeparateMemoryDiskEviction(t *testing.T) {
	ctx := context.Background()
	dir := newPrivateCacheDir(t)

	id1, frame1 := makeCanonicalBlob(t, bytes.Repeat([]byte{'A'}, 18)) // 40 bytes
	id2, frame2 := makeCanonicalBlob(t, bytes.Repeat([]byte{'B'}, 18)) // 40 bytes
	id3, frame3 := makeCanonicalBlob(t, bytes.Repeat([]byte{'C'}, 18)) // 40 bytes
	csID, csFrame := makeCanonicalChangeset(t, []byte("changeset-payload"))
	bigID, bigFrame := makeCanonicalBlob(t, bytes.Repeat([]byte{'Z'}, 110)) // 132 bytes (> MaxMemoryBytes, <= MaxDiskBytes)

	store, err := OpenStore(dir, Options{
		MaxMemoryBytes: 90, // fits 2 x 40-byte frames, evicts on 3rd
		MaxDiskBytes:   500,
		MaxObjectBytes: 256,
		RecoveryBatch:  64,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Unverified / forged objects must be rejected without mutating memory or disk.
	badFrame := bytes.Clone(frame1)
	badFrame[len(badFrame)-1] ^= 1
	if _, err := store.PutFrame(ctx, id1.TypedID(), badFrame); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("forged PutFrame = %v, want ErrCorruptData", err)
	}
	if _, err := store.PutBlob(ctx, id1, bytes.Repeat([]byte{'X'}, 18)); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("forged PutBlob = %v, want ErrCorruptData", err)
	}
	if st := store.Stats(); st.MemoryEntries != 0 || st.DiskEntries != 0 {
		t.Fatalf("rejected objects modified cache stats: %+v", st)
	}

	// C1: Insert 3 x 40-byte blobs -> memory evicts id1, disk keeps all 3.
	if res, err := store.PutBlob(ctx, id1, bytes.Repeat([]byte{'A'}, 18)); err != nil || !res.StoredMemory || !res.StoredDisk {
		t.Fatalf("put id1 = (%+v, %v)", res, err)
	}
	if res, err := store.PutFrame(ctx, id2.TypedID(), frame2); err != nil || !res.StoredMemory || !res.StoredDisk {
		t.Fatalf("put id2 = (%+v, %v)", res, err)
	}
	res3, err := store.PutFrame(ctx, id3.TypedID(), frame3)
	if err != nil || !res3.StoredMemory || !res3.StoredDisk || res3.MemoryEvictions != 1 || res3.DiskEvictions != 0 {
		t.Fatalf("put id3 = (%+v, %v)", res3, err)
	}
	st := store.Stats()
	if st.MemoryBytes != 80 || st.MemoryEntries != 2 || st.DiskBytes != 120 || st.DiskEntries != 3 {
		t.Fatalf("unexpected stats after memory-only eviction: %+v", st)
	}

	// Get id1 must hit disk (since evicted from memory) and promote back to memory, evicting id2 from memory only.
	got1, hit1, err := store.GetBlobPayload(ctx, id1)
	if err != nil || hit1 != HitDisk || !bytes.Equal(got1, bytes.Repeat([]byte{'A'}, 18)) {
		t.Fatalf("GetBlobPayload(id1) = (%d bytes, %v, %v)", len(got1), hit1, err)
	}
	// Mutating returned slice must not alias memory cache.
	got1[0] ^= 0xff
	got1Again, hit1Mem, err := store.GetBlobPayload(ctx, id1)
	if err != nil || hit1Mem != HitMemory || !bytes.Equal(got1Again, bytes.Repeat([]byte{'A'}, 18)) {
		t.Fatalf("GetBlobPayload(id1) after promotion = (%v, %v)", hit1Mem, err)
	}

	// EvictMemory drops id1 from memory while preserving disk copy.
	if !store.EvictMemory(id1.TypedID()) {
		t.Fatal("EvictMemory(id1) returned false")
	}
	if got, hit, err := store.GetFrame(ctx, id1.TypedID()); err != nil || hit != HitDisk || !bytes.Equal(got, frame1) {
		t.Fatalf("post-EvictMemory GetFrame = (%v, %v)", hit, err)
	}

	// Object exceeding MaxMemoryBytes still caches on disk without evicting memory.
	resBig, err := store.PutFrame(ctx, bigID.TypedID(), bigFrame)
	if err != nil || resBig.StoredMemory || !resBig.StoredDisk {
		t.Fatalf("put big = (%+v, %v)", resBig, err)
	}
	if gotBig, hitBig, err := store.GetFrame(ctx, bigID.TypedID()); err != nil || hitBig != HitDisk || !bytes.Equal(gotBig, bigFrame) {
		t.Fatalf("GetFrame(big) = (%v, %v)", hitBig, err)
	}

	// Also cache a canonical ChangesetID frame and verify reload across Close/OpenStore.
	if _, err := store.PutFrame(ctx, csID.TypedID(), csFrame); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenStore(dir, Options{
		MaxMemoryBytes: 90,
		MaxDiskBytes:   500,
		MaxObjectBytes: 256,
		RecoveryBatch:  64,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if gotCS, hitCS, err := reopened.GetFrame(ctx, csID.TypedID()); err != nil || hitCS != HitDisk || !bytes.Equal(gotCS, csFrame) {
		t.Fatalf("reopened GetFrame(cs) = (%v, %v)", hitCS, err)
	}
}

func TestCacheDiskFullCorruptionAndWorkspaceIsolation(t *testing.T) {
	ctx := context.Background()
	parent := t.TempDir()
	cacheDir := filepath.Join(parent, "private-cache")
	if err := os.Mkdir(cacheDir, 0700); err != nil {
		t.Fatal(err)
	}
	// Simulate workspace dirty uncommitted files right beside the private cache dir.
	workspaceDir := filepath.Join(parent, "workspace")
	if err := os.MkdirAll(filepath.Join(workspaceDir, "pkg"), 0755); err != nil {
		t.Fatal(err)
	}
	dirtyFile := filepath.Join(workspaceDir, "pkg", "dirty.go")
	dirtyContent := []byte("package dirty\n// uncommitted local workspace edit\n")
	if err := os.WriteFile(dirtyFile, dirtyContent, 0644); err != nil {
		t.Fatal(err)
	}

	id1, frame1 := makeCanonicalBlob(t, bytes.Repeat([]byte{'1'}, 20))
	id2, frame2 := makeCanonicalBlob(t, bytes.Repeat([]byte{'2'}, 20))

	// Inject ENOSPC on the 2nd disk write.
	var failWrites bool
	store, err := openStore(cacheDir, Options{
		MaxMemoryBytes: 32, // smaller than 42-byte frames so writes hit disk only
		MaxDiskBytes:   200,
		MaxObjectBytes: 128,
		RecoveryBatch:  16,
	}, diskOps{
		write: func(f *os.File, p []byte) (int, error) {
			if failWrites {
				return 0, syscall.ENOSPC
			}
			return f.Write(p)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if _, err := store.PutFrame(ctx, id1.TypedID(), frame1); err != nil {
		t.Fatal(err)
	}
	failWrites = true
	if _, err := store.PutFrame(ctx, id2.TypedID(), frame2); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("ENOSPC PutFrame = %v, want ErrResourceExhausted", err)
	}
	failWrites = false

	// Staging must have zero leaked .tmp files, id1 must remain intact, and workspace dirty file must be untouched.
	stageEntries, err := os.ReadDir(filepath.Join(cacheDir, ".staging"))
	if err != nil || len(stageEntries) != 0 {
		t.Fatalf("leaked staging temps after ENOSPC: %v %v", stageEntries, err)
	}
	if got, hit, err := store.GetFrame(ctx, id1.TypedID()); err != nil || hit != HitDisk || !bytes.Equal(got, frame1) {
		t.Fatalf("id1 harmed by ENOSPC: (%v, %v)", hit, err)
	}

	// Corrupt the on-disk cache file for id1 and verify self-healing quarantine without touching workspace.
	store.diskMu.Lock()
	corruptName := store.diskMap[id1.TypedID()].filename
	store.diskMu.Unlock()
	corruptPath := filepath.Join(cacheDir, corruptName)
	if err := os.Chmod(corruptPath, 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(corruptPath)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(corruptPath, raw, 0400); err != nil {
		t.Fatal(err)
	}
	store.EvictMemory(id1.TypedID())
	if got, hit, err := store.GetFrame(ctx, id1.TypedID()); !errors.Is(err, ErrCorruptData) || hit != HitNone || got != nil {
		t.Fatalf("corrupt disk GetFrame = (%v, %v, %v), want ErrCorruptData", len(got), hit, err)
	}
	if _, err := os.Stat(corruptPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("corrupt cache file was not quarantined/unlinked: %v", err)
	}
	if _, hit, err := store.GetFrame(ctx, id1.TypedID()); !errors.Is(err, ErrNotFound) || hit != HitNone {
		t.Fatalf("post-quarantine GetFrame = (%v, %v), want ErrNotFound", hit, err)
	}

	// Workspace dirty file must remain byte-for-byte intact after ENOSPC, eviction, and corruption cleanup.
	gotDirty, err := os.ReadFile(dirtyFile)
	if err != nil || !bytes.Equal(gotDirty, dirtyContent) {
		t.Fatalf("workspace dirty file altered: (%q, %v)", gotDirty, err)
	}

	// Non-0700 or symlink cacheDir must fail closed.
	publicDir := filepath.Join(parent, "public-cache")
	if err := os.Mkdir(publicDir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(publicDir, Options{MaxMemoryBytes: 64, MaxDiskBytes: 64, MaxObjectBytes: 64, RecoveryBatch: 8}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("0755 dir accepted: %v", err)
	}
}

func TestCacheEvictionRacesAndLifecycle(t *testing.T) {
	ctx := context.Background()
	dir := newPrivateCacheDir(t)

	const numObjects = 12
	ids := make([]model.BlobID, numObjects)
	frames := make([][]byte, numObjects)
	for i := range numObjects {
		ids[i], frames[i] = makeCanonicalBlob(t, bytes.Repeat([]byte{byte('a' + i)}, 38)) // 60 bytes each
	}

	store, err := OpenStore(dir, Options{
		MaxMemoryBytes: 180, // holds at most 3 objects in memory
		MaxDiskBytes:   300, // holds at most 5 objects on disk
		MaxObjectBytes: 128,
		RecoveryBatch:  32,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Seed initial objects.
	for i := range 5 {
		if _, err := store.PutFrame(ctx, ids[i].TypedID(), frames[i]); err != nil {
			t.Fatal(err)
		}
	}

	// C2: Race concurrent PutFrame, GetFrame, and EvictMemory forcing constant disk + memory eviction.
	const workers = 16
	const iters = 40
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for step := range iters {
				idx := (worker*7 + step) % numObjects
				switch (worker + step) % 4 {
				case 0:
					if _, err := store.PutFrame(ctx, ids[idx].TypedID(), frames[idx]); err != nil {
						t.Errorf("PutFrame(%d): %v", idx, err)
					}
				case 1, 2:
					got, _, err := store.GetFrame(ctx, ids[idx].TypedID())
					if err == nil {
						if !bytes.Equal(got, frames[idx]) {
							t.Errorf("GetFrame(%d) returned mismatched bytes", idx)
						}
					} else if !errors.Is(err, ErrNotFound) {
						t.Errorf("GetFrame(%d) unexpected error: %v", idx, err)
					}
				case 3:
					store.EvictMemory(ids[idx].TypedID())
				}
				st := store.Stats()
				if st.MemoryBytes > 180 || st.DiskBytes > 300 {
					t.Errorf("quota exceeded during race: %+v", st)
				}
			}
		}(w)
	}
	wg.Wait()

	if st := store.Stats(); st.MemoryBytes > 180 || st.DiskBytes > 300 || st.DiskEvictions == 0 || st.MemoryEvictions == 0 {
		t.Fatalf("expected active bounded evictions in both tiers, got %+v", st)
	}

	// Verify disk directory contains no stray temps and exact expected entry count.
	diskEntries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if gotFiles, wantEntries := len(diskEntries)-1, store.Stats().DiskEntries; gotFiles != wantEntries {
		t.Fatalf("disk file count = %d, stats DiskEntries = %d", gotFiles, wantEntries)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.GetFrame(ctx, ids[0].TypedID()); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed GetFrame = %v, want ErrClosed", err)
	}
	if _, err := store.PutFrame(ctx, ids[0].TypedID(), frames[0]); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed PutFrame = %v, want ErrClosed", err)
	}

	// Invalid Options fail closed.
	if _, err := OpenStore("", Options{MaxMemoryBytes: 0, MaxDiskBytes: 0, MaxObjectBytes: 64, RecoveryBatch: 8}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatal("accepted zero-quota store")
	}
	if _, err := OpenStore("", Options{MaxMemoryBytes: 64, MaxDiskBytes: 64, MaxObjectBytes: 64, RecoveryBatch: 8}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatal("accepted disk quota with empty diskDir")
	}
	_ = fmt.Sprint(ids[0])
}
