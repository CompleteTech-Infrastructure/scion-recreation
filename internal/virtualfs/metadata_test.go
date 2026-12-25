package virtualfs

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	objectsv1 "canopy.local/canopy/api/gen/objects/v1"
	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/objectrpc"
	"canopy.local/canopy/internal/storage/treepages"
	"canopy.local/canopy/internal/workspace"
)

type testNoopTreeAuth struct{}

func (testNoopTreeAuth) Authorize(context.Context, derived.TreePageID, string) error { return nil }

type testCountingTreeReader struct {
	mu      sync.Mutex
	inner   derived.TreeCandidateReader
	calls   int
	fetched []derived.TreePageID
}

func (r *testCountingTreeReader) GetCandidate(ctx context.Context, id derived.TreePageID) ([]byte, error) {
	r.mu.Lock()
	r.calls++
	r.fetched = append(r.fetched, id)
	r.mu.Unlock()
	return r.inner.GetCandidate(ctx, id)
}

func (r *testCountingTreeReader) Calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

type testCountingObjectStore struct {
	mu    sync.Mutex
	blobs map[model.BlobID][]byte
	calls int
}

func (s *testCountingObjectStore) OpenObject(_ context.Context, kind objectsv1.ObjectKind, id model.TypedID, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	if kind != objectsv1.ObjectKind_RAW_BLOB {
		return objectrpc.StoredObject{}, objectrpc.ErrObjectNotFound
	}
	bid, err := model.NewBlobID(id)
	if err != nil {
		return objectrpc.StoredObject{}, objectrpc.ErrObjectNotFound
	}
	frame, ok := s.blobs[bid]
	if !ok {
		return objectrpc.StoredObject{}, objectrpc.ErrObjectNotFound
	}
	tid := id
	rawTID, err := tid.MarshalBinary()
	if err != nil {
		return objectrpc.StoredObject{}, err
	}
	digest := tid.Digest()
	return objectrpc.StoredObject{
		Envelope: &objectsv1.ObjectEnvelope{
			EnvelopeVersion:   objectrpc.EnvelopeVersion,
			ObjectKind:        objectsv1.ObjectKind_RAW_BLOB,
			ObjectId:          &objectsv1.TypedObjectId{CanonicalTid: rawTID},
			Codec:             objectsv1.StorageCodec_CODEC_RAW,
			LogicalFrameBytes: uint64(len(frame)),
			LogicalSha256:     digest[:],
			EncodedBytes:      uint64(len(frame)),
		},
		Reader: io.NopCloser(bytes.NewReader(frame)),
	}, nil
}

func (s *testCountingObjectStore) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

type testMapAuthorizer struct {
	denied map[string]bool
}

func (a testMapAuthorizer) AuthorizePath(_ context.Context, p model.Path, _ bool) (bool, error) {
	if a.denied[string(p.Bytes())] {
		return false, nil
	}
	return true, nil
}

type testStaticBlobSizes map[model.BlobID]uint64

func (m testStaticBlobSizes) GetBlobSize(_ context.Context, id model.BlobID) (uint64, bool, error) {
	sz, ok := m[id]
	return sz, ok, nil
}

type testControlledFreshness struct {
	mu            sync.Mutex
	policyVersion uint64
	validUntil    time.Time
	err           error
}

func (f *testControlledFreshness) CheckFreshness(_ context.Context, _ time.Time) (uint64, time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, time.Time{}, f.err
	}
	return f.policyVersion, f.validUntil, nil
}

func (f *testControlledFreshness) Set(ver uint64, validUntil time.Time, err error) {
	f.mu.Lock()
	f.policyVersion = ver
	f.validUntil = validUntil
	f.err = err
	f.mu.Unlock()
}

type testTreeSpec struct {
	path    string
	tag     byte
	payload []byte
}

type testTreeBundle struct {
	root    derived.TreePageID
	staging *treepages.Staging
	blobs   map[model.BlobID][]byte
	sizes   map[model.BlobID]uint64
	entries map[string]model.BlobID
}

func buildTestPersistedTree(t *testing.T, specs []testTreeSpec) testTreeBundle {
	t.Helper()
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "treepages")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := treepages.OpenStaging(dir, treepages.Options{
		MaxStoredBytes:   16 << 20,
		MaxCandidates:    4096,
		MaxConcurrentOps: 64,
		RecoveryBatch:    64,
	}, testNoopTreeAuth{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	for {
		done, err := st.RecoverTemps(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if done {
			break
		}
	}

	emptyFrame, emptyID := derived.EmptyTreePageFrame()
	frames := map[derived.TreePageID][]byte{emptyID: emptyFrame}
	blobs := make(map[model.BlobID][]byte)
	sizes := make(map[model.BlobID]uint64)
	entries := make(map[string]model.BlobID)
	rwBudget := derived.TreeRewriteBudget{
		Pages:      4096,
		ReadBytes:  4096 * derived.MaxTreePageBytes,
		WriteBytes: 4096 * derived.MaxTreePageBytes,
	}

	root := derived.EmptyTreePageID()
	for _, spec := range specs {
		p, err := model.NewPath([]byte(spec.path))
		if err != nil {
			t.Fatalf("path %q: %v", spec.path, err)
		}
		id, err := model.HashBlob(ctx, uint64(len(spec.payload)), bytes.NewReader(spec.payload))
		if err != nil {
			t.Fatal(err)
		}
		var frameBuf bytes.Buffer
		if err := model.EncodeBlob(ctx, &frameBuf, uint64(len(spec.payload)), bytes.NewReader(spec.payload)); err != nil {
			t.Fatal(err)
		}
		blobs[id] = frameBuf.Bytes()
		sizes[id] = uint64(len(spec.payload))
		entries[spec.path] = id

		var added map[derived.TreePageID][]byte
		root, added, err = derived.SetTreeLeaf(ctx, root, frames, p, spec.tag, id, rwBudget)
		if err != nil {
			t.Fatalf("SetTreeLeaf(%s): %v", spec.path, err)
		}
		for pid, pf := range added {
			frames[pid] = pf
		}
	}
	for pid, pf := range frames {
		if _, err := st.Stage(ctx, pid, bytes.NewReader(pf)); err != nil {
			t.Fatal(err)
		}
	}
	return testTreeBundle{
		root:    root,
		staging: st,
		blobs:   blobs,
		sizes:   sizes,
		entries: entries,
	}
}

func makeSparsePrefix(t *testing.T, raw string) model.Path {
	t.Helper()
	p, err := model.NewPath([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func buildFUSEPacket(unique uint64, opcode uint32, nodeid uint64, uid, gid uint32, payload []byte) []byte {
	pkt := make([]byte, fuseInHeaderSize+len(payload))
	le := binary.LittleEndian
	le.PutUint32(pkt[0:4], uint32(len(pkt)))
	le.PutUint32(pkt[4:8], opcode)
	le.PutUint64(pkt[8:16], unique)
	le.PutUint64(pkt[16:24], nodeid)
	le.PutUint32(pkt[24:28], uid)
	le.PutUint32(pkt[28:32], gid)
	le.PutUint32(pkt[32:36], 1000)
	copy(pkt[fuseInHeaderSize:], payload)
	return pkt
}

func parseFUSEOutHeader(t *testing.T, resp []byte) (uint32, int32, uint64, []byte) {
	t.Helper()
	if len(resp) < fuseOutHeaderSize {
		t.Fatalf("response too short: %d", len(resp))
	}
	le := binary.LittleEndian
	length := le.Uint32(resp[0:4])
	if int(length) != len(resp) {
		t.Fatalf("response length mismatch: hdr=%d actual=%d", length, len(resp))
	}
	errno := int32(le.Uint32(resp[4:8]))
	unique := le.Uint64(resp[8:16])
	return length, errno, unique, resp[fuseOutHeaderSize:]
}

func TestVirtualFSMetadataRealLinuxFUSEMount(t *testing.T) {
	bundle := buildTestPersistedTree(t, []testTreeSpec{
		{path: "selected/a.txt", tag: byte(model.SetRegular), payload: []byte("alpha-payload")},
		{path: "selected/exec.sh", tag: byte(model.SetExecutable), payload: []byte("#!/bin/sh\necho hi\n")},
		{path: "selected/dup1.txt", tag: byte(model.SetRegular), payload: []byte("identical-content")},
		{path: "selected/dup2.txt", tag: byte(model.SetRegular), payload: []byte("identical-content")},
		{path: "selected/sub/deep.txt", tag: byte(model.SetRegular), payload: []byte("deep-payload-value")},
		{path: "selected/denied.txt", tag: byte(model.SetRegular), payload: []byte("secret-file")},
		{path: "selected/denied_dir/secret.txt", tag: byte(model.SetRegular), payload: []byte("secret-dir-file")},
		{path: "excluded/skip.txt", tag: byte(model.SetRegular), payload: []byte("excluded-file")},
		{path: "excluded_dir/deep/x.txt", tag: byte(model.SetRegular), payload: []byte("excluded-nested")},
	})

	sel, err := workspace.CompileSparseSelection(1, false, []model.Path{makeSparsePrefix(t, "selected")})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := workspace.NewMemoryTreePageCache(64, 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	treeReader := &testCountingTreeReader{inner: bundle.staging}
	objStore := &testCountingObjectStore{blobs: bundle.blobs}
	now := time.Unix(1700000000, 0).UTC()
	fresh := &testControlledFreshness{policyVersion: 1, validUntil: now.Add(time.Hour)}

	fs, err := NewMetadataFS(MetadataFSConfig{
		Root:       bundle.root,
		Selection:  sel,
		Trees:      treeReader,
		TreeCache:  cache,
		Authorizer: testMapAuthorizer{denied: map[string]bool{"selected/denied.txt": true, "selected/denied_dir": true}},
		BlobSizes:  testStaticBlobSizes(bundle.sizes),
		Objects:    objStore,
		Freshness:  fresh,
		Clock:      func() (time.Time, error) { return now, nil },
		MountTime:  now,
	})
	if err != nil {
		t.Fatal(err)
	}

	mountPoint := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	mounted, err := MountMetadataFS(ctx, mountPoint, fs)
	if err != nil {
		if errors.Is(err, ErrFUSEUnavailable) && os.Getenv("SCION_REQUIRE_FUSE") != "1" {
			t.Skipf("skipping real FUSE kernel mount inside restricted sandbox: %v", err)
		}
		t.Fatalf("MountMetadataFS failed: %v", err)
	}
	unmounted := false
	t.Cleanup(func() {
		if !unmounted {
			closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer closeCancel()
			_ = mounted.Close(closeCtx)
		}
	})

	// C1 & C2: list root and selected directory via OS syscalls without fetching file blobs.
	rootEntries, err := os.ReadDir(mountPoint)
	if err != nil {
		t.Fatalf("ReadDir(root): %v", err)
	}
	if len(rootEntries) != 1 || rootEntries[0].Name() != "selected" || !rootEntries[0].IsDir() {
		t.Fatalf("unexpected root entries: %+v", rootEntries)
	}

	selEntries, err := os.ReadDir(filepath.Join(mountPoint, "selected"))
	if err != nil {
		t.Fatalf("ReadDir(selected): %v", err)
	}
	names := make([]string, 0, len(selEntries))
	for _, e := range selEntries {
		names = append(names, e.Name())
	}
	wantNames := []string{"a.txt", "dup1.txt", "dup2.txt", "exec.sh", "sub"}
	if len(names) != len(wantNames) {
		t.Fatalf("selected entries = %v, want %v", names, wantNames)
	}
	for i := range wantNames {
		if names[i] != wantNames[i] {
			t.Fatalf("selected entries[%d] = %q, want %q (all=%v)", i, names[i], wantNames[i], names)
		}
	}

	infoA, err := os.Lstat(filepath.Join(mountPoint, "selected", "a.txt"))
	if err != nil {
		t.Fatalf("Lstat(a.txt): %v", err)
	}
	if infoA.Mode().Perm() != 0o444 || infoA.Size() != int64(len("alpha-payload")) {
		t.Fatalf("unexpected a.txt stat: mode=%v size=%d", infoA.Mode(), infoA.Size())
	}

	infoExec, err := os.Lstat(filepath.Join(mountPoint, "selected", "exec.sh"))
	if err != nil {
		t.Fatalf("Lstat(exec.sh): %v", err)
	}
	if infoExec.Mode().Perm() != 0o555 {
		t.Fatalf("expected executable mode 0555, got %v", infoExec.Mode().Perm())
	}

	infoDup1, err := os.Lstat(filepath.Join(mountPoint, "selected", "dup1.txt"))
	if err != nil {
		t.Fatal(err)
	}
	infoDup2, err := os.Lstat(filepath.Join(mountPoint, "selected", "dup2.txt"))
	if err != nil {
		t.Fatal(err)
	}
	st1 := infoDup1.Sys().(*syscall.Stat_t)
	st2 := infoDup2.Sys().(*syscall.Stat_t)
	if st1.Ino == st2.Ino {
		t.Fatalf("equal-blob files must have distinct inodes, both got %d", st1.Ino)
	}

	infoDeep, err := os.Stat(filepath.Join(mountPoint, "selected", "sub", "deep.txt"))
	if err != nil {
		t.Fatalf("Stat(sub/deep.txt): %v", err)
	}
	if infoDeep.Size() != int64(len("deep-payload-value")) {
		t.Fatalf("unexpected deep.txt size: %d", infoDeep.Size())
	}

	// Verify real external commands work on the mounted filesystem cleanly.
	out, err := exec.Command("ls", "-la", filepath.Join(mountPoint, "selected")).CombinedOutput()
	if err != nil {
		t.Fatalf("ls -la failed: %v\n%s", err, string(out))
	}

	// C2: denied and excluded paths must be absent and map to ENOENT.
	for _, hidden := range []string{
		filepath.Join(mountPoint, "excluded"),
		filepath.Join(mountPoint, "excluded", "skip.txt"),
		filepath.Join(mountPoint, "excluded_dir", "deep", "x.txt"),
		filepath.Join(mountPoint, "selected", "denied.txt"),
		filepath.Join(mountPoint, "selected", "denied_dir"),
		filepath.Join(mountPoint, "selected", "denied_dir", "secret.txt"),
	} {
		_, err := os.Lstat(hidden)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected ENOENT for %s, got %v", hidden, err)
		}
	}

	c1 := mounted.Counters()
	if c1.BlobFetches != 0 || c1.BlobBytesFetched != 0 || objStore.Calls() != 0 {
		t.Fatalf("metadata operations fetched blobs! counters=%+v objCalls=%d", c1, objStore.Calls())
	}
	if c1.SubtreesPruned == 0 {
		t.Fatalf("expected excluded subtrees to be pruned without traversal: %+v", c1)
	}
	if c1.DeniedOrExcluded == 0 {
		t.Fatalf("expected denied/excluded accesses to be counted: %+v", c1)
	}

	// Second metadata pass with warm TreePageCache must not fetch tree pages or blobs.
	fetchedBefore := c1.TreePagesFetched
	readerCallsBefore := treeReader.Calls()
	if _, err := os.ReadDir(filepath.Join(mountPoint, "selected", "sub")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(mountPoint, "selected", "a.txt")); err != nil {
		t.Fatal(err)
	}
	c2 := mounted.Counters()
	if c2.TreePagesFetched != fetchedBefore || treeReader.Calls() != readerCallsBefore {
		t.Fatalf("warm metadata pass fetched tree pages: before=(%d,%d) after=(%d,%d)", fetchedBefore, readerCallsBefore, c2.TreePagesFetched, treeReader.Calls())
	}
	if c2.BlobFetches != 0 || objStore.Calls() != 0 {
		t.Fatalf("warm metadata pass fetched blobs: counters=%+v objCalls=%d", c2, objStore.Calls())
	}

	// Clean unmount.
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer closeCancel()
	if err := mounted.Close(closeCtx); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	unmounted = true

	afterUnmount, err := os.ReadDir(mountPoint)
	if err != nil {
		t.Fatalf("ReadDir(mountPoint) after unmount: %v", err)
	}
	if len(afterUnmount) != 0 {
		t.Fatalf("expected empty mountpoint dir after unmount, got %d entries", len(afterUnmount))
	}
}

func TestVirtualFSMetadataProtocolIsolationFreshnessAndReads(t *testing.T) {
	bundle := buildTestPersistedTree(t, []testTreeSpec{
		{path: "sel/a.txt", tag: byte(model.SetRegular), payload: []byte("hello-lazy-blob")},
		{path: "sel/dup1.txt", tag: byte(model.SetRegular), payload: []byte("same-bytes")},
		{path: "sel/dup2.txt", tag: byte(model.SetRegular), payload: []byte("same-bytes")},
		{path: "sel/link", tag: byte(model.SetSymlink), payload: []byte("a.txt")},
		{path: "sel/denied.txt", tag: byte(model.SetRegular), payload: []byte("hidden")},
		{path: "excl/x.txt", tag: byte(model.SetRegular), payload: []byte("excluded")},
	})

	sel, err := workspace.CompileSparseSelection(1, false, []model.Path{makeSparsePrefix(t, "sel")})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := workspace.NewMemoryTreePageCache(64, 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	treeReader := &testCountingTreeReader{inner: bundle.staging}
	objStore := &testCountingObjectStore{blobs: bundle.blobs}
	var nowUnix atomic.Int64
	nowUnix.Store(1700000000)
	fresh := &testControlledFreshness{
		policyVersion: 1,
		validUntil:    time.Unix(1700003600, 0).UTC(),
	}

	fs, err := NewMetadataFS(MetadataFSConfig{
		Root:             bundle.root,
		Selection:        sel,
		Trees:            treeReader,
		TreeCache:        cache,
		Authorizer:       testMapAuthorizer{denied: map[string]bool{"sel/denied.txt": true}},
		BlobSizes:        testStaticBlobSizes(bundle.sizes),
		Objects:          objStore,
		AllowContentRead: true,
		Freshness:        fresh,
		Clock:            func() (time.Time, error) { return time.Unix(nowUnix.Load(), 0).UTC(), nil },
		MountTime:        time.Unix(1700000000, 0).UTC(),
		AllowedUID:       1000,
		AllowedGID:       1000,
		HasAllowedIDs:    true,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	le := binary.LittleEndian

	// 1. FUSE_INIT negotiates 7.38 + READDIRPLUS.
	initIn := make([]byte, 16)
	le.PutUint32(initIn[0:4], 7)
	le.PutUint32(initIn[4:8], 38)
	le.PutUint32(initIn[8:12], 131072)
	le.PutUint32(initIn[12:16], fuseDoReaddirplus)
	_, errno, _, initBody := parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(1, fuseOpInit, 0, 1000, 1000, initIn)))
	if errno != 0 || le.Uint32(initBody[0:4]) != 7 || le.Uint32(initBody[4:8]) != 38 {
		t.Fatalf("unexpected INIT response: errno=%d body=%x", errno, initBody)
	}

	// 2. Caller UID isolation (N21) + write/xattr ops return EROFS/EOPNOTSUPP.
	_, errno, _, _ = parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(2, fuseOpLookup, fuseRootID, 2000, 2000, []byte("sel\x00"))))
	if errno != -int32(syscall.ENOENT) {
		t.Fatalf("expected ENOENT for foreign UID, got %d", errno)
	}
	for _, roOp := range []uint32{fuseOpSetattr, fuseOpWrite, fuseOpUnlink, fuseOpMkdir, fuseOpRename, fuseOpCreate, fuseOpFallocate} {
		_, errno, _, _ = parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(3, roOp, fuseRootID, 1000, 1000, make([]byte, 64))))
		if errno != -int32(syscall.EROFS) {
			t.Fatalf("expected EROFS for opcode %d, got %d", roOp, errno)
		}
	}
	_, errno, _, _ = parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(4, fuseOpGetxattr, fuseRootID, 1000, 1000, make([]byte, 8))))
	if errno != -int32(syscall.EOPNOTSUPP) {
		t.Fatalf("expected EOPNOTSUPP for GETXATTR, got %d", errno)
	}

	// 3. LOOKUP sel -> verify zero TTL and positive inode/generation.
	lookup := func(unique, parent uint64, name string) (uint64, uint64, uint64) {
		t.Helper()
		_, errno, _, body := parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(unique, fuseOpLookup, parent, 1000, 1000, append([]byte(name), 0))))
		if errno != 0 {
			t.Fatalf("LOOKUP(%d,%q) failed: errno=%d", parent, name, errno)
		}
		ino := le.Uint64(body[0:8])
		gen := le.Uint64(body[8:16])
		entryValid := le.Uint64(body[16:24])
		attrValid := le.Uint64(body[24:32])
		if entryValid != 0 || attrValid != 0 {
			t.Fatalf("expected zero TTLs, got entryValid=%d attrValid=%d", entryValid, attrValid)
		}
		size := le.Uint64(body[40+8 : 40+16])
		return ino, gen, size
	}

	selIno, _, _ := lookup(5, fuseRootID, "sel")
	dup1Ino, _, _ := lookup(6, selIno, "dup1.txt")
	dup2Ino, _, _ := lookup(7, selIno, "dup2.txt")
	if dup1Ino == dup2Ino {
		t.Fatalf("equal-blob paths reused inode %d", dup1Ino)
	}

	aIno1, aGen1, aSize := lookup(8, selIno, "a.txt")
	if aSize != uint64(len("hello-lazy-blob")) {
		t.Fatalf("unexpected a.txt size=%d", aSize)
	}

	// 4. FORGET + re-LOOKUP preserves monotonic non-reused (ino, gen).
	forgetPayload := make([]byte, 8)
	le.PutUint64(forgetPayload[0:8], 1)
	if resp := fs.HandlePacket(ctx, buildFUSEPacket(9, fuseOpForget, aIno1, 1000, 1000, forgetPayload)); resp != nil {
		t.Fatalf("FORGET should not emit FUSE reply")
	}
	aIno2, aGen2, _ := lookup(10, selIno, "a.txt")
	if aIno2 <= aIno1 || aGen2 <= aGen1 {
		t.Fatalf("inode/generation reused after FORGET: first=(%d,%d) second=(%d,%d)", aIno1, aGen1, aIno2, aGen2)
	}

	// 5. Excluded & denied lookups yield ENOENT with zero blob fetches.
	_, errno, _, _ = parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(11, fuseOpLookup, fuseRootID, 1000, 1000, []byte("excl\x00"))))
	if errno != -int32(syscall.ENOENT) {
		t.Fatalf("expected ENOENT for excluded dir, got %d", errno)
	}
	_, errno, _, _ = parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(12, fuseOpLookup, selIno, 1000, 1000, []byte("denied.txt\x00"))))
	if errno != -int32(syscall.ENOENT) {
		t.Fatalf("expected ENOENT for denied file, got %d", errno)
	}
	if got := fs.Counters(); got.BlobFetches != 0 || objStore.Calls() != 0 {
		t.Fatalf("metadata-only protocol ops triggered blob fetches: %+v objCalls=%d", got, objStore.Calls())
	}

	// 6. OPENDIR -> READDIRPLUS -> policy version bump -> READDIR ESTALE -> RELEASEDIR.
	_, errno, _, odBody := parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(13, fuseOpOpendir, selIno, 1000, 1000, make([]byte, 8))))
	if errno != 0 {
		t.Fatalf("OPENDIR failed: %d", errno)
	}
	dirFH := le.Uint64(odBody[0:8])

	rdIn := make([]byte, 24)
	le.PutUint64(rdIn[0:8], dirFH)
	le.PutUint64(rdIn[8:16], 0)
	le.PutUint32(rdIn[16:20], 4096)
	_, errno, _, rdBody := parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(14, fuseOpReaddirplus, selIno, 1000, 1000, rdIn)))
	if errno != 0 || len(rdBody) == 0 {
		t.Fatalf("READDIRPLUS failed: errno=%d len=%d", errno, len(rdBody))
	}

	fresh.Set(2, time.Unix(1700003600, 0).UTC(), nil)
	le.PutUint64(rdIn[8:16], 1)
	_, errno, _, _ = parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(15, fuseOpReaddir, selIno, 1000, 1000, rdIn)))
	if errno != -int32(syscall.ESTALE) {
		t.Fatalf("expected ESTALE after policy version change on open dir handle, got %d", errno)
	}
	_, errno, _, _ = parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(16, fuseOpReleasedir, selIno, 1000, 1000, rdIn[:16])))
	if errno != 0 {
		t.Fatalf("RELEASEDIR failed: %d", errno)
	}

	// 7. Freshness lease expiry fails closed (now + MaxClockError >= validUntil).
	nowUnix.Store(1700003599) // + 1s default MaxClockError == 1700003600 -> expired
	_, errno, _, _ = parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(17, fuseOpGetattr, selIno, 1000, 1000, make([]byte, 16))))
	if errno == 0 {
		t.Fatalf("expected failure when freshness lease is within clock skew window")
	}
	nowUnix.Store(1700000000)

	// 8. OPEN O_RDONLY does not fetch blob, uses FOPEN_DIRECT_IO; READ lazily fetches once.
	openIn := make([]byte, 8)
	le.PutUint32(openIn[0:4], uint32(os.O_RDONLY))
	_, errno, _, openBody := parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(18, fuseOpOpen, aIno2, 1000, 1000, openIn)))
	if errno != 0 {
		t.Fatalf("OPEN failed: %d", errno)
	}
	fileFH := le.Uint64(openBody[0:8])
	openFlags := le.Uint32(openBody[8:12])
	if openFlags&fuseOpenDirectIO == 0 {
		t.Fatalf("expected FOPEN_DIRECT_IO flag, got %x", openFlags)
	}
	if got := fs.Counters(); got.BlobFetches != 0 || objStore.Calls() != 0 {
		t.Fatalf("OPEN must not fetch blob payload: %+v objCalls=%d", got, objStore.Calls())
	}

	readIn := make([]byte, 24)
	le.PutUint64(readIn[0:8], fileFH)
	le.PutUint64(readIn[8:16], 0)
	le.PutUint32(readIn[16:20], 64)
	_, errno, _, readBody := parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(19, fuseOpRead, aIno2, 1000, 1000, readIn)))
	if errno != 0 || string(readBody) != "hello-lazy-blob" {
		t.Fatalf("READ returned errno=%d body=%q", errno, string(readBody))
	}
	if got := fs.Counters(); got.BlobFetches != 1 || objStore.Calls() != 1 {
		t.Fatalf("expected exactly 1 lazy blob fetch after READ, got counters=%+v objCalls=%d", got, objStore.Calls())
	}

	relIn := make([]byte, 16)
	le.PutUint64(relIn[0:8], fileFH)
	_, errno, _, _ = parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(20, fuseOpRelease, aIno2, 1000, 1000, relIn)))
	if errno != 0 {
		t.Fatalf("RELEASE failed: %d", errno)
	}

	// 9. READLINK fetches symlink target payload lazily.
	linkIno, _, _ := lookup(21, selIno, "link")
	_, errno, _, linkBody := parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(22, fuseOpReadlink, linkIno, 1000, 1000, nil)))
	if errno != 0 || string(linkBody) != "a.txt" {
		t.Fatalf("READLINK returned errno=%d body=%q", errno, string(linkBody))
	}

	// 10. STATFS + ACCESS + concurrent -race lookups.
	_, errno, _, _ = parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(23, fuseOpStatfs, fuseRootID, 1000, 1000, nil)))
	if errno != 0 {
		t.Fatalf("STATFS failed: %d", errno)
	}
	accIn := make([]byte, 8)
	le.PutUint32(accIn[0:4], 4) // R_OK
	_, errno, _, _ = parseFUSEOutHeader(t, fs.HandlePacket(ctx, buildFUSEPacket(24, fuseOpAccess, selIno, 1000, 1000, accIn)))
	if errno != 0 {
		t.Fatalf("ACCESS(R_OK) failed: %d", errno)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_ = fs.HandlePacket(ctx, buildFUSEPacket(uint64(100+idx*10+j), fuseOpLookup, selIno, 1000, 1000, []byte("a.txt\x00")))
				_ = fs.Counters()
			}
		}(i)
	}
	wg.Wait()
}
