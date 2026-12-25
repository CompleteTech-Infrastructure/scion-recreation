//go:build darwin || linux

package cache

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	commonv1 "canopy.local/canopy/api/gen/common/v1"
	objectsv1 "canopy.local/canopy/api/gen/objects/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/objectrpc"
	"canopy.local/canopy/internal/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func dialNodeDaemonClient(t *testing.T, sockPath string) objectsv1.ObjectServiceClient {
	t.Helper()
	cc, err := grpc.NewClient(
		"unix://"+sockPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", stringsTrimUnix(addr))
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return objectsv1.NewObjectServiceClient(cc)
}

func stringsTrimUnix(addr string) string {
	if len(addr) > len("unix://") && addr[:7] == "unix://" {
		return addr[7:]
	}
	return addr
}

func makeDaemonEnv(id model.TypedID, kind objectsv1.ObjectKind, codec objectsv1.StorageCodec, rawFrame, encoded []byte) *objectsv1.ObjectEnvelope {
	raw, _ := id.MarshalBinary()
	dig := id.Digest()
	return &objectsv1.ObjectEnvelope{
		EnvelopeVersion:   objectrpc.EnvelopeVersion,
		Codec:             codec,
		ObjectKind:        kind,
		ObjectId:          &objectsv1.TypedObjectId{CanonicalTid: raw},
		LogicalFrameBytes: uint64(len(rawFrame)),
		LogicalSha256:     dig[:],
		EncodedBytes:      uint64(len(encoded)),
	}
}

func TestNodeDaemonReuseAcrossConcurrentJobsAndRestartWithBoundedDisk(t *testing.T) {
	ctx := context.Background()
	cacheDir, sockDir := shortNodeDirs(t)

	clock := &atomic.Int64{}
	clock.Store(1700000000)
	nowFn := func() (time.Time, error) { return time.Unix(clock.Load(), 0).UTC(), nil }
	repo := [16]byte{0xaa, 0xbb, 2}

	ns, verifier := newNodeSigner(t, clock)
	adm, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		t.Fatal(err)
	}
	gate, err := transport.NewAdmissionGate(transport.GateConfig{Admission: adm, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}

	b1, f1 := makeNodeCanonicalBlob(t, bytes.Repeat([]byte("A"), 100)) // 122 bytes
	b2, f2 := makeNodeCanonicalBlob(t, bytes.Repeat([]byte("B"), 100)) // 122 bytes
	b3, f3 := makeNodeCanonicalBlob(t, bytes.Repeat([]byte("C"), 100)) // 122 bytes
	b4, f4 := makeNodeCanonicalBlob(t, bytes.Repeat([]byte("D"), 100)) // 122 bytes
	secretID, _ := makeNodeCanonicalBlob(t, []byte("forbidden-secret"))

	auth := &nodeTestAuthPort{
		repoID:    repo,
		audience:  []byte("node-a"),
		expiresMS: (clock.Load() + 600) * 1000,
		allowIDs: map[model.TypedID]uint64{
			b1.TypedID(): 100,
			b2.TypedID(): 100,
			b3.TypedID(): 100,
			b4.TypedID(): 100,
		},
	}

	upstream := &nodeTestUpstream{
		objs: map[model.TypedID][]byte{
			b1.TypedID(): f1,
			b2.TypedID(): f2,
			b3.TypedID(): f3,
			b4.TypedID(): f4,
		},
	}

	var curPeer atomic.Uint32
	curPeer.Store(2001)
	peerFn := func(net.Conn) (PeerCredentials, error) {
		uid := curPeer.Load()
		return PeerCredentials{UID: uid, GID: uid, PID: int32(uid), HasPID: true}, nil
	}

	openDaemon := func(maxDisk uint64, withUpstream bool) (*NodeDaemon, error) {
		cfg := NodeDaemonConfig{
			CacheDir: cacheDir,
			StoreOptions: Options{
				MaxMemoryBytes: 512,
				MaxDiskBytes:   maxDisk,
				MaxObjectBytes: 512,
				RecoveryBatch:  64,
			},
			SocketDir:            sockDir,
			SocketName:           "daemon.sock",
			SocketDirMode:        0710,
			SocketMode:           0660,
			AllowedPeerUIDs:      []uint32{2001, 2002},
			RequireSessionHandle: true,
			Quota:                DefaultSessionQuota(),
			Clock:                nowFn,
			ObjectConfig: objectrpc.Config{
				Tier:            objectrpc.TierNode,
				ServingAudience: []byte("node-a"),
				UploadAudience:  []byte("authority-upload"),
				MaxClockError:   500 * time.Millisecond,
				Clock:           nowFn,
			},
			Authority:      auth,
			Gate:           gate,
			Verifier:       verifier,
			peerCredReader: peerFn,
		}
		if withUpstream {
			cfg.RegionalUpstreams = []UpstreamEndpoint{{
				ID:          "regional-1",
				Tier:        objectrpc.TierRegional,
				Store:       upstream,
				MaxInFlight: 8,
			}}
		}
		return OpenNodeDaemon(cfg)
	}

	d1, err := openDaemon(380, true) // Fits at most 3 x 122 = 366 bytes on disk.
	if err != nil {
		t.Fatalf("OpenNodeDaemon d1: %v", err)
	}

	// Exclusive cache directory flock rejects a concurrent second daemon instance.
	if dDup, err := openDaemon(380, false); !errors.Is(err, ErrBusy) {
		if dDup != nil {
			_ = dDup.Close()
		}
		_ = d1.Close()
		t.Fatalf("duplicate OpenNodeDaemon = %v, want ErrBusy", err)
	}

	sessA := [32]byte{0x11}
	sessB := [32]byte{0x22}
	credA, proofA := ns.makeSession(t, "job-a", repo, sessA, clock.Load()-10, clock.Load()+600)
	credB, proofB := ns.makeSession(t, "job-b", repo, sessB, clock.Load()-10, clock.Load()+600)
	vsA, err := verifier.VerifySession(ctx, credA, proofA)
	if err != nil {
		t.Fatal(err)
	}
	vsB, err := verifier.VerifySession(ctx, credB, proofB)
	if err != nil {
		t.Fatal(err)
	}

	hA, err := d1.RegisterSessionHandle(ctx, PeerCredentials{UID: 2001, GID: 2001, PID: 2001, HasPID: true}, vsA)
	if err != nil {
		t.Fatal(err)
	}
	curPeer.Store(2001)
	clientA := dialNodeDaemonClient(t, d1.SocketPath())
	callCtxA, err := transport.AppendSessionMetadata(AppendHandleMetadata(ctx, hA), credA, proofA)
	if err != nil {
		t.Fatal(err)
	}
	// Trigger conn handshake for A before switching curPeer for B.
	if got, code := readNodeWholeObject(t, clientA, callCtxA, makeNodeReadContext(repo, sessA, 0), b1, makeNodeGrant(repo, sessA, 0, auth.expiresMS, "ga1")); code != objectsv1.ErrorCode_ERROR_UNSPECIFIED || !bytes.Equal(got, f1) {
		t.Fatalf("job A b1 failed: code=%v len=%d", code, len(got))
	}

	hB, err := d1.RegisterSessionHandle(ctx, PeerCredentials{UID: 2002, GID: 2002, PID: 2002, HasPID: true}, vsB)
	if err != nil {
		t.Fatal(err)
	}
	curPeer.Store(2002)
	clientB := dialNodeDaemonClient(t, d1.SocketPath())
	callCtxB, err := transport.AppendSessionMetadata(AppendHandleMetadata(ctx, hB), credB, proofB)
	if err != nil {
		t.Fatal(err)
	}

	// Job B reuses b1 cached by Job A without additional regional upstream fetch.
	if got, code := readNodeWholeObject(t, clientB, callCtxB, makeNodeReadContext(repo, sessB, 0), b1, makeNodeGrant(repo, sessB, 0, auth.expiresMS, "gb1")); code != objectsv1.ErrorCode_ERROR_UNSPECIFIED || !bytes.Equal(got, f1) {
		t.Fatalf("job B b1 reuse failed: code=%v", code)
	}
	if upstream.calls.Load() != 1 {
		t.Fatalf("expected 1 upstream call for shared b1, got %d", upstream.calls.Load())
	}

	// Fetch b2, b3, b4 -> bounded LRU disk evicts b1 while capping DiskBytes <= 380.
	for _, tc := range []struct {
		id model.BlobID
		fr []byte
	}{{b2, f2}, {b3, f3}, {b4, f4}} {
		if got, code := readNodeWholeObject(t, clientB, callCtxB, makeNodeReadContext(repo, sessB, 0), tc.id, makeNodeGrant(repo, sessB, 0, auth.expiresMS, "gb")); code != objectsv1.ErrorCode_ERROR_UNSPECIFIED || !bytes.Equal(got, tc.fr) {
			t.Fatalf("job B fetch %v failed: code=%v", tc.id, code)
		}
	}
	st1 := d1.Stats()
	if st1.Cache.DiskBytes > 380 || st1.Cache.DiskEvictions == 0 {
		t.Fatalf("expected bounded disk eviction <= 380, got stats=%+v", st1.Cache)
	}
	if err := d1.Close(); err != nil {
		t.Fatalf("d1.Close: %v", err)
	}

	// Restart daemon with tighter MaxDiskBytes=250 (fits 2 x 122 = 244 bytes) and NO upstream.
	d2, err := openDaemon(250, false)
	if err != nil {
		t.Fatalf("OpenNodeDaemon d2 restart: %v", err)
	}
	defer d2.Close()

	st2 := d2.Stats()
	if st2.Cache.DiskBytes > 250 || st2.Cache.DiskEntries != 2 {
		t.Fatalf("restart did not bound disk state to <= 250 (2 entries): %+v", st2.Cache)
	}

	// Old handle hA from daemon d1 MUST be rejected by restarted daemon d2.
	curPeer.Store(2001)
	clientA2 := dialNodeDaemonClient(t, d2.SocketPath())
	streamOld, err := clientA2.GetObjects(callCtxA, &objectsv1.GetObjectsRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: objectrpc.APIVersion, RequestId: []byte("0123456789abcdef")},
		Context:   makeNodeReadContext(repo, sessA, 0),
		Wanted: []*objectsv1.WantedObject{{
			ObjectKind: objectsv1.ObjectKind_RAW_BLOB,
			ObjectId:   &objectsv1.TypedObjectId{CanonicalTid: func() []byte { r, _ := b3.TypedID().MarshalBinary(); return r }()},
			Grant:      makeNodeGrant(repo, sessA, 0, auth.expiresMS, "ga2"),
		}},
	})
	if err == nil {
		_, err = streamOld.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("stale pre-restart handle accepted: err=%v", err)
	}

	// New handle on restarted daemon d2 serves persisted b3 & b4 cleanly without upstream,
	// while denying unauthorized secretID with zero object bytes.
	sessC := [32]byte{0x33}
	credC, proofC := ns.makeSession(t, "job-c", repo, sessC, clock.Load()-10, clock.Load()+600)
	vsC, err := verifier.VerifySession(ctx, credC, proofC)
	if err != nil {
		t.Fatal(err)
	}
	hC, err := d2.RegisterSessionHandle(ctx, PeerCredentials{UID: 2001, GID: 2001, PID: 2001, HasPID: true}, vsC)
	if err != nil {
		t.Fatal(err)
	}
	callCtxC, err := transport.AppendSessionMetadata(AppendHandleMetadata(ctx, hC), credC, proofC)
	if err != nil {
		t.Fatal(err)
	}
	var postRestartHits, postRestartMisses int
	for _, tc := range []struct {
		id model.BlobID
		fr []byte
	}{{b2, f2}, {b3, f3}, {b4, f4}} {
		got, code := readNodeWholeObject(t, clientA2, callCtxC, makeNodeReadContext(repo, sessC, 0), tc.id, makeNodeGrant(repo, sessC, 0, auth.expiresMS, "gc"))
		switch code {
		case objectsv1.ErrorCode_ERROR_UNSPECIFIED:
			if !bytes.Equal(got, tc.fr) {
				t.Fatalf("post-restart %v payload mismatch", tc.id)
			}
			postRestartHits++
		case objectsv1.ErrorCode_NOT_FOUND:
			postRestartMisses++
		default:
			t.Fatalf("unexpected post-restart code for %v: %v", tc.id, code)
		}
	}
	if postRestartHits != 2 || postRestartMisses != 1 {
		t.Fatalf("expected 2 surviving disk objects and 1 bound-evicted miss, got hits=%d misses=%d", postRestartHits, postRestartMisses)
	}
	if got, code := readNodeWholeObject(t, clientA2, callCtxC, makeNodeReadContext(repo, sessC, 0), secretID, makeNodeGrant(repo, sessC, 0, auth.expiresMS, "gsec")); code != objectsv1.ErrorCode_NOT_FOUND || len(got) != 0 {
		t.Fatalf("unauthorized read returned code=%v bytes=%d", code, len(got))
	}
}

func TestNodeDaemonConcurrentJobsExpiredHandlesCorruptDiskAndRestart(t *testing.T) {
	ctx := context.Background()
	cacheDir, sockDir := shortNodeDirs(t)

	clock := &atomic.Int64{}
	clock.Store(1700000000)
	nowFn := func() (time.Time, error) { return time.Unix(clock.Load(), 0).UTC(), nil }
	repo := [16]byte{0xcc, 0xdd, 3}

	ns, verifier := newNodeSigner(t, clock)
	adm, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		t.Fatal(err)
	}
	gate, err := transport.NewAdmissionGate(transport.GateConfig{Admission: adm, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}

	bOK, fOK := makeNodeCanonicalBlob(t, bytes.Repeat([]byte("V"), 200))
	bBad, fBad := makeNodeCanonicalBlob(t, bytes.Repeat([]byte("X"), 200))

	auth := &nodeTestAuthPort{
		repoID:    repo,
		audience:  []byte("node-a"),
		expiresMS: (clock.Load() + 600) * 1000,
		allowIDs: map[model.TypedID]uint64{
			bOK.TypedID():  200,
			bBad.TypedID(): 200,
		},
	}

	slowEntered := make(chan struct{})
	var enteredOnce sync.Once
	releaseUpstream := make(chan struct{})
	var upCalls atomic.Int64
	coUpstream := &fakeUpstreamStore{
		objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
			bOK.TypedID(): func(fetchCtx context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
				upCalls.Add(1)
				enteredOnce.Do(func() { close(slowEntered) })
				select {
				case <-releaseUpstream:
				case <-fetchCtx.Done():
					return objectrpc.StoredObject{}, fetchCtx.Err()
				}
				return objectrpc.StoredObject{
					Envelope: makeDaemonEnv(bOK.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, fOK, fOK),
					Reader:   io.NopCloser(bytes.NewReader(fOK)),
				}, nil
			},
			bBad.TypedID(): func(_ context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
				upCalls.Add(1)
				return objectrpc.StoredObject{
					Envelope: makeDaemonEnv(bBad.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, fBad, fBad),
					Reader:   io.NopCloser(bytes.NewReader(fBad)),
				}, nil
			},
		},
	}

	peerFn := func(net.Conn) (PeerCredentials, error) {
		return PeerCredentials{UID: 3001, GID: 3001, PID: 3001, HasPID: true}, nil
	}

	openDaemon := func(withUpstream bool) *NodeDaemon {
		cfg := NodeDaemonConfig{
			CacheDir: cacheDir,
			StoreOptions: Options{
				MaxMemoryBytes: 64 << 10,
				MaxDiskBytes:   64 << 10,
				MaxObjectBytes: 64 << 10,
				RecoveryBatch:  64,
			},
			SocketDir:            sockDir,
			SocketName:           "daemon2.sock",
			SocketDirMode:        0710,
			SocketMode:           0660,
			AllowedPeerUIDs:      []uint32{3001},
			RequireSessionHandle: true,
			Quota:                DefaultSessionQuota(),
			Clock:                nowFn,
			ObjectConfig: objectrpc.Config{
				Tier:            objectrpc.TierNode,
				ServingAudience: []byte("node-a"),
				UploadAudience:  []byte("authority-upload"),
				MaxClockError:   500 * time.Millisecond,
				Clock:           nowFn,
			},
			Authority:      auth,
			Gate:           gate,
			Verifier:       verifier,
			peerCredReader: peerFn,
		}
		if withUpstream {
			cfg.RegionalUpstreams = []UpstreamEndpoint{{
				ID:          "regional-1",
				Tier:        objectrpc.TierRegional,
				Store:       coUpstream,
				MaxInFlight: 8,
			}}
		}
		d, err := OpenNodeDaemon(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}

	d1 := openDaemon(true)

	// 8 concurrent permitted jobs miss on bOK simultaneously -> coalesced into 1 upstream fetch.
	const jobs = 8
	clients := make([]objectsv1.ObjectServiceClient, jobs)
	callCtxs := make([]context.Context, jobs)
	readCtxs := make([]*commonv1.ReadContext, jobs)
	grants := make([]*commonv1.ObjectGrant, jobs)
	handles := make([]string, jobs)
	proofHashes := make([][32]byte, jobs)
	for i := 0; i < jobs; i++ {
		var sess [32]byte
		sess[0] = byte(i + 1)
		cred, proof := ns.makeSession(t, fmt.Sprintf("job-%d", i), repo, sess, clock.Load()-10, clock.Load()+60)
		vs, err := verifier.VerifySession(ctx, cred, proof)
		if err != nil {
			t.Fatal(err)
		}
		proofHashes[i] = vs.ProofHash()
		h, err := d1.RegisterSessionHandle(ctx, PeerCredentials{UID: 3001, GID: 3001, PID: 3001, HasPID: true}, vs)
		if err != nil {
			t.Fatal(err)
		}
		handles[i] = h
		cctx, err := transport.AppendSessionMetadata(AppendHandleMetadata(ctx, h), cred, proof)
		if err != nil {
			t.Fatal(err)
		}
		clients[i] = dialNodeDaemonClient(t, d1.SocketPath())
		callCtxs[i] = cctx
		readCtxs[i] = makeNodeReadContext(repo, sess, 0)
		grants[i] = makeNodeGrant(repo, sess, 0, auth.expiresMS, fmt.Sprintf("g-%d", i))
	}

	var wg sync.WaitGroup
	errs := make(chan error, jobs)
	for i := 0; i < jobs; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			got, code := readNodeWholeObject(t, clients[idx], callCtxs[idx], readCtxs[idx], bOK, grants[idx])
			if code != objectsv1.ErrorCode_ERROR_UNSPECIFIED || !bytes.Equal(got, fOK) {
				errs <- fmt.Errorf("concurrent job %d mismatch: code=%v len=%d", idx, code, len(got))
			}
		}(i)
	}
	<-slowEntered
	close(releaseUpstream)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if upCalls.Load() != 1 {
		t.Fatalf("expected 1 coalesced regional fetch across %d concurrent jobs, got %d", jobs, upCalls.Load())
	}

	// Populate bBad onto disk as well, then test handle revocation and handle expiry.
	if got, code := readNodeWholeObject(t, clients[0], callCtxs[0], readCtxs[0], bBad, grants[0]); code != objectsv1.ErrorCode_ERROR_UNSPECIFIED || !bytes.Equal(got, fBad) {
		t.Fatalf("populate bBad failed: code=%v", code)
	}

	d1.RevokeHandle(handles[1])
	rawOK, _ := bOK.TypedID().MarshalBinary()
	revStream, err := clients[1].GetObjects(callCtxs[1], &objectsv1.GetObjectsRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: objectrpc.APIVersion, RequestId: []byte("0123456789abcdef")},
		Context:   readCtxs[1],
		Wanted: []*objectsv1.WantedObject{{
			ObjectKind: objectsv1.ObjectKind_RAW_BLOB,
			ObjectId:   &objectsv1.TypedObjectId{CanonicalTid: rawOK},
			Grant:      grants[1],
		}},
	})
	if err == nil {
		_, err = revStream.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked handle succeeded: err=%v", err)
	}

	// Advance clock past session/handle expiry (60s) -> remaining active connection/handle fails.
	clock.Add(61)
	expStream, err := clients[0].GetObjects(callCtxs[0], &objectsv1.GetObjectsRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: objectrpc.APIVersion, RequestId: []byte("0123456789abcdef")},
		Context:   readCtxs[0],
		Wanted: []*objectsv1.WantedObject{{
			ObjectKind: objectsv1.ObjectKind_RAW_BLOB,
			ObjectId:   &objectsv1.TypedObjectId{CanonicalTid: rawOK},
			Grant:      grants[0],
		}},
	})
	if err == nil {
		_, err = expStream.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expired handle succeeded: err=%v", err)
	}
	if err := d1.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate crash junk and disk corruption before daemon restart:
	// corrupt bBad's disk file bytes in place (same byte length, mode 0400) and plant stray junk.
	if err := os.WriteFile(filepath.Join(cacheDir, "stray-untrusted"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, ".staging", "0123456789abcdef0123456789abcdef.tmp"), []byte("tmp"), 0400); err != nil {
		t.Fatal(err)
	}
	rawBadPrefix, _ := bBad.TypedID().MarshalBinary()
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	tampered := false
	for _, e := range entries {
		name := e.Name()
		if len(name) > len(diskFilePrefix) && bytes.Contains([]byte(name), []byte(fmt.Sprintf("%x", rawBadPrefix))) {
			p := filepath.Join(cacheDir, name)
			_ = os.Chmod(p, 0600)
			data, rerr := os.ReadFile(p)
			if rerr != nil {
				t.Fatal(rerr)
			}
			data[len(data)-1] ^= 0xff
			if werr := os.WriteFile(p, data, 0400); werr != nil {
				t.Fatal(werr)
			}
			_ = os.Chmod(p, 0400)
			tampered = true
		}
	}
	if !tampered {
		t.Fatal("failed to locate bBad disk file for corruption test")
	}

	d2 := openDaemon(false)
	defer d2.Close()

	// Fresh session after restart reads valid bOK cleanly, while corrupted bBad fails
	// CORRUPT_DATA and is quarantined (never serves corrupt bytes).
	var sessNew [32]byte
	sessNew[0] = 0x77
	credN, proofN := ns.makeSession(t, "job-new", repo, sessNew, clock.Load()-10, clock.Load()+600)
	vsN, err := verifier.VerifySession(ctx, credN, proofN)
	if err != nil {
		t.Fatal(err)
	}
	hN, err := d2.RegisterSessionHandle(ctx, PeerCredentials{UID: 3001, GID: 3001, PID: 3001, HasPID: true}, vsN)
	if err != nil {
		t.Fatal(err)
	}
	cctxN, err := transport.AppendSessionMetadata(AppendHandleMetadata(ctx, hN), credN, proofN)
	if err != nil {
		t.Fatal(err)
	}
	clientN := dialNodeDaemonClient(t, d2.SocketPath())
	rcN := makeNodeReadContext(repo, sessNew, 0)

	if got, code := readNodeWholeObject(t, clientN, cctxN, rcN, bOK, makeNodeGrant(repo, sessNew, 0, (clock.Load()+600)*1000, "gn1")); code != objectsv1.ErrorCode_ERROR_UNSPECIFIED || !bytes.Equal(got, fOK) {
		t.Fatalf("post-restart valid object failed: code=%v", code)
	}
	auth.mu.Lock()
	auth.expiresMS = (clock.Load() + 600) * 1000
	auth.mu.Unlock()
	if got, code := readNodeWholeObject(t, clientN, cctxN, rcN, bBad, makeNodeGrant(repo, sessNew, 0, (clock.Load()+600)*1000, "gn2")); code != objectsv1.ErrorCode_CORRUPT_DATA || len(got) != 0 {
		t.Fatalf("corrupt disk entry did not fail CORRUPT_DATA: code=%v bytes=%d", code, len(got))
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "stray-untrusted")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stray file survived daemon restart recovery: %v", err)
	}
}

func TestNodeDaemonRejectsAuthorityBypassAndVerifiesGZIPUpstream(t *testing.T) {
	ctx := context.Background()
	cacheDir, sockDir := shortNodeDirs(t)

	clock := &atomic.Int64{}
	clock.Store(1700000000)
	nowFn := func() (time.Time, error) { return time.Unix(clock.Load(), 0).UTC(), nil }
	repo := [16]byte{0xee, 0xff, 4}

	ns, verifier := newNodeSigner(t, clock)
	adm, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		t.Fatal(err)
	}
	gate, err := transport.NewAdmissionGate(transport.GateConfig{Admission: adm, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}

	payload := make([]byte, 1200)
	for i := range payload {
		payload[i] = byte((i * 37) ^ (i >> 3))
	}
	bGZ, fGZ := makeNodeCanonicalBlob(t, payload)
	bCorrupt, fCorrupt := makeNodeCanonicalBlob(t, []byte("corrupt-upstream-blob"))
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(fGZ)
	_ = gw.Close()
	gzBytes := gzBuf.Bytes()

	auth := &nodeTestAuthPort{
		repoID:    repo,
		audience:  []byte("node-a"),
		expiresMS: (clock.Load() + 600) * 1000,
		allowIDs: map[model.TypedID]uint64{
			bGZ.TypedID():      uint64(len(payload)),
			bCorrupt.TypedID(): uint64(len("corrupt-upstream-blob")),
		},
	}

	up := &fakeUpstreamStore{
		objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
			bGZ.TypedID(): func(_ context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
				return objectrpc.StoredObject{
					Envelope: makeDaemonEnv(bGZ.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_GZIP, fGZ, gzBytes),
					Reader:   io.NopCloser(bytes.NewReader(gzBytes)),
				}, nil
			},
			bCorrupt.TypedID(): func(_ context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
				tampered := bytes.Clone(fCorrupt)
				tampered[len(tampered)-1] ^= 0x01
				return objectrpc.StoredObject{
					Envelope: makeDaemonEnv(bCorrupt.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, fCorrupt, fCorrupt),
					Reader:   io.NopCloser(bytes.NewReader(tampered)),
				}, nil
			},
		},
	}

	peerFn := func(net.Conn) (PeerCredentials, error) {
		return PeerCredentials{UID: 4001, GID: 4001, PID: 4001, HasPID: true}, nil
	}

	baseCfg := NodeDaemonConfig{
		CacheDir: cacheDir,
		StoreOptions: Options{
			MaxMemoryBytes: 64 << 10,
			MaxDiskBytes:   64 << 10,
			MaxObjectBytes: 64 << 10,
			RecoveryBatch:  64,
		},
		SocketDir:            sockDir,
		SocketName:           "daemon3.sock",
		SocketDirMode:        0710,
		SocketMode:           0660,
		AllowedPeerUIDs:      []uint32{4001},
		RequireSessionHandle: true,
		Quota:                DefaultSessionQuota(),
		Clock:                nowFn,
		ObjectConfig: objectrpc.Config{
			Tier:            objectrpc.TierNode,
			ServingAudience: []byte("node-a"),
			UploadAudience:  []byte("authority-upload"),
			SupportedCodecs: []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW, objectsv1.StorageCodec_CODEC_GZIP},
			MaxClockError:   500 * time.Millisecond,
			Clock:           nowFn,
		},
		Authority:      auth,
		Gate:           gate,
		Verifier:       verifier,
		peerCredReader: peerFn,
	}

	// Direct node -> authority edge MUST fail closed with ErrTopologyDenied.
	badCfg := baseCfg
	badCfg.RegionalUpstreams = []UpstreamEndpoint{{
		ID:          "direct-auth",
		Tier:        objectrpc.TierAuthority,
		Store:       up,
		MaxInFlight: 4,
	}}
	if _, err := OpenNodeDaemon(badCfg); !errors.Is(err, ErrTopologyDenied) {
		t.Fatalf("expected ErrTopologyDenied for TierAuthority upstream, got %v", err)
	}

	baseCfg.RegionalUpstreams = []UpstreamEndpoint{{
		ID:          "regional-1",
		Tier:        objectrpc.TierRegional,
		Store:       up,
		MaxInFlight: 4,
	}}
	d, err := OpenNodeDaemon(baseCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	var sess [32]byte
	sess[0] = 0x55
	cred, proof := ns.makeSession(t, "job-gz", repo, sess, clock.Load()-10, clock.Load()+600)
	vs, err := verifier.VerifySession(ctx, cred, proof)
	if err != nil {
		t.Fatal(err)
	}
	h, err := d.RegisterSessionHandle(ctx, PeerCredentials{UID: 4001, GID: 4001, PID: 4001, HasPID: true}, vs)
	if err != nil {
		t.Fatal(err)
	}
	cctx, err := transport.AppendSessionMetadata(AppendHandleMetadata(ctx, h), cred, proof)
	if err != nil {
		t.Fatal(err)
	}
	client := dialNodeDaemonClient(t, d.SocketPath())
	rc := makeNodeReadContext(repo, sess, 0)

	if got, code := readNodeWholeObject(t, client, cctx, rc, bGZ, makeNodeGrant(repo, sess, 0, auth.expiresMS, "ggz")); code != objectsv1.ErrorCode_ERROR_UNSPECIFIED || !bytes.Equal(got, fGZ) {
		t.Fatalf("gzip upstream object failed: code=%v len=%d", code, len(got))
	}
	if got, code := readNodeWholeObject(t, client, cctx, rc, bCorrupt, makeNodeGrant(repo, sess, 0, auth.expiresMS, "gbad")); code != objectsv1.ErrorCode_CORRUPT_DATA || len(got) != 0 {
		t.Fatalf("corrupt upstream object not rejected: code=%v len=%d", code, len(got))
	}
	st := d.Stats()
	if st.ReadThroughStored != 1 || st.ReadThroughCorrupt != 1 {
		t.Fatalf("unexpected daemon read-through stats: %+v", st)
	}
}
