//go:build darwin || linux

package cache

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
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
	"google.golang.org/grpc/credentials/insecure"
)

type fakeUpstreamStore struct {
	mu      sync.Mutex
	objects map[model.TypedID]func(ctx context.Context, preferred []objectsv1.StorageCodec) (objectrpc.StoredObject, error)
	calls   atomic.Int64
	inFly   atomic.Int64
	maxFly  atomic.Int64
}

func (u *fakeUpstreamStore) OpenObject(ctx context.Context, _ objectsv1.ObjectKind, id model.TypedID, preferred []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
	u.calls.Add(1)
	cur := u.inFly.Add(1)
	for {
		prev := u.maxFly.Load()
		if cur <= prev || u.maxFly.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer u.inFly.Add(-1)

	u.mu.Lock()
	fn, ok := u.objects[id]
	u.mu.Unlock()
	if !ok {
		return objectrpc.StoredObject{}, objectrpc.ErrObjectNotFound
	}
	return fn(ctx, preferred)
}

func makeTestEnvelope(id model.TypedID, kind objectsv1.ObjectKind, codec objectsv1.StorageCodec, logicalFrame, encoded []byte) *objectsv1.ObjectEnvelope {
	rawID, _ := id.MarshalBinary()
	digest := id.Digest()
	return &objectsv1.ObjectEnvelope{
		EnvelopeVersion:   objectrpc.EnvelopeVersion,
		ObjectId:          &objectsv1.TypedObjectId{CanonicalTid: rawID},
		ObjectKind:        kind,
		Codec:             codec,
		LogicalFrameBytes: uint64(len(logicalFrame)),
		EncodedBytes:      uint64(len(encoded)),
		LogicalSha256:     append([]byte(nil), digest[:]...),
	}
}

func gzipTestBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRegionalCacheVerifiedStreamingAndCodecNegotiation(t *testing.T) {
	ctx := context.Background()
	dir := newPrivateCacheDir(t)

	// Incompressible payload (~1.2 KiB) so both RAW and GZIP stay within MaxExpansionRatio.
	rawPayload := make([]byte, 1200)
	if _, err := rand.Read(rawPayload); err != nil {
		t.Fatal(err)
	}
	blobID, rawFrame := makeCanonicalBlob(t, rawPayload)
	csID, csFrame := makeCanonicalChangeset(t, []byte("regional-changeset-msg"))

	store, err := OpenStore(dir, Options{
		MaxMemoryBytes: 64 << 10,
		MaxDiskBytes:   128 << 10,
		MaxObjectBytes: 64 << 10,
		RecoveryBatch:  64,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	up := &fakeUpstreamStore{
		objects: make(map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error)),
	}
	up.objects[blobID.TypedID()] = func(_ context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
		return objectrpc.StoredObject{
			Envelope: makeTestEnvelope(blobID.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, rawFrame, rawFrame),
			Reader:   io.NopCloser(bytes.NewReader(rawFrame)),
		}, nil
	}
	up.objects[csID.TypedID()] = func(_ context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
		gz := gzipTestBytes(t, csFrame)
		return objectrpc.StoredObject{
			Envelope: makeTestEnvelope(csID.TypedID(), objectsv1.ObjectKind_RAW_CHANGESET, objectsv1.StorageCodec_CODEC_GZIP, csFrame, gz),
			Reader:   io.NopCloser(bytes.NewReader(gz)),
		}, nil
	}

	rc, err := NewRegionalCache(store, up, RegionalConfig{
		MaxObjectBytes:           64 << 10,
		MaxChunkBytes:            256,
		MaxConcurrentMisses:      4,
		MaxWaitersPerMiss:        16,
		MaxTotalPendingWaiters:   32,
		MaxUpstreamRequests:      20,
		MaxUpstreamBytes:         256 << 10,
		MaxInFlightUpstreamBytes: 128 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()

	// 1. Cold miss populates Store and streams bounded verified chunks via StreamEnvelope.
	var gotEnv *objectsv1.ObjectEnvelope
	var assembled []byte
	if err := rc.StreamEnvelope(
		ctx,
		objectsv1.ObjectKind_RAW_BLOB,
		blobID.TypedID(),
		[]objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW},
		func(env *objectsv1.ObjectEnvelope) error {
			gotEnv = env
			return nil
		},
		func(off uint64, chunk []byte) error {
			if off != uint64(len(assembled)) {
				return fmt.Errorf("non-contiguous offset %d != %d", off, len(assembled))
			}
			if len(chunk) == 0 || len(chunk) > 256 {
				return fmt.Errorf("chunk size %d out of bounds", len(chunk))
			}
			assembled = append(assembled, chunk...)
			return nil
		},
	); err != nil {
		t.Fatalf("StreamEnvelope(cold): %v", err)
	}
	if gotEnv == nil || gotEnv.Codec != objectsv1.StorageCodec_CODEC_RAW || !bytes.Equal(assembled, rawFrame) {
		t.Fatalf("stream mismatch: env=%+v len=%d", gotEnv, len(assembled))
	}
	if got := up.calls.Load(); got != 1 {
		t.Fatalf("upstream calls after cold fetch = %d, want 1", got)
	}

	// 2. Evict memory tier; subsequent GZIP-preferred stream MUST hit disk and encode verified GZIP without touching upstream.
	if !store.EvictMemory(blobID.TypedID()) {
		t.Fatal("expected EvictMemory to drop blob")
	}
	gotEnv = nil
	assembled = nil
	if err := rc.StreamEnvelope(
		ctx,
		objectsv1.ObjectKind_RAW_BLOB,
		blobID.TypedID(),
		[]objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_GZIP},
		func(env *objectsv1.ObjectEnvelope) error {
			gotEnv = env
			return nil
		},
		func(off uint64, chunk []byte) error {
			if off != uint64(len(assembled)) {
				return fmt.Errorf("offset %d != %d", off, len(assembled))
			}
			assembled = append(assembled, chunk...)
			return nil
		},
	); err != nil {
		t.Fatalf("StreamEnvelope(disk hit gzip): %v", err)
	}
	if gotEnv == nil || gotEnv.Codec != objectsv1.StorageCodec_CODEC_GZIP {
		t.Fatalf("expected GZIP disk hit, got %+v", gotEnv)
	}
	decoded, err := decodeSingleMemberGZIP(ctx, assembled, uint64(len(rawFrame)))
	if err != nil || !bytes.Equal(decoded, rawFrame) {
		t.Fatalf("gzip stream round-trip failed: err=%v len=%d", err, len(decoded))
	}
	if got := up.calls.Load(); got != 1 {
		t.Fatalf("disk hit touched upstream: calls=%d", got)
	}

	// 3. Upstream GZIP changeset miss populates cache cleanly and rejects corrupt upstream envelopes without caching.
	csStored, err := rc.OpenObject(ctx, objectsv1.ObjectKind_RAW_CHANGESET, csID.TypedID(), nil)
	if err != nil {
		t.Fatalf("OpenObject(changeset): %v", err)
	}
	csBytes, err := io.ReadAll(csStored.Reader)
	_ = csStored.Reader.Close()
	if err != nil || !bytes.Equal(csBytes, csFrame) {
		t.Fatalf("changeset bytes mismatch: err=%v", err)
	}

	// Corrupt upstream cases: bad digest, trailing gzip garbage, gzip expansion bomb.
	badPayloadID, badFrame := makeCanonicalBlob(t, []byte("corrupt-upstream-check"))
	trailingID, trailingFrame := makeCanonicalBlob(t, bytes.Repeat([]byte("R"), 64))
	bombID, bombFrame := makeCanonicalBlob(t, bytes.Repeat([]byte("A"), 4096))

	up.objects[badPayloadID.TypedID()] = func(_ context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
		tampered := bytes.Clone(badFrame)
		tampered[len(tampered)-1] ^= 0xff
		return objectrpc.StoredObject{
			Envelope: makeTestEnvelope(badPayloadID.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, badFrame, badFrame),
			Reader:   io.NopCloser(bytes.NewReader(tampered)),
		}, nil
	}
	up.objects[trailingID.TypedID()] = func(_ context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
		gz := append(gzipTestBytes(t, trailingFrame), 0xde, 0xad)
		return objectrpc.StoredObject{
			Envelope: makeTestEnvelope(trailingID.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_GZIP, trailingFrame, gz),
			Reader:   io.NopCloser(bytes.NewReader(gz)),
		}, nil
	}
	up.objects[bombID.TypedID()] = func(_ context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
		gz := gzipTestBytes(t, bombFrame) // Ratio > 64:1 -> must fail envelope validation.
		return objectrpc.StoredObject{
			Envelope: makeTestEnvelope(bombID.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_GZIP, bombFrame, gz),
			Reader:   io.NopCloser(bytes.NewReader(gz)),
		}, nil
	}

	for _, badID := range []model.TypedID{badPayloadID.TypedID(), trailingID.TypedID(), bombID.TypedID()} {
		if _, err := rc.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, badID, nil); !errors.Is(err, ErrCorruptData) {
			t.Fatalf("expected ErrCorruptData for %s, got %v", badID, err)
		}
		if _, _, err := store.GetFrame(ctx, badID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("corrupt object %s leaked into store: err=%v", badID, err)
		}
	}

	st := rc.Stats()
	if st.Hits != 1 || st.DiskHits != 1 || st.CorruptUpstream != 3 {
		t.Fatalf("unexpected regional stats: %+v", st)
	}
}

func TestRegionalCacheCoalescingAndWaiterCancellation(t *testing.T) {
	ctx := context.Background()
	payload := make([]byte, 512)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	id, frame := makeCanonicalBlob(t, payload)

	store, err := OpenStore("", Options{
		MaxMemoryBytes: 64 << 10,
		MaxObjectBytes: 64 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	entered := make(chan struct{})
	var enteredOnce sync.Once
	release := make(chan struct{})
	up := &fakeUpstreamStore{
		objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
			id.TypedID(): func(fetchCtx context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
				enteredOnce.Do(func() { close(entered) })
				select {
				case <-release:
				case <-fetchCtx.Done():
					return objectrpc.StoredObject{}, fetchCtx.Err()
				}
				return objectrpc.StoredObject{
					Envelope: makeTestEnvelope(id.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, frame, frame),
					Reader:   io.NopCloser(bytes.NewReader(frame)),
				}, nil
			},
		},
	}

	rc, err := NewRegionalCache(store, up, RegionalConfig{
		MaxObjectBytes:           64 << 10,
		MaxChunkBytes:            512,
		MaxConcurrentMisses:      2,
		MaxWaitersPerMiss:        64,
		MaxTotalPendingWaiters:   64,
		MaxUpstreamRequests:      4,
		MaxUpstreamBytes:         64 << 10,
		MaxInFlightUpstreamBytes: 64 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()

	const waiters = 32
	cancelFirst, doCancelFirst := context.WithCancel(ctx)
	var wg sync.WaitGroup
	errs := make(chan error, waiters)

	// Launch first waiter (which will cancel after others join) + 31 more waiters mixing RAW/GZIP.
	waiter0Done := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(waiter0Done)
		_, err := rc.OpenObject(cancelFirst, objectsv1.ObjectKind_RAW_BLOB, id.TypedID(), nil)
		if !errors.Is(err, context.Canceled) {
			errs <- fmt.Errorf("canceled waiter got %v", err)
		}
	}()
	<-entered

	for i := 1; i < waiters; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			prefs := []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW}
			if idx%2 == 1 {
				prefs = []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_GZIP}
			}
			so, err := rc.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, id.TypedID(), prefs)
			if err != nil {
				errs <- err
				return
			}
			defer so.Reader.Close()
			got, err := io.ReadAll(so.Reader)
			if err != nil {
				errs <- err
				return
			}
			if so.Envelope.Codec == objectsv1.StorageCodec_CODEC_GZIP {
				got, err = decodeSingleMemberGZIP(ctx, got, uint64(len(frame)))
				if err != nil {
					errs <- err
					return
				}
			}
			if !bytes.Equal(got, frame) {
				errs <- errors.New("waiter received mismatched frame")
			}
		}(i)
	}

	// Wait for all remaining waiters to coalesce, cancel waiter 0, then release upstream.
	deadline := time.Now().Add(2 * time.Second)
	for rc.Stats().CoalescedHits < waiters-1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	doCancelFirst()
	<-waiter0Done
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	st := rc.Stats()
	if st.UpstreamRequests != 1 || st.CoalescedHits != waiters-1 {
		t.Fatalf("coalescing failed: stats=%+v", st)
	}

	// Verify canceling ALL waiters cancels the underlying fetchCtx cleanly.
	id2, frame2 := makeCanonicalBlob(t, []byte("cancel-all-waiters"))
	entered2 := make(chan struct{})
	canceledUpstream := make(chan struct{})
	up.mu.Lock()
	up.objects[id2.TypedID()] = func(fetchCtx context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
		close(entered2)
		<-fetchCtx.Done()
		close(canceledUpstream)
		return objectrpc.StoredObject{
			Envelope: makeTestEnvelope(id2.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, frame2, frame2),
			Reader:   io.NopCloser(bytes.NewReader(frame2)),
		}, fetchCtx.Err()
	}
	up.mu.Unlock()

	c1, cancel1 := context.WithCancel(ctx)
	c2, cancel2 := context.WithCancel(ctx)
	var wg2 sync.WaitGroup
	wg2.Add(2)
	go func() { defer wg2.Done(); _, _ = rc.OpenObject(c1, objectsv1.ObjectKind_RAW_BLOB, id2.TypedID(), nil) }()
	<-entered2
	go func() { defer wg2.Done(); _, _ = rc.OpenObject(c2, objectsv1.ObjectKind_RAW_BLOB, id2.TypedID(), nil) }()
	deadline2 := time.Now().Add(2 * time.Second)
	for rc.Stats().CoalescedHits < waiters && time.Now().Before(deadline2) {
		time.Sleep(time.Millisecond)
	}
	cancel1()
	cancel2()
	wg2.Wait()
	select {
	case <-canceledUpstream:
	case <-time.After(2 * time.Second):
		t.Fatal("shared upstream fetch was not canceled after all waiters departed")
	}
}

func TestRegionalCacheMissStormAuthorityBudgets(t *testing.T) {
	ctx := context.Background()
	store, err := OpenStore("", Options{
		MaxMemoryBytes: 256 << 10,
		MaxObjectBytes: 64 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var mu sync.Mutex
	now := time.Unix(1_700_000_000, 0).UTC()
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	const stormCount = 40
	ids := make([]model.TypedID, stormCount)
	up := &fakeUpstreamStore{
		objects: make(map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error), stormCount),
	}
	for i := 0; i < stormCount; i++ {
		payload := bytes.Repeat([]byte{byte('a' + (i % 26))}, 100) // 122 bytes per frame
		id, frame := makeCanonicalBlob(t, payload)
		ids[i] = id.TypedID()
		fCopy := frame
		tidCopy := id.TypedID()
		up.objects[tidCopy] = func(_ context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
			time.Sleep(5 * time.Millisecond)
			return objectrpc.StoredObject{
				Envelope: makeTestEnvelope(tidCopy, objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, fCopy, fCopy),
				Reader:   io.NopCloser(bytes.NewReader(fCopy)),
			}, nil
		}
	}

	rc, err := NewRegionalCache(store, up, RegionalConfig{
		MaxObjectBytes:           4096,
		MaxChunkBytes:            1024,
		MaxConcurrentMisses:      3,
		MaxWaitersPerMiss:        4,
		MaxTotalPendingWaiters:   16,
		MaxUpstreamRequests:      6,
		MaxUpstreamBytes:         500, // Allows at most 4 x 122 = 488 bytes per window.
		MaxInFlightUpstreamBytes: 1024,
		BudgetWindow:             10 * time.Second,
		Clock:                    clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()

	var wg sync.WaitGroup
	var okCount, rejectCount atomic.Int64
	for i := 0; i < stormCount; i++ {
		wg.Add(1)
		go func(tid model.TypedID) {
			defer wg.Done()
			so, err := rc.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, tid, nil)
			if err == nil {
				_ = so.Reader.Close()
				okCount.Add(1)
				return
			}
			if errors.Is(err, ErrResourceExhausted) {
				rejectCount.Add(1)
				return
			}
			t.Errorf("unexpected storm error: %v", err)
		}(ids[i])
	}
	wg.Wait()

	st := rc.Stats()
	if maxFly := up.maxFly.Load(); maxFly > 3 {
		t.Fatalf("concurrent upstream misses %d exceeded cap 3", maxFly)
	}
	if st.UpstreamRequests > 6 {
		t.Fatalf("upstream requests %d exceeded budget 6", st.UpstreamRequests)
	}
	if st.UpstreamBytes > 500 {
		t.Fatalf("upstream bytes %d exceeded budget 500", st.UpstreamBytes)
	}
	if okCount.Load() == 0 || rejectCount.Load() == 0 || st.BudgetRejections == 0 {
		t.Fatalf("expected bounded partial success and budget rejections: ok=%d rej=%d stats=%+v", okCount.Load(), rejectCount.Load(), st)
	}

	// Advancing clock past BudgetWindow replenishes authority budget for subsequent requests.
	mu.Lock()
	now = now.Add(11 * time.Second)
	mu.Unlock()
	so, err := rc.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, ids[stormCount-1], nil)
	if err != nil {
		t.Fatalf("expected post-window replenish to succeed, got %v", err)
	}
	_ = so.Reader.Close()
}

type denyAllAuthorizer struct{}

func (denyAllAuthorizer) AuthorizeObject(context.Context, objectsv1.ObjectKind, model.TypedID) error {
	return ErrNotFound
}

func TestRegionalCacheSecurityAuthAndCacheFailureFailClosed(t *testing.T) {
	ctx := context.Background()
	dir := newPrivateCacheDir(t)
	store, err := OpenStore(dir, Options{
		MaxMemoryBytes: 64 << 10,
		MaxDiskBytes:   64 << 10,
		MaxObjectBytes: 64 << 10,
		RecoveryBatch:  32,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	warmMemID, warmMemFrame := makeCanonicalBlob(t, []byte("warm-mem"))
	warmDiskID, warmDiskFrame := makeCanonicalBlob(t, []byte("warm-disk"))
	coldID, coldFrame := makeCanonicalBlob(t, []byte("cold-obj"))
	missingID, _ := makeCanonicalBlob(t, []byte("missing-obj"))

	if _, err := store.PutFrame(ctx, warmMemID.TypedID(), warmMemFrame); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutFrame(ctx, warmDiskID.TypedID(), warmDiskFrame); err != nil {
		t.Fatal(err)
	}
	store.EvictMemory(warmDiskID.TypedID())

	up := &fakeUpstreamStore{
		objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
			coldID.TypedID(): func(_ context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
				return objectrpc.StoredObject{
					Envelope: makeTestEnvelope(coldID.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, coldFrame, coldFrame),
					Reader:   io.NopCloser(bytes.NewReader(coldFrame)),
				}, nil
			},
		},
	}

	// 1. Authorizer denies BEFORE touching cache or upstream identically across warm/cold/missing.
	authRC, err := NewRegionalCache(store, up, RegionalConfig{
		MaxObjectBytes:           64 << 10,
		MaxChunkBytes:            4096,
		MaxConcurrentMisses:      2,
		MaxWaitersPerMiss:        8,
		MaxTotalPendingWaiters:   16,
		MaxUpstreamRequests:      10,
		MaxUpstreamBytes:         64 << 10,
		MaxInFlightUpstreamBytes: 64 << 10,
		Authorizer:               denyAllAuthorizer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tid := range []model.TypedID{warmMemID.TypedID(), warmDiskID.TypedID(), coldID.TypedID(), missingID.TypedID()} {
		_, err := authRC.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, tid, nil)
		if !errors.Is(err, ErrNotFound) || !errors.Is(err, objectrpc.ErrObjectNotFound) {
			t.Fatalf("auth denial mismatch for %s: %v", tid, err)
		}
	}
	if st := authRC.Stats(); st.Hits != 0 || st.Misses != 0 || up.calls.Load() != 0 {
		t.Fatalf("auth denial probed store or upstream: stats=%+v up=%d", st, up.calls.Load())
	}
	_ = authRC.Close()

	// 2. Broken/closed underlying cache tier MUST fail closed without bypassing to upstream.
	rc, err := NewRegionalCache(store, up, RegionalConfig{
		MaxObjectBytes:           64 << 10,
		MaxChunkBytes:            4096,
		MaxConcurrentMisses:      2,
		MaxWaitersPerMiss:        8,
		MaxTotalPendingWaiters:   16,
		MaxUpstreamRequests:      10,
		MaxUpstreamBytes:         64 << 10,
		MaxInFlightUpstreamBytes: 64 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := rc.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, coldID.TypedID(), nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable on closed store, got %v", err)
	}
	if st := rc.Stats(); st.CacheFailures != 1 || up.calls.Load() != 0 {
		t.Fatalf("broken cache bypassed to upstream: stats=%+v up=%d", st, up.calls.Load())
	}
}

type regionalRPCTestAuth struct {
	expiresMS int64
	payload   uint64
}

func (a *regionalRPCTestAuth) AuthorizeReadBatch(_ context.Context, req objectrpc.ReadBatchAuthRequest) (objectrpc.ReadBatchAuthResult, error) {
	items := make([]objectrpc.AuthorizedReadItem, len(req.Wanted))
	for i := range req.Wanted {
		items[i] = objectrpc.AuthorizedReadItem{
			Allowed:             true,
			LogicalPayloadBytes: a.payload,
			ExpiresUnixMillis:   a.expiresMS,
		}
	}
	return objectrpc.ReadBatchAuthResult{
		Lease: objectrpc.StreamLease{
			StreamSessionID: req.ReadContext.StreamSessionId,
			BatchBinding:    req.ReadContext.BatchBinding,
			PolicyVersion:   *req.ReadContext.PolicyVersion,
			EffectiveViewID: req.ReadContext.EffectiveViewId,
			Audience:        []byte("tier-regional"),
			RepositoryID:    [16]byte{1},
			ExpiresMillis:   a.expiresMS,
		},
		Items: items,
	}, nil
}

func (a *regionalRPCTestAuth) ReserveLogicalBytes(_ context.Context, _ objectrpc.StreamLease, _ uint64) (objectrpc.ByteReservation, error) {
	return noopByteRes{}, nil
}

func (a *regionalRPCTestAuth) CheckFreshness(context.Context, objectrpc.StreamLease, uint32, *commonv1.ObjectGrant, int64) error {
	return nil
}

func (a *regionalRPCTestAuth) VerifyCompletionToken(context.Context, objectrpc.StreamLease, uint32, objectsv1.ObjectKind, model.TypedID, uint32, *commonv1.ObjectGrant, []byte, int64) (objectrpc.CompletionStatus, error) {
	return objectrpc.CompletionNotFound, nil
}

func (a *regionalRPCTestAuth) IssueCompletionToken(_ context.Context, _ objectrpc.StreamLease, idx uint32, _ objectsv1.ObjectKind, _ model.TypedID, _ uint32, _ *commonv1.ObjectGrant, _ int64) ([]byte, error) {
	return []byte{byte('t'), byte('0' + idx)}, nil
}

func (a *regionalRPCTestAuth) AuthorizeRange(context.Context, objectrpc.RangeAuthRequest) (objectrpc.AuthorizedRange, error) {
	return objectrpc.AuthorizedRange{}, objectrpc.AuthorityError{Code: objectrpc.AuthorityDenied}
}

type noopByteRes struct{}

func (noopByteRes) CommitOrRelease(uint64) error { return nil }

func TestRegionalCacheEndToEndWithObjectServiceTierRegional(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	pubID, privID, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubSess, privSess, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() (time.Time, error) { return now, nil }
	idRes, err := authz.NewIdentityResolver("canopy-control", map[string]map[string]ed25519.PublicKey{
		"issuer-a": {"key-1": pubID},
	}, clock, func(_ context.Context, _ authz.IdentityClaims) (authz.RevocationState, error) {
		return authz.RevocationActive, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sessVer, err := authz.NewSessionVerifier(idRes, "canopy-control", map[string]map[string]ed25519.PublicKey{
		"session-issuer": {"sess-key-1": pubSess},
	}, clock)
	if err != nil {
		t.Fatal(err)
	}
	claims := authz.IdentityClaims{
		Issuer:        "issuer-a",
		KeyID:         "key-1",
		Subject:       "alice",
		Audience:      "canopy-control",
		Class:         authz.Human,
		NotBeforeUnix: now.Add(-time.Minute).Unix(),
		ExpiresAtUnix: now.Add(time.Hour).Unix(),
	}
	var idTranscript bytes.Buffer
	idTranscript.WriteString("CANOPY\x00INTERNAL-IDENTITY\x00V1\x00")
	for _, s := range []string{claims.Issuer, claims.KeyID, claims.Subject, string(claims.Class), claims.Audience} {
		_ = binary.Write(&idTranscript, binary.BigEndian, uint32(len(s)))
		idTranscript.WriteString(s)
	}
	_ = binary.Write(&idTranscript, binary.BigEndian, claims.NotBeforeUnix)
	_ = binary.Write(&idTranscript, binary.BigEndian, claims.ExpiresAtUnix)
	cred := &authz.IdentityCredential{Claims: claims, Signature: ed25519.Sign(privID, idTranscript.Bytes())}
	credHash, err := authz.IdentityCredentialHash(cred)
	if err != nil {
		t.Fatal(err)
	}
	sClaims := authz.SessionClaims{
		AuthorityIssuer: "session-issuer",
		KeyID:           "sess-key-1",
		Principal:       authz.PrincipalID{Issuer: "issuer-a", Subject: "alice", Class: authz.Human},
		CredentialHash:  credHash,
		Audience:        "canopy-control",
		Tenant:          "tenant-1",
		Repository:      [16]byte{1},
		Session:         [32]byte{2},
		Generation:      1,
		NotBeforeUnix:   now.Add(-time.Minute).Unix(),
		ExpiresAtUnix:   now.Add(50 * time.Minute).Unix(),
	}
	sTranscript, err := authz.SessionTranscript(sClaims)
	if err != nil {
		t.Fatal(err)
	}
	proof := &authz.SessionProof{Version: 1, Claims: sClaims, Signature: ed25519.Sign(privSess, sTranscript)}

	payload := bytes.Repeat([]byte("regional-grpc-stream-"), 500)
	blobID, frame := makeCanonicalBlob(t, payload)

	store, err := OpenStore(newPrivateCacheDir(t), Options{
		MaxMemoryBytes: 64 << 10,
		MaxDiskBytes:   128 << 10,
		MaxObjectBytes: 64 << 10,
		RecoveryBatch:  32,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	up := &fakeUpstreamStore{
		objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
			blobID.TypedID(): func(_ context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
				time.Sleep(15 * time.Millisecond)
				return objectrpc.StoredObject{
					Envelope: makeTestEnvelope(blobID.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, frame, frame),
					Reader:   io.NopCloser(bytes.NewReader(frame)),
				}, nil
			},
		},
	}
	rc, err := NewRegionalCache(store, up, RegionalConfig{
		MaxObjectBytes:           64 << 10,
		MaxChunkBytes:            4096,
		MaxConcurrentMisses:      4,
		MaxWaitersPerMiss:        16,
		MaxTotalPendingWaiters:   32,
		MaxUpstreamRequests:      8,
		MaxUpstreamBytes:         256 << 10,
		MaxInFlightUpstreamBytes: 128 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()

	adm, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		t.Fatal(err)
	}
	gate, err := transport.NewAdmissionGate(transport.GateConfig{Admission: adm, Verifier: sessVer})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := objectrpc.NewObjectService(objectrpc.Config{
		Tier:                    objectrpc.TierRegional,
		ServingAudience:         []byte("tier-regional"),
		UploadAudience:          []byte("authority-upload"),
		SupportedCodecs:         []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW},
		DefaultMaxResponseBytes: objectrpc.MinResponseMessageBytes,
		Clock:                   clock,
	}, objectrpc.Ports{
		Authority: &regionalRPCTestAuth{expiresMS: now.Add(20 * time.Second).UnixMilli(), payload: uint64(len(payload))},
		Objects:   rc,
	})
	if err != nil {
		t.Fatal(err)
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(gate.ServerOptions()...)
	objectsv1.RegisterObjectServiceServer(gate.Registrar(srv), svc)
	go func() { _ = srv.Serve(lis) }()
	defer func() { srv.Stop(); _ = lis.Close() }()

	cc, err := grpc.NewClient("passthrough:///"+lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	client := objectsv1.NewObjectServiceClient(cc)

	authCtx, err := transport.AppendSessionMetadata(context.Background(), cred, proof)
	if err != nil {
		t.Fatal(err)
	}

	rawTID, _ := blobID.TypedID().MarshalBinary()
	callRPC := func(seed byte) error {
		reqID := make([]byte, 16)
		reqID[0] = seed
		view := make([]byte, 32)
		sess := make([]byte, 32)
		sess[0] = seed
		batch := make([]byte, 32)
		pb := make([]byte, 32)
		apiVer := objectrpc.APIVersion
		pv := uint64(0)
		exp := now.Add(20 * time.Second).UnixMilli()
		grantVer := commonv1.GrantVersion_GRANTS_V1
		grantPurp := commonv1.GrantPurpose_READ
		repoBytes := []byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		wanted := []*objectsv1.WantedObject{{
			ObjectId:   &objectsv1.TypedObjectId{CanonicalTid: rawTID},
			ObjectKind: objectsv1.ObjectKind_RAW_BLOB,
			Grant: &commonv1.ObjectGrant{
				OpaqueAuthorityToken:    []byte("reg-tok"),
				ExactScopeBinding:       bytes.Repeat([]byte{7}, 32),
				Audience:                []byte("tier-regional"),
				PolicyVersion:           &pv,
				EffectiveViewId:         view,
				ExpiresUnixMillis:       &exp,
				RepositoryId:            repoBytes,
				PrincipalSessionBinding: pb,
				Version:                 &grantVer,
				Purpose:                 &grantPurp,
			},
		}}
		stream, err := client.GetObjects(authCtx, &objectsv1.GetObjectsRequest{
			Context: &commonv1.ReadContext{
				Request: &commonv1.DiscoveryContext{
					ApiVersion:   &apiVer,
					RepositoryId: repoBytes,
					RequestId:    reqID,
				},
				EffectiveViewId:         view,
				PolicyVersion:           &pv,
				StreamSessionId:         sess,
				BatchBinding:            batch,
				PrincipalSessionBinding: pb,
				Audience:                []byte("tier-regional"),
			},
			Wanted:    wanted,
			Transport: &objectsv1.RequestContext{ApiVersion: objectrpc.APIVersion, RequestId: reqID},
		})
		if err != nil {
			return err
		}
		sum, err := objectrpc.ReceiveObjects(authCtx, stream, wanted, objectrpc.MinResponseMessageBytes, objectrpc.MaxStreamBytes)
		if err != nil {
			return err
		}
		if sum.CompletedCount != 1 || sum.Items[0].Verified == nil || !bytes.Equal(sum.Items[0].Verified.CanonicalFrame, frame) {
			return fmt.Errorf("unexpected stream summary: %+v", sum)
		}
		return nil
	}

	// Concurrent cold gRPC misses coalesce into 1 upstream fetch; subsequent RPC hits cache cleanly.
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := byte(1); i <= 4; i++ {
		wg.Add(1)
		go func(seed byte) {
			defer wg.Done()
			if err := callRPC(seed); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if err := callRPC(9); err != nil {
		t.Fatalf("warm gRPC hit failed: %v", err)
	}
	if got := up.calls.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced upstream call across concurrent + warm gRPC calls, got %d", got)
	}
}

func TestRegionalCacheCoalescedMissesRaceWithClose(t *testing.T) {
	ctx := context.Background()
	for iter := 0; iter < 8; iter++ {
		store, err := OpenStore("", Options{
			MaxMemoryBytes: 64 << 10,
			MaxObjectBytes: 64 << 10,
		})
		if err != nil {
			t.Fatal(err)
		}
		id, frame := makeCanonicalBlob(t, []byte(fmt.Sprintf("close-race-%d", iter)))
		entered := make(chan struct{})
		var enteredOnce sync.Once
		up := &fakeUpstreamStore{
			objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
				id.TypedID(): func(fetchCtx context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
					enteredOnce.Do(func() { close(entered) })
					select {
					case <-fetchCtx.Done():
						return objectrpc.StoredObject{}, fetchCtx.Err()
					case <-time.After(15 * time.Millisecond):
						return objectrpc.StoredObject{
							Envelope: makeTestEnvelope(id.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, frame, frame),
							Reader:   io.NopCloser(bytes.NewReader(frame)),
						}, nil
					}
				},
			},
		}
		rc, err := NewRegionalCache(store, up, RegionalConfig{
			MaxObjectBytes:           64 << 10,
			MaxChunkBytes:            4096,
			MaxConcurrentMisses:      4,
			MaxWaitersPerMiss:        32,
			MaxTotalPendingWaiters:   64,
			MaxUpstreamRequests:      16,
			MaxUpstreamBytes:         64 << 10,
			MaxInFlightUpstreamBytes: 64 << 10,
		})
		if err != nil {
			_ = store.Close()
			t.Fatal(err)
		}

		const callers = 16
		var wg sync.WaitGroup
		wg.Add(callers)
		for g := 0; g < callers; g++ {
			go func() {
				defer wg.Done()
				so, err := rc.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, id.TypedID(), nil)
				if err == nil {
					_, _ = io.ReadAll(so.Reader)
					_ = so.Reader.Close()
				}
			}()
		}
		<-entered
		_ = rc.Close()
		wg.Wait()

		if err := rc.Close(); err != nil {
			_ = store.Close()
			t.Fatalf("iter %d: final Close failed: %v", iter, err)
		}
		rc.mu.Lock()
		leaked := len(rc.inflight) != 0 || rc.totalWaiters != 0 || rc.inFlightMisses != 0 || rc.inFlightBytes != 0
		rc.mu.Unlock()
		if leaked {
			_ = store.Close()
			t.Fatalf("iter %d: leaked inflight state after Close", iter)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
