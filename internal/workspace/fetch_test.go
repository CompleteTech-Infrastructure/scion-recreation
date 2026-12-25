//go:build darwin || linux

package workspace

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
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
	"canopy.local/canopy/internal/cache"
	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/objectrpc"
	"canopy.local/canopy/internal/storage/treepages"
	"canopy.local/canopy/internal/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

type countingTreeReader struct {
	mu      sync.Mutex
	inner   derived.TreeCandidateReader
	calls   int
	fetched []derived.TreePageID
	failOn  map[derived.TreePageID]error
	tamper  map[derived.TreePageID][]byte
}

func (r *countingTreeReader) GetCandidate(ctx context.Context, id derived.TreePageID) ([]byte, error) {
	r.mu.Lock()
	r.calls++
	r.fetched = append(r.fetched, id)
	err := r.failOn[id]
	tamper, hasTamper := r.tamper[id]
	r.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if hasTamper {
		return bytes.Clone(tamper), nil
	}
	return r.inner.GetCandidate(ctx, id)
}

func (r *countingTreeReader) Calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func (r *countingTreeReader) FetchedIDs() []derived.TreePageID {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]derived.TreePageID(nil), r.fetched...)
}

type countingObjectStore struct {
	mu      sync.Mutex
	objects map[model.TypedID]func() (objectrpc.StoredObject, error)
	calls   int
	fetched []model.TypedID
}

func (s *countingObjectStore) OpenObject(_ context.Context, kind objectsv1.ObjectKind, id model.TypedID, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
	s.mu.Lock()
	s.calls++
	s.fetched = append(s.fetched, id)
	fn := s.objects[id]
	s.mu.Unlock()
	if kind != objectsv1.ObjectKind_RAW_BLOB || fn == nil {
		return objectrpc.StoredObject{}, objectrpc.ErrObjectNotFound
	}
	return fn()
}

func (s *countingObjectStore) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *countingObjectStore) Fetched() []model.TypedID {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]model.TypedID(nil), s.fetched...)
}

type fetchTestRPCAuth struct {
	mu        sync.Mutex
	items     map[model.TypedID]objectrpc.AuthorizedReadItem
	tokens    map[model.TypedID][]byte
	seq       uint64
	expiresMS int64
}

func (a *fetchTestRPCAuth) AuthorizeReadBatch(_ context.Context, req objectrpc.ReadBatchAuthRequest) (objectrpc.ReadBatchAuthResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	items := make([]objectrpc.AuthorizedReadItem, len(req.Wanted))
	for i, w := range req.Wanted {
		tid, err := model.ParseTypedID(w.ObjectId.CanonicalTid)
		if err != nil {
			return objectrpc.ReadBatchAuthResult{}, objectrpc.AuthorityError{Code: objectrpc.AuthorityInvalidInput}
		}
		it, ok := a.items[tid]
		if !ok {
			items[i] = objectrpc.AuthorizedReadItem{Allowed: false, DenyCode: objectsv1.ErrorCode_NOT_FOUND}
			continue
		}
		items[i] = it
	}
	return objectrpc.ReadBatchAuthResult{
		Lease: objectrpc.StreamLease{
			StreamSessionID: bytes.Repeat([]byte{0x11}, 32),
			BatchBinding:    bytes.Repeat([]byte{0x22}, 32),
			PolicyVersion:   1,
			EffectiveViewID: bytes.Repeat([]byte{0x33}, 32),
			Audience:        []byte("node.canopy.local"),
			RepositoryID:    [16]byte{0x01},
			ExpiresMillis:   a.expiresMS,
			Release:         func() {},
		},
		Items: items,
	}, nil
}

type nopByteRes struct{}

func (nopByteRes) CommitOrRelease(uint64) error { return nil }

func (a *fetchTestRPCAuth) ReserveLogicalBytes(context.Context, objectrpc.StreamLease, uint64) (objectrpc.ByteReservation, error) {
	return nopByteRes{}, nil
}

func (a *fetchTestRPCAuth) CheckFreshness(context.Context, objectrpc.StreamLease, uint32, *commonv1.ObjectGrant, int64) error {
	return nil
}

func (a *fetchTestRPCAuth) IssueCompletionToken(_ context.Context, _ objectrpc.StreamLease, _ uint32, _ objectsv1.ObjectKind, id model.TypedID, _ uint32, _ *commonv1.ObjectGrant, _ int64) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seq++
	digest := id.Digest()
	tok := append([]byte("resume-tok-"), digest[:]...)
	tok = append(tok, byte(a.seq))
	a.tokens[id] = bytes.Clone(tok)
	return tok, nil
}

func (a *fetchTestRPCAuth) VerifyCompletionToken(_ context.Context, _ objectrpc.StreamLease, _ uint32, _ objectsv1.ObjectKind, id model.TypedID, _ uint32, _ *commonv1.ObjectGrant, token []byte, _ int64) (objectrpc.CompletionStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if want, ok := a.tokens[id]; ok && bytes.Equal(want, token) {
		return objectrpc.CompletionValid, nil
	}
	return objectrpc.CompletionFailedPrecondition, nil
}

func (a *fetchTestRPCAuth) AuthorizeRange(context.Context, objectrpc.RangeAuthRequest) (objectrpc.AuthorizedRange, error) {
	return objectrpc.AuthorizedRange{}, objectrpc.AuthorityError{Code: objectrpc.AuthorityDenied}
}

type staticGrantProvider struct {
	mu           sync.Mutex
	calls        int
	requested    [][]model.BlobID
	resumeTokens map[model.BlobID][]byte
	skipVerified bool
	expiresMS    int64
	nextReq      uint64
}

func (p *staticGrantProvider) PrepareGetObjectsBatch(_ context.Context, blobs []model.BlobID) (*commonv1.ReadContext, []*objectsv1.WantedObject, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	p.nextReq++
	p.requested = append(p.requested, append([]model.BlobID(nil), blobs...))
	var reqID [16]byte
	binary.BigEndian.PutUint64(reqID[:8], p.nextReq)
	pol := uint64(1)
	ver := commonv1.GrantVersion_GRANTS_V1
	purpose := commonv1.GrantPurpose_READ
	apiVer := uint32(1)
	rc := &commonv1.ReadContext{
		Request: &commonv1.DiscoveryContext{
			ApiVersion:   &apiVer,
			RepositoryId: bytes.Repeat([]byte{0x01}, 16),
			RequestId:    reqID[:],
		},
		StreamSessionId:         bytes.Repeat([]byte{0x11}, 32),
		BatchBinding:            bytes.Repeat([]byte{0x22}, 32),
		EffectiveViewId:         bytes.Repeat([]byte{0x33}, 32),
		PolicyVersion:           &pol,
		PrincipalSessionBinding: bytes.Repeat([]byte{0x44}, 32),
		Audience:                []byte("node.canopy.local"),
	}
	wanted := make([]*objectsv1.WantedObject, len(blobs))
	for i, b := range blobs {
		rawTID, _ := b.TypedID().MarshalBinary()
		w := &objectsv1.WantedObject{
			ObjectId:   &objectsv1.TypedObjectId{CanonicalTid: rawTID},
			ObjectKind: objectsv1.ObjectKind_RAW_BLOB,
			Grant: &commonv1.ObjectGrant{
				OpaqueAuthorityToken:    []byte("tok"),
				ExactScopeBinding:       bytes.Repeat([]byte{0x55}, 32),
				Audience:                []byte("node.canopy.local"),
				PolicyVersion:           &pol,
				EffectiveViewId:         bytes.Repeat([]byte{0x33}, 32),
				ExpiresUnixMillis:       &p.expiresMS,
				RepositoryId:            bytes.Repeat([]byte{0x01}, 16),
				PrincipalSessionBinding: bytes.Repeat([]byte{0x44}, 32),
				Version:                 &ver,
				Purpose:                 &purpose,
			},
		}
		if p.skipVerified {
			if tok, ok := p.resumeTokens[b]; ok && len(tok) > 0 {
				w.ResumeAction = objectsv1.ResumeAction_SKIP_VERIFIED
				w.ResumeToken = bytes.Clone(tok)
			}
		}
		wanted[i] = w
	}
	return rc, wanted, nil
}

type noopTreeAuth struct{}

func (noopTreeAuth) Authorize(context.Context, derived.TreePageID, string) error { return nil }

type builtTreeFixture struct {
	root    derived.TreePageID
	staging *treepages.Staging
	frames  map[derived.TreePageID][]byte
	blobs   map[model.BlobID][]byte
	entries map[string]model.BlobID
}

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

func makeGzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildPersistedTreeFixture(t *testing.T, files map[string][]byte) builtTreeFixture {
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
	}, noopTreeAuth{})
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

	blobs := make(map[model.BlobID][]byte)
	entries := make(map[string]model.BlobID)
	emptyFrame, emptyID := derived.EmptyTreePageFrame()
	frames := map[derived.TreePageID][]byte{
		emptyID: emptyFrame,
	}
	rwBudget := derived.TreeRewriteBudget{Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes, WriteBytes: 4096 * derived.MaxTreePageBytes}

	root := derived.EmptyTreePageID()
	for rawPath, payload := range files {
		p := testPath(t, []byte(rawPath))
		id, frame := makeCanonicalBlob(t, payload)
		blobs[id] = frame
		entries[rawPath] = id
		var added map[derived.TreePageID][]byte
		root, added, err = derived.SetTreeLeaf(ctx, root, frames, p, byte(model.SetRegular), id, rwBudget)
		if err != nil {
			t.Fatal(err)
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
	return builtTreeFixture{root: root, staging: st, frames: frames, blobs: blobs, entries: entries}
}

func makeSignedFetchSession(t *testing.T, now time.Time) (*authz.IdentityResolver, *authz.SessionVerifier, *authz.IdentityCredential, *authz.SessionProof) {
	t.Helper()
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
	return idRes, sessVer, cred, proof
}

func startBufconnObjectRPC(t *testing.T, store objectrpc.ObjectStore, auth objectrpc.AuthorityPort, now time.Time) (objectsv1.ObjectServiceClient, *authz.IdentityCredential, *authz.SessionProof, func()) {
	t.Helper()
	_, verifier, cred, proof := makeSignedFetchSession(t, now)
	adm, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		t.Fatal(err)
	}
	h, err := objectrpc.NewObjectService(objectrpc.Config{
		Tier:            objectrpc.TierNode,
		ServingAudience: []byte("node.canopy.local"),
		UploadAudience:  []byte("auth.canopy.local"),
		SupportedCodecs: []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW, objectsv1.StorageCodec_CODEC_GZIP},
		Clock:           func() (time.Time, error) { return now, nil },
		TraceID:         func() ([16]byte, error) { return [16]byte{0xaa}, nil },
	}, objectrpc.Ports{Authority: auth, Objects: store})
	if err != nil {
		t.Fatal(err)
	}
	gate, err := transport.NewAdmissionGate(transport.GateConfig{Admission: adm, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(gate.ServerOptions()...)
	objectsv1.RegisterObjectServiceServer(gate.Registrar(srv), h)
	go func() { _ = srv.Serve(lis) }()

	cc, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		srv.Stop()
		_ = lis.Close()
		t.Fatal(err)
	}
	return objectsv1.NewObjectServiceClient(cc), cred, proof, func() {
		_ = cc.Close()
		srv.Stop()
		_ = lis.Close()
	}
}

func TestFetchWantedTreePrunesSubtreesAndRequestsOnlyMissingObjectsViaRPC(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1735000000, 0)
	sharedPayload := []byte("shared-content-bytes")
	fx := buildPersistedTreeFixture(t, map[string][]byte{
		"keep/a.txt":            []byte("alpha-data"),
		"keep/dup1.txt":         sharedPayload,
		"keep/dup2.txt":         sharedPayload,
		"keep/sub/b.bin":        bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef}, 100),
		"excluded/one/big1.txt": []byte("never-fetch-1"),
		"excluded/two/big2.txt": []byte("never-fetch-2"),
		"other/x.txt":           []byte("never-fetch-other"),
	})

	treeSpy := &countingTreeReader{inner: fx.staging}
	objSpy := &countingObjectStore{objects: make(map[model.TypedID]func() (objectrpc.StoredObject, error))}
	rpcAuth := &fetchTestRPCAuth{
		items:     make(map[model.TypedID]objectrpc.AuthorizedReadItem),
		tokens:    make(map[model.TypedID][]byte),
		expiresMS: now.Add(30 * time.Second).UnixMilli(),
	}
	for id, frame := range fx.blobs {
		tid := id.TypedID()
		fCopy := bytes.Clone(frame)
		digest := sha256.Sum256(fCopy)
		gz := makeGzipBytes(t, fCopy)
		rpcAuth.items[tid] = objectrpc.AuthorizedReadItem{
			Allowed:             true,
			LogicalPayloadBytes: uint64(len(fCopy) - 22),
			ExpiresUnixMillis:   rpcAuth.expiresMS,
		}
		rawTID, _ := tid.MarshalBinary()
		objSpy.objects[tid] = func() (objectrpc.StoredObject, error) {
			return objectrpc.StoredObject{
				Envelope: &objectsv1.ObjectEnvelope{
					EnvelopeVersion:   objectrpc.EnvelopeVersion,
					Codec:             objectsv1.StorageCodec_CODEC_GZIP,
					ObjectKind:        objectsv1.ObjectKind_RAW_BLOB,
					ObjectId:          &objectsv1.TypedObjectId{CanonicalTid: rawTID},
					LogicalFrameBytes: uint64(len(fCopy)),
					LogicalSha256:     digest[:],
					EncodedBytes:      uint64(len(gz)),
				},
				Reader: io.NopCloser(bytes.NewReader(gz)),
			}, nil
		}
	}

	rpcClient, cred, proof, cleanup := startBufconnObjectRPC(t, objSpy, rpcAuth, now)
	defer cleanup()
	authCtx, err := transport.AppendSessionMetadata(ctx, cred, proof)
	if err != nil {
		t.Fatal(err)
	}

	treeCache, err := NewMemoryTreePageCache(64, 64*derived.MaxTreePageBytes)
	if err != nil {
		t.Fatal(err)
	}
	blobStoreDir := filepath.Join(t.TempDir(), "blobcache")
	if err := os.MkdirAll(blobStoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	blobStore, err := cache.OpenStore(blobStoreDir, cache.Options{
		MaxMemoryBytes: 1 << 20,
		MaxDiskBytes:   4 << 20,
		MaxObjectBytes: 1 << 20,
		RecoveryBatch:  64,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blobStore.Close() }()
	blobCache, err := NewCacheStoreBlobAdapter(blobStore)
	if err != nil {
		t.Fatal(err)
	}

	sel, err := CompileSparseSelection(1, false, []model.Path{testPath(t, []byte("keep"))})
	if err != nil {
		t.Fatal(err)
	}
	grants := &staticGrantProvider{expiresMS: rpcAuth.expiresMS}
	cfg := WantedTreeConfig{
		Trees:            treeSpy,
		TreeCache:        treeCache,
		RPCClient:        rpcClient,
		BatchGrants:      grants,
		BlobCache:        blobCache,
		RetainBlobFrames: true,
		Budget:           DefaultWantedTreeBudget(),
	}

	// First run: excluded subtrees and excluded radix edges are never fetched; shared blob fetched once.
	res1, err := FetchWantedTree(authCtx, fx.root, sel, cfg)
	if err != nil {
		t.Fatalf("FetchWantedTree run 1 failed: %v", err)
	}
	if len(res1.Entries) != 4 || res1.Counters.SelectedFiles != 4 || res1.Counters.BlobsUnique != 3 {
		t.Fatalf("unexpected selected entries/unique blobs: entries=%d counters=%+v", len(res1.Entries), res1.Counters)
	}
	if res1.Counters.BlobsFetched != 3 || res1.Counters.BlobsCached != 0 || res1.Counters.BlobBatches != 1 {
		t.Fatalf("unexpected blob counters run 1: %+v", res1.Counters)
	}
	if res1.Counters.SubtreesPruned == 0 && res1.Counters.RadixEdgesPruned == 0 {
		t.Fatalf("expected excluded subtrees or radix edges to be pruned: %+v", res1.Counters)
	}
	if objSpy.Calls() != 3 {
		t.Fatalf("object store received %d calls, want 3 (excluded & duplicate blobs must not fetch)", objSpy.Calls())
	}
	for _, fetchedTID := range objSpy.Fetched() {
		for _, excludedPath := range []string{"excluded/one/big1.txt", "excluded/two/big2.txt", "other/x.txt"} {
			if fetchedTID == fx.entries[excludedPath].TypedID() {
				t.Fatalf("excluded blob %s was fetched", excludedPath)
			}
		}
	}
	if treeSpy.Calls() >= len(fx.frames) {
		t.Fatalf("fetched %d/%d tree pages; excluded subtrees were not pruned", treeSpy.Calls(), len(fx.frames))
	}
	for _, e := range res1.Entries {
		wantBlob := fx.entries[string(e.Path().Bytes())]
		gotBlob, ok := e.Target()
		if !ok || gotBlob != wantBlob {
			t.Fatalf("entry %q target mismatch: got=%v want=%v", string(e.Path().Bytes()), gotBlob, wantBlob)
		}
		if !bytes.Equal(res1.BlobFrames[gotBlob], fx.blobs[wantBlob]) {
			t.Fatalf("retained blob frame mismatch for %s", string(e.Path().Bytes()))
		}
	}

	// Second run with warm TreeCache + *cache.Store: zero remote tree or blob fetches.
	callsBeforeTrees := treeSpy.Calls()
	callsBeforeObjs := objSpy.Calls()
	res2, err := FetchWantedTree(authCtx, fx.root, sel, cfg)
	if err != nil {
		t.Fatalf("FetchWantedTree run 2 failed: %v", err)
	}
	if treeSpy.Calls() != callsBeforeTrees || objSpy.Calls() != callsBeforeObjs {
		t.Fatalf("warm cache triggered unnecessary fetches: trees %d->%d objs %d->%d",
			callsBeforeTrees, treeSpy.Calls(), callsBeforeObjs, objSpy.Calls())
	}
	if res2.Counters.TreePagesFetched != 0 || res2.Counters.TreePagesCached != res1.Counters.TreePagesVisited ||
		res2.Counters.BlobsFetched != 0 || res2.Counters.BlobsCached != 3 || res2.Counters.BlobBatches != 0 {
		t.Fatalf("unexpected warm cache counters: %+v", res2.Counters)
	}

	// Third run with SKIP_VERIFIED resume tokens and nil BlobCache proves server skip accounting.
	grants.skipVerified = true
	grants.resumeTokens = res1.ResumeTokens
	cfgSkip := cfg
	cfgSkip.BlobCache = nil
	res3, err := FetchWantedTree(authCtx, fx.root, sel, cfgSkip)
	if err != nil {
		t.Fatalf("FetchWantedTree run 3 (SKIP_VERIFIED) failed: %v", err)
	}
	if res3.Counters.BlobsSkippedResume != 3 || res3.Counters.BlobsFetched != 0 || objSpy.Calls() != callsBeforeObjs {
		t.Fatalf("SKIP_VERIFIED fetched payloads unnecessarily: counters=%+v objCalls=%d->%d",
			res3.Counters, callsBeforeObjs, objSpy.Calls())
	}

	// Fourth run with BatchSize=2 and empty BlobCache verifies multi-batch RPC splits cleanly.
	grants.skipVerified = false
	cfgMultiBatch := cfg
	cfgMultiBatch.BlobCache = nil
	cfgMultiBatch.TreeCache = nil
	cfgMultiBatch.Budget.BatchSize = 2
	res4, err := FetchWantedTree(authCtx, fx.root, sel, cfgMultiBatch)
	if err != nil {
		t.Fatalf("FetchWantedTree run 4 (BatchSize=2) failed: %v", err)
	}
	if res4.Counters.BlobBatches != 2 || res4.Counters.BlobsFetched != 3 {
		t.Fatalf("multi-batch RPC expected 2 batches and 3 fetched blobs, got %+v", res4.Counters)
	}
}

func TestFetchWantedTreeObjectStorePartialCacheAndResumption(t *testing.T) {
	ctx := context.Background()
	fx := buildPersistedTreeFixture(t, map[string][]byte{
		"src/one.go":   []byte("package one"),
		"src/two.go":   []byte("package two"),
		"src/three.go": []byte("package three"),
		"docs/skip.md": []byte("do not fetch docs"),
	})

	treeSpy := &countingTreeReader{inner: fx.staging}
	treeCache, err := NewMemoryTreePageCache(64, 64*derived.MaxTreePageBytes)
	if err != nil {
		t.Fatal(err)
	}
	blobStore, err := cache.OpenStore("", cache.Options{MaxMemoryBytes: 1 << 20, MaxObjectBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blobStore.Close() }()
	blobCache, err := NewCacheStoreBlobAdapter(blobStore)
	if err != nil {
		t.Fatal(err)
	}

	// Pre-populate src/one.go in cache.Store; fail once on src/two.go (last in sorted path order) during first fetch.
	idOne := fx.entries["src/one.go"]
	idTwo := fx.entries["src/two.go"]
	if err := blobCache.PutBlobFrame(ctx, idOne, fx.blobs[idOne]); err != nil {
		t.Fatal(err)
	}
	var failLast atomic.Bool
	failLast.Store(true)
	objSpy := &countingObjectStore{objects: make(map[model.TypedID]func() (objectrpc.StoredObject, error))}
	for id, frame := range fx.blobs {
		tid := id.TypedID()
		fCopy := bytes.Clone(frame)
		digest := sha256.Sum256(fCopy)
		rawTID, _ := tid.MarshalBinary()
		blobID := id
		objSpy.objects[tid] = func() (objectrpc.StoredObject, error) {
			if blobID == idTwo && failLast.Swap(false) {
				return objectrpc.StoredObject{}, status.Error(codes.Unavailable, "transient")
			}
			return objectrpc.StoredObject{
				Envelope: &objectsv1.ObjectEnvelope{
					EnvelopeVersion:   objectrpc.EnvelopeVersion,
					Codec:             objectsv1.StorageCodec_CODEC_RAW,
					ObjectKind:        objectsv1.ObjectKind_RAW_BLOB,
					ObjectId:          &objectsv1.TypedObjectId{CanonicalTid: rawTID},
					LogicalFrameBytes: uint64(len(fCopy)),
					LogicalSha256:     digest[:],
					EncodedBytes:      uint64(len(fCopy)),
				},
				Reader: io.NopCloser(bytes.NewReader(fCopy)),
			}, nil
		}
	}

	sel, err := CompileSparseSelection(1, false, []model.Path{testPath(t, []byte("src"))})
	if err != nil {
		t.Fatal(err)
	}
	cfg := WantedTreeConfig{
		Trees:            treeSpy,
		TreeCache:        treeCache,
		Objects:          objSpy,
		BlobCache:        blobCache,
		RetainBlobFrames: true,
		Budget:           DefaultWantedTreeBudget(),
	}

	// Attempt 1: hits cache on one.go, fetches & caches three.go, fails on two.go.
	res1, err := FetchWantedTree(ctx, fx.root, sel, cfg)
	if err == nil || len(res1.Entries) != 0 {
		t.Fatalf("expected transient failure with zero entries, got entries=%d err=%v", len(res1.Entries), err)
	}
	if res1.Counters.BlobsCached != 1 || res1.Counters.BlobsFetched != 1 {
		t.Fatalf("unexpected partial attempt counters: %+v", res1.Counters)
	}

	// Resumed attempt: all trees + one.go + three.go come from cache; ONLY two.go is fetched!
	treeCallsBefore := treeSpy.Calls()
	objCallsBefore := objSpy.Calls()
	res2, err := FetchWantedTree(ctx, fx.root, sel, cfg)
	if err != nil {
		t.Fatalf("resumed FetchWantedTree failed: %v", err)
	}
	if treeSpy.Calls() != treeCallsBefore || objSpy.Calls() != objCallsBefore+1 {
		t.Fatalf("resume re-fetched cached items: tree %d->%d obj %d->%d",
			treeCallsBefore, treeSpy.Calls(), objCallsBefore, objSpy.Calls())
	}
	if res2.Counters.TreePagesFetched != 0 || res2.Counters.BlobsCached != 2 || res2.Counters.BlobsFetched != 1 {
		t.Fatalf("unexpected resumed counters: %+v", res2.Counters)
	}
}

type policyPathAuthorizer struct {
	engine   *authz.PathPolicyEngine
	identity authz.Identity
	scope    authz.RepositoryScope
	version  uint64
}

func (a policyPathAuthorizer) AuthorizePath(ctx context.Context, path model.Path, isDir bool) (bool, error) {
	act := authz.PathRead
	if isDir {
		act = authz.PathList
	}
	dec, err := a.engine.Evaluate(ctx, a.identity, a.scope, a.version, authz.PathSelector{Path: path.Bytes()}, act)
	if err != nil {
		if errors.Is(err, authz.ErrPathDenied) {
			return false, nil
		}
		return false, err
	}
	return dec.Allowed, nil
}

func TestFetchWantedTreeAuthzPruningCorruptionBoundsAndEdgeCases(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1735000000, 0)
	fx := buildPersistedTreeFixture(t, map[string][]byte{
		"pub/a.txt":    []byte("public"),
		"secret/s.txt": []byte("classified"),
	})

	// 1. Authz pruning prevents fetching denied subtree and blob even under sparse all=true.
	idRes, _, cred, _ := makeSignedFetchSession(t, now)
	identity, err := idRes.Resolve(ctx, cred)
	if err != nil {
		t.Fatal(err)
	}
	alice := identity.Principal
	scope := authz.RepositoryScope{TenantID: "t1", RepositoryID: "r1"}
	clock := func() (time.Time, error) { return now, nil }
	repoEng, err := authz.NewRepositoryPolicy(authz.RepositoryPolicy{
		Scope:   scope,
		Version: 1,
		Roles:   []authz.RepositoryRole{{Name: "reader", Allow: []authz.RepositoryCapability{authz.RepositoryRead}}},
		Members: []authz.RepositoryMember{{Principal: alice, Active: true, Roles: []string{"reader"}}},
	}, "canopy-control", clock)
	if err != nil {
		t.Fatal(err)
	}
	pathEng, err := authz.NewPathPolicy(authz.PathPolicy{
		Scope:   scope,
		Version: 1,
		Rules: []authz.PathRule{
			{Principal: alice, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList}},
			{Principal: alice, Selector: authz.PathSelector{Path: []byte("pub")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
			{Principal: alice, Selector: authz.PathSelector{Path: []byte("secret")}, Deny: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
		},
	}, repoEng)
	if err != nil {
		t.Fatal(err)
	}

	treeSpy := &countingTreeReader{inner: fx.staging}
	objSpy := &countingObjectStore{objects: make(map[model.TypedID]func() (objectrpc.StoredObject, error))}
	for id, frame := range fx.blobs {
		tid := id.TypedID()
		fCopy := bytes.Clone(frame)
		digest := sha256.Sum256(fCopy)
		rawTID, _ := tid.MarshalBinary()
		objSpy.objects[tid] = func() (objectrpc.StoredObject, error) {
			return objectrpc.StoredObject{
				Envelope: &objectsv1.ObjectEnvelope{
					EnvelopeVersion: objectrpc.EnvelopeVersion, Codec: objectsv1.StorageCodec_CODEC_RAW,
					ObjectKind: objectsv1.ObjectKind_RAW_BLOB, ObjectId: &objectsv1.TypedObjectId{CanonicalTid: rawTID},
					LogicalFrameBytes: uint64(len(fCopy)), LogicalSha256: digest[:], EncodedBytes: uint64(len(fCopy)),
				},
				Reader: io.NopCloser(bytes.NewReader(fCopy)),
			}, nil
		}
	}

	allSel, err := CompileSparseSelection(1, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	resAuth, err := FetchWantedTree(ctx, fx.root, allSel, WantedTreeConfig{
		Trees:      treeSpy,
		Objects:    objSpy,
		Authorizer: policyPathAuthorizer{engine: pathEng, identity: identity, scope: scope, version: 1},
		Budget:     DefaultWantedTreeBudget(),
	})
	if err != nil {
		t.Fatalf("authorized FetchWantedTree failed: %v", err)
	}
	if len(resAuth.Entries) != 1 || string(resAuth.Entries[0].Path().Bytes()) != "pub/a.txt" || resAuth.Counters.SubtreesPruned == 0 || objSpy.Calls() != 1 {
		t.Fatalf("authz did not prune denied subtree/blob: res=%+v objCalls=%d", resAuth, objSpy.Calls())
	}

	// 2. Empty selection and EmptyTreePageID perform zero remote fetches.
	emptySel, _ := CompileSparseSelection(1, false, nil)
	failTree := &countingTreeReader{inner: fx.staging, failOn: map[derived.TreePageID]error{fx.root: errors.New("must not fetch")}}
	resEmptySel, err := FetchWantedTree(ctx, fx.root, emptySel, WantedTreeConfig{Trees: failTree, Budget: DefaultWantedTreeBudget()})
	if err != nil || len(resEmptySel.Entries) != 0 || failTree.Calls() != 0 || resEmptySel.Counters.SubtreesPruned != 1 {
		t.Fatalf("empty selection fetched unnecessarily: %+v %v", resEmptySel, err)
	}
	resEmptyRoot, err := FetchWantedTree(ctx, derived.EmptyTreePageID(), allSel, WantedTreeConfig{Trees: failTree, Budget: DefaultWantedTreeBudget()})
	if err != nil || len(resEmptyRoot.Entries) != 0 || failTree.Calls() != 0 {
		t.Fatalf("empty tree root fetched unnecessarily: %+v %v", resEmptyRoot, err)
	}

	// 3. Corrupt tree page and corrupt blob fail closed with ErrFetchCorrupt.
	badFrame := append([]byte(nil), fx.frames[fx.root]...)
	badFrame[len(badFrame)-1] ^= 0xff
	tamperTree := &countingTreeReader{inner: fx.staging, tamper: map[derived.TreePageID][]byte{fx.root: badFrame}}
	if _, err := FetchWantedTree(ctx, fx.root, allSel, WantedTreeConfig{Trees: tamperTree, Budget: DefaultWantedTreeBudget()}); !errors.Is(err, ErrFetchCorrupt) {
		t.Fatalf("corrupt tree page error = %v, want ErrFetchCorrupt", err)
	}

	pubID := fx.entries["pub/a.txt"]
	badObj := &countingObjectStore{objects: map[model.TypedID]func() (objectrpc.StoredObject, error){
		pubID.TypedID(): func() (objectrpc.StoredObject, error) {
			fCopy := bytes.Clone(fx.blobs[pubID])
			fCopy[len(fCopy)-1] ^= 0x01
			digest := sha256.Sum256(fx.blobs[pubID])
			rawTID, _ := pubID.TypedID().MarshalBinary()
			return objectrpc.StoredObject{
				Envelope: &objectsv1.ObjectEnvelope{
					EnvelopeVersion: objectrpc.EnvelopeVersion, Codec: objectsv1.StorageCodec_CODEC_RAW,
					ObjectKind: objectsv1.ObjectKind_RAW_BLOB, ObjectId: &objectsv1.TypedObjectId{CanonicalTid: rawTID},
					LogicalFrameBytes: uint64(len(fCopy)), LogicalSha256: digest[:], EncodedBytes: uint64(len(fCopy)),
				},
				Reader: io.NopCloser(bytes.NewReader(fCopy)),
			}, nil
		},
	}}
	pubSel, _ := CompileSparseSelection(1, false, []model.Path{testPath(t, []byte("pub"))})
	if _, err := FetchWantedTree(ctx, fx.root, pubSel, WantedTreeConfig{Trees: fx.staging, Objects: badObj, Budget: DefaultWantedTreeBudget()}); !errors.Is(err, ErrFetchCorrupt) {
		t.Fatalf("corrupt blob error = %v, want ErrFetchCorrupt", err)
	}

	// 4. Budget exhaustion, cancellation, invalid configs, and concurrent -race safety.
	tightBudget := DefaultWantedTreeBudget()
	tightBudget.TreePages = 1
	if _, err := FetchWantedTree(ctx, fx.root, pubSel, WantedTreeConfig{Trees: fx.staging, Objects: objSpy, Budget: tightBudget}); !errors.Is(err, ErrFetchBudget) {
		t.Fatalf("tight TreePages budget = %v, want ErrFetchBudget", err)
	}
	tightBlobBudget := DefaultWantedTreeBudget()
	tightBlobBudget.BlobBytes = 5
	if _, err := FetchWantedTree(ctx, fx.root, pubSel, WantedTreeConfig{Trees: fx.staging, Objects: objSpy, Budget: tightBlobBudget}); !errors.Is(err, ErrFetchBudget) {
		t.Fatalf("tight BlobBytes budget = %v, want ErrFetchBudget", err)
	}

	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := FetchWantedTree(cctx, fx.root, pubSel, WantedTreeConfig{Trees: fx.staging, Objects: objSpy, Budget: DefaultWantedTreeBudget()}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context = %v, want context.Canceled", err)
	}
	if _, err := FetchWantedTree(ctx, fx.root, nil, WantedTreeConfig{Trees: fx.staging, Budget: DefaultWantedTreeBudget()}); !errors.Is(err, ErrFetchInvalid) {
		t.Fatalf("nil selection = %v, want ErrFetchInvalid", err)
	}
	if _, err := FetchWantedTree(ctx, fx.root, pubSel, WantedTreeConfig{Trees: fx.staging, BatchGrants: &staticGrantProvider{}, Budget: DefaultWantedTreeBudget()}); !errors.Is(err, ErrFetchInvalid) {
		t.Fatalf("incomplete RPC config = %v, want ErrFetchInvalid", err)
	}

	// Concurrent -race FetchWantedTree sharing caches.
	sharedTreeCache, err := NewMemoryTreePageCache(64, 64*derived.MaxTreePageBytes)
	if err != nil {
		t.Fatal(err)
	}
	sharedStore, err := cache.OpenStore("", cache.Options{MaxMemoryBytes: 1 << 20, MaxObjectBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sharedStore.Close() }()
	sharedBlobCache, _ := NewCacheStoreBlobAdapter(sharedStore)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := FetchWantedTree(ctx, fx.root, pubSel, WantedTreeConfig{
				Trees:            fx.staging,
				TreeCache:        sharedTreeCache,
				Objects:          objSpy,
				BlobCache:        sharedBlobCache,
				RetainBlobFrames: true,
				Budget:           DefaultWantedTreeBudget(),
			})
			if err != nil || len(res.Entries) != 1 || len(res.BlobFrames) != 1 {
				t.Errorf("concurrent fetch failed: res=%+v err=%v", res, err)
			}
		}()
	}
	wg.Wait()
}

func TestFetchWantedTreeCodecBoundsBudgetContractAndPrefixFree(t *testing.T) {
	ctx := context.Background()

	// 1a. Reject GZIP expansion ratio slightly over 64:1 (ceils instead of floor bypass).
	largeID, largeFrame := makeCanonicalBlob(t, bytes.Repeat([]byte{'A'}, 4096))
	largeGZ := makeGzipBytes(t, largeFrame)
	if uint64(len(largeFrame)) <= uint64(len(largeGZ))*objectrpc.MaxExpansionRatio {
		t.Fatalf("expected >64:1 gzip fixture, frame=%d gz=%d", len(largeFrame), len(largeGZ))
	}
	largeDigest := sha256.Sum256(largeFrame)
	largeRawTID, _ := largeID.TypedID().MarshalBinary()
	fx := buildPersistedTreeFixture(t, map[string][]byte{"a.bin": bytes.Repeat([]byte{'A'}, 4096)})
	selAll, _ := CompileSparseSelection(1, true, nil)

	overRatioStore := &countingObjectStore{objects: map[model.TypedID]func() (objectrpc.StoredObject, error){
		largeID.TypedID(): func() (objectrpc.StoredObject, error) {
			return objectrpc.StoredObject{
				Envelope: &objectsv1.ObjectEnvelope{
					EnvelopeVersion:   objectrpc.EnvelopeVersion,
					Codec:             objectsv1.StorageCodec_CODEC_GZIP,
					ObjectKind:        objectsv1.ObjectKind_RAW_BLOB,
					ObjectId:          &objectsv1.TypedObjectId{CanonicalTid: largeRawTID},
					LogicalFrameBytes: uint64(len(largeFrame)),
					LogicalSha256:     largeDigest[:],
					EncodedBytes:      uint64(len(largeGZ)),
				},
				Reader: io.NopCloser(bytes.NewReader(largeGZ)),
			}, nil
		},
	}}
	if _, err := FetchWantedTree(ctx, fx.root, selAll, WantedTreeConfig{Trees: fx.staging, Objects: overRatioStore, Budget: DefaultWantedTreeBudget()}); !errors.Is(err, ErrFetchCorrupt) {
		t.Fatalf("over-64:1 gzip ratio = %v, want ErrFetchCorrupt", err)
	}

	// 1b. Reject trailing garbage bytes appended after a valid gzip member.
	smallID, smallFrame := makeCanonicalBlob(t, []byte("small-payload"))
	smallDigest := sha256.Sum256(smallFrame)
	smallRawTID, _ := smallID.TypedID().MarshalBinary()
	smallWithTrail := append(makeGzipBytes(t, smallFrame), []byte("TRAILING-GARBAGE")...)
	fxSmall := buildPersistedTreeFixture(t, map[string][]byte{"small.txt": []byte("small-payload")})
	trailStore := &countingObjectStore{objects: map[model.TypedID]func() (objectrpc.StoredObject, error){
		smallID.TypedID(): func() (objectrpc.StoredObject, error) {
			return objectrpc.StoredObject{
				Envelope: &objectsv1.ObjectEnvelope{
					EnvelopeVersion:   objectrpc.EnvelopeVersion,
					Codec:             objectsv1.StorageCodec_CODEC_GZIP,
					ObjectKind:        objectsv1.ObjectKind_RAW_BLOB,
					ObjectId:          &objectsv1.TypedObjectId{CanonicalTid: smallRawTID},
					LogicalFrameBytes: uint64(len(smallFrame)),
					LogicalSha256:     smallDigest[:],
					EncodedBytes:      uint64(len(smallWithTrail)),
				},
				Reader: io.NopCloser(bytes.NewReader(smallWithTrail)),
			}, nil
		},
	}}
	if _, err := FetchWantedTree(ctx, fxSmall.root, selAll, WantedTreeConfig{Trees: fxSmall.staging, Objects: trailStore, Budget: DefaultWantedTreeBudget()}); !errors.Is(err, ErrFetchCorrupt) {
		t.Fatalf("trailing gzip bytes = %v, want ErrFetchCorrupt", err)
	}

	// 2. Valid cached/fetched blob > budget.MaxObjectBytes returns ErrFetchBudget (not ErrFetchCorrupt).
	if err := verifyCanonicalBlobFrame(ctx, smallID, smallFrame, uint64(len(smallFrame)-1)); !errors.Is(err, ErrFetchBudget) {
		t.Fatalf("verifyCanonicalBlobFrame over maxBytes = %v, want ErrFetchBudget", err)
	}
	memStore, err := cache.OpenStore("", cache.Options{MaxMemoryBytes: 1 << 20, MaxObjectBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = memStore.Close() }()
	blobCache, _ := NewCacheStoreBlobAdapter(memStore)
	if err := blobCache.PutBlobFrame(ctx, smallID, smallFrame); err != nil {
		t.Fatal(err)
	}
	tightObjBudget := DefaultWantedTreeBudget()
	tightObjBudget.MaxObjectBytes = uint64(len(smallFrame) - 1)
	if _, err := FetchWantedTree(ctx, fxSmall.root, selAll, WantedTreeConfig{Trees: fxSmall.staging, BlobCache: blobCache, Budget: tightObjBudget}); !errors.Is(err, ErrFetchBudget) {
		t.Fatalf("cached blob over MaxObjectBytes = %v, want ErrFetchBudget", err)
	}

	// 3. Non-adjacent ancestor conflict ("a", "a-", "a/b") fails prefix-freedom check.
	mkOp := func(raw string) model.Operation {
		op, err := model.NewOperation(testPath(t, []byte(raw)), model.SetRegular, &smallID)
		if err != nil {
			t.Fatal(err)
		}
		return op
	}
	if err := validateSortedEntriesPrefixFree(ctx, []model.Operation{mkOp("a"), mkOp("a-"), mkOp("a/b")}); !errors.Is(err, ErrFetchCorrupt) {
		t.Fatalf("non-adjacent ancestor conflict = %v, want ErrFetchCorrupt", err)
	}
}
