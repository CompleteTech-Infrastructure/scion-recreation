package objectrpc

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	commonv1 "canopy.local/canopy/api/gen/common/v1"
	objectsv1 "canopy.local/canopy/api/gen/objects/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

type fakeReservation struct {
	mu          sync.Mutex
	reserved    uint64
	committed   uint64
	released    uint64
	commitCalls int
	totalDebit  *uint64
}

func (r *fakeReservation) CommitOrRelease(exposed uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.commitCalls++
	if exposed == 0 {
		r.released += r.reserved
		return nil
	}
	r.committed += r.reserved
	*r.totalDebit += r.reserved
	return nil
}

type fakeAuthority struct {
	mu               sync.Mutex
	budget           uint64
	reserved         uint64
	debited          uint64
	items            map[model.TypedID]AuthorizedReadItem
	freshnessErr     error
	freshnessOnCall  int
	freshnessCalls   int
	activeStreams    map[string]bool
	tokens           map[string]CompletionStatus
	rangeAuthErr     error
	policyVer        uint64
	viewID           [32]byte
	repoID           [16]byte
	principalBinding [32]byte
	streamID         [32]byte
	batchBinding     [32]byte
	audience         []byte
	expiresMS        int64
}

func (a *fakeAuthority) AuthorizeReadBatch(_ context.Context, req ReadBatchAuthRequest) (ReadBatchAuthResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	rc := req.ReadContext
	if !bytes.Equal(rc.Request.RepositoryId, a.repoID[:]) ||
		*rc.PolicyVersion != a.policyVer ||
		!bytes.Equal(rc.EffectiveViewId, a.viewID[:]) ||
		!bytes.Equal(rc.StreamSessionId, a.streamID[:]) ||
		!bytes.Equal(rc.BatchBinding, a.batchBinding[:]) ||
		!bytes.Equal(rc.PrincipalSessionBinding, a.principalBinding[:]) {
		return ReadBatchAuthResult{}, AuthorityError{Code: AuthorityDenied}
	}
	key := string(rc.StreamSessionId)
	if a.activeStreams == nil {
		a.activeStreams = make(map[string]bool)
	}
	if a.activeStreams[key] {
		return ReadBatchAuthResult{}, AuthorityError{Code: AuthorityConflict}
	}
	a.activeStreams[key] = true
	items := make([]AuthorizedReadItem, len(req.Wanted))
	for i, w := range req.Wanted {
		tid, err := model.ParseTypedID(w.ObjectId.CanonicalTid)
		if err != nil {
			items[i] = AuthorizedReadItem{DenyCode: objectsv1.ErrorCode_NOT_FOUND}
			continue
		}
		if it, ok := a.items[tid]; ok {
			items[i] = it
		} else {
			items[i] = AuthorizedReadItem{DenyCode: objectsv1.ErrorCode_NOT_FOUND}
		}
	}
	return ReadBatchAuthResult{
		Lease: StreamLease{
			StreamSessionID: append([]byte(nil), rc.StreamSessionId...),
			BatchBinding:    append([]byte(nil), rc.BatchBinding...),
			PolicyVersion:   *rc.PolicyVersion,
			EffectiveViewID: append([]byte(nil), rc.EffectiveViewId...),
			Audience:        append([]byte(nil), rc.Audience...),
			RepositoryID:    a.repoID,
			ExpiresMillis:   a.expiresMS,
			Release: func() {
				a.mu.Lock()
				delete(a.activeStreams, key)
				a.mu.Unlock()
			},
		},
		Items: items,
	}, nil
}

func (a *fakeAuthority) ReserveLogicalBytes(_ context.Context, _ StreamLease, payloadBytes uint64) (ByteReservation, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if payloadBytes > a.budget-a.reserved {
		return nil, AuthorityError{Code: AuthorityResourceExhausted}
	}
	a.reserved += payloadBytes
	return &fakeReservation{reserved: payloadBytes, totalDebit: &a.debited}, nil
}

func (a *fakeAuthority) CheckFreshness(_ context.Context, _ StreamLease, _ uint32, _ *commonv1.ObjectGrant, _ int64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.freshnessCalls++
	if a.freshnessErr != nil && (a.freshnessOnCall == 0 || a.freshnessCalls >= a.freshnessOnCall) {
		return a.freshnessErr
	}
	return nil
}

func (a *fakeAuthority) VerifyCompletionToken(_ context.Context, _ StreamLease, idx uint32, _ objectsv1.ObjectKind, id model.TypedID, _ uint32, _ *commonv1.ObjectGrant, token []byte, _ int64) (CompletionStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if st, ok := a.tokens[string(token)]; ok {
		return st, nil
	}
	_ = idx
	_ = id
	return CompletionNotFound, nil
}

func (a *fakeAuthority) IssueCompletionToken(_ context.Context, _ StreamLease, idx uint32, _ objectsv1.ObjectKind, id model.TypedID, _ uint32, _ *commonv1.ObjectGrant, _ int64) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tokens == nil {
		a.tokens = make(map[string]CompletionStatus)
	}
	tok := []byte("done-" + id.String() + "-" + string(rune('0'+idx)))
	a.tokens[string(tok)] = CompletionValid
	return tok, nil
}

func (a *fakeAuthority) AuthorizeRange(_ context.Context, req RangeAuthRequest) (AuthorizedRange, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rangeAuthErr != nil {
		return AuthorizedRange{}, a.rangeAuthErr
	}
	it, ok := a.items[req.BlobID.TypedID()]
	if !ok || !it.Allowed {
		return AuthorizedRange{}, AuthorityError{Code: AuthorityDenied}
	}
	return AuthorizedRange{
		Lease: StreamLease{
			StreamSessionID: append([]byte(nil), req.ReadContext.StreamSessionId...),
			BatchBinding:    append([]byte(nil), req.ReadContext.BatchBinding...),
			PolicyVersion:   *req.ReadContext.PolicyVersion,
			EffectiveViewID: append([]byte(nil), req.ReadContext.EffectiveViewId...),
			Audience:        append([]byte(nil), req.ReadContext.Audience...),
			RepositoryID:    a.repoID,
			ExpiresMillis:   a.expiresMS,
		},
		LogicalPayload:    it.LogicalPayloadBytes,
		ExpiresUnixMillis: it.ExpiresUnixMillis,
	}, nil
}

type fakeObjectStore struct {
	mu      sync.Mutex
	objects map[model.TypedID]func() (StoredObject, error)
	opened  []model.TypedID
}

func (s *fakeObjectStore) OpenObject(_ context.Context, _ objectsv1.ObjectKind, id model.TypedID, _ []objectsv1.StorageCodec) (StoredObject, error) {
	s.mu.Lock()
	s.opened = append(s.opened, id)
	fn, ok := s.objects[id]
	s.mu.Unlock()
	if !ok {
		return StoredObject{}, ErrObjectNotFound
	}
	return fn()
}

type fakeRangeStore struct {
	mu     sync.Mutex
	plans  map[model.BlobID]*objectsv1.BlobRangePlan
	chunks map[model.BlobID][]*objectsv1.VerifiedBlobChunk
}

func (s *fakeRangeStore) GetRangePlan(_ context.Context, _ [16]byte, blob model.BlobID, _ PayloadInterval, _, _ []byte, _ uint64) (*objectsv1.BlobRangePlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.plans[blob]
	if !ok {
		return nil, ErrObjectNotFound
	}
	return p, nil
}

func (s *fakeRangeStore) ReadRangeChunks(_ context.Context, _ [16]byte, blob model.BlobID, _ *objectsv1.BlobRangePlan, first uint64, count uint32) ([]*objectsv1.VerifiedBlobChunk, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, ok := s.chunks[blob]
	if !ok {
		return nil, ErrObjectNotFound
	}
	if first >= uint64(len(all)) || uint64(count) > uint64(len(all))-first {
		return nil, ErrObjectNotFound
	}
	out := make([]*objectsv1.VerifiedBlobChunk, count)
	for i := uint32(0); i < count; i++ {
		out[i] = all[first+uint64(i)]
	}
	return out, nil
}

type rpcFixture struct {
	t          *testing.T
	now        time.Time
	adm        *authz.Admission
	cred       *authz.IdentityCredential
	proof      *authz.SessionProof
	auth       *fakeAuthority
	store      *fakeObjectStore
	ranges     *fakeRangeStore
	rangePub   ed25519.PublicKey
	rangePriv  ed25519.PrivateKey
	rangeKeyID []byte
	handler    *ObjectServiceHandler
	client     objectsv1.ObjectServiceClient
	cleanup    func()
}

func makeSignedSession(t *testing.T, now time.Time) (*authz.IdentityResolver, *authz.SessionVerifier, *authz.IdentityCredential, *authz.SessionProof) {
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
	cred := &authz.IdentityCredential{
		Claims:    claims,
		Signature: ed25519.Sign(privID, idTranscript.Bytes()),
	}
	credHash, err := authz.IdentityCredentialHash(cred)
	if err != nil {
		t.Fatal(err)
	}
	var repo [16]byte
	repo[0] = 1
	var sessID [32]byte
	sessID[0] = 2
	sClaims := authz.SessionClaims{
		AuthorityIssuer: "session-issuer",
		KeyID:           "sess-key-1",
		Principal:       authz.PrincipalID{Issuer: "issuer-a", Subject: "alice", Class: authz.Human},
		CredentialHash:  credHash,
		Audience:        "canopy-control",
		Tenant:          "tenant-1",
		Repository:      repo,
		Session:         sessID,
		Generation:      1,
		NotBeforeUnix:   now.Add(-time.Minute).Unix(),
		ExpiresAtUnix:   now.Add(50 * time.Minute).Unix(),
	}
	sTranscript, err := authz.SessionTranscript(sClaims)
	if err != nil {
		t.Fatal(err)
	}
	proof := &authz.SessionProof{
		Version:   1,
		Claims:    sClaims,
		Signature: ed25519.Sign(privSess, sTranscript),
	}
	return idRes, sessVer, cred, proof
}

func startObjectRPCFixture(t *testing.T, tier Tier, codecs []objectsv1.StorageCodec, maxResp uint32) *rpcFixture {
	t.Helper()
	now := time.Unix(1_700_000_000, 0).UTC()
	_, verifier, cred, proof := makeSignedSession(t, now)
	adm, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		t.Fatal(err)
	}
	rPub, rPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := &fakeAuthority{
		budget:           64 << 20,
		items:            make(map[model.TypedID]AuthorizedReadItem),
		repoID:           [16]byte{1, 2, 3, 4},
		viewID:           [32]byte{5, 6, 7},
		principalBinding: [32]byte{8, 9, 10},
		streamID:         [32]byte{11, 12, 13},
		batchBinding:     [32]byte{14, 15, 16},
		audience:         []byte("tier-node-a"),
		expiresMS:        now.Add(20 * time.Second).UnixMilli(),
	}
	store := &fakeObjectStore{objects: make(map[model.TypedID]func() (StoredObject, error))}
	ranges := &fakeRangeStore{
		plans:  make(map[model.BlobID]*objectsv1.BlobRangePlan),
		chunks: make(map[model.BlobID][]*objectsv1.VerifiedBlobChunk),
	}
	keyID := []byte("range-key-1")
	h, err := NewObjectService(Config{
		Tier:                    tier,
		ServingAudience:         []byte("tier-node-a"),
		UploadAudience:          []byte("authority-upload"),
		SupportedCodecs:         codecs,
		DefaultMaxResponseBytes: maxResp,
		MaxClockError:           500 * time.Millisecond,
		Clock:                   func() (time.Time, error) { return now, nil },
		TrustedRangeKeys:        map[string]ed25519.PublicKey{string(keyID): rPub},
	}, Ports{
		Authority: auth,
		Objects:   store,
		Ranges:    ranges,
	})
	if err != nil {
		t.Fatal(err)
	}
	gate, err := transport.NewAdmissionGate(transport.GateConfig{
		Admission: adm,
		Verifier:  verifier,
	})
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(gate.ServerOptions()...)
	objectsv1.RegisterObjectServiceServer(gate.Registrar(srv), h)
	go func() { _ = srv.Serve(lis) }()

	cc, err := grpc.NewClient("passthrough:///"+lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		srv.Stop()
		_ = lis.Close()
		t.Fatal(err)
	}
	return &rpcFixture{
		t:          t,
		now:        now,
		adm:        adm,
		cred:       cred,
		proof:      proof,
		auth:       auth,
		store:      store,
		ranges:     ranges,
		rangePub:   rPub,
		rangePriv:  rPriv,
		rangeKeyID: keyID,
		handler:    h,
		client:     objectsv1.NewObjectServiceClient(cc),
		cleanup: func() {
			_ = cc.Close()
			srv.Stop()
			_ = lis.Close()
		},
	}
}

func (f *rpcFixture) authCtx(ctx context.Context) context.Context {
	out, err := transport.AppendSessionMetadata(ctx, f.cred, f.proof)
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f *rpcFixture) readContext(reqID [16]byte) *commonv1.ReadContext {
	apiVer := APIVersion
	pv := f.auth.policyVer
	return &commonv1.ReadContext{
		Request: &commonv1.DiscoveryContext{
			ApiVersion:   &apiVer,
			RepositoryId: append([]byte(nil), f.auth.repoID[:]...),
			RequestId:    append([]byte(nil), reqID[:]...),
		},
		StreamSessionId:         append([]byte(nil), f.auth.streamID[:]...),
		BatchBinding:            append([]byte(nil), f.auth.batchBinding[:]...),
		EffectiveViewId:         append([]byte(nil), f.auth.viewID[:]...),
		PolicyVersion:           &pv,
		PrincipalSessionBinding: append([]byte(nil), f.auth.principalBinding[:]...),
		Audience:                append([]byte(nil), f.auth.audience...),
	}
}

func (f *rpcFixture) makeGrant(token string, scopeByte byte) *commonv1.ObjectGrant {
	pv := f.auth.policyVer
	exp := f.auth.expiresMS
	ver := commonv1.GrantVersion_GRANTS_V1
	purp := commonv1.GrantPurpose_READ
	return &commonv1.ObjectGrant{
		OpaqueAuthorityToken:    []byte(token),
		ExactScopeBinding:       bytes.Repeat([]byte{scopeByte}, 32),
		Audience:                append([]byte(nil), f.auth.audience...),
		PolicyVersion:           &pv,
		EffectiveViewId:         append([]byte(nil), f.auth.viewID[:]...),
		ExpiresUnixMillis:       &exp,
		RepositoryId:            append([]byte(nil), f.auth.repoID[:]...),
		PrincipalSessionBinding: append([]byte(nil), f.auth.principalBinding[:]...),
		Version:                 &ver,
		Purpose:                 &purp,
	}
}

func canonicalBlobFixture(t *testing.T, payload []byte) (model.TypedID, []byte) {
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
	return id.TypedID(), buf.Bytes()
}

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeEnvelope(tid model.TypedID, codec objectsv1.StorageCodec, frame []byte, encoded []byte) *objectsv1.ObjectEnvelope {
	kind := objectsv1.ObjectKind_RAW_BLOB
	if tid.Kind() == model.ChangesetKind {
		kind = objectsv1.ObjectKind_RAW_CHANGESET
	}
	rawTID, _ := tid.MarshalBinary()
	dig := tid.Digest()
	return &objectsv1.ObjectEnvelope{
		EnvelopeVersion:   EnvelopeVersion,
		Codec:             codec,
		ObjectKind:        kind,
		ObjectId:          &objectsv1.TypedObjectId{CanonicalTid: rawTID},
		LogicalFrameBytes: uint64(len(frame)),
		LogicalSha256:     dig[:],
		EncodedBytes:      uint64(len(encoded)),
	}
}

func TestCapabilitiesAcrossTiersAndLimits(t *testing.T) {
	for _, tier := range []Tier{TierAuthority, TierRegional, TierNode} {
		t.Run(string(tier), func(t *testing.T) {
			f := startObjectRPCFixture(t, tier, []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW, objectsv1.StorageCodec_CODEC_GZIP}, MinResponseMessageBytes)
			defer f.cleanup()

			reqID := [16]byte{42}
			apiVer := APIVersion
			resp, err := f.client.Capabilities(f.authCtx(context.Background()), &objectsv1.CapabilitiesRequest{
				Context: &commonv1.DiscoveryContext{
					ApiVersion:   &apiVer,
					RepositoryId: append([]byte(nil), f.auth.repoID[:]...),
					RequestId:    append([]byte(nil), reqID[:]...),
				},
				Transport: &objectsv1.RequestContext{
					ApiVersion: APIVersion,
					RequestId:  append([]byte(nil), reqID[:]...),
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			val := resp.GetValue()
			if val == nil || len(val.EnvelopeVersions) != 1 || val.EnvelopeVersions[0] != 1 ||
				len(val.Codecs) != 2 || val.MaxBlobPayloadBytes != 1<<40 ||
				val.MaxUploadFrameBytes != (1<<40)+22 ||
				!bytes.Equal(val.Discovery.ServingAudience, []byte("tier-node-a")) ||
				!bytes.Equal(val.Discovery.UploadAudience, []byte("authority-upload")) {
				t.Fatalf("unexpected capabilities: %+v", val)
			}
			for i := 1; i < len(val.Limits); i++ {
				if val.Limits[i] <= val.Limits[i-1] || val.Limits[i-1] == 0 {
					t.Fatalf("limits not strictly ascending nonzero: %v", val.Limits)
				}
			}
			// Unauthenticated call returns UNAUTHENTICATED and carries binary trailers.
			var trailer metadata.MD
			_, err = f.client.Capabilities(context.Background(), &objectsv1.CapabilitiesRequest{
				Context: &commonv1.DiscoveryContext{
					ApiVersion:   &apiVer,
					RepositoryId: append([]byte(nil), f.auth.repoID[:]...),
					RequestId:    append([]byte(nil), reqID[:]...),
				},
				Transport: &objectsv1.RequestContext{
					ApiVersion: APIVersion,
					RequestId:  append([]byte(nil), reqID[:]...),
				},
			}, grpc.Trailer(&trailer))
			if status.Code(err) != codes.Unauthenticated {
				t.Fatalf("expected Unauthenticated, got %v", err)
			}
		})
	}
}

func TestGetObjectsBoundedMultiTierRawGzipAndResumption(t *testing.T) {
	// Use MinResponseMessageBytes (65536) -> chunkCap = 65536 - 16384 = 49152 bytes,
	// forcing multi-chunk streaming on an ~110 KiB payload!
	f := startObjectRPCFixture(t, TierRegional, []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW, objectsv1.StorageCodec_CODEC_GZIP}, MinResponseMessageBytes)
	defer f.cleanup()

	ctx := f.authCtx(context.Background())
	largePayload := bytes.Repeat([]byte("chunked-data-"), 9000) // ~108 KiB -> 3 chunks
	tidLarge, frameLarge := canonicalBlobFixture(t, largePayload)

	smallPayload := bytes.Repeat([]byte("compressible-line\n"), 200)
	tidGzip, frameGzip := canonicalBlobFixture(t, smallPayload)
	gzEncoded := gzipBytes(t, frameGzip)

	f.auth.items[tidLarge] = AuthorizedReadItem{Allowed: true, LogicalPayloadBytes: uint64(len(largePayload)), ExpiresUnixMillis: f.auth.expiresMS}
	f.auth.items[tidGzip] = AuthorizedReadItem{Allowed: true, LogicalPayloadBytes: uint64(len(smallPayload)), ExpiresUnixMillis: f.auth.expiresMS}

	f.store.objects[tidLarge] = func() (StoredObject, error) {
		return StoredObject{
			Envelope: makeEnvelope(tidLarge, objectsv1.StorageCodec_CODEC_RAW, frameLarge, frameLarge),
			Reader:   io.NopCloser(bytes.NewReader(frameLarge)),
		}, nil
	}
	f.store.objects[tidGzip] = func() (StoredObject, error) {
		return StoredObject{
			Envelope: makeEnvelope(tidGzip, objectsv1.StorageCodec_CODEC_GZIP, frameGzip, gzEncoded),
			Reader:   io.NopCloser(bytes.NewReader(gzEncoded)),
		}, nil
	}

	reqID := [16]byte{7}
	rawLarge, _ := tidLarge.MarshalBinary()
	rawGzip, _ := tidGzip.MarshalBinary()
	wanted := []*objectsv1.WantedObject{
		{ObjectId: &objectsv1.TypedObjectId{CanonicalTid: rawLarge}, ObjectKind: objectsv1.ObjectKind_RAW_BLOB, Grant: f.makeGrant("tok-1", 1)},
		{ObjectId: &objectsv1.TypedObjectId{CanonicalTid: rawGzip}, ObjectKind: objectsv1.ObjectKind_RAW_BLOB, Grant: f.makeGrant("tok-2", 2)},
	}
	stream, err := f.client.GetObjects(ctx, &objectsv1.GetObjectsRequest{
		Context:   f.readContext(reqID),
		Wanted:    wanted,
		Transport: &objectsv1.RequestContext{ApiVersion: APIVersion, RequestId: append([]byte(nil), reqID[:]...)},
	})
	if err != nil {
		t.Fatal(err)
	}
	summary, err := ReceiveObjects(ctx, stream, wanted, MinResponseMessageBytes, MaxStreamBytes)
	if err != nil {
		t.Fatal(err)
	}
	if summary.CompletedCount != 2 || len(summary.Items) != 2 ||
		!bytes.Equal(summary.Items[0].Verified.CanonicalFrame, frameLarge) ||
		!bytes.Equal(summary.Items[1].Verified.CanonicalFrame, frameGzip) {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	wantDebit := uint64(len(largePayload) + len(smallPayload))
	if f.auth.debited != wantDebit {
		t.Fatalf("debited=%d want=%d (header excluded, logical payload charged)", f.auth.debited, wantDebit)
	}

	// Test SKIP_VERIFIED and REDELIVER with the issued completion tokens.
	reqID2 := [16]byte{8}
	wantedResume := []*objectsv1.WantedObject{
		{
			ObjectId:     &objectsv1.TypedObjectId{CanonicalTid: rawLarge},
			ObjectKind:   objectsv1.ObjectKind_RAW_BLOB,
			Grant:        f.makeGrant("tok-1b", 1),
			ResumeAction: objectsv1.ResumeAction_SKIP_VERIFIED,
			ResumeToken:  summary.Items[0].Verified.ResumeToken,
		},
		{
			ObjectId:     &objectsv1.TypedObjectId{CanonicalTid: rawGzip},
			ObjectKind:   objectsv1.ObjectKind_RAW_BLOB,
			Grant:        f.makeGrant("tok-2b", 2),
			ResumeAction: objectsv1.ResumeAction_REDELIVER,
			ResumeToken:  summary.Items[1].Verified.ResumeToken,
		},
	}
	stream2, err := f.client.GetObjects(ctx, &objectsv1.GetObjectsRequest{
		Context:   f.readContext(reqID2),
		Wanted:    wantedResume,
		Transport: &objectsv1.RequestContext{ApiVersion: APIVersion, RequestId: append([]byte(nil), reqID2[:]...)},
	})
	if err != nil {
		t.Fatal(err)
	}
	summary2, err := ReceiveObjects(ctx, stream2, wantedResume, MinResponseMessageBytes, MaxStreamBytes)
	if err != nil {
		t.Fatal(err)
	}
	if summary2.CompletedCount != 2 || !summary2.Items[0].Verified.Skipped || summary2.Items[1].Verified.Skipped ||
		!bytes.Equal(summary2.Items[1].Verified.CanonicalFrame, frameGzip) {
		t.Fatalf("unexpected resume summary: %+v", summary2)
	}
	// SKIP_VERIFIED charged 0; REDELIVER charged smallPayload again.
	if f.auth.debited != wantDebit+uint64(len(smallPayload)) {
		t.Fatalf("resume debit=%d want=%d", f.auth.debited, wantDebit+uint64(len(smallPayload)))
	}
}

func TestGetObjectsUnknownCorruptAndInterruptedNeverComplete(t *testing.T) {
	f := startObjectRPCFixture(t, TierNode, []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW, objectsv1.StorageCodec_CODEC_GZIP}, MinResponseMessageBytes)
	defer f.cleanup()
	ctx := f.authCtx(context.Background())

	// Unknown TID, unauthorized TID, corrupt envelope, truncated reader, bad SHA/header, and trailing gzip bytes.
	tidUnknown, _ := canonicalBlobFixture(t, []byte("missing"))
	tidDenied, frameDenied := canonicalBlobFixture(t, []byte("secret"))
	_ = frameDenied
	tidCorruptEnv, frameCorruptEnv := canonicalBlobFixture(t, []byte("bad-env"))
	tidTruncated, frameTruncated := canonicalBlobFixture(t, bytes.Repeat([]byte("T"), 60000)) // 2 chunks
	tidBadDigest, frameBadDigest := canonicalBlobFixture(t, []byte("good-prefix-bad-byte"))
	tidTrailingGzip, frameTrailingGzip := canonicalBlobFixture(t, []byte("gzip-with-trailing"))
	gzGood := gzipBytes(t, frameTrailingGzip)
	gzWithTrail := append(append([]byte(nil), gzGood...), 0xaa, 0xbb)

	f.auth.items[tidUnknown] = AuthorizedReadItem{Allowed: true, LogicalPayloadBytes: 7, ExpiresUnixMillis: f.auth.expiresMS}
	f.auth.items[tidDenied] = AuthorizedReadItem{Allowed: false, DenyCode: objectsv1.ErrorCode_NOT_FOUND}
	f.auth.items[tidCorruptEnv] = AuthorizedReadItem{Allowed: true, LogicalPayloadBytes: 7, ExpiresUnixMillis: f.auth.expiresMS}
	f.auth.items[tidTruncated] = AuthorizedReadItem{Allowed: true, LogicalPayloadBytes: 60000, ExpiresUnixMillis: f.auth.expiresMS}
	f.auth.items[tidBadDigest] = AuthorizedReadItem{Allowed: true, LogicalPayloadBytes: uint64(len("good-prefix-bad-byte")), ExpiresUnixMillis: f.auth.expiresMS}
	f.auth.items[tidTrailingGzip] = AuthorizedReadItem{Allowed: true, LogicalPayloadBytes: uint64(len("gzip-with-trailing")), ExpiresUnixMillis: f.auth.expiresMS}

	f.store.objects[tidCorruptEnv] = func() (StoredObject, error) {
		env := makeEnvelope(tidCorruptEnv, objectsv1.StorageCodec_CODEC_RAW, frameCorruptEnv, frameCorruptEnv)
		env.LogicalSha256[0] ^= 0xff // corrupt envelope SHA-256
		return StoredObject{Envelope: env, Reader: io.NopCloser(bytes.NewReader(frameCorruptEnv))}, nil
	}
	f.store.objects[tidTruncated] = func() (StoredObject, error) {
		return StoredObject{
			Envelope: makeEnvelope(tidTruncated, objectsv1.StorageCodec_CODEC_RAW, frameTruncated, frameTruncated),
			Reader:   io.NopCloser(bytes.NewReader(frameTruncated[:52000])), // short read after chunk 0
		}, nil
	}
	f.store.objects[tidBadDigest] = func() (StoredObject, error) {
		bad := append([]byte(nil), frameBadDigest...)
		bad[len(bad)-1] ^= 0x01
		return StoredObject{
			Envelope: makeEnvelope(tidBadDigest, objectsv1.StorageCodec_CODEC_RAW, frameBadDigest, bad),
			Reader:   io.NopCloser(bytes.NewReader(bad)),
		}, nil
	}
	f.store.objects[tidTrailingGzip] = func() (StoredObject, error) {
		return StoredObject{
			Envelope: makeEnvelope(tidTrailingGzip, objectsv1.StorageCodec_CODEC_GZIP, frameTrailingGzip, gzWithTrail),
			Reader:   io.NopCloser(bytes.NewReader(gzWithTrail)),
		}, nil
	}

	makeWanted := func(tid model.TypedID, tok string) *objectsv1.WantedObject {
		return &objectsv1.WantedObject{
			ObjectId:   &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid)},
			ObjectKind: objectsv1.ObjectKind_RAW_BLOB,
			Grant:      f.makeGrant(tok, 3),
		}
	}
	reqID := [16]byte{9}
	wanted := []*objectsv1.WantedObject{
		makeWanted(tidUnknown, "t0"),
		makeWanted(tidDenied, "t1"),
		makeWanted(tidCorruptEnv, "t2"),
		makeWanted(tidTruncated, "t3"),
		makeWanted(tidBadDigest, "t4"),
		makeWanted(tidTrailingGzip, "t5"),
	}
	stream, err := f.client.GetObjects(ctx, &objectsv1.GetObjectsRequest{
		Context:   f.readContext(reqID),
		Wanted:    wanted,
		Transport: &objectsv1.RequestContext{ApiVersion: APIVersion, RequestId: append([]byte(nil), reqID[:]...)},
	})
	if err != nil {
		t.Fatal(err)
	}
	summary, err := ReceiveObjects(ctx, stream, wanted, MinResponseMessageBytes, MaxStreamBytes)
	if err != nil {
		t.Fatal(err)
	}
	if summary.CompletedCount != 0 {
		t.Fatalf("corrupt/unknown objects completed falsely: %+v", summary)
	}
	wantCodes := []objectsv1.ErrorCode{
		objectsv1.ErrorCode_NOT_FOUND,
		objectsv1.ErrorCode_NOT_FOUND,
		objectsv1.ErrorCode_CORRUPT_DATA,
		objectsv1.ErrorCode_CORRUPT_DATA,
		objectsv1.ErrorCode_CORRUPT_DATA,
		objectsv1.ErrorCode_CORRUPT_DATA,
	}
	for i, wantCode := range wantCodes {
		if summary.Items[i].Verified != nil || summary.Items[i].ErrorCode != wantCode {
			t.Fatalf("item %d: got=%+v wantCode=%v", i, summary.Items[i], wantCode)
		}
	}

	// Interrupted mid-stream transfer (client/stream cancels after first chunk) MUST never be treated as complete!
	tidMid, frameMid := canonicalBlobFixture(t, bytes.Repeat([]byte("M"), 120000))
	f.auth.items[tidMid] = AuthorizedReadItem{Allowed: true, LogicalPayloadBytes: 120000, ExpiresUnixMillis: f.auth.expiresMS}
	f.store.objects[tidMid] = func() (StoredObject, error) {
		return StoredObject{
			Envelope: makeEnvelope(tidMid, objectsv1.StorageCodec_CODEC_RAW, frameMid, frameMid),
			Reader:   io.NopCloser(bytes.NewReader(frameMid)),
		}, nil
	}
	midCancelCtx, midCancel := context.WithCancel(ctx)
	reqIDMid := [16]byte{10}
	wantedMid := []*objectsv1.WantedObject{makeWanted(tidMid, "tm")}
	midStream, err := f.client.GetObjects(midCancelCtx, &objectsv1.GetObjectsRequest{
		Context:   f.readContext(reqIDMid),
		Wanted:    wantedMid,
		Transport: &objectsv1.RequestContext{ApiVersion: APIVersion, RequestId: append([]byte(nil), reqIDMid[:]...)},
	})
	if err != nil {
		midCancel()
		t.Fatal(err)
	}
	// Receive start + first chunk, then cancel!
	if _, err := midStream.Recv(); err != nil {
		midCancel()
		t.Fatal(err)
	}
	if _, err := midStream.Recv(); err != nil {
		midCancel()
		t.Fatal(err)
	}
	midCancel()
	if got, err := ReceiveObjects(ctx, midStream, wantedMid, MinResponseMessageBytes, MaxStreamBytes); err == nil || got.CompletedCount != 0 {
		t.Fatalf("interrupted stream accepted as complete: got=%+v err=%v", got, err)
	}
	// Wait for active stream slot cleanup on server before subsequent tests.
	deadline := time.Now().Add(2 * time.Second)
	for {
		f.auth.mu.Lock()
		active := len(f.auth.activeStreams)
		f.auth.mu.Unlock()
		if active == 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
}

func TestGetObjectsDuplicateTIDsAndStreamQuotaSuppressRemainingLookups(t *testing.T) {
	f := startObjectRPCFixture(t, TierAuthority, []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW}, MinResponseMessageBytes)
	defer f.cleanup()
	ctx := f.authCtx(context.Background())

	// Duplicate TID rejected BEFORE lookup.
	tid, frame := canonicalBlobFixture(t, []byte("dup"))
	reqID := [16]byte{11}
	dupReq := &objectsv1.GetObjectsRequest{
		Context: f.readContext(reqID),
		Wanted: []*objectsv1.WantedObject{
			{ObjectId: &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid)}, ObjectKind: objectsv1.ObjectKind_RAW_BLOB, Grant: f.makeGrant("a", 1)},
			{ObjectId: &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid)}, ObjectKind: objectsv1.ObjectKind_RAW_BLOB, Grant: f.makeGrant("b", 2)},
		},
		Transport: &objectsv1.RequestContext{ApiVersion: APIVersion, RequestId: append([]byte(nil), reqID[:]...)},
	}
	stDup, err := f.client.GetObjects(ctx, dupReq)
	if err == nil {
		_, err = stDup.Recv()
	}
	if status.Code(err) != codes.InvalidArgument || len(f.store.opened) != 0 {
		t.Fatalf("duplicate TID: err=%v opened=%d", err, len(f.store.opened))
	}

	// Stream byte budget exhaustion emits RESOURCE_EXHAUSTED for remaining items WITHOUT looking them up!
	tid2, frame2 := canonicalBlobFixture(t, bytes.Repeat([]byte("Z"), 80000))
	f.auth.items[tid2] = AuthorizedReadItem{Allowed: true, LogicalPayloadBytes: 80000, ExpiresUnixMillis: f.auth.expiresMS}
	f.auth.items[tid] = AuthorizedReadItem{Allowed: true, LogicalPayloadBytes: 3, ExpiresUnixMillis: f.auth.expiresMS}
	f.store.objects[tid2] = func() (StoredObject, error) {
		return StoredObject{Envelope: makeEnvelope(tid2, objectsv1.StorageCodec_CODEC_RAW, frame2, frame2), Reader: io.NopCloser(bytes.NewReader(frame2))}, nil
	}
	f.store.objects[tid] = func() (StoredObject, error) {
		return StoredObject{Envelope: makeEnvelope(tid, objectsv1.StorageCodec_CODEC_RAW, frame, frame), Reader: io.NopCloser(bytes.NewReader(frame))}, nil
	}
	minQuota := uint32(StreamTerminalReserveBytes)
	reqID2 := [16]byte{12}
	wantedQuota := []*objectsv1.WantedObject{
		{ObjectId: &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid2)}, ObjectKind: objectsv1.ObjectKind_RAW_BLOB, Grant: f.makeGrant("q0", 4)},
		{ObjectId: &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid)}, ObjectKind: objectsv1.ObjectKind_RAW_BLOB, Grant: f.makeGrant("q1", 5)},
	}
	stQuota, err := f.client.GetObjects(ctx, &objectsv1.GetObjectsRequest{
		Context:        f.readContext(reqID2),
		Wanted:         wantedQuota,
		MaxStreamBytes: minQuota, // exactly terminal reserve, so 80KB item exceeds stream budget!
		Transport:      &objectsv1.RequestContext{ApiVersion: APIVersion, RequestId: append([]byte(nil), reqID2[:]...)},
	})
	if err != nil {
		t.Fatal(err)
	}
	summary, err := ReceiveObjects(ctx, stQuota, wantedQuota, MinResponseMessageBytes, uint64(minQuota))
	if err != nil {
		t.Fatal(err)
	}
	if summary.CompletedCount != 0 || summary.Items[0].ErrorCode != objectsv1.ErrorCode_RESOURCE_EXHAUSTED ||
		summary.Items[1].ErrorCode != objectsv1.ErrorCode_RESOURCE_EXHAUSTED {
		t.Fatalf("unexpected quota summary: %+v", summary)
	}
	// Item 1 was never even looked up after Item 0 exhausted stream quota!
	if len(f.store.opened) != 1 || f.store.opened[0] != tid2 {
		t.Fatalf("item after exhaustion was looked up: %v", f.store.opened)
	}
}

func TestMerkleProofVectorAndGetObjectRange(t *testing.T) {
	// Verify literal test vector from api/proto/objects.proto lines 407-413:
	// payload "abc", chunk_size=2 -> leaf0, leaf1, root exact hex hashes.
	root, proofs, err := ComputeBlobMerkleRoot([]byte("abc"), 2)
	if err != nil {
		t.Fatal(err)
	}
	l0 := merkleLeafHash(0, []byte("ab"))
	l1 := merkleLeafHash(1, []byte("c"))
	if len(proofs) != 2 ||
		hex.EncodeToString(l0[:]) != "e4dbf793a0cdf801ab28b5e1f685f441eb4a27ecec85b15e96639803f7c77c3a" ||
		hex.EncodeToString(l1[:]) != "61c92be82c59d7b7575180eee5fda2031ebb7f35cc25ff8eb5540c52aff78ede" ||
		hex.EncodeToString(root[:]) != "8a9d5e3047e61143a3be8a1fd0e4626f02ba281dd38708e9aa8d42b8aa7e60a4" {
		t.Fatalf("merkle test vector mismatch: root=%x", root)
	}
	if proofs[0][0].SiblingIsLeft || !proofs[1][0].SiblingIsLeft {
		t.Fatalf("unexpected sibling directions: %+v %+v", proofs[0], proofs[1])
	}
	if err := VerifyChunkMerkleProof(0, []byte("ab"), proofs[0], 2, root); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChunkMerkleProof(1, []byte("c"), proofs[1], 2, root); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChunkMerkleProof(0, []byte("ac"), proofs[0], 2, root); err == nil {
		t.Fatal("mutated chunk accepted")
	}

	// End-to-end GetRangePlan + GetObjectRange RPC with Ed25519 signature + proof check.
	f := startObjectRPCFixture(t, TierAuthority, []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW}, MaxResponseMessageBytes)
	defer f.cleanup()
	ctx := f.authCtx(context.Background())

	payload := []byte("hello-merkle-range-chunks!")
	tid, _ := canonicalBlobFixture(t, payload)
	blobID, err := model.NewBlobID(tid)
	if err != nil {
		t.Fatal(err)
	}
	const chunkSz uint32 = 8
	blobRoot, chunkProofs, err := ComputeBlobMerkleRoot(payload, chunkSz)
	if err != nil {
		t.Fatal(err)
	}
	f.auth.items[tid] = AuthorizedReadItem{Allowed: true, LogicalPayloadBytes: uint64(len(payload)), ExpiresUnixMillis: f.auth.expiresMS}

	pv := f.auth.policyVer
	plan := &objectsv1.BlobRangePlan{
		PlanVersion:       RangePlanVersion,
		BlobTid:           &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid)},
		RawPayloadBytes:   uint64(len(payload)),
		ChunkBytes:        chunkSz,
		LeafCount:         uint64(len(chunkProofs)),
		MerkleRoot:        blobRoot[:],
		IssuedUnixMillis:  uint64(f.now.UnixMilli()),
		ExpiresUnixMillis: uint64(f.auth.expiresMS),
		RepositoryId:      &objectsv1.RepositoryId{Value: append([]byte(nil), f.auth.repoID[:]...)},
		PolicyVersion:     &pv,
		EffectiveViewId:   append([]byte(nil), f.auth.viewID[:]...),
		Audience:          append([]byte(nil), f.auth.audience...),
		AuthorityKeyId:    append([]byte(nil), f.rangeKeyID...),
	}
	trBytes, err := RangePlanTranscript(plan)
	if err != nil {
		t.Fatal(err)
	}
	plan.Ed25519Signature = ed25519.Sign(f.rangePriv, trBytes)
	f.ranges.plans[blobID] = plan

	var vChunks []*objectsv1.VerifiedBlobChunk
	for i := range chunkProofs {
		start := i * int(chunkSz)
		end := min(start+int(chunkSz), len(payload))
		vChunks = append(vChunks, &objectsv1.VerifiedBlobChunk{
			ChunkIndex:      uint64(i),
			RawPayloadChunk: append([]byte(nil), payload[start:end]...),
			Proof:           chunkProofs[i],
		})
	}
	f.ranges.chunks[blobID] = vChunks

	reqID := [16]byte{13}
	off, length := uint64(8), uint64(len(payload)-8)
	planResp, err := f.client.GetRangePlan(ctx, &objectsv1.GetRangePlanRequest{
		Context:           f.readContext(reqID),
		BlobTid:           &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid)},
		ExactObjectGrant:  f.makeGrant("rg-1", 6),
		RequestedInterval: &commonv1.PayloadInterval{Offset: &off, Length: &length},
		Transport:         &objectsv1.RequestContext{ApiVersion: APIVersion, RequestId: append([]byte(nil), reqID[:]...)},
	})
	if err != nil || planResp.GetValue() == nil {
		t.Fatalf("GetRangePlan failed: resp=%+v err=%v", planResp, err)
	}

	reqID2 := [16]byte{14}
	rangeResp, err := f.client.GetObjectRange(ctx, &objectsv1.GetObjectRangeRequest{
		Context:           f.readContext(reqID2),
		BlobTid:           &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid)},
		Plan:              planResp.GetValue().Plan,
		ExactObjectGrant:  f.makeGrant("rg-2", 6),
		FirstChunkIndex:   1,
		ChunkCount:        uint32(len(chunkProofs) - 1),
		RequestedInterval: &commonv1.PayloadInterval{Offset: &off, Length: &length},
		Transport:         &objectsv1.RequestContext{ApiVersion: APIVersion, RequestId: append([]byte(nil), reqID2[:]...)},
	})
	if err != nil || rangeResp.GetValue() == nil || len(rangeResp.GetValue().Chunks) != len(chunkProofs)-1 {
		t.Fatalf("GetObjectRange failed: resp=%+v err=%v", rangeResp, err)
	}

	// Nonaligned interval MUST fail FAILED_PRECONDITION without exposing chunks.
	badOff := uint64(7)
	reqID3 := [16]byte{15}
	badAlign, err := f.client.GetObjectRange(ctx, &objectsv1.GetObjectRangeRequest{
		Context:           f.readContext(reqID3),
		BlobTid:           &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid)},
		Plan:              planResp.GetValue().Plan,
		ExactObjectGrant:  f.makeGrant("rg-3", 6),
		FirstChunkIndex:   1,
		ChunkCount:        uint32(len(chunkProofs) - 1),
		RequestedInterval: &commonv1.PayloadInterval{Offset: &badOff, Length: &length},
		Transport:         &objectsv1.RequestContext{ApiVersion: APIVersion, RequestId: append([]byte(nil), reqID3[:]...)},
	})
	if err != nil || badAlign.GetError() == nil || badAlign.GetError().Code != objectsv1.ErrorCode_FAILED_PRECONDITION {
		t.Fatalf("nonaligned interval: resp=%+v err=%v", badAlign, err)
	}

	// Corrupt chunk proof MUST return CORRUPT_DATA and release unused byte reservation.
	prevDebited := f.auth.debited
	f.ranges.chunks[blobID][1].RawPayloadChunk[0] ^= 0xff
	reqID4 := [16]byte{16}
	badChunk, err := f.client.GetObjectRange(ctx, &objectsv1.GetObjectRangeRequest{
		Context:           f.readContext(reqID4),
		BlobTid:           &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid)},
		Plan:              planResp.GetValue().Plan,
		ExactObjectGrant:  f.makeGrant("rg-4", 6),
		FirstChunkIndex:   1,
		ChunkCount:        uint32(len(chunkProofs) - 1),
		RequestedInterval: &commonv1.PayloadInterval{Offset: &off, Length: &length},
		Transport:         &objectsv1.RequestContext{ApiVersion: APIVersion, RequestId: append([]byte(nil), reqID4[:]...)},
	})
	if err != nil || badChunk.GetError() == nil || badChunk.GetError().Code != objectsv1.ErrorCode_CORRUPT_DATA || f.auth.debited != prevDebited {
		t.Fatalf("corrupt chunk: resp=%+v err=%v debited=%d prev=%d", badChunk, err, f.auth.debited, prevDebited)
	}

	// Conservative response-cap smaller than 16384 + count*(chunk+65536+64) returns RESOURCE_EXHAUSTED.
	reqID5 := [16]byte{17}
	tightCapResp, err := f.client.GetObjectRange(ctx, &objectsv1.GetObjectRangeRequest{
		Context:           f.readContext(reqID5),
		BlobTid:           &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid)},
		Plan:              planResp.GetValue().Plan,
		ExactObjectGrant:  f.makeGrant("rg-5", 6),
		FirstChunkIndex:   1,
		ChunkCount:        uint32(len(chunkProofs) - 1),
		RequestedInterval: &commonv1.PayloadInterval{Offset: &off, Length: &length},
		Transport: &objectsv1.RequestContext{
			ApiVersion:       APIVersion,
			RequestId:        append([]byte(nil), reqID5[:]...),
			MaxResponseBytes: MinResponseMessageBytes,
		},
	})
	if err != nil || tightCapResp.GetError() == nil || tightCapResp.GetError().Code != objectsv1.ErrorCode_RESOURCE_EXHAUSTED || f.auth.debited != prevDebited {
		t.Fatalf("tight cap range: resp=%+v err=%v debited=%d", tightCapResp, err, f.auth.debited)
	}
}

type fakeGetObjectsClient struct {
	grpc.ClientStream
	msgs []*objectsv1.GetObjectsResponse
	at   int
	err  error
}

func (c *fakeGetObjectsClient) Recv() (*objectsv1.GetObjectsResponse, error) {
	if c.at < len(c.msgs) {
		m := c.msgs[c.at]
		c.at++
		return m, nil
	}
	if c.err != nil {
		return nil, c.err
	}
	return nil, io.EOF
}

func TestReceiveObjectsRejectsMaliciousOrInterruptedStreams(t *testing.T) {
	f := startObjectRPCFixture(t, TierNode, []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW}, MinResponseMessageBytes)
	defer f.cleanup()
	ctx := context.Background()
	tid, frame := canonicalBlobFixture(t, []byte("hello-stream"))
	grant := f.makeGrant("g-rx", 7)
	reqID := make([]byte, 16)
	traceID := make([]byte, 16)
	meta := &objectsv1.ResponseMetadata{ApiVersion: APIVersion, RequestId: reqID, TraceId: traceID}
	wanted := []*objectsv1.WantedObject{{
		ObjectId:   &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid)},
		ObjectKind: objectsv1.ObjectKind_RAW_BLOB,
		Grant:      grant,
	}}
	env := makeEnvelope(tid, objectsv1.StorageCodec_CODEC_RAW, frame, frame)

	// 1. Premature EOF without StreamComplete MUST fail (even after DELIVERED_VERIFIED).
	noComplete := &fakeGetObjectsClient{msgs: []*objectsv1.GetObjectsResponse{
		{Metadata: meta, Sequence: 0, ItemIndex: 0, Grant: grant, Event: &objectsv1.GetObjectsResponse_Start{Start: &objectsv1.ObjectDelivery{Envelope: env}}},
		{Metadata: meta, Sequence: 1, ItemIndex: 0, Grant: grant, Event: &objectsv1.GetObjectsResponse_Chunk{Chunk: &objectsv1.ObjectChunk{EncodedOffset: 0, Data: frame}}},
		{Metadata: meta, Sequence: 2, ItemIndex: 0, Grant: grant, Event: &objectsv1.GetObjectsResponse_Terminal{Terminal: &objectsv1.ObjectOutcome{Code: objectsv1.ObjectOutcomeCode_DELIVERED_VERIFIED, CompletedObjectResumeToken: []byte("tok")}}},
	}}
	if sum, err := ReceiveObjects(ctx, noComplete, wanted, MaxResponseMessageBytes, MaxStreamBytes); err != ErrStreamProtocol || sum.CompletedCount != 0 {
		t.Fatalf("accepted stream without Complete: sum=%+v err=%v", sum, err)
	}

	// 2. Non-contiguous chunk offset or bad sequence MUST fail.
	badOffset := &fakeGetObjectsClient{msgs: []*objectsv1.GetObjectsResponse{
		{Metadata: meta, Sequence: 0, ItemIndex: 0, Grant: grant, Event: &objectsv1.GetObjectsResponse_Start{Start: &objectsv1.ObjectDelivery{Envelope: env}}},
		{Metadata: meta, Sequence: 1, ItemIndex: 0, Grant: grant, Event: &objectsv1.GetObjectsResponse_Chunk{Chunk: &objectsv1.ObjectChunk{EncodedOffset: 5, Data: frame}}},
	}}
	if sum, err := ReceiveObjects(ctx, badOffset, wanted, MaxResponseMessageBytes, MaxStreamBytes); err != ErrCorruptObject || sum.CompletedCount != 0 {
		t.Fatalf("accepted bad offset: sum=%+v err=%v", sum, err)
	}

	// 3. DELIVERED_VERIFIED without completion resume token MUST fail.
	noToken := &fakeGetObjectsClient{msgs: []*objectsv1.GetObjectsResponse{
		{Metadata: meta, Sequence: 0, ItemIndex: 0, Grant: grant, Event: &objectsv1.GetObjectsResponse_Start{Start: &objectsv1.ObjectDelivery{Envelope: env}}},
		{Metadata: meta, Sequence: 1, ItemIndex: 0, Grant: grant, Event: &objectsv1.GetObjectsResponse_Chunk{Chunk: &objectsv1.ObjectChunk{EncodedOffset: 0, Data: frame}}},
		{Metadata: meta, Sequence: 2, ItemIndex: 0, Grant: grant, Event: &objectsv1.GetObjectsResponse_Terminal{Terminal: &objectsv1.ObjectOutcome{Code: objectsv1.ObjectOutcomeCode_DELIVERED_VERIFIED}}},
	}}
	if sum, err := ReceiveObjects(ctx, noToken, wanted, MaxResponseMessageBytes, MaxStreamBytes); err != ErrCorruptObject || sum.CompletedCount != 0 {
		t.Fatalf("accepted DELIVERED_VERIFIED without token: sum=%+v err=%v", sum, err)
	}
}

func TestGetObjectsOversizeWrappedErrorsAndOversizedRangePlan(t *testing.T) {
	// 1. Oversize whole-object item (> MaxWholeFrameBytes-22) MUST emit ITEM_ERROR(FAILED_PRECONDITION)
	// before ReserveLogicalBytes or OpenObject are called.
	{
		f := startObjectRPCFixture(t, TierNode, []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW}, MinResponseMessageBytes)
		defer f.cleanup()
		ctx := f.authCtx(context.Background())

		tid, _ := canonicalBlobFixture(t, []byte("oversize-item"))
		f.auth.budget = 1 // ReserveLogicalBytes would return RESOURCE_EXHAUSTED if reached.
		f.auth.items[tid] = AuthorizedReadItem{
			Allowed:             true,
			LogicalPayloadBytes: MaxWholeFrameBytes - 21,
			ExpiresUnixMillis:   f.auth.expiresMS,
		}
		openCalled := false
		f.store.objects[tid] = func() (StoredObject, error) {
			openCalled = true
			return StoredObject{}, ErrObjectNotFound
		}

		reqID := [16]byte{30}
		wanted := []*objectsv1.WantedObject{{
			ObjectId:   &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid)},
			ObjectKind: objectsv1.ObjectKind_RAW_BLOB,
			Grant:      f.makeGrant("g-over", 9),
		}}
		stream, err := f.client.GetObjects(ctx, &objectsv1.GetObjectsRequest{
			Context:   f.readContext(reqID),
			Wanted:    wanted,
			Transport: &objectsv1.RequestContext{ApiVersion: APIVersion, RequestId: append([]byte(nil), reqID[:]...)},
		})
		if err != nil {
			t.Fatal(err)
		}
		summary, err := ReceiveObjects(ctx, stream, wanted, MinResponseMessageBytes, MaxStreamBytes)
		if err != nil {
			t.Fatalf("ReceiveObjects: %v", err)
		}
		if openCalled || f.auth.reserved != 0 {
			t.Fatalf("oversize check ran too late: openCalled=%v reserved=%d", openCalled, f.auth.reserved)
		}
		if len(summary.Items) != 1 || summary.Items[0].ErrorCode != objectsv1.ErrorCode_FAILED_PRECONDITION {
			t.Fatalf("oversize code mismatch: items=%+v", summary.Items)
		}
	}

	// 2. Wrapped AuthorityError and wrapped FailedPrecondition status inside CopyObject
	// MUST preserve UNAVAILABLE / FAILED_PRECONDITION rather than downgrading to CORRUPT_DATA.
	for _, tc := range []struct {
		name     string
		err      error
		wantCode objectsv1.ErrorCode
	}{
		{
			name:     "wrapped_authority_error",
			err:      AuthorityError{Code: AuthorityUnavailable},
			wantCode: objectsv1.ErrorCode_UNAVAILABLE,
		},
		{
			name:     "wrapped_grpc_failed_precondition",
			err:      status.Error(codes.FailedPrecondition, "grant expired mid-copy"),
			wantCode: objectsv1.ErrorCode_FAILED_PRECONDITION,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startObjectRPCFixture(t, TierNode, []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW}, MinResponseMessageBytes)
			defer f.cleanup()
			ctx := f.authCtx(context.Background())

			payload := bytes.Repeat([]byte("W"), 60000)
			tid, frame := canonicalBlobFixture(t, payload)
			f.auth.items[tid] = AuthorizedReadItem{
				Allowed:             true,
				LogicalPayloadBytes: uint64(len(payload)),
				ExpiresUnixMillis:   f.auth.expiresMS,
			}
			f.auth.freshnessErr = tc.err
			f.auth.freshnessOnCall = 2
			f.store.objects[tid] = func() (StoredObject, error) {
				return StoredObject{
					Envelope: makeEnvelope(tid, objectsv1.StorageCodec_CODEC_RAW, frame, frame),
					Reader:   io.NopCloser(bytes.NewReader(frame)),
				}, nil
			}

			reqID := [16]byte{31}
			wanted := []*objectsv1.WantedObject{{
				ObjectId:   &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid)},
				ObjectKind: objectsv1.ObjectKind_RAW_BLOB,
				Grant:      f.makeGrant("g-wrap", 10),
			}}
			stream, err := f.client.GetObjects(ctx, &objectsv1.GetObjectsRequest{
				Context:   f.readContext(reqID),
				Wanted:    wanted,
				Transport: &objectsv1.RequestContext{ApiVersion: APIVersion, RequestId: append([]byte(nil), reqID[:]...)},
			})
			if err != nil {
				t.Fatal(err)
			}
			summary, err := ReceiveObjects(ctx, stream, wanted, MinResponseMessageBytes, MaxStreamBytes)
			if err != nil {
				t.Fatalf("ReceiveObjects: %v", err)
			}
			if len(summary.Items) != 1 || summary.Items[0].ErrorCode != tc.wantCode {
				t.Fatalf("%s: got items=%+v wantCode=%v", tc.name, summary.Items, tc.wantCode)
			}
		})
	}

	// 3. Oversized BlobRangePlan (> MaxRangePlanBytes via unknown fields) MUST fail verifyPlan,
	// and an oversized plan sent over GetObjectRange RPC MUST return FAILED_PRECONDITION.
	{
		f := startObjectRPCFixture(t, TierAuthority, []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW}, MaxResponseMessageBytes)
		defer f.cleanup()
		ctx := f.authCtx(context.Background())

		payload := []byte("oversized-plan-blob")
		tid, _ := canonicalBlobFixture(t, payload)
		blobID, err := model.NewBlobID(tid)
		if err != nil {
			t.Fatal(err)
		}
		const chunkSz uint32 = 8
		blobRoot, chunkProofs, err := ComputeBlobMerkleRoot(payload, chunkSz)
		if err != nil {
			t.Fatal(err)
		}
		f.auth.items[tid] = AuthorizedReadItem{
			Allowed:             true,
			LogicalPayloadBytes: uint64(len(payload)),
			ExpiresUnixMillis:   f.auth.expiresMS,
		}
		pv := f.auth.policyVer
		plan := &objectsv1.BlobRangePlan{
			PlanVersion:       RangePlanVersion,
			BlobTid:           &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid)},
			RawPayloadBytes:   uint64(len(payload)),
			ChunkBytes:        chunkSz,
			LeafCount:         uint64(len(chunkProofs)),
			MerkleRoot:        blobRoot[:],
			IssuedUnixMillis:  uint64(f.now.UnixMilli()),
			ExpiresUnixMillis: uint64(f.auth.expiresMS),
			RepositoryId:      &objectsv1.RepositoryId{Value: append([]byte(nil), f.auth.repoID[:]...)},
			PolicyVersion:     &pv,
			EffectiveViewId:   append([]byte(nil), f.auth.viewID[:]...),
			Audience:          append([]byte(nil), f.auth.audience...),
			AuthorityKeyId:    append([]byte(nil), f.rangeKeyID...),
		}
		trBytes, err := RangePlanTranscript(plan)
		if err != nil {
			t.Fatal(err)
		}
		plan.Ed25519Signature = ed25519.Sign(f.rangePriv, trBytes)

		oversizedUnknown := proto.Clone(plan).(*objectsv1.BlobRangePlan)
		var unk []byte
		unk = protowire.AppendTag(unk, 99, protowire.BytesType)
		unk = protowire.AppendBytes(unk, bytes.Repeat([]byte("P"), MaxRangePlanBytes))
		oversizedUnknown.ProtoReflect().SetUnknown(unk)
		if proto.Size(oversizedUnknown) <= MaxRangePlanBytes {
			t.Fatalf("expected oversized plan > %d bytes, got %d", MaxRangePlanBytes, proto.Size(oversizedUnknown))
		}
		reqID := [16]byte{32}
		if err := f.handler.verifyPlan(oversizedUnknown, blobID, f.readContext(reqID), uint64(len(payload)), f.now.UnixMilli()); err == nil {
			t.Fatal("verifyPlan accepted plan exceeding MaxRangePlanBytes")
		}

		oversizedRPC := proto.Clone(plan).(*objectsv1.BlobRangePlan)
		oversizedRPC.AuthorityKeyId = bytes.Repeat([]byte("K"), MaxRangePlanBytes)
		if proto.Size(oversizedRPC) <= MaxRangePlanBytes {
			t.Fatalf("expected RPC oversized plan > %d bytes, got %d", MaxRangePlanBytes, proto.Size(oversizedRPC))
		}
		off, length := uint64(0), uint64(len(payload))
		resp, err := f.client.GetObjectRange(ctx, &objectsv1.GetObjectRangeRequest{
			Context:           f.readContext(reqID),
			BlobTid:           &objectsv1.TypedObjectId{CanonicalTid: tidBytes(tid)},
			Plan:              oversizedRPC,
			ExactObjectGrant:  f.makeGrant("rg-oversize", 6),
			FirstChunkIndex:   0,
			ChunkCount:        uint32(len(chunkProofs)),
			RequestedInterval: &commonv1.PayloadInterval{Offset: &off, Length: &length},
			Transport:         &objectsv1.RequestContext{ApiVersion: APIVersion, RequestId: append([]byte(nil), reqID[:]...)},
		})
		if err != nil || resp.GetError() == nil || resp.GetError().Code != objectsv1.ErrorCode_FAILED_PRECONDITION {
			t.Fatalf("oversized plan: resp=%+v err=%v", resp, err)
		}
	}
}
