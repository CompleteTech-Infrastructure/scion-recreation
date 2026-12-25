//go:build darwin || linux

package cache

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type nodeTestAuthPort struct {
	mu               sync.Mutex
	repoID           [16]byte
	audience         []byte
	policyVer        uint64
	expiresMS        int64
	allowIDs         map[model.TypedID]uint64
	freshnessErr     error
	onCheckFreshness func()
	authCalls        atomic.Int64
}

func (a *nodeTestAuthPort) AuthorizeReadBatch(_ context.Context, req objectrpc.ReadBatchAuthRequest) (objectrpc.ReadBatchAuthResult, error) {
	a.authCalls.Add(1)
	if req.ReadContext == nil || !bytes.Equal(req.ReadContext.Request.RepositoryId, a.repoID[:]) {
		return objectrpc.ReadBatchAuthResult{}, objectrpc.AuthorityError{Code: objectrpc.AuthorityDenied}
	}
	if req.Session.Claims().Repository != a.repoID {
		return objectrpc.ReadBatchAuthResult{}, objectrpc.AuthorityError{Code: objectrpc.AuthorityDenied}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	items := make([]objectrpc.AuthorizedReadItem, len(req.Wanted))
	for i, w := range req.Wanted {
		tid, err := model.ParseTypedID(w.ObjectId.GetCanonicalTid())
		if err != nil {
			items[i] = objectrpc.AuthorizedReadItem{Allowed: false, DenyCode: objectsv1.ErrorCode_NOT_FOUND}
			continue
		}
		claimSess := req.Session.Claims().Session
		if w.Grant == nil || !bytes.Equal(w.Grant.RepositoryId, a.repoID[:]) ||
			!bytes.Equal(w.Grant.PrincipalSessionBinding, claimSess[:]) {
			items[i] = objectrpc.AuthorizedReadItem{Allowed: false, DenyCode: objectsv1.ErrorCode_NOT_FOUND}
			continue
		}
		plen, ok := a.allowIDs[tid]
		if !ok {
			items[i] = objectrpc.AuthorizedReadItem{Allowed: false, DenyCode: objectsv1.ErrorCode_NOT_FOUND}
			continue
		}
		items[i] = objectrpc.AuthorizedReadItem{
			Allowed:             true,
			LogicalPayloadBytes: plen,
			ExpiresUnixMillis:   a.expiresMS,
		}
	}
	return objectrpc.ReadBatchAuthResult{
		Lease: objectrpc.StreamLease{
			StreamSessionID: []byte("node-stream-1"),
			BatchBinding:    []byte("batch-1"),
			PolicyVersion:   a.policyVer,
			EffectiveViewID: []byte("view-1"),
			Audience:        append([]byte(nil), a.audience...),
			RepositoryID:    a.repoID,
			ExpiresMillis:   a.expiresMS,
		},
		Items: items,
	}, nil
}

func (a *nodeTestAuthPort) ReserveLogicalBytes(context.Context, objectrpc.StreamLease, uint64) (objectrpc.ByteReservation, error) {
	return nodeNoopRes{}, nil
}

type nodeNoopRes struct{}

func (nodeNoopRes) CommitOrRelease(uint64) error { return nil }

func (a *nodeTestAuthPort) CheckFreshness(context.Context, objectrpc.StreamLease, uint32, *commonv1.ObjectGrant, int64) error {
	a.mu.Lock()
	err := a.freshnessErr
	cb := a.onCheckFreshness
	a.mu.Unlock()
	if cb != nil {
		cb()
	}
	return err
}

func (a *nodeTestAuthPort) VerifyCompletionToken(context.Context, objectrpc.StreamLease, uint32, objectsv1.ObjectKind, model.TypedID, uint32, *commonv1.ObjectGrant, []byte, int64) (objectrpc.CompletionStatus, error) {
	return objectrpc.CompletionValid, nil
}

func (a *nodeTestAuthPort) IssueCompletionToken(_ context.Context, _ objectrpc.StreamLease, idx uint32, _ objectsv1.ObjectKind, id model.TypedID, _ uint32, _ *commonv1.ObjectGrant, _ int64) ([]byte, error) {
	raw, _ := id.MarshalBinary()
	return append([]byte{byte(idx)}, raw...), nil
}

func (a *nodeTestAuthPort) AuthorizeRange(_ context.Context, req objectrpc.RangeAuthRequest) (objectrpc.AuthorizedRange, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if req.ReadContext == nil || !bytes.Equal(req.ReadContext.Request.RepositoryId, a.repoID[:]) ||
		req.Session.Claims().Repository != a.repoID {
		return objectrpc.AuthorizedRange{}, objectrpc.AuthorityError{Code: objectrpc.AuthorityDenied}
	}
	plen, ok := a.allowIDs[req.BlobID.TypedID()]
	if !ok {
		return objectrpc.AuthorizedRange{}, objectrpc.AuthorityError{Code: objectrpc.AuthorityDenied}
	}
	return objectrpc.AuthorizedRange{
		Lease: objectrpc.StreamLease{
			StreamSessionID: []byte("node-stream-1"),
			BatchBinding:    []byte("batch-1"),
			PolicyVersion:   a.policyVer,
			EffectiveViewID: []byte("view-1"),
			Audience:        append([]byte(nil), a.audience...),
			RepositoryID:    a.repoID,
			ExpiresMillis:   a.expiresMS,
		},
		LogicalPayload:    plen,
		ExpiresUnixMillis: a.expiresMS,
	}, nil
}

type nodeTestRangeStore struct {
	plans  map[model.BlobID]*objectsv1.BlobRangePlan
	chunks map[model.BlobID][]*objectsv1.VerifiedBlobChunk
}

func (r *nodeTestRangeStore) GetRangePlan(_ context.Context, _ [16]byte, blob model.BlobID, _ objectrpc.PayloadInterval, _ []byte, _ []byte, _ uint64) (*objectsv1.BlobRangePlan, error) {
	if p, ok := r.plans[blob]; ok {
		return p, nil
	}
	return nil, objectrpc.ErrObjectNotFound
}

func (r *nodeTestRangeStore) ReadRangeChunks(_ context.Context, _ [16]byte, blob model.BlobID, _ *objectsv1.BlobRangePlan, firstChunk uint64, chunkCount uint32) ([]*objectsv1.VerifiedBlobChunk, error) {
	c, ok := r.chunks[blob]
	if !ok || firstChunk >= uint64(len(c)) {
		return nil, objectrpc.ErrObjectNotFound
	}
	end := int(firstChunk) + int(chunkCount)
	if end > len(c) {
		end = len(c)
	}
	return c[firstChunk:end], nil
}

type nodeTestUpstream struct {
	calls atomic.Int64
	objs  map[model.TypedID][]byte
}

func (u *nodeTestUpstream) OpenObject(_ context.Context, kind objectsv1.ObjectKind, id model.TypedID, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
	u.calls.Add(1)
	frame, ok := u.objs[id]
	if !ok {
		return objectrpc.StoredObject{}, objectrpc.ErrObjectNotFound
	}
	raw, _ := id.MarshalBinary()
	dig := id.Digest()
	return objectrpc.StoredObject{
		Envelope: &objectsv1.ObjectEnvelope{
			EnvelopeVersion:   objectrpc.EnvelopeVersion,
			Codec:             objectsv1.StorageCodec_CODEC_RAW,
			ObjectKind:        kind,
			ObjectId:          &objectsv1.TypedObjectId{CanonicalTid: raw},
			LogicalFrameBytes: uint64(len(frame)),
			LogicalSha256:     dig[:],
			EncodedBytes:      uint64(len(frame)),
		},
		Reader: io.NopCloser(bytes.NewReader(frame)),
	}, nil
}

type nodeSigner struct {
	idPub  ed25519.PublicKey
	idPriv ed25519.PrivateKey
	sPub   ed25519.PublicKey
	sPriv  ed25519.PrivateKey
	rev    map[string]bool
	mu     sync.Mutex
}

func newNodeSigner(t *testing.T, clock *atomic.Int64) (*nodeSigner, *authz.SessionVerifier) {
	t.Helper()
	idPub, idPriv, err := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x11}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	sPub, sPriv, err := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x22}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	ns := &nodeSigner{idPub: idPub, idPriv: idPriv, sPub: sPub, sPriv: sPriv, rev: make(map[string]bool)}
	nowFn := func() (time.Time, error) { return time.Unix(clock.Load(), 0).UTC(), nil }
	idRes, err := authz.NewIdentityResolver(
		"node-a",
		map[string]map[string]ed25519.PublicKey{"id-iss": {"k1": idPub}},
		nowFn,
		func(_ context.Context, c authz.IdentityClaims) (authz.RevocationState, error) {
			ns.mu.Lock()
			defer ns.mu.Unlock()
			if ns.rev[c.Subject] {
				return authz.RevocationRevoked, nil
			}
			return authz.RevocationActive, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authz.NewSessionVerifier(
		idRes,
		"node-a",
		map[string]map[string]ed25519.PublicKey{"sess-iss": {"sk1": sPub}},
		nowFn,
	)
	if err != nil {
		t.Fatal(err)
	}
	return ns, verifier
}

func (ns *nodeSigner) makeSession(t *testing.T, subject string, repo [16]byte, sess [32]byte, notBefore, exp int64) (*authz.IdentityCredential, *authz.SessionProof) {
	t.Helper()
	ic := authz.IdentityClaims{
		Issuer:        "id-iss",
		KeyID:         "k1",
		Subject:       subject,
		Class:         authz.BuildJob,
		Audience:      "node-a",
		NotBeforeUnix: notBefore - 10,
		ExpiresAtUnix: exp + 100,
	}
	idTr := []byte("CANOPY\x00INTERNAL-IDENTITY\x00V1\x00")
	for _, s := range []string{ic.Issuer, ic.KeyID, ic.Subject, string(ic.Class), ic.Audience} {
		idTr = binary.BigEndian.AppendUint32(idTr, uint32(len(s)))
		idTr = append(idTr, s...)
	}
	idTr = binary.BigEndian.AppendUint64(idTr, uint64(ic.NotBeforeUnix))
	idTr = binary.BigEndian.AppendUint64(idTr, uint64(ic.ExpiresAtUnix))
	idSig := ed25519.Sign(ns.idPriv, idTr)
	cred := &authz.IdentityCredential{Claims: ic, Signature: idSig}
	credHash, err := authz.IdentityCredentialHash(cred)
	if err != nil {
		t.Fatal(err)
	}
	sc := authz.SessionClaims{
		AuthorityIssuer: "sess-iss",
		KeyID:           "sk1",
		Principal:       authz.PrincipalID{Issuer: "id-iss", Subject: subject, Class: authz.BuildJob},
		CredentialHash:  credHash,
		Audience:        "node-a",
		Tenant:          "tenant-a",
		Repository:      repo,
		Session:         sess,
		Generation:      1,
		NotBeforeUnix:   notBefore,
		ExpiresAtUnix:   exp,
	}
	sTr, err := authz.SessionTranscript(sc)
	if err != nil {
		t.Fatal(err)
	}
	sSig := ed25519.Sign(ns.sPriv, sTr)
	return cred, &authz.SessionProof{Version: 1, Claims: sc, Signature: sSig}
}

func makeNodeCanonicalBlob(t *testing.T, payload []byte) (model.BlobID, []byte) {
	t.Helper()
	ctx := context.Background()
	bid, err := model.HashBlob(ctx, uint64(len(payload)), bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := model.EncodeBlob(ctx, &buf, uint64(len(payload)), bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	return bid, buf.Bytes()
}

func shortNodeDirs(t *testing.T) (cacheDir string, sockDir string) {
	t.Helper()
	base, err := os.MkdirTemp("/tmp", "ns-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	cacheDir = filepath.Join(base, "cache")
	sockDir = filepath.Join(base, "sock")
	if err := os.Mkdir(cacheDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(sockDir, 0710); err != nil {
		t.Fatal(err)
	}
	return cacheDir, sockDir
}

func readNodeWholeObject(t *testing.T, client objectsv1.ObjectServiceClient, ctx context.Context, rc *commonv1.ReadContext, bid model.BlobID, grant *commonv1.ObjectGrant) ([]byte, objectsv1.ErrorCode) {
	t.Helper()
	rawTID, _ := bid.TypedID().MarshalBinary()
	stream, err := client.GetObjects(ctx, &objectsv1.GetObjectsRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: objectrpc.APIVersion, RequestId: []byte("0123456789abcdef")},
		Context:   rc,
		Wanted: []*objectsv1.WantedObject{{
			ObjectKind: objectsv1.ObjectKind_RAW_BLOB,
			ObjectId:   &objectsv1.TypedObjectId{CanonicalTid: rawTID},
			Grant:      grant,
		}},
	})
	if err != nil {
		t.Fatalf("GetObjects start failed: %v", err)
	}
	var encoded bytes.Buffer
	for {
		resp, err := stream.Recv()
		if err == io.EOF {
			return nil, objectsv1.ErrorCode_ERROR_UNSPECIFIED
		}
		if err != nil {
			t.Fatalf("GetObjects recv failed: %v", err)
		}
		switch ev := resp.Event.(type) {
		case *objectsv1.GetObjectsResponse_Chunk:
			encoded.Write(ev.Chunk.Data)
		case *objectsv1.GetObjectsResponse_Terminal:
			if ev.Terminal.Code == objectsv1.ObjectOutcomeCode_ITEM_ERROR {
				return nil, ev.Terminal.Error.GetCode()
			}
			return encoded.Bytes(), objectsv1.ErrorCode_ERROR_UNSPECIFIED
		}
	}
}

func buildNodeFixture(t *testing.T, quota SessionQuota, mutateCfg func(*NodeSocketConfig)) (*NodeSocketServer, *Store, *nodeTestAuthPort, *nodeTestUpstream, *nodeSigner, *authz.SessionVerifier, *atomic.Int64, [16]byte) {
	t.Helper()
	cacheDir, sockDir := shortNodeDirs(t)
	store, err := OpenStore(cacheDir, Options{
		MaxMemoryBytes: 1 << 20,
		MaxDiskBytes:   2 << 20,
		MaxObjectBytes: 64 << 20,
		RecoveryBatch:  64,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	clock := &atomic.Int64{}
	clock.Store(1700000000)
	repo := [16]byte{0xaa, 0xbb, 1}
	ns, verifier := newNodeSigner(t, clock)
	adm, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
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

	rPub, rPriv, err := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x33}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	auth := &nodeTestAuthPort{
		repoID:    repo,
		audience:  []byte("node-a"),
		policyVer: 7,
		expiresMS: time.Unix(clock.Load()+120, 0).UnixMilli(),
		allowIDs:  make(map[model.TypedID]uint64),
	}
	upstream := &nodeTestUpstream{objs: make(map[model.TypedID][]byte)}
	ranges := &nodeTestRangeStore{
		plans:  make(map[model.BlobID]*objectsv1.BlobRangePlan),
		chunks: make(map[model.BlobID][]*objectsv1.VerifiedBlobChunk),
	}
	_ = rPriv

	jobUID := uint32(os.Geteuid()) + 1001
	jobUID2 := uint32(os.Geteuid()) + 1002
	cfg := NodeSocketConfig{
		SocketDir:       sockDir,
		SocketName:      "node.sock",
		SocketDirMode:   0710,
		SocketMode:      0660,
		AllowedPeerUIDs: []uint32{jobUID, jobUID2},
		Quota:           quota,
		Clock:           func() (time.Time, error) { return time.Unix(clock.Load(), 0).UTC(), nil },
		Store:           store,
		Upstream:        upstream,
		ObjectConfig: objectrpc.Config{
			Tier:             objectrpc.TierNode,
			ServingAudience:  []byte("node-a"),
			UploadAudience:   []byte("authority-upload"),
			MaxClockError:    500 * time.Millisecond,
			Clock:            func() (time.Time, error) { return time.Unix(clock.Load(), 0).UTC(), nil },
			TrustedRangeKeys: map[string]ed25519.PublicKey{"rk1": rPub},
		},
		Authority: auth,
		Ranges:    ranges,
		Gate:      gate,
		Verifier:  verifier,
		peerCredReader: func(net.Conn) (PeerCredentials, error) {
			return PeerCredentials{UID: jobUID, GID: jobUID, PID: int32(os.Getpid()), HasPID: true}, nil
		},
	}
	if mutateCfg != nil {
		mutateCfg(&cfg)
	}
	srv, err := OpenNodeSocketServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv, store, auth, upstream, ns, verifier, clock, repo
}

func makeNodeReadContext(repo [16]byte, sess [32]byte, policyVer uint64) *commonv1.ReadContext {
	apiVer := objectrpc.APIVersion
	return &commonv1.ReadContext{
		Request: &commonv1.DiscoveryContext{
			ApiVersion:   &apiVer,
			RepositoryId: append([]byte(nil), repo[:]...),
			RequestId:    []byte("0123456789abcdef"),
		},
		StreamSessionId:         bytes.Repeat([]byte{0x51}, 32),
		BatchBinding:            bytes.Repeat([]byte{0x52}, 32),
		EffectiveViewId:         bytes.Repeat([]byte{0x53}, 32),
		PolicyVersion:           &policyVer,
		PrincipalSessionBinding: append([]byte(nil), sess[:]...),
		Audience:                []byte("node-a"),
	}
}

func makeNodeGrant(repo [16]byte, sess [32]byte, policyVer uint64, expMS int64, tok string) *commonv1.ObjectGrant {
	ver := commonv1.GrantVersion_GRANTS_V1
	purp := commonv1.GrantPurpose_READ
	return &commonv1.ObjectGrant{
		OpaqueAuthorityToken:    []byte(tok),
		ExactScopeBinding:       bytes.Repeat([]byte{0x44}, 32),
		Audience:                []byte("node-a"),
		PolicyVersion:           &policyVer,
		EffectiveViewId:         bytes.Repeat([]byte{0x53}, 32),
		ExpiresUnixMillis:       &expMS,
		RepositoryId:            append([]byte(nil), repo[:]...),
		PrincipalSessionBinding: append([]byte(nil), sess[:]...),
		Version:                 &ver,
		Purpose:                 &purp,
	}
}

func TestNodeSocketObjectProtocolEndToEndAndCacheIsolation(t *testing.T) {
	// First verify REAL kernel SO_PEERCRED / LOCAL_PEERCRED returns this process's
	// daemon UID + PID, AND a real socket configured with non-daemon AllowedPeerUIDs
	// (peerCredReader == nil) rejects the cache-owner UID at handshake!
	_, kernelSockDir := shortNodeDirs(t)
	kernelSockPath := filepath.Join(kernelSockDir, "kern.sock")
	rawLis, err := net.Listen("unix", kernelSockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawLis.Close()
	peerCh := make(chan PeerCredentials, 1)
	errCh := make(chan error, 1)
	go func() {
		conn, aerr := rawLis.Accept()
		if aerr != nil {
			errCh <- aerr
			return
		}
		defer conn.Close()
		creds, cerr := readUnixPeerCredentials(conn)
		errCh <- cerr
		peerCh <- creds
	}()
	cDial, err := net.Dial("unix", kernelSockPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = cDial.Close()
	if cerr := <-errCh; cerr != nil {
		t.Fatalf("readUnixPeerCredentials failed: %v", cerr)
	}
	kernCreds := <-peerCh
	if kernCreds.UID != uint32(os.Geteuid()) || !kernCreds.HasPID || kernCreds.PID != int32(os.Getpid()) {
		t.Fatalf("unexpected real kernel peer creds: %+v (want uid=%d pid=%d)", kernCreds, os.Geteuid(), os.Getpid())
	}

	// Real handshake without peerCredReader override rejects same-UID (cache-owner) dialer!
	kernSrv, _, _, _, nsKern, _, clockKern, repoKern := buildNodeFixture(t, DefaultSessionQuota(), func(cfg *NodeSocketConfig) {
		cfg.peerCredReader = nil
	})
	ccOwner, err := DialNodeSocket(kernSrv.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ccOwner.Close()
	credKern, proofKern := nsKern.makeSession(t, "daemon-self", repoKern, [32]byte{0x99, 1}, clockKern.Load()-10, clockKern.Load()+60)
	ctxKern, _ := transport.AppendSessionMetadata(context.Background(), credKern, proofKern)
	apiVerKern := objectrpc.APIVersion
	if _, err := objectsv1.NewObjectServiceClient(ccOwner).Capabilities(ctxKern, &objectsv1.CapabilitiesRequest{
		Context:   &commonv1.DiscoveryContext{ApiVersion: &apiVerKern, RepositoryId: repoKern[:], RequestId: []byte("0123456789abcdef")},
		Transport: &objectsv1.RequestContext{ApiVersion: objectrpc.APIVersion, RequestId: []byte("0123456789abcdef")},
	}); err == nil {
		t.Fatal("expected real kernel SO_PEERCRED handshake to reject cache-owner UID")
	}
	if kernSrv.Stats().RejectedConnections == 0 {
		t.Fatal("expected RejectedConnections > 0 when cache-owner UID connected")
	}

	jobUID := uint32(os.Geteuid()) + 1001
	var seenRealPeer atomic.Bool
	srv, store, auth, upstream, ns, _, clock, repo := buildNodeFixture(t, DefaultSessionQuota(), func(cfg *NodeSocketConfig) {
		cfg.PeerAuthorizer = func(ctx context.Context, p PeerCredentials, _ authz.VerifiedSession) error {
			gotP, ok := PeerCredentialsFromContext(ctx)
			if !ok || gotP != p || p.UID != jobUID || !p.HasPID || p.PID != int32(os.Getpid()) {
				return errors.New("unexpected peer credentials")
			}
			seenRealPeer.Store(true)
			return nil
		}
	})

	payloadCached := []byte("cached-verified-node-payload")
	bidCached, frameCached := makeNodeCanonicalBlob(t, payloadCached)
	if _, err := store.PutFrame(context.Background(), bidCached.TypedID(), frameCached); err != nil {
		t.Fatal(err)
	}
	payloadUp := []byte("upstream-read-through-payload")
	bidUp, frameUp := makeNodeCanonicalBlob(t, payloadUp)
	upstream.objs[bidUp.TypedID()] = frameUp

	payloadSecret := []byte("other-job-secret-object")
	bidSecret, frameSecret := makeNodeCanonicalBlob(t, payloadSecret)
	if _, err := store.PutFrame(context.Background(), bidSecret.TypedID(), frameSecret); err != nil {
		t.Fatal(err)
	}

	auth.mu.Lock()
	auth.allowIDs[bidCached.TypedID()] = uint64(len(payloadCached))
	auth.allowIDs[bidUp.TypedID()] = uint64(len(payloadUp))
	auth.mu.Unlock()

	sessA := [32]byte{0x11, 1}
	credA, proofA := ns.makeSession(t, "job-a", repo, sessA, clock.Load()-10, clock.Load()+60)
	cc, err := DialNodeSocket(srv.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	client := objectsv1.NewObjectServiceClient(cc)
	ctxA, err := transport.AppendSessionMetadata(context.Background(), credA, proofA)
	if err != nil {
		t.Fatal(err)
	}

	// Verify Capabilities RPC + real kernel peer credentials attached.
	apiVer := objectrpc.APIVersion
	capResp, err := client.Capabilities(ctxA, &objectsv1.CapabilitiesRequest{
		Context:   &commonv1.DiscoveryContext{ApiVersion: &apiVer, RepositoryId: repo[:], RequestId: []byte("0123456789abcdef")},
		Transport: &objectsv1.RequestContext{ApiVersion: objectrpc.APIVersion, RequestId: []byte("0123456789abcdef")},
	})
	if err != nil || capResp.GetValue() == nil {
		t.Fatalf("Capabilities failed: resp=%+v err=%v", capResp, err)
	}
	if !seenRealPeer.Load() {
		t.Fatal("expected real kernel PeerCredentialsFromContext on Unix socket RPC")
	}

	rc := makeNodeReadContext(repo, sessA, 7)
	grant := makeNodeGrant(repo, sessA, 7, clock.Load()*1000+60000, "tok-a")

	// Memory cache hit: upstream must NOT be called.
	gotFrame, code := readNodeWholeObject(t, client, ctxA, rc, bidCached, grant)
	if code != objectsv1.ErrorCode_ERROR_UNSPECIFIED || !bytes.Equal(gotFrame, frameCached) {
		t.Fatalf("memory hit mismatch: code=%v got=%d want=%d", code, len(gotFrame), len(frameCached))
	}
	if upstream.calls.Load() != 0 {
		t.Fatalf("unexpected upstream call on cache hit: %d", upstream.calls.Load())
	}

	// Evict memory tier -> disk tier hit verified via private 0400 file, still zero upstream calls.
	if !store.EvictMemory(bidCached.TypedID()) {
		t.Fatal("expected memory eviction to succeed")
	}
	gotFrame, code = readNodeWholeObject(t, client, ctxA, rc, bidCached, grant)
	if code != objectsv1.ErrorCode_ERROR_UNSPECIFIED || !bytes.Equal(gotFrame, frameCached) {
		t.Fatalf("disk hit mismatch: code=%v", code)
	}
	if upstream.calls.Load() != 0 {
		t.Fatalf("unexpected upstream call on disk hit: %d", upstream.calls.Load())
	}

	// Cache miss reads through optional upstream cleanly.
	gotFrame, code = readNodeWholeObject(t, client, ctxA, rc, bidUp, grant)
	if code != objectsv1.ErrorCode_ERROR_UNSPECIFIED || !bytes.Equal(gotFrame, frameUp) {
		t.Fatalf("upstream miss read-through failed: code=%v", code)
	}
	if upstream.calls.Load() != 1 {
		t.Fatalf("expected 1 upstream call on miss, got %d", upstream.calls.Load())
	}

	// Denied / unauthorized secret object cached by another job cannot be read or probed.
	_, denyCode := readNodeWholeObject(t, client, ctxA, rc, bidSecret, grant)
	if denyCode != objectsv1.ErrorCode_NOT_FOUND {
		t.Fatalf("expected NOT_FOUND for unauthorized secret object, got %v", denyCode)
	}

	// Corrupt disk cache file must fail closed (CORRUPT_DATA) and NEVER fall back to upstream.
	store.EvictMemory(bidUp.TypedID())
	if _, err := store.PutFrame(context.Background(), bidUp.TypedID(), frameUp); err != nil {
		t.Fatal(err)
	}
	store.EvictMemory(bidUp.TypedID())
	store.diskMu.Lock()
	entry := store.diskMap[bidUp.TypedID()]
	fname := entry.filename
	store.diskMu.Unlock()
	if err := os.Chmod(filepath.Join(store.diskPath, fname), 0600); err != nil {
		t.Fatal(err)
	}
	corrupt := append([]byte(nil), frameUp...)
	corrupt[len(corrupt)-1] ^= 0xff
	if err := os.WriteFile(filepath.Join(store.diskPath, fname), corrupt, 0400); err != nil {
		t.Fatal(err)
	}
	upBefore := upstream.calls.Load()
	_, corrCode := readNodeWholeObject(t, client, ctxA, rc, bidUp, grant)
	if corrCode != objectsv1.ErrorCode_CORRUPT_DATA {
		t.Fatalf("expected CORRUPT_DATA on tampered disk cache, got %v", corrCode)
	}
	if upstream.calls.Load() != upBefore {
		t.Fatalf("corrupt cache bypassed to upstream: before=%d after=%d", upBefore, upstream.calls.Load())
	}
}

func TestNodeSocketPerSessionQuotasAndConcurrency(t *testing.T) {
	quota := SessionQuota{
		MaxRequests:     3,
		MaxConcurrent:   1,
		MaxLogicalBytes: 40,
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var blockOnce sync.Once

	srv, store, auth, _, ns, _, clock, repo := buildNodeFixture(t, quota, func(cfg *NodeSocketConfig) {
		cfg.PeerAuthorizer = func(ctx context.Context, _ PeerCredentials, vs authz.VerifiedSession) error {
			if vs.Claims().Principal.Subject == "job-slow" {
				blockOnce.Do(func() {
					close(entered)
					<-release
				})
			}
			return ctx.Err()
		}
	})

	p1 := []byte("0123456789012345678901234") // 25 bytes
	bid1, frame1 := makeNodeCanonicalBlob(t, p1)
	if _, err := store.PutFrame(context.Background(), bid1.TypedID(), frame1); err != nil {
		t.Fatal(err)
	}
	auth.mu.Lock()
	auth.allowIDs[bid1.TypedID()] = uint64(len(p1))
	auth.mu.Unlock()

	// Session A hits MaxLogicalBytes (40): 1st GetObjects (25) succeeds, 2nd (25 -> 50 > 40) hits RESOURCE_EXHAUSTED,
	// 3rd Capabilities succeeds, 4th call hits MaxRequests=3 -> ResourceExhausted.
	sessA := [32]byte{0x21, 1}
	credA, proofA := ns.makeSession(t, "job-quota", repo, sessA, clock.Load()-10, clock.Load()+60)
	ccA, err := DialNodeSocket(srv.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ccA.Close()
	cA := objectsv1.NewObjectServiceClient(ccA)
	ctxA, _ := transport.AppendSessionMetadata(context.Background(), credA, proofA)
	rcA := makeNodeReadContext(repo, sessA, 7)
	gA := makeNodeGrant(repo, sessA, 7, clock.Load()*1000+60000, "tok-a")

	if _, code := readNodeWholeObject(t, cA, ctxA, rcA, bid1, gA); code != objectsv1.ErrorCode_ERROR_UNSPECIFIED {
		t.Fatalf("expected 1st read to succeed, got %v", code)
	}
	if _, code := readNodeWholeObject(t, cA, ctxA, rcA, bid1, gA); code != objectsv1.ErrorCode_RESOURCE_EXHAUSTED {
		t.Fatalf("expected RESOURCE_EXHAUSTED on logical-byte quota overflow, got %v", code)
	}
	apiVer := objectrpc.APIVersion
	capReq := &objectsv1.CapabilitiesRequest{
		Context:   &commonv1.DiscoveryContext{ApiVersion: &apiVer, RepositoryId: repo[:], RequestId: []byte("0123456789abcdef")},
		Transport: &objectsv1.RequestContext{ApiVersion: objectrpc.APIVersion, RequestId: []byte("0123456789abcdef")},
	}
	if _, err := cA.Capabilities(ctxA, capReq); err != nil {
		t.Fatalf("3rd request within MaxRequests=3 failed: %v", err)
	}
	if _, err := cA.Capabilities(ctxA, capReq); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted on 4th request (>MaxRequests=3), got %v", err)
	}

	// Independent session B still has its own full quota!
	sessB := [32]byte{0x22, 1}
	credB, proofB := ns.makeSession(t, "job-slow", repo, sessB, clock.Load()-10, clock.Load()+60)
	ccB, err := DialNodeSocket(srv.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ccB.Close()
	cB := objectsv1.NewObjectServiceClient(ccB)
	ctxB, _ := transport.AppendSessionMetadata(context.Background(), credB, proofB)

	doneFirst := make(chan error, 1)
	go func() {
		_, err := cB.Capabilities(ctxB, capReq)
		doneFirst <- err
	}()
	<-entered
	if _, err := cB.Capabilities(ctxB, capReq); status.Code(err) != codes.ResourceExhausted {
		close(release)
		t.Fatalf("expected ResourceExhausted when exceeding MaxConcurrent=1, got %v", err)
	}
	close(release)
	if err := <-doneFirst; err != nil {
		t.Fatalf("first concurrent call failed: %v", err)
	}

	// Verify GetObjectRange charges LogicalBytes ONCE (not 2x) and releases quota on invalid proof failure.
	_, rPrivRange, err := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x33}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	rangeStore := &nodeTestRangeStore{
		plans:  make(map[model.BlobID]*objectsv1.BlobRangePlan),
		chunks: make(map[model.BlobID][]*objectsv1.VerifiedBlobChunk),
	}
	rangeQuota := SessionQuota{MaxRequests: 10, MaxConcurrent: 2, MaxLogicalBytes: 40}
	srvRange, _, authRange, _, nsRange, verifierRange, clockRange, repoRange := buildNodeFixture(t, rangeQuota, func(cfg *NodeSocketConfig) {
		cfg.Ranges = rangeStore
	})
	authRange.mu.Lock()
	authRange.allowIDs[bid1.TypedID()] = uint64(len(p1))
	authRange.mu.Unlock()
	rawTID1, _ := bid1.TypedID().MarshalBinary()
	leafRoot, chunkProofs, err := objectrpc.ComputeBlobMerkleRoot(p1, uint32(len(p1)))
	if err != nil {
		t.Fatal(err)
	}
	pvRange := uint64(7)
	planRange := &objectsv1.BlobRangePlan{
		PlanVersion:       objectrpc.RangePlanVersion,
		BlobTid:           &objectsv1.TypedObjectId{CanonicalTid: rawTID1},
		RawPayloadBytes:   uint64(len(p1)),
		ChunkBytes:        uint32(len(p1)),
		LeafCount:         uint64(len(chunkProofs)),
		MerkleRoot:        leafRoot[:],
		IssuedUnixMillis:  uint64(clockRange.Load() * 1000),
		ExpiresUnixMillis: uint64(clockRange.Load()*1000 + 25000),
		RepositoryId:      &objectsv1.RepositoryId{Value: append([]byte(nil), repoRange[:]...)},
		PolicyVersion:     &pvRange,
		EffectiveViewId:   bytes.Repeat([]byte{0x53}, 32),
		Audience:          []byte("node-a"),
		AuthorityKeyId:    []byte("rk1"),
	}
	trRange, err := objectrpc.RangePlanTranscript(planRange)
	if err != nil {
		t.Fatal(err)
	}
	planRange.Ed25519Signature = ed25519.Sign(rPrivRange, trRange)
	rangeStore.plans[bid1] = planRange
	// Inject corrupt payload first to prove failed GetObjectRange burns 0 logical bytes.
	rangeStore.chunks[bid1] = []*objectsv1.VerifiedBlobChunk{{
		ChunkIndex:      0,
		RawPayloadChunk: bytes.Repeat([]byte("X"), len(p1)),
		Proof:           chunkProofs[0],
	}}
	sessR := [32]byte{0x23, 1}
	credR, proofR := nsRange.makeSession(t, "job-range", repoRange, sessR, clockRange.Load()-10, clockRange.Load()+60)
	vsR, err := verifierRange.VerifySession(context.Background(), credR, proofR)
	if err != nil {
		t.Fatal(err)
	}
	ctxR, _ := transport.AppendSessionMetadata(context.Background(), credR, proofR)
	ccR, err := DialNodeSocket(srvRange.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ccR.Close()
	cR := objectsv1.NewObjectServiceClient(ccR)
	rcR := makeNodeReadContext(repoRange, sessR, 7)
	gR := makeNodeGrant(repoRange, sessR, 7, clockRange.Load()*1000+60000, "tok-range")
	off0, len25 := uint64(0), uint64(len(p1))
	rangeReq := &objectsv1.GetObjectRangeRequest{
		Context:           rcR,
		BlobTid:           &objectsv1.TypedObjectId{CanonicalTid: rawTID1},
		Plan:              planRange,
		ExactObjectGrant:  gR,
		FirstChunkIndex:   0,
		ChunkCount:        1,
		RequestedInterval: &commonv1.PayloadInterval{Offset: &off0, Length: &len25},
		Transport:         &objectsv1.RequestContext{ApiVersion: objectrpc.APIVersion, RequestId: []byte("0123456789abcdef")},
	}
	if badResp, err := cR.GetObjectRange(ctxR, rangeReq); err != nil || badResp.GetError().GetCode() != objectsv1.ErrorCode_CORRUPT_DATA {
		t.Fatalf("expected CORRUPT_DATA on corrupt chunk proof, got resp=%+v err=%v", badResp, err)
	}
	if stR, ok := srvRange.SessionStats(vsR.ProofHash()); !ok || stR.LogicalBytesUsed != 0 || stR.LogicalBytesPinned != 0 {
		t.Fatalf("failed GetObjectRange leaked quota: ok=%v stats=%+v", ok, stR)
	}
	// Valid chunk: charges 25 once (succeeds under MaxLogicalBytes=40), 2nd 25-byte call exceeds 40.
	rangeStore.chunks[bid1] = []*objectsv1.VerifiedBlobChunk{{
		ChunkIndex:      0,
		RawPayloadChunk: append([]byte(nil), p1...),
		Proof:           chunkProofs[0],
	}}
	if respR, err := cR.GetObjectRange(ctxR, rangeReq); err != nil || len(respR.GetValue().GetChunks()) != 1 {
		t.Fatalf("valid GetObjectRange failed under MaxLogicalBytes=40: resp=%+v err=%v", respR, err)
	}
	if stR, ok := srvRange.SessionStats(vsR.ProofHash()); !ok || stR.LogicalBytesUsed != len25 {
		t.Fatalf("expected LogicalBytesUsed == %d (1x charge), got %+v", len25, stR)
	}
	if overResp, err := cR.GetObjectRange(ctxR, rangeReq); err != nil || overResp.GetError().GetCode() != objectsv1.ErrorCode_RESOURCE_EXHAUSTED {
		t.Fatalf("expected RESOURCE_EXHAUSTED on 2nd GetObjectRange (>40), got resp=%+v err=%v", overResp, err)
	}
}

func TestNodeSocketCrossUserDirectCacheAndSameUIDJobIsolation(t *testing.T) {
	// 1. Both unlisted foreign UID and cache-owner UID are rejected at Socket Handshake;
	// only explicitly allowed distinct job UID (e.g. euid+1001) may connect.
	daemonUID := uint32(os.Geteuid())
	jobUID := daemonUID + 1001
	foreignUID := daemonUID + 9999
	var peerOverride atomic.Uint32
	peerOverride.Store(jobUID)
	var seenCred atomic.Bool

	srv, store, auth, _, ns, verifier, clock, repo := buildNodeFixture(t, DefaultSessionQuota(), func(cfg *NodeSocketConfig) {
		cfg.RequireSessionHandle = true
		cfg.peerCredReader = func(c net.Conn) (PeerCredentials, error) {
			return PeerCredentials{UID: peerOverride.Load(), GID: jobUID, PID: 4242, HasPID: true}, nil
		}
		cfg.PeerAuthorizer = func(ctx context.Context, p PeerCredentials, _ authz.VerifiedSession) error {
			if p.UID == jobUID && p.HasPID && p.PID == 4242 {
				seenCred.Store(true)
			}
			return nil
		}
	})

	payloadA := []byte("job-a-confidential-bytes")
	bidA, frameA := makeNodeCanonicalBlob(t, payloadA)
	if _, err := store.PutFrame(context.Background(), bidA.TypedID(), frameA); err != nil {
		t.Fatal(err)
	}
	auth.mu.Lock()
	auth.allowIDs[bidA.TypedID()] = uint64(len(payloadA))
	auth.mu.Unlock()

	// Verify disk cache directory and files are strictly 0700 / 0400 owned by daemonUID (!= jobUID),
	// so jobUID has zero POSIX permission bits on the cache dir or object files.
	stDir, err := os.Stat(store.diskPath)
	if err != nil || stDir.Mode().Perm() != 0700 {
		t.Fatalf("cache disk dir mode not private 0700: %v err=%v", stDir, err)
	}
	entries, err := os.ReadDir(store.diskPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() == ".staging" {
			continue
		}
		fi, err := os.Stat(filepath.Join(store.diskPath, e.Name()))
		if err != nil || fi.Mode().Perm() != 0400 {
			t.Fatalf("cache object file %s mode not private 0400: %v err=%v", e.Name(), fi, err)
		}
	}

	// Foreign OS UID AND daemon/cache-owner UID cannot complete socket handshake -> RPC never enters handler.
	sessA := [32]byte{0x31, 1}
	credA, proofA := ns.makeSession(t, "job-a", repo, sessA, clock.Load()-10, clock.Load()+60)
	vsA, err := verifier.VerifySession(context.Background(), credA, proofA)
	if err != nil {
		t.Fatal(err)
	}
	handleA, err := srv.RegisterSessionHandle(context.Background(), PeerCredentials{UID: jobUID, PID: 4242, HasPID: true}, vsA)
	if err != nil {
		t.Fatal(err)
	}
	ctxA, _ := transport.AppendSessionMetadata(context.Background(), credA, proofA)
	ctxAWithHandle := AppendHandleMetadata(ctxA, handleA)
	apiVer := objectrpc.APIVersion
	capReq := &objectsv1.CapabilitiesRequest{
		Context:   &commonv1.DiscoveryContext{ApiVersion: &apiVer, RepositoryId: repo[:], RequestId: []byte("0123456789abcdef")},
		Transport: &objectsv1.RequestContext{ApiVersion: objectrpc.APIVersion, RequestId: []byte("0123456789abcdef")},
	}
	for _, badUID := range []uint32{foreignUID, daemonUID} {
		peerOverride.Store(badUID)
		ccBad, derr := DialNodeSocket(srv.SocketPath())
		if derr != nil {
			t.Fatal(derr)
		}
		if _, err := objectsv1.NewObjectServiceClient(ccBad).Capabilities(ctxAWithHandle, capReq); err == nil {
			_ = ccBad.Close()
			t.Fatalf("expected peer UID %d socket connection to be rejected", badUID)
		}
		_ = ccBad.Close()
	}
	if srv.Stats().RejectedConnections < 2 {
		t.Fatalf("expected RejectedConnections >= 2 for foreign and daemon UIDs, got %d", srv.Stats().RejectedConnections)
	}

	// Switch back to authorized jobUID: Job A binds handleA on ccA and succeeds.
	peerOverride.Store(jobUID)
	ccA, err := DialNodeSocket(srv.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ccA.Close()
	cA := objectsv1.NewObjectServiceClient(ccA)
	if _, err := cA.Capabilities(ctxAWithHandle, capReq); err != nil || !seenCred.Load() {
		t.Fatalf("Job A authorized call failed: err=%v seenCred=%v", err, seenCred.Load())
	}

	// Same jobUID Job B copies handleA + (credA, proofA) onto ccB -> REJECTED!
	ccB, err := DialNodeSocket(srv.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ccB.Close()
	cB := objectsv1.NewObjectServiceClient(ccB)
	if _, err := cB.Capabilities(ctxAWithHandle, capReq); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for copied handle/session on another socket conn, got %v", err)
	}

	// Same jobUID Job B without handle token -> REJECTED.
	sessB := [32]byte{0x32, 1}
	credB, proofB := ns.makeSession(t, "job-b", repo, sessB, clock.Load()-10, clock.Load()+60)
	ctxB, _ := transport.AppendSessionMetadata(context.Background(), credB, proofB)
	if _, err := cB.Capabilities(ctxB, capReq); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated when RequireSessionHandle=true and handle missing, got %v", err)
	}

	// Same jobUID Job B with its OWN valid handle cannot read Job A's object (secret grant mismatch -> NOT_FOUND),
	// nor can Job A switch principals on the same pinned connection ccA!
	vsB, err := verifier.VerifySession(context.Background(), credB, proofB)
	if err != nil {
		t.Fatal(err)
	}
	handleB, err := srv.RegisterSessionHandle(context.Background(), PeerCredentials{UID: jobUID, PID: 4242, HasPID: true}, vsB)
	if err != nil {
		t.Fatal(err)
	}
	ctxBWithHandle := AppendHandleMetadata(ctxB, handleB)
	rcWrong := makeNodeReadContext(repo, sessA, 7)
	gWrong := makeNodeGrant(repo, sessA, 7, clock.Load()*1000+60000, "tok-a")
	_, denyCode := readNodeWholeObject(t, cB, ctxBWithHandle, rcWrong, bidA, gWrong)
	if denyCode != objectsv1.ErrorCode_NOT_FOUND {
		t.Fatalf("expected NOT_FOUND for Job B probing Job A object, got %v", denyCode)
	}
	if _, err := cA.Capabilities(ctxBWithHandle, capReq); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected connection principal switch on ccA to be PermissionDenied, got %v", err)
	}
}

func TestNodeSocketDisconnectRevocationAndExpiryInvalidation(t *testing.T) {
	srv, store, auth, _, ns, _, clock, repo := buildNodeFixture(t, DefaultSessionQuota(), func(cfg *NodeSocketConfig) {
		cfg.RequireSessionHandle = false
	})
	payload := []byte("revocation-stream-bytes")
	bid, frame := makeNodeCanonicalBlob(t, payload)
	if _, err := store.PutFrame(context.Background(), bid.TypedID(), frame); err != nil {
		t.Fatal(err)
	}
	auth.mu.Lock()
	auth.allowIDs[bid.TypedID()] = uint64(len(payload))
	auth.mu.Unlock()

	apiVer := objectrpc.APIVersion
	capReq := &objectsv1.CapabilitiesRequest{
		Context:   &commonv1.DiscoveryContext{ApiVersion: &apiVer, RepositoryId: repo[:], RequestId: []byte("0123456789abcdef")},
		Transport: &objectsv1.RequestContext{ApiVersion: objectrpc.APIVersion, RequestId: []byte("0123456789abcdef")},
	}

	// Session 1: disconnect invalidates session handle immediately while Session 2 stays healthy.
	sess1 := [32]byte{0x41, 1}
	cred1, proof1 := ns.makeSession(t, "user-1", repo, sess1, clock.Load()-10, clock.Load()+60)
	ctx1, _ := transport.AppendSessionMetadata(context.Background(), cred1, proof1)

	sess2 := [32]byte{0x42, 1}
	cred2, proof2 := ns.makeSession(t, "user-2", repo, sess2, clock.Load()-10, clock.Load()+60)
	ctx2, _ := transport.AppendSessionMetadata(context.Background(), cred2, proof2)

	cc1, err := DialNodeSocket(srv.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := objectsv1.NewObjectServiceClient(cc1).Capabilities(ctx1, capReq); err != nil {
		t.Fatal(err)
	}
	cc2, err := DialNodeSocket(srv.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer cc2.Close()
	c2 := objectsv1.NewObjectServiceClient(cc2)
	if _, err := c2.Capabilities(ctx2, capReq); err != nil {
		t.Fatal(err)
	}

	_ = cc1.Close()
	// Wait briefly for server connection close callback to mark disconnected.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.Stats().ActiveConnections == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if srv.Stats().ActiveConnections != 1 {
		t.Fatalf("expected ActiveConnections == 1 after cc1 close, got %d", srv.Stats().ActiveConnections)
	}
	// Replay of disconnected Session 1 fails closed; Session 2 remains active.
	cc1Retry, err := DialNodeSocket(srv.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer cc1Retry.Close()
	if _, err := objectsv1.NewObjectServiceClient(cc1Retry).Capabilities(ctx1, capReq); err == nil {
		t.Fatal("expected replayed disconnected session to fail")
	}
	if _, err := c2.Capabilities(ctx2, capReq); err != nil {
		t.Fatalf("expected unaffected user-2 session to remain valid: %v", err)
	}

	// RevokePrincipal immediately blocks Session 2 without affecting Session 3.
	sess3 := [32]byte{0x43, 1}
	cred3, proof3 := ns.makeSession(t, "user-3", repo, sess3, clock.Load()-10, clock.Load()+60)
	ctx3, _ := transport.AppendSessionMetadata(context.Background(), cred3, proof3)
	cc3, err := DialNodeSocket(srv.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer cc3.Close()
	c3 := objectsv1.NewObjectServiceClient(cc3)

	srv.RevokePrincipal(proof2.Claims.Principal)
	if _, err := c2.Capabilities(ctx2, capReq); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied after RevokePrincipal, got %v", err)
	}
	if _, err := c3.Capabilities(ctx3, capReq); err != nil {
		t.Fatalf("expected user-3 unaffected by user-2 revocation: %v", err)
	}

	// Clock reaching ExpiresAtUnix - MaxClockError immediately invalidates Session 3.
	clock.Store(proof3.Claims.ExpiresAtUnix)
	if _, err := c3.Capabilities(ctx3, capReq); err == nil {
		t.Fatal("expected expired Session 3 to be rejected")
	}

	// Mid-stream RevokeSession stops multi-chunk delivery immediately.
	srvMid, storeMid, authMid, _, nsMid, verifierMid, clockMid, repoMid := buildNodeFixture(t, DefaultSessionQuota(), func(cfg *NodeSocketConfig) {
		cfg.ObjectConfig.DefaultMaxResponseBytes = objectrpc.MinResponseMessageBytes
	})
	bigPayload := bytes.Repeat([]byte("M"), 160<<10)
	bidBig, frameBig := makeNodeCanonicalBlob(t, bigPayload)
	if _, err := storeMid.PutFrame(context.Background(), bidBig.TypedID(), frameBig); err != nil {
		t.Fatal(err)
	}
	sessMid := [32]byte{0x44, 1}
	credMid, proofMid := nsMid.makeSession(t, "user-mid", repoMid, sessMid, clockMid.Load()-10, clockMid.Load()+60)
	vsMid, err := verifierMid.VerifySession(context.Background(), credMid, proofMid)
	if err != nil {
		t.Fatal(err)
	}
	var freshnessCalls atomic.Int32
	authMid.mu.Lock()
	authMid.allowIDs[bidBig.TypedID()] = uint64(len(bigPayload))
	authMid.onCheckFreshness = func() {
		// Call 1 = item preflight; Call 2 = chunk 1 -> revoke before chunk 2 check.
		if freshnessCalls.Add(1) == 2 {
			srvMid.RevokeSession(vsMid.ProofHash())
		}
	}
	authMid.mu.Unlock()
	ctxMid, _ := transport.AppendSessionMetadata(context.Background(), credMid, proofMid)
	ccMid, err := DialNodeSocket(srvMid.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ccMid.Close()
	cMid := objectsv1.NewObjectServiceClient(ccMid)
	rcMid := makeNodeReadContext(repoMid, sessMid, 7)
	gMid := makeNodeGrant(repoMid, sessMid, 7, clockMid.Load()*1000+60000, "tok-mid")
	rawBigTID, _ := bidBig.TypedID().MarshalBinary()
	streamMid, err := cMid.GetObjects(ctxMid, &objectsv1.GetObjectsRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: objectrpc.APIVersion, RequestId: []byte("0123456789abcdef")},
		Context:   rcMid,
		Wanted: []*objectsv1.WantedObject{{
			ObjectKind: objectsv1.ObjectKind_RAW_BLOB,
			ObjectId:   &objectsv1.TypedObjectId{CanonicalTid: rawBigTID},
			Grant:      gMid,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var midChunks int
	var gotMidCode objectsv1.ErrorCode
	for {
		resp, rerr := streamMid.Recv()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			t.Fatalf("unexpected stream error: %v", rerr)
		}
		switch ev := resp.Event.(type) {
		case *objectsv1.GetObjectsResponse_Chunk:
			midChunks++
		case *objectsv1.GetObjectsResponse_Terminal:
			if ev.Terminal.Code == objectsv1.ObjectOutcomeCode_ITEM_ERROR {
				gotMidCode = ev.Terminal.Error.GetCode()
			}
		}
	}
	if gotMidCode != objectsv1.ErrorCode_FAILED_PRECONDITION || midChunks != 1 {
		t.Fatalf("expected FAILED_PRECONDITION after 1 chunk on mid-stream RevokeSession, got %v (chunks=%d)", gotMidCode, midChunks)
	}

	// Full session table MUST NOT evict unexpired disconnected sessions or reset quotas.
	tightQuota := SessionQuota{MaxRequests: 1, MaxTrackedSessions: 1}
	srvCap, _, _, _, nsCap, _, clockCap, repoCap := buildNodeFixture(t, tightQuota, nil)
	capReqCap := &objectsv1.CapabilitiesRequest{
		Context:   &commonv1.DiscoveryContext{ApiVersion: &apiVer, RepositoryId: repoCap[:], RequestId: []byte("0123456789abcdef")},
		Transport: &objectsv1.RequestContext{ApiVersion: objectrpc.APIVersion, RequestId: []byte("0123456789abcdef")},
	}
	sessS := [32]byte{0x45, 1}
	credS, proofS := nsCap.makeSession(t, "sess-s", repoCap, sessS, clockCap.Load()-10, clockCap.Load()+30)
	ctxS, _ := transport.AppendSessionMetadata(context.Background(), credS, proofS)
	ccS, err := DialNodeSocket(srvCap.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := objectsv1.NewObjectServiceClient(ccS).Capabilities(ctxS, capReqCap); err != nil {
		_ = ccS.Close()
		t.Fatal(err)
	}
	_ = ccS.Close()
	deadlineCap := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadlineCap) && srvCap.Stats().ActiveConnections != 0 {
		time.Sleep(10 * time.Millisecond)
	}

	// Another session O cannot evict unexpired disconnected S; S remains rejected too!
	sessO := [32]byte{0x46, 1}
	credO, proofO := nsCap.makeSession(t, "sess-o", repoCap, sessO, clockCap.Load()-10, clockCap.Load()+120)
	ctxO, _ := transport.AppendSessionMetadata(context.Background(), credO, proofO)
	ccO, err := DialNodeSocket(srvCap.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ccO.Close()
	if _, err := objectsv1.NewObjectServiceClient(ccO).Capabilities(ctxO, capReqCap); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted rather than evicting unexpired disconnected session, got %v", err)
	}
	ccS2, err := DialNodeSocket(srvCap.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ccS2.Close()
	if _, err := objectsv1.NewObjectServiceClient(ccS2).Capabilities(ctxS, capReqCap); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected disconnected session S to remain rejected, got %v", err)
	}

	// Only once S expires (now >= S.ExpiresAtUnix) may table pressure reclaim S for O.
	clockCap.Store(proofS.Claims.ExpiresAtUnix)
	if _, err := objectsv1.NewObjectServiceClient(ccO).Capabilities(ctxO, capReqCap); err != nil {
		t.Fatalf("expected session O to succeed after S expired: %v", err)
	}
	if _, err := objectsv1.NewObjectServiceClient(ccS2).Capabilities(ctxS, capReqCap); err == nil {
		t.Fatal("expected expired session S to stay rejected")
	}

	// RevokeSession saturating MaxTrackedSessions=1 fails closed without unbounded map growth.
	srvCap.RevokeSession([32]byte{0xaa, 1})
	srvCap.RevokeSession([32]byte{0xab, 2})
	if _, err := objectsv1.NewObjectServiceClient(ccO).Capabilities(ctxO, capReqCap); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied on saturated revocation fail-closed guard, got %v", err)
	}
}

func TestNodeSocketConfigIsolationAndValidation(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "ns-val-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	cacheDir := filepath.Join(base, "cache")
	sockDir := filepath.Join(base, "sock")
	if err := os.Mkdir(cacheDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(sockDir, 0755); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(cacheDir, Options{MaxMemoryBytes: 1024, MaxDiskBytes: 2048, MaxObjectBytes: 512, RecoveryBatch: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	clock := &atomic.Int64{}
	clock.Store(1700000000)
	_, verifier := newNodeSigner(t, clock)
	adm, _ := authz.NewAdmission(authz.DefaultAdmissionLimits())
	gate, _ := transport.NewAdmissionGate(transport.GateConfig{Admission: adm, Verifier: verifier})
	auth := &nodeTestAuthPort{}

	baseCfg := NodeSocketConfig{
		SocketDir:       sockDir,
		SocketName:      "node.sock",
		SocketDirMode:   0710,
		SocketMode:      0660,
		AllowedPeerUIDs: []uint32{uint32(os.Geteuid()) + 1001},
		Store:           store,
		Authority:       auth,
		Gate:            gate,
		Verifier:        verifier,
		ObjectConfig: objectrpc.Config{
			Tier:            objectrpc.TierNode,
			ServingAudience: []byte("node-a"),
			UploadAudience:  []byte("up-a"),
			Clock:           func() (time.Time, error) { return time.Unix(clock.Load(), 0).UTC(), nil },
		},
	}

	// Reject empty AllowedPeerUIDs, UID 0 (root), and cache-owner/daemon UID.
	emptyUIDCfg := baseCfg
	emptyUIDCfg.AllowedPeerUIDs = nil
	if _, err := OpenNodeSocketServer(emptyUIDCfg); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty AllowedPeerUIDs, got %v", err)
	}
	rootUIDCfg := baseCfg
	rootUIDCfg.AllowedPeerUIDs = []uint32{0}
	if _, err := OpenNodeSocketServer(rootUIDCfg); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for UID 0, got %v", err)
	}
	selfUIDCfg := baseCfg
	selfUIDCfg.AllowedPeerUIDs = []uint32{uint32(os.Geteuid())}
	if _, err := OpenNodeSocketServer(selfUIDCfg); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for daemon/cache-owner UID, got %v", err)
	}

	// Reject world/group readable 0755 socket dir.
	if _, err := OpenNodeSocketServer(baseCfg); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable for 0755 socket dir, got %v", err)
	}

	// Reject co-locating socket inside private cache dir or nested subdir.
	sameDirCfg := baseCfg
	sameDirCfg.SocketDir = cacheDir
	sameDirCfg.SocketDirMode = 0700
	if _, err := OpenNodeSocketServer(sameDirCfg); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for socketDir == cacheDir, got %v", err)
	}
	nestedCache := filepath.Join(cacheDir, "sub")
	_ = os.Mkdir(nestedCache, 0700)
	nestedCfg := baseCfg
	nestedCfg.SocketDir = nestedCache
	nestedCfg.SocketDirMode = 0700
	if _, err := OpenNodeSocketServer(nestedCfg); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for socketDir inside cacheDir, got %v", err)
	}

	// Reject non-TierNode and insecure SocketDirMode/SocketMode/symlink dir.
	_ = os.Chmod(sockDir, 0710)
	wrongTier := baseCfg
	wrongTier.ObjectConfig.Tier = objectrpc.TierRegional
	if _, err := OpenNodeSocketServer(wrongTier); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for wrong Tier, got %v", err)
	}
	badMode := baseCfg
	badMode.SocketMode = 0666
	if _, err := OpenNodeSocketServer(badMode); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for world-writable socket mode, got %v", err)
	}
	symDir := filepath.Join(base, "sym-sock")
	_ = os.Symlink(sockDir, symDir)
	symCfg := baseCfg
	symCfg.SocketDir = symDir
	if _, err := OpenNodeSocketServer(symCfg); err == nil {
		t.Fatal("expected symlink socket dir to be rejected")
	}

	// Reject non-socket pre-existing file at SocketName (never unlink arbitrary file).
	_ = os.WriteFile(filepath.Join(sockDir, "node.sock"), []byte("keep"), 0600)
	if _, err := OpenNodeSocketServer(baseCfg); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable when non-socket occupies endpoint, got %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(sockDir, "node.sock")); err != nil || string(b) != "keep" {
		t.Fatalf("non-socket file was modified/removed: %q err=%v", b, err)
	}

	// Reject long socket paths exceeding sun_path cap and nil/invalid CachedObjectStore args.
	longCfg := baseCfg
	longCfg.SocketName = strings.Repeat("a", 120)
	if _, err := OpenNodeSocketServer(longCfg); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for overlong socket path, got %v", err)
	}
	if _, err := NewCachedObjectStore(nil, nil); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for nil store, got %v", err)
	}
	cs, err := NewCachedObjectStore(store, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.OpenObject(context.Background(), objectsv1.ObjectKind_RAW_BLOB, model.TypedID{}, nil); !errors.Is(err, ErrNodeSocketAuth) {
		t.Fatalf("expected ErrNodeSocketAuth without admitted session context, got %v", err)
	}

	// Nil receiver guards.
	var nilSrv *NodeSocketServer
	if err := nilSrv.Close(); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil server Close: %v", err)
	}
	if st := nilSrv.Stats(); st != (NodeSocketStats{}) {
		t.Fatalf("nil server Stats: %+v", st)
	}
	if p := nilSrv.SocketPath(); p != "" {
		t.Fatalf("nil server SocketPath: %q", p)
	}
	nilSrv.RevokeHandle("x")
	nilSrv.RevokeSession([32]byte{1})
	nilSrv.RevokePrincipal(authz.PrincipalID{})
	if _, err := DialNodeSocket("relative/path.sock"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for relative dial path, got %v", err)
	}
	_ = fmt.Sprint(baseCfg.SocketName)
}
