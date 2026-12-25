package changesets

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	commonv1 "canopy.local/canopy/api/gen/common/v1"
	controlv1 "canopy.local/canopy/api/gen/control/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
	"canopy.local/canopy/internal/storage/objects"
	"canopy.local/canopy/internal/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	grpcmd "google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const helperSubprocessEnv = "CANOPY_CHANGESET_RPC_HELPER"

func rpcIdentityTranscript(c authz.IdentityClaims) []byte {
	b := []byte("CANOPY\x00INTERNAL-IDENTITY\x00V1\x00")
	for _, s := range []string{c.Issuer, c.KeyID, c.Subject, string(c.Class), c.Audience} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	b = binary.BigEndian.AppendUint64(b, uint64(c.NotBeforeUnix))
	return binary.BigEndian.AppendUint64(b, uint64(c.ExpiresAtUnix))
}

func rpcSessionTranscript(c authz.SessionClaims) []byte {
	b := []byte("CANOPY\x00INTERNAL-SESSION\x00V1\x00")
	for _, s := range []string{c.AuthorityIssuer, c.KeyID, c.Principal.Issuer, c.Principal.Subject, string(c.Principal.Class), c.Audience, c.Tenant} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	b = append(b, c.CredentialHash[:]...)
	b = append(b, c.Repository[:]...)
	b = append(b, c.Session[:]...)
	b = binary.BigEndian.AppendUint64(b, c.Generation)
	b = binary.BigEndian.AppendUint64(b, uint64(c.NotBeforeUnix))
	return binary.BigEndian.AppendUint64(b, uint64(c.ExpiresAtUnix))
}

func attachSessionMetadata(t *testing.T, ctx context.Context, cred *authz.IdentityCredential, proof *authz.SessionProof) context.Context {
	t.Helper()
	out, err := transport.AppendSessionMetadata(ctx, cred, proof)
	if err != nil {
		t.Fatalf("AppendSessionMetadata: %v", err)
	}
	return out
}

func extractSessionMetadataStrings(t *testing.T, cred *authz.IdentityCredential, proof *authz.SessionProof) (string, string) {
	t.Helper()
	out := attachSessionMetadata(t, context.Background(), cred, proof)
	md, ok := grpcmd.FromOutgoingContext(out)
	if !ok {
		t.Fatal("missing outgoing metadata")
	}
	idVals := md.Get(transport.IdentityMetadataKey)
	sessVals := md.Get(transport.SessionMetadataKey)
	if len(idVals) != 1 || len(sessVals) != 1 {
		t.Fatalf("unexpected header counts: id=%d sess=%d", len(idVals), len(sessVals))
	}
	return idVals[0], sessVals[0]
}

func TestChangesetRPCChildProcessReader(t *testing.T) {
	if os.Getenv(helperSubprocessEnv) != "1" {
		return
	}
	addr := os.Getenv("CANOPY_HELPER_ADDR")
	repoB64 := os.Getenv("CANOPY_HELPER_REPO_B64")
	csB64 := os.Getenv("CANOPY_HELPER_CS_B64")
	credB64 := os.Getenv("CANOPY_HELPER_CRED_B64")
	sessB64 := os.Getenv("CANOPY_HELPER_SESS_B64")
	wantMsg := os.Getenv("CANOPY_HELPER_MSG")

	repoBytes, err := base64.StdEncoding.DecodeString(repoB64)
	if err != nil {
		t.Fatalf("decode repo: %v", err)
	}
	csBytes, err := base64.StdEncoding.DecodeString(csB64)
	if err != nil {
		t.Fatalf("decode cs: %v", err)
	}
	credRaw, err := base64.StdEncoding.DecodeString(credB64)
	if err != nil {
		t.Fatalf("decode cred: %v", err)
	}
	sessRaw, err := base64.StdEncoding.DecodeString(sessB64)
	if err != nil {
		t.Fatalf("decode sess: %v", err)
	}

	// Verify this child process has no local repository directory.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(wd); err != nil || len(entries) != 0 {
		t.Fatalf("expected empty working dir without local repository, got entries=%d err=%v", len(entries), err)
	}

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()

	client := controlv1.NewChangesetServiceClient(conn)
	ctx := grpcmd.NewOutgoingContext(context.Background(), grpcmd.Pairs(
		transport.IdentityMetadataKey, string(credRaw),
		transport.SessionMetadataKey, string(sessRaw),
	))
	reqID := bytes.Repeat([]byte{0x44}, 16)
	resp, err := client.GetChangeset(ctx, &controlv1.GetChangesetRequest{
		Context: &controlv1.RequestContext{
			ApiVersion:   ControlAPIVersion,
			RequestId:    reqID,
			RepositoryId: repoBytes,
			MaxWorkUnits: 1024,
		},
		ChangesetId: &controlv1.ChangesetId{Value: csBytes},
		AuthorizedSelection: &controlv1.GetChangesetRequest_SourceRead{
			SourceRead: true,
		},
	})
	if err != nil {
		t.Fatalf("GetChangeset rpc error: %v", err)
	}
	if resp.GetContext().GetError() != nil {
		t.Fatalf("GetChangeset response error: %+v", resp.GetContext().GetError())
	}
	rawCanonical := resp.GetFullyAuthorizedCanonicalBytes()
	if len(rawCanonical) == 0 {
		t.Fatalf("expected canonical bytes, got %+v", resp)
	}
	wantID, err := model.ParseChangesetID(csBytes)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := model.DecodeChangeset(context.Background(), bytes.NewReader(rawCanonical), wantID, model.MaxChangesetPayload)
	if err != nil {
		t.Fatalf("DecodeChangeset: %v", err)
	}
	gotID, err := model.HashChangeset(context.Background(), cs)
	if err != nil || gotID != wantID {
		t.Fatalf("HashChangeset mismatch: got=%v want=%v err=%v", gotID, wantID, err)
	}
	if string(cs.Snapshot().Message) != wantMsg {
		t.Fatalf("message mismatch: got=%q want=%q", cs.Snapshot().Message, wantMsg)
	}
}

type rpcTestHarness struct {
	t          *testing.T
	repoID     [16]byte
	authScope  authz.RepositoryScope
	clockNow   atomic.Int64
	idKey      ed25519.PrivateKey
	sessKey    ed25519.PrivateKey
	verifier   *authz.SessionVerifier
	admission  *authz.Admission
	repoPolicy *authz.RepositoryPolicyEngine
	pathEngine *authz.PathPolicyEngine
	objStore   *objects.Changesets
	meta       *rpcMetadataStore
	authorizer *rpcPolicyAuthorizer
	publisher  *rpcPublisher
	handler    *ChangesetServiceHandler
	server     *grpc.Server
	addr       string
}

type allowRPCObjects struct{}

func (allowRPCObjects) Authorize(context.Context, model.ChangesetID, string) error { return nil }

type rpcMetadataStore struct {
	mu          sync.Mutex
	pubs        map[model.ChangesetID]metadata.Publication
	byMut       map[string]metadata.PublicationStatus
	byEvent     map[metadata.EventID]metadata.Publication
	seq         int
	getPubErr   error
	pubHook     func(stage string) error
	statusHook  func(key string) (metadata.PublicationStatus, bool)
	getPubCalls atomic.Int64
}

func newRPCMetadataStore() *rpcMetadataStore {
	return &rpcMetadataStore{
		pubs:    make(map[model.ChangesetID]metadata.Publication),
		byMut:   make(map[string]metadata.PublicationStatus),
		byEvent: make(map[metadata.EventID]metadata.Publication),
	}
}

func (m *rpcMetadataStore) Publish(ctx context.Context, s metadata.Scope, r metadata.PublishRequest) (metadata.Publication, error) {
	if err := r.Validate(s); err != nil {
		return metadata.Publication{}, err
	}
	if _, err := metadata.NewPublicationIntent(ctx, s, r); err != nil {
		return metadata.Publication{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	mk := s.Principal + "\x00" + r.Mutation.Key
	if st, ok := m.byMut[mk]; ok {
		if st.Result.Changeset != r.ID {
			return metadata.Publication{}, metadata.ErrConflict
		}
		if st.State == metadata.WriteCommitted {
			return st.Result, nil
		}
		return metadata.Publication{}, st.Failure
	}
	for _, p := range r.Changeset.Snapshot().Parents {
		if _, ok := m.pubs[p]; !ok {
			return metadata.Publication{}, metadata.ErrFailedPrecondition
		}
	}
	if m.pubHook != nil {
		if err := m.pubHook("before-commit"); err != nil {
			return metadata.Publication{}, err
		}
	}
	m.seq++
	pub := metadata.Publication{
		Repository: s.Repository,
		Changeset:  r.ID,
		ID:         metadata.PublicationID(fmt.Sprintf("pub-rpc-%d", m.seq)),
		Event:      r.Event,
	}
	m.pubs[r.ID] = pub
	m.byEvent[r.Event] = pub
	m.byMut[mk] = metadata.PublicationStatus{State: metadata.WriteCommitted, Result: pub}
	if m.pubHook != nil {
		if err := m.pubHook("after-commit-unknown"); err != nil {
			return metadata.Publication{}, err
		}
	}
	return pub, nil
}

func (m *rpcMetadataStore) GetPublication(_ context.Context, _ metadata.Scope, id model.ChangesetID) (metadata.Publication, error) {
	m.getPubCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.getPubErr != nil {
		return metadata.Publication{}, m.getPubErr
	}
	pub, ok := m.pubs[id]
	if !ok {
		return metadata.Publication{}, metadata.ErrNotFound
	}
	return pub, nil
}

func (m *rpcMetadataStore) GetPublicationStatus(_ context.Context, s metadata.Scope, key string) (metadata.PublicationStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.statusHook != nil {
		if st, ok := m.statusHook(key); ok {
			return st, nil
		}
	}
	st, ok := m.byMut[s.Principal+"\x00"+key]
	if !ok {
		return metadata.PublicationStatus{}, metadata.ErrNotFound
	}
	return st, nil
}

func (m *rpcMetadataStore) CASRef(context.Context, metadata.Scope, metadata.RefCAS) (metadata.RefValue, error) {
	return metadata.RefValue{}, errors.New("CASRef forbidden on detached RPC")
}
func (m *rpcMetadataStore) GetRef(context.Context, metadata.Scope, string) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrNotFound
}
func (m *rpcMetadataStore) PutDerived(context.Context, metadata.Scope, metadata.DerivedWrite) (metadata.DerivedResult, error) {
	return metadata.DerivedResult{}, metadata.ErrFailedPrecondition
}
func (m *rpcMetadataStore) GetDerived(context.Context, metadata.Scope, metadata.DerivedIdentity) (metadata.DerivedResult, error) {
	return metadata.DerivedResult{}, metadata.ErrNotFound
}
func (m *rpcMetadataStore) ListOutbox(context.Context, metadata.Scope, metadata.OutboxQuery) (metadata.OutboxPage, error) {
	return metadata.OutboxPage{}, nil
}
func (m *rpcMetadataStore) AckOutbox(context.Context, metadata.Scope, metadata.EventID) error {
	return metadata.ErrNotFound
}

type rpcPublisher struct {
	objStore *objects.Changesets
	meta     *rpcMetadataStore
	budget   Budget
}

func (p *rpcPublisher) PublishDetached(ctx context.Context, scope metadata.Scope, req PublishDetachedRequest) (PublishDetachedResult, error) {
	if _, err := Validate(ctx, scope, req.Input, BaseExpectation{Mode: func() BaseMode {
		if len(req.Input.Parents) == 0 {
			return BaseRoot
		}
		return BaseDetached
	}()}, p.budget, Ports{
		Parents: p.meta,
		Trees:   treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error { return nil }),
	}); err != nil {
		return PublishDetachedResult{}, err
	}
	var encoded bytes.Buffer
	if err := model.EncodeChangeset(ctx, &encoded, req.Changeset); err != nil {
		return PublishDetachedResult{}, err
	}
	if _, err := p.objStore.Put(ctx, req.ID, bytes.NewReader(encoded.Bytes())); err != nil {
		return PublishDetachedResult{}, err
	}
	pubReq := metadata.PublishRequest{
		Mutation:  metadata.Mutation{Key: req.MutationKey},
		ID:        req.ID,
		Changeset: req.Changeset,
		Event:     metadata.EventID("evt-" + req.MutationKey),
	}
	digest, err := metadata.PublicationRequestDigest(ctx, scope, pubReq)
	if err != nil {
		return PublishDetachedResult{}, err
	}
	pubReq.Mutation.RequestDigest = digest
	pub, err := p.meta.Publish(ctx, scope, pubReq)
	if err != nil {
		return PublishDetachedResult{}, err
	}
	return PublishDetachedResult{ChangesetID: req.ID, PublicationID: pub.ID}, nil
}

type rpcPathEditsApplier struct {
	pub     *rpcPublisher
	repoID  [16]byte
	nextSeq atomic.Int64
}

func (a *rpcPathEditsApplier) ApplyPathEdits(ctx context.Context, scope metadata.Scope, req PathEditsRequest) (model.ChangesetID, error) {
	in := model.ChangesetInput{
		RepoID:     a.repoID,
		Parents:    []model.ChangesetID{req.BaseChangeset},
		Message:    []byte(fmt.Sprintf("path-edit-%d", a.nextSeq.Add(1))),
		Operations: req.Operations,
	}
	cs, err := model.NewChangeset(in)
	if err != nil {
		return model.ChangesetID{}, err
	}
	csID, err := model.HashChangeset(ctx, cs)
	if err != nil {
		return model.ChangesetID{}, err
	}
	res, err := a.pub.PublishDetached(ctx, scope, PublishDetachedRequest{
		MutationKey:           req.MutationKey,
		ExpectedPolicyVersion: req.ExpectedPolicyVersion,
		ExpectedBaseGen:       &req.ExpectedBaseGeneration,
		Input:                 in,
		ID:                    csID,
		Changeset:             cs,
		Session:               req.Session,
	})
	if err != nil {
		return model.ChangesetID{}, err
	}
	return res.ChangesetID, nil
}

type rpcPolicyAuthorizer struct {
	repoID           [16]byte
	authScope        authz.RepositoryScope
	repoPolicy       *authz.RepositoryPolicyEngine
	pathEngine       *authz.PathPolicyEngine
	policyVersion    uint64
	validProjection  [32]byte
	validGrantToken  []byte
	expectedBinding  [32]byte
	expectedAudience []byte
	projectedResult  *controlv1.ProjectedChangeset
}

func (a *rpcPolicyAuthorizer) toIdentity(session authz.VerifiedSession) authz.Identity {
	c := session.Claims()
	return authz.Identity{
		Principal: c.Principal,
		Audience:  c.Audience,
		ExpiresAt: time.Unix(c.ExpiresAtUnix, 0),
	}
}

func (a *rpcPolicyAuthorizer) AuthorizePublish(ctx context.Context, session authz.VerifiedSession, _ metadata.Scope, input model.ChangesetInput, _ model.ChangesetID) error {
	id := a.toIdentity(session)
	ver := a.policyVersion
	if _, err := a.repoPolicy.Evaluate(ctx, id, a.authScope, ver, authz.RepositoryWrite); err != nil {
		return err
	}
	checks := make([]authz.SourcePathAccess, 0, len(input.Operations))
	for _, op := range input.Operations {
		checks = append(checks, authz.SourcePathAccess{
			Selection: authz.PathSelector{Path: op.Path().Bytes()},
			Action:    authz.PathWrite,
		})
	}
	if len(checks) > 0 {
		_, err := a.pathEngine.EvaluateSourceAccess(ctx, id, a.authScope, ver, authz.SourceAccess{Paths: checks})
		return err
	}
	return nil
}

func (a *rpcPolicyAuthorizer) AuthorizeRepoRead(ctx context.Context, session authz.VerifiedSession, _ metadata.Scope) error {
	_, err := a.repoPolicy.Evaluate(ctx, a.toIdentity(session), a.authScope, a.policyVersion, authz.RepositoryRead)
	return err
}

func (a *rpcPolicyAuthorizer) AuthorizeSourceRead(ctx context.Context, session authz.VerifiedSession, _ metadata.Scope, csID model.ChangesetID, cs model.Changeset) (SourceReadDecision, error) {
	ident := a.toIdentity(session)
	ver := a.policyVersion
	snap := cs.Snapshot()

	// Check full-object-read: RepositoryRead + MetadataRead + HistoryRead + ROOT Traverse/List/Read + all ops readable.
	full := true
	if _, err := a.repoPolicy.Evaluate(ctx, ident, a.authScope, ver, authz.RepositoryMetadataRead); err != nil {
		full = false
	}
	if _, err := a.repoPolicy.Evaluate(ctx, ident, a.authScope, ver, authz.RepositoryHistoryRead); err != nil {
		full = false
	}
	if _, err := a.pathEngine.Evaluate(ctx, ident, a.authScope, ver, authz.PathSelector{Root: true}, authz.PathList); err != nil {
		full = false
	}
	var visOps []*controlv1.FileOperation
	for _, op := range snap.Operations {
		_, err := a.pathEngine.Evaluate(ctx, ident, a.authScope, ver, authz.PathSelector{Path: op.Path().Bytes()}, authz.PathRead)
		if err != nil {
			full = false
			continue
		}
		tag := controlv1.FileOperation_Tag(op.Tag())
		fop := &controlv1.FileOperation{Path: op.Path().Bytes(), Tag: &tag}
		if bid, ok := op.Target(); ok {
			rawB, _ := bid.TypedID().MarshalBinary()
			fop.Target = &controlv1.BlobId{Value: rawB}
		}
		visOps = append(visOps, fop)
	}
	if full {
		return SourceReadDecision{Mode: SourceReadFull}, nil
	}
	if len(visOps) == 0 {
		return SourceReadDecision{Mode: SourceReadDeny}, nil
	}
	rawDigest := csID.TypedID().Digest()
	projDigest := sha256.Sum256(append([]byte("proj:"), rawDigest[:]...))
	return SourceReadDecision{
		Mode: SourceReadProjected,
		Projected: &controlv1.ProjectedChangeset{
			ProjectionId:      &controlv1.ProjectionId{Value: projDigest[:]},
			VisibleOperations: visOps,
		},
	}, nil
}

func (a *rpcPolicyAuthorizer) ResolveProjectionRead(_ context.Context, _ authz.VerifiedSession, _ metadata.Scope, in *commonv1.ProjectionReadInput, _ int64) (*controlv1.ProjectedChangeset, error) {
	if !bytes.Equal(in.ProjectionId, a.validProjection[:]) ||
		!bytes.Equal(in.Grant.OpaqueAuthorityToken, a.validGrantToken) ||
		!bytes.Equal(in.Grant.PrincipalSessionBinding, a.expectedBinding[:]) ||
		!bytes.Equal(in.Grant.Audience, a.expectedAudience) {
		return nil, metadata.ErrNotFound
	}
	return proto.Clone(a.projectedResult).(*controlv1.ProjectedChangeset), nil
}

func newRPCTestHarness(t *testing.T) *rpcTestHarness {
	t.Helper()
	ctx := context.Background()
	repoID := [16]byte{0x10, 0x20, 0x30}
	authScope := authz.RepositoryScope{TenantID: "tenant-1", RepositoryID: "repo-1"}
	h := &rpcTestHarness{
		t:         t,
		repoID:    repoID,
		authScope: authScope,
		idKey:     ed25519.NewKeyFromSeed(bytes.Repeat([]byte{31}, 32)),
		sessKey:   ed25519.NewKeyFromSeed(bytes.Repeat([]byte{41}, 32)),
	}
	h.clockNow.Store(200)
	clock := func() (time.Time, error) {
		return time.Unix(h.clockNow.Load(), 0), nil
	}
	resolver, err := authz.NewIdentityResolver("authority", map[string]map[string]ed25519.PublicKey{
		"issuer-A": {"k1": h.idKey.Public().(ed25519.PublicKey)},
	}, clock, func(context.Context, authz.IdentityClaims) (authz.RevocationState, error) {
		return authz.RevocationActive, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authz.NewSessionVerifier(resolver, "authority", map[string]map[string]ed25519.PublicKey{
		"sess-auth": {"sk1": h.sessKey.Public().(ed25519.PublicKey)},
	}, clock)
	if err != nil {
		t.Fatal(err)
	}
	h.verifier = verifier

	admission, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		t.Fatal(err)
	}
	h.admission = admission

	repoPol, err := authz.NewRepositoryPolicy(authz.RepositoryPolicy{
		Scope:   authScope,
		Version: 1,
		Roles: []authz.RepositoryRole{
			{Name: "full", Allow: []authz.RepositoryCapability{authz.RepositoryRead, authz.RepositoryWrite, authz.RepositoryMetadataRead, authz.RepositoryHistoryRead}},
			{Name: "partial", Allow: []authz.RepositoryCapability{authz.RepositoryRead}},
			{Name: "none"},
		},
		Members: []authz.RepositoryMember{
			{Principal: authz.PrincipalID{Issuer: "issuer-A", Subject: "alice-writer", Class: authz.Human}, Active: true, Roles: []string{"full"}},
			{Principal: authz.PrincipalID{Issuer: "issuer-A", Subject: "bob-reader", Class: authz.Human}, Active: true, Roles: []string{"full"}},
			{Principal: authz.PrincipalID{Issuer: "issuer-A", Subject: "carol-partial", Class: authz.Human}, Active: true, Roles: []string{"partial"}},
			{Principal: authz.PrincipalID{Issuer: "issuer-A", Subject: "eve-denied", Class: authz.Human}, Active: true, Roles: []string{"none"}},
		},
	}, "authority", clock)
	if err != nil {
		t.Fatal(err)
	}
	h.repoPolicy = repoPol

	aliceID := authz.PrincipalID{Issuer: "issuer-A", Subject: "alice-writer", Class: authz.Human}
	bobID := authz.PrincipalID{Issuer: "issuer-A", Subject: "bob-reader", Class: authz.Human}
	carolID := authz.PrincipalID{Issuer: "issuer-A", Subject: "carol-partial", Class: authz.Human}
	pathPol, err := authz.NewPathPolicy(authz.PathPolicy{
		Scope:   authScope,
		Version: 1,
		Rules: []authz.PathRule{
			{Principal: aliceID, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead, authz.PathWrite}},
			{Principal: bobID, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
			{Principal: carolID, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList}},
			{Principal: carolID, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
			{Principal: carolID, Selector: authz.PathSelector{Path: []byte("secret")}, Deny: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
		},
	}, repoPol)
	if err != nil {
		t.Fatal(err)
	}
	h.pathEngine = pathPol

	objDir := filepath.Join(t.TempDir(), "objects")
	if err := os.MkdirAll(objDir, 0700); err != nil {
		t.Fatal(err)
	}
	objStore, err := objects.OpenChangesets(objDir, objects.Options{MaxPayload: model.MaxChangesetPayload, MaxConcurrentOps: 32, RecoveryBatch: 64}, allowRPCObjects{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := objStore.RecoverTemps(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = objStore.Close() })
	h.objStore = objStore

	_, _, budget := fixture()
	h.meta = newRPCMetadataStore()
	h.publisher = &rpcPublisher{objStore: objStore, meta: h.meta, budget: budget}
	h.authorizer = &rpcPolicyAuthorizer{
		repoID:        repoID,
		authScope:     authScope,
		repoPolicy:    repoPol,
		pathEngine:    pathPol,
		policyVersion: 1,
	}

	handler, err := NewChangesetService(ServiceConfig{
		Budget:           budget,
		MaxClockError:    2 * time.Second,
		Clock:            clock,
		MaxResponseBytes: 8 << 20,
	}, ServicePorts{
		Publisher:  h.publisher,
		Objects:    ObjectsReaderAdapter(objStore),
		Metadata:   h.meta,
		Authorizer: h.authorizer,
		PathEdits:  &rpcPathEditsApplier{pub: h.publisher, repoID: repoID},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.handler = handler

	gate, err := transport.NewAdmissionGate(transport.GateConfig{
		Admission: admission,
		Verifier:  verifier,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(gate.ServerOptions()...)
	gate.RegisterService(srv, &controlv1.ChangesetService_ServiceDesc, handler)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.server = srv
	h.addr = lis.Addr().String()
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() { srv.Stop() })
	return h
}

func (h *rpcTestHarness) mintCredentials(t *testing.T, subject string, repo [16]byte, sessSeed byte) (*authz.IdentityCredential, *authz.SessionProof) {
	t.Helper()
	ic := authz.IdentityClaims{
		Issuer:        "issuer-A",
		KeyID:         "k1",
		Subject:       subject,
		Audience:      "authority",
		Class:         authz.Human,
		NotBeforeUnix: 100,
		ExpiresAtUnix: 500,
	}
	cred := &authz.IdentityCredential{
		Claims:    ic,
		Signature: ed25519.Sign(h.idKey, rpcIdentityTranscript(ic)),
	}
	credHash, err := authz.IdentityCredentialHash(cred)
	if err != nil {
		t.Fatal(err)
	}
	sc := authz.SessionClaims{
		AuthorityIssuer: "sess-auth",
		KeyID:           "sk1",
		Principal:       authz.PrincipalID{Issuer: "issuer-A", Subject: subject, Class: authz.Human},
		CredentialHash:  credHash,
		Audience:        "authority",
		Tenant:          "tenant-1",
		Repository:      repo,
		Session:         [32]byte{sessSeed, 0xaa},
		Generation:      1,
		NotBeforeUnix:   120,
		ExpiresAtUnix:   450,
	}
	proof := &authz.SessionProof{
		Version:   1,
		Claims:    sc,
		Signature: ed25519.Sign(h.sessKey, rpcSessionTranscript(sc)),
	}
	return cred, proof
}

func TestChangesetRPCC1SecondAuthenticatedProcessReadsWithoutLocalRepo(t *testing.T) {
	h := newRPCTestHarness(t)
	ctx := context.Background()

	aliceCred, aliceSess := h.mintCredentials(t, "alice-writer", h.repoID, 1)
	bobCred, bobSess := h.mintCredentials(t, "bob-reader", h.repoID, 2)

	conn, err := grpc.NewClient(h.addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := controlv1.NewChangesetServiceClient(conn)

	blobBytes := []byte("hello detached\n")
	blobID, err := model.HashBlob(ctx, uint64(len(blobBytes)), bytes.NewReader(blobBytes))
	if err != nil {
		t.Fatal(err)
	}
	rawBlobID, _ := blobID.TypedID().MarshalBinary()
	tag := controlv1.FileOperation_SET_REGULAR
	pv := uint64(1)
	createResp, err := client.CreateChangeset(attachSessionMetadata(t, ctx, aliceCred, aliceSess), &controlv1.CreateChangesetRequest{
		Context: &controlv1.RequestContext{
			ApiVersion:   ControlAPIVersion,
			RequestId:    bytes.Repeat([]byte{0x01}, 16),
			RepositoryId: h.repoID[:],
			MaxWorkUnits: 1024,
		},
		FileOperations: []*controlv1.FileOperation{
			{Path: []byte("public/hello.txt"), Tag: &tag, Target: &controlv1.BlobId{Value: rawBlobID}},
		},
		AuthorMetadata: &controlv1.AuthorMetadata{
			AuthorIdentity:      []byte("Alice <alice@example.com>"),
			AuthorUnixSeconds:   1700000000,
			AuthorOffsetMinutes: -300,
			Message:             []byte("cross-process acknowledged changeset\n"),
		},
		IdempotencyKey:        []byte("create/c1/1"),
		ExpectedPolicyVersion: &pv,
	})
	if err != nil {
		t.Fatalf("CreateChangeset rpc error: %v", err)
	}
	if createResp.GetContext().GetError() != nil || createResp.GetChangesetId() == nil || createResp.GetPublicationId() == nil {
		t.Fatalf("CreateChangeset failed: %+v", createResp)
	}

	// Spawn a separate OS subprocess with an empty TempDir (no local repository)
	// authenticating independently as Bob to read the newly acknowledged changeset.
	bobIDStr, bobSessStr := extractSessionMetadataStrings(t, bobCred, bobSess)
	childDir := t.TempDir()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestChangesetRPCChildProcessReader$", "-test.v")
	cmd.Dir = childDir
	cmd.Env = append(os.Environ(),
		helperSubprocessEnv+"=1",
		"CANOPY_HELPER_ADDR="+h.addr,
		"CANOPY_HELPER_REPO_B64="+base64.StdEncoding.EncodeToString(h.repoID[:]),
		"CANOPY_HELPER_CS_B64="+base64.StdEncoding.EncodeToString(createResp.ChangesetId.Value),
		"CANOPY_HELPER_CRED_B64="+base64.StdEncoding.EncodeToString([]byte(bobIDStr)),
		"CANOPY_HELPER_SESS_B64="+base64.StdEncoding.EncodeToString([]byte(bobSessStr)),
		"CANOPY_HELPER_MSG=cross-process acknowledged changeset\n",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("second authenticated process failed: err=%v\noutput:\n%s", err, out)
	}
	if !strings.Contains(string(out), "PASS") {
		t.Fatalf("child subprocess did not report PASS:\n%s", out)
	}
}

func TestChangesetRPCC2DeniedUncommittedAndStrongReadSemantics(t *testing.T) {
	h := newRPCTestHarness(t)
	ctx := context.Background()

	aliceCred, aliceSess := h.mintCredentials(t, "alice-writer", h.repoID, 10)
	bobCred, bobSess := h.mintCredentials(t, "bob-reader", h.repoID, 11)
	carolCred, carolSess := h.mintCredentials(t, "carol-partial", h.repoID, 12)
	eveCred, eveSess := h.mintCredentials(t, "eve-denied", h.repoID, 13)
	bobOtherRepoCred, bobOtherRepoSess := h.mintCredentials(t, "bob-reader", [16]byte{0x99}, 14)

	conn, err := grpc.NewClient(h.addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := controlv1.NewChangesetServiceClient(conn)

	// 1. Unauthenticated request is rejected before touching metadata or objects.
	pubBlob, _ := model.HashBlob(ctx, 1, bytes.NewReader([]byte("p")))
	secBlob, _ := model.HashBlob(ctx, 1, bytes.NewReader([]byte("s")))
	rawPubBlob, _ := pubBlob.TypedID().MarshalBinary()
	rawSecBlob, _ := secBlob.TypedID().MarshalBinary()
	setReg := controlv1.FileOperation_SET_REGULAR
	pv := uint64(1)

	if _, err := client.GetChangeset(ctx, &controlv1.GetChangesetRequest{
		Context: &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{1}, 16), RepositoryId: h.repoID[:]},
	}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unauthenticated gRPC code=%v, want Unauthenticated", status.Code(err))
	}

	// Publish a changeset touching both public/ and secret/.
	cr, err := client.CreateChangeset(attachSessionMetadata(t, ctx, aliceCred, aliceSess), &controlv1.CreateChangesetRequest{
		Context: &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{2}, 16), RepositoryId: h.repoID[:]},
		FileOperations: []*controlv1.FileOperation{
			{Path: []byte("public/readme.txt"), Tag: &setReg, Target: &controlv1.BlobId{Value: rawPubBlob}},
			{Path: []byte("secret/plan.txt"), Tag: &setReg, Target: &controlv1.BlobId{Value: rawSecBlob}},
		},
		AuthorMetadata: &controlv1.AuthorMetadata{
			AuthorIdentity:    []byte("Alice <alice@example.com>"),
			AuthorUnixSeconds: 1700000000,
			Message:           []byte("mixed visibility\n"),
		},
		IdempotencyKey:        []byte("mixed/1"),
		ExpectedPolicyVersion: &pv,
	})
	if err != nil || cr.GetContext().GetError() != nil {
		t.Fatalf("CreateChangeset mixed err=%v resp=%+v", err, cr)
	}

	// 2. Partial reader gets ONLY ProjectedChangeset (never raw bytes, never secret/plan.txt).
	carolResp, err := client.GetChangeset(attachSessionMetadata(t, ctx, carolCred, carolSess), &controlv1.GetChangesetRequest{
		Context:             &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{3}, 16), RepositoryId: h.repoID[:]},
		ChangesetId:         cr.ChangesetId,
		AuthorizedSelection: &controlv1.GetChangesetRequest_SourceRead{SourceRead: true},
	})
	if err != nil || carolResp.GetContext().GetError() != nil {
		t.Fatalf("carol GetChangeset err=%v resp=%+v", err, carolResp)
	}
	if len(carolResp.GetFullyAuthorizedCanonicalBytes()) != 0 {
		t.Fatal("partial reader received raw canonical bytes")
	}
	proj := carolResp.GetProjected()
	if proj == nil || proj.ProjectionId == nil || len(proj.ProjectionId.Value) != 32 ||
		len(proj.VisibleOperations) != 1 || string(proj.VisibleOperations[0].Path) != "public/readme.txt" {
		t.Fatalf("unexpected projected changeset: %+v", proj)
	}

	// 3. Denied principal and cross-repo session get identical redacted NOT_FOUND without probing metadata.
	beforeCalls := h.meta.getPubCalls.Load()
	eveResp, err := client.GetChangeset(attachSessionMetadata(t, ctx, eveCred, eveSess), &controlv1.GetChangesetRequest{
		Context:             &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{4}, 16), RepositoryId: h.repoID[:]},
		ChangesetId:         cr.ChangesetId,
		AuthorizedSelection: &controlv1.GetChangesetRequest_SourceRead{SourceRead: true},
	})
	if err != nil || eveResp.GetContext().GetError().GetCode() != controlv1.ErrorCode_NOT_FOUND {
		t.Fatalf("eve denied GetChangeset err=%v resp=%+v", err, eveResp)
	}
	if h.meta.getPubCalls.Load() != beforeCalls {
		t.Fatalf("denied principal probed metadata GetPublication")
	}
	crossRepoResp, err := client.GetChangeset(attachSessionMetadata(t, ctx, bobOtherRepoCred, bobOtherRepoSess), &controlv1.GetChangesetRequest{
		Context:             &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{5}, 16), RepositoryId: h.repoID[:]},
		ChangesetId:         cr.ChangesetId,
		AuthorizedSelection: &controlv1.GetChangesetRequest_SourceRead{SourceRead: true},
	})
	if err != nil || crossRepoResp.GetContext().GetError().GetCode() != controlv1.ErrorCode_NOT_FOUND {
		t.Fatalf("cross-repo session GetChangeset err=%v resp=%+v", err, crossRepoResp)
	}

	// 4. Uncommitted changeset object on disk (no Publication) MUST NOT leak.
	uncommPath, _ := model.NewPath([]byte("public/uncommitted.txt"))
	uncommOp, _ := model.NewOperation(uncommPath, model.SetRegular, &pubBlob)
	uncommCS, err := model.NewChangeset(model.ChangesetInput{
		RepoID:     h.repoID,
		Message:    []byte("uncommitted secret payload\n"),
		Operations: []model.Operation{uncommOp},
	})
	if err != nil {
		t.Fatal(err)
	}
	uncommID, err := model.HashChangeset(ctx, uncommCS)
	if err != nil {
		t.Fatal(err)
	}
	var uncommBuf bytes.Buffer
	if err := model.EncodeChangeset(ctx, &uncommBuf, uncommCS); err != nil {
		t.Fatal(err)
	}
	if _, err := h.objStore.Put(ctx, uncommID, bytes.NewReader(uncommBuf.Bytes())); err != nil {
		t.Fatal(err)
	}
	rawUncommID, _ := uncommID.TypedID().MarshalBinary()
	uncommResp, err := client.GetChangeset(attachSessionMetadata(t, ctx, bobCred, bobSess), &controlv1.GetChangesetRequest{
		Context:             &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{6}, 16), RepositoryId: h.repoID[:]},
		ChangesetId:         &controlv1.ChangesetId{Value: rawUncommID},
		AuthorizedSelection: &controlv1.GetChangesetRequest_SourceRead{SourceRead: true},
	})
	if err != nil || uncommResp.GetContext().GetError().GetCode() != controlv1.ErrorCode_NOT_FOUND ||
		len(uncommResp.GetFullyAuthorizedCanonicalBytes()) != 0 {
		t.Fatalf("uncommitted changeset leaked or wrong code: err=%v resp=%+v", err, uncommResp)
	}

	// 5. projection_read enforces presence/grant validation and never emits raw canonical bytes.
	reqID7 := bytes.Repeat([]byte{7}, 16)
	ver1 := uint64(1)
	gVer := commonv1.GrantVersion_GRANTS_V1
	gPurp := commonv1.GrantPurpose_READ
	expMS := int64(300000)
	h.authorizer.validProjection = [32]byte{0x77}
	h.authorizer.validGrantToken = []byte("opaque-proj-token")
	h.authorizer.expectedBinding = [32]byte{0x88}
	h.authorizer.expectedAudience = []byte("authority")
	h.authorizer.projectedResult = proto.Clone(proj).(*controlv1.ProjectedChangeset)
	h.authorizer.projectedResult.ProjectionId = &controlv1.ProjectionId{Value: h.authorizer.validProjection[:]}

	validPRI := &commonv1.ProjectionReadInput{
		Context: &commonv1.ReadContext{
			Request: &commonv1.DiscoveryContext{
				ApiVersion:   &[]uint32{ControlAPIVersion}[0],
				RepositoryId: h.repoID[:],
				RequestId:    reqID7,
			},
			StreamSessionId:         bytes.Repeat([]byte{0x11}, 32),
			BatchBinding:            bytes.Repeat([]byte{0x22}, 32),
			EffectiveViewId:         bytes.Repeat([]byte{0x33}, 32),
			PolicyVersion:           &ver1,
			PrincipalSessionBinding: h.authorizer.expectedBinding[:],
			Audience:                h.authorizer.expectedAudience,
		},
		ProjectionId: h.authorizer.validProjection[:],
		Grant: &commonv1.ObjectGrant{
			OpaqueAuthorityToken:    h.authorizer.validGrantToken,
			ExactScopeBinding:       bytes.Repeat([]byte{0x44}, 32),
			Audience:                h.authorizer.expectedAudience,
			PolicyVersion:           &ver1,
			EffectiveViewId:         bytes.Repeat([]byte{0x33}, 32),
			ExpiresUnixMillis:       &expMS,
			RepositoryId:            h.repoID[:],
			PrincipalSessionBinding: h.authorizer.expectedBinding[:],
			Version:                 &gVer,
			Purpose:                 &gPurp,
		},
	}
	// Rejects changeset_id alongside projection_read.
	badProjResp, err := client.GetChangeset(attachSessionMetadata(t, ctx, carolCred, carolSess), &controlv1.GetChangesetRequest{
		Context:             &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: reqID7, RepositoryId: h.repoID[:]},
		ChangesetId:         cr.ChangesetId,
		AuthorizedSelection: &controlv1.GetChangesetRequest_ProjectionRead{ProjectionRead: validPRI},
	})
	if err != nil || badProjResp.GetContext().GetError().GetCode() != controlv1.ErrorCode_INVALID_ARGUMENT {
		t.Fatalf("projection_read with changeset_id err=%v resp=%+v", err, badProjResp)
	}
	// Valid projection_read returns ProjectedChangeset only.
	okProjResp, err := client.GetChangeset(attachSessionMetadata(t, ctx, carolCred, carolSess), &controlv1.GetChangesetRequest{
		Context:             &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: reqID7, RepositoryId: h.repoID[:]},
		AuthorizedSelection: &controlv1.GetChangesetRequest_ProjectionRead{ProjectionRead: validPRI},
	})
	if err != nil || okProjResp.GetContext().GetError() != nil ||
		len(okProjResp.GetFullyAuthorizedCanonicalBytes()) != 0 || okProjResp.GetProjected() == nil {
		t.Fatalf("valid projection_read failed: err=%v resp=%+v", err, okProjResp)
	}

	// 6. Ambiguous/pending writes and strong-read non-false-absence invariants.
	failOnce := true
	h.meta.mu.Lock()
	h.meta.pubHook = func(stage string) error {
		if stage == "after-commit-unknown" && failOnce {
			failOnce = false
			return metadata.ErrOutcomeUnknown
		}
		return nil
	}
	h.meta.mu.Unlock()

	unkResp, err := client.CreateChangeset(attachSessionMetadata(t, ctx, aliceCred, aliceSess), &controlv1.CreateChangesetRequest{
		Context:               &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{8}, 16), RepositoryId: h.repoID[:]},
		FileOperations:        []*controlv1.FileOperation{{Path: []byte("public/ambig.txt"), Tag: &setReg, Target: &controlv1.BlobId{Value: rawPubBlob}}},
		AuthorMetadata:        &controlv1.AuthorMetadata{AuthorIdentity: []byte("A"), Message: []byte("ambig\n")},
		IdempotencyKey:        []byte("ambig/1"),
		ExpectedPolicyVersion: &pv,
	})
	if err != nil || unkResp.GetContext().GetError().GetCode() != controlv1.ErrorCode_UNKNOWN_WRITE_STATUS ||
		unkResp.GetChangesetId() != nil {
		t.Fatalf("unknown commit must return UNKNOWN_WRITE_STATUS with nil id: err=%v resp=%+v", err, unkResp)
	}

	// GetOperationStatus reports PENDING/OUTCOME_UNKNOWN without fabricating IDs, and COMMITTED after ack.
	h.meta.mu.Lock()
	h.meta.statusHook = func(key string) (metadata.PublicationStatus, bool) {
		if key == "pending/1" {
			return metadata.PublicationStatus{State: metadata.WritePending}, true
		}
		return metadata.PublicationStatus{}, false
	}
	h.meta.mu.Unlock()
	pendStatus, err := client.GetOperationStatus(attachSessionMetadata(t, ctx, aliceCred, aliceSess), &controlv1.GetOperationStatusRequest{
		Context:        &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{9}, 16), RepositoryId: h.repoID[:]},
		IdempotencyKey: []byte("pending/1"),
	})
	if err != nil || pendStatus.GetState() != controlv1.WriteOperationState_PENDING || pendStatus.GetResultIdentity() != nil {
		t.Fatalf("pending status leaked identity or wrong state: err=%v resp=%+v", err, pendStatus)
	}
	commStatus, err := client.GetOperationStatus(attachSessionMetadata(t, ctx, aliceCred, aliceSess), &controlv1.GetOperationStatusRequest{
		Context:        &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{10}, 16), RepositoryId: h.repoID[:]},
		IdempotencyKey: []byte("mixed/1"),
	})
	if err != nil || commStatus.GetState() != controlv1.WriteOperationState_COMMITTED ||
		!bytes.Equal(commStatus.GetChangesetId().GetValue(), cr.ChangesetId.Value) {
		t.Fatalf("committed status mismatch: err=%v resp=%+v", err, commStatus)
	}

	// Backend unavailability on GetPublication returns UNAVAILABLE (never false NOT_FOUND).
	h.meta.mu.Lock()
	h.meta.getPubErr = metadata.ErrUnavailable
	h.meta.mu.Unlock()
	unavailResp, err := client.GetChangeset(attachSessionMetadata(t, ctx, bobCred, bobSess), &controlv1.GetChangesetRequest{
		Context:             &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{11}, 16), RepositoryId: h.repoID[:]},
		ChangesetId:         cr.ChangesetId,
		AuthorizedSelection: &controlv1.GetChangesetRequest_SourceRead{SourceRead: true},
	})
	if err != nil || unavailResp.GetContext().GetError().GetCode() != controlv1.ErrorCode_UNAVAILABLE ||
		!unavailResp.GetContext().GetError().GetRetryable() {
		t.Fatalf("backend unavailable masked as NOT_FOUND: err=%v resp=%+v", err, unavailResp)
	}
	h.meta.mu.Lock()
	h.meta.getPubErr = nil
	h.meta.mu.Unlock()

	// Published changeset missing from object storage returns CORRUPT_DATA (never false NOT_FOUND).
	orphanCS, _ := model.NewChangeset(model.ChangesetInput{RepoID: h.repoID, Message: []byte("orphan-pub")})
	orphanID, _ := model.HashChangeset(ctx, orphanCS)
	h.meta.mu.Lock()
	h.meta.pubs[orphanID] = metadata.Publication{Repository: h.repoID, Changeset: orphanID, ID: "pub-orphan", Event: "evt-orphan"}
	h.meta.mu.Unlock()
	rawOrphan, _ := orphanID.TypedID().MarshalBinary()
	orphanResp, err := client.GetChangeset(attachSessionMetadata(t, ctx, bobCred, bobSess), &controlv1.GetChangesetRequest{
		Context:             &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{12}, 16), RepositoryId: h.repoID[:]},
		ChangesetId:         &controlv1.ChangesetId{Value: rawOrphan},
		AuthorizedSelection: &controlv1.GetChangesetRequest_SourceRead{SourceRead: true},
	})
	if err != nil || orphanResp.GetContext().GetError().GetCode() != controlv1.ErrorCode_CORRUPT_DATA {
		t.Fatalf("missing published object returned %+v err=%v, want CORRUPT_DATA", orphanResp, err)
	}

	// 7. Required presence checks and strong rapid write -> read sequence under -race.
	noTagResp, err := client.CreateChangeset(attachSessionMetadata(t, ctx, aliceCred, aliceSess), &controlv1.CreateChangesetRequest{
		Context:               &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{13}, 16), RepositoryId: h.repoID[:]},
		FileOperations:        []*controlv1.FileOperation{{Path: []byte("public/notag.txt")}}, // Tag nil must fail
		AuthorMetadata:        &controlv1.AuthorMetadata{AuthorIdentity: []byte("A"), Message: []byte("x")},
		IdempotencyKey:        []byte("notag/1"),
		ExpectedPolicyVersion: &pv,
	})
	if err != nil || noTagResp.GetContext().GetError().GetCode() != controlv1.ErrorCode_INVALID_ARGUMENT {
		t.Fatalf("omitted tag err=%v resp=%+v", err, noTagResp)
	}

	noPolResp, err := client.CreateChangeset(attachSessionMetadata(t, ctx, aliceCred, aliceSess), &controlv1.CreateChangesetRequest{
		Context:        &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{14}, 16), RepositoryId: h.repoID[:]},
		AuthorMetadata: &controlv1.AuthorMetadata{AuthorIdentity: []byte("A"), Message: []byte("x")},
		IdempotencyKey: []byte("nopol/1"),
	})
	if err != nil || noPolResp.GetContext().GetError().GetCode() != controlv1.ErrorCode_INVALID_ARGUMENT {
		t.Fatalf("omitted ExpectedPolicyVersion err=%v resp=%+v", err, noPolResp)
	}

	// Concurrent rapid write -> immediate strong read across goroutines (-race).
	const workers = 8
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			ac, as := h.mintCredentials(t, "alice-writer", h.repoID, byte(30+idx))
			bc, bs := h.mintCredentials(t, "bob-reader", h.repoID, byte(60+idx))
			reqID := bytes.Repeat([]byte{byte(0x80 + idx)}, 16)
			res, e := client.CreateChangeset(attachSessionMetadata(t, ctx, ac, as), &controlv1.CreateChangesetRequest{
				Context:               &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: reqID, RepositoryId: h.repoID[:]},
				AuthorMetadata:        &controlv1.AuthorMetadata{AuthorIdentity: []byte("Alice"), Message: []byte(fmt.Sprintf("w-%d", idx))},
				IdempotencyKey:        []byte(fmt.Sprintf("conc-pub-%d", idx)),
				ExpectedPolicyVersion: &pv,
			})
			if e != nil || res.GetContext().GetError() != nil {
				errs <- fmt.Errorf("create[%d]: err=%v resp=%+v", idx, e, res)
				return
			}
			got, e := client.GetChangeset(attachSessionMetadata(t, ctx, bc, bs), &controlv1.GetChangesetRequest{
				Context:             &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: reqID, RepositoryId: h.repoID[:]},
				ChangesetId:         res.ChangesetId,
				AuthorizedSelection: &controlv1.GetChangesetRequest_SourceRead{SourceRead: true},
			})
			if e != nil || got.GetContext().GetError() != nil || len(got.GetFullyAuthorizedCanonicalBytes()) == 0 {
				errs <- fmt.Errorf("strong read[%d]: err=%v resp=%+v", idx, e, got)
				return
			}
			errs <- nil
		}(i)
	}
	for i := 0; i < workers; i++ {
		if e := <-errs; e != nil {
			t.Fatal(e)
		}
	}

	// 8. ApplyPathEdits commits and reads back cleanly, and enforces presence/auth/deadline/response limits.
	baseGen := uint64(0)
	editResp, err := client.ApplyPathEdits(attachSessionMetadata(t, ctx, aliceCred, aliceSess), &controlv1.ApplyPathEditsRequest{
		Context:                &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{0x91}, 16), RepositoryId: h.repoID[:]},
		BaseChangeset:          cr.ChangesetId,
		FileOperations:         []*controlv1.FileOperation{{Path: []byte("public/edit.txt"), Tag: &setReg, Target: &controlv1.BlobId{Value: rawPubBlob}}},
		IdempotencyKey:         []byte("apply-edits/1"),
		ExpectedPolicyVersion:  &pv,
		ExpectedBaseGeneration: &baseGen,
	})
	if err != nil || editResp.GetContext().GetError() != nil || editResp.GetChangesetId() == nil {
		t.Fatalf("ApplyPathEdits failed: err=%v resp=%+v", err, editResp)
	}
	readEditResp, err := client.GetChangeset(attachSessionMetadata(t, ctx, bobCred, bobSess), &controlv1.GetChangesetRequest{
		Context:             &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{0x92}, 16), RepositoryId: h.repoID[:]},
		ChangesetId:         editResp.ChangesetId,
		AuthorizedSelection: &controlv1.GetChangesetRequest_SourceRead{SourceRead: true},
	})
	if err != nil || readEditResp.GetContext().GetError() != nil || len(readEditResp.GetFullyAuthorizedCanonicalBytes()) == 0 {
		t.Fatalf("strong read of ApplyPathEdits failed: err=%v resp=%+v", err, readEditResp)
	}

	// Expired DeadlineUnixNanos and tight MaxResponseBytes fail with typed errors.
	pastDL := uint64(100)
	dlResp, err := client.GetChangeset(attachSessionMetadata(t, ctx, bobCred, bobSess), &controlv1.GetChangesetRequest{
		Context: &controlv1.RequestContext{
			ApiVersion:        ControlAPIVersion,
			RequestId:         bytes.Repeat([]byte{0x93}, 16),
			RepositoryId:      h.repoID[:],
			DeadlineUnixNanos: &pastDL,
		},
		ChangesetId:         cr.ChangesetId,
		AuthorizedSelection: &controlv1.GetChangesetRequest_SourceRead{SourceRead: true},
	})
	if err != nil || dlResp.GetContext().GetError().GetCode() != controlv1.ErrorCode_DEADLINE_EXCEEDED {
		t.Fatalf("expired deadline err=%v resp=%+v, want DEADLINE_EXCEEDED", err, dlResp)
	}

	tinyResp, err := client.GetChangeset(attachSessionMetadata(t, ctx, bobCred, bobSess), &controlv1.GetChangesetRequest{
		Context: &controlv1.RequestContext{
			ApiVersion:       ControlAPIVersion,
			RequestId:        bytes.Repeat([]byte{0x94}, 16),
			RepositoryId:     h.repoID[:],
			MaxResponseBytes: 16,
		},
		ChangesetId:         cr.ChangesetId,
		AuthorizedSelection: &controlv1.GetChangesetRequest_SourceRead{SourceRead: true},
	})
	if err != nil || tinyResp.GetContext().GetError().GetCode() != controlv1.ErrorCode_RESOURCE_EXHAUSTED {
		t.Fatalf("undersized MaxResponseBytes err=%v resp=%+v, want RESOURCE_EXHAUSTED", err, tinyResp)
	}

	// Direct unauthenticated call (without AdmissionGate) populates ResponseContext.Error UNAUTHENTICATED.
	directUnauth, err := h.handler.GetChangeset(ctx, &controlv1.GetChangesetRequest{
		Context: &controlv1.RequestContext{ApiVersion: ControlAPIVersion, RequestId: bytes.Repeat([]byte{0x95}, 16), RepositoryId: h.repoID[:]},
	})
	if err != nil || directUnauth.GetContext().GetError().GetCode() != controlv1.ErrorCode_UNAUTHENTICATED {
		t.Fatalf("direct unauth err=%v resp=%+v, want UNAUTHENTICATED", err, directUnauth)
	}
}
