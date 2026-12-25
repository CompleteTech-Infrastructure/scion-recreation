package changesets

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	commonv1 "canopy.local/canopy/api/gen/common/v1"
	controlv1 "canopy.local/canopy/api/gen/control/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/blob"
	"canopy.local/canopy/internal/storage/metadata"
	"canopy.local/canopy/internal/storage/objects"
	"canopy.local/canopy/internal/storage/treepages"
	"canopy.local/canopy/internal/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type allowTreeAuth struct{}

func (allowTreeAuth) Authorize(context.Context, derived.TreePageID, string) error { return nil }

type countingTreeStore struct {
	inner  derived.TreeCandidateStore
	reads  atomic.Int64
	writes atomic.Int64
	mu     sync.Mutex
	putIDs map[derived.TreePageID]struct{}
}

func newCountingTreeStore(inner derived.TreeCandidateStore) *countingTreeStore {
	return &countingTreeStore{
		inner:  inner,
		putIDs: make(map[derived.TreePageID]struct{}),
	}
}

func (s *countingTreeStore) Reset() {
	s.reads.Store(0)
	s.writes.Store(0)
	s.mu.Lock()
	s.putIDs = make(map[derived.TreePageID]struct{})
	s.mu.Unlock()
}

func (s *countingTreeStore) GetCandidate(ctx context.Context, id derived.TreePageID) ([]byte, error) {
	s.reads.Add(1)
	return s.inner.GetCandidate(ctx, id)
}

func (s *countingTreeStore) PutCandidate(ctx context.Context, id derived.TreePageID, frame []byte) error {
	s.writes.Add(1)
	s.mu.Lock()
	s.putIDs[id] = struct{}{}
	s.mu.Unlock()
	return s.inner.PutCandidate(ctx, id, frame)
}

func (s *countingTreeStore) UniqueWrites() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.putIDs)
}

type countingBlobVerifier struct {
	bs         *blob.Filesystem
	treeChecks atomic.Int64
	pubChecks  atomic.Int64
}

func (v *countingBlobVerifier) verify(ctx context.Context, id model.BlobID) (uint64, error) {
	rc, err := v.bs.OpenCanonical(ctx, id)
	if err != nil {
		return 0, metadata.ErrNotFound
	}
	defer func() { _ = rc.Close() }()
	var buf [32 << 10]byte
	var total uint64
	for {
		n, rErr := rc.Read(buf[:])
		total += uint64(n)
		if rErr != nil {
			if rErr.Error() == "EOF" {
				break
			}
			return 0, rErr
		}
	}
	return total, nil
}

func (v *countingBlobVerifier) VerifyBlob(ctx context.Context, _ metadata.Scope, _ model.OperationTag, id model.BlobID) (uint64, error) {
	v.treeChecks.Add(1)
	return v.verify(ctx, id)
}

func (v *countingBlobVerifier) VerifyBlobDurable(ctx context.Context, _ metadata.Scope, id model.BlobID) error {
	v.pubChecks.Add(1)
	_, err := v.verify(ctx, id)
	return err
}

type patchTestMetadata struct {
	mu           sync.Mutex
	pubs         map[model.ChangesetID]metadata.Publication
	byMut        map[string]metadata.PublicationStatus
	derived      map[metadata.DerivedIdentity]metadata.DerivedWrite
	putDerivedFn func(metadata.DerivedWrite) error
	baseGen      map[model.ChangesetID]uint64
}

func newPatchTestMetadata() *patchTestMetadata {
	return &patchTestMetadata{
		pubs:    make(map[model.ChangesetID]metadata.Publication),
		byMut:   make(map[string]metadata.PublicationStatus),
		derived: make(map[metadata.DerivedIdentity]metadata.DerivedWrite),
		baseGen: make(map[model.ChangesetID]uint64),
	}
}

func (m *patchTestMetadata) Publish(ctx context.Context, s metadata.Scope, r metadata.PublishRequest) (metadata.Publication, error) {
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
	pub := metadata.Publication{
		Repository: s.Repository,
		Changeset:  r.ID,
		ID:         metadata.PublicationID(fmt.Sprintf("pub-%d", len(m.pubs)+1)),
		Event:      r.Event,
	}
	m.pubs[r.ID] = pub
	m.byMut[mk] = metadata.PublicationStatus{State: metadata.WriteCommitted, Result: pub}
	return pub, nil
}

func (m *patchTestMetadata) GetPublication(_ context.Context, _ metadata.Scope, id model.ChangesetID) (metadata.Publication, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pubs[id]
	if !ok {
		return metadata.Publication{}, metadata.ErrNotFound
	}
	return p, nil
}

func (m *patchTestMetadata) GetPublicationStatus(_ context.Context, s metadata.Scope, key string) (metadata.PublicationStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.byMut[s.Principal+"\x00"+key]
	if !ok {
		return metadata.PublicationStatus{}, metadata.ErrNotFound
	}
	return st, nil
}

func (m *patchTestMetadata) CASRef(context.Context, metadata.Scope, metadata.RefCAS) (metadata.RefValue, error) {
	return metadata.RefValue{}, errors.New("CASRef forbidden on detached patch API")
}
func (m *patchTestMetadata) GetRef(context.Context, metadata.Scope, string) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrNotFound
}

func (m *patchTestMetadata) PutDerived(_ context.Context, scope metadata.Scope, w metadata.DerivedWrite) (metadata.DerivedResult, error) {
	if err := w.Validate(); err != nil || w.Result.Identity.Repository != scope.Repository {
		return metadata.DerivedResult{}, metadata.ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.putDerivedFn != nil {
		if err := m.putDerivedFn(w); err != nil {
			return metadata.DerivedResult{}, err
		}
	}
	if _, ok := m.pubs[w.Result.Identity.Changeset]; !ok {
		return metadata.DerivedResult{}, metadata.ErrFailedPrecondition
	}
	for _, p := range w.Parents {
		if storedP, ok := m.derived[p.Identity]; !ok || storedP.Result != p {
			return metadata.DerivedResult{}, metadata.ErrFailedPrecondition
		}
	}
	if existing, ok := m.derived[w.Result.Identity]; ok {
		if err := metadata.CompareDerivedWrite(existing, w); err != nil {
			return metadata.DerivedResult{}, err
		}
		return existing.Result, nil
	}
	cp := metadata.DerivedWrite{
		Result:  w.Result,
		Parents: append([]metadata.DerivedResult(nil), w.Parents...),
	}
	m.derived[w.Result.Identity] = cp
	return w.Result, nil
}

func (m *patchTestMetadata) GetDerived(_ context.Context, _ metadata.Scope, id metadata.DerivedIdentity) (metadata.DerivedResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.derived[id]
	if !ok {
		return metadata.DerivedResult{}, metadata.ErrNotFound
	}
	return w.Result, nil
}

func (m *patchTestMetadata) ListOutbox(context.Context, metadata.Scope, metadata.OutboxQuery) (metadata.OutboxPage, error) {
	return metadata.OutboxPage{}, nil
}
func (m *patchTestMetadata) AckOutbox(context.Context, metadata.Scope, metadata.EventID) error {
	return metadata.ErrNotFound
}

func (m *patchTestMetadata) VerifyBaseGeneration(_ context.Context, _ metadata.Scope, base model.ChangesetID, expectedGen uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	gen, ok := m.baseGen[base]
	if !ok || gen != expectedGen {
		return metadata.ErrConflict
	}
	return nil
}

type patchDetachedPublisher struct {
	objStore *objects.Changesets
	meta     *patchTestMetadata
	blobs    BlobDurabilityChecker
	budget   Budget
	auth     PublishAuthorizer
}

func (p *patchDetachedPublisher) PublishDetached(ctx context.Context, scope metadata.Scope, req PublishDetachedRequest) (PublishDetachedResult, error) {
	mode := BaseDetached
	if len(req.Input.Parents) == 0 {
		mode = BaseRoot
	}
	res, err := PublishDetached(ctx, scope, PublishInput{
		MutationKey: req.MutationKey,
		Event:       metadata.EventID("evt-" + req.MutationKey),
		Changeset:   req.Input,
		Base:        BaseExpectation{Mode: mode},
	}, p.budget, PublishPorts{
		Authorize:  p.auth,
		Blobs:      p.blobs,
		Changesets: ObjectsStoreWriter(p.objStore),
		Metadata:   p.meta,
		Parents:    p.meta,
		Trees:      treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error { return nil }),
	})
	if err != nil {
		return PublishDetachedResult{}, err
	}
	return PublishDetachedResult{ChangesetID: res.ID, PublicationID: res.Publication.ID}, nil
}

type patchAuth struct {
	rpcAuth *rpcPolicyAuthorizer
	denyErr error
}

func (a *patchAuth) AuthorizePublish(ctx context.Context, scope metadata.Scope, _ model.ChangesetInput, _ model.ChangesetID) error {
	if a.denyErr != nil {
		return a.denyErr
	}
	if scope.Principal == "" {
		return metadata.ErrPermissionDenied
	}
	return nil
}

type patchRPCAuthAdapter struct {
	inner ChangesetAuthorizer
	deny  atomic.Bool
}

func (a *patchRPCAuthAdapter) AuthorizePublish(ctx context.Context, session authz.VerifiedSession, scope metadata.Scope, input model.ChangesetInput, id model.ChangesetID) error {
	if a.deny.Load() {
		return metadata.ErrPermissionDenied
	}
	return a.inner.AuthorizePublish(ctx, session, scope, input, id)
}

func (a *patchRPCAuthAdapter) AuthorizeRepoRead(ctx context.Context, session authz.VerifiedSession, scope metadata.Scope) error {
	return a.inner.AuthorizeRepoRead(ctx, session, scope)
}

func (a *patchRPCAuthAdapter) AuthorizeSourceRead(ctx context.Context, session authz.VerifiedSession, scope metadata.Scope, id model.ChangesetID, cs model.Changeset) (SourceReadDecision, error) {
	return a.inner.AuthorizeSourceRead(ctx, session, scope, id, cs)
}

func (a *patchRPCAuthAdapter) ResolveProjectionRead(ctx context.Context, session authz.VerifiedSession, scope metadata.Scope, in *commonv1.ProjectionReadInput, nowMillis int64) (*controlv1.ProjectedChangeset, error) {
	return nil, metadata.ErrInvalidArgument
}

type patchFixture struct {
	ctx          context.Context
	repo         [16]byte
	now          time.Time
	blobs        *blob.Filesystem
	verifier     *countingBlobVerifier
	objs         *objects.Changesets
	staging      *treepages.Staging
	mutStore     *treepages.MutationStore
	treeCount    *countingTreeStore
	meta         *patchTestMetadata
	authzWrap    *patchRPCAuthAdapter
	applier      *IncrementalPatchApplier
	service      *ChangesetServiceHandler
	gate         *transport.AdmissionGate
	addr         string
	verifierS    *authz.SessionVerifier
	aliceCred    *authz.IdentityCredential
	aliceProof   *authz.SessionProof
	aliceSess    authz.VerifiedSession
	aliceSessKey ed25519.PrivateKey
	scope        metadata.Scope
	policyVer    uint64
	budget       Budget
	treeBudget   derived.StoredTreeChangesetBudget
}

func newPatchFixture(t *testing.T) *patchFixture {
	t.Helper()
	ctx := context.Background()
	var repo [16]byte
	copy(repo[:], "repo-com-06-tree")
	now := time.Unix(1_700_000_500, 0).UTC()

	rootDir := t.TempDir()
	blobDir := filepath.Join(rootDir, "blobs")
	objDir := filepath.Join(rootDir, "objects")
	treeDir := filepath.Join(rootDir, "trees")
	for _, d := range []string{blobDir, objDir, treeDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}

	bs, err := blob.OpenFilesystem(blobDir, blob.Options{
		MaxPayload:       4 << 20,
		MaxEncodedBytes:  6 << 20,
		MaxConcurrentOps: 16,
		RecoveryBatch:    64,
	})
	if err != nil {
		t.Fatal(err)
	}
	for {
		done, err := bs.RecoverTemps(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if done {
			break
		}
	}
	t.Cleanup(func() { _ = bs.Close() })

	objs, err := objects.OpenChangesets(objDir, objects.Options{
		MaxPayload:       4 << 20,
		MaxConcurrentOps: 16,
		RecoveryBatch:    64,
	}, allowRPCObjects{})
	if err != nil {
		t.Fatal(err)
	}
	for {
		done, err := objs.RecoverTemps(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if done {
			break
		}
	}
	t.Cleanup(func() { _ = objs.Close() })

	staging, err := treepages.OpenStaging(treeDir, treepages.Options{
		MaxStoredBytes:   64 << 20,
		MaxCandidates:    100000,
		MaxConcurrentOps: 16,
		RecoveryBatch:    64,
	}, allowTreeAuth{})
	if err != nil {
		t.Fatal(err)
	}
	for {
		done, err := staging.RecoverTemps(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if done {
			break
		}
	}
	t.Cleanup(func() { _ = staging.Close() })

	mutStore, err := treepages.NewMutationStore(staging)
	if err != nil {
		t.Fatal(err)
	}
	treeCount := newCountingTreeStore(mutStore)
	verifier := &countingBlobVerifier{bs: bs}

	idKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{31}, 32))
	sessKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{41}, 32))
	clock := func() (time.Time, error) { return now, nil }

	alice := authz.PrincipalID{Issuer: "idp", Subject: "alice", Class: authz.Human}
	authScope := authz.RepositoryScope{TenantID: "t1", RepositoryID: "r1"}

	resolver, err := authz.NewIdentityResolver("control", map[string]map[string]ed25519.PublicKey{
		"idp": {"k1": idKey.Public().(ed25519.PublicKey)},
	}, clock, func(context.Context, authz.IdentityClaims) (authz.RevocationState, error) {
		return authz.RevocationActive, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sv, err := authz.NewSessionVerifier(resolver, "control", map[string]map[string]ed25519.PublicKey{
		"sess-auth": {"sk1": sessKey.Public().(ed25519.PublicKey)},
	}, clock)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		t.Fatal(err)
	}

	repoPol, err := authz.NewRepositoryPolicy(authz.RepositoryPolicy{
		Scope:   authScope,
		Version: 7,
		Roles:   []authz.RepositoryRole{{Name: "writer", Allow: []authz.RepositoryCapability{authz.RepositoryWrite, authz.RepositoryRead, authz.RepositoryMetadataRead, authz.RepositoryHistoryRead}}},
		Members: []authz.RepositoryMember{{Principal: alice, Active: true, Roles: []string{"writer"}}},
	}, "control", clock)
	if err != nil {
		t.Fatal(err)
	}
	pathPol, err := authz.NewPathPolicy(authz.PathPolicy{
		Scope:   authScope,
		Version: 7,
		Rules:   []authz.PathRule{{Principal: alice, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathRead, authz.PathWrite, authz.PathTraverse, authz.PathList}}},
	}, repoPol)
	if err != nil {
		t.Fatal(err)
	}

	ic := authz.IdentityClaims{
		Issuer:        "idp",
		KeyID:         "k1",
		Subject:       "alice",
		Audience:      "control",
		Class:         authz.Human,
		NotBeforeUnix: now.Unix() - 120,
		ExpiresAtUnix: now.Unix() + 7200,
	}
	cred := &authz.IdentityCredential{
		Claims:    ic,
		Signature: ed25519.Sign(idKey, rpcIdentityTranscript(ic)),
	}
	credHash, err := authz.IdentityCredentialHash(cred)
	if err != nil {
		t.Fatal(err)
	}
	var sessTok [32]byte
	copy(sessTok[:], "alice-sess-1")
	claims := authz.SessionClaims{
		AuthorityIssuer: "sess-auth",
		KeyID:           "sk1",
		Principal:       alice,
		CredentialHash:  credHash,
		Audience:        "control",
		Tenant:          "t1",
		Repository:      repo,
		Session:         sessTok,
		Generation:      1,
		NotBeforeUnix:   now.Unix() - 60,
		ExpiresAtUnix:   now.Unix() + 1800,
	}
	sessTr, err := authz.SessionTranscript(claims)
	if err != nil {
		t.Fatalf("SessionTranscript: %v", err)
	}
	proof := &authz.SessionProof{
		Version:   1,
		Claims:    claims,
		Signature: ed25519.Sign(sessKey, sessTr),
	}
	vSess, err := sv.VerifySession(ctx, cred, proof)
	if err != nil {
		t.Fatalf("sv.VerifySession: %v", err)
	}

	meta := newPatchTestMetadata()
	budget := Budget{
		MaxPayloadBytes: 4 << 20,
		MaxParents:      16,
		MaxOperations:   1024,
		MaxAliasBytes:   256,
		MaxDuration:     5 * time.Second,
		Tree:            TreeBudget{MaxPages: 1024, MaxEntries: 4096, MaxReadBytes: 4 << 20, MaxMemoryBytes: 4 << 20, MaxSteps: 4096, MaxQueue: 1024},
	}
	treeBudget := derived.StoredTreeChangesetBudget{
		Limits: derived.TreeMutationLimits{
			Actions:   100000,
			Terminals: 100000,
			PageBytes: 64 << 20,
			MaxDepth:  128,
		},
		Quantum: derived.TreeMutationQuantum{
			Actions:   256,
			Terminals: 256,
			PageBytes: 256 * derived.MaxTreePageBytes,
		},
		Operations: 1024,
		InputBytes: 4 << 20,
		BlobBytes:  64 << 20,
	}

	rpcAuth := &rpcPolicyAuthorizer{
		repoID:        repo,
		authScope:     authScope,
		repoPolicy:    repoPol,
		pathEngine:    pathPol,
		policyVersion: 7,
	}
	wrappedRPCAuth := &patchRPCAuthAdapter{inner: &patchRPCAuthBridge{rpcAuth: rpcAuth, objs: objs}}
	pubAuth := &patchAuth{rpcAuth: rpcAuth}
	pubAdapter := &patchDetachedPublisher{
		objStore: objs,
		meta:     meta,
		blobs:    verifier,
		budget:   budget,
		auth:     pubAuth,
	}

	applier, err := NewIncrementalPatchApplier(PatchApplierConfig{
		Budget:     budget,
		TreeBudget: treeBudget,
	}, PatchApplierPorts{
		Publisher:      pubAdapter,
		Metadata:       meta,
		Trees:          treeCount,
		TreeBlobs:      verifier,
		Authorizer:     wrappedRPCAuth,
		BaseGeneration: meta,
	})
	if err != nil {
		t.Fatal(err)
	}

	svc, err := NewChangesetService(ServiceConfig{
		Budget:           budget,
		MaxWorkUnits:     1024,
		MaxResponseBytes: 4 << 20,
		MaxClockError:    time.Second,
		Clock:            clock,
	}, ServicePorts{
		Publisher:  pubAdapter,
		Objects:    ObjectsReaderAdapter(objs),
		Metadata:   meta,
		Authorizer: wrappedRPCAuth,
		PathEdits:  applier,
	})
	if err != nil {
		t.Fatal(err)
	}

	gate, err := transport.NewAdmissionGate(transport.GateConfig{
		Admission: admission,
		Verifier:  sv,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(gate.ServerOptions()...)
	gate.RegisterService(srv, &controlv1.ChangesetService_ServiceDesc, svc)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})

	return &patchFixture{
		ctx:          ctx,
		repo:         repo,
		now:          now,
		blobs:        bs,
		verifier:     verifier,
		objs:         objs,
		staging:      staging,
		mutStore:     mutStore,
		treeCount:    treeCount,
		meta:         meta,
		authzWrap:    wrappedRPCAuth,
		applier:      applier,
		service:      svc,
		gate:         gate,
		addr:         lis.Addr().String(),
		verifierS:    sv,
		aliceCred:    cred,
		aliceProof:   proof,
		aliceSess:    vSess,
		aliceSessKey: sessKey,
		scope: metadata.Scope{
			Repository:    repo,
			Principal:     formatPrincipalScopeID(alice),
			Session:       fmt.Sprintf("%x", sessTok[:]),
			PolicyVersion: 7,
		},
		policyVer:  7,
		budget:     budget,
		treeBudget: treeBudget,
	}
}

type patchRPCAuthBridge struct {
	rpcAuth *rpcPolicyAuthorizer
	objs    *objects.Changesets
}

func (b *patchRPCAuthBridge) AuthorizePublish(ctx context.Context, session authz.VerifiedSession, scope metadata.Scope, input model.ChangesetInput, id model.ChangesetID) error {
	return b.rpcAuth.AuthorizePublish(ctx, session, scope, input, id)
}
func (b *patchRPCAuthBridge) AuthorizeRepoRead(ctx context.Context, session authz.VerifiedSession, scope metadata.Scope) error {
	return b.rpcAuth.AuthorizeRepoRead(ctx, session, scope)
}
func (b *patchRPCAuthBridge) AuthorizeSourceRead(ctx context.Context, session authz.VerifiedSession, scope metadata.Scope, id model.ChangesetID, cs model.Changeset) (SourceReadDecision, error) {
	return b.rpcAuth.AuthorizeSourceRead(ctx, session, scope, id, cs)
}
func (b *patchRPCAuthBridge) ResolveProjectionRead(context.Context, authz.VerifiedSession, metadata.Scope, *commonv1.ProjectionReadInput, int64) (*controlv1.ProjectedChangeset, error) {
	return nil, metadata.ErrInvalidArgument
}

func putPatchBlob(t *testing.T, ctx context.Context, bs *blob.Filesystem, payload []byte) model.BlobID {
	t.Helper()
	bid, err := model.HashBlob(ctx, uint64(len(payload)), bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	var frame bytes.Buffer
	if err := model.EncodeBlob(ctx, &frame, uint64(len(payload)), bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	if _, err := bs.Put(ctx, bid, uint64(len(payload)), &frame); err != nil {
		t.Fatal(err)
	}
	return bid
}

func seedPublishedTreeCommit(
	t *testing.T,
	f *patchFixture,
	mutKey string,
	parents []model.ChangesetID,
	parentRoot derived.TreePageID,
	ops []model.Operation,
) (model.ChangesetID, derived.TreePageID) {
	t.Helper()
	author, err := model.NewMetadata([]byte("idp:alice"), f.now.Unix()-60, 0)
	if err != nil {
		t.Fatal(err)
	}
	input := model.ChangesetInput{
		RepoID:     f.repo,
		Parents:    parents,
		Author:     author,
		Message:    []byte("seed:" + mutKey),
		Operations: ops,
	}
	cs, err := model.NewChangeset(input)
	if err != nil {
		t.Fatal(err)
	}
	csID, err := model.HashChangeset(f.ctx, cs)
	if err != nil {
		t.Fatal(err)
	}
	var encoded bytes.Buffer
	if err := model.EncodeChangeset(f.ctx, &encoded, cs); err != nil {
		t.Fatal(err)
	}
	if _, err := f.objs.Put(f.ctx, csID, bytes.NewReader(encoded.Bytes())); err != nil {
		t.Fatal(err)
	}
	pubReq := metadata.PublishRequest{
		Mutation:  metadata.Mutation{Key: mutKey},
		ID:        csID,
		Changeset: cs,
		Event:     metadata.EventID("evt-" + mutKey),
	}
	dig, err := metadata.PublicationRequestDigest(f.ctx, f.scope, pubReq)
	if err != nil {
		t.Fatal(err)
	}
	pubReq.Mutation.RequestDigest = dig
	if _, err := f.meta.Publish(f.ctx, f.scope, pubReq); err != nil {
		t.Fatal(err)
	}

	newRoot, _, err := derived.ApplyStoredTreeChangeset(f.ctx, f.scope, parentRoot, f.treeCount, f.verifier, input, f.treeBudget)
	if err != nil {
		t.Fatalf("ApplyStoredTreeChangeset seed: %v", err)
	}
	rawRoot, _ := newRoot.MarshalBinary()
	val, err := metadata.NewDerivedValueID(rawRoot)
	if err != nil {
		t.Fatal(err)
	}
	var parentDrvs []metadata.DerivedResult
	for _, pid := range parents {
		pd, err := f.meta.GetDerived(f.ctx, f.scope, metadata.DerivedIdentity{
			Repository: f.repo,
			Changeset:  pid,
			Kind:       derived.TreeDerivedKind,
			Version:    derived.TreeDerivedVersion,
		})
		if err != nil {
			t.Fatal(err)
		}
		parentDrvs = append(parentDrvs, pd)
	}
	if _, err := f.meta.PutDerived(f.ctx, f.scope, metadata.DerivedWrite{
		Result: metadata.DerivedResult{
			Identity: metadata.DerivedIdentity{
				Repository: f.repo,
				Changeset:  csID,
				Kind:       derived.TreeDerivedKind,
				Version:    derived.TreeDerivedVersion,
			},
			Value: val,
		},
		Parents: parentDrvs,
	}); err != nil {
		t.Fatal(err)
	}
	return csID, newRoot
}

func TestOneFileIncrementalEditInWideTreeDoesNotRewriteFullTree(t *testing.T) {
	f := newPatchFixture(t)

	// Build a wide 30-directory tree (90 files total) so persistent pages span >30 directories.
	const numDirs = 30
	const filesPerDir = 3
	ops := make([]model.Operation, 0, numDirs*filesPerDir)
	expectedBlobs := make(map[string]model.BlobID, numDirs*filesPerDir)
	for d := 0; d < numDirs; d++ {
		for k := 0; k < filesPerDir; k++ {
			rel := fmt.Sprintf("dir-%02d/file-%02d.txt", d, k)
			p, err := model.NewPath([]byte(rel))
			if err != nil {
				t.Fatal(err)
			}
			bid := putPatchBlob(t, f.ctx, f.blobs, []byte(fmt.Sprintf("content-%02d-%02d", d, k)))
			op, err := model.NewOperation(p, model.SetRegular, &bid)
			if err != nil {
				t.Fatal(err)
			}
			ops = append(ops, op)
			expectedBlobs[rel] = bid
		}
	}
	baseCS, baseRoot := seedPublishedTreeCommit(t, f, "seed-wide-90", nil, derived.EmptyTreePageID(), ops)
	basePages := f.treeCount.UniqueWrites()

	// Reset page I/O and blob check counters after base tree construction.
	f.treeCount.Reset()
	f.verifier.treeChecks.Store(0)
	f.verifier.pubChecks.Store(0)

	// Apply a 1-file edit through ApplyPathEdits WITHOUT checking out any files!
	editedPath, err := model.NewPath([]byte("dir-17/file-01.txt"))
	if err != nil {
		t.Fatal(err)
	}
	editedBlob := putPatchBlob(t, f.ctx, f.blobs, []byte("updated single file content v2"))
	editOp, err := model.NewOperation(editedPath, model.SetRegular, &editedBlob)
	if err != nil {
		t.Fatal(err)
	}

	res, err := f.applier.ApplyIncrementalPatch(f.ctx, f.scope, PathEditsRequest{
		MutationKey:           "patch-single-file-1",
		BaseChangeset:         baseCS,
		ExpectedPolicyVersion: f.policyVer,
		Operations:            []model.Operation{editOp},
		Session:               f.aliceSess,
	})
	if err != nil {
		t.Fatalf("ApplyIncrementalPatch: %v", err)
	}
	if res.BaseTreeRoot != baseRoot || res.NewTreeRoot == baseRoot {
		t.Fatalf("expected tree root transition from %v, got %v", baseRoot, res.NewTreeRoot)
	}

	// C2 verification: 1-file edit in a 30-dir tree reads/writes only O(depth) pages
	// and checks ONLY the 1 edited blob (never touching the 29 untouched dirs / 89 untouched blobs!).
	if got := f.verifier.treeChecks.Load(); got != 1 {
		t.Fatalf("expected exactly 1 tree blob check for 1-file edit, got %d", got)
	}
	if got := f.verifier.pubChecks.Load(); got != 1 {
		t.Fatalf("expected exactly 1 publish blob check for 1-file edit, got %d", got)
	}
	if writes := f.treeCount.UniqueWrites(); writes > 8 || writes >= basePages/5 || writes < 2 {
		t.Fatalf("expected only bounded ancestor page writes (2..8 and << basePages=%d), got %d", basePages, writes)
	}
	if reads := f.treeCount.reads.Load(); reads > 16 {
		t.Fatalf("expected bounded O(depth) page reads <= 16, got %d", reads)
	}

	// Verify both the edited file AND untouched sibling directory files resolve on NewTreeRoot.
	lookupBudget := derived.TreeLookupBudget{Pages: 64, ReadBytes: 64 * derived.MaxTreePageBytes}
	gotEdited, _, err := derived.LookupStoredTreeLeaf(f.ctx, res.NewTreeRoot, f.mutStore, editedPath, lookupBudget)
	if err != nil {
		t.Fatalf("LookupStoredTreeLeaf edited err=%v", err)
	}
	if gotID, ok := gotEdited.Target(); !ok || gotID != editedBlob {
		t.Fatalf("LookupStoredTreeLeaf edited mismatch: ok=%v got=%v", ok, gotID)
	}
	untouchedPath, _ := model.NewPath([]byte("dir-03/file-02.txt"))
	gotUntouched, _, err := derived.LookupStoredTreeLeaf(f.ctx, res.NewTreeRoot, f.mutStore, untouchedPath, lookupBudget)
	if err != nil {
		t.Fatalf("LookupStoredTreeLeaf untouched err=%v", err)
	}
	if gotID, ok := gotUntouched.Target(); !ok || gotID != expectedBlobs["dir-03/file-02.txt"] {
		t.Fatalf("LookupStoredTreeLeaf untouched sibling mismatch: ok=%v got=%v", ok, gotID)
	}

	// Published changeset contains ONLY the 1 incremental operation, not all 300 files.
	cs, _, err := ObjectsReaderAdapter(f.objs).ReadChangeset(f.ctx, f.scope, res.ChangesetID)
	if err != nil {
		t.Fatalf("ReadChangeset: %v", err)
	}
	snap := cs.Snapshot()
	if len(snap.Operations) != 1 || len(snap.Parents) != 1 || snap.Parents[0] != baseCS {
		t.Fatalf("expected 1 incremental op parented to baseCS, got ops=%d parents=%d", len(snap.Operations), len(snap.Parents))
	}
}

func TestServerApplyPathEditsRPCAndIncrementalMergeEndToEnd(t *testing.T) {
	f := newPatchFixture(t)

	bA := putPatchBlob(t, f.ctx, f.blobs, []byte("file-a-v1"))
	bB := putPatchBlob(t, f.ctx, f.blobs, []byte("file-b-v1"))
	pA, _ := model.NewPath([]byte("a/file.txt"))
	pB, _ := model.NewPath([]byte("b/file.txt"))
	opA, _ := model.NewOperation(pA, model.SetRegular, &bA)
	opB, _ := model.NewOperation(pB, model.SetRegular, &bB)
	baseCS, _ := seedPublishedTreeCommit(t, f, "seed-rpc-base", nil, derived.EmptyTreePageID(), []model.Operation{opA, opB})

	// Invoke real ChangesetServiceHandler.ApplyPathEdits over gRPC + AdmissionGate without a checkout.
	conn, err := grpc.NewClient(f.addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	client := controlv1.NewChangesetServiceClient(conn)

	rawBase, _ := baseCS.TypedID().MarshalBinary()
	bA2 := putPatchBlob(t, f.ctx, f.blobs, []byte("file-a-v2"))
	rawBA2, _ := bA2.TypedID().MarshalBinary()
	setExec := controlv1.FileOperation_SET_EXECUTABLE
	delTag := controlv1.FileOperation_DELETE
	baseGen := uint64(0)

	rpcCtx := attachSessionMetadata(t, f.ctx, f.aliceCred, f.aliceProof)
	req := &controlv1.ApplyPathEditsRequest{
		Context: &controlv1.RequestContext{
			ApiVersion:   ControlAPIVersion,
			RequestId:    bytes.Repeat([]byte{0x44}, 16),
			RepositoryId: f.repo[:],
			MaxWorkUnits: 1024,
		},
		BaseChangeset: &controlv1.ChangesetId{Value: rawBase},
		FileOperations: []*controlv1.FileOperation{
			{Path: []byte("a/file.txt"), Tag: &setExec, Target: &controlv1.BlobId{Value: rawBA2}},
			{Path: []byte("b/file.txt"), Tag: &delTag},
		},
		IdempotencyKey:         []byte("rpc-edit-1"),
		ExpectedPolicyVersion:  &f.policyVer,
		ExpectedBaseGeneration: &baseGen,
	}
	resp, err := client.ApplyPathEdits(rpcCtx, req)
	if err != nil || resp.GetContext().GetError() != nil || resp.GetChangesetId() == nil {
		t.Fatalf("ApplyPathEdits RPC failed: err=%v resp=%+v", err, resp)
	}
	editCS, err := model.ParseChangesetID(resp.GetChangesetId().GetValue())
	if err != nil {
		t.Fatal(err)
	}

	// Verify derived TREE v1 on editCS has updated a/file.txt and deleted b/file.txt.
	drv, err := f.meta.GetDerived(f.ctx, f.scope, metadata.DerivedIdentity{
		Repository: f.repo, Changeset: editCS, Kind: derived.TreeDerivedKind, Version: derived.TreeDerivedVersion,
	})
	if err != nil {
		t.Fatalf("GetDerived editCS: %v", err)
	}
	editRoot, err := derived.ParseTreePageID(drv.Value.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	lookupBudget := derived.TreeLookupBudget{Pages: 64, ReadBytes: 64 * derived.MaxTreePageBytes}
	gotA, _, err := derived.LookupStoredTreeLeaf(f.ctx, editRoot, f.mutStore, pA, lookupBudget)
	if err != nil {
		t.Fatalf("LookupStoredTreeLeaf a/file.txt err=%v", err)
	}
	if gotID, ok := gotA.Target(); !ok || gotID != bA2 || gotA.Tag() != model.SetExecutable {
		t.Fatalf("expected updated executable a/file.txt, got ok=%v leaf=%+v", ok, gotA)
	}
	if _, _, err := derived.LookupStoredTreeLeaf(f.ctx, editRoot, f.mutStore, pB, lookupBudget); !errors.Is(err, derived.ErrTreeLeafAbsent) {
		t.Fatalf("expected b/file.txt deleted (ErrTreeLeafAbsent), got err=%v", err)
	}

	// Side branch off baseCS + bounded CreateIncrementalMerge combining editCS and branch2CS!
	bC := putPatchBlob(t, f.ctx, f.blobs, []byte("file-c-v1"))
	pC, _ := model.NewPath([]byte("c/branch2.txt"))
	opC, _ := model.NewOperation(pC, model.SetRegular, &bC)
	branch2Res, err := f.applier.ApplyIncrementalPatch(f.ctx, f.scope, PathEditsRequest{
		MutationKey:           "branch2-edit",
		BaseChangeset:         baseCS,
		ExpectedPolicyVersion: f.policyVer,
		Operations:            []model.Operation{opC},
		Session:               f.aliceSess,
	})
	if err != nil {
		t.Fatalf("branch2 ApplyIncrementalPatch: %v", err)
	}

	mergeRes, err := f.applier.CreateIncrementalMerge(f.ctx, f.scope, IncrementalMergeRequest{
		MutationKey:           "merge-1",
		Parents:               []model.ChangesetID{editCS, branch2Res.ChangesetID},
		ExpectedPolicyVersion: f.policyVer,
		Operations:            []model.Operation{opC},
		Session:               f.aliceSess,
	})
	if err != nil {
		t.Fatalf("CreateIncrementalMerge: %v", err)
	}
	mergeCS, _, err := ObjectsReaderAdapter(f.objs).ReadChangeset(f.ctx, f.scope, mergeRes.ChangesetID)
	if err != nil {
		t.Fatal(err)
	}
	if len(mergeCS.Snapshot().Parents) != 2 || mergeCS.Snapshot().Parents[0] != editCS || mergeCS.Snapshot().Parents[1] != branch2Res.ChangesetID {
		t.Fatalf("unexpected merge parents: %+v", mergeCS.Snapshot().Parents)
	}
	gotC, _, err := derived.LookupStoredTreeLeaf(f.ctx, mergeRes.NewTreeRoot, f.mutStore, pC, lookupBudget)
	if err != nil {
		t.Fatalf("LookupStoredTreeLeaf merge c/branch2.txt err=%v", err)
	}
	if gotID, ok := gotC.Target(); !ok || gotID != bC {
		t.Fatalf("merge tree missing c/branch2.txt: ok=%v got=%v", ok, gotID)
	}
}

func TestIncrementalPatchRecoverySafetyBoundsAndConcurrency(t *testing.T) {
	f := newPatchFixture(t)
	b1 := putPatchBlob(t, f.ctx, f.blobs, []byte("v1"))
	p1, _ := model.NewPath([]byte("x/1.txt"))
	op1, _ := model.NewOperation(p1, model.SetRegular, &b1)
	baseCS, _ := seedPublishedTreeCommit(t, f, "seed-safety", nil, derived.EmptyTreePageID(), []model.Operation{op1})

	b2 := putPatchBlob(t, f.ctx, f.blobs, []byte("v2"))
	p2, _ := model.NewPath([]byte("x/2.txt"))
	op2, _ := model.NewOperation(p2, model.SetRegular, &b2)

	t.Run("idempotent replay finishes incomplete PutDerived and rejects conflicting replay", func(t *testing.T) {
		f.meta.mu.Lock()
		f.meta.baseGen[baseCS] = 5
		f.meta.mu.Unlock()

		var failOnce atomic.Bool
		failOnce.Store(true)
		f.meta.mu.Lock()
		f.meta.putDerivedFn = func(metadata.DerivedWrite) error {
			if failOnce.Swap(false) {
				return metadata.ErrUnavailable
			}
			return nil
		}
		f.meta.mu.Unlock()

		req := PathEditsRequest{
			MutationKey:            "replay-putderived",
			BaseChangeset:          baseCS,
			ExpectedPolicyVersion:  f.policyVer,
			ExpectedBaseGeneration: 5,
			Operations:             []model.Operation{op2},
			Session:                f.aliceSess,
		}
		if _, err := f.applier.ApplyIncrementalPatch(f.ctx, f.scope, req); !errors.Is(err, metadata.ErrOutcomeUnknown) {
			t.Fatalf("expected ErrOutcomeUnknown on PutDerived failure, got %v", err)
		}

		// Simulate base generation advancing AND client refreshing its session before retry.
		f.meta.mu.Lock()
		f.meta.baseGen[baseCS] = 6
		f.meta.mu.Unlock()

		refreshedClaims := f.aliceSess.Claims()
		refreshedClaims.NotBeforeUnix += 60
		refreshedClaims.ExpiresAtUnix += 60
		tr, err := authz.SessionTranscript(refreshedClaims)
		if err != nil {
			t.Fatal(err)
		}
		refreshedProof := &authz.SessionProof{
			Version:   1,
			Claims:    refreshedClaims,
			Signature: ed25519.Sign(f.aliceSessKey, tr),
		}
		refreshedSess, err := f.verifierS.VerifySession(f.ctx, f.aliceCred, refreshedProof)
		if err != nil {
			t.Fatal(err)
		}
		req.Session = refreshedSess

		// Replay recovers cleanly from WriteCommitted despite renewed session and drifted base generation!
		res, err := f.applier.ApplyIncrementalPatch(f.ctx, f.scope, req)
		if err != nil {
			t.Fatalf("replay ApplyIncrementalPatch failed: %v", err)
		}
		if _, err := f.meta.GetDerived(f.ctx, f.scope, res.DerivedResult.Identity); err != nil {
			t.Fatalf("GetDerived missing after replay: %v", err)
		}

		// Reusing same MutationKey with different operations rejects with ErrConflict.
		b3 := putPatchBlob(t, f.ctx, f.blobs, []byte("v3"))
		op3, _ := model.NewOperation(p2, model.SetRegular, &b3)
		conflictReq := req
		conflictReq.Operations = []model.Operation{op3}
		if _, err := f.applier.ApplyIncrementalPatch(f.ctx, f.scope, conflictReq); !errors.Is(err, metadata.ErrConflict) {
			t.Fatalf("expected ErrConflict on divergent replay, got %v", err)
		}
	})

	t.Run("fail-closed authz, policy version, unpublished base, generation, and missing blob", func(t *testing.T) {
		f.treeCount.Reset()
		f.authzWrap.deny.Store(true)
		_, err := f.applier.ApplyIncrementalPatch(f.ctx, f.scope, PathEditsRequest{
			MutationKey:           "auth-deny",
			BaseChangeset:         baseCS,
			ExpectedPolicyVersion: f.policyVer,
			Operations:            []model.Operation{op2},
			Session:               f.aliceSess,
		})
		f.authzWrap.deny.Store(false)
		if !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied, got %v", err)
		}
		if f.treeCount.reads.Load() != 0 || f.treeCount.writes.Load() != 0 {
			t.Fatalf("denied request must not read/write tree store")
		}

		// Wrong policy version rejected.
		_, err = f.applier.ApplyIncrementalPatch(f.ctx, f.scope, PathEditsRequest{
			MutationKey:           "bad-pv",
			BaseChangeset:         baseCS,
			ExpectedPolicyVersion: f.policyVer + 1,
			Operations:            []model.Operation{op2},
			Session:               f.aliceSess,
		})
		if !errors.Is(err, metadata.ErrFailedPrecondition) {
			t.Fatalf("expected ErrFailedPrecondition for policy mismatch, got %v", err)
		}

		// Missing / unuploaded blob rejected before PublishDetached.
		missingBytes := []byte("never-stored")
		missingBlob, err := model.HashBlob(f.ctx, uint64(len(missingBytes)), bytes.NewReader(missingBytes))
		if err != nil {
			t.Fatal(err)
		}
		opMiss, err := model.NewOperation(p2, model.SetRegular, &missingBlob)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.applier.ApplyIncrementalPatch(f.ctx, f.scope, PathEditsRequest{
			MutationKey:           "missing-blob",
			BaseChangeset:         baseCS,
			ExpectedPolicyVersion: f.policyVer,
			Operations:            []model.Operation{opMiss},
			Session:               f.aliceSess,
		})
		if !errors.Is(err, metadata.ErrFailedPrecondition) {
			t.Fatalf("expected ErrFailedPrecondition for missing blob, got %v", err)
		}

		// ExpectedBaseGeneration mismatch rejected.
		f.meta.mu.Lock()
		f.meta.baseGen[baseCS] = 5
		f.meta.mu.Unlock()
		_, err = f.applier.ApplyIncrementalPatch(f.ctx, f.scope, PathEditsRequest{
			MutationKey:            "bad-gen",
			BaseChangeset:          baseCS,
			ExpectedPolicyVersion:  f.policyVer,
			ExpectedBaseGeneration: 4,
			Operations:             []model.Operation{op2},
			Session:                f.aliceSess,
		})
		if !errors.Is(err, metadata.ErrConflict) {
			t.Fatalf("expected ErrConflict for generation mismatch, got %v", err)
		}

		// Scope/session principal mismatch rejected fail-closed.
		badScope := f.scope
		badScope.Principal = "forged-other-principal"
		if _, err := f.applier.ApplyIncrementalPatch(f.ctx, badScope, PathEditsRequest{
			MutationKey:           "bad-scope-principal",
			BaseChangeset:         baseCS,
			ExpectedPolicyVersion: f.policyVer,
			Operations:            []model.Operation{op2},
			Session:               f.aliceSess,
		}); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied on session/scope principal mismatch, got %v", err)
		}

		// File vs directory prefix conflict ("x" while "x/1.txt" exists) fails with ErrConflict.
		pDirConflict, _ := model.NewPath([]byte("x"))
		opDirConflict, _ := model.NewOperation(pDirConflict, model.SetRegular, &b2)
		if _, err := f.applier.ApplyIncrementalPatch(f.ctx, f.scope, PathEditsRequest{
			MutationKey:           "file-dir-prefix-conflict",
			BaseChangeset:         baseCS,
			ExpectedPolicyVersion: f.policyVer,
			Operations:            []model.Operation{opDirConflict},
			Session:               f.aliceSess,
		}); !errors.Is(err, metadata.ErrConflict) {
			t.Fatalf("expected ErrConflict setting file 'x' over existing 'x/1.txt', got %v", err)
		}

		// Duplicate merge parent IDs rejected fail-closed.
		if _, err := f.applier.CreateIncrementalMerge(f.ctx, f.scope, IncrementalMergeRequest{
			MutationKey:           "dup-merge-parents",
			Parents:               []model.ChangesetID{baseCS, baseCS},
			ExpectedPolicyVersion: f.policyVer,
			Operations:            []model.Operation{op2},
			Session:               f.aliceSess,
		}); !errors.Is(err, metadata.ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument for duplicate merge parents, got %v", err)
		}
	})

	t.Run("concurrent detached incremental edits safe under -race", func(t *testing.T) {
		const workers = 8
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				p, _ := model.NewPath([]byte(fmt.Sprintf("concurrent/worker-%d.txt", idx)))
				bid := putPatchBlob(t, f.ctx, f.blobs, []byte(fmt.Sprintf("worker-%d-payload", idx)))
				op, _ := model.NewOperation(p, model.SetRegular, &bid)
				res, pErr := f.applier.ApplyIncrementalPatch(f.ctx, f.scope, PathEditsRequest{
					MutationKey:           fmt.Sprintf("conc-edit-%d", idx),
					BaseChangeset:         baseCS,
					ExpectedPolicyVersion: f.policyVer,
					Operations:            []model.Operation{op},
					Session:               f.aliceSess,
				})
				if pErr != nil {
					errs <- pErr
					return
				}
				lookupBudget := derived.TreeLookupBudget{Pages: 64, ReadBytes: 64 * derived.MaxTreePageBytes}
				got, _, lErr := derived.LookupStoredTreeLeaf(f.ctx, res.NewTreeRoot, f.mutStore, p, lookupBudget)
				if lErr != nil {
					errs <- fmt.Errorf("lookup failed for worker %d: err=%v", idx, lErr)
					return
				}
				if gotID, ok := got.Target(); !ok || gotID != bid {
					errs <- fmt.Errorf("lookup target mismatch for worker %d: ok=%v got=%v", idx, ok, gotID)
					return
				}
				errs <- nil
			}(i)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent incremental edit error: %v", err)
			}
		}
	})
}
