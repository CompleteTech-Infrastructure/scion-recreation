//go:build darwin || linux

package authz_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	commonv1 "canopy.local/canopy/api/gen/common/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

type objGrantTestClock struct {
	mu            sync.Mutex
	now           time.Time
	failCountdown int
}

func newObjGrantTestClock(t time.Time) *objGrantTestClock { return &objGrantTestClock{now: t} }

func (c *objGrantTestClock) Now() (time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failCountdown > 0 {
		c.failCountdown--
		if c.failCountdown == 0 {
			return time.Time{}, errors.New("injected clock failure")
		}
	}
	return c.now, nil
}

func (c *objGrantTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type objGrantTestTreeReader struct {
	mu     sync.Mutex
	frames map[derived.TreePageID][]byte
	calls  atomic.Int64
}

func newObjGrantTestTreeReader() *objGrantTestTreeReader {
	emptyFrame, emptyID := derived.EmptyTreePageFrame()
	return &objGrantTestTreeReader{
		frames: map[derived.TreePageID][]byte{emptyID: emptyFrame},
	}
}

func (r *objGrantTestTreeReader) addFrames(m map[derived.TreePageID][]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, f := range m {
		r.frames[id] = bytes.Clone(f)
	}
}

func (r *objGrantTestTreeReader) GetCandidate(ctx context.Context, id derived.TreePageID) ([]byte, error) {
	r.calls.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.frames[id]
	if !ok {
		return nil, derived.ErrTreePageMissing
	}
	return bytes.Clone(f), nil
}

type objGrantTestRoots struct {
	mu    sync.Mutex
	roots map[model.ChangesetID]derived.TreePageID
	calls atomic.Int64
}

func newObjGrantTestRoots() *objGrantTestRoots {
	return &objGrantTestRoots{roots: make(map[model.ChangesetID]derived.TreePageID)}
}

func (r *objGrantTestRoots) set(rev model.ChangesetID, root derived.TreePageID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roots[rev] = root
}

func (r *objGrantTestRoots) ResolveTreeRoot(ctx context.Context, _ authz.RepositoryScope, rev model.ChangesetID) (derived.TreePageID, error) {
	r.calls.Add(1)
	if err := ctx.Err(); err != nil {
		return derived.TreePageID{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	id, ok := r.roots[rev]
	if !ok {
		return derived.TreePageID{}, authz.ErrPathDenied
	}
	return id, nil
}

type objGrantTestObjects struct {
	mu         sync.Mutex
	blobSizes  map[model.BlobID]uint64
	changesets map[model.ChangesetID]model.Changeset
	onBlobHook func()
	blobErr    error
	calls      atomic.Int64
}

func newObjGrantTestObjects() *objGrantTestObjects {
	return &objGrantTestObjects{
		blobSizes:  make(map[model.BlobID]uint64),
		changesets: make(map[model.ChangesetID]model.Changeset),
	}
}

func (o *objGrantTestObjects) ResolveBlobSize(ctx context.Context, _ authz.RepositoryScope, id model.BlobID) (uint64, error) {
	o.calls.Add(1)
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	o.mu.Lock()
	hook := o.onBlobHook
	forcedErr := o.blobErr
	o.mu.Unlock()
	if hook != nil {
		hook()
	}
	if forcedErr != nil {
		return 0, forcedErr
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	sz, ok := o.blobSizes[id]
	if !ok {
		return 0, authz.ErrObjectGrantDenied
	}
	return sz, nil
}

func (o *objGrantTestObjects) ResolveChangeset(ctx context.Context, _ authz.RepositoryScope, id model.ChangesetID) (model.Changeset, error) {
	o.calls.Add(1)
	if err := ctx.Err(); err != nil {
		return model.Changeset{}, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	cs, ok := o.changesets[id]
	if !ok {
		return model.Changeset{}, authz.ErrObjectGrantDenied
	}
	return cs, nil
}

type objGrantTestActor struct {
	principal authz.PrincipalID
	session   authz.VerifiedSession
}

type objGrantTestEnv struct {
	authority  *authz.PolicyAuthority
	verifier   *authz.SessionVerifier
	clock      *objGrantTestClock
	scope      authz.RepositoryScope
	repoBytes  [16]byte
	idPriv     ed25519.PrivateKey
	sessPriv   ed25519.PrivateKey
	trees      *objGrantTestTreeReader
	roots      *objGrantTestRoots
	objects    *objGrantTestObjects
	manifests  *authz.ProjectedManifestService
	service    *authz.ObjectGrantService
	guardNodeA *authz.PolicyFreshnessGuard
	guardReg1  *authz.PolicyFreshnessGuard
}

func objGrantSignIdentity(c authz.IdentityClaims) []byte {
	var b bytes.Buffer
	b.WriteString("CANOPY\x00INTERNAL-IDENTITY\x00V1\x00")
	for _, s := range []string{c.Issuer, c.KeyID, c.Subject, string(c.Class), c.Audience} {
		_ = binary.Write(&b, binary.BigEndian, uint32(len(s)))
		b.WriteString(s)
	}
	_ = binary.Write(&b, binary.BigEndian, c.NotBeforeUnix)
	_ = binary.Write(&b, binary.BigEndian, c.ExpiresAtUnix)
	return b.Bytes()
}

func objGrantSignSession(c authz.SessionClaims) []byte {
	var b bytes.Buffer
	b.WriteString("CANOPY\x00INTERNAL-SESSION\x00V1\x00")
	for _, s := range []string{c.AuthorityIssuer, c.KeyID, c.Principal.Issuer, c.Principal.Subject, string(c.Principal.Class), c.Audience, c.Tenant} {
		_ = binary.Write(&b, binary.BigEndian, uint32(len(s)))
		b.WriteString(s)
	}
	b.Write(c.CredentialHash[:])
	b.Write(c.Repository[:])
	b.Write(c.Session[:])
	_ = binary.Write(&b, binary.BigEndian, c.Generation)
	_ = binary.Write(&b, binary.BigEndian, c.NotBeforeUnix)
	_ = binary.Write(&b, binary.BigEndian, c.ExpiresAtUnix)
	return b.Bytes()
}

func newObjGrantTestEnv(t *testing.T) *objGrantTestEnv {
	t.Helper()
	clock := newObjGrantTestClock(time.Unix(1700000000, 0).UTC())

	_, idPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	idPub := idPriv.Public().(ed25519.PublicKey)
	_, sessPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sessPub := sessPriv.Public().(ed25519.PublicKey)
	authPub, authPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	resolver, err := authz.NewIdentityResolver(
		"https://auth.canopy.local",
		map[string]map[string]ed25519.PublicKey{"https://idp.canopy.local": {"id-k1": idPub}},
		clock.Now,
		func(context.Context, authz.IdentityClaims) (authz.RevocationState, error) {
			return authz.RevocationActive, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authz.NewSessionVerifier(resolver, "https://auth.canopy.local", map[string]map[string]ed25519.PublicKey{
		"https://auth.canopy.local": {"sess-k1": sessPub},
	}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}

	storeDir := filepath.Join(t.TempDir(), "policy")
	if err := os.Mkdir(storeDir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := authz.OpenLocalPolicyStore(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	authority, err := authz.NewPolicyAuthority(authz.PolicyAuthorityConfig{
		Store:          store,
		Verifier:       verifier,
		Clock:          authz.PolicyClockConfig{Now: clock.Now, ClockError: 100 * time.Millisecond, ClockErrorKnown: true},
		FreshnessBound: 25 * time.Second,
		SignerIssuer:   "https://auth.canopy.local",
		SignerKeyID:    "pol-k1",
		SignerKey:      authPriv,
	})
	if err != nil {
		t.Fatal(err)
	}

	repoBytes := [16]byte{0xaa, 0xbb, 0xcc, 0xdd}
	scope := authz.RepositoryScope{
		TenantID:     "tenant-1",
		RepositoryID: hex.EncodeToString(repoBytes[:]),
	}
	trees := newObjGrantTestTreeReader()
	roots := newObjGrantTestRoots()
	objects := newObjGrantTestObjects()
	manifests, err := authz.NewProjectedManifestService(authority, trees, roots, authz.DefaultProjectedManifestOptions())
	if err != nil {
		t.Fatal(err)
	}
	cfg := authz.DefaultObjectGrantConfig()
	cfg.AllowedAudiences = map[string]struct{}{
		"node-A":     {},
		"regional-1": {},
	}
	service, err := authz.NewObjectGrantService(authority, trees, roots, manifests, objects, cfg)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]map[string]ed25519.PublicKey{"https://auth.canopy.local": {"pol-k1": authPub}}
	guardNodeA, err := authz.NewPolicyFreshnessGuard(authz.PolicyFreshnessGuardConfig{
		Scope:          scope,
		Audience:       "node-A",
		Clock:          authz.PolicyClockConfig{Now: clock.Now, ClockError: 100 * time.Millisecond, ClockErrorKnown: true},
		FreshnessBound: 25 * time.Second,
		AuthorityKeys:  keys,
		Feed:           authority,
		AutoSync:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	guardReg1, err := authz.NewPolicyFreshnessGuard(authz.PolicyFreshnessGuardConfig{
		Scope:          scope,
		Audience:       "regional-1",
		Clock:          authz.PolicyClockConfig{Now: clock.Now, ClockError: 100 * time.Millisecond, ClockErrorKnown: true},
		FreshnessBound: 25 * time.Second,
		AuthorityKeys:  keys,
		Feed:           authority,
		AutoSync:       true,
	})
	if err != nil {
		t.Fatal(err)
	}

	return &objGrantTestEnv{
		authority:  authority,
		verifier:   verifier,
		clock:      clock,
		scope:      scope,
		repoBytes:  repoBytes,
		idPriv:     idPriv,
		sessPriv:   sessPriv,
		trees:      trees,
		roots:      roots,
		objects:    objects,
		manifests:  manifests,
		service:    service,
		guardNodeA: guardNodeA,
		guardReg1:  guardReg1,
	}
}

func (e *objGrantTestEnv) mintActor(t *testing.T, subject string, sessionTag byte) objGrantTestActor {
	t.Helper()
	now, _ := e.clock.Now()
	nb := now.Add(-10 * time.Second).Unix()
	exp := now.Add(30 * time.Minute).Unix()
	ic := authz.IdentityClaims{
		Issuer:        "https://idp.canopy.local",
		KeyID:         "id-k1",
		Subject:       subject,
		Class:         authz.Human,
		Audience:      "https://auth.canopy.local",
		NotBeforeUnix: nb,
		ExpiresAtUnix: exp,
	}
	cred := &authz.IdentityCredential{
		Claims:    ic,
		Signature: ed25519.Sign(e.idPriv, objGrantSignIdentity(ic)),
	}
	credHash, err := authz.IdentityCredentialHash(cred)
	if err != nil {
		t.Fatal(err)
	}
	var sessID [32]byte
	sessID[0] = sessionTag
	sessID[31] = byte(len(subject))
	sc := authz.SessionClaims{
		AuthorityIssuer: "https://auth.canopy.local",
		KeyID:           "sess-k1",
		Principal:       authz.PrincipalID{Issuer: "https://idp.canopy.local", Subject: subject, Class: authz.Human},
		Audience:        "https://auth.canopy.local",
		CredentialHash:  credHash,
		Tenant:          e.scope.TenantID,
		Repository:      e.repoBytes,
		Session:         sessID,
		Generation:      1,
		NotBeforeUnix:   nb,
		ExpiresAtUnix:   exp,
	}
	proof := &authz.SessionProof{
		Version:   1,
		Claims:    sc,
		Signature: ed25519.Sign(e.sessPriv, objGrantSignSession(sc)),
	}
	vs, err := e.verifier.VerifySession(context.Background(), cred, proof)
	if err != nil {
		t.Fatal(err)
	}
	return objGrantTestActor{principal: sc.Principal, session: vs}
}

func objGrantMakeBlob(t *testing.T, tag string) model.BlobID {
	t.Helper()
	sum := sha256.Sum256([]byte("blob:" + tag))
	tid, err := model.NewTypedID(model.BlobKind, sum)
	if err != nil {
		t.Fatal(err)
	}
	id, err := model.NewBlobID(tid)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (e *objGrantTestEnv) buildCommit(t *testing.T, files map[string]struct {
	tag  string
	size uint64
}) (model.ChangesetID, map[string]model.BlobID) {
	t.Helper()
	blobs := make(map[string]model.BlobID, len(files))
	ops := make([]model.Operation, 0, len(files))
	for pStr, spec := range files {
		p, err := model.NewPath([]byte(pStr))
		if err != nil {
			t.Fatal(err)
		}
		bid := objGrantMakeBlob(t, spec.tag)
		blobs[pStr] = bid
		e.objects.mu.Lock()
		e.objects.blobSizes[bid] = spec.size
		e.objects.mu.Unlock()
		op, err := model.NewOperation(p, model.SetRegular, &bid)
		if err != nil {
			t.Fatal(err)
		}
		ops = append(ops, op)
	}
	sort.Slice(ops, func(i, j int) bool {
		return ops[i].Path().Compare(ops[j].Path()) < 0
	})
	authorMeta, err := model.NewMetadata([]byte("builder <builder@canopy.local>"), 1700000000, 0)
	if err != nil {
		t.Fatal(err)
	}
	input := model.ChangesetInput{
		RepoID:     e.repoBytes,
		Author:     authorMeta,
		Message:    []byte("commit"),
		Operations: ops,
	}
	cs, err := model.NewChangeset(input)
	if err != nil {
		t.Fatal(err)
	}
	csID, err := model.HashChangeset(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	emptyFrame, emptyID := derived.EmptyTreePageFrame()
	root, frames, err := derived.ApplyTreeChangeset(
		context.Background(),
		emptyID,
		map[derived.TreePageID][]byte{emptyID: emptyFrame},
		input,
		derived.TreeChangesetBudget{
			Rewrite: derived.TreeRewriteBudget{
				Pages:      4096,
				ReadBytes:  4096 * derived.MaxTreePageBytes,
				WriteBytes: 4096 * derived.MaxTreePageBytes,
			},
			Operations: 4096,
			InputBytes: model.MaxChangesetPayload,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	e.trees.addFrames(frames)
	e.roots.set(csID, root)
	e.objects.mu.Lock()
	e.objects.changesets[csID] = cs
	e.objects.mu.Unlock()
	return csID, blobs
}

func (e *objGrantTestEnv) discCtx(reqSeed byte) *commonv1.DiscoveryContext {
	apiVer := uint32(1)
	return &commonv1.DiscoveryContext{
		ApiVersion:   &apiVer,
		RepositoryId: append([]byte(nil), e.repoBytes[:]...),
		RequestId:    bytes.Repeat([]byte{reqSeed}, 16),
	}
}

func objGrantTestTIDBytes(tid model.TypedID) []byte {
	b, err := tid.MarshalBinary()
	if err != nil {
		panic(err)
	}
	return b
}

func objGrantBlobScope(bid model.BlobID) *commonv1.ReadScope {
	return &commonv1.ReadScope{
		Identity: &commonv1.ReadScope_Object{
			Object: &commonv1.CanonicalObject{
				Kind: commonv1.CanonicalKind_BLOB,
				Tid:  objGrantTestTIDBytes(bid.TypedID()),
			},
		},
	}
}

func TestObjectGrantsConstructorAndStructuralValidation(t *testing.T) {
	env := newObjGrantTestEnv(t)
	var nilTrees *objGrantTestTreeReader
	var nilRoots *objGrantTestRoots
	var nilObjects *objGrantTestObjects
	cfg := authz.DefaultObjectGrantConfig()

	if _, err := authz.NewObjectGrantService(nil, env.trees, env.roots, env.manifests, env.objects, cfg); !errors.Is(err, authz.ErrObjectGrantInvalid) {
		t.Fatalf("nil authority got %v", err)
	}
	if _, err := authz.NewObjectGrantService(env.authority, nilTrees, env.roots, env.manifests, env.objects, cfg); !errors.Is(err, authz.ErrObjectGrantInvalid) {
		t.Fatalf("typed-nil trees got %v", err)
	}
	if _, err := authz.NewObjectGrantService(env.authority, env.trees, nilRoots, env.manifests, env.objects, cfg); !errors.Is(err, authz.ErrObjectGrantInvalid) {
		t.Fatalf("typed-nil roots got %v", err)
	}
	if _, err := authz.NewObjectGrantService(env.authority, env.trees, env.roots, env.manifests, nilObjects, cfg); !errors.Is(err, authz.ErrObjectGrantInvalid) {
		t.Fatalf("typed-nil objects got %v", err)
	}
	badCfg := cfg
	badCfg.MaxSessionsPerActor = authz.MaxObjectGrantSessionsPerActor + 1
	if _, err := authz.NewObjectGrantService(env.authority, env.trees, env.roots, env.manifests, env.objects, badCfg); !errors.Is(err, authz.ErrObjectGrantInvalid) {
		t.Fatalf("oversized MaxSessionsPerActor got %v", err)
	}

	alice := env.mintActor(t, "alice", 1)
	var nilSvc *authz.ObjectGrantService
	if _, err := nilSvc.IssueObjectGrants(context.Background(), env.scope, alice.session, &commonv1.IssueObjectGrantsInput{}); !errors.Is(err, authz.ErrObjectGrantInvalid) {
		t.Fatalf("nil receiver got %v", err)
	}

	admin := env.mintActor(t, "admin", 9)
	if _, _, err := env.authority.BootstrapPolicy(context.Background(), env.scope, admin.session, authz.PolicySnapshot{
		Repository: authz.RepositoryPolicy{
			Scope:   env.scope,
			Version: 0,
			Roles:   []authz.RepositoryRole{{Name: "admin", Allow: []authz.RepositoryCapability{authz.RepositoryAdmin}}},
			Members: []authz.RepositoryMember{{Principal: admin.principal, Active: true, Roles: []string{"admin"}}},
		},
		Paths: authz.PathPolicy{Scope: env.scope, Version: 0},
	}); err != nil {
		t.Fatal(err)
	}

	bid := objGrantMakeBlob(t, "b1")
	csID, _ := env.buildCommit(t, map[string]struct {
		tag  string
		size uint64
	}{"a.txt": {"b1", 10}})
	budget := uint64(100)
	off0, ln5, off5 := uint64(0), uint64(5), uint64(5)

	// Unconfigured audience returns NOT_AVAILABLE.
	out, err := env.service.IssueObjectGrants(context.Background(), env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(1),
		Audience: []byte("unconfigured-aud"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{
				RequestedLogicalByteBudget: &budget,
				IdempotencyKey:             bytes.Repeat([]byte{'k'}, 16),
				Selection: []*commonv1.ReadSelection{{
					Scope:  objGrantBlobScope(bid),
					Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_RevisionTid{RevisionTid: objGrantTestTIDBytes(csID.TypedID())}},
					Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("a.txt")}},
					Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
				}},
			},
		},
	})
	if !errors.Is(err, authz.ErrObjectGrantDenied) || out.GetFailure().GetCode() != commonv1.GrantFailure_NOT_AVAILABLE {
		t.Fatalf("unconfigured audience got (%+v, %v)", out, err)
	}

	// Adjacent range intervals, empty_repository anchor, and duplicate scopes must fail INVALID_INPUT.
	badInputs := []*commonv1.IssueObjectGrantsInput{
		{
			Context:  env.discCtx(2),
			Audience: []byte("node-A"),
			Exchange: &commonv1.IssueObjectGrantsInput_Initial{
				Initial: &commonv1.InitialRead{
					RequestedLogicalByteBudget: &budget,
					IdempotencyKey:             bytes.Repeat([]byte{'a'}, 16),
					Selection: []*commonv1.ReadSelection{{
						Scope:  objGrantBlobScope(bid),
						Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_RevisionTid{RevisionTid: objGrantTestTIDBytes(csID.TypedID())}},
						Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("a.txt")}},
						Extent: &commonv1.ReadSelection_Ranges{Ranges: &commonv1.IntervalSelection{Intervals: []*commonv1.PayloadInterval{
							{Offset: &off0, Length: &ln5},
							{Offset: &off5, Length: &ln5}, // adjacent: off5 == 0+5
						}}},
					}},
				},
			},
		},
		{
			Context:  env.discCtx(3),
			Audience: []byte("node-A"),
			Exchange: &commonv1.IssueObjectGrantsInput_Initial{
				Initial: &commonv1.InitialRead{
					RequestedLogicalByteBudget: &budget,
					IdempotencyKey:             bytes.Repeat([]byte{'b'}, 16),
					Selection: []*commonv1.ReadSelection{{
						Scope:  objGrantBlobScope(bid),
						Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_EmptyRepository{EmptyRepository: true}},
						Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("a.txt")}},
						Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
					}},
				},
			},
		},
	}
	for i, bad := range badInputs {
		out, err := env.service.IssueObjectGrants(context.Background(), env.scope, alice.session, bad)
		if !errors.Is(err, authz.ErrObjectGrantInvalid) || out.GetFailure().GetCode() != commonv1.GrantFailure_INVALID_INPUT {
			t.Fatalf("bad input %d got (%+v, %v), want INVALID_INPUT", i, out, err)
		}
	}
}

func TestObjectGrantsReachabilityBindingVerificationAndLedger(t *testing.T) {
	env := newObjGrantTestEnv(t)
	ctx := context.Background()
	admin := env.mintActor(t, "admin", 1)
	alice := env.mintActor(t, "alice", 2)

	snap := authz.PolicySnapshot{
		Repository: authz.RepositoryPolicy{
			Scope:   env.scope,
			Version: 0,
			Roles: []authz.RepositoryRole{
				{Name: "admin", Allow: []authz.RepositoryCapability{authz.RepositoryAdmin, authz.RepositoryRead, authz.RepositoryMetadataRead, authz.RepositoryHistoryRead}},
				{Name: "reader", Allow: []authz.RepositoryCapability{authz.RepositoryRead, authz.RepositoryMetadataRead, authz.RepositoryHistoryRead}},
			},
			Members: []authz.RepositoryMember{
				{Principal: admin.principal, Active: true, Roles: []string{"admin"}},
				{Principal: alice.principal, Active: true, Roles: []string{"reader"}},
			},
		},
		Paths: authz.PathPolicy{
			Scope:   env.scope,
			Version: 0,
			Rules: []authz.PathRule{
				{Principal: admin.principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
				{Principal: alice.principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList}},
				{Principal: alice.principal, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
				{Principal: alice.principal, Selector: authz.PathSelector{Path: []byte("secret")}, Deny: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
			},
		},
	}
	if _, _, err := env.authority.BootstrapPolicy(ctx, env.scope, admin.session, snap); err != nil {
		t.Fatal(err)
	}

	csID, blobs := env.buildCommit(t, map[string]struct {
		tag  string
		size uint64
	}{
		"public/readme.txt": {"pub-readme", 64},
		"public/sub/ok.txt": {"pub-sub", 32},
		"secret/plan.txt":   {"sec-plan", 128},
	})

	// Obtain Alice's projection for "public" to anchor a projection-sourced blob read.
	pubPage, err := env.manifests.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: csID,
		Selection:      authz.PathSelector{Path: []byte("public")},
		PageSize:       10,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Issue a mixed batch: [0] readme range, [1] secret/plan (denied), [2] sub/ok via projection anchor, [3] raw changeset (denied for alice).
	budget := uint64(80)
	off0, ln5, off10, ln4 := uint64(0), uint64(5), uint64(10), uint64(4)
	expV0 := uint64(0)
	sels := []*commonv1.ReadSelection{
		{
			Scope:  objGrantBlobScope(blobs["public/readme.txt"]),
			Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_RevisionTid{RevisionTid: objGrantTestTIDBytes(csID.TypedID())}},
			Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("public/readme.txt")}},
			Extent: &commonv1.ReadSelection_Ranges{Ranges: &commonv1.IntervalSelection{Intervals: []*commonv1.PayloadInterval{
				{Offset: &off0, Length: &ln5},
				{Offset: &off10, Length: &ln4},
			}}},
		},
		{
			Scope:  objGrantBlobScope(blobs["secret/plan.txt"]),
			Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_RevisionTid{RevisionTid: objGrantTestTIDBytes(csID.TypedID())}},
			Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("secret/plan.txt")}},
			Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
		},
		{
			Scope:  objGrantBlobScope(blobs["public/sub/ok.txt"]),
			Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_ProjectionId{ProjectionId: pubPage.Reference.ProjectionId.GetValue()}},
			Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("public/sub/ok.txt")}},
			Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
		},
		{
			Scope: &commonv1.ReadScope{Identity: &commonv1.ReadScope_Object{Object: &commonv1.CanonicalObject{
				Kind: commonv1.CanonicalKind_CHANGESET,
				Tid:  objGrantTestTIDBytes(csID.TypedID()),
			}}},
			Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_RevisionTid{RevisionTid: objGrantTestTIDBytes(csID.TypedID())}},
			Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Root{Root: true}},
			Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
		},
	}

	out, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:               env.discCtx(10),
		Audience:              []byte("node-A"),
		ExpectedPolicyVersion: &expV0,
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{
				Selection:                  sels,
				RequestedLogicalByteBudget: &budget,
				IdempotencyKey:             bytes.Repeat([]byte{'r'}, 16),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	batch := out.GetBatch()
	if batch == nil || len(batch.Outcomes) != 4 || batch.GetLogicalByteBudget() != 80 {
		t.Fatalf("unexpected issued batch: %+v", out)
	}
	if batch.Outcomes[0].GetValue() == nil || batch.Outcomes[0].GetValue().GetLogicalPayloadBytes() != 64 {
		t.Fatalf("outcome 0 invalid: %+v", batch.Outcomes[0])
	}
	if batch.Outcomes[1].GetDenied().GetCode() != commonv1.GrantFailure_NOT_AVAILABLE {
		t.Fatalf("outcome 1 expected NOT_AVAILABLE, got %+v", batch.Outcomes[1])
	}
	if batch.Outcomes[2].GetValue() == nil || batch.Outcomes[2].GetValue().GetLogicalPayloadBytes() != 32 {
		t.Fatalf("outcome 2 invalid: %+v", batch.Outcomes[2])
	}
	// Restricted principal alice cannot get full-object-read raw changeset grant.
	if batch.Outcomes[3].GetDenied().GetCode() != commonv1.GrantFailure_NOT_AVAILABLE {
		t.Fatalf("outcome 3 expected NOT_AVAILABLE for partial reader, got %+v", batch.Outcomes[3])
	}

	// Verify issued grant on node-A succeeds, while forwarding node-A grant to regional-1 fails.
	verified, err := env.service.VerifyObjectGrant(ctx, env.scope, alice.session, env.guardNodeA, "node-A", batch.Context, batch.Outcomes[0].GetValue().Scope, batch.Outcomes[0].GetValue().Grant)
	if err != nil || verified.TargetKind != authz.GrantTargetBlob || verified.RemainingBytes != 80 {
		t.Fatalf("VerifyObjectGrant(node-A) failed: %+v (%v)", verified, err)
	}
	if _, err := env.service.VerifyObjectGrant(ctx, env.scope, alice.session, env.guardReg1, "regional-1", batch.Context, batch.Outcomes[0].GetValue().Scope, batch.Outcomes[0].GetValue().Grant); !errors.Is(err, authz.ErrObjectGrantDenied) {
		t.Fatalf("forwarded audience grant got %v, want ErrObjectGrantDenied", err)
	}

	// Reserve & debit 50 bytes on node-A, then RenewRead for regional-1 sharing the SAME ledger!
	var streamID [32]byte
	copy(streamID[:], batch.Context.StreamSessionId)
	res1, err := env.service.ReserveLogicalBytes(ctx, env.scope, alice.session, streamID, 60)
	if err != nil {
		t.Fatal(err)
	}
	if err := res1.CommitOrRelease(50); err != nil {
		t.Fatal(err)
	}

	renewOut, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(11),
		Audience: []byte("regional-1"),
		Exchange: &commonv1.IssueObjectGrantsInput_Renew{
			Renew: &commonv1.RenewRead{
				StreamSessionId:       batch.Context.StreamSessionId,
				BatchBinding:          batch.Context.BatchBinding,
				Selection:             sels,
				ExpectedPolicyVersion: &expV0,
				EffectiveViewId:       batch.Context.EffectiveViewId,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	renewBatch := renewOut.GetBatch()
	if renewBatch == nil || renewBatch.GetConsumedLogicalBytes() != 50 ||
		!bytes.Equal(renewBatch.Context.StreamSessionId, batch.Context.StreamSessionId) ||
		renewBatch.GetStreamExpiresUnixMillis() != batch.GetStreamExpiresUnixMillis() {
		t.Fatalf("unexpected renew batch: %+v", renewBatch)
	}
	if _, err := env.service.VerifyObjectGrant(ctx, env.scope, alice.session, env.guardReg1, "regional-1", renewBatch.Context, renewBatch.Outcomes[2].GetValue().Scope, renewBatch.Outcomes[2].GetValue().Grant); err != nil {
		t.Fatalf("VerifyObjectGrant(regional-1) failed: %v", err)
	}
	// Only 30 bytes remain across audiences: reserving 31 must fail ErrObjectGrantExhausted, 30 succeeds.
	if _, err := env.service.ReserveLogicalBytes(ctx, env.scope, alice.session, streamID, 31); !errors.Is(err, authz.ErrObjectGrantExhausted) {
		t.Fatalf("overspend across audiences got %v, want ErrObjectGrantExhausted", err)
	}
	res2, err := env.service.ReserveLogicalBytes(ctx, env.scope, alice.session, streamID, 30)
	if err != nil {
		t.Fatal(err)
	}
	if err := res2.CommitOrRelease(30); err != nil {
		t.Fatal(err)
	}

	// Admin (with full-object-read) DOES receive a raw CHANGESET grant.
	adminOut, err := env.service.IssueObjectGrants(ctx, env.scope, admin.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(12),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{
				RequestedLogicalByteBudget: &budget,
				IdempotencyKey:             bytes.Repeat([]byte{'m'}, 16),
				Selection:                  []*commonv1.ReadSelection{sels[3]},
			},
		},
	})
	if err != nil || adminOut.GetBatch().Outcomes[0].GetValue() == nil {
		t.Fatalf("admin full changeset grant failed: %+v (%v)", adminOut, err)
	}
}

func TestObjectGrantsDigestGuessAndUnrelatedTreeGrantBlocked(t *testing.T) {
	env := newObjGrantTestEnv(t)
	ctx := context.Background()
	admin := env.mintActor(t, "admin", 1)
	alice := env.mintActor(t, "alice", 2)
	aliceS2 := env.mintActor(t, "alice", 3)
	bob := env.mintActor(t, "bob", 4)

	snap0 := authz.PolicySnapshot{
		Repository: authz.RepositoryPolicy{
			Scope:   env.scope,
			Version: 0,
			Roles: []authz.RepositoryRole{
				{Name: "admin", Allow: []authz.RepositoryCapability{authz.RepositoryAdmin, authz.RepositoryRead}},
				{Name: "reader", Allow: []authz.RepositoryCapability{authz.RepositoryRead}},
			},
			Members: []authz.RepositoryMember{
				{Principal: admin.principal, Active: true, Roles: []string{"admin"}},
				{Principal: alice.principal, Active: true, Roles: []string{"reader"}},
				{Principal: bob.principal, Active: true, Roles: []string{"reader"}},
			},
		},
		Paths: authz.PathPolicy{
			Scope:   env.scope,
			Version: 0,
			Rules: []authz.PathRule{
				{Principal: alice.principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList}},
				{Principal: alice.principal, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
				{Principal: alice.principal, Selector: authz.PathSelector{Path: []byte("other")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
				{Principal: alice.principal, Selector: authz.PathSelector{Path: []byte("secret")}, Deny: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
			},
		},
	}
	rec0, _, err := env.authority.BootstrapPolicy(ctx, env.scope, admin.session, snap0)
	if err != nil {
		t.Fatal(err)
	}

	csID, blobs := env.buildCommit(t, map[string]struct {
		tag  string
		size uint64
	}{
		"public/ok.txt":   {"pub-ok", 20},
		"other/note.txt":  {"oth-note", 20},
		"secret/vault.db": {"sec-vault", 99},
	})

	// 1. Pre-probe non-disclosure: denied path does not call roots/trees/objects at all.
	env.roots.calls.Store(0)
	env.trees.calls.Store(0)
	env.objects.calls.Store(0)
	budget := uint64(500)
	deniedOut, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(20),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{
				RequestedLogicalByteBudget: &budget,
				IdempotencyKey:             bytes.Repeat([]byte{'d'}, 16),
				Selection: []*commonv1.ReadSelection{{
					Scope:  objGrantBlobScope(blobs["secret/vault.db"]),
					Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_RevisionTid{RevisionTid: objGrantTestTIDBytes(csID.TypedID())}},
					Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("secret/vault.db")}},
					Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
				}},
			},
		},
	})
	if err != nil || deniedOut.GetBatch().Outcomes[0].GetDenied().GetCode() != commonv1.GrantFailure_NOT_AVAILABLE {
		t.Fatalf("denied item got (%+v, %v)", deniedOut, err)
	}
	if env.roots.calls.Load() != 0 || env.trees.calls.Load() != 0 || env.objects.calls.Load() != 0 {
		t.Fatalf("denied path probed storage: roots=%d trees=%d objects=%d", env.roots.calls.Load(), env.trees.calls.Load(), env.objects.calls.Load())
	}

	// 2. Knowing secret/vault.db's digest and supplying a readable path public/ok.txt must STILL deny!
	guessOut, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(21),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{
				RequestedLogicalByteBudget: &budget,
				IdempotencyKey:             bytes.Repeat([]byte{'g'}, 16),
				Selection: []*commonv1.ReadSelection{{
					Scope:  objGrantBlobScope(blobs["secret/vault.db"]),
					Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_RevisionTid{RevisionTid: objGrantTestTIDBytes(csID.TypedID())}},
					Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("public/ok.txt")}},
					Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
				}},
			},
		},
	})
	if err != nil || guessOut.GetBatch().Outcomes[0].GetDenied().GetCode() != commonv1.GrantFailure_NOT_AVAILABLE {
		t.Fatalf("digest mismatch at readable path was not denied: %+v (%v)", guessOut, err)
	}

	// 3. Holding a valid projection grant for "public" cannot authorize a raw blob OR a path outside "public".
	pubPage, err := env.manifests.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: csID, Selection: authz.PathSelector{Path: []byte("public")}, PageSize: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	pubProjID := pubPage.Reference.ProjectionId.GetValue()

	projAndBlobOut, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(22),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{
				RequestedLogicalByteBudget: &budget,
				IdempotencyKey:             bytes.Repeat([]byte{'p'}, 16),
				Selection: []*commonv1.ReadSelection{
					{
						Scope:  &commonv1.ReadScope{Identity: &commonv1.ReadScope_ProjectionId{ProjectionId: pubProjID}},
						Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_ProjectionId{ProjectionId: pubProjID}},
						Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("public")}},
						Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
					},
					{
						Scope:  objGrantBlobScope(blobs["public/ok.txt"]),
						Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_RevisionTid{RevisionTid: objGrantTestTIDBytes(csID.TypedID())}},
						Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("public/ok.txt")}},
						Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
					},
					{
						// Unrelated subtree anchor "public" cannot anchor "other/note.txt"!
						Scope:  objGrantBlobScope(blobs["other/note.txt"]),
						Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_ProjectionId{ProjectionId: pubProjID}},
						Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("other/note.txt")}},
						Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	pBatch := projAndBlobOut.GetBatch()
	projGrant := pBatch.Outcomes[0].GetValue().Grant
	blobGrant := pBatch.Outcomes[1].GetValue().Grant
	if pBatch.Outcomes[2].GetDenied().GetCode() != commonv1.GrantFailure_NOT_AVAILABLE {
		t.Fatalf("unrelated projection anchor allowed out-of-subtree object: %+v", pBatch.Outcomes[2])
	}

	// Verify projection grant fails when presented for raw blob Scope, and blob grant fails for secretBlob or otherBlob.
	if _, err := env.service.VerifyObjectGrant(ctx, env.scope, alice.session, env.guardNodeA, "node-A", pBatch.Context, objGrantBlobScope(blobs["public/ok.txt"]), projGrant); !errors.Is(err, authz.ErrObjectGrantDenied) {
		t.Fatalf("projection grant accepted for raw blob: %v", err)
	}
	if _, err := env.service.VerifyObjectGrant(ctx, env.scope, alice.session, env.guardNodeA, "node-A", pBatch.Context, objGrantBlobScope(blobs["secret/vault.db"]), blobGrant); !errors.Is(err, authz.ErrObjectGrantDenied) {
		t.Fatalf("public blob grant accepted for secret digest: %v", err)
	}
	if _, err := env.service.VerifyObjectGrant(ctx, env.scope, bob.session, env.guardNodeA, "node-A", pBatch.Context, objGrantBlobScope(blobs["public/ok.txt"]), blobGrant); !errors.Is(err, authz.ErrObjectGrantDenied) {
		t.Fatalf("cross-principal grant replay succeeded: %v", err)
	}
	if _, err := env.service.VerifyObjectGrant(ctx, env.scope, aliceS2.session, env.guardNodeA, "node-A", pBatch.Context, objGrantBlobScope(blobs["public/ok.txt"]), blobGrant); !errors.Is(err, authz.ErrObjectGrantDenied) {
		t.Fatalf("cross-session grant replay succeeded: %v", err)
	}

	// 4. Advance clock past 25s freshness/grant expiry; renewing guard lease must NEVER revive expired grant.
	env.clock.Advance(26 * time.Second)
	if err := env.guardNodeA.SyncFeed(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := env.service.VerifyObjectGrant(ctx, env.scope, alice.session, env.guardNodeA, "node-A", pBatch.Context, objGrantBlobScope(blobs["public/ok.txt"]), blobGrant); !errors.Is(err, authz.ErrObjectGrantDenied) {
		t.Fatalf("expired grant accepted after lease refresh: %v", err)
	}

	// 5. Mint a fresh session & policy v1 -> prior stream/grants return RESTART_REQUIRED / ErrObjectGrantStale.
	alice = env.mintActor(t, "alice", 2)
	admin = env.mintActor(t, "admin", 1)
	snap1 := snap0
	snap1.Repository.Version = 1
	snap1.Paths.Version = 1
	if _, _, err := env.authority.UpdatePolicy(ctx, env.scope, admin.session, 0, rec0.Digest, snap1); err != nil {
		t.Fatal(err)
	}
	if err := env.guardNodeA.SyncFeed(ctx); err != nil {
		t.Fatal(err)
	}
	expV0 := uint64(0)
	staleRenew, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(23),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Renew{
			Renew: &commonv1.RenewRead{
				StreamSessionId:       pBatch.Context.StreamSessionId,
				BatchBinding:          pBatch.Context.BatchBinding,
				Selection:             []*commonv1.ReadSelection{{Scope: objGrantBlobScope(blobs["public/ok.txt"]), Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_RevisionTid{RevisionTid: objGrantTestTIDBytes(csID.TypedID())}}, Path: &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("public/ok.txt")}}, Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true}}},
				ExpectedPolicyVersion: &expV0,
				EffectiveViewId:       pBatch.Context.EffectiveViewId,
			},
		},
	})
	if !errors.Is(err, authz.ErrObjectGrantStale) || staleRenew.GetFailure().GetCode() != commonv1.GrantFailure_RESTART_REQUIRED {
		t.Fatalf("stale renew after policy change got (%+v, %v)", staleRenew, err)
	}
}

func TestObjectGrantsQuotaIdempotencyAndConcurrencyRace(t *testing.T) {
	env := newObjGrantTestEnv(t)
	ctx := context.Background()
	admin := env.mintActor(t, "admin", 1)
	alice := env.mintActor(t, "alice", 2)

	if _, _, err := env.authority.BootstrapPolicy(ctx, env.scope, admin.session, authz.PolicySnapshot{
		Repository: authz.RepositoryPolicy{
			Scope:   env.scope,
			Version: 0,
			Roles: []authz.RepositoryRole{
				{Name: "admin", Allow: []authz.RepositoryCapability{authz.RepositoryAdmin}},
				{Name: "reader", Allow: []authz.RepositoryCapability{authz.RepositoryRead}},
			},
			Members: []authz.RepositoryMember{
				{Principal: admin.principal, Active: true, Roles: []string{"admin"}},
				{Principal: alice.principal, Active: true, Roles: []string{"reader"}},
			},
		},
		Paths: authz.PathPolicy{
			Scope:   env.scope,
			Version: 0,
			Rules: []authz.PathRule{
				{Principal: alice.principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	csID, blobs := env.buildCommit(t, map[string]struct {
		tag  string
		size uint64
	}{"file.txt": {"f", 100}})

	budget := uint64(50)
	sel := []*commonv1.ReadSelection{{
		Scope:  objGrantBlobScope(blobs["file.txt"]),
		Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_RevisionTid{RevisionTid: objGrantTestTIDBytes(csID.TypedID())}},
		Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("file.txt")}},
		Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
	}}

	// Same idempotency key returns identical StreamSessionId; different budget conflicts.
	k0 := bytes.Repeat([]byte{'0'}, 16)
	out1, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(30),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{Selection: sel, RequestedLogicalByteBudget: &budget, IdempotencyKey: k0},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	out2, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(31),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{Selection: sel, RequestedLogicalByteBudget: &budget, IdempotencyKey: k0},
		},
	})
	if err != nil || !bytes.Equal(out1.GetBatch().Context.StreamSessionId, out2.GetBatch().Context.StreamSessionId) {
		t.Fatalf("idempotent retry mismatch: %v", err)
	}
	otherBudget := uint64(40)
	if confOut, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(32),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{Selection: sel, RequestedLogicalByteBudget: &otherBudget, IdempotencyKey: k0},
		},
	}); !errors.Is(err, authz.ErrObjectGrantConflict) || confOut.GetFailure().GetCode() != commonv1.GrantFailure_CONFLICT {
		t.Fatalf("conflicting idempotency key got (%+v, %v)", confOut, err)
	}

	// Open remaining 7 retained streams (total 8); 9th must fail RESOURCE_EXHAUSTED.
	for i := 1; i < authz.MaxObjectGrantSessionsPerActor; i++ {
		key := bytes.Repeat([]byte{byte('a' + i)}, 16)
		if _, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
			Context:  env.discCtx(byte(40 + i)),
			Audience: []byte("node-A"),
			Exchange: &commonv1.IssueObjectGrantsInput_Initial{
				Initial: &commonv1.InitialRead{Selection: sel, RequestedLogicalByteBudget: &budget, IdempotencyKey: key},
			},
		}); err != nil {
			t.Fatalf("stream %d failed: %v", i, err)
		}
	}
	if exOut, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(50),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{Selection: sel, RequestedLogicalByteBudget: &budget, IdempotencyKey: bytes.Repeat([]byte{'z'}, 16)},
		},
	}); !errors.Is(err, authz.ErrObjectGrantExhausted) || exOut.GetFailure().GetCode() != commonv1.GrantFailure_RESOURCE_EXHAUSTED {
		t.Fatalf("9th retained stream got (%+v, %v), want RESOURCE_EXHAUSTED", exOut, err)
	}

	// Concurrent VerifyObjectGrant + ReserveLogicalBytes + CommitOrRelease across 8 goroutines.
	var wg sync.WaitGroup
	var errCnt atomic.Int64
	var streamID [32]byte
	copy(streamID[:], out1.GetBatch().Context.StreamSessionId)
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := env.service.VerifyObjectGrant(ctx, env.scope, alice.session, env.guardNodeA, "node-A", out1.GetBatch().Context, out1.GetBatch().Outcomes[0].GetValue().Scope, out1.GetBatch().Outcomes[0].GetValue().Grant); err != nil {
				errCnt.Add(1)
			}
			res, err := env.service.ReserveLogicalBytes(ctx, env.scope, alice.session, streamID, 5)
			if err != nil {
				errCnt.Add(1)
				return
			}
			if err := res.CommitOrRelease(3); err != nil {
				errCnt.Add(1)
			}
		}()
	}
	wg.Wait()
	if errCnt.Load() != 0 {
		t.Fatalf("concurrent grant operations had %d failures", errCnt.Load())
	}
	if consumed, ok := env.service.ConsumedBytes(streamID); !ok || consumed != 24 {
		t.Fatalf("expected ConsumedBytes=24, got %d (ok=%v)", consumed, ok)
	}
}

func TestObjectGrantsRegressionProjectionSelectorsAudienceAndGlobalPrune(t *testing.T) {
	env := newObjGrantTestEnv(t)
	ctx := context.Background()
	admin := env.mintActor(t, "admin", 9)
	alice := env.mintActor(t, "alice", 1)
	bob := env.mintActor(t, "bob", 2)

	snap := authz.PolicySnapshot{
		Repository: authz.RepositoryPolicy{
			Scope:   env.scope,
			Version: 0,
			Roles: []authz.RepositoryRole{
				{Name: "admin", Allow: []authz.RepositoryCapability{authz.RepositoryAdmin, authz.RepositoryRead, authz.RepositoryMetadataRead, authz.RepositoryHistoryRead}},
				{Name: "reader", Allow: []authz.RepositoryCapability{authz.RepositoryRead, authz.RepositoryMetadataRead, authz.RepositoryHistoryRead}},
			},
			Members: []authz.RepositoryMember{
				{Principal: admin.principal, Active: true, Roles: []string{"admin"}},
				{Principal: alice.principal, Active: true, Roles: []string{"reader"}},
				{Principal: bob.principal, Active: true, Roles: []string{"reader"}},
			},
		},
		Paths: authz.PathPolicy{
			Scope:   env.scope,
			Version: 0,
			Rules: []authz.PathRule{
				{Principal: alice.principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList}},
				{Principal: alice.principal, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
				{Principal: bob.principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList}},
				{Principal: bob.principal, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
			},
		},
	}
	if _, _, err := env.authority.BootstrapPolicy(ctx, env.scope, admin.session, snap); err != nil {
		t.Fatal(err)
	}
	csID, blobs := env.buildCommit(t, map[string]struct {
		tag  string
		size uint64
	}{
		"public/sub/a.txt": {"pub-a", 10},
		"other/b.txt":      {"other-b", 10},
	})

	// Build sub-path projection for "public" containing child directory "sub".
	projPage, err := env.manifests.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: csID,
		Selection:      authz.PathSelector{Path: []byte("public")},
		PageSize:       10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(projPage.Entries) != 1 || projPage.Entries[0].ChildProjectionID == ([32]byte{}) {
		t.Fatalf("expected child directory projection handle for public/sub, got %+v", projPage.Entries)
	}
	projID := projPage.Reference.ProjectionId.GetValue()
	childProjID := append([]byte(nil), projPage.Entries[0].ChildProjectionID[:]...)

	// Mismatched PathSelector on sub-path manifest ("public" projection queried as "other")
	// and on ChildProjectionID directory handle ("public/sub" queried with Root: true or "other") must be denied.
	budget := uint64(4096)
	badProjOut, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(61),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{
				RequestedLogicalByteBudget: &budget,
				IdempotencyKey:             bytes.Repeat([]byte{'p'}, 16),
				Selection: []*commonv1.ReadSelection{
					{
						Scope:  &commonv1.ReadScope{Identity: &commonv1.ReadScope_ProjectionId{ProjectionId: projID}},
						Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_ProjectionId{ProjectionId: projID}},
						Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("other")}},
						Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
					},
					{
						Scope:  &commonv1.ReadScope{Identity: &commonv1.ReadScope_ProjectionId{ProjectionId: childProjID}},
						Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_ProjectionId{ProjectionId: childProjID}},
						Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Root{Root: true}},
						Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, o := range badProjOut.GetBatch().Outcomes {
		if o.GetDenied().GetCode() != commonv1.GrantFailure_NOT_AVAILABLE {
			t.Fatalf("mismatched projection selector idx %d got %+v, want NOT_AVAILABLE", i, o)
		}
	}
	badChildPathOut, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(61),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{
				RequestedLogicalByteBudget: &budget,
				IdempotencyKey:             bytes.Repeat([]byte{'u'}, 16),
				Selection: []*commonv1.ReadSelection{{
					Scope:  &commonv1.ReadScope{Identity: &commonv1.ReadScope_ProjectionId{ProjectionId: childProjID}},
					Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_ProjectionId{ProjectionId: childProjID}},
					Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("other")}},
					Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
				}},
			},
		},
	})
	if err != nil || badChildPathOut.GetBatch().Outcomes[0].GetDenied().GetCode() != commonv1.GrantFailure_NOT_AVAILABLE {
		t.Fatalf("mismatched child path got (%+v, %v), want NOT_AVAILABLE", badChildPathOut, err)
	}
	goodChildOut, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(61),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{
				RequestedLogicalByteBudget: &budget,
				IdempotencyKey:             bytes.Repeat([]byte{'v'}, 16),
				Selection: []*commonv1.ReadSelection{{
					Scope:  &commonv1.ReadScope{Identity: &commonv1.ReadScope_ProjectionId{ProjectionId: childProjID}},
					Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_ProjectionId{ProjectionId: childProjID}},
					Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("public/sub")}},
					Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
				}},
			},
		},
	})
	if err != nil || goodChildOut.GetBatch().Outcomes[0].GetValue() == nil {
		t.Fatalf("exact ChildProjectionID selector should succeed, got (%+v, %v)", goodChildOut, err)
	}

	// Mutating wire Audience on a node-A grant+ReadContext to regional-1 must fail VerifyObjectGrant(regional-1).
	goodBlobOut, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(62),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{
				RequestedLogicalByteBudget: &budget,
				IdempotencyKey:             bytes.Repeat([]byte{'q'}, 16),
				Selection: []*commonv1.ReadSelection{{
					Scope:  objGrantBlobScope(blobs["public/sub/a.txt"]),
					Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_RevisionTid{RevisionTid: objGrantTestTIDBytes(csID.TypedID())}},
					Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("public/sub/a.txt")}},
					Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
				}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mutRC := goodBlobOut.GetBatch().Context
	mutGrant := goodBlobOut.GetBatch().Outcomes[0].GetValue().Grant
	mutScope := goodBlobOut.GetBatch().Outcomes[0].GetValue().Scope
	mutRC.Audience = []byte("regional-1")
	mutGrant.Audience = []byte("regional-1")
	if _, err := env.service.VerifyObjectGrant(ctx, env.scope, alice.session, env.guardReg1, "regional-1", mutRC, mutScope, mutGrant); !errors.Is(err, authz.ErrObjectGrantDenied) {
		t.Fatalf("mutated audience verification got %v, want ErrObjectGrantDenied", err)
	}

	// Global expired stream pruning prevents exhausted MaxRetainedStreams across different actors.
	smallCfg := authz.DefaultObjectGrantConfig()
	smallCfg.AllowedAudiences = map[string]struct{}{"node-A": {}}
	smallCfg.MaxRetainedStreams = 1
	smallCfg.MaxStreamLifetime = 20 * time.Second
	smallSvc, err := authz.NewObjectGrantService(env.authority, env.trees, env.roots, env.manifests, env.objects, smallCfg)
	if err != nil {
		t.Fatal(err)
	}
	blobSel := []*commonv1.ReadSelection{{
		Scope:  objGrantBlobScope(blobs["public/sub/a.txt"]),
		Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_RevisionTid{RevisionTid: objGrantTestTIDBytes(csID.TypedID())}},
		Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("public/sub/a.txt")}},
		Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
	}}
	if _, err := smallSvc.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(63),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{RequestedLogicalByteBudget: &budget, IdempotencyKey: bytes.Repeat([]byte{'r'}, 16), Selection: blobSel},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := smallSvc.IssueObjectGrants(ctx, env.scope, bob.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(64),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{RequestedLogicalByteBudget: &budget, IdempotencyKey: bytes.Repeat([]byte{'s'}, 16), Selection: blobSel},
		},
	}); !errors.Is(err, authz.ErrObjectGrantExhausted) {
		t.Fatalf("bob before expiry got %v, want ErrObjectGrantExhausted", err)
	}
	env.clock.Advance(31 * time.Second)
	alice = env.mintActor(t, "alice", 1)
	bob = env.mintActor(t, "bob", 2)
	if _, err := smallSvc.IssueObjectGrants(ctx, env.scope, bob.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(65),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{RequestedLogicalByteBudget: &budget, IdempotencyKey: bytes.Repeat([]byte{'t'}, 16), Selection: blobSel},
		},
	}); err != nil {
		t.Fatalf("bob after alice stream expired should prune globally and succeed, got %v", err)
	}
}

func TestObjectGrantsRegressionPostProbeRevocationRollbackAndRenewErrors(t *testing.T) {
	env := newObjGrantTestEnv(t)
	ctx := context.Background()
	admin := env.mintActor(t, "admin", 9)
	alice := env.mintActor(t, "alice", 1)

	snap := authz.PolicySnapshot{
		Repository: authz.RepositoryPolicy{
			Scope:   env.scope,
			Version: 0,
			Roles: []authz.RepositoryRole{
				{Name: "admin", Allow: []authz.RepositoryCapability{authz.RepositoryAdmin, authz.RepositoryRead, authz.RepositoryMetadataRead, authz.RepositoryHistoryRead}},
				{Name: "reader", Allow: []authz.RepositoryCapability{authz.RepositoryRead, authz.RepositoryMetadataRead, authz.RepositoryHistoryRead}},
			},
			Members: []authz.RepositoryMember{
				{Principal: admin.principal, Active: true, Roles: []string{"admin"}},
				{Principal: alice.principal, Active: true, Roles: []string{"reader"}},
			},
		},
		Paths: authz.PathPolicy{
			Scope:   env.scope,
			Version: 0,
			Rules: []authz.PathRule{
				{Principal: alice.principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList}},
				{Principal: alice.principal, Selector: authz.PathSelector{Path: []byte("file.txt")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
			},
		},
	}
	if _, _, err := env.authority.BootstrapPolicy(ctx, env.scope, admin.session, snap); err != nil {
		t.Fatal(err)
	}
	csID, blobs := env.buildCommit(t, map[string]struct {
		tag  string
		size uint64
	}{"file.txt": {"f1", 50}})
	budget := uint64(50)
	blobSel := []*commonv1.ReadSelection{{
		Scope:  objGrantBlobScope(blobs["file.txt"]),
		Source: &commonv1.SourceAnchor{Source: &commonv1.SourceAnchor_RevisionTid{RevisionTid: objGrantTestTIDBytes(csID.TypedID())}},
		Path:   &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: []byte("file.txt")}},
		Extent: &commonv1.ReadSelection_FullPayload{FullPayload: true},
	}}

	// 1. Mid-mint failure (clock fails inside IssueGrant after stream insertion) must return non-nil error
	// and roll back stream + idempotency key cleanly.
	idemKey := bytes.Repeat([]byte{'m'}, 16)
	env.objects.mu.Lock()
	env.objects.onBlobHook = func() {
		env.clock.mu.Lock()
		env.clock.failCountdown = 3
		env.clock.mu.Unlock()
		env.objects.mu.Lock()
		env.objects.onBlobHook = nil
		env.objects.mu.Unlock()
	}
	env.objects.mu.Unlock()

	if failOut, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(70),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{RequestedLogicalByteBudget: &budget, IdempotencyKey: idemKey, Selection: blobSel},
		},
	}); !errors.Is(err, authz.ErrObjectGrantUnavailable) || failOut.GetFailure().GetCode() != commonv1.GrantFailure_UNAVAILABLE {
		t.Fatalf("mid-mint clock failure got (%+v, %v), want UNAVAILABLE + ErrObjectGrantUnavailable", failOut, err)
	}

	// Retry with same idempotency key after transient failure succeeds because failed stream was rolled back.
	okOut, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(71),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{RequestedLogicalByteBudget: &budget, IdempotencyKey: idemKey, Selection: blobSel},
		},
	})
	if err != nil || okOut.GetBatch() == nil {
		t.Fatalf("retry after rolled-back mint failed: (%+v, %v)", okOut, err)
	}

	// 2. handleRenewRead preserves ErrObjectGrantUnavailable and ctx.Err() instead of masking as ErrObjectGrantStale.
	rc := okOut.GetBatch().Context
	renewReq := &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(72),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Renew{
			Renew: &commonv1.RenewRead{
				StreamSessionId:       rc.StreamSessionId,
				BatchBinding:          rc.BatchBinding,
				EffectiveViewId:       rc.EffectiveViewId,
				ExpectedPolicyVersion: rc.PolicyVersion,
				Selection:             blobSel,
			},
		},
	}
	env.objects.mu.Lock()
	env.objects.blobErr = metadata.ErrUnavailable
	env.objects.mu.Unlock()
	if unavailOut, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, renewReq); !errors.Is(err, authz.ErrObjectGrantUnavailable) || unavailOut.GetFailure().GetCode() != commonv1.GrantFailure_UNAVAILABLE {
		t.Fatalf("renew on unavailable object store got (%+v, %v), want UNAVAILABLE + ErrObjectGrantUnavailable", unavailOut, err)
	}
	env.objects.mu.Lock()
	env.objects.blobErr = nil
	env.objects.mu.Unlock()

	cancelCtx, cancel := context.WithCancel(ctx)
	env.objects.mu.Lock()
	env.objects.onBlobHook = func() {
		cancel()
		env.objects.mu.Lock()
		env.objects.onBlobHook = nil
		env.objects.mu.Unlock()
	}
	env.objects.mu.Unlock()
	if _, err := env.service.IssueObjectGrants(cancelCtx, env.scope, alice.session, renewReq); !errors.Is(err, context.Canceled) {
		t.Fatalf("renew canceled mid-probe got %v, want context.Canceled", err)
	}

	// 3. Post-probe policy revocation during InitialRead returns RESTART_REQUIRED + ErrObjectGrantStale.
	env.objects.mu.Lock()
	env.objects.onBlobHook = func() {
		_, _ = env.authority.RevokePolicyVersion(ctx, env.scope, admin.session, 0, "compromised")
		env.objects.mu.Lock()
		env.objects.onBlobHook = nil
		env.objects.mu.Unlock()
	}
	env.objects.mu.Unlock()
	if revOut, err := env.service.IssueObjectGrants(ctx, env.scope, alice.session, &commonv1.IssueObjectGrantsInput{
		Context:  env.discCtx(73),
		Audience: []byte("node-A"),
		Exchange: &commonv1.IssueObjectGrantsInput_Initial{
			Initial: &commonv1.InitialRead{
				RequestedLogicalByteBudget: &budget,
				IdempotencyKey:             bytes.Repeat([]byte{'n'}, 16),
				Selection:                  blobSel,
			},
		},
	}); !errors.Is(err, authz.ErrObjectGrantStale) || revOut.GetFailure().GetCode() != commonv1.GrantFailure_RESTART_REQUIRED {
		t.Fatalf("post-probe policy revocation got (%+v, %v), want RESTART_REQUIRED + ErrObjectGrantStale", revOut, err)
	}
}
