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
	"fmt"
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
)

type projTreeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newProjTreeClock(t time.Time) *projTreeClock { return &projTreeClock{now: t} }

func (c *projTreeClock) Now() (time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now, nil
}

func (c *projTreeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type projTreeReader struct {
	mu     sync.Mutex
	frames map[derived.TreePageID][]byte
	calls  atomic.Int64
	err    error
}

func newProjTreeReader() *projTreeReader {
	emptyFrame, emptyID := derived.EmptyTreePageFrame()
	return &projTreeReader{
		frames: map[derived.TreePageID][]byte{
			emptyID: emptyFrame,
		},
	}
}

func (r *projTreeReader) addFrames(m map[derived.TreePageID][]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, frame := range m {
		r.frames[id] = bytes.Clone(frame)
	}
}

func (r *projTreeReader) GetCandidate(ctx context.Context, id derived.TreePageID) ([]byte, error) {
	r.calls.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	f, ok := r.frames[id]
	if !ok {
		return nil, derived.ErrTreePageMissing
	}
	return bytes.Clone(f), nil
}

type projTreeRootResolver struct {
	mu    sync.Mutex
	roots map[model.ChangesetID]derived.TreePageID
	calls atomic.Int64
	err   error
}

func newProjTreeRootResolver() *projTreeRootResolver {
	return &projTreeRootResolver{roots: make(map[model.ChangesetID]derived.TreePageID)}
}

func (r *projTreeRootResolver) set(rev model.ChangesetID, root derived.TreePageID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roots[rev] = root
}

func (r *projTreeRootResolver) ResolveTreeRoot(ctx context.Context, _ authz.RepositoryScope, rev model.ChangesetID) (derived.TreePageID, error) {
	r.calls.Add(1)
	if err := ctx.Err(); err != nil {
		return derived.TreePageID{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return derived.TreePageID{}, r.err
	}
	id, ok := r.roots[rev]
	if !ok {
		return derived.TreePageID{}, authz.ErrPathDenied
	}
	return id, nil
}

type projTreeActorKeys struct {
	principal authz.PrincipalID
	cred      *authz.IdentityCredential
	proof     *authz.SessionProof
	session   authz.VerifiedSession
}

type projTreeEnv struct {
	authority *authz.PolicyAuthority
	verifier  *authz.SessionVerifier
	clock     *projTreeClock
	scope     authz.RepositoryScope
	repoBytes [16]byte
	authPub   ed25519.PublicKey
	idPriv    ed25519.PrivateKey
	sessPriv  ed25519.PrivateKey
	reader    *projTreeReader
	roots     *projTreeRootResolver
	service   *authz.ProjectedManifestService
	guard     *authz.PolicyFreshnessGuard
}

func projSignIdentity(c authz.IdentityClaims) []byte {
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

func projSignSession(c authz.SessionClaims) []byte {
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

func newProjTreeEnv(t *testing.T) *projTreeEnv {
	t.Helper()
	now := time.Unix(1700000000, 0).UTC()
	clock := newProjTreeClock(now)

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

	repoBytes := [16]byte{0x10, 0x20, 0x30, 0x40}
	scope := authz.RepositoryScope{
		TenantID:     "tenant-a",
		RepositoryID: hex.EncodeToString(repoBytes[:]),
	}
	reader := newProjTreeReader()
	roots := newProjTreeRootResolver()
	svc, err := authz.NewProjectedManifestService(authority, reader, roots, authz.DefaultProjectedManifestOptions())
	if err != nil {
		t.Fatal(err)
	}
	guard, err := authz.NewPolicyFreshnessGuard(authz.PolicyFreshnessGuardConfig{
		Scope:          scope,
		Audience:       "query-service",
		Clock:          authz.PolicyClockConfig{Now: clock.Now, ClockError: 100 * time.Millisecond, ClockErrorKnown: true},
		FreshnessBound: 25 * time.Second,
		AuthorityKeys: map[string]map[string]ed25519.PublicKey{
			"https://auth.canopy.local": {"pol-k1": authPub},
		},
		Feed:     authority,
		AutoSync: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	return &projTreeEnv{
		authority: authority,
		verifier:  verifier,
		clock:     clock,
		scope:     scope,
		repoBytes: repoBytes,
		authPub:   authPub,
		idPriv:    idPriv,
		sessPriv:  sessPriv,
		reader:    reader,
		roots:     roots,
		service:   svc,
		guard:     guard,
	}
}

func (e *projTreeEnv) mintSession(t *testing.T, subject string, class authz.PrincipalClass, sessionTag byte) projTreeActorKeys {
	t.Helper()
	now, _ := e.clock.Now()
	nb := now.Add(-10 * time.Second).Unix()
	exp := now.Add(30 * time.Minute).Unix()
	ic := authz.IdentityClaims{
		Issuer:        "https://idp.canopy.local",
		KeyID:         "id-k1",
		Subject:       subject,
		Class:         class,
		Audience:      "https://auth.canopy.local",
		NotBeforeUnix: nb,
		ExpiresAtUnix: exp,
	}
	cred := &authz.IdentityCredential{
		Claims:    ic,
		Signature: ed25519.Sign(e.idPriv, projSignIdentity(ic)),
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
		Principal:       authz.PrincipalID{Issuer: "https://idp.canopy.local", Subject: subject, Class: class},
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
		Signature: ed25519.Sign(e.sessPriv, projSignSession(sc)),
	}
	vs, err := e.verifier.VerifySession(context.Background(), cred, proof)
	if err != nil {
		t.Fatal(err)
	}
	return projTreeActorKeys{
		principal: sc.Principal,
		cred:      cred,
		proof:     proof,
		session:   vs,
	}
}

func projBlobID(t *testing.T, tag string) model.BlobID {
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

func projChangesetID(t *testing.T, tag string) model.ChangesetID {
	t.Helper()
	sum := sha256.Sum256([]byte("changeset:" + tag))
	tid, err := model.NewTypedID(model.ChangesetKind, sum)
	if err != nil {
		t.Fatal(err)
	}
	id, err := model.NewChangesetID(tid)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

type projSpecOp struct {
	path string
	tag  model.OperationTag
	blob string
}

func (e *projTreeEnv) buildTree(t *testing.T, rev model.ChangesetID, spec []projSpecOp) derived.TreePageID {
	t.Helper()
	var ops []model.Operation
	for _, s := range spec {
		p, err := model.NewPath([]byte(s.path))
		if err != nil {
			t.Fatal(err)
		}
		b := projBlobID(t, s.blob)
		op, err := model.NewOperation(p, s.tag, &b)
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
		Message:    []byte("tree build"),
		Operations: ops,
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
	e.reader.addFrames(frames)
	e.roots.set(rev, root)
	return root
}

func projTarget32To35(id [32]byte) [35]byte {
	var out [35]byte
	copy(out[:32], id[:])
	return out
}

func TestProjectedManifestConstructorAndInputValidation(t *testing.T) {
	env := newProjTreeEnv(t)
	var typedNilReader *projTreeReader
	var typedNilRoots *projTreeRootResolver
	opts := authz.DefaultProjectedManifestOptions()

	if _, err := authz.NewProjectedManifestService(nil, env.reader, env.roots, opts); !errors.Is(err, authz.ErrProjectionInvalid) {
		t.Fatalf("nil authority got %v", err)
	}
	if _, err := authz.NewProjectedManifestService(env.authority, typedNilReader, env.roots, opts); !errors.Is(err, authz.ErrProjectionInvalid) {
		t.Fatalf("typed-nil reader got %v", err)
	}
	if _, err := authz.NewProjectedManifestService(env.authority, env.reader, typedNilRoots, opts); !errors.Is(err, authz.ErrProjectionInvalid) {
		t.Fatalf("typed-nil roots got %v", err)
	}
	badOpts := opts
	badOpts.MaxPages = 0
	if _, err := authz.NewProjectedManifestService(env.authority, env.reader, env.roots, badOpts); !errors.Is(err, authz.ErrProjectionInvalid) {
		t.Fatalf("zero MaxPages got %v", err)
	}
	badOpts = opts
	badOpts.MaxRetainedProjections = authz.MaxRetainedProjections + 1
	if _, err := authz.NewProjectedManifestService(env.authority, env.reader, env.roots, badOpts); !errors.Is(err, authz.ErrProjectionInvalid) {
		t.Fatalf("oversized MaxRetainedProjections got %v", err)
	}

	alice := env.mintSession(t, "alice", authz.Human, 1)
	rev := projChangesetID(t, "rev-1")
	var nilSvc *authz.ProjectedManifestService

	if _, err := nilSvc.ProjectDirectory(context.Background(), env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: 10,
	}); !errors.Is(err, authz.ErrProjectionInvalid) {
		t.Fatalf("nil receiver got %v", err)
	}
	for _, bad := range []authz.ProjectDirectoryRequest{
		{SourceRevision: model.ChangesetID{}, Selection: authz.PathSelector{Root: true}, PageSize: 10},
		{SourceRevision: rev, Selection: authz.PathSelector{}, PageSize: 10},
		{SourceRevision: rev, Selection: authz.PathSelector{Path: []byte("/bad")}, PageSize: 10},
		{SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: 0},
		{SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: authz.MaxProjectedPageSize + 1},
		{SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: 10, Cursor: string(make([]byte, authz.MaxProjectedCursorBytes+1))},
	} {
		if _, err := env.service.ProjectDirectory(context.Background(), env.scope, alice.session, bad); !errors.Is(err, authz.ErrProjectionInvalid) {
			t.Fatalf("bad request %+v got %v, want ErrProjectionInvalid", bad, err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := env.service.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: 10,
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx got %v, want context.Canceled", err)
	}

	if _, err := env.service.ResolveProjectionRead(context.Background(), env.scope, alice.session, env.guard, authz.IssuedGrant{}, &commonv1.ProjectionReadInput{
		ProjectionId: make([]byte, 32),
	}, 10, ""); !errors.Is(err, authz.ErrProjectionInvalid) {
		t.Fatalf("zero ProjectionId got %v, want ErrProjectionInvalid", err)
	}
}

func TestProjectedManifestTraversalViewIdentityAndPagination(t *testing.T) {
	env := newProjTreeEnv(t)
	ctx := context.Background()
	admin := env.mintSession(t, "admin", authz.Human, 1)
	alice := env.mintSession(t, "alice", authz.Human, 2)

	snap := authz.PolicySnapshot{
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
			},
		},
		Paths: authz.PathPolicy{
			Scope:   env.scope,
			Version: 0,
			Rules: []authz.PathRule{
				{
					Principal: alice.principal,
					Selector:  authz.PathSelector{Root: true},
					Allow:     []authz.PathAction{authz.PathTraverse, authz.PathList},
				},
				{
					Principal: alice.principal,
					Selector:  authz.PathSelector{Path: []byte("a")},
					Allow:     []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead},
				},
				{
					Principal: alice.principal,
					Selector:  authz.PathSelector{Path: []byte("a/hidden")},
					Deny:      []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead},
				},
				{
					Principal: alice.principal,
					Selector:  authz.PathSelector{Path: []byte("a/public/no_read.txt")},
					Deny:      []authz.PathAction{authz.PathRead},
				},
				{
					Principal: alice.principal,
					Selector:  authz.PathSelector{Path: []byte("secret_root")},
					Deny:      []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead},
				},
			},
		},
	}
	if _, _, err := env.authority.BootstrapPolicy(ctx, env.scope, admin.session, snap); err != nil {
		t.Fatal(err)
	}

	rev := projChangesetID(t, "tree-v1")
	env.buildTree(t, rev, []projSpecOp{
		{path: "a/public/readme.txt", tag: model.SetRegular, blob: "readme"},
		{path: "a/public/run.sh", tag: model.SetExecutable, blob: "run"},
		{path: "a/public/link", tag: model.SetSymlink, blob: "sym"},
		{path: "a/public/no_read.txt", tag: model.SetRegular, blob: "secret-blob"},
		{path: "a/public/sub/ok.txt", tag: model.SetRegular, blob: "subok"},
		{path: "a/hidden/secret.txt", tag: model.SetRegular, blob: "hidden-blob"},
		{path: "secret_root/top.txt", tag: model.SetRegular, blob: "top-secret"},
		// Raw byte distinctions: NFC vs NFD and backslash preserved without normalization.
		{path: "raw_\xc3\xa9/nfc.txt", tag: model.SetRegular, blob: "nfc"},
		{path: "raw_e\xcc\x81/nfd.txt", tag: model.SetRegular, blob: "nfd"},
		{path: "raw_a\\b/win.txt", tag: model.SetRegular, blob: "bslash"},
	})

	// 1. Project ROOT for Alice: secret_root must be completely omitted; raw byte names preserved.
	rootPage, err := env.service.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev,
		Selection:      authz.PathSelector{Root: true},
		PageSize:       10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rootPage.Reference == nil || rootPage.Reference.FormatVersion != 1 || len(rootPage.Reference.ProjectionId.GetValue()) != 32 {
		t.Fatalf("unexpected manifest reference: %+v", rootPage.Reference)
	}
	if rootPage.ViewIdentity.PolicyVersion != 0 || rootPage.ViewIdentity.EffectiveViewID == ([32]byte{}) || rootPage.ViewIdentity.AlgorithmVersion != 1 {
		t.Fatalf("unexpected view identity: %+v", rootPage.ViewIdentity)
	}
	wantRootNames := []string{"a", "raw_a\\b", "raw_e\xcc\x81", "raw_\xc3\xa9"}
	if len(rootPage.Entries) != len(wantRootNames) {
		t.Fatalf("got %d root entries, want %d (%+v)", len(rootPage.Entries), len(wantRootNames), rootPage.Entries)
	}
	var childProjA [32]byte
	for i, want := range wantRootNames {
		if string(rootPage.Entries[i].Name) != want || rootPage.Entries[i].Kind != authz.ProjectedEntryDirectory {
			t.Fatalf("root entry %d got %q (%v), want %q (dir)", i, rootPage.Entries[i].Name, rootPage.Entries[i].Kind, want)
		}
		if rootPage.Entries[i].ChildProjectionID == ([32]byte{}) {
			t.Fatalf("root entry %d missing ChildProjectionID", i)
		}
		if want == "a" {
			childProjA = rootPage.Entries[i].ChildProjectionID
		}
	}

	// 2. Traverse ROOT -> "a" using ChildProjectionID + IssueGrant(GrantTargetProjection) + ResolveProjectionRead.
	grantA, _, err := env.authority.IssueGrant(ctx, env.scope, alice.session, authz.GrantRequest{
		Purpose:    authz.GrantPurposeRead,
		TargetKind: authz.GrantTargetProjection,
		TargetID:   projTarget32To35(childProjA),
		Audience:   "query-service",
		Selection:  authz.PathSelector{Path: []byte("a")},
	})
	if err != nil {
		t.Fatal(err)
	}
	pageA, err := env.service.ResolveProjectionRead(ctx, env.scope, alice.session, env.guard, grantA, &commonv1.ProjectionReadInput{
		ProjectionId: childProjA[:],
	}, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	// Only "public" is visible inside "a"; "a/hidden" must be completely omitted.
	if len(pageA.Entries) != 1 || string(pageA.Entries[0].Name) != "public" || pageA.Entries[0].Kind != authz.ProjectedEntryDirectory {
		t.Fatalf("directory 'a' expected only [public], got %+v", pageA.Entries)
	}

	// 3. Traverse "a" -> "a/public" across paginated PageSize=2 pages, verifying unsigned byte order,
	//    unreadable no_read.txt omitting BlobID, and signed DescendantBlobProofs on readable entries.
	childProjPub := pageA.Entries[0].ChildProjectionID
	grantPub, _, err := env.authority.IssueGrant(ctx, env.scope, alice.session, authz.GrantRequest{
		Purpose:    authz.GrantPurposeRead,
		TargetKind: authz.GrantTargetProjection,
		TargetID:   projTarget32To35(childProjPub),
		Audience:   "query-service",
		Selection:  authz.PathSelector{Path: []byte("a/public")},
	})
	if err != nil {
		t.Fatal(err)
	}
	var collected []authz.ProjectedManifestEntry
	cursor := ""
	for {
		p, err := env.service.ResolveProjectionRead(ctx, env.scope, alice.session, env.guard, grantPub, &commonv1.ProjectionReadInput{
			ProjectionId: childProjPub[:],
		}, 2, cursor)
		if err != nil {
			t.Fatal(err)
		}
		collected = append(collected, p.Entries...)
		if p.NextCursor == "" {
			break
		}
		// Tampered PageSize or wrong cursor must fail closed.
		if _, err := env.service.ResolveProjectionRead(ctx, env.scope, alice.session, env.guard, grantPub, &commonv1.ProjectionReadInput{
			ProjectionId: childProjPub[:],
		}, 3, p.NextCursor); !errors.Is(err, authz.ErrProjectionInvalid) {
			t.Fatalf("cursor replay with mismatched PageSize got %v, want ErrProjectionInvalid", err)
		}
		cursor = p.NextCursor
	}
	wantPub := []struct {
		name     string
		kind     authz.ProjectedEntryKind
		readable bool
		blobTag  string
	}{
		{"link", authz.ProjectedEntrySymlink, true, "sym"},
		{"no_read.txt", authz.ProjectedEntryRegular, false, ""},
		{"readme.txt", authz.ProjectedEntryRegular, true, "readme"},
		{"run.sh", authz.ProjectedEntryExecutable, true, "run"},
		{"sub", authz.ProjectedEntryDirectory, false, ""},
	}
	if len(collected) != len(wantPub) {
		t.Fatalf("got %d entries in a/public, want %d", len(collected), len(wantPub))
	}
	authKeys := map[string]map[string]ed25519.PublicKey{"https://auth.canopy.local": {"pol-k1": env.authPub}}
	for i, w := range wantPub {
		e := collected[i]
		if string(e.Name) != w.name || e.Kind != w.kind || e.Readable != w.readable {
			t.Fatalf("entry %d got name=%q kind=%v readable=%v, want %+v", i, e.Name, e.Kind, e.Readable, w)
		}
		if w.kind == authz.ProjectedEntryDirectory {
			if e.Blob != (model.BlobID{}) || e.BlobProof != nil || e.ChildProjectionID == ([32]byte{}) {
				t.Fatalf("directory entry %d invalid fields: %+v", i, e)
			}
		} else if w.readable {
			wantBlob := projBlobID(t, w.blobTag)
			if e.Blob != wantBlob || e.BlobProof == nil {
				t.Fatalf("readable entry %s missing blob/proof", w.name)
			}
			if err := authz.VerifyDescendantBlobProof(ctx, authKeys, env.scope, alice.session, rev, e.Path, e.Blob, 0, pageA.ViewIdentity.PolicyDigest, e.BlobProof); err != nil {
				t.Fatalf("VerifyDescendantBlobProof(%s): %v", w.name, err)
			}
		} else {
			// Unreadable file must omit BlobID and DescendantBlobProof completely.
			if e.Blob != (model.BlobID{}) || e.BlobProof != nil {
				t.Fatalf("unreadable file %s leaked blob or proof: %+v", w.name, e)
			}
		}
	}
}

func TestProjectedManifestNonDisclosureAndNoHiddenCountsOrProbes(t *testing.T) {
	env := newProjTreeEnv(t)
	ctx := context.Background()
	admin := env.mintSession(t, "admin", authz.Human, 1)
	alice := env.mintSession(t, "alice", authz.Human, 2)
	eve := env.mintSession(t, "eve", authz.Human, 3)

	snap := authz.PolicySnapshot{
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
				// Eve is an active member WITHOUT RepositoryRead.
				{Principal: eve.principal, Active: true, Roles: nil},
			},
		},
		Paths: authz.PathPolicy{
			Scope:   env.scope,
			Version: 0,
			Rules: []authz.PathRule{
				{Principal: admin.principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
				{Principal: alice.principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList}},
				{Principal: alice.principal, Selector: authz.PathSelector{Path: []byte("dir/vis1.txt")}, Allow: []authz.PathAction{authz.PathRead}},
				{Principal: alice.principal, Selector: authz.PathSelector{Path: []byte("dir/vis2.txt")}, Allow: []authz.PathAction{authz.PathRead}},
				{Principal: alice.principal, Selector: authz.PathSelector{Path: []byte("dir/hidden")}, Deny: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
				{Principal: alice.principal, Selector: authz.PathSelector{Path: []byte("secret")}, Deny: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
			},
		},
	}
	if _, _, err := env.authority.BootstrapPolicy(ctx, env.scope, admin.session, snap); err != nil {
		t.Fatal(err)
	}

	rev := projChangesetID(t, "tree-hide")
	ops := []projSpecOp{
		{path: "dir/vis1.txt", tag: model.SetRegular, blob: "v1"},
		{path: "dir/vis2.txt", tag: model.SetRegular, blob: "v2"},
		{path: "secret/only_admin.txt", tag: model.SetRegular, blob: "s1"},
	}
	for i := 0; i < 40; i++ {
		ops = append(ops, projSpecOp{
			path: fmt.Sprintf("dir/hidden/file_%02d.txt", i),
			tag:  model.SetRegular,
			blob: fmt.Sprintf("hid-%d", i),
		})
	}
	rootID := env.buildTree(t, rev, ops)

	// 1. Denied caller (eve) and denied paths for alice must NOT probe TreeRootResolver or TreeCandidateReader.
	env.roots.calls.Store(0)
	env.reader.calls.Store(0)

	_, deniedRepoErr := env.service.ProjectDirectory(ctx, env.scope, eve.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: 10,
	})
	_, deniedSecretErr := env.service.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Path: []byte("secret")}, PageSize: 10,
	})
	_, deniedNestedErr := env.service.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Path: []byte("dir/hidden")}, PageSize: 10,
	})
	if env.roots.calls.Load() != 0 || env.reader.calls.Load() != 0 {
		t.Fatalf("denied projections probed tree storage: rootCalls=%d readerCalls=%d", env.roots.calls.Load(), env.reader.calls.Load())
	}

	// 2. Non-existent path and file-used-as-directory return exact same ErrProjectionDenied error.
	_, missingErr := env.service.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Path: []byte("does_not_exist")}, PageSize: 10,
	})
	_, fileAsDirErr := env.service.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Path: []byte("dir/vis1.txt")}, PageSize: 10,
	})
	for _, err := range []error{deniedRepoErr, deniedSecretErr, deniedNestedErr, missingErr, fileAsDirErr} {
		if !errors.Is(err, authz.ErrProjectionDenied) || err.Error() != authz.ErrProjectionDenied.Error() {
			t.Fatalf("non-uniform error %v (want %v)", err, authz.ErrProjectionDenied)
		}
	}

	// 3. Restricted manifest for "dir" contains ONLY vis1.txt and vis2.txt, never raw TreePageID or hidden entries.
	dirPage, err := env.service.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Path: []byte("dir")}, PageSize: 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(dirPage.Entries) != 2 || string(dirPage.Entries[0].Name) != "vis1.txt" || string(dirPage.Entries[1].Name) != "vis2.txt" {
		t.Fatalf("unexpected visible entries in dir: %+v", dirPage.Entries)
	}
	// Verify raw TreePageID digest never matches ProjectionId or ChildProjectionID.
	rawRootBin, err := rootID.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(dirPage.Reference.ProjectionId.GetValue(), rawRootBin[7:39]) {
		t.Fatal("ProjectionId leaked raw root TreePageID digest")
	}
	rootAlice, err := env.service.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range rootAlice.Entries {
		if bytes.Equal(e.ChildProjectionID[:], rawRootBin[7:39]) {
			t.Fatal("ChildProjectionID leaked raw TreePageID digest")
		}
	}

	// 4. Empty tree at ROOT returns empty manifest with valid ProjectionID; corrupt frame fails closed.
	emptyRev := projChangesetID(t, "empty-tree")
	env.roots.set(emptyRev, derived.EmptyTreePageID())
	emptyPage, err := env.service.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: emptyRev, Selection: authz.PathSelector{Root: true}, PageSize: 10,
	})
	if err != nil || len(emptyPage.Entries) != 0 || len(emptyPage.Reference.ProjectionId.GetValue()) != 32 {
		t.Fatalf("empty tree projection failed: %+v (%v)", emptyPage, err)
	}

	env.reader.mu.Lock()
	env.reader.frames[rootID] = []byte("corrupt-tree-frame")
	env.reader.mu.Unlock()
	if _, err := env.service.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: 10,
	}); !errors.Is(err, authz.ErrProjectionCorrupt) {
		t.Fatalf("corrupt frame got %v, want ErrProjectionCorrupt", err)
	}
}

func TestProjectedManifestViewIsolationPolicyUpdateAndGrantReplay(t *testing.T) {
	env := newProjTreeEnv(t)
	ctx := context.Background()
	admin := env.mintSession(t, "admin", authz.Human, 1)
	aliceS1 := env.mintSession(t, "alice", authz.Human, 2)
	aliceS2 := env.mintSession(t, "alice", authz.Human, 3)
	bobS1 := env.mintSession(t, "bob", authz.Human, 4)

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
				{Principal: aliceS1.principal, Active: true, Roles: []string{"reader"}},
				{Principal: bobS1.principal, Active: true, Roles: []string{"reader"}},
			},
		},
		Paths: authz.PathPolicy{
			Scope:   env.scope,
			Version: 0,
			Rules: []authz.PathRule{
				{Principal: aliceS1.principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
				{Principal: bobS1.principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
			},
		},
	}
	rec0, _, err := env.authority.BootstrapPolicy(ctx, env.scope, admin.session, snap0)
	if err != nil {
		t.Fatal(err)
	}

	rev := projChangesetID(t, "view-isolation")
	env.buildTree(t, rev, []projSpecOp{
		{path: "readme.txt", tag: model.SetRegular, blob: "readme"},
	})

	pAlice1, err := env.service.ProjectDirectory(ctx, env.scope, aliceS1.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	pAlice2, err := env.service.ProjectDirectory(ctx, env.scope, aliceS2.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	pBob1, err := env.service.ProjectDirectory(ctx, env.scope, bobS1.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: 10,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Same visible bytes across distinct sessions/principals must emit distinct EffectiveViewIDs & ProjectionIDs.
	if pAlice1.ViewIdentity.EffectiveViewID == pAlice2.ViewIdentity.EffectiveViewID ||
		pAlice1.ViewIdentity.EffectiveViewID == pBob1.ViewIdentity.EffectiveViewID ||
		bytes.Equal(pAlice1.Reference.ProjectionId.GetValue(), pAlice2.Reference.ProjectionId.GetValue()) ||
		bytes.Equal(pAlice1.Reference.ProjectionId.GetValue(), pBob1.Reference.ProjectionId.GetValue()) {
		t.Fatal("distinct sessions/principals shared EffectiveViewID or ProjectionId")
	}

	// Issue a valid v0 projection grant for Alice session 1.
	var idAlice1 [32]byte
	copy(idAlice1[:], pAlice1.Reference.ProjectionId.GetValue())
	grantV0, _, err := env.authority.IssueGrant(ctx, env.scope, aliceS1.session, authz.GrantRequest{
		Purpose:    authz.GrantPurposeRead,
		TargetKind: authz.GrantTargetProjection,
		TargetID:   projTarget32To35(idAlice1),
		Audience:   "query-service",
		Selection:  authz.PathSelector{Root: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.service.ResolveProjectionRead(ctx, env.scope, aliceS1.session, env.guard, grantV0, &commonv1.ProjectionReadInput{
		ProjectionId: idAlice1[:],
	}, 10, ""); err != nil {
		t.Fatalf("v0 ResolveProjectionRead failed: %v", err)
	}

	// Cross-principal and cross-session replay of Alice's ProjectionID + grant must fail with ErrProjectionDenied.
	if _, err := env.service.ResolveProjectionRead(ctx, env.scope, bobS1.session, env.guard, grantV0, &commonv1.ProjectionReadInput{
		ProjectionId: idAlice1[:],
	}, 10, ""); !errors.Is(err, authz.ErrProjectionDenied) {
		t.Fatalf("cross-principal replay got %v, want ErrProjectionDenied", err)
	}
	if _, err := env.service.ResolveProjectionRead(ctx, env.scope, aliceS2.session, env.guard, grantV0, &commonv1.ProjectionReadInput{
		ProjectionId: idAlice1[:],
	}, 10, ""); !errors.Is(err, authz.ErrProjectionDenied) {
		t.Fatalf("cross-session replay got %v, want ErrProjectionDenied", err)
	}

	// Descendant proof from Alice s1 must fail for Alice s2, Bob, wrong path, or wrong policy version.
	authKeys := map[string]map[string]ed25519.PublicKey{"https://auth.canopy.local": {"pol-k1": env.authPub}}
	proofAlice := pAlice1.Entries[0].BlobProof
	if err := authz.VerifyDescendantBlobProof(ctx, authKeys, env.scope, aliceS2.session, rev, []byte("readme.txt"), projBlobID(t, "readme"), 0, rec0.Digest, proofAlice); !errors.Is(err, authz.ErrProjectionDenied) {
		t.Fatalf("cross-session blob proof verify got %v", err)
	}
	if err := authz.VerifyDescendantBlobProof(ctx, authKeys, env.scope, bobS1.session, rev, []byte("readme.txt"), projBlobID(t, "readme"), 0, rec0.Digest, proofAlice); !errors.Is(err, authz.ErrProjectionDenied) {
		t.Fatalf("cross-principal blob proof verify got %v", err)
	}

	// Advance policy v0 -> v1 even with identical visible rights for Alice.
	snap1 := snap0
	snap1.Repository.Version = 1
	snap1.Paths.Version = 1
	rec1, _, err := env.authority.UpdatePolicy(ctx, env.scope, admin.session, 0, rec0.Digest, snap1)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.guard.SyncFeed(ctx); err != nil {
		t.Fatal(err)
	}

	// Old v0 ProjectionID + grant must fail stale after policy update!
	if _, err := env.service.ResolveProjectionRead(ctx, env.scope, aliceS1.session, env.guard, grantV0, &commonv1.ProjectionReadInput{
		ProjectionId: idAlice1[:],
	}, 10, ""); !errors.Is(err, authz.ErrProjectionStale) {
		t.Fatalf("stale v0 projection read after v1 update got %v, want ErrProjectionStale", err)
	}

	// ExpectedPolicyVersion=0 on ProjectDirectory also rejects stale.
	v0 := uint64(0)
	if _, err := env.service.ProjectDirectory(ctx, env.scope, aliceS1.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Root: true}, ExpectedPolicyVersion: &v0, PageSize: 10,
	}); !errors.Is(err, authz.ErrProjectionStale) {
		t.Fatalf("ExpectedPolicyVersion=0 on v1 got %v, want ErrProjectionStale", err)
	}

	// New v1 manifest must have a distinct ProjectionID and EffectiveViewID despite identical visible entries.
	pAlice1V1, err := env.service.ProjectDirectory(ctx, env.scope, aliceS1.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if pAlice1V1.ViewIdentity.PolicyVersion != 1 || pAlice1V1.ViewIdentity.PolicyDigest != rec1.Digest ||
		pAlice1V1.ViewIdentity.EffectiveViewID == pAlice1.ViewIdentity.EffectiveViewID ||
		bytes.Equal(pAlice1V1.Reference.ProjectionId.GetValue(), pAlice1.Reference.ProjectionId.GetValue()) {
		t.Fatal("v1 update did not rotate EffectiveViewID and ProjectionId")
	}

	// Revoking v1 policy invalidates projections immediately.
	if _, err := env.authority.RevokePolicyVersion(ctx, env.scope, admin.session, 1, "emergency_revoke"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.service.ProjectDirectory(ctx, env.scope, aliceS1.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: 10,
	}); !errors.Is(err, authz.ErrProjectionStale) {
		t.Fatalf("revoked policy version got %v, want ErrProjectionStale", err)
	}
}

func TestProjectedManifestBoundsAndConcurrencyRace(t *testing.T) {
	env := newProjTreeEnv(t)
	ctx := context.Background()
	admin := env.mintSession(t, "admin", authz.Human, 1)
	alice := env.mintSession(t, "alice", authz.Human, 2)

	snap := authz.PolicySnapshot{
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
			},
		},
		Paths: authz.PathPolicy{
			Scope:   env.scope,
			Version: 0,
			Rules: []authz.PathRule{
				{Principal: alice.principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
			},
		},
	}
	if _, _, err := env.authority.BootstrapPolicy(ctx, env.scope, admin.session, snap); err != nil {
		t.Fatal(err)
	}

	rev := projChangesetID(t, "bounds-rev")
	var ops []projSpecOp
	for i := 0; i < 12; i++ {
		ops = append(ops, projSpecOp{
			path: fmt.Sprintf("f_%02d.txt", i),
			tag:  model.SetRegular,
			blob: fmt.Sprintf("b_%02d", i),
		})
	}
	env.buildTree(t, rev, ops)

	// Tight MaxEntries bound fails closed with ErrProjectionLimit.
	tightOpts := authz.DefaultProjectedManifestOptions()
	tightOpts.MaxEntries = 5
	tightSvc, err := authz.NewProjectedManifestService(env.authority, env.reader, env.roots, tightOpts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tightSvc.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: 10,
	}); !errors.Is(err, authz.ErrProjectionLimit) {
		t.Fatalf("exceeded MaxEntries got %v, want ErrProjectionLimit", err)
	}

	// Concurrent ProjectDirectory + ResolveProjectionRead across 8 workers under -race.
	seedPage, err := env.service.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
		SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	var seedID [32]byte
	copy(seedID[:], seedPage.Reference.ProjectionId.GetValue())
	seedGrant, _, err := env.authority.IssueGrant(ctx, env.scope, alice.session, authz.GrantRequest{
		Purpose:    authz.GrantPurposeRead,
		TargetKind: authz.GrantTargetProjection,
		TargetID:   projTarget32To35(seedID),
		Audience:   "query-service",
		Selection:  authz.PathSelector{Root: true},
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var errCnt atomic.Int64
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				if p, err := env.service.ProjectDirectory(ctx, env.scope, alice.session, authz.ProjectDirectoryRequest{
					SourceRevision: rev, Selection: authz.PathSelector{Root: true}, PageSize: 6,
				}); err != nil || len(p.Entries) != 6 || p.NextCursor == "" {
					errCnt.Add(1)
				}
				if p, err := env.service.ResolveProjectionRead(ctx, env.scope, alice.session, env.guard, seedGrant, &commonv1.ProjectionReadInput{
					ProjectionId: seedID[:],
				}, 6, ""); err != nil || len(p.Entries) != 6 {
					errCnt.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if errCnt.Load() != 0 {
		t.Fatalf("concurrent projections failed: %d errors", errCnt.Load())
	}
}
