package query

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	controlv1 "canopy.local/canopy/api/gen/control/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

type copiesTestMetadata struct {
	mu       sync.Mutex
	pubs     map[model.ChangesetID]metadata.Publication
	derived  map[metadata.DerivedIdentity]metadata.DerivedResult
	getCalls atomic.Int64
}

func newCopiesTestMetadata() *copiesTestMetadata {
	return &copiesTestMetadata{
		pubs:    make(map[model.ChangesetID]metadata.Publication),
		derived: make(map[metadata.DerivedIdentity]metadata.DerivedResult),
	}
}

func (m *copiesTestMetadata) Publish(context.Context, metadata.Scope, metadata.PublishRequest) (metadata.Publication, error) {
	return metadata.Publication{}, metadata.ErrUnavailable
}
func (m *copiesTestMetadata) GetPublication(_ context.Context, _ metadata.Scope, cs model.ChangesetID) (metadata.Publication, error) {
	m.getCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pubs[cs]
	if !ok {
		return metadata.Publication{}, metadata.ErrNotFound
	}
	return p, nil
}
func (m *copiesTestMetadata) GetPublicationStatus(context.Context, metadata.Scope, string) (metadata.PublicationStatus, error) {
	return metadata.PublicationStatus{}, metadata.ErrNotFound
}
func (m *copiesTestMetadata) CASRef(context.Context, metadata.Scope, metadata.RefCAS) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrUnavailable
}
func (m *copiesTestMetadata) GetRef(context.Context, metadata.Scope, string) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrNotFound
}
func (m *copiesTestMetadata) ListOutbox(context.Context, metadata.Scope, metadata.OutboxQuery) (metadata.OutboxPage, error) {
	return metadata.OutboxPage{}, metadata.ErrUnavailable
}
func (m *copiesTestMetadata) AckOutbox(context.Context, metadata.Scope, metadata.EventID) error {
	return metadata.ErrUnavailable
}
func (m *copiesTestMetadata) GetDerived(_ context.Context, _ metadata.Scope, id metadata.DerivedIdentity) (metadata.DerivedResult, error) {
	m.getCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.derived[id]
	if !ok {
		return metadata.DerivedResult{}, metadata.ErrNotFound
	}
	return r, nil
}
func (m *copiesTestMetadata) PutDerived(_ context.Context, _ metadata.Scope, w metadata.DerivedWrite) (metadata.DerivedResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.derived[w.Result.Identity] = w.Result
	return w.Result, nil
}

type copiesTestTreeStore struct {
	mu    sync.Mutex
	pages map[derived.TreePageID][]byte
	reads atomic.Int64
}

func newCopiesTestTreeStore() *copiesTestTreeStore {
	return &copiesTestTreeStore{pages: make(map[derived.TreePageID][]byte)}
}

func (s *copiesTestTreeStore) GetCandidate(_ context.Context, id derived.TreePageID) ([]byte, error) {
	s.reads.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.pages[id]
	if !ok {
		return nil, derived.ErrTreePageMissing
	}
	return append([]byte(nil), b...), nil
}

func (s *copiesTestTreeStore) PutCandidate(_ context.Context, id derived.TreePageID, frame []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pages[id] = append([]byte(nil), frame...)
	return nil
}

type copiesTestBlobStore struct {
	mu    sync.Mutex
	blobs map[model.BlobID][]byte
}

func newCopiesTestBlobStore() *copiesTestBlobStore {
	return &copiesTestBlobStore{blobs: make(map[model.BlobID][]byte)}
}

func (s *copiesTestBlobStore) add(t *testing.T, data []byte) model.BlobID {
	t.Helper()
	id, err := model.HashBlob(context.Background(), uint64(len(data)), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.blobs[id] = append([]byte(nil), data...)
	s.mu.Unlock()
	return id
}

func (s *copiesTestBlobStore) ReadBlob(_ context.Context, id model.BlobID) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.blobs[id]
	if !ok {
		return nil, metadata.ErrNotFound
	}
	return append([]byte(nil), b...), nil
}

func copiesTestPath(t *testing.T, s string) model.Path {
	t.Helper()
	p, err := model.NewPath([]byte(s))
	if err != nil {
		t.Fatalf("NewPath(%q): %v", s, err)
	}
	return p
}

func copiesTestCommitTree(
	t *testing.T,
	repo [16]byte,
	meta *copiesTestMetadata,
	trees *copiesTestTreeStore,
	tag string,
	files map[string]model.BlobID,
) model.ChangesetID {
	t.Helper()
	ctx := context.Background()
	emptyFrame, root := derived.EmptyTreePageFrame()
	if err := trees.PutCandidate(ctx, root, emptyFrame); err != nil {
		t.Fatal(err)
	}
	for p, bid := range files {
		path := copiesTestPath(t, p)
		snap := make(map[derived.TreePageID][]byte)
		trees.mu.Lock()
		for k, v := range trees.pages {
			snap[k] = append([]byte(nil), v...)
		}
		trees.mu.Unlock()
		next, added, err := derived.SetTreeLeaf(ctx, root, snap, path, byte(model.SetRegular), bid, derived.TreeRewriteBudget{Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes, WriteBytes: 4096 * derived.MaxTreePageBytes})
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range added {
			if err := trees.PutCandidate(ctx, k, v); err != nil {
				t.Fatal(err)
			}
		}
		root = next
	}
	cs, err := model.NewChangeset(model.ChangesetInput{RepoID: repo, Message: []byte(tag)})
	if err != nil {
		t.Fatal(err)
	}
	csID, err := model.HashChangeset(ctx, cs)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := root.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	val, err := metadata.NewDerivedValueID(raw)
	if err != nil {
		t.Fatal(err)
	}
	ident := metadata.DerivedIdentity{Repository: repo, Changeset: csID, Kind: "TREE", Version: 1}
	meta.mu.Lock()
	meta.pubs[csID] = metadata.Publication{
		Repository: repo,
		Changeset:  csID,
		ID:         metadata.PublicationID("pub-" + tag),
		Event:      metadata.EventID("evt-" + tag),
	}
	meta.derived[ident] = metadata.DerivedResult{Identity: ident, Value: val}
	meta.mu.Unlock()
	return csID
}

type copiesTestAuthorizer struct {
	mu           sync.Mutex
	repoErr      error
	deniedCS     map[model.ChangesetID]error
	deniedPrefix []string
}

func newCopiesTestAuthorizer() *copiesTestAuthorizer {
	return &copiesTestAuthorizer{
		deniedCS: make(map[model.ChangesetID]error),
	}
}

func (a *copiesTestAuthorizer) AuthorizeRepoRead(context.Context, metadata.Scope) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.repoErr
}

func (a *copiesTestAuthorizer) AuthorizeChangesetRead(_ context.Context, _ metadata.Scope, cs model.ChangesetID) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err, ok := a.deniedCS[cs]; ok {
		return err
	}
	return nil
}

func (a *copiesTestAuthorizer) AuthorizePath(_ context.Context, _ metadata.Scope, p model.Path) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := string(p.Bytes())
	for _, pref := range a.deniedPrefix {
		if strings.HasPrefix(s, pref) {
			return false, nil
		}
	}
	return true, nil
}

func copiesTestConfig() CopyQueryConfig {
	return CopyQueryConfig{
		TreeEntriesBudget: derived.TreeEntriesBudget{
			Graph:     derived.TreeGraphBudget{Visits: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, ContextBytes: 64 << 20},
			Entries:   4096,
			PathBytes: 64 << 20,
		},
		CopyIndexBudget: derived.CopyCandidateBudget{
			Entries:         4096,
			PathBytes:       64 << 20,
			Blobs:           4096,
			BlobBytes:       16 << 20,
			MaxBlobSize:     1 << 20,
			ShinglesPerBlob: 64,
			MaxBucketFanout: 64,
		},
		DiffCompareBudget: FileDiffBudget{Entries: 4096, PathBytes: 64 << 20, Changes: 4096},
		MaxCandidates:     64,
		MaxFanout:         64,
		MaxWorkUnits:      10000,
		MaxResponseBytes:  1 << 20,
	}
}

func TestDiffWithCopiesModesAndDeterministicCandidates(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x91}
	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "s1", PolicyVersion: 3}

	meta := newCopiesTestMetadata()
	trees := newCopiesTestTreeStore()
	blobs := newCopiesTestBlobStore()
	auth := newCopiesTestAuthorizer()

	bMov := blobs.add(t, []byte("package app\nfunc MoveTarget(v int) int {\n\treturn v*7 + 13\n}\n"))
	bMovNear := blobs.add(t, []byte("package app\nfunc MoveTarget(v int) int {\n\treturn v*7 + 19\n}\n"))
	bLive := blobs.add(t, []byte("package lib\nfunc LiveHelper(s string) string {\n\treturn s + \"_ok\"\n}\n"))
	bOther := blobs.add(t, []byte("unrelated payload aaaabbbbccccdddd"))

	oldCS := copiesTestCommitTree(t, repo, meta, trees, "old", map[string]model.BlobID{
		"pkg/old/moved.go":  bMov,
		"pkg/live/utils.go": bLive,
		"pkg/keep.go":       bOther,
	})
	newCS := copiesTestCommitTree(t, repo, meta, trees, "new", map[string]model.BlobID{
		"pkg/new/moved.go":  bMovNear, // similar to deleted pkg/old/moved.go
		"pkg/copy/utils.go": bLive,    // exact copy of non-deleted pkg/live/utils.go
		"pkg/live/utils.go": bLive,
		"pkg/keep.go":       bOther,
	})

	svc, err := NewCopyQueryService(copiesTestConfig(), CopyQueryPorts{
		Metadata: meta, Trees: trees, Blobs: blobs, Authorizer: auth,
	})
	if err != nil {
		t.Fatalf("NewCopyQueryService: %v", err)
	}

	// 1. CopyDetectNone attaches zero copy/rename candidates.
	noneRes, err := svc.DiffWithCopies(ctx, scope, DiffWithCopiesRequest{
		OldChangeset: oldCS,
		NewChangeset: newCS,
		Options: DiffCopyOptions{
			Mode:                  CopyDetectNone,
			ExpectedPolicyVersion: 3,
		},
	})
	if err != nil {
		t.Fatalf("CopyDetectNone: %v", err)
	}
	for _, d := range noneRes.Deltas {
		if len(d.Candidates) != 0 || d.OldPath != (model.Path{}) {
			t.Fatalf("CopyDetectNone attached unexpected candidate: %+v", d)
		}
	}

	// 2. CopyDetectRenames attaches candidates ONLY from deleted paths (pkg/old/moved.go -> pkg/new/moved.go),
	// NOT from non-deleted pkg/live/utils.go -> pkg/copy/utils.go.
	renameRes, err := svc.DiffWithCopies(ctx, scope, DiffWithCopiesRequest{
		OldChangeset: oldCS,
		NewChangeset: newCS,
		Options: DiffCopyOptions{
			Mode:                  CopyDetectRenames,
			IncludeSimilar:        true,
			MinScore:              5000,
			MaxCandidatesPerDelta: 4,
			MaxTotalCandidates:    16,
			MaxFanoutPerDelta:     16,
			ExpectedPolicyVersion: 3,
		},
	})
	if err != nil {
		t.Fatalf("CopyDetectRenames: %v", err)
	}
	var gotMoved, gotCopy *AnnotatedFileDelta
	for i := range renameRes.Deltas {
		switch string(renameRes.Deltas[i].Delta.Path.Bytes()) {
		case "pkg/new/moved.go":
			gotMoved = &renameRes.Deltas[i]
		case "pkg/copy/utils.go":
			gotCopy = &renameRes.Deltas[i]
		}
	}
	if gotMoved == nil || string(gotMoved.OldPath.Bytes()) != "pkg/old/moved.go" || len(gotMoved.Candidates) != 1 {
		t.Fatalf("rename candidate for pkg/new/moved.go = %+v", gotMoved)
	}
	if gotCopy == nil || len(gotCopy.Candidates) != 0 {
		t.Fatalf("CopyDetectRenames unexpectedly matched live non-deleted file: %+v", gotCopy)
	}

	// 3. CopyDetectCopies finds BOTH renamed deleted origin AND exact copy of still-live pkg/live/utils.go.
	copyRes, err := svc.DiffWithCopies(ctx, scope, DiffWithCopiesRequest{
		OldChangeset: oldCS,
		NewChangeset: newCS,
		Options: DiffCopyOptions{
			Mode:                  CopyDetectCopies,
			IncludeSimilar:        true,
			MinScore:              5000,
			MaxCandidatesPerDelta: 4,
			MaxTotalCandidates:    16,
			MaxFanoutPerDelta:     16,
			ExpectedPolicyVersion: 3,
		},
	})
	if err != nil {
		t.Fatalf("CopyDetectCopies: %v", err)
	}
	var liveCopy *AnnotatedFileDelta
	for i := range copyRes.Deltas {
		if string(copyRes.Deltas[i].Delta.Path.Bytes()) == "pkg/copy/utils.go" {
			liveCopy = &copyRes.Deltas[i]
		}
	}
	if liveCopy == nil || string(liveCopy.OldPath.Bytes()) != "pkg/live/utils.go" || len(liveCopy.Candidates) != 1 || liveCopy.Candidates[0].Score != derived.CopyExactScore {
		t.Fatalf("CopyDetectCopies for pkg/copy/utils.go = %+v", liveCopy)
	}

	// 4. MaxTotalCandidates caps total attached candidates across diff deltas cleanly.
	cappedCopy, err := svc.DiffWithCopies(ctx, scope, DiffWithCopiesRequest{
		OldChangeset: oldCS,
		NewChangeset: newCS,
		Options: DiffCopyOptions{
			Mode:                  CopyDetectCopies,
			IncludeSimilar:        true,
			MinScore:              5000,
			MaxCandidatesPerDelta: 1,
			MaxTotalCandidates:    1,
			MaxFanoutPerDelta:     16,
			ExpectedPolicyVersion: 3,
		},
	})
	if err != nil {
		t.Fatalf("CopyDetectCopies MaxTotalCandidates=1: %v", err)
	}
	if !cappedCopy.CandidatesSkipped {
		t.Fatalf("expected CandidatesSkipped=true under MaxTotalCandidates=1, got %+v", cappedCopy)
	}
}

type realPolicyCopyAuthorizer struct {
	repoEngine *authz.RepositoryPolicyEngine
	pathEngine *authz.PathPolicyEngine
	repoScope  authz.RepositoryScope
	identity   authz.Identity
}

func (a *realPolicyCopyAuthorizer) AuthorizeRepoRead(ctx context.Context, scope metadata.Scope) error {
	dec, err := a.repoEngine.Evaluate(ctx, a.identity, a.repoScope, scope.PolicyVersion, authz.RepositoryRead)
	if err != nil || !dec.Allowed {
		return metadata.ErrPermissionDenied
	}
	return nil
}

func (a *realPolicyCopyAuthorizer) AuthorizeChangesetRead(ctx context.Context, scope metadata.Scope, _ model.ChangesetID) error {
	return a.AuthorizeRepoRead(ctx, scope)
}

func (a *realPolicyCopyAuthorizer) AuthorizePath(ctx context.Context, scope metadata.Scope, p model.Path) (bool, error) {
	dec, err := a.pathEngine.Evaluate(ctx, a.identity, a.repoScope, scope.PolicyVersion, authz.PathSelector{Path: p.Bytes()}, authz.PathRead)
	if err != nil {
		if errors.Is(err, authz.ErrPathDenied) {
			return false, nil
		}
		return false, err
	}
	return dec.Allowed, nil
}

func TestFindCopiesAndRPCAuthorizationWithRealPathPolicy(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x92}
	polScope := authz.RepositoryScope{TenantID: "tenant-1", RepositoryID: "repo-92"}
	now := time.Unix(1700000000, 0)
	clock := func() (time.Time, error) { return now, nil }
	principal := authz.PrincipalID{Issuer: "https://idp.test", Subject: "alice", Class: authz.Human}

	repoEngine, err := authz.NewRepositoryPolicy(authz.RepositoryPolicy{
		Scope:   polScope,
		Version: 7,
		Members: []authz.RepositoryMember{{Principal: principal, Roles: []string{"reader"}, Active: true}},
		Roles:   []authz.RepositoryRole{{Name: "reader", Allow: []authz.RepositoryCapability{authz.RepositoryRead}}},
	}, "api.test", clock)
	if err != nil {
		t.Fatal(err)
	}
	identity := authz.Identity{
		Principal: principal,
		Audience:  "api.test",
		ExpiresAt: now.Add(time.Hour),
	}
	pathEngine, err := authz.NewPathPolicy(authz.PathPolicy{
		Scope:   polScope,
		Version: 7,
		Rules: []authz.PathRule{
			{Principal: principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathRead}},
			{Principal: principal, Selector: authz.PathSelector{Path: []byte("private")}, Deny: []authz.PathAction{authz.PathTraverse, authz.PathRead}},
			{Principal: principal, Selector: authz.PathSelector{Path: []byte("secret")}, Deny: []authz.PathAction{authz.PathTraverse, authz.PathRead}},
		},
	}, repoEngine)
	if err != nil {
		t.Fatal(err)
	}
	auth := &realPolicyCopyAuthorizer{
		repoEngine: repoEngine,
		pathEngine: pathEngine,
		repoScope:  polScope,
		identity:   identity,
	}

	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "sess-alice", PolicyVersion: 7}
	meta := newCopiesTestMetadata()
	trees := newCopiesTestTreeStore()
	blobs := newCopiesTestBlobStore()

	bSame := blobs.add(t, []byte("identical content shared across public and private dirs 12345"))
	bNear := blobs.add(t, []byte("identical content shared across public and private dirs 99999"))

	cs := copiesTestCommitTree(t, repo, meta, trees, "cs1", map[string]model.BlobID{
		"private/secret.txt": bSame,
		"secret/near.txt":    bNear,
		"public/main.txt":    bSame,
		"public/copy.txt":    bSame,
		"pkg/near.txt":       bNear,
	})
	cs2 := copiesTestCommitTree(t, repo, meta, trees, "cs2", map[string]model.BlobID{
		"public/moved_from_cs1.txt": bSame,
		"private/secret2.txt":       bSame,
	})

	svc, err := NewCopyQueryService(copiesTestConfig(), CopyQueryPorts{
		Metadata: meta, Trees: trees, Blobs: blobs, Authorizer: auth,
	})
	if err != nil {
		t.Fatalf("NewCopyQueryService: %v", err)
	}

	// 1. Authorized FindCopies excludes private/secret.txt and secret/near.txt completely.
	res, err := svc.FindCopies(ctx, scope, FindCopiesQuery{
		Changeset:             cs,
		Path:                  copiesTestPath(t, "public/main.txt"),
		IncludeSimilar:        true,
		MinScore:              5000,
		CandidateBudget:       10,
		MaxFanout:             32,
		ExpectedPolicyVersion: 7,
	})
	if err != nil {
		t.Fatalf("FindCopies public/main.txt: %v", err)
	}
	for _, c := range res.Candidates {
		s := string(c.Path.Bytes())
		if strings.HasPrefix(s, "private/") || strings.HasPrefix(s, "secret/") {
			t.Fatalf("denied path leaked in FindCopies: %q", s)
		}
	}
	if len(res.Candidates) != 2 || string(res.Candidates[0].Path.Bytes()) != "public/copy.txt" || string(res.Candidates[1].Path.Bytes()) != "pkg/near.txt" {
		t.Fatalf("unexpected FindCopies candidates = %+v", res.Candidates)
	}

	// 2. Denied target path fails BEFORE any Metadata/Trees storage probe (0 existence oracle).
	meta.getCalls.Store(0)
	trees.reads.Store(0)
	for _, denied := range []string{"private/secret.txt", "private/does_not_exist.txt"} {
		if _, err := svc.FindCopies(ctx, scope, FindCopiesQuery{
			Changeset:             cs,
			Path:                  copiesTestPath(t, denied),
			IncludeSimilar:        true,
			MinScore:              5000,
			CandidateBudget:       10,
			MaxFanout:             10,
			ExpectedPolicyVersion: 7,
		}); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("denied path %q err = %v, want ErrPermissionDenied", denied, err)
		}
	}
	if meta.getCalls.Load() != 0 || trees.reads.Load() != 0 {
		t.Fatalf("denied FindCopies probed storage! meta=%d trees=%d", meta.getCalls.Load(), trees.reads.Load())
	}

	// 3. Stale ExpectedPolicyVersion fails closed pre-storage.
	if _, err := svc.FindCopies(ctx, scope, FindCopiesQuery{
		Changeset:             cs,
		Path:                  copiesTestPath(t, "public/main.txt"),
		MinScore:              derived.CopyExactScore,
		CandidateBudget:       5,
		MaxFanout:             10,
		ExpectedPolicyVersion: 6,
	}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("stale policy version err = %v, want ErrFailedPrecondition", err)
	}

	// 4. Cross-changeset FindCopies: cs2:public/moved_from_cs1.txt finds cs:public/* (and never cs:private/*).
	crossRes, err := svc.FindCopies(ctx, scope, FindCopiesQuery{
		Changeset:             cs2,
		SourceChangeset:       cs,
		Path:                  copiesTestPath(t, "public/moved_from_cs1.txt"),
		IncludeSimilar:        true,
		MinScore:              5000,
		CandidateBudget:       10,
		MaxFanout:             16,
		ExpectedPolicyVersion: 7,
	})
	if err != nil {
		t.Fatalf("cross-changeset FindCopies: %v", err)
	}
	if crossRes.Source != cs || len(crossRes.Candidates) != 3 {
		t.Fatalf("cross-changeset result = %+v, want Source=cs with 3 public candidates", crossRes)
	}

	// 5. HandleFindCopies RPC contract checks: success, missing ExpectedPolicyVersion, deadline, repo mismatch.
	rawCS, err := cs.TypedID().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	pv := uint64(7)
	rpcResp, err := svc.HandleFindCopies(ctx, scope, &controlv1.FindCopiesRequest{
		Context: &controlv1.RequestContext{
			ApiVersion:   1,
			RequestId:    []byte("req-1"),
			RepositoryId: repo[:],
			MaxWorkUnits: 1000,
		},
		ChangesetId:           &controlv1.ChangesetId{Value: rawCS},
		Path:                  []byte("public/main.txt"),
		CandidateBudget:       10,
		ExpectedPolicyVersion: &pv,
	})
	if err != nil || rpcResp.Context.Error != nil || len(rpcResp.AuthorizedCandidates) != 2 || rpcResp.WorkUnits == 0 {
		t.Fatalf("HandleFindCopies = (%+v, %v)", rpcResp, err)
	}

	missingPV, err := svc.HandleFindCopies(ctx, scope, &controlv1.FindCopiesRequest{
		Context: &controlv1.RequestContext{
			ApiVersion: 1, RequestId: []byte("req-2"), RepositoryId: repo[:],
		},
		ChangesetId:     &controlv1.ChangesetId{Value: rawCS},
		Path:            []byte("public/main.txt"),
		CandidateBudget: 5,
	})
	if err != nil || missingPV.Context.Error == nil || missingPV.Context.Error.Code != controlv1.ErrorCode_INVALID_ARGUMENT {
		t.Fatalf("missing ExpectedPolicyVersion resp = %+v, want INVALID_ARGUMENT", missingPV)
	}

	badRepo := repo
	badRepo[0] ^= 0xff
	repoMismatch, err := svc.HandleFindCopies(ctx, scope, &controlv1.FindCopiesRequest{
		Context: &controlv1.RequestContext{
			ApiVersion: 1, RequestId: []byte("req-3"), RepositoryId: badRepo[:],
		},
		ChangesetId:           &controlv1.ChangesetId{Value: rawCS},
		Path:                  []byte("public/main.txt"),
		CandidateBudget:       5,
		ExpectedPolicyVersion: &pv,
	})
	if err != nil || repoMismatch.Context.Error == nil || repoMismatch.Context.Error.Code != controlv1.ErrorCode_PERMISSION_DENIED {
		t.Fatalf("repoMismatch resp = %+v, want PERMISSION_DENIED", repoMismatch)
	}
}

func TestCopyQueryBudgetsErrorsAndConcurrentRace(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x93}
	scope := metadata.Scope{Repository: repo, Principal: "bob", Session: "s2", PolicyVersion: 1}

	meta := newCopiesTestMetadata()
	trees := newCopiesTestTreeStore()
	blobs := newCopiesTestBlobStore()
	auth := newCopiesTestAuthorizer()

	b1 := blobs.add(t, []byte("concurrent copy candidate content AAAA"))
	files := make(map[string]model.BlobID)
	for i := 0; i < 6; i++ {
		files[fmt.Sprintf("dir/f_%d.txt", i)] = b1
	}
	cs := copiesTestCommitTree(t, repo, meta, trees, "race", files)

	// Tight MaxWorkUnits fails closed with ErrResourceExhausted.
	tightCfg := copiesTestConfig()
	tightCfg.MaxWorkUnits = 1
	tightSvc, err := NewCopyQueryService(tightCfg, CopyQueryPorts{
		Metadata: meta, Trees: trees, Blobs: blobs, Authorizer: auth,
	})
	if err != nil {
		t.Fatalf("NewCopyQueryService tight: %v", err)
	}
	if _, err := tightSvc.FindCopies(ctx, scope, FindCopiesQuery{
		Changeset: cs, Path: copiesTestPath(t, "dir/f_0.txt"),
		CandidateBudget: 5, MaxFanout: 5, MinScore: derived.CopyExactScore, ExpectedPolicyVersion: 1,
	}); !errors.Is(err, metadata.ErrResourceExhausted) {
		t.Fatalf("tight MaxWorkUnits err = %v, want ErrResourceExhausted", err)
	}

	// Authorizer changeset denial fails pre-storage.
	auth.mu.Lock()
	auth.deniedCS[cs] = metadata.ErrPermissionDenied
	auth.mu.Unlock()
	svc, err := NewCopyQueryService(copiesTestConfig(), CopyQueryPorts{
		Metadata: meta, Trees: trees, Blobs: blobs, Authorizer: auth,
	})
	if err != nil {
		t.Fatalf("NewCopyQueryService: %v", err)
	}
	meta.getCalls.Store(0)
	if _, err := svc.FindCopies(ctx, scope, FindCopiesQuery{
		Changeset: cs, Path: copiesTestPath(t, "dir/f_0.txt"),
		CandidateBudget: 5, MaxFanout: 5, MinScore: derived.CopyExactScore, ExpectedPolicyVersion: 1,
	}); !errors.Is(err, metadata.ErrPermissionDenied) || meta.getCalls.Load() != 0 {
		t.Fatalf("deniedCS FindCopies = (%v, metaCalls=%d)", err, meta.getCalls.Load())
	}
	auth.mu.Lock()
	delete(auth.deniedCS, cs)
	auth.mu.Unlock()

	// Concurrent FindCopies & HandleFindCopies under -race.
	rawCS, _ := cs.TypedID().MarshalBinary()
	pv := uint64(1)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r, err := svc.FindCopies(ctx, scope, FindCopiesQuery{
				Changeset: cs, Path: copiesTestPath(t, "dir/f_0.txt"),
				IncludeSimilar: true, MinScore: 5000, CandidateBudget: 5, MaxFanout: 10, ExpectedPolicyVersion: 1,
			})
			if err != nil || len(r.Candidates) != 5 {
				t.Errorf("goroutine %d FindCopies = (%+v, %v)", i, r, err)
			}
			rpcR, rpcErr := svc.HandleFindCopies(ctx, scope, &controlv1.FindCopiesRequest{
				Context: &controlv1.RequestContext{
					ApiVersion: 1, RequestId: []byte("race"), RepositoryId: repo[:], MaxWorkUnits: 500,
				},
				ChangesetId: &controlv1.ChangesetId{Value: rawCS}, Path: []byte("dir/f_0.txt"),
				CandidateBudget: 3, ExpectedPolicyVersion: &pv,
			})
			if rpcErr != nil || rpcR.Context.Error != nil || len(rpcR.AuthorizedCandidates) != 3 {
				t.Errorf("goroutine %d HandleFindCopies = (%+v, %v)", i, rpcR, rpcErr)
			}
		}(i)
	}
	wg.Wait()
}
