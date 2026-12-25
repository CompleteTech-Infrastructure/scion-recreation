//go:build darwin || linux

package operations_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/operations"
	"canopy.local/canopy/internal/storage/blob"
	"canopy.local/canopy/internal/storage/metadata"
	"canopy.local/canopy/internal/storage/objects"
)

type allowAllOpsAuth struct {
	mu     sync.Mutex
	denied map[operations.OperationKind]error
}

func (a *allowAllOpsAuth) Authorize(_ context.Context, op operations.OperationKind, _ [16]byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err, ok := a.denied[op]; ok {
		return err
	}
	return nil
}

type allowAllObjAuth struct{}

func (allowAllObjAuth) Authorize(context.Context, model.ChangesetID, string) error { return nil }

type testClock struct {
	mu  sync.Mutex
	now int64
}

func (c *testClock) NowUnix() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Set(ts int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = ts
}

type memMetadataSource struct {
	mu   sync.Mutex
	snap operations.MetadataSnapshot
	err  error
}

func (m *memMetadataSource) CaptureMetadata(_ context.Context, repo [16]byte) (operations.MetadataSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return operations.MetadataSnapshot{}, m.err
	}
	if m.snap.Repository != repo {
		return operations.MetadataSnapshot{}, metadata.ErrNotFound
	}
	return m.snap, nil
}

type memMetadataTarget struct {
	mu       sync.Mutex
	env      operations.EnvironmentInfo
	restored map[[16]byte]operations.MetadataSnapshot
	mutator  func(*operations.MetadataSnapshot)
}

func newMemMetadataTarget(env operations.EnvironmentInfo) *memMetadataTarget {
	return &memMetadataTarget{
		env:      env,
		restored: make(map[[16]byte]operations.MetadataSnapshot),
	}
}

func (m *memMetadataTarget) Environment() operations.EnvironmentInfo { return m.env }

func (m *memMetadataTarget) RestoreMetadata(_ context.Context, snap operations.MetadataSnapshot) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.restored[snap.Repository] = snap
	return nil
}

func (m *memMetadataTarget) InspectMetadata(_ context.Context, repo [16]byte) (operations.MetadataSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	snap, ok := m.restored[repo]
	if !ok {
		return operations.MetadataSnapshot{}, metadata.ErrNotFound
	}
	if m.mutator != nil {
		m.mutator(&snap)
	}
	return snap, nil
}

type memFloorProvider struct {
	mu    sync.Mutex
	floor operations.PolicyFloor
	err   error
}

func (p *memFloorProvider) CurrentPolicyFloor(_ context.Context, _ [16]byte) (operations.PolicyFloor, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return operations.PolicyFloor{}, p.err
	}
	return p.floor, nil
}

type recordPromoter struct {
	mu       sync.Mutex
	calls    int
	receipts []*operations.RestoreDrillReceipt
	err      error
}

func (p *recordPromoter) Promote(_ context.Context, receipt *operations.RestoreDrillReceipt) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if p.err != nil {
		return p.err
	}
	cp := *receipt
	p.receipts = append(p.receipts, &cp)
	return nil
}

type hookGrantValidator struct {
	err error
}

func (h hookGrantValidator) ValidateGrant(context.Context, [16]byte, operations.GrantRecord, int64, int64) error {
	return h.err
}

type testFixture struct {
	ctx        context.Context
	repo       [16]byte
	clock      *testClock
	auth       *allowAllOpsAuth
	coord      *operations.Coordinator
	liveCS     *objects.Changesets
	liveBS     *blob.Filesystem
	liveSrc    *operations.ChangesetStoreAdapter
	liveCSDir  string
	liveBSDir  string
	metaSrc    *memMetadataSource
	floor      *memFloorProvider
	rootCSID   model.ChangesetID
	childCSID  model.ChangesetID
	blob1ID    model.BlobID
	blob2ID    model.BlobID
	encodedPol []byte
	polDigest  [32]byte
	grantID    string
	sessionID  [32]byte
	credHash   [32]byte
}

func newPrivateDir(t *testing.T, parent, name string) string {
	t.Helper()
	p := filepath.Join(parent, name)
	if err := os.MkdirAll(p, 0700); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
	if err := os.Chmod(p, 0700); err != nil {
		t.Fatalf("chmod %s: %v", p, err)
	}
	return p
}

func openTestStores(t *testing.T, base string) (*objects.Changesets, *blob.Filesystem, string, string) {
	t.Helper()
	csDir := newPrivateDir(t, base, "changesets")
	bsDir := newPrivateDir(t, base, "blobs")

	cs, err := objects.OpenChangesets(csDir, objects.Options{
		MaxPayload:       1 << 20,
		MaxConcurrentOps: 8,
		RecoveryBatch:    64,
	}, allowAllObjAuth{})
	if err != nil {
		t.Fatalf("OpenChangesets: %v", err)
	}
	for {
		done, err := cs.RecoverTemps(context.Background())
		if err != nil {
			t.Fatalf("cs.RecoverTemps: %v", err)
		}
		if done {
			break
		}
	}
	t.Cleanup(func() { _ = cs.Close() })

	bs, err := blob.OpenFilesystem(bsDir, blob.Options{
		MaxPayload:       1 << 20,
		MaxEncodedBytes:  2 << 20,
		MaxConcurrentOps: 8,
		RecoveryBatch:    64,
	})
	if err != nil {
		t.Fatalf("OpenFilesystem: %v", err)
	}
	for {
		done, err := bs.RecoverTemps(context.Background())
		if err != nil {
			t.Fatalf("bs.RecoverTemps: %v", err)
		}
		if done {
			break
		}
	}
	t.Cleanup(func() { _ = bs.Close() })

	return cs, bs, csDir, bsDir
}

func putTestBlob(t *testing.T, ctx context.Context, bs *blob.Filesystem, data []byte) model.BlobID {
	t.Helper()
	id, err := model.HashBlob(ctx, uint64(len(data)), bytes.NewReader(data))
	if err != nil {
		t.Fatalf("HashBlob: %v", err)
	}
	var frame bytes.Buffer
	if err := model.EncodeBlob(ctx, &frame, uint64(len(data)), bytes.NewReader(data)); err != nil {
		t.Fatalf("EncodeBlob: %v", err)
	}
	if _, err := bs.Put(ctx, id, uint64(len(data)), &frame); err != nil {
		t.Fatalf("bs.Put: %v", err)
	}
	return id
}

func putTestChangeset(t *testing.T, ctx context.Context, cs *objects.Changesets, in model.ChangesetInput) model.ChangesetID {
	t.Helper()
	c, err := model.NewChangeset(in)
	if err != nil {
		t.Fatalf("NewChangeset: %v", err)
	}
	id, err := model.HashChangeset(ctx, c)
	if err != nil {
		t.Fatalf("HashChangeset: %v", err)
	}
	var frame bytes.Buffer
	if err := model.EncodeChangeset(ctx, &frame, c); err != nil {
		t.Fatalf("EncodeChangeset: %v", err)
	}
	if _, err := cs.Put(ctx, id, &frame); err != nil {
		t.Fatalf("cs.Put: %v", err)
	}
	return id
}

func newTestFixture(t *testing.T, extra operations.GrantValidator) *testFixture {
	t.Helper()
	ctx := context.Background()
	var repo [16]byte
	copy(repo[:], "repo-ops-06-unit")

	base := t.TempDir()
	liveBase := newPrivateDir(t, base, "live")
	liveCS, liveBS, liveCSDir, liveBSDir := openTestStores(t, liveBase)

	liveSrc, err := operations.NewLocalObjectAdapter(operations.EnvironmentInfo{
		Name:         "live",
		WorkspaceDir: liveBase,
		IsLive:       true,
	}, liveCS, liveBS)
	if err != nil {
		t.Fatalf("NewLocalObjectAdapter: %v", err)
	}

	b1 := putTestBlob(t, ctx, liveBS, []byte("hello canonical blob v1\n"))
	b2 := putTestBlob(t, ctx, liveBS, []byte("#!/bin/sh\necho ok\n"))

	pReadme, err := model.NewPath([]byte("README.md"))
	if err != nil {
		t.Fatalf("NewPath: %v", err)
	}
	pScript, err := model.NewPath([]byte("bin/run.sh"))
	if err != nil {
		t.Fatalf("NewPath: %v", err)
	}
	op1, err := model.NewOperation(pReadme, model.SetRegular, &b1)
	if err != nil {
		t.Fatalf("NewOperation: %v", err)
	}
	author, err := model.NewMetadata([]byte("alice@example.org"), 1_700_000_000, 0)
	if err != nil {
		t.Fatalf("NewMetadata: %v", err)
	}
	rootCSID := putTestChangeset(t, ctx, liveCS, model.ChangesetInput{
		RepoID:     repo,
		Author:     author,
		Message:    []byte("root commit"),
		Operations: []model.Operation{op1},
	})

	op2, err := model.NewOperation(pScript, model.SetExecutable, &b2)
	if err != nil {
		t.Fatalf("NewOperation: %v", err)
	}
	childCSID := putTestChangeset(t, ctx, liveCS, model.ChangesetInput{
		RepoID:     repo,
		Parents:    []model.ChangesetID{rootCSID},
		Author:     author,
		Message:    []byte("child commit"),
		Operations: []model.Operation{op2},
	})

	principal := authz.PrincipalID{Issuer: "https://idp.example", Subject: "ops-drill", Class: authz.ServiceAccount}
	pol := authz.PolicySnapshot{
		Repository: authz.RepositoryPolicy{
			Scope:   authz.RepositoryScope{TenantID: "t1", RepositoryID: "r1"},
			Version: 5,
			Roles: []authz.RepositoryRole{
				{Name: "operator", Allow: []authz.RepositoryCapability{authz.RepositoryRead, authz.RepositoryWrite, authz.RepositoryAdmin}},
			},
			Members: []authz.RepositoryMember{
				{Principal: principal, Active: true, Roles: []string{"operator"}},
			},
		},
		Paths: authz.PathPolicy{
			Scope:   authz.RepositoryScope{TenantID: "t1", RepositoryID: "r1"},
			Version: 5,
		},
	}
	encPol, err := authz.EncodePolicySnapshot(pol)
	if err != nil {
		t.Fatalf("EncodePolicySnapshot: %v", err)
	}
	polDigest := sha256.Sum256(encPol)

	var derivedRaw [39]byte
	copy(derivedRaw[:7], []byte{0x43, 0x54, 0x50, 0, 0, 1, 1})
	derivedRaw[7] = 1
	drvVal, err := metadata.NewDerivedValueID(derivedRaw[:])
	if err != nil {
		t.Fatalf("NewDerivedValueID: %v", err)
	}

	var sess [32]byte
	copy(sess[:], "session-token-001")
	var cred [32]byte
	copy(cred[:], "credential-hash-001")
	nowUnix := int64(1_700_000_100)

	pub := metadata.Publication{
		Repository: repo,
		Changeset:  childCSID,
		ID:         "pub-child",
		Event:      "evt-child",
	}
	snap := operations.MetadataSnapshot{
		Repository:     repo,
		CapturedAtUnix: nowUnix,
		PolicyVersion:  5,
		PolicyDigest:   polDigest,
		EncodedPolicy:  encPol,
		Refs: map[string]metadata.RefValue{
			"refs/heads/main": {Target: childCSID, Generation: 1},
		},
		Publications: []metadata.Publication{pub},
		Derived: []metadata.DerivedResult{
			{
				Identity: metadata.DerivedIdentity{
					Repository: repo,
					Changeset:  childCSID,
					Kind:       "tree-v1",
					Version:    1,
				},
				Value: drvVal,
			},
		},
		Outbox: []metadata.OutboxItem{
			{ID: "evt-child", Publication: pub},
		},
		ActiveGrants: []operations.GrantRecord{
			{
				GrantID:        "grant-active-1",
				Repository:     repo,
				Principal:      principal,
				Session:        sess,
				CredentialHash: cred,
				PolicyVersion:  5,
				PolicyDigest:   polDigest,
				NotBeforeUnix:  nowUnix - 60,
				ExpiresAtUnix:  nowUnix + 600,
			},
		},
	}

	clock := &testClock{now: nowUnix}
	auth := &allowAllOpsAuth{denied: make(map[operations.OperationKind]error)}
	coord, err := operations.NewCoordinator(auth, clock, operations.DefaultLimits(), extra)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	return &testFixture{
		ctx:       ctx,
		repo:      repo,
		clock:     clock,
		auth:      auth,
		coord:     coord,
		liveCS:    liveCS,
		liveBS:    liveBS,
		liveSrc:   liveSrc,
		liveCSDir: liveCSDir,
		liveBSDir: liveBSDir,
		metaSrc:   &memMetadataSource{snap: snap},
		floor: &memFloorProvider{
			floor: operations.PolicyFloor{
				Repository:              repo,
				MinPolicyVersion:        5,
				HasPolicyDigest:         true,
				PolicyDigest:            polDigest,
				RevokedGrantIDs:         map[string]struct{}{},
				RevokedSessions:         map[[32]byte]struct{}{},
				RevokedCredentialHashes: map[[32]byte]struct{}{},
			},
		},
		rootCSID:   rootCSID,
		childCSID:  childCSID,
		blob1ID:    b1,
		blob2ID:    b2,
		encodedPol: encPol,
		polDigest:  polDigest,
		grantID:    "grant-active-1",
		sessionID:  sess,
		credHash:   cred,
	}
}

func newIsolatedTarget(t *testing.T, f *testFixture) (
	*memMetadataTarget,
	*operations.ChangesetStoreAdapter,
	*objects.Changesets,
	*blob.Filesystem,
	string,
	string,
	operations.IsolationPolicy,
) {
	t.Helper()
	isoBase := newPrivateDir(t, t.TempDir(), "isolated")
	metaDir := newPrivateDir(t, isoBase, "meta")
	objBase := newPrivateDir(t, isoBase, "objects")
	cs, bs, csDir, bsDir := openTestStores(t, objBase)

	env := operations.EnvironmentInfo{
		Name:         "restore-drill-1",
		WorkspaceDir: metaDir,
		IsLive:       false,
	}
	metaTarget := newMemMetadataTarget(env)
	objTarget, err := operations.NewLocalObjectAdapter(operations.EnvironmentInfo{
		Name:         "restore-drill-1",
		WorkspaceDir: objBase,
		IsLive:       false,
	}, cs, bs)
	if err != nil {
		t.Fatalf("NewLocalObjectAdapter: %v", err)
	}

	isolation := operations.IsolationPolicy{
		ForbiddenLivePaths: []string{f.liveSrc.Environment().WorkspaceDir, f.liveCSDir, f.liveBSDir},
	}
	return metaTarget, objTarget, cs, bs, csDir, bsDir, isolation
}

func removeStoredBlob(t *testing.T, bsDir string, id model.BlobID) {
	t.Helper()
	raw, err := id.TypedID().MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	p := filepath.Join(bsDir, "blob-v1-"+hex.EncodeToString(raw))
	if err := os.Remove(p); err != nil {
		t.Fatalf("remove blob %s: %v", p, err)
	}
}

func removeStoredChangeset(t *testing.T, csDir string, id model.ChangesetID) {
	t.Helper()
	raw, err := id.TypedID().MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	p := filepath.Join(csDir, "changeset-v1-"+hex.EncodeToString(raw))
	if err := os.Remove(p); err != nil {
		t.Fatalf("remove changeset %s: %v", p, err)
	}
}

func TestConsistencyCaptureRestoreAndPromoteEndToEnd(t *testing.T) {
	f := newTestFixture(t, nil)

	point, err := f.coord.CaptureConsistencyPoint(f.ctx, "ckpt-2026-12-25-001", f.repo, f.metaSrc, f.liveSrc)
	if err != nil {
		t.Fatalf("CaptureConsistencyPoint: %v", err)
	}
	if len(point.RetainedChangesets) != 2 || len(point.RetainedBlobs) != 2 {
		t.Fatalf("unexpected retained counts: cs=%d blobs=%d", len(point.RetainedChangesets), len(point.RetainedBlobs))
	}

	archiveDir := newPrivateDir(t, t.TempDir(), "archive")
	if err := operations.SaveConsistencyPoint(f.ctx, archiveDir, point, operations.DefaultLimits()); err != nil {
		t.Fatalf("SaveConsistencyPoint: %v", err)
	}
	loaded, err := operations.LoadConsistencyPoint(f.ctx, archiveDir, point.CheckpointID, operations.DefaultLimits())
	if err != nil {
		t.Fatalf("LoadConsistencyPoint: %v", err)
	}
	if loaded.ManifestDigest != point.ManifestDigest {
		t.Fatalf("manifest digest mismatch after load")
	}

	metaTarget, objTarget, _, _, _, _, isolation := newIsolatedTarget(t, f)
	receipt, err := f.coord.RestoreIntoIsolated(f.ctx, loaded, metaTarget, objTarget, f.liveSrc, f.floor, isolation)
	if err != nil {
		t.Fatalf("RestoreIntoIsolated: %v", err)
	}
	if receipt.VerifiedChangesets != 2 || receipt.VerifiedBlobs != 2 || receipt.VerifiedGrants != 1 {
		t.Fatalf("unexpected receipt counts: %+v", receipt)
	}

	promoter := &recordPromoter{}
	res, err := f.coord.Promote(f.ctx, receipt, loaded, metaTarget, objTarget, f.floor, isolation, promoter)
	if err != nil {
		t.Fatalf("Promote: %v", err)
	}
	if promoter.calls != 1 || res.VerifiedChangesets != 2 || res.VerifiedBlobs != 2 || res.PolicyVersion != 5 {
		t.Fatalf("unexpected promotion result: calls=%d res=%+v", promoter.calls, res)
	}

	// Re-promoting an already consumed receipt fails closed.
	if _, err := f.coord.Promote(f.ctx, receipt, loaded, metaTarget, objTarget, f.floor, isolation, promoter); !errors.Is(err, operations.ErrPromotionBlocked) {
		t.Fatalf("expected duplicate Promote ErrPromotionBlocked, got %v", err)
	}
	if promoter.calls != 1 {
		t.Fatalf("promoter should not run on duplicate promote")
	}
}

func TestMissingObjectBlocksCaptureRestoreAndPromotion(t *testing.T) {
	t.Run("missing blob at capture", func(t *testing.T) {
		f := newTestFixture(t, nil)
		removeStoredBlob(t, f.liveBSDir, f.blob1ID)

		_, err := f.coord.CaptureConsistencyPoint(f.ctx, "ckpt-missing-capture", f.repo, f.metaSrc, f.liveSrc)
		if !errors.Is(err, operations.ErrMissingObject) {
			t.Fatalf("expected ErrMissingObject at capture, got %v", err)
		}
	})

	t.Run("missing blob removed after restore blocks promotion", func(t *testing.T) {
		f := newTestFixture(t, nil)
		point, err := f.coord.CaptureConsistencyPoint(f.ctx, "ckpt-missing-promote", f.repo, f.metaSrc, f.liveSrc)
		if err != nil {
			t.Fatalf("CaptureConsistencyPoint: %v", err)
		}
		metaTarget, objTarget, _, _, _, isoBSDir, isolation := newIsolatedTarget(t, f)
		receipt, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget, objTarget, f.liveSrc, f.floor, isolation)
		if err != nil {
			t.Fatalf("RestoreIntoIsolated: %v", err)
		}

		// Delete a reachable blob from the isolated store before promotion.
		removeStoredBlob(t, isoBSDir, f.blob2ID)

		promoter := &recordPromoter{}
		_, err = f.coord.Promote(f.ctx, receipt, point, metaTarget, objTarget, f.floor, isolation, promoter)
		if !errors.Is(err, operations.ErrPromotionBlocked) || !errors.Is(err, operations.ErrMissingObject) {
			t.Fatalf("expected ErrPromotionBlocked+ErrMissingObject, got %v", err)
		}
		if promoter.calls != 0 {
			t.Fatalf("promoter invoked despite missing blob")
		}
	})

	t.Run("missing parent changeset removed after restore blocks promotion", func(t *testing.T) {
		f := newTestFixture(t, nil)
		point, err := f.coord.CaptureConsistencyPoint(f.ctx, "ckpt-missing-parent", f.repo, f.metaSrc, f.liveSrc)
		if err != nil {
			t.Fatalf("CaptureConsistencyPoint: %v", err)
		}
		metaTarget, objTarget, _, _, isoCSDir, _, isolation := newIsolatedTarget(t, f)
		receipt, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget, objTarget, f.liveSrc, f.floor, isolation)
		if err != nil {
			t.Fatalf("RestoreIntoIsolated: %v", err)
		}

		removeStoredChangeset(t, isoCSDir, f.rootCSID)

		promoter := &recordPromoter{}
		_, err = f.coord.Promote(f.ctx, receipt, point, metaTarget, objTarget, f.floor, isolation, promoter)
		if !errors.Is(err, operations.ErrPromotionBlocked) || !errors.Is(err, operations.ErrMissingObject) {
			t.Fatalf("expected ErrPromotionBlocked+ErrMissingObject, got %v", err)
		}
		if promoter.calls != 0 {
			t.Fatalf("promoter invoked despite missing parent changeset")
		}
	})

	t.Run("corrupt blob blocks promotion", func(t *testing.T) {
		f := newTestFixture(t, nil)
		point, err := f.coord.CaptureConsistencyPoint(f.ctx, "ckpt-corrupt-blob", f.repo, f.metaSrc, f.liveSrc)
		if err != nil {
			t.Fatalf("CaptureConsistencyPoint: %v", err)
		}
		metaTarget, objTarget, _, _, _, isoBSDir, isolation := newIsolatedTarget(t, f)
		receipt, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget, objTarget, f.liveSrc, f.floor, isolation)
		if err != nil {
			t.Fatalf("RestoreIntoIsolated: %v", err)
		}

		raw, _ := f.blob1ID.TypedID().MarshalBinary()
		p := filepath.Join(isoBSDir, "blob-v1-"+hex.EncodeToString(raw))
		if err := os.Chmod(p, 0600); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		if err := os.WriteFile(p, []byte("tampered bytes"), 0400); err != nil {
			t.Fatalf("corrupt write: %v", err)
		}

		promoter := &recordPromoter{}
		_, err = f.coord.Promote(f.ctx, receipt, point, metaTarget, objTarget, f.floor, isolation, promoter)
		if !errors.Is(err, operations.ErrPromotionBlocked) || !errors.Is(err, operations.ErrCorruptData) {
			t.Fatalf("expected ErrPromotionBlocked+ErrCorruptData, got %v", err)
		}
		if promoter.calls != 0 {
			t.Fatalf("promoter invoked despite corrupt blob")
		}
	})
}

func TestObsoleteGrantsBlockRestoreAndPromotion(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*testFixture)
	}{
		{
			name: "policy version below floor",
			setup: func(f *testFixture) {
				f.floor.floor.MinPolicyVersion = 6
			},
		},
		{
			name: "grant policy version stale vs floor",
			setup: func(f *testFixture) {
				f.metaSrc.snap.ActiveGrants[0].PolicyVersion = 4
			},
		},
		{
			name: "grant policy version future vs snapshot",
			setup: func(f *testFixture) {
				f.metaSrc.snap.ActiveGrants[0].PolicyVersion = 6
			},
		},
		{
			name: "grant policy digest mismatch",
			setup: func(f *testFixture) {
				f.metaSrc.snap.ActiveGrants[0].PolicyDigest[0] ^= 0xff
			},
		},
		{
			name: "grant marked revoked",
			setup: func(f *testFixture) {
				f.metaSrc.snap.ActiveGrants[0].Revoked = true
			},
		},
		{
			name: "grant ID revoked in live floor",
			setup: func(f *testFixture) {
				f.floor.floor.RevokedGrantIDs[f.grantID] = struct{}{}
			},
		},
		{
			name: "session revoked in live floor",
			setup: func(f *testFixture) {
				f.floor.floor.RevokedSessions[f.sessionID] = struct{}{}
			},
		},
		{
			name: "credential hash revoked in live floor",
			setup: func(f *testFixture) {
				f.floor.floor.RevokedCredentialHashes[f.credHash] = struct{}{}
			},
		},
		{
			name: "grant expires inside clock error boundary",
			setup: func(f *testFixture) {
				// ExpiresAt = now + 600; MaxClockError = 5; advance clock to ExpiresAt - 5.
				f.clock.Set(f.metaSrc.snap.ActiveGrants[0].ExpiresAtUnix - operations.DefaultMaxClockError)
			},
		},
		{
			name: "grant not valid yet inside clock error boundary",
			setup: func(f *testFixture) {
				nb := f.metaSrc.snap.ActiveGrants[0].NotBeforeUnix
				f.clock.Set(nb + operations.DefaultMaxClockError - 1)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newTestFixture(t, nil)
			point, err := f.coord.CaptureConsistencyPoint(f.ctx, "ckpt-obsolete-grant", f.repo, f.metaSrc, f.liveSrc)
			if err != nil {
				t.Fatalf("CaptureConsistencyPoint: %v", err)
			}

			// Case 1: obsolete before RestoreIntoIsolated.
			f1 := newTestFixture(t, nil)
			tc.setup(f1)
			pt1, err := f1.coord.CaptureConsistencyPoint(f1.ctx, "ckpt-obsolete-1", f1.repo, f1.metaSrc, f1.liveSrc)
			if err != nil {
				t.Fatalf("CaptureConsistencyPoint: %v", err)
			}
			metaTarget1, objTarget1, _, _, _, _, iso1 := newIsolatedTarget(t, f1)
			if _, err := f1.coord.RestoreIntoIsolated(f1.ctx, pt1, metaTarget1, objTarget1, f1.liveSrc, f1.floor, iso1); !errors.Is(err, operations.ErrObsoleteGrant) {
				t.Fatalf("expected ErrObsoleteGrant on RestoreIntoIsolated, got %v", err)
			}

			// Case 2: became obsolete AFTER RestoreIntoIsolated before Promote!
			metaTarget2, objTarget2, _, _, _, _, iso2 := newIsolatedTarget(t, f)
			receipt, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget2, objTarget2, f.liveSrc, f.floor, iso2)
			if err != nil {
				t.Fatalf("RestoreIntoIsolated: %v", err)
			}
			// Now simulate time passing / revocation landing / policy floor bumping before Promote.
			if tc.name == "grant policy version stale vs floor" || tc.name == "grant policy version future vs snapshot" || tc.name == "grant policy digest mismatch" || tc.name == "grant marked revoked" {
				// Mutate live floor / restored snapshot only if applicable; mutate floor for floor-driven cases,
				// and verify external validator / clock / revocation gates catch post-drill staleness.
				f.floor.floor.RevokedGrantIDs[f.grantID] = struct{}{}
			} else {
				tc.setup(f)
			}
			promoter := &recordPromoter{}
			_, err = f.coord.Promote(f.ctx, receipt, point, metaTarget2, objTarget2, f.floor, iso2, promoter)
			if !errors.Is(err, operations.ErrPromotionBlocked) || !errors.Is(err, operations.ErrObsoleteGrant) {
				t.Fatalf("expected ErrPromotionBlocked+ErrObsoleteGrant on Promote, got %v", err)
			}
			if promoter.calls != 0 {
				t.Fatalf("promoter invoked despite obsolete grant")
			}
		})
	}

	t.Run("external GrantValidator blocks promotion", func(t *testing.T) {
		f := newTestFixture(t, hookGrantValidator{err: errors.New("external grant revoked")})
		point, err := f.coord.CaptureConsistencyPoint(f.ctx, "ckpt-ext-grant", f.repo, f.metaSrc, f.liveSrc)
		if err != nil {
			t.Fatalf("CaptureConsistencyPoint: %v", err)
		}
		metaTarget, objTarget, _, _, _, _, iso := newIsolatedTarget(t, f)
		if _, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget, objTarget, f.liveSrc, f.floor, iso); !errors.Is(err, operations.ErrObsoleteGrant) {
			t.Fatalf("expected ErrObsoleteGrant from external validator, got %v", err)
		}
	})
}

func TestIsolationAndTamperProtections(t *testing.T) {
	f := newTestFixture(t, nil)
	point, err := f.coord.CaptureConsistencyPoint(f.ctx, "ckpt-iso", f.repo, f.metaSrc, f.liveSrc)
	if err != nil {
		t.Fatalf("CaptureConsistencyPoint: %v", err)
	}

	t.Run("rejects live environment", func(t *testing.T) {
		metaTarget, objTarget, _, _, _, _, isolation := newIsolatedTarget(t, f)
		metaTarget.env.IsLive = true
		if _, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget, objTarget, f.liveSrc, f.floor, isolation); !errors.Is(err, operations.ErrNotIsolated) {
			t.Fatalf("expected ErrNotIsolated for live target, got %v", err)
		}
	})

	t.Run("rejects non-empty metadata workspace", func(t *testing.T) {
		metaTarget, objTarget, _, _, _, _, isolation := newIsolatedTarget(t, f)
		if err := os.WriteFile(filepath.Join(metaTarget.env.WorkspaceDir, "existing"), []byte("x"), 0600); err != nil {
			t.Fatalf("writeFile: %v", err)
		}
		if _, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget, objTarget, f.liveSrc, f.floor, isolation); !errors.Is(err, operations.ErrNotIsolated) {
			t.Fatalf("expected ErrNotIsolated for non-empty meta dir, got %v", err)
		}
	})

	t.Run("rejects overlapping forbidden live path", func(t *testing.T) {
		metaTarget, objTarget, _, _, _, _, isolation := newIsolatedTarget(t, f)
		isolation.ForbiddenLivePaths = append(isolation.ForbiddenLivePaths, filepath.Dir(metaTarget.env.WorkspaceDir))
		if _, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget, objTarget, f.liveSrc, f.floor, isolation); !errors.Is(err, operations.ErrNotIsolated) {
			t.Fatalf("expected ErrNotIsolated for overlapping path, got %v", err)
		}
	})

	t.Run("rejects symlinked or wrong-mode directory", func(t *testing.T) {
		metaTarget, objTarget, _, _, _, _, isolation := newIsolatedTarget(t, f)
		if err := os.Chmod(metaTarget.env.WorkspaceDir, 0755); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		if _, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget, objTarget, f.liveSrc, f.floor, isolation); !errors.Is(err, operations.ErrNotIsolated) {
			t.Fatalf("expected ErrNotIsolated for 0755 dir, got %v", err)
		}
	})

	t.Run("rejects parent symlink resolving inside forbidden live path", func(t *testing.T) {
		metaTarget, objTarget, _, _, _, _, isolation := newIsolatedTarget(t, f)
		tmp := t.TempDir()
		liveRoot := newPrivateDir(t, tmp, "live-parent")
		// Leaf directory inside liveRoot is a genuine empty 0700 dir, accessed via symlink parent.
		_ = newPrivateDir(t, liveRoot, "leaf")
		symParent := filepath.Join(tmp, "alias-parent")
		if err := os.Symlink(liveRoot, symParent); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		metaTarget.env.WorkspaceDir = filepath.Join(symParent, "leaf")
		isolation.ForbiddenLivePaths = append(isolation.ForbiddenLivePaths, liveRoot)
		if _, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget, objTarget, f.liveSrc, f.floor, isolation); !errors.Is(err, operations.ErrNotIsolated) {
			t.Fatalf("expected ErrNotIsolated for symlinked parent into live root, got %v", err)
		}
	})

	t.Run("rejects tampered manifest, tampered receipt, and unbound object workspace", func(t *testing.T) {
		metaTarget, objTarget, _, _, _, _, isolation := newIsolatedTarget(t, f)
		tampered := *point
		tampered.PolicyVersion = 999
		if _, err := f.coord.RestoreIntoIsolated(f.ctx, &tampered, metaTarget, objTarget, f.liveSrc, f.floor, isolation); !errors.Is(err, operations.ErrCorruptData) {
			t.Fatalf("expected ErrCorruptData on tampered manifest, got %v", err)
		}

		receipt, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget, objTarget, f.liveSrc, f.floor, isolation)
		if err != nil {
			t.Fatalf("RestoreIntoIsolated: %v", err)
		}
		badReceipt := *receipt
		badReceipt.VerifiedBlobs = 99
		promoter := &recordPromoter{}
		if _, err := f.coord.Promote(f.ctx, &badReceipt, point, metaTarget, objTarget, f.floor, isolation, promoter); !errors.Is(err, operations.ErrCorruptData) {
			t.Fatalf("expected ErrCorruptData on tampered receipt, got %v", err)
		}

		// Swapping ObjectTarget to a different workspace must fail environment binding.
		_, altObjTarget, _, _, _, _, _ := newIsolatedTarget(t, f)
		if _, err := f.coord.Promote(f.ctx, receipt, point, metaTarget, altObjTarget, f.floor, isolation, promoter); !errors.Is(err, operations.ErrNotIsolated) {
			t.Fatalf("expected ErrNotIsolated for swapped objTarget workspace, got %v", err)
		}
	})

	t.Run("rejects duplicate grant IDs and mismatched outbox publication at capture", func(t *testing.T) {
		fDup := newTestFixture(t, nil)
		fDup.metaSrc.snap.ActiveGrants = append(fDup.metaSrc.snap.ActiveGrants, fDup.metaSrc.snap.ActiveGrants[0])
		if _, err := fDup.coord.CaptureConsistencyPoint(fDup.ctx, "ckpt-dup-grant", fDup.repo, fDup.metaSrc, fDup.liveSrc); !errors.Is(err, operations.ErrCorruptData) {
			t.Fatalf("expected ErrCorruptData on duplicate GrantID, got %v", err)
		}

		fOut := newTestFixture(t, nil)
		fOut.metaSrc.snap.Outbox[0].Publication.ID = "wrong-pub-id"
		if _, err := fOut.coord.CaptureConsistencyPoint(fOut.ctx, "ckpt-bad-outbox", fOut.repo, fOut.metaSrc, fOut.liveSrc); !errors.Is(err, operations.ErrCorruptData) {
			t.Fatalf("expected ErrCorruptData on mismatched outbox publication, got %v", err)
		}
	})
}

func TestAuthorityBoundsUnknownOutcomeAndConcurrency(t *testing.T) {
	t.Run("authorizer denials fail closed", func(t *testing.T) {
		f := newTestFixture(t, nil)
		f.auth.denied[operations.OpCapture] = errors.New("denied")
		if _, err := f.coord.CaptureConsistencyPoint(f.ctx, "ckpt-auth", f.repo, f.metaSrc, f.liveSrc); !errors.Is(err, operations.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied on capture, got %v", err)
		}
		delete(f.auth.denied, operations.OpCapture)

		point, err := f.coord.CaptureConsistencyPoint(f.ctx, "ckpt-auth", f.repo, f.metaSrc, f.liveSrc)
		if err != nil {
			t.Fatalf("capture: %v", err)
		}
		metaTarget, objTarget, _, _, _, _, iso := newIsolatedTarget(t, f)
		f.auth.denied[operations.OpRestoreDrill] = errors.New("denied")
		if _, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget, objTarget, f.liveSrc, f.floor, iso); !errors.Is(err, operations.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied on restore, got %v", err)
		}
		delete(f.auth.denied, operations.OpRestoreDrill)

		receipt, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget, objTarget, f.liveSrc, f.floor, iso)
		if err != nil {
			t.Fatalf("restore: %v", err)
		}
		f.auth.denied[operations.OpPromote] = errors.New("denied")
		promoter := &recordPromoter{}
		if _, err := f.coord.Promote(f.ctx, receipt, point, metaTarget, objTarget, f.floor, iso, promoter); !errors.Is(err, operations.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied on promote, got %v", err)
		}
		if promoter.calls != 0 {
			t.Fatalf("promoter called despite denial")
		}
	})

	t.Run("bounded object traversal fails closed", func(t *testing.T) {
		f := newTestFixture(t, nil)
		lim := operations.DefaultLimits()
		lim.MaxReachableObjects = 1
		boundedCoord, err := operations.NewCoordinator(f.auth, f.clock, lim, nil)
		if err != nil {
			t.Fatalf("NewCoordinator: %v", err)
		}
		if _, err := boundedCoord.CaptureConsistencyPoint(f.ctx, "ckpt-bound", f.repo, f.metaSrc, f.liveSrc); !errors.Is(err, operations.ErrResourceExhausted) {
			t.Fatalf("expected ErrResourceExhausted, got %v", err)
		}
	})

	t.Run("ambiguous promote outcome returns ErrOutcomeUnknown and does not consume receipt", func(t *testing.T) {
		f := newTestFixture(t, nil)
		point, err := f.coord.CaptureConsistencyPoint(f.ctx, "ckpt-unknown", f.repo, f.metaSrc, f.liveSrc)
		if err != nil {
			t.Fatalf("capture: %v", err)
		}
		metaTarget, objTarget, _, _, _, _, iso := newIsolatedTarget(t, f)
		receipt, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget, objTarget, f.liveSrc, f.floor, iso)
		if err != nil {
			t.Fatalf("restore: %v", err)
		}

		promoter := &recordPromoter{err: operations.ErrOutcomeUnknown}
		_, err = f.coord.Promote(f.ctx, receipt, point, metaTarget, objTarget, f.floor, iso, promoter)
		if !errors.Is(err, operations.ErrPromotionBlocked) || !errors.Is(err, operations.ErrOutcomeUnknown) {
			t.Fatalf("expected ErrOutcomeUnknown, got %v", err)
		}
		// Retry with healthy promoter still allowed cleanly after ambiguous outcome.
		promoter.err = nil
		if _, err := f.coord.Promote(f.ctx, receipt, point, metaTarget, objTarget, f.floor, iso, promoter); err != nil {
			t.Fatalf("retry Promote after ErrOutcomeUnknown failed: %v", err)
		}
	})

	t.Run("concurrent restore drills safe under -race", func(t *testing.T) {
		f := newTestFixture(t, nil)
		point, err := f.coord.CaptureConsistencyPoint(f.ctx, "ckpt-race", f.repo, f.metaSrc, f.liveSrc)
		if err != nil {
			t.Fatalf("capture: %v", err)
		}
		const workers = 6
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				metaTarget, objTarget, _, _, _, _, iso := newIsolatedTarget(t, f)
				receipt, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget, objTarget, f.liveSrc, f.floor, iso)
				if err != nil {
					errs <- err
					return
				}
				promoter := &recordPromoter{}
				if _, err := f.coord.Promote(f.ctx, receipt, point, metaTarget, objTarget, f.floor, iso, promoter); err != nil {
					errs <- err
					return
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent drill/promote error: %v", err)
		}
	})

	t.Run("concurrent same-receipt Promote invokes promoter at most once", func(t *testing.T) {
		f := newTestFixture(t, nil)
		point, err := f.coord.CaptureConsistencyPoint(f.ctx, "ckpt-concurrent-promote", f.repo, f.metaSrc, f.liveSrc)
		if err != nil {
			t.Fatalf("capture: %v", err)
		}
		metaTarget, objTarget, _, _, _, _, iso := newIsolatedTarget(t, f)
		receipt, err := f.coord.RestoreIntoIsolated(f.ctx, point, metaTarget, objTarget, f.liveSrc, f.floor, iso)
		if err != nil {
			t.Fatalf("restore: %v", err)
		}

		bp := &blockingPromoter{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		const callers = 4
		var wg sync.WaitGroup
		results := make(chan error, callers)
		for i := 0; i < callers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, pErr := f.coord.Promote(f.ctx, receipt, point, metaTarget, objTarget, f.floor, iso, bp)
				results <- pErr
			}()
		}

		<-bp.entered
		close(bp.release)
		wg.Wait()
		close(results)

		successes, blocked := 0, 0
		for pErr := range results {
			if pErr == nil {
				successes++
			} else if errors.Is(pErr, operations.ErrPromotionBlocked) {
				blocked++
			} else {
				t.Fatalf("unexpected promote error: %v", pErr)
			}
		}
		if bp.Calls() != 1 || successes != 1 || blocked != callers-1 {
			t.Fatalf("expected calls=1 successes=1 blocked=%d; got calls=%d successes=%d blocked=%d", callers-1, bp.Calls(), successes, blocked)
		}
	})
}

type blockingPromoter struct {
	mu      sync.Mutex
	calls   int
	entered chan struct{}
	release chan struct{}
}

func (b *blockingPromoter) Promote(_ context.Context, _ *operations.RestoreDrillReceipt) error {
	b.mu.Lock()
	b.calls++
	first := b.calls == 1
	b.mu.Unlock()
	if first {
		close(b.entered)
	}
	<-b.release
	return nil
}

func (b *blockingPromoter) Calls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls
}
