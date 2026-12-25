package review_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/review"
	"canopy.local/canopy/internal/storage/metadata"
)

type revFileKey struct {
	rev  model.ChangesetID
	path string
}

type fakeThreadVerifier struct {
	mu   sync.Mutex
	pubs map[[16]byte]map[model.ChangesetID]metadata.Publication
}

func newFakeThreadVerifier() *fakeThreadVerifier {
	return &fakeThreadVerifier{pubs: make(map[[16]byte]map[model.ChangesetID]metadata.Publication)}
}

func (v *fakeThreadVerifier) seed(repo [16]byte, id model.ChangesetID) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.pubs[repo] == nil {
		v.pubs[repo] = make(map[model.ChangesetID]metadata.Publication)
	}
	v.pubs[repo][id] = metadata.Publication{
		Repository: repo,
		Changeset:  id,
		ID:         metadata.PublicationID(fmt.Sprintf("pub-%x", id.TypedID().Digest())),
		Event:      metadata.EventID(fmt.Sprintf("evt-%x", id.TypedID().Digest())),
	}
}

func (v *fakeThreadVerifier) GetPublication(_ context.Context, s metadata.Scope, id model.ChangesetID) (metadata.Publication, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if pub, ok := v.pubs[s.Repository][id]; ok {
		return pub, nil
	}
	return metadata.Publication{}, metadata.ErrNotFound
}

type fakeSourceReader struct {
	mu    sync.Mutex
	files map[revFileKey][]byte
}

func newFakeSourceReader() *fakeSourceReader {
	return &fakeSourceReader{files: make(map[revFileKey][]byte)}
}

func (r *fakeSourceReader) put(rev model.ChangesetID, path string, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.files[revFileKey{rev: rev, path: path}] = bytes.Clone(data)
}

func (r *fakeSourceReader) ReadRevisionFile(ctx context.Context, _ review.ThreadActor, rev model.ChangesetID, path []byte, maxBytes uint64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	data, ok := r.files[revFileKey{rev: rev, path: string(path)}]
	r.mu.Unlock()
	if !ok {
		return nil, metadata.ErrNotFound
	}
	if uint64(len(data)) > maxBytes {
		return nil, metadata.ErrResourceExhausted
	}
	return bytes.Clone(data), nil
}

func testChangesetID(t *testing.T, fill byte) model.ChangesetID {
	t.Helper()
	var digest [32]byte
	for i := range digest {
		digest[i] = fill
	}
	tid, err := model.NewTypedID(model.ChangesetKind, digest)
	if err != nil {
		t.Fatal(err)
	}
	id, err := model.NewChangesetID(tid)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

type threadTestEnv struct {
	repoID      [16]byte
	scope       authz.RepositoryScope
	audience    string
	now         time.Time
	alice       authz.Identity
	bob         authz.Identity
	outsider    authz.Identity
	repoEng     *authz.RepositoryPolicyEngine
	pathMu      sync.RWMutex
	pathEng     *authz.PathPolicyEngine
	verifier    *fakeThreadVerifier
	reader      *fakeSourceReader
	store       *review.ThreadStore
	clockMillis atomic.Int64
}

func newThreadTestEnv(t *testing.T) *threadTestEnv {
	t.Helper()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	repoID := [16]byte{7}
	scope := authz.RepositoryScope{TenantID: "tenant-1", RepositoryID: "repo-1"}
	audience := "canopy.review"
	aliceP := authz.PrincipalID{Issuer: "iss", Subject: "alice", Class: authz.Human}
	bobP := authz.PrincipalID{Issuer: "iss", Subject: "bob", Class: authz.Human}
	outP := authz.PrincipalID{Issuer: "iss", Subject: "outsider", Class: authz.Human}

	policy := authz.RepositoryPolicy{
		Scope:   scope,
		Version: 1,
		Roles: []authz.RepositoryRole{
			{Name: "dev", Allow: []authz.RepositoryCapability{
				authz.RepositoryRead, authz.RepositoryWrite,
				authz.RepositoryMetadataRead, authz.RepositoryHistoryRead,
			}},
			{Name: "admin", Allow: []authz.RepositoryCapability{
				authz.RepositoryRead, authz.RepositoryWrite, authz.RepositoryAdmin,
				authz.RepositoryMetadataRead, authz.RepositoryHistoryRead,
			}},
		},
		Members: []authz.RepositoryMember{
			{Principal: aliceP, Active: true, Roles: []string{"admin"}},
			{Principal: bobP, Active: true, Roles: []string{"dev"}},
		},
	}
	repoEng, err := authz.NewRepositoryPolicy(policy, audience, func() (time.Time, error) { return now, nil })
	if err != nil {
		t.Fatal(err)
	}
	pathEng, err := authz.NewPathPolicy(authz.PathPolicy{
		Scope:   scope,
		Version: 1,
		Rules: []authz.PathRule{
			{Principal: aliceP, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
			{Principal: bobP, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
			{Principal: bobP, Selector: authz.PathSelector{Path: []byte("secret")}, Deny: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
		},
	}, repoEng)
	if err != nil {
		t.Fatal(err)
	}

	env := &threadTestEnv{
		repoID:   repoID,
		scope:    scope,
		audience: audience,
		now:      now,
		alice:    authz.Identity{Principal: aliceP, Audience: audience, ExpiresAt: now.Add(time.Hour)},
		bob:      authz.Identity{Principal: bobP, Audience: audience, ExpiresAt: now.Add(time.Hour)},
		outsider: authz.Identity{Principal: outP, Audience: audience, ExpiresAt: now.Add(time.Hour)},
		repoEng:  repoEng,
		pathEng:  pathEng,
		verifier: newFakeThreadVerifier(),
		reader:   newFakeSourceReader(),
	}
	env.clockMillis.Store(now.UnixMilli())

	authorizer, err := review.NewPathEngineThreadAuthorizer(repoID, scope, func() *authz.PathPolicyEngine {
		env.pathMu.RLock()
		defer env.pathMu.RUnlock()
		return env.pathEng
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err := review.OpenThreadStore(authorizer, env.verifier, env.reader, func() (time.Time, error) {
		return time.UnixMilli(env.clockMillis.Add(1000)).UTC(), nil
	}, review.DefaultThreadStoreOptions())
	if err != nil {
		t.Fatal(err)
	}
	env.store = store
	return env
}

func (e *threadTestEnv) actor(id authz.Identity, ver uint64) review.ThreadActor {
	return review.ThreadActor{
		Repository:     e.repoID,
		Identity:       id,
		SessionBinding: []byte("sess-" + id.Principal.Subject),
		PolicyVersion:  ver,
	}
}

func TestThreadCreateReplyResolveAndPermissionNonDisclosure(t *testing.T) {
	ctx := context.Background()
	env := newThreadTestEnv(t)
	alice := env.actor(env.alice, 1)
	bob := env.actor(env.bob, 1)
	outsider := env.actor(env.outsider, 1)

	baseRev := testChangesetID(t, 1)
	ps1Rev := testChangesetID(t, 2)
	env.verifier.seed(env.repoID, baseRev)
	env.verifier.seed(env.repoID, ps1Rev)

	env.reader.put(baseRev, "public/main.go", []byte("package main\nfunc old() {}\n"))
	env.reader.put(ps1Rev, "public/main.go", []byte("package main\nfunc main() {\n\tprintln(1)\n}\n"))
	env.reader.put(ps1Rev, "secret/key.go", []byte("package secret\nconst k = 1\n"))
	env.reader.put(ps1Rev, "public/bin.dat", []byte("abc\x00def\n"))
	env.reader.put(ps1Rev, "public/empty.txt", []byte(""))

	_, err := env.store.RegisterPatchset(ctx, review.RegisterThreadPatchsetInput{
		Actor: alice,
		Patchset: review.ThreadPatchset{
			ChangeRequestID: "cr-1",
			PatchsetID:      "ps-1",
			Ordinal:         1,
			Source:          ps1Rev,
			HasBase:         true,
			Base:            baseRev,
		},
		MutationKey: "reg-ps-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	// C1: Attach thread to exact patchset and line range on SideHead, verifying defensive copy.
	pathBuf := []byte("public/main.go")
	bodyBuf := []byte("check line 2..3")
	trHead, err := env.store.CreateThread(ctx, review.CreateThreadInput{
		Actor:           bob,
		ThreadID:        "th-head",
		CommentID:       "c-1",
		ChangeRequestID: "cr-1",
		PatchsetID:      "ps-1",
		Side:            review.SideHead,
		Path:            pathBuf,
		Range:           review.LineRange{StartLine: 2, EndLine: 3},
		Body:            bodyBuf,
		MutationKey:     "create-th-head",
	})
	if err != nil {
		t.Fatal(err)
	}
	pathBuf[0] = 'X'
	bodyBuf[0] = 'Y'
	if string(trHead.Anchor.Path) != "public/main.go" || string(trHead.Comments[0].Body) != "check line 2..3" ||
		trHead.Anchor.PatchsetID != "ps-1" || trHead.Anchor.Ordinal != 1 || trHead.Anchor.Source != ps1Rev ||
		trHead.Anchor.LineHash == ([32]byte{}) || trHead.Version != 0 || trHead.Resolved {
		t.Fatalf("unexpected created thread: %+v", trHead)
	}

	// Attach thread to SideBase (binds Anchor.Source to baseRev).
	trBase, err := env.store.CreateThread(ctx, review.CreateThreadInput{
		Actor:           bob,
		ThreadID:        "th-base",
		CommentID:       "c-base-1",
		ChangeRequestID: "cr-1",
		PatchsetID:      "ps-1",
		Side:            review.SideBase,
		Path:            []byte("public/main.go"),
		Range:           review.LineRange{StartLine: 2, EndLine: 2},
		Body:            []byte("base line 2"),
		MutationKey:     "create-th-base",
	})
	if err != nil || trBase.Anchor.Source != baseRev || trBase.Anchor.Side != review.SideBase {
		t.Fatalf("SideBase CreateThread = (%+v, %v)", trBase, err)
	}

	// Invalid line ranges, empty file, binary NUL file, and missing file must fail closed.
	badAnchors := []struct {
		name  string
		path  string
		lines review.LineRange
		want  error
	}{
		{"zero start", "public/main.go", review.LineRange{StartLine: 0, EndLine: 1}, review.ErrThreadAnchorInvalid},
		{"inverted range", "public/main.go", review.LineRange{StartLine: 3, EndLine: 2}, review.ErrThreadAnchorInvalid},
		{"out of bounds", "public/main.go", review.LineRange{StartLine: 4, EndLine: 5}, review.ErrThreadAnchorInvalid},
		{"empty file", "public/empty.txt", review.LineRange{StartLine: 1, EndLine: 1}, review.ErrThreadAnchorInvalid},
		{"binary file", "public/bin.dat", review.LineRange{StartLine: 1, EndLine: 1}, review.ErrThreadAnchorInvalid},
		{"missing file", "public/none.go", review.LineRange{StartLine: 1, EndLine: 1}, metadata.ErrNotFound},
	}
	for i, tc := range badAnchors {
		_, err := env.store.CreateThread(ctx, review.CreateThreadInput{
			Actor:           alice,
			ThreadID:        fmt.Sprintf("bad-%d", i),
			CommentID:       fmt.Sprintf("bad-c-%d", i),
			ChangeRequestID: "cr-1",
			PatchsetID:      "ps-1",
			Side:            review.SideHead,
			Path:            []byte(tc.path),
			Range:           tc.lines,
			Body:            []byte("comment"),
			MutationKey:     fmt.Sprintf("mut-bad-%d", i),
		})
		if !errors.Is(err, tc.want) {
			t.Fatalf("%s: got %v, want errors.Is(_, %v)", tc.name, err, tc.want)
		}
	}

	// Alice creates a thread on secret/key.go. Bob is denied on secret/ and must not see or mutate it.
	_, err = env.store.CreateThread(ctx, review.CreateThreadInput{
		Actor:           alice,
		ThreadID:        "th-secret",
		CommentID:       "c-sec-1",
		ChangeRequestID: "cr-1",
		PatchsetID:      "ps-1",
		Side:            review.SideHead,
		Path:            []byte("secret/key.go"),
		Range:           review.LineRange{StartLine: 1, EndLine: 2},
		Body:            []byte("secret note"),
		MutationKey:     "create-th-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.CreateThread(ctx, review.CreateThreadInput{
		Actor:           bob,
		ThreadID:        "th-bob-secret",
		CommentID:       "c-bob-sec",
		ChangeRequestID: "cr-1",
		PatchsetID:      "ps-1",
		Side:            review.SideHead,
		Path:            []byte("secret/key.go"),
		Range:           review.LineRange{StartLine: 1, EndLine: 1},
		Body:            []byte("denied"),
		MutationKey:     "create-bob-secret",
	}); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("bob created thread on secret path: %v", err)
	}

	// Bob probing th-secret directly gets ErrNotFound (same as nonexistent thread ID).
	if _, err := env.store.GetThread(ctx, bob, "th-secret"); !errors.Is(err, metadata.ErrNotFound) {
		t.Fatalf("bob GetThread(th-secret) = %v, want ErrNotFound", err)
	}
	if _, err := env.store.GetThread(ctx, bob, "th-does-not-exist"); !errors.Is(err, metadata.ErrNotFound) {
		t.Fatalf("bob GetThread(missing) = %v, want ErrNotFound", err)
	}
	if _, err := env.store.ReplyThread(ctx, review.ReplyThreadInput{
		Actor: bob, ThreadID: "th-secret", CommentID: "c-hack", Body: []byte("hi"), MutationKey: "reply-sec",
	}); !errors.Is(err, metadata.ErrNotFound) {
		t.Fatalf("bob ReplyThread(th-secret) = %v, want ErrNotFound", err)
	}
	if _, err := env.store.SetThreadResolution(ctx, review.SetThreadResolutionInput{
		Actor: bob, ThreadID: "th-secret", ExpectedVersion: 99, Resolved: true, MutationKey: "res-sec",
	}); !errors.Is(err, metadata.ErrNotFound) {
		t.Fatalf("bob SetThreadResolution(th-secret) = %v, want ErrNotFound (no version oracle)", err)
	}
	if _, err := env.store.GetThread(ctx, outsider, "th-head"); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("outsider GetThread = %v, want ErrPermissionDenied", err)
	}

	// Bob lists threads: th-secret must be filtered out; Alice sees all 3.
	bobPage, _, err := env.store.ProjectThreadsForPatchset(ctx, bob, "cr-1", review.ThreadQuery{
		TargetPatchsetID: "ps-1", Limit: 10,
	})
	if err != nil || len(bobPage) != 2 {
		t.Fatalf("bob ProjectThreads = (%d, %v), want 2", len(bobPage), err)
	}
	for _, p := range bobPage {
		if p.Thread.ThreadID == "th-secret" {
			t.Fatal("secret thread leaked to bob")
		}
	}
	alicePage, _, err := env.store.ProjectThreadsForPatchset(ctx, alice, "cr-1", review.ThreadQuery{
		TargetPatchsetID: "ps-1", Limit: 10,
	})
	if err != nil || len(alicePage) != 3 {
		t.Fatalf("alice ProjectThreads = (%d, %v), want 3", len(alicePage), err)
	}

	// Reply and Resolve with optimistic CAS + idempotency.
	replied, err := env.store.ReplyThread(ctx, review.ReplyThreadInput{
		Actor: bob, ThreadID: "th-head", CommentID: "c-2", Body: []byte("reply body"), MutationKey: "reply-1",
	})
	if err != nil || len(replied.Comments) != 2 || replied.Version != 1 {
		t.Fatalf("ReplyThread = (%+v, %v)", replied, err)
	}
	// Duplicate CommentID with new mutation key conflicts.
	if _, err := env.store.ReplyThread(ctx, review.ReplyThreadInput{
		Actor: bob, ThreadID: "th-head", CommentID: "c-2", Body: []byte("dup"), MutationKey: "reply-2",
	}); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("duplicate CommentID = %v, want ErrConflict", err)
	}
	// Stale ExpectedVersion=0 fails with ErrThreadVersionConflict; matching ExpectedVersion=1 resolves.
	if _, err := env.store.SetThreadResolution(ctx, review.SetThreadResolutionInput{
		Actor: bob, ThreadID: "th-head", ExpectedVersion: 0, Resolved: true, MutationKey: "res-stale",
	}); !errors.Is(err, review.ErrThreadVersionConflict) {
		t.Fatalf("stale resolve = %v, want ErrThreadVersionConflict", err)
	}
	resolved, err := env.store.SetThreadResolution(ctx, review.SetThreadResolutionInput{
		Actor: bob, ThreadID: "th-head", ExpectedVersion: 1, Resolved: true, MutationKey: "res-1",
	})
	if err != nil || !resolved.Resolved || resolved.Version != 2 {
		t.Fatalf("SetThreadResolution = (%+v, %v)", resolved, err)
	}
	// Idempotent replay of resolution returns version 2; conflicting reuse fails ErrConflict.
	replayedRes, err := env.store.SetThreadResolution(ctx, review.SetThreadResolutionInput{
		Actor: bob, ThreadID: "th-head", ExpectedVersion: 1, Resolved: true, MutationKey: "res-1",
	})
	if err != nil || replayedRes.Version != 2 || !replayedRes.Resolved {
		t.Fatalf("replay resolve = (%+v, %v)", replayedRes, err)
	}
	if _, err := env.store.SetThreadResolution(ctx, review.SetThreadResolutionInput{
		Actor: bob, ThreadID: "th-head", ExpectedVersion: 2, Resolved: false, MutationKey: "res-1",
	}); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("reused resolution key = %v, want ErrConflict", err)
	}

	// Policy version bump invalidates stale actor policy version.
	if err := env.repoEng.Update(ctx, env.alice, env.scope, 1, authz.RepositoryPolicy{
		Scope:   env.scope,
		Version: 2,
		Roles: []authz.RepositoryRole{{Name: "dev", Allow: []authz.RepositoryCapability{
			authz.RepositoryRead, authz.RepositoryWrite, authz.RepositoryMetadataRead, authz.RepositoryHistoryRead,
		}}},
		Members: []authz.RepositoryMember{
			{Principal: env.alice.Principal, Active: true, Roles: []string{"dev"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.GetThread(ctx, bob, "th-head"); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("stale policy version GetThread = %v, want ErrPermissionDenied", err)
	}
}

func TestNewPatchsetPreservesHistoricalAnchorsWithoutFalseApplicability(t *testing.T) {
	ctx := context.Background()
	env := newThreadTestEnv(t)
	alice := env.actor(env.alice, 1)

	base1 := testChangesetID(t, 10)
	ps1Rev := testChangesetID(t, 11)
	ps2Rev := testChangesetID(t, 12)
	for _, id := range []model.ChangesetID{base1, ps1Rev, ps2Rev} {
		env.verifier.seed(env.repoID, id)
	}

	// Seed ps-1 files.
	env.reader.put(base1, "public/base.go", []byte("base line 1\nbase line 2\n"))
	env.reader.put(ps1Rev, "public/unchanged.go", []byte("u1\nu2\nu3\n"))
	env.reader.put(ps1Rev, "public/tail_edited.go", []byte("t1\nt2\nt3\nt4\nt5\n"))
	env.reader.put(ps1Rev, "public/shifted.go", []byte("s1\ns2\ns3\n"))
	env.reader.put(ps1Rev, "public/edited.go", []byte("e1\ne2\ne3\n"))
	env.reader.put(ps1Rev, "public/deleted.go", []byte("d1\nd2\n"))
	env.reader.put(ps1Rev, "public/became_binary.txt", []byte("b1\nb2\n"))

	// Seed ps-2 files.
	env.reader.put(ps2Rev, "public/unchanged.go", []byte("u1\nu2\nu3\n"))
	env.reader.put(ps2Rev, "public/tail_edited.go", []byte("t1\nt2\nt3\nt4-changed\nt5\n"))
	env.reader.put(ps2Rev, "public/shifted.go", []byte("inserted\ns1\ns2\ns3\n"))
	env.reader.put(ps2Rev, "public/edited.go", []byte("e1\ne2-edited\ne3\n"))
	env.reader.put(ps2Rev, "public/became_binary.txt", []byte("b1\x00b2\n"))
	env.reader.put(ps2Rev, "public/new_only.go", []byte("n1\nn2\n"))

	if _, err := env.store.RegisterPatchset(ctx, review.RegisterThreadPatchsetInput{
		Actor: alice,
		Patchset: review.ThreadPatchset{
			ChangeRequestID: "cr-proj", PatchsetID: "ps-1", Ordinal: 1, Source: ps1Rev, HasBase: true, Base: base1,
		},
		MutationKey: "reg-1",
	}); err != nil {
		t.Fatal(err)
	}

	ps1Threads := []struct {
		id, path string
		side     review.LineSide
		r        review.LineRange
	}{
		{"t-1-unchanged", "public/unchanged.go", review.SideHead, review.LineRange{StartLine: 2, EndLine: 3}},
		{"t-2-tail", "public/tail_edited.go", review.SideHead, review.LineRange{StartLine: 2, EndLine: 3}},
		{"t-3-shifted", "public/shifted.go", review.SideHead, review.LineRange{StartLine: 2, EndLine: 3}},
		{"t-4-edited", "public/edited.go", review.SideHead, review.LineRange{StartLine: 2, EndLine: 3}},
		{"t-5-deleted", "public/deleted.go", review.SideHead, review.LineRange{StartLine: 1, EndLine: 2}},
		{"t-6-binary", "public/became_binary.txt", review.SideHead, review.LineRange{StartLine: 1, EndLine: 2}},
		{"t-7-base", "public/base.go", review.SideBase, review.LineRange{StartLine: 1, EndLine: 2}},
	}
	originals := make(map[string]review.ThreadAnchor, len(ps1Threads))
	for _, tc := range ps1Threads {
		tr, err := env.store.CreateThread(ctx, review.CreateThreadInput{
			Actor:           alice,
			ThreadID:        tc.id,
			CommentID:       "c-" + tc.id,
			ChangeRequestID: "cr-proj",
			PatchsetID:      "ps-1",
			Side:            tc.side,
			Path:            []byte(tc.path),
			Range:           tc.r,
			Body:            []byte("comment on " + tc.id),
			MutationKey:     "mk-" + tc.id,
		})
		if err != nil {
			t.Fatal(tc.id, err)
		}
		originals[tc.id] = tr.Anchor
	}

	// Register ps-2 (with HasBase: false so t-7-base also tests missing base side on newer patchset).
	if _, err := env.store.RegisterPatchset(ctx, review.RegisterThreadPatchsetInput{
		Actor: alice,
		Patchset: review.ThreadPatchset{
			ChangeRequestID: "cr-proj", PatchsetID: "ps-2", Ordinal: 2, Source: ps2Rev, HasBase: false,
		},
		MutationKey: "reg-2",
	}); err != nil {
		t.Fatal(err)
	}
	// Create a thread directly on ps-2 to verify reverse-projection onto ps-1 does not claim applicability.
	ps2Thread, err := env.store.CreateThread(ctx, review.CreateThreadInput{
		Actor:           alice,
		ThreadID:        "t-8-ps2",
		CommentID:       "c-t-8",
		ChangeRequestID: "cr-proj",
		PatchsetID:      "ps-2",
		Side:            review.SideHead,
		Path:            []byte("public/new_only.go"),
		Range:           review.LineRange{StartLine: 1, EndLine: 2},
		Body:            []byte("ps-2 comment"),
		MutationKey:     "mk-t-8",
	})
	if err != nil {
		t.Fatal(err)
	}
	originals[ps2Thread.ThreadID] = ps2Thread.Anchor

	// Without VerifyApplicability, historical ps-1 threads MUST NOT falsely claim applicability on ps-2.
	unverified, _, err := env.store.ProjectThreadsForPatchset(ctx, alice, "cr-proj", review.ThreadQuery{
		TargetPatchsetID:    "ps-2",
		VerifyApplicability: false,
		Limit:               20,
	})
	if err != nil || len(unverified) != 8 {
		t.Fatalf("unverified projection = (%d, %v)", len(unverified), err)
	}
	for _, p := range unverified {
		if p.Thread.ThreadID == "t-8-ps2" {
			if p.Applicability != review.ApplicabilityExact || !p.Applicable {
				t.Fatalf("t-8-ps2 on ps-2 = (%v, %v)", p.Applicability, p.Applicable)
			}
			continue
		}
		if p.Applicability != review.ApplicabilityHistorical || p.Applicable {
			t.Fatalf("unverified %s falsely claimed applicability on ps-2: (%v, %v)", p.Thread.ThreadID, p.Applicability, p.Applicable)
		}
	}

	// With VerifyApplicability=true on ps-2: preserve original anchors and classify accurately.
	verifiedPS2, _, err := env.store.ProjectThreadsForPatchset(ctx, alice, "cr-proj", review.ThreadQuery{
		TargetPatchsetID:    "ps-2",
		VerifyApplicability: true,
		Limit:               20,
	})
	if err != nil || len(verifiedPS2) != 8 {
		t.Fatalf("verified ps-2 projection = (%d, %v)", len(verifiedPS2), err)
	}
	wantPS2 := map[string]struct {
		app review.AnchorApplicability
		ok  bool
	}{
		"t-1-unchanged": {review.ApplicabilityUnchanged, true},
		"t-2-tail":      {review.ApplicabilityUnchanged, true},
		"t-3-shifted":   {review.ApplicabilityOutdated, false},
		"t-4-edited":    {review.ApplicabilityOutdated, false},
		"t-5-deleted":   {review.ApplicabilityOutdated, false},
		"t-6-binary":    {review.ApplicabilityHistorical, false},
		"t-7-base":      {review.ApplicabilityOutdated, false},
		"t-8-ps2":       {review.ApplicabilityExact, true},
	}
	for _, p := range verifiedPS2 {
		want := wantPS2[p.Thread.ThreadID]
		if p.Applicability != want.app || p.Applicable != want.ok {
			t.Fatalf("ps-2 %s = (%v, %v), want (%v, %v)", p.Thread.ThreadID, p.Applicability, p.Applicable, want.app, want.ok)
		}
		orig := originals[p.Thread.ThreadID]
		if p.Thread.Anchor.PatchsetID != orig.PatchsetID ||
			p.Thread.Anchor.Ordinal != orig.Ordinal ||
			p.Thread.Anchor.Source != orig.Source ||
			p.Thread.Anchor.Range != orig.Range ||
			p.Thread.Anchor.LineHash != orig.LineHash ||
			!bytes.Equal(p.Thread.Anchor.Path, orig.Path) {
			t.Fatalf("historical anchor mutated for %s: got %+v, want %+v", p.Thread.ThreadID, p.Thread.Anchor, orig)
		}
	}

	// Projecting back onto ps-1 marks ps-1 threads Exact and ps-2 thread Historical (Applicable=false).
	verifiedPS1, _, err := env.store.ProjectThreadsForPatchset(ctx, alice, "cr-proj", review.ThreadQuery{
		TargetPatchsetID:    "ps-1",
		VerifyApplicability: true,
		Limit:               20,
	})
	if err != nil || len(verifiedPS1) != 8 {
		t.Fatalf("verified ps-1 projection = (%d, %v)", len(verifiedPS1), err)
	}
	for _, p := range verifiedPS1 {
		if p.Thread.ThreadID == "t-8-ps2" {
			if p.Applicability != review.ApplicabilityHistorical || p.Applicable {
				t.Fatalf("ps-2 thread on ps-1 = (%v, %v)", p.Applicability, p.Applicable)
			}
		} else if p.Applicability != review.ApplicabilityExact || !p.Applicable {
			t.Fatalf("ps-1 thread %s on ps-1 = (%v, %v)", p.Thread.ThreadID, p.Applicability, p.Applicable)
		}
	}
}

func TestThreadPaginationConcurrencyAndBounds(t *testing.T) {
	ctx := context.Background()
	env := newThreadTestEnv(t)
	alice := env.actor(env.alice, 1)
	ps1 := testChangesetID(t, 20)
	env.verifier.seed(env.repoID, ps1)
	env.reader.put(ps1, "public/f.go", []byte("l1\nl2\nl3\nl4\n"))

	if _, err := env.store.RegisterPatchset(ctx, review.RegisterThreadPatchsetInput{
		Actor:       alice,
		Patchset:    review.ThreadPatchset{ChangeRequestID: "cr-race", PatchsetID: "ps-1", Ordinal: 1, Source: ps1},
		MutationKey: "reg-race",
	}); err != nil {
		t.Fatal(err)
	}

	// Concurrent CreateThread calls with distinct IDs, plus concurrent reads.
	const workers = 12
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tid := fmt.Sprintf("th-%02d", idx)
			if _, err := env.store.CreateThread(ctx, review.CreateThreadInput{
				Actor:           alice,
				ThreadID:        tid,
				CommentID:       fmt.Sprintf("c-%02d", idx),
				ChangeRequestID: "cr-race",
				PatchsetID:      "ps-1",
				Side:            review.SideHead,
				Path:            []byte("public/f.go"),
				Range:           review.LineRange{StartLine: 1, EndLine: 2},
				Body:            []byte("concurrent"),
				MutationKey:     "mk-" + tid,
			}); err != nil {
				t.Errorf("worker %d CreateThread: %v", idx, err)
			}
			_, _, _ = env.store.ProjectThreadsForPatchset(ctx, alice, "cr-race", review.ThreadQuery{
				TargetPatchsetID: "ps-1", VerifyApplicability: true, Limit: 4,
			})
		}(i)
	}
	wg.Wait()

	// Paginate through all 12 threads in deterministic pages of 5.
	var collected []string
	cursor := ""
	for {
		page, next, err := env.store.ProjectThreadsForPatchset(ctx, alice, "cr-race", review.ThreadQuery{
			TargetPatchsetID: "ps-1", Cursor: cursor, Limit: 5,
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range page {
			collected = append(collected, item.Thread.ThreadID)
		}
		if next == "" {
			break
		}
		cursor = next
	}
	if len(collected) != workers {
		t.Fatalf("paginated count = %d, want %d (%v)", len(collected), workers, collected)
	}

	// OpenThreadStore rejects nil dependencies and out-of-range options.
	if _, err := review.OpenThreadStore(nil, env.verifier, env.reader, func() (time.Time, error) { return env.now, nil }, review.DefaultThreadStoreOptions()); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatal(err)
	}
	badOpts := review.DefaultThreadStoreOptions()
	badOpts.MaxDiffLines = 500001
	if _, err := review.OpenThreadStore(&review.PathEngineThreadAuthorizer{}, env.verifier, env.reader, func() (time.Time, error) { return env.now, nil }, badOpts); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatal(err)
	}
}
