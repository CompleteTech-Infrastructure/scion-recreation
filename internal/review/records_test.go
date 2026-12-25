package review

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

type testAuthorizer struct {
	mu           sync.Mutex
	deny         map[Action]bool
	hiddenSource map[model.ChangesetID]bool
	version      uint64
}

func (a *testAuthorizer) Authorize(ctx context.Context, scope RequestScope, action Action, src, _ *SourceRevision) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.version != scope.PolicyVersion {
		return ErrPermissionDenied
	}
	if a.deny[action] {
		return ErrPermissionDenied
	}
	if src != nil && a.hiddenSource[src.Changeset] {
		return ErrPermissionDenied
	}
	return nil
}

type testPublicationStore struct {
	mu   sync.Mutex
	pubs map[[16]byte]map[model.ChangesetID]metadata.Publication
}

func newTestPublicationStore() *testPublicationStore {
	return &testPublicationStore{pubs: make(map[[16]byte]map[model.ChangesetID]metadata.Publication)}
}

func (p *testPublicationStore) add(repo [16]byte, tag byte, pubID metadata.PublicationID) model.ChangesetID {
	sum := sha256.Sum256(append([]byte{tag}, repo[:]...))
	tid, err := model.NewTypedID(model.ChangesetKind, sum)
	if err != nil {
		panic(err)
	}
	id, err := model.NewChangesetID(tid)
	if err != nil {
		panic(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pubs[repo] == nil {
		p.pubs[repo] = make(map[model.ChangesetID]metadata.Publication)
	}
	p.pubs[repo][id] = metadata.Publication{
		Repository: repo,
		Changeset:  id,
		ID:         pubID,
		Event:      metadata.EventID("ev-" + string(pubID)),
	}
	return id
}

func (p *testPublicationStore) GetPublication(ctx context.Context, scope metadata.Scope, id model.ChangesetID) (metadata.Publication, error) {
	if err := ctx.Err(); err != nil {
		return metadata.Publication{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	m := p.pubs[scope.Repository]
	if m == nil {
		return metadata.Publication{}, ErrNotFound
	}
	pub, ok := m[id]
	if !ok {
		return metadata.Publication{}, ErrNotFound
	}
	return pub, nil
}

func testScope(repo [16]byte, subject string, policyVer uint64) RequestScope {
	return RequestScope{
		Repository: repo,
		Identity: authz.Identity{
			Principal: authz.PrincipalID{Issuer: "issuer-A", Subject: subject, Class: authz.Human},
			Audience:  "authority",
		},
		SessionBinding: []byte("sess-" + subject),
		PolicyVersion:  policyVer,
	}
}

func newTestStore(t *testing.T, opts StoreOptions) (*RecordStore, *testAuthorizer, *testPublicationStore, *atomic.Int64) {
	t.Helper()
	auth := &testAuthorizer{deny: make(map[Action]bool)}
	pubs := newTestPublicationStore()
	now := &atomic.Int64{}
	now.Store(1700000000000)
	s, err := OpenRecordStore(auth, pubs, func() (time.Time, error) {
		return time.UnixMilli(now.Add(1)), nil
	}, opts)
	if err != nil {
		t.Fatal(err)
	}
	return s, auth, pubs, now
}

func TestRecordStoreValidationAndLifecycle(t *testing.T) {
	s, _, pubs, _ := newTestStore(t, DefaultStoreOptions())
	repoA := [16]byte{1}
	repoB := [16]byte{2}
	cs0 := pubs.add(repoA, 1, "pub-0")
	base0 := pubs.add(repoA, 2, "pub-base0")
	cs1 := pubs.add(repoA, 3, "pub-1")
	base1 := pubs.add(repoA, 4, "pub-base1")
	csB := pubs.add(repoB, 1, "pub-B")

	scopeA := testScope(repoA, "alice", 0)
	scopeB := testScope(repoB, "alice", 0)

	// Binary raw bytes preserved losslessly; caller buffers must not alias store.
	title := []byte("title\x00\xff")
	desc := []byte("desc\x00\xfe")
	rel := [][]byte{{0x01, 0xff}, []byte("issue-43")}
	cr, err := s.CreateChangeRequest(context.Background(), CreateChangeRequestInput{
		Scope:           scopeA,
		ChangeRequestID: "cr-1",
		PatchsetID:      "ps-1",
		Title:           title,
		Description:     desc,
		Source:          SourceRevision{Repository: repoA, Changeset: cs0},
		HasBase:         true,
		Base:            SourceRevision{Repository: repoA, Changeset: base0},
		RelatedWork:     rel,
		MutationKey:     "k-create-1",
	})
	if err != nil {
		t.Fatalf("CreateChangeRequest: %v", err)
	}
	title[0] = 'X'
	desc[0] = 'Y'
	rel[0][0] = 0x99
	if cr.Version != 0 || cr.CurrentPatchset.Identity.Ordinal != 0 || !bytes.Equal(cr.Title, []byte("title\x00\xff")) {
		t.Fatalf("unexpected initial CR: %+v", cr)
	}

	gotCR, err := s.GetChangeRequest(context.Background(), scopeA, "cr-1")
	if err != nil || !bytes.Equal(gotCR.Title, []byte("title\x00\xff")) || !bytes.Equal(gotCR.Description, []byte("desc\x00\xfe")) || !bytes.Equal(gotCR.RelatedWork[0], []byte{0x01, 0xff}) {
		t.Fatalf("GetChangeRequest aliasing or mismatch: %+v err=%v", gotCR, err)
	}
	gotCR.Title[0] = 'Z'
	gotCR2, err := s.GetChangeRequest(context.Background(), scopeA, "cr-1")
	if err != nil || !bytes.Equal(gotCR2.Title, []byte("title\x00\xff")) {
		t.Fatalf("caller mutation leaked into stored CR: %+v", gotCR2)
	}

	// UpdateChangeRequest enforces ExpectedVersion and preserves CurrentPatchset.
	updatedCR, err := s.UpdateChangeRequest(context.Background(), UpdateChangeRequestInput{
		Scope:           scopeA,
		ChangeRequestID: "cr-1",
		ExpectedVersion: 0,
		Title:           []byte("title-v1"),
		Description:     []byte("desc-v1"),
		RelatedWork:     [][]byte{[]byte("ref-1")},
		MutationKey:     "k-upd-1",
	})
	if err != nil || updatedCR.Version != 1 || updatedCR.CurrentPatchset.Identity.PatchsetID != "ps-1" {
		t.Fatalf("UpdateChangeRequest: %+v err=%v", updatedCR, err)
	}
	// Stale ExpectedVersion fails cleanly.
	if _, err := s.UpdateChangeRequest(context.Background(), UpdateChangeRequestInput{
		Scope:           scopeA,
		ChangeRequestID: "cr-1",
		ExpectedVersion: 0,
		Title:           []byte("stale"),
		MutationKey:     "k-upd-stale",
	}); !errors.Is(err, ErrVersionConflict) || !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}

	// AddPatchset advances Version & Ordinal while keeping ps-1 immutable.
	ps2, err := s.AddPatchset(context.Background(), AddPatchsetInput{
		Scope:           scopeA,
		ChangeRequestID: "cr-1",
		PatchsetID:      "ps-2",
		ExpectedVersion: 1,
		Source:          SourceRevision{Repository: repoA, Changeset: cs1},
		HasBase:         true,
		Base:            SourceRevision{Repository: repoA, Changeset: base1},
		MutationKey:     "k-addps-2",
	})
	if err != nil || ps2.Identity.Ordinal != 1 || ps2.Source.Changeset != cs1 {
		t.Fatalf("AddPatchset: %+v err=%v", ps2, err)
	}
	psList, next, err := s.ListPatchsets(context.Background(), scopeA, "cr-1", ListQuery{Limit: 1})
	if err != nil || len(psList) != 1 || psList[0].Identity.PatchsetID != "ps-1" || next != "ps-1" {
		t.Fatalf("ListPatchsets page 1: %+v next=%q err=%v", psList, next, err)
	}
	psList2, next2, err := s.ListPatchsets(context.Background(), scopeA, "cr-1", ListQuery{Cursor: next, Limit: 10})
	if err != nil || len(psList2) != 1 || psList2[0].Identity.PatchsetID != "ps-2" || next2 != "" {
		t.Fatalf("ListPatchsets page 2: %+v next=%q err=%v", psList2, next2, err)
	}

	// Threads & approvals linked strictly to patchset source/base/policy.
	tr, err := s.AddThread(context.Background(), AddThreadInput{
		Scope:    scopeA,
		ThreadID: "th-1",
		Patchset: psList[0].Identity,
		Anchor: RangeAnchor{
			Source:           SourceRevision{Repository: repoA, Changeset: cs0},
			Path:             []byte("dir/file.go"),
			StartLine:        2,
			EndLineExclusive: 5,
		},
		Comment:     []byte("check bounds"),
		MutationKey: "k-th-1",
	})
	if err != nil || tr.Version != 0 || tr.Resolved {
		t.Fatalf("AddThread: %+v err=%v", tr, err)
	}
	tr1, err := s.ResolveThread(context.Background(), ResolveThreadInput{
		Scope:           scopeA,
		ThreadID:        "th-1",
		ExpectedVersion: 0,
		Resolved:        true,
		MutationKey:     "k-res-1",
	})
	if err != nil || tr1.Version != 1 || !tr1.Resolved {
		t.Fatalf("ResolveThread: %+v err=%v", tr1, err)
	}
	if _, err := s.ResolveThread(context.Background(), ResolveThreadInput{
		Scope:           scopeA,
		ThreadID:        "th-1",
		ExpectedVersion: 0,
		Resolved:        false,
		MutationKey:     "k-res-stale",
	}); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("stale ResolveThread got %v", err)
	}

	ar, err := s.RecordApproval(context.Background(), RecordApprovalInput{
		Scope:      scopeA,
		ApprovalID: "ap-1",
		Subject: ApprovalSubject{
			Patchset:      ps2.Identity,
			Source:        ps2.Source,
			Policy:        PolicyIdentity{Repository: repoA, PolicyVersion: 0},
			HasTargetBase: true,
			TargetBase:    ps2.Base,
		},
		Decision:    DecisionApprove,
		MutationKey: "k-ap-1",
	})
	if err != nil || ar.Decision != DecisionApprove {
		t.Fatalf("RecordApproval: %+v err=%v", ar, err)
	}

	pubRec, err := s.RecordPublication(context.Background(), RecordPublicationInput{
		Scope:         scopeA,
		PublicationID: "pub-1",
		Source:        SourceRevision{Repository: repoA, Changeset: cs1},
		MutationKey:   "k-pub-1",
	})
	if err != nil || pubRec.PublicationID != "pub-1" {
		t.Fatalf("RecordPublication: %+v err=%v", pubRec, err)
	}
	gotPub, err := s.GetPublication(context.Background(), scopeA, "pub-1")
	if err != nil || gotPub.Source.Changeset != cs1 {
		t.Fatalf("GetPublication: %+v err=%v", gotPub, err)
	}
	threads, thNext, err := s.ListThreads(context.Background(), scopeA, "cr-1", ListQuery{PatchsetID: "ps-1", Limit: 10})
	if err != nil || thNext != "" || len(threads) != 1 || !threads[0].Resolved || threads[0].ThreadID != "th-1" {
		t.Fatalf("ListThreads: %+v next=%q err=%v", threads, thNext, err)
	}
	approvals, apNext, err := s.ListApprovals(context.Background(), scopeA, "cr-1", ListQuery{PatchsetID: "ps-2", Limit: 10})
	if err != nil || apNext != "" || len(approvals) != 1 || approvals[0].ApprovalID != "ap-1" {
		t.Fatalf("ListApprovals: %+v next=%q err=%v", approvals, apNext, err)
	}

	// Independent repository isolation with identical CR/Patchset/Pub IDs.
	crB, err := s.CreateChangeRequest(context.Background(), CreateChangeRequestInput{
		Scope:           scopeB,
		ChangeRequestID: "cr-1",
		PatchsetID:      "ps-1",
		Title:           []byte("repoB"),
		Source:          SourceRevision{Repository: repoB, Changeset: csB},
		MutationKey:     "k-create-1",
	})
	if err != nil || crB.CurrentPatchset.Source.Changeset != csB {
		t.Fatalf("repoB CreateChangeRequest: %+v err=%v", crB, err)
	}
}

func TestRecordStoreImmutabilityAndSourceMismatchDefense(t *testing.T) {
	s, auth, pubs, _ := newTestStore(t, DefaultStoreOptions())
	repo := [16]byte{7}
	cs0 := pubs.add(repo, 1, "p0")
	csAlt := pubs.add(repo, 2, "p1")
	base0 := pubs.add(repo, 3, "b0")
	baseAlt := pubs.add(repo, 4, "b1")
	scope := testScope(repo, "bob", 0)

	cr, err := s.CreateChangeRequest(context.Background(), CreateChangeRequestInput{
		Scope:           scope,
		ChangeRequestID: "cr-imm",
		PatchsetID:      "ps-imm",
		Title:           []byte("immutable"),
		Source:          SourceRevision{Repository: repo, Changeset: cs0},
		HasBase:         true,
		Base:            SourceRevision{Repository: repo, Changeset: base0},
		MutationKey:     "k-0",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Reusing existing PatchsetID with changed Source or Base or different key MUST NOT overwrite.
	if _, err := s.AddPatchset(context.Background(), AddPatchsetInput{
		Scope:           scope,
		ChangeRequestID: "cr-imm",
		PatchsetID:      "ps-imm",
		ExpectedVersion: cr.Version,
		Source:          SourceRevision{Repository: repo, Changeset: csAlt},
		HasBase:         true,
		Base:            SourceRevision{Repository: repo, Changeset: base0},
		MutationKey:     "k-overwrite-src",
	}); !errors.Is(err, ErrPatchsetImmutable) {
		t.Fatalf("expected ErrPatchsetImmutable on changed source overwrite, got %v", err)
	}
	// Cross-CR patchset ID impersonation in same repository also blocked.
	if _, err := s.CreateChangeRequest(context.Background(), CreateChangeRequestInput{
		Scope:           scope,
		ChangeRequestID: "cr-other",
		PatchsetID:      "ps-imm",
		Title:           []byte("impersonate"),
		Source:          SourceRevision{Repository: repo, Changeset: csAlt},
		MutationKey:     "k-cross-cr",
	}); !errors.Is(err, ErrPatchsetImmutable) {
		t.Fatalf("expected ErrPatchsetImmutable across CRs, got %v", err)
	}

	storedPS, err := s.GetPatchset(context.Background(), scope, "cr-imm", "ps-imm")
	if err != nil || storedPS.Source.Changeset != cs0 || storedPS.Base.Changeset != base0 {
		t.Fatalf("prior patchset mutated: %+v err=%v", storedPS, err)
	}

	// Revision-linked thread & approval MUST reject changed source revision, changed base, or wrong ordinal.
	if _, err := s.AddThread(context.Background(), AddThreadInput{
		Scope:    scope,
		ThreadID: "th-bad-src",
		Patchset: storedPS.Identity,
		Anchor: RangeAnchor{
			Source:           SourceRevision{Repository: repo, Changeset: csAlt},
			Path:             []byte("a.txt"),
			StartLine:        0,
			EndLineExclusive: 1,
		},
		Comment:     []byte("forged"),
		MutationKey: "k-th-bad",
	}); !errors.Is(err, ErrSourceMismatch) {
		t.Fatalf("AddThread accepted mismatched source: %v", err)
	}
	if _, err := s.RecordApproval(context.Background(), RecordApprovalInput{
		Scope:      scope,
		ApprovalID: "ap-bad-src",
		Subject: ApprovalSubject{
			Patchset:      storedPS.Identity,
			Source:        SourceRevision{Repository: repo, Changeset: csAlt},
			Policy:        PolicyIdentity{Repository: repo, PolicyVersion: 0},
			HasTargetBase: true,
			TargetBase:    storedPS.Base,
		},
		Decision:    DecisionApprove,
		MutationKey: "k-ap-bad-src",
	}); !errors.Is(err, ErrSourceMismatch) {
		t.Fatalf("RecordApproval accepted changed source: %v", err)
	}
	if _, err := s.RecordApproval(context.Background(), RecordApprovalInput{
		Scope:      scope,
		ApprovalID: "ap-bad-base",
		Subject: ApprovalSubject{
			Patchset:      storedPS.Identity,
			Source:        storedPS.Source,
			Policy:        PolicyIdentity{Repository: repo, PolicyVersion: 0},
			HasTargetBase: true,
			TargetBase:    SourceRevision{Repository: repo, Changeset: baseAlt},
		},
		Decision:    DecisionApprove,
		MutationKey: "k-ap-bad-base",
	}); !errors.Is(err, ErrSourceMismatch) {
		t.Fatalf("RecordApproval accepted changed base: %v", err)
	}

	// Auth denial & stale policy version fail closed; read denials normalize to ErrNotFound.
	auth.mu.Lock()
	auth.version = 1
	auth.mu.Unlock()
	if _, err := s.GetChangeRequest(context.Background(), scope, "cr-imm"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale policy read not normalized to ErrNotFound: %v", err)
	}
	if _, err := s.UpdateChangeRequest(context.Background(), UpdateChangeRequestInput{
		Scope:           scope,
		ChangeRequestID: "cr-imm",
		ExpectedVersion: 0,
		Title:           []byte("stale-policy"),
		MutationKey:     "k-stale-pol",
	}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("stale policy mutation not denied: %v", err)
	}

	// Hidden source revision normalizes reads to ErrNotFound.
	auth.mu.Lock()
	auth.version = 0
	auth.hiddenSource = map[model.ChangesetID]bool{cs0: true}
	auth.mu.Unlock()
	if _, err := s.GetPatchset(context.Background(), scope, "cr-imm", "ps-imm"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hidden source GetPatchset not normalized to ErrNotFound: %v", err)
	}
}

func TestRecordStoreConcurrentVersionCASAndIdempotency(t *testing.T) {
	s, _, pubs, _ := newTestStore(t, DefaultStoreOptions())
	repo := [16]byte{9}
	baseCS := pubs.add(repo, 1, "pb")
	scope := testScope(repo, "alice", 0)

	if _, err := s.CreateChangeRequest(context.Background(), CreateChangeRequestInput{
		Scope:           scope,
		ChangeRequestID: "cr-conc",
		PatchsetID:      "ps-0",
		Title:           []byte("conc"),
		Source:          SourceRevision{Repository: repo, Changeset: baseCS},
		MutationKey:     "k-init",
	}); err != nil {
		t.Fatal(err)
	}

	const workers = 16
	candidates := make([]model.ChangesetID, workers)
	for i := 0; i < workers; i++ {
		candidates[i] = pubs.add(repo, byte(10+i), metadata.PublicationID(fmt.Sprintf("pub-c-%d", i)))
	}

	var wg sync.WaitGroup
	var wins atomic.Int32
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := s.AddPatchset(context.Background(), AddPatchsetInput{
				Scope:           scope,
				ChangeRequestID: "cr-conc",
				PatchsetID:      fmt.Sprintf("ps-race-%d", idx),
				ExpectedVersion: 0,
				Source:          SourceRevision{Repository: repo, Changeset: candidates[idx]},
				MutationKey:     fmt.Sprintf("k-race-%d", idx),
			})
			if err == nil {
				wins.Add(1)
			} else if !errors.Is(err, ErrVersionConflict) {
				t.Errorf("unexpected concurrent error: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected exactly 1 concurrent winner, got %d", wins.Load())
	}

	// Idempotent replay returns retained v1 result even after CR advances to v2.
	upd1, err := s.UpdateChangeRequest(context.Background(), UpdateChangeRequestInput{
		Scope:           scope,
		ChangeRequestID: "cr-conc",
		ExpectedVersion: 1,
		Title:           []byte("v2"),
		MutationKey:     "k-idem-upd",
	})
	if err != nil || upd1.Version != 2 {
		t.Fatalf("upd1: %+v err=%v", upd1, err)
	}
	if _, err := s.UpdateChangeRequest(context.Background(), UpdateChangeRequestInput{
		Scope:           scope,
		ChangeRequestID: "cr-conc",
		ExpectedVersion: 2,
		Title:           []byte("v3"),
		MutationKey:     "k-advance",
	}); err != nil {
		t.Fatal(err)
	}
	replay, err := s.UpdateChangeRequest(context.Background(), UpdateChangeRequestInput{
		Scope:           scope,
		ChangeRequestID: "cr-conc",
		ExpectedVersion: 1,
		Title:           []byte("v2"),
		MutationKey:     "k-idem-upd",
	})
	if err != nil || replay.Version != 2 || !bytes.Equal(replay.Title, []byte("v2")) {
		t.Fatalf("idempotent replay did not return retained v2 snapshot: %+v err=%v", replay, err)
	}
	// Same key, different payload -> ErrConflict.
	if _, err := s.UpdateChangeRequest(context.Background(), UpdateChangeRequestInput{
		Scope:           scope,
		ChangeRequestID: "cr-conc",
		ExpectedVersion: 1,
		Title:           []byte("tampered"),
		MutationKey:     "k-idem-upd",
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("same key / different payload did not fail ErrConflict: %v", err)
	}
	// Distinct authenticated principal using same MutationKey cannot collide or replay alice's entry.
	bob := testScope(repo, "bob", 0)
	updBob, err := s.UpdateChangeRequest(context.Background(), UpdateChangeRequestInput{
		Scope:           bob,
		ChangeRequestID: "cr-conc",
		ExpectedVersion: 3,
		Title:           []byte("v4-bob"),
		MutationKey:     "k-idem-upd",
	})
	if err != nil || updBob.Version != 4 {
		t.Fatalf("bob separate idempotency scope failed: %+v err=%v", updBob, err)
	}
}

func TestRecordStoreCapacityAndConstructorBoundaries(t *testing.T) {
	var nilAuth *testAuthorizer
	var nilPubs *testPublicationStore
	validAuth := &testAuthorizer{}
	validPubs := newTestPublicationStore()
	validClock := func() (time.Time, error) { return time.UnixMilli(1), nil }
	if _, err := OpenRecordStore(nilAuth, validPubs, validClock, DefaultStoreOptions()); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("typed-nil auth accepted: %v", err)
	}
	if _, err := OpenRecordStore(validAuth, nilPubs, validClock, DefaultStoreOptions()); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("typed-nil verifier accepted: %v", err)
	}
	if _, err := OpenRecordStore(validAuth, validPubs, nil, DefaultStoreOptions()); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil clock accepted: %v", err)
	}

	tight := DefaultStoreOptions()
	tight.MaxChangeRequestsPerRepo = 1
	s, _, pubs, _ := newTestStore(t, tight)
	repo := [16]byte{3}
	cs := pubs.add(repo, 1, "p1")
	scope := testScope(repo, "alice", 0)
	// Unpublished changeset fails closed.
	unpubTid, err := model.NewTypedID(model.ChangesetKind, sha256.Sum256([]byte("unpublished")))
	if err != nil {
		t.Fatal(err)
	}
	unpubID, err := model.NewChangesetID(unpubTid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateChangeRequest(context.Background(), CreateChangeRequestInput{
		Scope:           scope,
		ChangeRequestID: "cr-unpub",
		PatchsetID:      "ps-unpub",
		Title:           []byte("unpub"),
		Source:          SourceRevision{Repository: repo, Changeset: unpubID},
		MutationKey:     "k-u",
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unpublished source accepted: %v", err)
	}

	if _, err := s.CreateChangeRequest(context.Background(), CreateChangeRequestInput{
		Scope:           scope,
		ChangeRequestID: "cr-1",
		PatchsetID:      "ps-1",
		Title:           []byte("one"),
		Source:          SourceRevision{Repository: repo, Changeset: cs},
		MutationKey:     "k-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateChangeRequest(context.Background(), CreateChangeRequestInput{
		Scope:           scope,
		ChangeRequestID: "cr-2",
		PatchsetID:      "ps-2",
		Title:           []byte("two"),
		Source:          SourceRevision{Repository: repo, Changeset: cs},
		MutationKey:     "k-2",
	}); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("capacity limit did not fail closed: %v", err)
	}
}

func TestRecordStorePaginationFilteringAndBoundaryFailures(t *testing.T) {
	s, auth, pubs, _ := newTestStore(t, DefaultStoreOptions())
	repo := [16]byte{5}
	otherRepo := [16]byte{6}
	csVis1 := pubs.add(repo, 1, "pv1")
	csHide := pubs.add(repo, 2, "ph")
	csVis2 := pubs.add(repo, 3, "pv2")
	scope := testScope(repo, "carol", 0)

	if _, err := s.CreateChangeRequest(context.Background(), CreateChangeRequestInput{
		Scope:           scope,
		ChangeRequestID: "cr-f",
		PatchsetID:      "ps-1",
		Title:           []byte("filter-test"),
		Source:          SourceRevision{Repository: repo, Changeset: csVis1},
		MutationKey:     "k-f-1",
	}); err != nil {
		t.Fatal(err)
	}
	ps2, err := s.AddPatchset(context.Background(), AddPatchsetInput{
		Scope:           scope,
		ChangeRequestID: "cr-f",
		PatchsetID:      "ps-2",
		ExpectedVersion: 0,
		Source:          SourceRevision{Repository: repo, Changeset: csHide},
		MutationKey:     "k-f-2",
	})
	if err != nil {
		t.Fatal(err)
	}
	ps3, err := s.AddPatchset(context.Background(), AddPatchsetInput{
		Scope:           scope,
		ChangeRequestID: "cr-f",
		PatchsetID:      "ps-3",
		ExpectedVersion: 1,
		Source:          SourceRevision{Repository: repo, Changeset: csVis2},
		MutationKey:     "k-f-3",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddThread(context.Background(), AddThreadInput{
		Scope:       scope,
		ThreadID:    "th-vis",
		Patchset:    ps3.Identity,
		Anchor:      RangeAnchor{Source: ps3.Source, Path: []byte("ok.go"), StartLine: 0, EndLineExclusive: 1},
		Comment:     []byte("visible"),
		MutationKey: "k-th-v",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddThread(context.Background(), AddThreadInput{
		Scope:       scope,
		ThreadID:    "th-hide",
		Patchset:    ps2.Identity,
		Anchor:      RangeAnchor{Source: ps2.Source, Path: []byte("secret.go"), StartLine: 0, EndLineExclusive: 1},
		Comment:     []byte("hidden"),
		MutationKey: "k-th-h",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordApproval(context.Background(), RecordApprovalInput{
		Scope:       scope,
		ApprovalID:  "ap-hide",
		Subject:     ApprovalSubject{Patchset: ps2.Identity, Source: ps2.Source, Policy: PolicyIdentity{Repository: repo}},
		Decision:    DecisionApprove,
		MutationKey: "k-ap-h",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordApproval(context.Background(), RecordApprovalInput{
		Scope:       scope,
		ApprovalID:  "ap-vis",
		Subject:     ApprovalSubject{Patchset: ps3.Identity, Source: ps3.Source, Policy: PolicyIdentity{Repository: repo}},
		Decision:    DecisionApprove,
		MutationKey: "k-ap-v",
	}); err != nil {
		t.Fatal(err)
	}

	// Hide csHide after creation: ListPatchsets, ListThreads, and ListApprovals omit hidden records BEFORE pagination.
	auth.mu.Lock()
	auth.hiddenSource = map[model.ChangesetID]bool{csHide: true}
	auth.mu.Unlock()

	page1, next, err := s.ListPatchsets(context.Background(), scope, "cr-f", ListQuery{Limit: 1})
	if err != nil || len(page1) != 1 || page1[0].Identity.PatchsetID != "ps-1" || next != "ps-1" {
		t.Fatalf("ListPatchsets hidden skip page 1: %+v next=%q err=%v", page1, next, err)
	}
	page2, next2, err := s.ListPatchsets(context.Background(), scope, "cr-f", ListQuery{Cursor: next, Limit: 1})
	if err != nil || len(page2) != 1 || page2[0].Identity.PatchsetID != "ps-3" || next2 != "" {
		t.Fatalf("ListPatchsets hidden skip page 2: %+v next=%q err=%v", page2, next2, err)
	}
	thVis, thNext, err := s.ListThreads(context.Background(), scope, "cr-f", ListQuery{Limit: 10})
	if err != nil || thNext != "" || len(thVis) != 1 || thVis[0].ThreadID != "th-vis" {
		t.Fatalf("ListThreads hidden filter mismatch: %+v next=%q err=%v", thVis, thNext, err)
	}
	apVis, apNext, err := s.ListApprovals(context.Background(), scope, "cr-f", ListQuery{Limit: 10})
	if err != nil || apNext != "" || len(apVis) != 1 || apVis[0].ApprovalID != "ap-vis" {
		t.Fatalf("ListApprovals hidden filter mismatch: %+v next=%q err=%v", apVis, apNext, err)
	}

	// Empty hidden PatchsetID filter (0 threads/approvals) and hidden PatchsetID with records
	// MUST both return ErrNotFound rather than (nil, "", nil) existence oracle.
	csHideEmpty := pubs.add(repo, 4, "phe")
	auth.mu.Lock()
	auth.hiddenSource = nil
	auth.mu.Unlock()
	if _, err := s.AddPatchset(context.Background(), AddPatchsetInput{
		Scope:           scope,
		ChangeRequestID: "cr-f",
		PatchsetID:      "ps-4-empty-hide",
		ExpectedVersion: 2,
		Source:          SourceRevision{Repository: repo, Changeset: csHideEmpty},
		MutationKey:     "k-f-4",
	}); err != nil {
		t.Fatal(err)
	}
	auth.mu.Lock()
	auth.hiddenSource = map[model.ChangesetID]bool{csHide: true, csHideEmpty: true}
	auth.mu.Unlock()
	for _, hiddenPS := range []string{"ps-2", "ps-4-empty-hide"} {
		if _, _, err := s.ListThreads(context.Background(), scope, "cr-f", ListQuery{PatchsetID: hiddenPS, Limit: 10}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("ListThreads hidden PatchsetID=%s leaked existence: %v", hiddenPS, err)
		}
		if _, _, err := s.ListApprovals(context.Background(), scope, "cr-f", ListQuery{PatchsetID: hiddenPS, Limit: 10}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("ListApprovals hidden PatchsetID=%s leaked existence: %v", hiddenPS, err)
		}
	}

	// ResolveThread against hidden ps.Source with mismatched ExpectedVersion MUST fail ErrPermissionDenied
	// BEFORE checking version (no version-conflict probe oracle).
	if _, err := s.ResolveThread(context.Background(), ResolveThreadInput{
		Scope:           scope,
		ThreadID:        "th-hide",
		ExpectedVersion: 999,
		Resolved:        true,
		MutationKey:     "k-resolve-hidden-src",
	}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("ResolveThread on hidden source with wrong version did not fail ErrPermissionDenied: %v", err)
	}

	// Hidden CurrentPatchset MUST return ErrNotFound across ListPatchsets, ListThreads, ListApprovals.
	auth.mu.Lock()
	auth.hiddenSource = map[model.ChangesetID]bool{csHideEmpty: true} // ps-4-empty-hide is CurrentPatchset
	auth.mu.Unlock()
	if _, _, err := s.ListPatchsets(context.Background(), scope, "cr-f", ListQuery{Limit: 10}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListPatchsets hidden CurrentPatchset leaked: %v", err)
	}
	if _, _, err := s.ListThreads(context.Background(), scope, "cr-f", ListQuery{Limit: 10}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListThreads hidden CurrentPatchset leaked: %v", err)
	}
	if _, _, err := s.ListApprovals(context.Background(), scope, "cr-f", ListQuery{Limit: 10}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListApprovals hidden CurrentPatchset leaked: %v", err)
	}

	// Reject malformed inputs, mismatched PublicationID, cross-repo SourceRevision, and canceled ctx.
	auth.mu.Lock()
	auth.hiddenSource = nil
	auth.mu.Unlock()
	if _, err := s.RecordPublication(context.Background(), RecordPublicationInput{
		Scope:         scope,
		PublicationID: "wrong-pub-id",
		Source:        SourceRevision{Repository: repo, Changeset: csVis1},
		MutationKey:   "k-wrong-pub",
	}); !errors.Is(err, ErrSourceMismatch) {
		t.Fatalf("mismatched PublicationID not rejected: %v", err)
	}
	if _, err := s.AddThread(context.Background(), AddThreadInput{
		Scope:       scope,
		ThreadID:    "th-bad-path",
		Patchset:    ps3.Identity,
		Anchor:      RangeAnchor{Source: ps3.Source, Path: []byte("../escape"), StartLine: 0, EndLineExclusive: 1},
		Comment:     []byte("bad path"),
		MutationKey: "k-bad-path",
	}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("invalid RangeAnchor path accepted: %v", err)
	}
	if _, err := s.CreateChangeRequest(context.Background(), CreateChangeRequestInput{
		Scope:           scope,
		ChangeRequestID: "cr-xrepo",
		PatchsetID:      "ps-xrepo",
		Title:           []byte("xrepo"),
		Source:          SourceRevision{Repository: otherRepo, Changeset: csVis1},
		MutationKey:     "k-xrepo",
	}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("cross-repo SourceRevision accepted: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := s.ListPatchsets(ctx, scope, "cr-f", ListQuery{Limit: 1}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ListPatchsets did not return context.Canceled: %v", err)
	}
}
