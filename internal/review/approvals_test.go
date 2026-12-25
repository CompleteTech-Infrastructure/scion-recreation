package review

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	workflowsv1 "canopy.local/canopy/api/gen/workflows/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
)

type testApprovalAuth struct {
	mu          sync.Mutex
	actor       AuthenticatedActor
	authErr     error
	actionErr   error
	provenance  map[string]PatchsetProvenance
	resolveErr  error
	reqs        []ApprovalRequirement
	reqsErr     error
	expertise   map[authz.PrincipalID][][]byte
	expertiseEr error
}

func newTestApprovalAuth(actor AuthenticatedActor) *testApprovalAuth {
	return &testApprovalAuth{
		actor:      actor,
		provenance: make(map[string]PatchsetProvenance),
		expertise:  make(map[authz.PrincipalID][][]byte),
	}
}

func (a *testApprovalAuth) Authenticate(ctx context.Context, _ [16]byte) (AuthenticatedActor, error) {
	if err := ctx.Err(); err != nil {
		return AuthenticatedActor{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.authErr != nil {
		return AuthenticatedActor{}, a.authErr
	}
	return a.actor, nil
}

func (a *testApprovalAuth) AuthorizeAction(ctx context.Context, _ AuthenticatedActor, _ [16]byte, _ PolicyIdentity, _ ApprovalAction) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.actionErr
}

func (a *testApprovalAuth) ResolvePatchset(ctx context.Context, _ AuthenticatedActor, ps PatchsetIdentity, _ [16]byte) (PatchsetProvenance, error) {
	if err := ctx.Err(); err != nil {
		return PatchsetProvenance{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.resolveErr != nil {
		return PatchsetProvenance{}, a.resolveErr
	}
	key := ps.ChangeRequestID + "/" + ps.PatchsetID
	prov, ok := a.provenance[key]
	if !ok {
		return PatchsetProvenance{}, ErrNotFound
	}
	return prov, nil
}

func (a *testApprovalAuth) ResolveRequirements(ctx context.Context, _ AuthenticatedActor, _ ApprovalSubject) ([]ApprovalRequirement, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.reqsErr != nil {
		return nil, a.reqsErr
	}
	return a.reqs, nil
}

func (a *testApprovalAuth) ResolveReviewerExpertise(ctx context.Context, reviewer authz.PrincipalID, _ ApprovalSubject) ([][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.expertiseEr != nil {
		return nil, a.expertiseEr
	}
	return a.expertise[reviewer], nil
}

func (a *testApprovalAuth) setActor(actor AuthenticatedActor) {
	a.mu.Lock()
	a.actor = actor
	a.mu.Unlock()
}

type testAuditSink struct {
	mu     sync.Mutex
	events []ApprovalAuditEvent
	err    error
}

func (s *testAuditSink) RecordApprovalAudit(ctx context.Context, ev ApprovalAuditEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.events = append(s.events, ev)
	return nil
}

func (s *testAuditSink) snapshot() []ApprovalAuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.events)
}

func testActor(subject string, class authz.PrincipalClass, sessionTag byte) AuthenticatedActor {
	var bind [32]byte
	bind[0] = sessionTag
	return AuthenticatedActor{
		Principal: authz.PrincipalID{
			Issuer:  "https://auth.canopy.local",
			Subject: subject,
			Class:   class,
		},
		SessionBinding: bind,
	}
}

func testChangeset(t *testing.T, tag byte) model.ChangesetID {
	t.Helper()
	sum := sha256.Sum256([]byte{tag})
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

func testIdemKey(tag string) []byte {
	return []byte(fmt.Sprintf("idem-key-%-16s", tag))
}

func defaultApprovalFixture(t *testing.T) (*ApprovalService, *testApprovalAuth, *testAuditSink, ApprovalSubject) {
	t.Helper()
	repo := [16]byte{0x01, 0x02}
	author := testActor("alice", authz.Human, 1)
	reviewer1 := testActor("bob", authz.Human, 2)

	subj := ApprovalSubject{
		Patchset:   PatchsetIdentity{ChangeRequestID: "cr-1", PatchsetID: "ps-1", Ordinal: 0},
		Source:     SourceRevision{RepositoryID: repo, Changeset: testChangeset(t, 10)},
		Policy:     PolicyIdentity{RepositoryID: repo, PolicyVersion: 0},
		TargetBase: SourceRevision{RepositoryID: repo, Changeset: testChangeset(t, 1)},
	}
	auth := newTestApprovalAuth(reviewer1)
	auth.provenance["cr-1/ps-1"] = PatchsetProvenance{
		Subject: subj,
		Author:  author.Principal,
	}
	auth.reqs = []ApprovalRequirement{{
		RequirementID:                []byte("default-review"),
		IndependentReviewersRequired: 1,
	}}
	audit := &testAuditSink{}
	var nowUnix atomic.Int64
	nowUnix.Store(1700000000000)
	clock := func() (time.Time, error) {
		ms := nowUnix.Add(1000)
		return time.UnixMilli(ms).UTC(), nil
	}
	svc, err := NewApprovalService(auth, audit, clock, ApprovalOptions{
		MaxRecordsPerRepo:  128,
		MaxIdempotencyKeys: 256,
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc, auth, audit, subj
}

func TestApprovalServiceConstructorAndInputValidation(t *testing.T) {
	var nilAuth *testApprovalAuth
	var nilAudit *testAuditSink
	goodAuth := newTestApprovalAuth(testActor("bob", authz.Human, 1))
	goodAudit := &testAuditSink{}
	goodClock := func() (time.Time, error) { return time.Unix(1000, 0).UTC(), nil }
	goodOpts := ApprovalOptions{MaxRecordsPerRepo: 10, MaxIdempotencyKeys: 10}

	if _, err := NewApprovalService(nil, goodAudit, goodClock, goodOpts); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil auth got %v", err)
	}
	if _, err := NewApprovalService(nilAuth, goodAudit, goodClock, goodOpts); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("typed-nil auth got %v", err)
	}
	if _, err := NewApprovalService(goodAuth, nilAudit, goodClock, goodOpts); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("typed-nil audit got %v", err)
	}
	if _, err := NewApprovalService(goodAuth, goodAudit, nil, goodOpts); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil clock got %v", err)
	}
	if _, err := NewApprovalService(goodAuth, goodAudit, goodClock, ApprovalOptions{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("zero opts got %v", err)
	}

	svc, _, _, subj := defaultApprovalFixture(t)
	badReqs := []RecordDecisionRequest{
		{Subject: subj, Decision: 0, IdempotencyKey: testIdemKey("1"), ExpectedPolicyVersion: 0},
		{Subject: subj, Decision: DecisionApprove, IdempotencyKey: []byte("too-short"), ExpectedPolicyVersion: 0},
		{Subject: subj, Decision: DecisionApprove, IdempotencyKey: testIdemKey("2"), ExpectedPolicyVersion: 1},
		{Subject: ApprovalSubject{Patchset: subj.Patchset, Source: subj.Source, Policy: PolicyIdentity{RepositoryID: [16]byte{9}}, TargetBase: subj.TargetBase}, Decision: DecisionApprove, IdempotencyKey: testIdemKey("3")},
		{Subject: ApprovalSubject{Patchset: subj.Patchset, Source: subj.Source, Policy: subj.Policy, TargetBase: SourceRevision{RepositoryID: [16]byte{9}, Changeset: subj.TargetBase.Changeset}}, Decision: DecisionApprove, IdempotencyKey: testIdemKey("4")},
	}
	for i, r := range badReqs {
		if _, err := svc.RecordDecision(context.Background(), r); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("bad request %d got %v, want ErrInvalidInput", i, err)
		}
	}
}

func TestRecordDecisionExactSubjectBindingAndProvenance(t *testing.T) {
	svc, auth, audit, subj := defaultApprovalFixture(t)
	bob := testActor("bob", authz.Human, 2)

	// Zero PolicyVersion and zero Patchset Ordinal must succeed when matching provenance.
	rec, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("bob-ok"),
		ExpectedPolicyVersion: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.FormatVersion != ApprovalRecordFormatVersion || rec.RecordedBy != bob || rec.Subject != subj || rec.Decision != DecisionApprove {
		t.Fatalf("unexpected recorded approval: %+v", rec)
	}

	// EvaluatePolicy succeeds with exact matching subject.
	eval, err := svc.EvaluatePolicy(context.Background(), subj)
	if err != nil || !eval.Satisfied || len(eval.ApplicableDecisions) != 1 || eval.ApplicableDecisions[0] != rec.ApprovalID {
		t.Fatalf("expected satisfied evaluation, got %+v (%v)", eval, err)
	}

	// Mismatches on any of the four ApprovalSubject components must fail with ErrStaleBinding.
	mismatches := []struct {
		name string
		mod  func(*ApprovalSubject)
	}{
		{"ordinal", func(s *ApprovalSubject) { s.Patchset.Ordinal = 1 }},
		{"source", func(s *ApprovalSubject) { s.Source.Changeset = testChangeset(t, 99) }},
		{"policy", func(s *ApprovalSubject) { s.Policy.PolicyVersion = 1 }},
		{"target_base", func(s *ApprovalSubject) { s.TargetBase.Changeset = testChangeset(t, 88) }},
	}
	for _, tc := range mismatches {
		t.Run(tc.name, func(t *testing.T) {
			bad := subj
			tc.mod(&bad)
			_, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
				Subject:               bad,
				Decision:              DecisionApprove,
				IdempotencyKey:        testIdemKey("mismatch-" + tc.name),
				ExpectedPolicyVersion: bad.Policy.PolicyVersion,
			})
			if !errors.Is(err, ErrStaleBinding) {
				t.Fatalf("%s got %v, want ErrStaleBinding", tc.name, err)
			}
		})
	}

	// Source revocation rejects decision with ErrRevoked and audits SOURCE_REVOKED.
	prov := auth.provenance["cr-1/ps-1"]
	prov.SourceRevoked = true
	auth.provenance["cr-1/ps-1"] = prov
	if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("revoked-src"),
		ExpectedPolicyVersion: 0,
	}); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked source got %v, want ErrRevoked", err)
	}
	events := audit.snapshot()
	if len(events) == 0 || events[len(events)-1].Reason != workflowsv1.RejectionReason_SOURCE_REVOKED {
		t.Fatalf("expected SOURCE_REVOKED audit entry, got %+v", events)
	}
}

func TestSeparationOfDutiesAuthorCannotSelfSatisfy(t *testing.T) {
	svc, auth, audit, subj := defaultApprovalFixture(t)
	alice := testActor("alice", authz.Human, 1)
	coauthor := testActor("charlie", authz.Human, 3)
	delegator := testActor("dana", authz.Human, 4)
	worker := testActor("model-worker-1", authz.ModelWorker, 5)
	bob := testActor("bob", authz.Human, 2)
	eve := testActor("eve", authz.Human, 6)

	auth.provenance["cr-1/ps-1"] = PatchsetProvenance{
		Subject:             subj,
		Author:              alice.Principal,
		DisallowedApprovers: []authz.PrincipalID{coauthor.Principal},
		DelegationInitiator: &delegator.Principal,
	}
	auth.reqs = []ApprovalRequirement{{
		RequirementID:                []byte("two-independent"),
		IndependentReviewersRequired: 2,
	}}

	// Author, co-author, and delegation initiator cannot record APPROVE.
	for _, self := range []AuthenticatedActor{alice, coauthor, delegator} {
		auth.setActor(self)
		_, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
			Subject:               subj,
			Decision:              DecisionApprove,
			IdempotencyKey:        testIdemKey("self-" + self.Principal.Subject),
			ExpectedPolicyVersion: 0,
		})
		if !errors.Is(err, ErrSelfApproval) || !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("%s self-approve got %v, want ErrSelfApproval", self.Principal.Subject, err)
		}
	}
	events := audit.snapshot()
	if len(events) < 3 || events[len(events)-1].Allowed || events[len(events)-1].Reason != workflowsv1.RejectionReason_ACTION_DENIED {
		t.Fatalf("self-approval denial must be audited as ACTION_DENIED: %+v", events)
	}

	// Defense in depth: even if an author record exists in storage, EvaluatePolicy
	// must ignore it and not satisfy independent approval requirements.
	svc.mu.Lock()
	svc.nextSeq++
	svc.records[subj.Source.RepositoryID] = append(svc.records[subj.Source.RepositoryID], ApprovalRecord{
		FormatVersion:      ApprovalRecordFormatVersion,
		RepositoryID:       subj.Source.RepositoryID,
		RecordedBy:         alice,
		RecordedUnixMillis: 1700000000000,
		ApprovalID:         "apr-injected-self",
		Subject:            subj,
		Decision:           DecisionApprove,
		sequence:           svc.nextSeq,
	})
	svc.mu.Unlock()

	// One reviewer approving across two different sessions counts as ONLY 1 independent reviewer.
	auth.setActor(bob)
	recBob1, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("bob-sess-1"),
		ExpectedPolicyVersion: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	bobSess2 := testActor("bob", authz.Human, 99)
	auth.setActor(bobSess2)
	recBob2, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("bob-sess-2"),
		ExpectedPolicyVersion: 0,
	})
	if err != nil {
		t.Fatal(err)
	}

	eval, err := svc.EvaluatePolicy(context.Background(), subj)
	if err != nil || eval.Satisfied {
		t.Fatalf("author + duplicate bob sessions must not satisfy 2 reviewers: %+v (%v)", eval, err)
	}
	if slices.Contains(eval.ApplicableDecisions, "apr-injected-self") {
		t.Fatal("injected author self-approval leaked into ApplicableDecisions")
	}
	if len(eval.ApplicableDecisions) != 1 || eval.ApplicableDecisions[0] != recBob2.ApprovalID || recBob1.ApprovalID == recBob2.ApprovalID {
		t.Fatalf("expected latest bob decision only, got %+v", eval.ApplicableDecisions)
	}

	// Author recording ABSTAIN or worker recording ABSTAIN also does not satisfy.
	auth.setActor(worker)
	if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionAbstain,
		IdempotencyKey:        testIdemKey("worker-abstain"),
		ExpectedPolicyVersion: 0,
	}); err != nil {
		t.Fatal(err)
	}
	eval, err = svc.EvaluatePolicy(context.Background(), subj)
	if err != nil || eval.Satisfied {
		t.Fatalf("abstain must not satisfy approval requirement: %+v (%v)", eval, err)
	}

	// Second independent reviewer (eve) satisfies IndependentReviewersRequired=2.
	auth.setActor(eve)
	if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("eve-approve"),
		ExpectedPolicyVersion: 0,
	}); err != nil {
		t.Fatal(err)
	}
	eval, err = svc.EvaluatePolicy(context.Background(), subj)
	if err != nil || !eval.Satisfied || len(eval.Reasons) != 0 {
		t.Fatalf("expected two independent reviewers to satisfy policy, got %+v (%v)", eval, err)
	}
}

func TestStaleRevokedAndBlockingDecisionsInvalid(t *testing.T) {
	svc, auth, _, subj := defaultApprovalFixture(t)
	bob := testActor("bob", authz.Human, 2)
	eve := testActor("eve", authz.Human, 6)

	auth.setActor(bob)
	recBob, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("bob-approve"),
		ExpectedPolicyVersion: 0,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Eve records REQUEST_CHANGES: blocks approval even though bob approved.
	auth.setActor(eve)
	if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionRequestChanges,
		IdempotencyKey:        testIdemKey("eve-req-changes"),
		ExpectedPolicyVersion: 0,
	}); err != nil {
		t.Fatal(err)
	}
	eval, err := svc.EvaluatePolicy(context.Background(), subj)
	if err != nil || eval.Satisfied || !slices.Contains(eval.Reasons, workflowsv1.RejectionReason_REQUIRED_APPROVAL_MISSING) {
		t.Fatalf("REQUEST_CHANGES must block satisfaction: %+v (%v)", eval, err)
	}

	// Eve later approves, unblocking.
	if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("eve-approve-later"),
		ExpectedPolicyVersion: 0,
	}); err != nil {
		t.Fatal(err)
	}
	eval, err = svc.EvaluatePolicy(context.Background(), subj)
	if err != nil || !eval.Satisfied {
		t.Fatalf("expected satisfaction after eve approved: %+v (%v)", eval, err)
	}

	// Revoke eve's approval and bob's approval; policy must fail with APPROVAL_REVOKED
	// while ListDecisions retains immutable historical records.
	if _, err := svc.RevokeApproval(context.Background(), RevokeApprovalRequest{
		RepositoryID:          subj.Source.RepositoryID,
		ApprovalID:            recBob.ApprovalID,
		IdempotencyKey:        testIdemKey("revoke-bob"),
		ExpectedPolicyVersion: 0,
	}); err != nil {
		t.Fatal(err)
	}
	// Find eve's approval ID from ListDecisions and revoke it too.
	page, err := svc.ListDecisions(context.Background(), ListDecisionsRequest{
		RepositoryID:    subj.Source.RepositoryID,
		ChangeRequestID: subj.Patchset.ChangeRequestID,
		PatchsetID:      &subj.Patchset.PatchsetID,
		PolicyVersion:   0,
		PageSize:        2,
	})
	if err != nil || len(page.Records) != 2 || page.NextCursor == "" {
		t.Fatalf("unexpected page 1: %+v (%v)", page, err)
	}
	page2, err := svc.ListDecisions(context.Background(), ListDecisionsRequest{
		RepositoryID:    subj.Source.RepositoryID,
		ChangeRequestID: subj.Patchset.ChangeRequestID,
		PatchsetID:      &subj.Patchset.PatchsetID,
		PolicyVersion:   0,
		PageSize:        2,
		Cursor:          page.NextCursor,
	})
	if err != nil || len(page2.Records) != 1 || page2.NextCursor != "" {
		t.Fatalf("unexpected page 2: %+v (%v)", page2, err)
	}
	allRecs := append(page.Records, page2.Records...)
	for _, r := range allRecs {
		if r.RecordedBy.Principal == eve.Principal && r.Decision == DecisionApprove {
			if _, err := svc.RevokeApproval(context.Background(), RevokeApprovalRequest{
				RepositoryID:          subj.Source.RepositoryID,
				ApprovalID:            r.ApprovalID,
				IdempotencyKey:        testIdemKey("revoke-eve"),
				ExpectedPolicyVersion: 0,
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	eval, err = svc.EvaluatePolicy(context.Background(), subj)
	if err != nil || eval.Satisfied || !slices.Contains(eval.Reasons, workflowsv1.RejectionReason_APPROVAL_REVOKED) {
		t.Fatalf("revoked approvals must fail with APPROVAL_REVOKED: %+v (%v)", eval, err)
	}

	// Re-approve with a fresh key, then test staleness across patchset/source/policy/base updates.
	auth.setActor(bob)
	if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("bob-fresh"),
		ExpectedPolicyVersion: 0,
	}); err != nil {
		t.Fatal(err)
	}
	staleCases := []struct {
		name   string
		update func(*ApprovalSubject)
		want   workflowsv1.RejectionReason
	}{
		{"new_patchset_ordinal", func(s *ApprovalSubject) { s.Patchset.Ordinal = 1 }, workflowsv1.RejectionReason_STALE_PATCHSET},
		{"new_source", func(s *ApprovalSubject) { s.Source.Changeset = testChangeset(t, 77) }, workflowsv1.RejectionReason_STALE_SOURCE},
		{"new_policy_version", func(s *ApprovalSubject) { s.Policy.PolicyVersion = 1 }, workflowsv1.RejectionReason_STALE_POLICY},
		{"rebased_target_base", func(s *ApprovalSubject) { s.TargetBase.Changeset = testChangeset(t, 66) }, workflowsv1.RejectionReason_STALE_BASE},
	}
	for _, tc := range staleCases {
		t.Run(tc.name, func(t *testing.T) {
			next := subj
			tc.update(&next)
			auth.mu.Lock()
			auth.provenance["cr-1/ps-1"] = PatchsetProvenance{
				Subject: next,
				Author:  testActor("alice", authz.Human, 1).Principal,
			}
			auth.mu.Unlock()

			// Old decision bound to subj cannot satisfy next.
			eval, err := svc.EvaluatePolicy(context.Background(), next)
			if err != nil || eval.Satisfied || !slices.Contains(eval.Reasons, tc.want) {
				t.Fatalf("%s expected stale rejection %v, got %+v (%v)", tc.name, tc.want, eval, err)
			}
			// Querying with old subj against updated provenance also fails stale.
			evalOld, err := svc.EvaluatePolicy(context.Background(), subj)
			if err != nil || evalOld.Satisfied || !slices.Contains(evalOld.Reasons, tc.want) {
				t.Fatalf("%s old subj expected %v, got %+v (%v)", tc.name, tc.want, evalOld, err)
			}
		})
	}

	// Empty requirements never imply approval.
	auth.mu.Lock()
	auth.provenance["cr-1/ps-1"] = PatchsetProvenance{Subject: subj, Author: testActor("alice", authz.Human, 1).Principal}
	auth.reqs = nil
	auth.mu.Unlock()
	eval, err = svc.EvaluatePolicy(context.Background(), subj)
	if err != nil || eval.Satisfied || !slices.Contains(eval.Reasons, workflowsv1.RejectionReason_REQUIRED_APPROVAL_MISSING) {
		t.Fatalf("empty requirements must fail closed: %+v (%v)", eval, err)
	}
}

func TestExpertiseIdempotencyAuditAndNonDisclosure(t *testing.T) {
	svc, auth, audit, subj := defaultApprovalFixture(t)
	bob := testActor("bob", authz.Human, 2)
	eve := testActor("eve", authz.Human, 6)

	auth.reqs = []ApprovalRequirement{{
		RequirementID:                []byte("security-review"),
		IndependentReviewersRequired: 1,
		RequiredExpertiseIDs:         [][]byte{[]byte("security")},
	}}

	// Bob approves without "security" expertise.
	auth.setActor(bob)
	rec1, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("bob-idem-1"),
		ExpectedPolicyVersion: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Exact idempotent replay returns original record without duplicating.
	rec1Replay, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("bob-idem-1"),
		ExpectedPolicyVersion: 0,
	})
	if err != nil || rec1Replay != rec1 {
		t.Fatalf("idempotent replay mismatch: %+v vs %+v (%v)", rec1Replay, rec1, err)
	}
	// Same idempotency key with different decision returns ErrConflict.
	if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionRequestChanges,
		IdempotencyKey:        testIdemKey("bob-idem-1"),
		ExpectedPolicyVersion: 0,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("same key / different decision got %v, want ErrConflict", err)
	}

	eval, err := svc.EvaluatePolicy(context.Background(), subj)
	if err != nil || eval.Satisfied || !slices.Contains(eval.Reasons, workflowsv1.RejectionReason_REQUIRED_APPROVAL_MISSING) {
		t.Fatalf("missing expertise must not satisfy policy: %+v (%v)", eval, err)
	}

	// Eve holds "security" expertise and approves.
	auth.mu.Lock()
	auth.expertise[eve.Principal] = [][]byte{[]byte("security")}
	auth.mu.Unlock()
	auth.setActor(eve)
	if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("eve-sec"),
		ExpectedPolicyVersion: 0,
	}); err != nil {
		t.Fatal(err)
	}
	eval, err = svc.EvaluatePolicy(context.Background(), subj)
	if err != nil || !eval.Satisfied {
		t.Fatalf("expected expertise-covered approval to satisfy: %+v (%v)", eval, err)
	}

	// Hidden/missing patchset in ListDecisions returns ErrNotFound, never empty page.
	missingPS := "ps-hidden"
	if _, err := svc.ListDecisions(context.Background(), ListDecisionsRequest{
		RepositoryID:    subj.Source.RepositoryID,
		ChangeRequestID: subj.Patchset.ChangeRequestID,
		PatchsetID:      &missingPS,
		PageSize:        10,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hidden/missing patchset got %v, want ErrNotFound", err)
	}

	// Arbitrary auth error is redacted to ErrPermissionDenied.
	auth.mu.Lock()
	auth.actionErr = errors.New("secret policy rule text")
	auth.mu.Unlock()
	if _, err := svc.EvaluatePolicy(context.Background(), subj); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("auth error not redacted: %v", err)
	}
	auth.mu.Lock()
	auth.actionErr = nil
	auth.mu.Unlock()

	// Audit sink failure fails closed without mutating records.
	audit.mu.Lock()
	audit.err = errors.New("audit disk full")
	audit.mu.Unlock()
	if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionAbstain,
		IdempotencyKey:        testIdemKey("audit-fail"),
		ExpectedPolicyVersion: 0,
	}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("audit failure got %v, want ErrUnavailable", err)
	}
	audit.mu.Lock()
	audit.err = nil
	audit.mu.Unlock()
	page, err := svc.ListDecisions(context.Background(), ListDecisionsRequest{
		RepositoryID:    subj.Source.RepositoryID,
		ChangeRequestID: subj.Patchset.ChangeRequestID,
		PageSize:        10,
	})
	if err != nil || len(page.Records) != 2 {
		t.Fatalf("failed audit must not persist record, got %d (%v)", len(page.Records), err)
	}
}

func TestApprovalServiceBoundsAndConcurrencyRace(t *testing.T) {
	svc, auth, _, subj := defaultApprovalFixture(t)

	// Concurrently record approvals from distinct reviewers and evaluate policy.
	const workers = 16
	var wg sync.WaitGroup
	var errCount atomic.Int64

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if _, err := svc.EvaluatePolicy(context.Background(), subj); err != nil {
				errCount.Add(1)
			}
			if _, err := svc.ListDecisions(context.Background(), ListDecisionsRequest{
				RepositoryID:    subj.Source.RepositoryID,
				ChangeRequestID: subj.Patchset.ChangeRequestID,
				PageSize:        10,
			}); err != nil {
				errCount.Add(1)
			}
		}(w)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
				Subject:               subj,
				Decision:              DecisionApprove,
				IdempotencyKey:        testIdemKey(fmt.Sprintf("conc-%d", id)),
				ExpectedPolicyVersion: 0,
			}); err != nil {
				errCount.Add(1)
			}
		}(w)
	}
	wg.Wait()
	if errCount.Load() != 0 {
		t.Fatalf("concurrent approval operations failed: %d", errCount.Load())
	}

	// Verify MaxRecordsPerRepo bound.
	bounded, err := NewApprovalService(auth, &testAuditSink{}, func() (time.Time, error) { return time.Unix(1000, 0).UTC(), nil }, ApprovalOptions{
		MaxRecordsPerRepo:  1,
		MaxIdempotencyKeys: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bounded.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("cap-1"),
		ExpectedPolicyVersion: 0,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := bounded.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionAbstain,
		IdempotencyKey:        testIdemKey("cap-2"),
		ExpectedPolicyVersion: 0,
	}); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("record cap got %v, want ErrResourceExhausted", err)
	}
}
