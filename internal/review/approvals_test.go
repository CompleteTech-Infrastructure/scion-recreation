package review

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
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
	bind := make([]byte, 32)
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
		Patchset:      PatchsetIdentity{ChangeRequestID: "cr-1", PatchsetID: "ps-1", Ordinal: 0},
		Source:        SourceRevision{Repository: repo, Changeset: testChangeset(t, 10)},
		Policy:        PolicyIdentity{Repository: repo, PolicyVersion: 0},
		HasTargetBase: true,
		TargetBase:    SourceRevision{Repository: repo, Changeset: testChangeset(t, 1)},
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
		{Subject: ApprovalSubject{Patchset: subj.Patchset, Source: subj.Source, Policy: PolicyIdentity{Repository: [16]byte{9}}, HasTargetBase: true, TargetBase: subj.TargetBase}, Decision: DecisionApprove, IdempotencyKey: testIdemKey("3")},
		{Subject: ApprovalSubject{Patchset: subj.Patchset, Source: subj.Source, Policy: subj.Policy, HasTargetBase: true, TargetBase: SourceRevision{Repository: [16]byte{9}, Changeset: subj.TargetBase.Changeset}}, Decision: DecisionApprove, IdempotencyKey: testIdemKey("4")},
		{Subject: ApprovalSubject{Patchset: subj.Patchset, Source: subj.Source, Policy: subj.Policy, HasTargetBase: false, TargetBase: subj.TargetBase}, Decision: DecisionApprove, IdempotencyKey: testIdemKey("5")},
	}
	for i, r := range badReqs {
		if _, err := svc.RecordDecision(context.Background(), r); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("bad request %d got %v, want ErrInvalidInput", i, err)
		}
	}

	validPrincipal := testActor("bob", authz.Human, 1).Principal
	for _, badBind := range [][]byte{nil, make([]byte, 32), make([]byte, MaxSessionBindingBytes+1)} {
		if len(badBind) > MaxSessionBindingBytes {
			badBind[0] = 1
		}
		actor := AuthenticatedActor{Principal: validPrincipal, SessionBinding: badBind}
		if err := actor.Validate(); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("bad session binding len=%d got %v, want ErrUnauthenticated", len(badBind), err)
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
	if rec.Metadata.FormatVersion != ApprovalRecordFormatVersion ||
		rec.Metadata.RecordedBy.Principal != bob.Principal ||
		!bytes.Equal(rec.Metadata.RecordedBy.SessionBinding, bob.SessionBinding) ||
		rec.Subject != subj || rec.Decision != DecisionApprove {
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
	svc.records[subj.Source.Repository] = append(svc.records[subj.Source.Repository], ApprovalDecisionRecord{
		ApprovalRecord: ApprovalRecord{
			Metadata: RecordMetadata{
				FormatVersion:      ApprovalRecordFormatVersion,
				Repository:         subj.Source.Repository,
				RecordedBy:         alice,
				RecordedUnixMillis: 1700000000000,
			},
			ApprovalID: "apr-injected-self",
			Subject:    subj,
			Decision:   DecisionApprove,
		},
		sequence: svc.nextSeq,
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
		RepositoryID:          subj.Source.Repository,
		ApprovalID:            recBob.ApprovalID,
		IdempotencyKey:        testIdemKey("revoke-bob"),
		ExpectedPolicyVersion: 0,
	}); err != nil {
		t.Fatal(err)
	}
	// Find eve's approval ID from ListDecisions and revoke it too.
	page, err := svc.ListDecisions(context.Background(), ListDecisionsRequest{
		RepositoryID:    subj.Source.Repository,
		ChangeRequestID: subj.Patchset.ChangeRequestID,
		PatchsetID:      &subj.Patchset.PatchsetID,
		PolicyVersion:   0,
		PageSize:        2,
	})
	if err != nil || len(page.Records) != 2 || page.NextCursor == "" {
		t.Fatalf("unexpected page 1: %+v (%v)", page, err)
	}
	page2, err := svc.ListDecisions(context.Background(), ListDecisionsRequest{
		RepositoryID:    subj.Source.Repository,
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
		if r.Metadata.RecordedBy.Principal == eve.Principal && r.Decision == DecisionApprove {
			if _, err := svc.RevokeApproval(context.Background(), RevokeApprovalRequest{
				RepositoryID:          subj.Source.Repository,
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
	if err != nil || !reflect.DeepEqual(rec1Replay, rec1) {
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
		RepositoryID:    subj.Source.Repository,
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
		RepositoryID:    subj.Source.Repository,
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
				RepositoryID:    subj.Source.Repository,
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

func TestVisibilityNonDisclosureAndCrossPatchsetStaleness(t *testing.T) {
	svc, auth, _, subj1 := defaultApprovalFixture(t)
	bob := testActor("bob", authz.Human, 2)
	eve := testActor("eve", authz.Human, 6)
	alice := testActor("alice", authz.Human, 1)

	// Record approval on immutable patchset ps-1.
	auth.setActor(bob)
	rec1, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj1,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("vis-ps1"),
		ExpectedPolicyVersion: 0,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create immutable patchset ps-2 on the same CR ("cr-1").
	subj2 := subj1
	subj2.Patchset = PatchsetIdentity{ChangeRequestID: "cr-1", PatchsetID: "ps-2", Ordinal: 1}
	subj2.Source.Changeset = testChangeset(t, 22)
	auth.mu.Lock()
	auth.provenance["cr-1/ps-2"] = PatchsetProvenance{Subject: subj2, Author: alice.Principal}
	auth.mu.Unlock()

	auth.setActor(eve)
	rec2, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj2,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("vis-ps2"),
		ExpectedPolicyVersion: 0,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Evaluating a brand-new immutable patchset ps-3 on the same CR (with no
	// approvals on ps-3) must surface STALE_PATCHSET from ps-1/ps-2 approvals.
	subj3 := subj2
	subj3.Patchset = PatchsetIdentity{ChangeRequestID: "cr-1", PatchsetID: "ps-3", Ordinal: 2}
	subj3.Source.Changeset = testChangeset(t, 33)
	auth.mu.Lock()
	auth.provenance["cr-1/ps-3"] = PatchsetProvenance{Subject: subj3, Author: alice.Principal}
	auth.mu.Unlock()
	eval3, err := svc.EvaluatePolicy(context.Background(), subj3)
	if err != nil || eval3.Satisfied || !slices.Contains(eval3.Reasons, workflowsv1.RejectionReason_STALE_PATCHSET) {
		t.Fatalf("immutable new patchset ps-3 expected STALE_PATCHSET, got %+v (%v)", eval3, err)
	}

	// Hide ps-2 (so only ps-1 is visible) and test ListDecisions(PatchsetID: nil)
	// with PageSize=1: must return ONLY rec1 with empty NextCursor (no cursor for hidden ps-2).
	auth.mu.Lock()
	delete(auth.provenance, "cr-1/ps-2")
	auth.mu.Unlock()
	page, err := svc.ListDecisions(context.Background(), ListDecisionsRequest{
		RepositoryID:    subj1.Source.Repository,
		ChangeRequestID: "cr-1",
		PatchsetID:      nil,
		PageSize:        1,
	})
	if err != nil || len(page.Records) != 1 || page.Records[0].ApprovalID != rec1.ApprovalID || page.NextCursor != "" {
		t.Fatalf("hidden ps-2 leaked or emitted trailing cursor: %+v (%v)", page, err)
	}

	// RecordDecision idempotent replay AND RevokeApproval must fail ErrNotFound once ps-1 is hidden.
	auth.mu.Lock()
	delete(auth.provenance, "cr-1/ps-1")
	auth.mu.Unlock()
	auth.setActor(bob)
	if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj1,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("vis-ps1"),
		ExpectedPolicyVersion: 0,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hidden idempotent RecordDecision replay got %v, want ErrNotFound", err)
	}
	if _, err := svc.RevokeApproval(context.Background(), RevokeApprovalRequest{
		RepositoryID:          subj1.Source.Repository,
		ApprovalID:            rec1.ApprovalID,
		IdempotencyKey:        testIdemKey("revoke-hidden-1"),
		ExpectedPolicyVersion: 0,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hidden RevokeApproval got %v, want ErrNotFound", err)
	}
	if _, err := svc.RevokeApproval(context.Background(), RevokeApprovalRequest{
		RepositoryID:          subj1.Source.Repository,
		ApprovalID:            rec2.ApprovalID,
		IdempotencyKey:        testIdemKey("revoke-hidden-2"),
		ExpectedPolicyVersion: 0,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hidden ps-2 RevokeApproval got %v, want ErrNotFound", err)
	}
}

func TestMultiReviewerExpertiseAndProvenanceValidation(t *testing.T) {
	svc, auth, _, subj := defaultApprovalFixture(t)
	bob := testActor("bob", authz.Human, 2)
	eve := testActor("eve", authz.Human, 6)
	carol := testActor("carol", authz.Human, 7)

	auth.mu.Lock()
	auth.reqs = []ApprovalRequirement{{
		RequirementID:                []byte("two-sec-experts"),
		IndependentReviewersRequired: 2,
		RequiredExpertiseIDs:         [][]byte{[]byte("security")},
	}}
	auth.expertise[bob.Principal] = [][]byte{[]byte("security")}
	// eve has NO security expertise; carol has security expertise.
	auth.expertise[carol.Principal] = [][]byte{[]byte("security")}
	auth.mu.Unlock()

	auth.setActor(bob)
	if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("exp-bob"),
		ExpectedPolicyVersion: 0,
	}); err != nil {
		t.Fatal(err)
	}
	auth.setActor(eve)
	if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("exp-eve"),
		ExpectedPolicyVersion: 0,
	}); err != nil {
		t.Fatal(err)
	}

	// 1 security expert (bob) + 1 non-expert (eve) must NOT satisfy IndependentReviewersRequired=2 with ["security"].
	eval, err := svc.EvaluatePolicy(context.Background(), subj)
	if err != nil || eval.Satisfied || !slices.Contains(eval.Reasons, workflowsv1.RejectionReason_REQUIRED_APPROVAL_MISSING) {
		t.Fatalf("1 expert + 1 non-expert falsely satisfied requirement: %+v (%v)", eval, err)
	}

	// Adding second security expert (carol) satisfies the requirement.
	auth.setActor(carol)
	if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("exp-carol"),
		ExpectedPolicyVersion: 0,
	}); err != nil {
		t.Fatal(err)
	}
	eval, err = svc.EvaluatePolicy(context.Background(), subj)
	if err != nil || !eval.Satisfied {
		t.Fatalf("2 security experts failed to satisfy requirement: %+v (%v)", eval, err)
	}

	// Oversized / empty expertise tags from ResolveReviewerExpertise fail closed.
	auth.mu.Lock()
	auth.expertise[bob.Principal] = [][]byte{{}}
	auth.mu.Unlock()
	if _, err := svc.EvaluatePolicy(context.Background(), subj); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("empty expertise tag got %v, want ErrCorruptData", err)
	}
	tooMany := make([][]byte, MaxExpertisePerReviewer+1)
	for i := range tooMany {
		tooMany[i] = []byte("tag")
	}
	auth.mu.Lock()
	auth.expertise[bob.Principal] = tooMany
	auth.mu.Unlock()
	if _, err := svc.EvaluatePolicy(context.Background(), subj); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("oversized expertise list got %v, want ErrResourceExhausted", err)
	}

	// Zero-value Author in PatchsetProvenance fails closed with ErrCorruptData.
	auth.mu.Lock()
	auth.expertise[bob.Principal] = [][]byte{[]byte("security")}
	prov := auth.provenance["cr-1/ps-1"]
	prov.Author = authz.PrincipalID{}
	auth.provenance["cr-1/ps-1"] = prov
	auth.mu.Unlock()
	if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subj,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("zero-author-rec"),
		ExpectedPolicyVersion: 0,
	}); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("zero Author in RecordDecision got %v, want ErrCorruptData", err)
	}
	if _, err := svc.EvaluatePolicy(context.Background(), subj); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("zero Author in EvaluatePolicy got %v, want ErrCorruptData", err)
	}
}

type blockingAuditSink struct {
	mu          sync.Mutex
	blockRepo   [16]byte
	entered     chan struct{}
	release     chan struct{}
	enteredOnce sync.Once
	err         error
}

func (s *blockingAuditSink) RecordApprovalAudit(ctx context.Context, ev ApprovalAuditEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if ev.RepositoryID == s.blockRepo {
		s.enteredOnce.Do(func() { close(s.entered) })
		select {
		case <-s.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s.mu.Lock()
	err := s.err
	s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return err
}

func TestNoGlobalMutexAcrossExternalIOAndAuditFailClosed(t *testing.T) {
	repoA := [16]byte{0xaa}
	repoB := [16]byte{0xbb}
	alice := testActor("alice", authz.Human, 1)
	bob := testActor("bob", authz.Human, 2)

	subjA := ApprovalSubject{
		Patchset:      PatchsetIdentity{ChangeRequestID: "cr-a", PatchsetID: "ps-a", Ordinal: 0},
		Source:        SourceRevision{Repository: repoA, Changeset: testChangeset(t, 11)},
		Policy:        PolicyIdentity{Repository: repoA, PolicyVersion: 0},
		HasTargetBase: true,
		TargetBase:    SourceRevision{Repository: repoA, Changeset: testChangeset(t, 12)},
	}
	subjB := ApprovalSubject{
		Patchset:      PatchsetIdentity{ChangeRequestID: "cr-b", PatchsetID: "ps-b", Ordinal: 0},
		Source:        SourceRevision{Repository: repoB, Changeset: testChangeset(t, 21)},
		Policy:        PolicyIdentity{Repository: repoB, PolicyVersion: 0},
		HasTargetBase: true,
		TargetBase:    SourceRevision{Repository: repoB, Changeset: testChangeset(t, 22)},
	}

	auth := newTestApprovalAuth(bob)
	auth.provenance["cr-a/ps-a"] = PatchsetProvenance{Subject: subjA, Author: alice.Principal}
	auth.provenance["cr-b/ps-b"] = PatchsetProvenance{Subject: subjB, Author: alice.Principal}
	auth.reqs = []ApprovalRequirement{{RequirementID: []byte("r1"), IndependentReviewersRequired: 1}}

	sink := &blockingAuditSink{
		blockRepo: repoA,
		entered:   make(chan struct{}),
		release:   make(chan struct{}),
	}
	svc, err := NewApprovalService(auth, sink, func() (time.Time, error) { return time.Unix(1000, 0).UTC(), nil }, ApprovalOptions{
		MaxRecordsPerRepo:  16,
		MaxIdempotencyKeys: 32,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Start RecordDecision on repoA, which blocks inside audit I/O.
	doneA := make(chan error, 1)
	go func() {
		_, e := svc.RecordDecision(context.Background(), RecordDecisionRequest{
			Subject:               subjA,
			Decision:              DecisionApprove,
			IdempotencyKey:        testIdemKey("repoA-slow"),
			ExpectedPolicyVersion: 0,
		})
		doneA <- e
	}()

	select {
	case <-sink.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("repoA did not enter audit sink")
	}

	// While repoA is blocked in external audit I/O, repoB must proceed without stalling!
	recB, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               subjB,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("repoB-fast"),
		ExpectedPolicyVersion: 0,
	})
	if err != nil {
		close(sink.release)
		t.Fatalf("repoB stalled or failed while repoA blocked in I/O: %v", err)
	}
	if _, err := svc.EvaluatePolicy(context.Background(), subjB); err != nil {
		close(sink.release)
		t.Fatalf("repoB EvaluatePolicy failed while repoA blocked: %v", err)
	}
	if _, err := svc.ListDecisions(context.Background(), ListDecisionsRequest{
		RepositoryID:    repoB,
		ChangeRequestID: "cr-b",
		PageSize:        10,
	}); err != nil {
		close(sink.release)
		t.Fatalf("repoB ListDecisions failed while repoA blocked: %v", err)
	}
	if _, err := svc.RevokeApproval(context.Background(), RevokeApprovalRequest{
		RepositoryID:          repoB,
		ApprovalID:            recB.ApprovalID,
		IdempotencyKey:        testIdemKey("repoB-revoke"),
		ExpectedPolicyVersion: 0,
	}); err != nil {
		close(sink.release)
		t.Fatalf("repoB RevokeApproval failed while repoA blocked: %v", err)
	}

	close(sink.release)
	if err := <-doneA; err != nil {
		t.Fatalf("repoA RecordDecision failed: %v", err)
	}

	// Audit failure on provenance mismatch must fail closed with ErrUnavailable,
	// and context cancellation during audit must preserve context.Canceled.
	staleSubjB := subjB
	staleSubjB.Source.Changeset = testChangeset(t, 99)
	sink.mu.Lock()
	sink.err = errors.New("audit down")
	sink.mu.Unlock()
	if _, err := svc.RecordDecision(context.Background(), RecordDecisionRequest{
		Subject:               staleSubjB,
		Decision:              DecisionApprove,
		IdempotencyKey:        testIdemKey("prov-audit-fail"),
		ExpectedPolicyVersion: 0,
	}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("provenance mismatch with audit failure got %v, want ErrUnavailable", err)
	}

	sinkCancel := &blockingAuditSink{
		blockRepo: repoA,
		entered:   make(chan struct{}),
		release:   make(chan struct{}),
	}
	svcCancel, err := NewApprovalService(auth, sinkCancel, func() (time.Time, error) { return time.Unix(1000, 0).UTC(), nil }, ApprovalOptions{
		MaxRecordsPerRepo:  16,
		MaxIdempotencyKeys: 32,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancelDone := make(chan error, 1)
	go func() {
		_, e := svcCancel.RecordDecision(ctx, RecordDecisionRequest{
			Subject:               subjA,
			Decision:              DecisionApprove,
			IdempotencyKey:        testIdemKey("ctx-cancel-audit"),
			ExpectedPolicyVersion: 0,
		})
		cancelDone <- e
	}()
	<-sinkCancel.entered
	cancel()
	if err := <-cancelDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx cancel during audit got %v, want context.Canceled", err)
	}
}
