package review

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	workflowsv1 "canopy.local/canopy/api/gen/workflows/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
)

const (
	ApprovalRecordFormatVersion uint32 = 1

	MinIdempotencyKeyBytes     = 16
	MaxIdempotencyKeyBytes     = 128
	MaxOpaqueReviewIDBytes     = 128
	MaxApprovalRequirements    = 64
	MaxExpertisePerRequirement = 64
	MaxExpertisePerReviewer    = 256
	MaxDisallowedApprovers     = 64
	MaxApprovalPageSize        = 128
	MaxApprovalRecordsPerRepo  = 4096
	MaxIdempotencyEntries      = 4096
)

var (
	ErrInvalidInput      = errors.New("invalid review input")
	ErrUnauthenticated   = errors.New("review authentication required")
	ErrPermissionDenied  = errors.New("review action denied")
	ErrSelfApproval      = fmt.Errorf("%w: author cannot self-approve", ErrPermissionDenied)
	ErrNotFound          = errors.New("review resource not available")
	ErrConflict          = errors.New("review state conflict")
	ErrStaleBinding      = errors.New("review binding is stale")
	ErrRevoked           = errors.New("review binding is revoked")
	ErrResourceExhausted = errors.New("review resource exhausted")
	ErrUnavailable       = errors.New("review authority unavailable")
	ErrCorruptData       = errors.New("corrupt review record")
)

type ApprovalAction string

const (
	ActionApprove        ApprovalAction = "approve"
	ActionRead           ApprovalAction = "read"
	ActionRevokeApproval ApprovalAction = "revoke_approval"
)

type ReviewDecision uint8

const (
	DecisionApprove        ReviewDecision = ReviewDecision(workflowsv1.ReviewDecision_APPROVE)
	DecisionRequestChanges ReviewDecision = ReviewDecision(workflowsv1.ReviewDecision_REQUEST_CHANGES)
	DecisionAbstain        ReviewDecision = ReviewDecision(workflowsv1.ReviewDecision_ABSTAIN)
)

func (d ReviewDecision) Validate() error {
	switch d {
	case DecisionApprove, DecisionRequestChanges, DecisionAbstain:
		return nil
	default:
		return ErrInvalidInput
	}
}

func (d ReviewDecision) ToProto() workflowsv1.ReviewDecision {
	switch d {
	case DecisionApprove:
		return workflowsv1.ReviewDecision_APPROVE
	case DecisionRequestChanges:
		return workflowsv1.ReviewDecision_REQUEST_CHANGES
	case DecisionAbstain:
		return workflowsv1.ReviewDecision_ABSTAIN
	default:
		return workflowsv1.ReviewDecision_REVIEW_DECISION_UNSPECIFIED
	}
}

type SourceRevision struct {
	RepositoryID [16]byte
	Changeset    model.ChangesetID
}

func (s SourceRevision) Validate() error {
	if s.Changeset.Validate() != nil {
		return ErrInvalidInput
	}
	return nil
}

type PolicyIdentity struct {
	RepositoryID  [16]byte
	PolicyVersion uint64 // zero is a valid version
}

type PatchsetIdentity struct {
	ChangeRequestID string
	PatchsetID      string
	Ordinal         uint64 // zero is valid for the initial patchset
}

func (p PatchsetIdentity) Validate() error {
	if len(p.ChangeRequestID) == 0 || len(p.ChangeRequestID) > MaxOpaqueReviewIDBytes ||
		len(p.PatchsetID) == 0 || len(p.PatchsetID) > MaxOpaqueReviewIDBytes {
		return ErrInvalidInput
	}
	return nil
}

// ApprovalSubject binds all four immutable components of a review target:
// exact patchset identity, exact source revision, exact policy version, and
// exact target base revision.
type ApprovalSubject struct {
	Patchset   PatchsetIdentity
	Source     SourceRevision
	Policy     PolicyIdentity
	TargetBase SourceRevision
}

func (s ApprovalSubject) Validate() error {
	if s.Patchset.Validate() != nil || s.Source.Validate() != nil || s.TargetBase.Validate() != nil {
		return ErrInvalidInput
	}
	if s.Policy.RepositoryID != s.Source.RepositoryID || s.TargetBase.RepositoryID != s.Source.RepositoryID {
		return ErrInvalidInput
	}
	return nil
}

// AuthenticatedActor is authority-resolved from a verified transport session,
// never from caller-supplied body names or changeset author metadata.
type AuthenticatedActor struct {
	Principal      authz.PrincipalID
	SessionBinding [32]byte
}

func (a AuthenticatedActor) Validate() error {
	if len(a.Principal.Issuer) == 0 || len(a.Principal.Issuer) > 4096 ||
		len(a.Principal.Subject) == 0 || len(a.Principal.Subject) > 4096 ||
		a.SessionBinding == ([32]byte{}) {
		return ErrUnauthenticated
	}
	switch a.Principal.Class {
	case authz.Human, authz.BuildJob, authz.ModelWorker, authz.ServiceAccount:
		return nil
	default:
		return ErrUnauthenticated
	}
}

// PatchsetProvenance is supplied by the trusted ApprovalAuthority and records
// the authoritative current patchset subject and author/delegation identities
// for separation-of-duties enforcement.
type PatchsetProvenance struct {
	Subject             ApprovalSubject
	Author              authz.PrincipalID
	DisallowedApprovers []authz.PrincipalID
	DelegationInitiator *authz.PrincipalID
	SourceRevoked       bool
	PatchsetStale       bool
}

type ApprovalRequirement struct {
	RequirementID                []byte
	IndependentReviewersRequired uint32
	RequiredExpertiseIDs         [][]byte
}

func (r ApprovalRequirement) Validate() error {
	if len(r.RequirementID) == 0 || len(r.RequirementID) > MaxOpaqueReviewIDBytes ||
		r.IndependentReviewersRequired == 0 ||
		len(r.RequiredExpertiseIDs) > MaxExpertisePerRequirement {
		return ErrInvalidInput
	}
	for _, id := range r.RequiredExpertiseIDs {
		if len(id) == 0 || len(id) > MaxOpaqueReviewIDBytes {
			return ErrInvalidInput
		}
	}
	return nil
}

type ApprovalRecord struct {
	FormatVersion      uint32
	RepositoryID       [16]byte
	RecordedBy         AuthenticatedActor
	RecordedUnixMillis int64
	ApprovalID         string
	Subject            ApprovalSubject
	Decision           ReviewDecision
	Revoked            bool
	RevokedBy          *AuthenticatedActor
	RevokedUnixMillis  int64
	sequence           uint64
}

type ApprovalEvaluation struct {
	Subject             ApprovalSubject
	Requirements        []ApprovalRequirement
	ApplicableDecisions []string
	Satisfied           bool
	Reasons             []workflowsv1.RejectionReason
}

type RecordDecisionRequest struct {
	Subject               ApprovalSubject
	Decision              ReviewDecision
	IdempotencyKey        []byte
	ExpectedPolicyVersion uint64
}

type RevokeApprovalRequest struct {
	RepositoryID          [16]byte
	ApprovalID            string
	IdempotencyKey        []byte
	ExpectedPolicyVersion uint64
}

type ListDecisionsRequest struct {
	RepositoryID    [16]byte
	ChangeRequestID string
	PatchsetID      *string
	PolicyVersion   uint64
	PageSize        uint32
	Cursor          string
}

type ListDecisionsPage struct {
	Records    []ApprovalRecord
	NextCursor string
}

type ApprovalAuditEvent struct {
	RepositoryID       [16]byte
	Actor              AuthenticatedActor
	Action             string
	ApprovalID         string
	Patchset           PatchsetIdentity
	PolicyVersion      uint64
	Decision           ReviewDecision
	Allowed            bool
	Reason             workflowsv1.RejectionReason
	RecordedUnixMillis int64
}

// ApprovalAuthority authenticates callers, enforces repository/policy
// authorization, resolves authoritative patchset provenance, and resolves
// policy approval requirements and reviewer expertise.
type ApprovalAuthority interface {
	Authenticate(ctx context.Context, repo [16]byte) (AuthenticatedActor, error)
	AuthorizeAction(ctx context.Context, actor AuthenticatedActor, repo [16]byte, policy PolicyIdentity, action ApprovalAction) error
	ResolvePatchset(ctx context.Context, actor AuthenticatedActor, patchset PatchsetIdentity, repo [16]byte) (PatchsetProvenance, error)
	ResolveRequirements(ctx context.Context, actor AuthenticatedActor, subject ApprovalSubject) ([]ApprovalRequirement, error)
	ResolveReviewerExpertise(ctx context.Context, reviewer authz.PrincipalID, subject ApprovalSubject) ([][]byte, error)
}

// ApprovalAuditSink persists tamper-evident audit entries for approval
// decisions, self-approval denials, revocations, and policy evaluations.
type ApprovalAuditSink interface {
	RecordApprovalAudit(ctx context.Context, event ApprovalAuditEvent) error
}

type ApprovalClock func() (time.Time, error)

type ApprovalOptions struct {
	MaxRecordsPerRepo  int
	MaxIdempotencyKeys int
}

func (o ApprovalOptions) validate() error {
	if o.MaxRecordsPerRepo < 1 || o.MaxRecordsPerRepo > MaxApprovalRecordsPerRepo ||
		o.MaxIdempotencyKeys < 1 || o.MaxIdempotencyKeys > MaxIdempotencyEntries {
		return ErrInvalidInput
	}
	return nil
}

type idempotencyKey struct {
	repo      [16]byte
	principal authz.PrincipalID
	op        string
	key       string
}

type idempotencyEntry struct {
	digest     [32]byte
	approvalID string
}

type ApprovalService struct {
	mu              sync.Mutex
	auth            ApprovalAuthority
	audit           ApprovalAuditSink
	clock           ApprovalClock
	opts            ApprovalOptions
	nextSeq         uint64
	records         map[[16]byte][]ApprovalRecord
	reservedRecords map[[16]byte]int
	byID            map[[16]byte]map[string]int
	idempotency     map[idempotencyKey]idempotencyEntry
	inflight        map[idempotencyKey]chan struct{}
}

func nilDep(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return r.IsNil()
	}
	return false
}

// NewApprovalService constructs a bounded approval decision & separation-of-duties
// evaluator with mandatory trusted authority, tamper-evident audit sink, and clock.
func NewApprovalService(auth ApprovalAuthority, audit ApprovalAuditSink, clock ApprovalClock, opts ApprovalOptions) (*ApprovalService, error) {
	if nilDep(auth) || nilDep(audit) || clock == nil {
		return nil, ErrInvalidInput
	}
	if err := opts.validate(); err != nil {
		return nil, err
	}
	return &ApprovalService{
		auth:            auth,
		audit:           audit,
		clock:           clock,
		opts:            opts,
		records:         make(map[[16]byte][]ApprovalRecord),
		reservedRecords: make(map[[16]byte]int),
		byID:            make(map[[16]byte]map[string]int),
		idempotency:     make(map[idempotencyKey]idempotencyEntry),
		inflight:        make(map[idempotencyKey]chan struct{}),
	}, nil
}

func validIdempotencyKey(k []byte) bool {
	return len(k) >= MinIdempotencyKeyBytes && len(k) <= MaxIdempotencyKeyBytes
}

func redactAuthError(ctx context.Context, err error) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		return nil
	}
	for _, sentinel := range []error{
		ErrUnauthenticated, ErrPermissionDenied, ErrNotFound,
		ErrInvalidInput, ErrConflict, ErrStaleBinding, ErrRevoked,
		ErrResourceExhausted, ErrUnavailable,
	} {
		if errors.Is(err, sentinel) {
			return sentinel
		}
	}
	return ErrPermissionDenied
}

func (s *ApprovalService) nowMillis(ctx context.Context) (int64, error) {
	if ctx == nil {
		return 0, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	t, err := s.clock()
	if cancel := ctx.Err(); cancel != nil {
		return 0, cancel
	}
	if err != nil || t.IsZero() {
		return 0, ErrUnavailable
	}
	return t.UTC().UnixMilli(), nil
}

func subjectDigest(subj ApprovalSubject, decision ReviewDecision) ([32]byte, error) {
	var zero [32]byte
	if err := subj.Validate(); err != nil {
		return zero, err
	}
	rawSrc, err := subj.Source.Changeset.TypedID().MarshalBinary()
	if err != nil {
		return zero, ErrInvalidInput
	}
	rawBase, err := subj.TargetBase.Changeset.TypedID().MarshalBinary()
	if err != nil {
		return zero, ErrInvalidInput
	}
	b := []byte("CANOPY\x00APPROVAL-INTENT\x00V1\x00")
	appendStr := func(v string) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	appendStr(subj.Patchset.ChangeRequestID)
	appendStr(subj.Patchset.PatchsetID)
	b = binary.BigEndian.AppendUint64(b, subj.Patchset.Ordinal)
	b = append(b, subj.Source.RepositoryID[:]...)
	b = append(b, rawSrc...)
	b = append(b, subj.Policy.RepositoryID[:]...)
	b = binary.BigEndian.AppendUint64(b, subj.Policy.PolicyVersion)
	b = append(b, subj.TargetBase.RepositoryID[:]...)
	b = append(b, rawBase...)
	b = append(b, byte(decision))
	return sha256.Sum256(b), nil
}

func clonePrincipal(p authz.PrincipalID) authz.PrincipalID {
	return authz.PrincipalID{
		Issuer:  strings.Clone(p.Issuer),
		Subject: strings.Clone(p.Subject),
		Class:   p.Class,
	}
}

func cloneActor(a AuthenticatedActor) AuthenticatedActor {
	return AuthenticatedActor{
		Principal:      clonePrincipal(a.Principal),
		SessionBinding: a.SessionBinding,
	}
}

func cloneSubject(s ApprovalSubject) ApprovalSubject {
	return ApprovalSubject{
		Patchset: PatchsetIdentity{
			ChangeRequestID: strings.Clone(s.Patchset.ChangeRequestID),
			PatchsetID:      strings.Clone(s.Patchset.PatchsetID),
			Ordinal:         s.Patchset.Ordinal,
		},
		Source:     s.Source,
		Policy:     s.Policy,
		TargetBase: s.TargetBase,
	}
}

func cloneRecord(r ApprovalRecord) ApprovalRecord {
	out := ApprovalRecord{
		FormatVersion:      r.FormatVersion,
		RepositoryID:       r.RepositoryID,
		RecordedBy:         cloneActor(r.RecordedBy),
		RecordedUnixMillis: r.RecordedUnixMillis,
		ApprovalID:         strings.Clone(r.ApprovalID),
		Subject:            cloneSubject(r.Subject),
		Decision:           r.Decision,
		Revoked:            r.Revoked,
		RevokedUnixMillis:  r.RevokedUnixMillis,
		sequence:           r.sequence,
	}
	if r.RevokedBy != nil {
		rb := cloneActor(*r.RevokedBy)
		out.RevokedBy = &rb
	}
	return out
}

func cloneRequirements(reqs []ApprovalRequirement) []ApprovalRequirement {
	out := make([]ApprovalRequirement, len(reqs))
	for i, r := range reqs {
		exp := make([][]byte, len(r.RequiredExpertiseIDs))
		for j, e := range r.RequiredExpertiseIDs {
			exp[j] = bytes.Clone(e)
		}
		out[i] = ApprovalRequirement{
			RequirementID:                bytes.Clone(r.RequirementID),
			IndependentReviewersRequired: r.IndependentReviewersRequired,
			RequiredExpertiseIDs:         exp,
		}
	}
	return out
}

func auditError(ctx context.Context, err error) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		return nil
	}
	return ErrUnavailable
}

func validPrincipal(p authz.PrincipalID) bool {
	if len(p.Issuer) == 0 || len(p.Issuer) > 4096 ||
		len(p.Subject) == 0 || len(p.Subject) > 4096 {
		return false
	}
	switch p.Class {
	case authz.Human, authz.BuildJob, authz.ModelWorker, authz.ServiceAccount:
		return true
	default:
		return false
	}
}

func validateProvenance(prov PatchsetProvenance) error {
	if len(prov.DisallowedApprovers) > MaxDisallowedApprovers {
		return ErrResourceExhausted
	}
	if !validPrincipal(prov.Author) {
		return ErrCorruptData
	}
	if prov.DelegationInitiator != nil && !validPrincipal(*prov.DelegationInitiator) {
		return ErrCorruptData
	}
	for _, disallowed := range prov.DisallowedApprovers {
		if !validPrincipal(disallowed) {
			return ErrCorruptData
		}
	}
	return nil
}

func validateReviewerExpertise(exp [][]byte) error {
	if len(exp) > MaxExpertisePerReviewer {
		return ErrResourceExhausted
	}
	for _, tag := range exp {
		if len(tag) == 0 || len(tag) > MaxOpaqueReviewIDBytes {
			return ErrCorruptData
		}
	}
	return nil
}

func holdsAllExpertise(held [][]byte, required [][]byte) bool {
	for _, needed := range required {
		found := false
		for _, tag := range held {
			if bytes.Equal(tag, needed) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func isDisallowedAuthor(p authz.PrincipalID, prov PatchsetProvenance) bool {
	if p == prov.Author {
		return true
	}
	if prov.DelegationInitiator != nil && p == *prov.DelegationInitiator {
		return true
	}
	for _, disallowed := range prov.DisallowedApprovers {
		if p == disallowed {
			return true
		}
	}
	return false
}

func checkProvenanceMatch(reqSubject ApprovalSubject, prov PatchsetProvenance) (workflowsv1.RejectionReason, error) {
	if prov.SourceRevoked {
		return workflowsv1.RejectionReason_SOURCE_REVOKED, ErrRevoked
	}
	if prov.PatchsetStale || reqSubject.Patchset != prov.Subject.Patchset {
		return workflowsv1.RejectionReason_STALE_PATCHSET, ErrStaleBinding
	}
	if reqSubject.Source != prov.Subject.Source {
		return workflowsv1.RejectionReason_STALE_SOURCE, ErrStaleBinding
	}
	if reqSubject.Policy != prov.Subject.Policy {
		return workflowsv1.RejectionReason_STALE_POLICY, ErrStaleBinding
	}
	if reqSubject.TargetBase != prov.Subject.TargetBase {
		return workflowsv1.RejectionReason_STALE_BASE, ErrStaleBinding
	}
	return workflowsv1.RejectionReason_REJECTION_REASON_UNSPECIFIED, nil
}

// RecordDecision records an actor's review decision against the exact immutable
// patchset/source/policy/target-base binding while enforcing separation of duties.
func (s *ApprovalService) RecordDecision(ctx context.Context, req RecordDecisionRequest) (ApprovalRecord, error) {
	if s == nil {
		return ApprovalRecord{}, ErrInvalidInput
	}
	if ctx == nil {
		return ApprovalRecord{}, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return ApprovalRecord{}, err
	}
	if err := req.Subject.Validate(); err != nil {
		return ApprovalRecord{}, err
	}
	if err := req.Decision.Validate(); err != nil {
		return ApprovalRecord{}, err
	}
	if !validIdempotencyKey(req.IdempotencyKey) || req.ExpectedPolicyVersion != req.Subject.Policy.PolicyVersion {
		return ApprovalRecord{}, ErrInvalidInput
	}
	digest, err := subjectDigest(req.Subject, req.Decision)
	if err != nil {
		return ApprovalRecord{}, err
	}

	repo := req.Subject.Source.RepositoryID
	actor, err := s.auth.Authenticate(ctx, repo)
	if err != nil {
		return ApprovalRecord{}, redactAuthError(ctx, err)
	}
	if actor.Validate() != nil {
		return ApprovalRecord{}, ErrUnauthenticated
	}
	if err = s.auth.AuthorizeAction(ctx, actor, repo, req.Subject.Policy, ActionApprove); err != nil {
		return ApprovalRecord{}, redactAuthError(ctx, err)
	}

	idemKey := idempotencyKey{
		repo:      repo,
		principal: clonePrincipal(actor.Principal),
		op:        "record",
		key:       string(req.IdempotencyKey),
	}

	// Authorize patchset visibility and verify provenance BEFORE idempotency
	// lookup so revoked/hidden visibility never leaks retained records or conflicts.
	prov, err := s.auth.ResolvePatchset(ctx, actor, req.Subject.Patchset, repo)
	if err != nil {
		return ApprovalRecord{}, redactAuthError(ctx, err)
	}
	if err = validateProvenance(prov); err != nil {
		return ApprovalRecord{}, err
	}

	var ch chan struct{}
	var reserved bool
	defer func() {
		if ch != nil {
			s.mu.Lock()
			if reserved {
				s.reservedRecords[repo]--
			}
			delete(s.inflight, idemKey)
			close(ch)
			s.mu.Unlock()
		}
	}()

	for {
		s.mu.Lock()
		if existing, ok := s.idempotency[idemKey]; ok {
			if existing.digest != digest {
				s.mu.Unlock()
				return ApprovalRecord{}, ErrConflict
			}
			idx := s.byID[repo][existing.approvalID]
			rec := cloneRecord(s.records[repo][idx])
			s.mu.Unlock()
			return rec, nil
		}
		if waitCh, busy := s.inflight[idemKey]; busy {
			s.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return ApprovalRecord{}, ctx.Err()
			}
		}
		if len(s.records[repo])+s.reservedRecords[repo] >= s.opts.MaxRecordsPerRepo ||
			len(s.idempotency)+len(s.inflight) >= s.opts.MaxIdempotencyKeys {
			s.mu.Unlock()
			return ApprovalRecord{}, ErrResourceExhausted
		}
		ch = make(chan struct{})
		s.inflight[idemKey] = ch
		s.reservedRecords[repo]++
		reserved = true
		s.mu.Unlock()
		break
	}

	if reason, matchErr := checkProvenanceMatch(req.Subject, prov); matchErr != nil {
		nowMs, clockErr := s.nowMillis(ctx)
		if clockErr != nil {
			return ApprovalRecord{}, clockErr
		}
		if auditErr := s.audit.RecordApprovalAudit(ctx, ApprovalAuditEvent{
			RepositoryID:       repo,
			Actor:              cloneActor(actor),
			Action:             "record_decision",
			Patchset:           cloneSubject(req.Subject).Patchset,
			PolicyVersion:      req.Subject.Policy.PolicyVersion,
			Decision:           req.Decision,
			Allowed:            false,
			Reason:             reason,
			RecordedUnixMillis: nowMs,
		}); auditErr != nil {
			return ApprovalRecord{}, auditError(ctx, auditErr)
		}
		return ApprovalRecord{}, matchErr
	}

	nowMs, err := s.nowMillis(ctx)
	if err != nil {
		return ApprovalRecord{}, err
	}

	// Separation of duties: authors, co-authors, and delegation initiators
	// cannot record an approval for their own patchset.
	if req.Decision == DecisionApprove && isDisallowedAuthor(actor.Principal, prov) {
		if auditErr := s.audit.RecordApprovalAudit(ctx, ApprovalAuditEvent{
			RepositoryID:       repo,
			Actor:              cloneActor(actor),
			Action:             "record_decision",
			Patchset:           cloneSubject(req.Subject).Patchset,
			PolicyVersion:      req.Subject.Policy.PolicyVersion,
			Decision:           req.Decision,
			Allowed:            false,
			Reason:             workflowsv1.RejectionReason_ACTION_DENIED,
			RecordedUnixMillis: nowMs,
		}); auditErr != nil {
			return ApprovalRecord{}, auditError(ctx, auditErr)
		}
		return ApprovalRecord{}, ErrSelfApproval
	}

	// Recheck policy/authorization immediately before audit and commit, with s.mu unlocked.
	if err = s.auth.AuthorizeAction(ctx, actor, repo, req.Subject.Policy, ActionApprove); err != nil {
		return ApprovalRecord{}, redactAuthError(ctx, err)
	}

	s.mu.Lock()
	seq := s.nextSeq + 1
	s.nextSeq = seq
	s.mu.Unlock()

	idHash := sha256.Sum256(append(digest[:], binary.BigEndian.AppendUint64(nil, seq)...))
	approvalID := "apr-" + hex.EncodeToString(idHash[:16])

	rec := ApprovalRecord{
		FormatVersion:      ApprovalRecordFormatVersion,
		RepositoryID:       repo,
		RecordedBy:         cloneActor(actor),
		RecordedUnixMillis: nowMs,
		ApprovalID:         approvalID,
		Subject:            cloneSubject(req.Subject),
		Decision:           req.Decision,
		sequence:           seq,
	}

	if err = s.audit.RecordApprovalAudit(ctx, ApprovalAuditEvent{
		RepositoryID:       repo,
		Actor:              cloneActor(actor),
		Action:             "record_decision",
		ApprovalID:         approvalID,
		Patchset:           cloneSubject(req.Subject).Patchset,
		PolicyVersion:      req.Subject.Policy.PolicyVersion,
		Decision:           req.Decision,
		Allowed:            true,
		RecordedUnixMillis: nowMs,
	}); err != nil {
		return ApprovalRecord{}, auditError(ctx, err)
	}

	s.mu.Lock()
	if s.byID[repo] == nil {
		s.byID[repo] = make(map[string]int)
	}
	idx := len(s.records[repo])
	s.records[repo] = append(s.records[repo], rec)
	s.byID[repo][approvalID] = idx
	s.idempotency[idemKey] = idempotencyEntry{digest: digest, approvalID: approvalID}
	s.reservedRecords[repo]--
	reserved = false
	delete(s.inflight, idemKey)
	close(ch)
	ch = nil
	s.mu.Unlock()

	return cloneRecord(rec), nil
}

// RevokeApproval permanently marks an existing approval decision as revoked
// without deleting historical record lineage.
func (s *ApprovalService) RevokeApproval(ctx context.Context, req RevokeApprovalRequest) (ApprovalRecord, error) {
	if s == nil || ctx == nil {
		return ApprovalRecord{}, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return ApprovalRecord{}, err
	}
	if len(req.ApprovalID) == 0 || len(req.ApprovalID) > MaxOpaqueReviewIDBytes || !validIdempotencyKey(req.IdempotencyKey) {
		return ApprovalRecord{}, ErrInvalidInput
	}
	policy := PolicyIdentity{RepositoryID: req.RepositoryID, PolicyVersion: req.ExpectedPolicyVersion}
	actor, err := s.auth.Authenticate(ctx, req.RepositoryID)
	if err != nil {
		return ApprovalRecord{}, redactAuthError(ctx, err)
	}
	if actor.Validate() != nil {
		return ApprovalRecord{}, ErrUnauthenticated
	}
	if err = s.auth.AuthorizeAction(ctx, actor, req.RepositoryID, policy, ActionRevokeApproval); err != nil {
		return ApprovalRecord{}, redactAuthError(ctx, err)
	}

	h := sha256.New()
	h.Write([]byte("CANOPY\x00APPROVAL-REVOKE\x00V1\x00"))
	h.Write(req.RepositoryID[:])
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(req.ApprovalID))))
	h.Write([]byte(req.ApprovalID))
	h.Write(binary.BigEndian.AppendUint64(nil, req.ExpectedPolicyVersion))
	var digest [32]byte
	copy(digest[:], h.Sum(nil))

	idemKey := idempotencyKey{
		repo:      req.RepositoryID,
		principal: clonePrincipal(actor.Principal),
		op:        "revoke",
		key:       string(req.IdempotencyKey),
	}

	var ch chan struct{}
	defer func() {
		if ch != nil {
			s.mu.Lock()
			delete(s.inflight, idemKey)
			close(ch)
			s.mu.Unlock()
		}
	}()

	var targetID string
	var cur ApprovalRecord
	var replay, conflict bool
	for {
		s.mu.Lock()
		if existing, ok := s.idempotency[idemKey]; ok {
			idx := s.byID[req.RepositoryID][existing.approvalID]
			cur = cloneRecord(s.records[req.RepositoryID][idx])
			conflict = existing.digest != digest
			replay = true
			s.mu.Unlock()
			break
		}
		if waitCh, busy := s.inflight[idemKey]; busy {
			s.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return ApprovalRecord{}, ctx.Err()
			}
		}
		idx, found := s.byID[req.RepositoryID][req.ApprovalID]
		if !found {
			s.mu.Unlock()
			return ApprovalRecord{}, ErrNotFound
		}
		if len(s.idempotency)+len(s.inflight) >= s.opts.MaxIdempotencyKeys {
			s.mu.Unlock()
			return ApprovalRecord{}, ErrResourceExhausted
		}
		cur = cloneRecord(s.records[req.RepositoryID][idx])
		targetID = cur.ApprovalID
		ch = make(chan struct{})
		s.inflight[idemKey] = ch
		s.mu.Unlock()
		break
	}

	// Authorize target patchset visibility before returning or mutating so
	// hidden/missing approval IDs are indistinguishable (ErrNotFound).
	if _, err = s.auth.ResolvePatchset(ctx, actor, cur.Subject.Patchset, req.RepositoryID); err != nil {
		return ApprovalRecord{}, redactAuthError(ctx, err)
	}
	if conflict {
		return ApprovalRecord{}, ErrConflict
	}
	if replay {
		return cur, nil
	}

	nowMs, err := s.nowMillis(ctx)
	if err != nil {
		return ApprovalRecord{}, err
	}

	if !cur.Revoked {
		if err = s.auth.AuthorizeAction(ctx, actor, req.RepositoryID, policy, ActionRevokeApproval); err != nil {
			return ApprovalRecord{}, redactAuthError(ctx, err)
		}
		if err = s.audit.RecordApprovalAudit(ctx, ApprovalAuditEvent{
			RepositoryID:       req.RepositoryID,
			Actor:              cloneActor(actor),
			Action:             "revoke_approval",
			ApprovalID:         cur.ApprovalID,
			Patchset:           cloneSubject(cur.Subject).Patchset,
			PolicyVersion:      req.ExpectedPolicyVersion,
			Decision:           cur.Decision,
			Allowed:            true,
			Reason:             workflowsv1.RejectionReason_APPROVAL_REVOKED,
			RecordedUnixMillis: nowMs,
		}); err != nil {
			return ApprovalRecord{}, auditError(ctx, err)
		}
	}

	s.mu.Lock()
	idx := s.byID[req.RepositoryID][targetID]
	latest := s.records[req.RepositoryID][idx]
	if !latest.Revoked {
		rb := cloneActor(actor)
		latest.Revoked = true
		latest.RevokedBy = &rb
		latest.RevokedUnixMillis = nowMs
		s.records[req.RepositoryID][idx] = latest
	}
	s.idempotency[idemKey] = idempotencyEntry{digest: digest, approvalID: latest.ApprovalID}
	out := cloneRecord(latest)
	delete(s.inflight, idemKey)
	close(ch)
	ch = nil
	s.mu.Unlock()
	return out, nil
}

// ListDecisions returns historical approval records scoped to a repository and
// change request (or exact patchset) in stable authority-assigned ID order.
// Preserves original subjects and revocation state without relabeling.
func (s *ApprovalService) ListDecisions(ctx context.Context, req ListDecisionsRequest) (ListDecisionsPage, error) {
	if s == nil || ctx == nil {
		return ListDecisionsPage{}, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return ListDecisionsPage{}, err
	}
	if len(req.ChangeRequestID) == 0 || len(req.ChangeRequestID) > MaxOpaqueReviewIDBytes ||
		len(req.Cursor) > MaxOpaqueReviewIDBytes ||
		req.PageSize == 0 || req.PageSize > MaxApprovalPageSize {
		return ListDecisionsPage{}, ErrInvalidInput
	}
	if req.PatchsetID != nil && (len(*req.PatchsetID) == 0 || len(*req.PatchsetID) > MaxOpaqueReviewIDBytes) {
		return ListDecisionsPage{}, ErrInvalidInput
	}

	policy := PolicyIdentity{RepositoryID: req.RepositoryID, PolicyVersion: req.PolicyVersion}
	actor, err := s.auth.Authenticate(ctx, req.RepositoryID)
	if err != nil {
		return ListDecisionsPage{}, redactAuthError(ctx, err)
	}
	if actor.Validate() != nil {
		return ListDecisionsPage{}, ErrUnauthenticated
	}
	if err = s.auth.AuthorizeAction(ctx, actor, req.RepositoryID, policy, ActionRead); err != nil {
		return ListDecisionsPage{}, redactAuthError(ctx, err)
	}

	if req.PatchsetID != nil {
		// Authorize target patchset identity before lookup so hidden/foreign/missing
		// share ErrNotFound.
		ps := PatchsetIdentity{ChangeRequestID: req.ChangeRequestID, PatchsetID: *req.PatchsetID}
		if _, err = s.auth.ResolvePatchset(ctx, actor, ps, req.RepositoryID); err != nil {
			return ListDecisionsPage{}, redactAuthError(ctx, err)
		}
	}

	s.mu.Lock()
	all := s.records[req.RepositoryID]
	candidates := make([]ApprovalRecord, 0, len(all))
	for _, rec := range all {
		if rec.Subject.Patchset.ChangeRequestID != req.ChangeRequestID {
			continue
		}
		if req.PatchsetID != nil && rec.Subject.Patchset.PatchsetID != *req.PatchsetID {
			continue
		}
		candidates = append(candidates, cloneRecord(rec))
	}
	s.mu.Unlock()

	// Authorize every distinct candidate patchset before filtering, sorting, or
	// emitting a pagination cursor so hidden patchsets/CRs cannot be enumerated.
	visible := make(map[PatchsetIdentity]bool)
	matching := make([]ApprovalRecord, 0, len(candidates))
	for _, rec := range candidates {
		ps := rec.Subject.Patchset
		ok, checked := visible[ps]
		if !checked {
			_, resolveErr := s.auth.ResolvePatchset(ctx, actor, ps, req.RepositoryID)
			if resolveErr == nil {
				ok = true
			} else {
				redacted := redactAuthError(ctx, resolveErr)
				if !errors.Is(redacted, ErrNotFound) && !errors.Is(redacted, ErrPermissionDenied) {
					return ListDecisionsPage{}, redacted
				}
				ok = false
			}
			visible[ps] = ok
		}
		if ok {
			matching = append(matching, rec)
		}
	}

	slices.SortFunc(matching, func(a, b ApprovalRecord) int {
		return cmp.Compare(a.ApprovalID, b.ApprovalID)
	})

	start := 0
	if req.Cursor != "" {
		found := false
		for i, rec := range matching {
			if rec.ApprovalID > req.Cursor {
				start = i
				found = true
				break
			}
		}
		if !found {
			return ListDecisionsPage{}, nil
		}
	}
	end := min(start+int(req.PageSize), len(matching))
	var nextCursor string
	if end < len(matching) {
		nextCursor = matching[end-1].ApprovalID
	}
	return ListDecisionsPage{
		Records:    matching[start:end],
		NextCursor: nextCursor,
	}, nil
}

// EvaluatePolicy evaluates whether independent, non-author, non-stale,
// non-revoked approvals satisfy every policy requirement for subject.
func (s *ApprovalService) EvaluatePolicy(ctx context.Context, subject ApprovalSubject) (ApprovalEvaluation, error) {
	if s == nil || ctx == nil {
		return ApprovalEvaluation{}, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return ApprovalEvaluation{}, err
	}
	if err := subject.Validate(); err != nil {
		return ApprovalEvaluation{}, err
	}

	repo := subject.Source.RepositoryID
	actor, err := s.auth.Authenticate(ctx, repo)
	if err != nil {
		return ApprovalEvaluation{}, redactAuthError(ctx, err)
	}
	if actor.Validate() != nil {
		return ApprovalEvaluation{}, ErrUnauthenticated
	}
	if err = s.auth.AuthorizeAction(ctx, actor, repo, subject.Policy, ActionRead); err != nil {
		return ApprovalEvaluation{}, redactAuthError(ctx, err)
	}

	prov, err := s.auth.ResolvePatchset(ctx, actor, subject.Patchset, repo)
	if err != nil {
		return ApprovalEvaluation{}, redactAuthError(ctx, err)
	}
	if err = validateProvenance(prov); err != nil {
		return ApprovalEvaluation{}, err
	}
	reqs, err := s.auth.ResolveRequirements(ctx, actor, subject)
	if err != nil {
		return ApprovalEvaluation{}, redactAuthError(ctx, err)
	}
	if len(reqs) > MaxApprovalRequirements {
		return ApprovalEvaluation{}, ErrResourceExhausted
	}
	for _, r := range reqs {
		if err = r.Validate(); err != nil {
			return ApprovalEvaluation{}, ErrInvalidInput
		}
	}

	out := ApprovalEvaluation{
		Subject:      cloneSubject(subject),
		Requirements: cloneRequirements(reqs),
	}

	addReason := func(reason workflowsv1.RejectionReason) {
		if reason != workflowsv1.RejectionReason_REJECTION_REASON_UNSPECIFIED && !slices.Contains(out.Reasons, reason) {
			out.Reasons = append(out.Reasons, reason)
		}
	}

	var provenanceMismatch bool
	if prov.SourceRevoked {
		addReason(workflowsv1.RejectionReason_SOURCE_REVOKED)
		provenanceMismatch = true
	}
	if prov.PatchsetStale || subject.Patchset != prov.Subject.Patchset {
		addReason(workflowsv1.RejectionReason_STALE_PATCHSET)
		provenanceMismatch = true
	}
	if subject.Source != prov.Subject.Source {
		addReason(workflowsv1.RejectionReason_STALE_SOURCE)
		provenanceMismatch = true
	}
	if subject.Policy != prov.Subject.Policy {
		addReason(workflowsv1.RejectionReason_STALE_POLICY)
		provenanceMismatch = true
	}
	if subject.TargetBase != prov.Subject.TargetBase {
		addReason(workflowsv1.RejectionReason_STALE_BASE)
		provenanceMismatch = true
	}
	if provenanceMismatch {
		return s.finalizeEvaluation(ctx, actor, out)
	}
	if len(reqs) == 0 {
		// Empty requirements never imply approval (workflows.proto).
		addReason(workflowsv1.RejectionReason_REQUIRED_APPROVAL_MISSING)
		return s.finalizeEvaluation(ctx, actor, out)
	}

	// Snapshot repository records for this ChangeRequestID under lock (across
	// all immutable patchsets of the CR so prior-patchset approvals report STALE_PATCHSET).
	s.mu.Lock()
	rawRecords := s.records[repo]
	candidates := make([]ApprovalRecord, 0, len(rawRecords))
	for _, rec := range rawRecords {
		if rec.Subject.Patchset.ChangeRequestID == subject.Patchset.ChangeRequestID {
			candidates = append(candidates, cloneRecord(rec))
		}
	}
	s.mu.Unlock()

	// Sort chronologically by store sequence so latest decision per independent
	// principal supersedes earlier decisions on the exact same subject.
	slices.SortFunc(candidates, func(a, b ApprovalRecord) int {
		return cmp.Compare(a.sequence, b.sequence)
	})

	type activeDecision struct {
		record ApprovalRecord
	}
	latestByPrincipal := make(map[authz.PrincipalID]activeDecision)
	sawRevoked := false
	var staleReason workflowsv1.RejectionReason

	for _, rec := range candidates {
		if rec.Subject.Patchset != subject.Patchset {
			if staleReason == 0 {
				staleReason = workflowsv1.RejectionReason_STALE_PATCHSET
			}
			continue
		}
		if rec.Subject.Source != subject.Source {
			if staleReason == 0 {
				staleReason = workflowsv1.RejectionReason_STALE_SOURCE
			}
			continue
		}
		if rec.Subject.Policy != subject.Policy {
			if staleReason == 0 {
				staleReason = workflowsv1.RejectionReason_STALE_POLICY
			}
			continue
		}
		if rec.Subject.TargetBase != subject.TargetBase {
			if staleReason == 0 {
				staleReason = workflowsv1.RejectionReason_STALE_BASE
			}
			continue
		}
		// Defense in depth: authors, co-authors, and delegation initiators can
		// never satisfy independent approval requirements even if present.
		if isDisallowedAuthor(rec.RecordedBy.Principal, prov) {
			continue
		}
		if rec.Revoked {
			sawRevoked = true
		}
		latestByPrincipal[rec.RecordedBy.Principal] = activeDecision{record: rec}
	}

	var blockingChanges bool
	var approving []ApprovalRecord
	for _, act := range latestByPrincipal {
		if act.record.Revoked {
			continue
		}
		out.ApplicableDecisions = append(out.ApplicableDecisions, act.record.ApprovalID)
		switch act.record.Decision {
		case DecisionRequestChanges:
			blockingChanges = true
		case DecisionApprove:
			approving = append(approving, act.record)
		}
	}
	slices.Sort(out.ApplicableDecisions)

	if blockingChanges {
		if sawRevoked {
			addReason(workflowsv1.RejectionReason_APPROVAL_REVOKED)
		}
		addReason(workflowsv1.RejectionReason_REQUIRED_APPROVAL_MISSING)
		return s.finalizeEvaluation(ctx, actor, out)
	}

	// Resolve trusted expertise tags for each independent approving principal.
	expertiseByPrincipal := make(map[authz.PrincipalID][][]byte, len(approving))
	for _, rec := range approving {
		exp, expErr := s.auth.ResolveReviewerExpertise(ctx, rec.RecordedBy.Principal, subject)
		if expErr != nil {
			return ApprovalEvaluation{}, redactAuthError(ctx, expErr)
		}
		if err = validateReviewerExpertise(exp); err != nil {
			return ApprovalEvaluation{}, err
		}
		expertiseByPrincipal[rec.RecordedBy.Principal] = exp
	}

	for _, req := range reqs {
		qualifying := uint32(0)
		for _, rec := range approving {
			if holdsAllExpertise(expertiseByPrincipal[rec.RecordedBy.Principal], req.RequiredExpertiseIDs) {
				qualifying++
			}
		}
		if qualifying < req.IndependentReviewersRequired {
			if sawRevoked {
				addReason(workflowsv1.RejectionReason_APPROVAL_REVOKED)
			}
			if staleReason != 0 {
				addReason(staleReason)
			}
			addReason(workflowsv1.RejectionReason_REQUIRED_APPROVAL_MISSING)
		}
	}

	out.Satisfied = len(out.Reasons) == 0
	return s.finalizeEvaluation(ctx, actor, out)
}

func (s *ApprovalService) finalizeEvaluation(ctx context.Context, actor AuthenticatedActor, out ApprovalEvaluation) (ApprovalEvaluation, error) {
	nowMs, err := s.nowMillis(ctx)
	if err != nil {
		return ApprovalEvaluation{}, err
	}
	var primaryReason workflowsv1.RejectionReason
	if len(out.Reasons) > 0 {
		primaryReason = out.Reasons[0]
	}
	if err = s.audit.RecordApprovalAudit(ctx, ApprovalAuditEvent{
		RepositoryID:       out.Subject.Source.RepositoryID,
		Actor:              cloneActor(actor),
		Action:             "evaluate_policy",
		Patchset:           cloneSubject(out.Subject).Patchset,
		PolicyVersion:      out.Subject.Policy.PolicyVersion,
		Allowed:            out.Satisfied,
		Reason:             primaryReason,
		RecordedUnixMillis: nowMs,
	}); err != nil {
		return ApprovalEvaluation{}, auditError(ctx, err)
	}
	return out, nil
}
