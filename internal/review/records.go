// Package review persists immutable patchsets, change requests, and
// revision-linked review metadata with optimistic version checks and
// source-revision integrity bindings.
package review

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

var (
	ErrInvalidArgument    = metadata.ErrInvalidArgument
	ErrUnauthenticated    = metadata.ErrUnauthenticated
	ErrPermissionDenied   = metadata.ErrPermissionDenied
	ErrNotFound           = metadata.ErrNotFound
	ErrConflict           = metadata.ErrConflict
	ErrFailedPrecondition = metadata.ErrFailedPrecondition
	ErrResourceExhausted  = metadata.ErrResourceExhausted
	ErrUnavailable        = metadata.ErrUnavailable
	ErrCorruptData        = metadata.ErrCorruptData

	// ErrVersionConflict reports an optimistic ExpectedVersion mismatch.
	ErrVersionConflict = fmt.Errorf("%w: version mismatch", metadata.ErrConflict)
	// ErrPatchsetImmutable reports an attempt to overwrite or retarget an existing patchset.
	ErrPatchsetImmutable = fmt.Errorf("%w: patchset is immutable", metadata.ErrConflict)
	// ErrSourceMismatch reports review metadata whose source revision or base disagrees with the stored patchset.
	ErrSourceMismatch = fmt.Errorf("%w: source revision mismatch", metadata.ErrConflict)
)

const (
	RecordFormatVersion uint32 = 1

	MaxRecordIDBytes       = 128
	MaxMutationKeyBytes    = metadata.MaxMutationKeyBytes
	MaxTitleBytes          = 1024
	MaxDescriptionBytes    = 65536
	MaxRelatedWorkItems    = 64
	MaxRelatedWorkBytes    = 256
	MaxCommentBytes        = 65536
	MaxSessionBindingBytes = 128
	MaxClaimBytes          = 256
	MaxPageSize            = 128
)

// Action identifies a repository review operation authorized before lookup or mutation.
type Action string

const (
	ActionCreateChangeRequest Action = "review.create_change_request"
	ActionUpdateChangeRequest Action = "review.update_change_request"
	ActionAddPatchset         Action = "review.add_patchset"
	ActionAddThread           Action = "review.add_thread"
	ActionResolveThread       Action = "review.resolve_thread"
	ActionRecordApproval      Action = "review.record_approval"
	ActionRecordPublication   Action = "review.record_publication"
	ActionReadDetails         Action = "review.read_details"
)

// ReviewDecision enumerates patchset review outcomes.
type ReviewDecision uint8

const (
	DecisionUnspecified ReviewDecision = iota
	DecisionApprove
	DecisionRequestChanges
	DecisionAbstain
)

// RequestScope carries the authenticated caller context, session binding,
// target repository, and policy version evaluated for a single operation.
type RequestScope struct {
	Repository     [16]byte
	Identity       authz.Identity
	SessionBinding []byte
	PolicyVersion  uint64
}

func (s RequestScope) validate() error {
	if len(s.Identity.Principal.Issuer) == 0 || len(s.Identity.Principal.Issuer) > MaxClaimBytes ||
		len(s.Identity.Principal.Subject) == 0 || len(s.Identity.Principal.Subject) > MaxClaimBytes {
		return ErrInvalidArgument
	}
	switch s.Identity.Principal.Class {
	case authz.Human, authz.BuildJob, authz.ModelWorker, authz.ServiceAccount:
	default:
		return ErrInvalidArgument
	}
	if len(s.SessionBinding) == 0 || len(s.SessionBinding) > MaxSessionBindingBytes {
		return ErrInvalidArgument
	}
	return nil
}

func (s RequestScope) metadataScope() metadata.Scope {
	return metadata.Scope{
		Repository:    s.Repository,
		Principal:     s.Identity.Principal.Subject,
		Session:       string(s.SessionBinding),
		PolicyVersion: s.PolicyVersion,
	}
}

// SourceRevision binds a canonical changeset ID to its owning repository.
type SourceRevision struct {
	Repository [16]byte
	Changeset  model.ChangesetID
}

func (r SourceRevision) validate(repo [16]byte) error {
	if r.Repository != repo || r.Changeset.Validate() != nil {
		return ErrInvalidArgument
	}
	return nil
}

// PolicyIdentity identifies the immutable repository policy evaluated for a record.
type PolicyIdentity struct {
	Repository    [16]byte
	PolicyVersion uint64
}

// AuthenticatedActor captures server-verified audit provenance on stored records.
type AuthenticatedActor struct {
	Principal      authz.PrincipalID
	SessionBinding []byte
}

func (a AuthenticatedActor) clone() AuthenticatedActor {
	return AuthenticatedActor{
		Principal:      a.Principal,
		SessionBinding: bytes.Clone(a.SessionBinding),
	}
}

// RecordMetadata holds immutable versioned provenance recorded on mutation commit.
type RecordMetadata struct {
	FormatVersion      uint32
	Repository         [16]byte
	RecordedBy         AuthenticatedActor
	RecordedUnixMillis int64
}

func (m RecordMetadata) clone() RecordMetadata {
	return RecordMetadata{
		FormatVersion:      m.FormatVersion,
		Repository:         m.Repository,
		RecordedBy:         m.RecordedBy.clone(),
		RecordedUnixMillis: m.RecordedUnixMillis,
	}
}

// PatchsetIdentity uniquely identifies one immutable patchset revision within a change request.
type PatchsetIdentity struct {
	ChangeRequestID string
	PatchsetID      string
	Ordinal         uint64
}

// Patchset is an immutable source/base snapshot attached to a change request.
type Patchset struct {
	Metadata RecordMetadata
	Identity PatchsetIdentity
	Source   SourceRevision
	HasBase  bool
	Base     SourceRevision
}

func (p Patchset) clone() Patchset {
	out := p
	out.Metadata = p.Metadata.clone()
	return out
}

// ChangeRequest tracks mutable review metadata alongside its current immutable patchset.
type ChangeRequest struct {
	Metadata        RecordMetadata
	ID              string
	Version         uint64
	Title           []byte
	Description     []byte
	CurrentPatchset Patchset
	RelatedWork     [][]byte
}

func (c ChangeRequest) clone() ChangeRequest {
	out := c
	out.Metadata = c.Metadata.clone()
	out.Title = bytes.Clone(c.Title)
	out.Description = bytes.Clone(c.Description)
	out.CurrentPatchset = c.CurrentPatchset.clone()
	if len(c.RelatedWork) > 0 {
		out.RelatedWork = make([][]byte, len(c.RelatedWork))
		for i, rw := range c.RelatedWork {
			out.RelatedWork[i] = bytes.Clone(rw)
		}
	}
	return out
}

// RangeAnchor anchors a review thread to an exact source revision and raw path span.
type RangeAnchor struct {
	Source           SourceRevision
	Path             []byte
	StartLine        uint64
	EndLineExclusive uint64
}

func (a RangeAnchor) validate(repo [16]byte) error {
	if a.Source.validate(repo) != nil || model.ValidatePath(a.Path) != nil || a.EndLineExclusive <= a.StartLine {
		return ErrInvalidArgument
	}
	return nil
}

func (a RangeAnchor) clone() RangeAnchor {
	out := a
	out.Path = bytes.Clone(a.Path)
	return out
}

// ThreadRecord links a versioned review discussion thread to one exact immutable patchset.
type ThreadRecord struct {
	Metadata    RecordMetadata
	ThreadID    string
	Patchset    PatchsetIdentity
	RangeAnchor RangeAnchor
	Comment     []byte
	Version     uint64
	Resolved    bool
}

func (t ThreadRecord) clone() ThreadRecord {
	out := t
	out.Metadata = t.Metadata.clone()
	out.RangeAnchor = t.RangeAnchor.clone()
	out.Comment = bytes.Clone(t.Comment)
	return out
}

// ApprovalSubject binds an approval record to exact patchset, source, base, and policy identities.
type ApprovalSubject struct {
	Patchset      PatchsetIdentity
	Source        SourceRevision
	Policy        PolicyIdentity
	HasTargetBase bool
	TargetBase    SourceRevision
}

// ApprovalRecord stores an immutable review decision against an ApprovalSubject.
type ApprovalRecord struct {
	Metadata   RecordMetadata
	ApprovalID string
	Subject    ApprovalSubject
	Decision   ReviewDecision
}

func (a ApprovalRecord) clone() ApprovalRecord {
	out := a
	out.Metadata = a.Metadata.clone()
	return out
}

// PublicationRecord stores immutable revision-linked publication provenance.
type PublicationRecord struct {
	Metadata      RecordMetadata
	PublicationID metadata.PublicationID
	Source        SourceRevision
	Policy        PolicyIdentity
}

func (p PublicationRecord) clone() PublicationRecord {
	out := p
	out.Metadata = p.Metadata.clone()
	return out
}

// Authorizer enforces authentication, repository capabilities, and policy freshness.
type Authorizer interface {
	Authorize(ctx context.Context, scope RequestScope, action Action, source, base *SourceRevision) error
}

// SourceVerifier verifies that a source or base changeset is durably published in scope.Repository.
// metadata.Port satisfies this interface directly.
type SourceVerifier interface {
	GetPublication(ctx context.Context, scope metadata.Scope, id model.ChangesetID) (metadata.Publication, error)
}

// Clock returns authoritative server UTC time.
type Clock func() (time.Time, error)

// StoreOptions configures finite capacity limits for RecordStore.
type StoreOptions struct {
	MaxRepositories           int
	MaxChangeRequestsPerRepo  int
	MaxPatchsetsPerCR         int
	MaxThreadsPerCR           int
	MaxApprovalsPerCR         int
	MaxPublicationsPerRepo    int
	MaxIdempotencyKeysPerRepo int
}

// DefaultStoreOptions returns conservative bounded limits matching workflows-v1.
func DefaultStoreOptions() StoreOptions {
	return StoreOptions{
		MaxRepositories:           1024,
		MaxChangeRequestsPerRepo:  16384,
		MaxPatchsetsPerCR:         1024,
		MaxThreadsPerCR:           4096,
		MaxApprovalsPerCR:         4096,
		MaxPublicationsPerRepo:    65536,
		MaxIdempotencyKeysPerRepo: 65536,
	}
}

type idempotencyKey struct {
	issuer  string
	subject string
	class   authz.PrincipalClass
	key     string
}

type idempotencyEntry struct {
	op     Action
	digest [32]byte
	cr     *ChangeRequest
	ps     *Patchset
	thread *ThreadRecord
	appr   *ApprovalRecord
	pub    *PublicationRecord
}

type crState struct {
	cr        ChangeRequest
	patchsets map[string]Patchset
	threads   map[string]ThreadRecord
	approvals map[string]ApprovalRecord
}

type repoState struct {
	mu           sync.Mutex
	crs          map[string]*crState
	patchsetCR   map[string]string
	threadCR     map[string]string
	approvalIDs  map[string]struct{}
	publications map[metadata.PublicationID]PublicationRecord
	idempotency  map[idempotencyKey]idempotencyEntry
}

func newRepoState() *repoState {
	return &repoState{
		crs:          make(map[string]*crState),
		patchsetCR:   make(map[string]string),
		threadCR:     make(map[string]string),
		approvalIDs:  make(map[string]struct{}),
		publications: make(map[metadata.PublicationID]PublicationRecord),
		idempotency:  make(map[idempotencyKey]idempotencyEntry),
	}
}

// RecordStore persists immutable patchsets, versioned change requests, and
// revision-linked review records with per-repository locking.
type RecordStore struct {
	mu       sync.Mutex
	repos    map[[16]byte]*repoState
	auth     Authorizer
	verifier SourceVerifier
	clock    Clock
	opts     StoreOptions
}

func nilInterface(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	}
	return false
}

// OpenRecordStore constructs a validated RecordStore. All dependencies are mandatory.
func OpenRecordStore(auth Authorizer, verifier SourceVerifier, clock Clock, opts StoreOptions) (*RecordStore, error) {
	if nilInterface(auth) || nilInterface(verifier) || clock == nil {
		return nil, ErrInvalidArgument
	}
	if opts.MaxRepositories <= 0 || opts.MaxChangeRequestsPerRepo <= 0 || opts.MaxPatchsetsPerCR <= 0 ||
		opts.MaxThreadsPerCR <= 0 || opts.MaxApprovalsPerCR <= 0 || opts.MaxPublicationsPerRepo <= 0 ||
		opts.MaxIdempotencyKeysPerRepo <= 0 {
		return nil, ErrInvalidArgument
	}
	return &RecordStore{
		repos:    make(map[[16]byte]*repoState),
		auth:     auth,
		verifier: verifier,
		clock:    clock,
		opts:     opts,
	}, nil
}

func validID(id string) bool {
	return len(id) > 0 && len(id) <= MaxRecordIDBytes
}

func validMutationKey(key string) bool {
	return len(key) > 0 && len(key) <= MaxMutationKeyBytes
}

func cloneRelatedWork(items [][]byte) ([][]byte, error) {
	if len(items) > MaxRelatedWorkItems {
		return nil, ErrInvalidArgument
	}
	if len(items) == 0 {
		return nil, nil
	}
	out := make([][]byte, len(items))
	for i, item := range items {
		if len(item) == 0 || len(item) > MaxRelatedWorkBytes {
			return nil, ErrInvalidArgument
		}
		out[i] = bytes.Clone(item)
	}
	return out, nil
}

func (s *RecordStore) recordTimestamp(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now, err := s.clock()
	if err != nil || now.IsZero() {
		return 0, ErrUnavailable
	}
	ms := now.UnixMilli()
	if ms <= 0 {
		return 0, ErrUnavailable
	}
	return ms, nil
}

func makeRecordMetadata(scope RequestScope, ts int64) RecordMetadata {
	return RecordMetadata{
		FormatVersion: RecordFormatVersion,
		Repository:    scope.Repository,
		RecordedBy: AuthenticatedActor{
			Principal:      scope.Identity.Principal,
			SessionBinding: bytes.Clone(scope.SessionBinding),
		},
		RecordedUnixMillis: ts,
	}
}

func (s *RecordStore) repoForWrite(repo [16]byte) (*repoState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rs, ok := s.repos[repo]; ok {
		return rs, nil
	}
	if len(s.repos) >= s.opts.MaxRepositories {
		return nil, ErrResourceExhausted
	}
	rs := newRepoState()
	s.repos[repo] = rs
	return rs, nil
}

func (s *RecordStore) repoForRead(repo [16]byte) *repoState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.repos[repo]
}

func (s *RecordStore) verifyPublished(ctx context.Context, scope RequestScope, src SourceRevision) (metadata.Publication, error) {
	pub, err := s.verifier.GetPublication(ctx, scope.metadataScope(), src.Changeset)
	if err != nil {
		return metadata.Publication{}, err
	}
	if pub.Repository != scope.Repository || pub.Changeset != src.Changeset || pub.ID == "" || pub.Event == "" {
		return metadata.Publication{}, ErrCorruptData
	}
	return pub, nil
}

func (s *RecordStore) preflightMutation(ctx context.Context, scope RequestScope, action Action, mkey string, src *SourceRevision, hasBase bool, base SourceRevision, verifyPub bool) (metadata.Publication, error) {
	if s == nil || ctx == nil || scope.validate() != nil || !validMutationKey(mkey) {
		return metadata.Publication{}, ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return metadata.Publication{}, err
	}
	if src != nil && src.validate(scope.Repository) != nil {
		return metadata.Publication{}, ErrInvalidArgument
	}
	var basePtr *SourceRevision
	if hasBase {
		if base.validate(scope.Repository) != nil {
			return metadata.Publication{}, ErrInvalidArgument
		}
		basePtr = &base
	} else if base != (SourceRevision{}) {
		return metadata.Publication{}, ErrInvalidArgument
	}
	if err := s.auth.Authorize(ctx, scope, action, src, basePtr); err != nil {
		return metadata.Publication{}, err
	}
	if err := ctx.Err(); err != nil {
		return metadata.Publication{}, err
	}
	var pub metadata.Publication
	if verifyPub && src != nil {
		var err error
		pub, err = s.verifyPublished(ctx, scope, *src)
		if err != nil {
			return metadata.Publication{}, err
		}
	}
	if verifyPub && hasBase {
		if _, err := s.verifyPublished(ctx, scope, base); err != nil {
			return metadata.Publication{}, err
		}
	}
	return pub, ctx.Err()
}

func (s *RecordStore) recheckCommitAuth(ctx context.Context, scope RequestScope, action Action, src, base *SourceRevision) (int64, error) {
	if err := s.auth.Authorize(ctx, scope, action, src, base); err != nil {
		return 0, err
	}
	return s.recordTimestamp(ctx)
}

func hashLenString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func hashLenBytes(b []byte, p []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
	return append(b, p...)
}

func hashSourceRevision(b []byte, present bool, r SourceRevision) []byte {
	if !present {
		return append(b, 0)
	}
	b = append(b, 1)
	b = append(b, r.Repository[:]...)
	raw, _ := r.Changeset.TypedID().MarshalBinary()
	return append(b, raw...)
}

func makeIdemKey(scope RequestScope, mkey string) idempotencyKey {
	return idempotencyKey{
		issuer:  strings.Clone(scope.Identity.Principal.Issuer),
		subject: strings.Clone(scope.Identity.Principal.Subject),
		class:   scope.Identity.Principal.Class,
		key:     strings.Clone(mkey),
	}
}

func (rs *repoState) checkIdempotency(ik idempotencyKey, op Action, digest [32]byte, maxKeys int) (idempotencyEntry, bool, error) {
	if entry, ok := rs.idempotency[ik]; ok {
		if entry.op != op || entry.digest != digest {
			return idempotencyEntry{}, false, ErrConflict
		}
		return entry, true, nil
	}
	if len(rs.idempotency) >= maxKeys {
		return idempotencyEntry{}, false, ErrResourceExhausted
	}
	return idempotencyEntry{}, false, nil
}

// CreateChangeRequestInput specifies inputs to create a change request and its initial patchset.
type CreateChangeRequestInput struct {
	Scope           RequestScope
	ChangeRequestID string
	PatchsetID      string
	Title           []byte
	Description     []byte
	Source          SourceRevision
	HasBase         bool
	Base            SourceRevision
	RelatedWork     [][]byte
	MutationKey     string
}

// CreateChangeRequest atomically stores a new change request (Version=0) and its initial immutable patchset (Ordinal=0).
func (s *RecordStore) CreateChangeRequest(ctx context.Context, in CreateChangeRequestInput) (ChangeRequest, error) {
	if !validID(in.ChangeRequestID) || !validID(in.PatchsetID) ||
		len(in.Title) == 0 || len(in.Title) > MaxTitleBytes || len(in.Description) > MaxDescriptionBytes {
		return ChangeRequest{}, ErrInvalidArgument
	}
	title := bytes.Clone(in.Title)
	desc := bytes.Clone(in.Description)
	rel, err := cloneRelatedWork(in.RelatedWork)
	if err != nil {
		return ChangeRequest{}, err
	}
	if _, err := s.preflightMutation(ctx, in.Scope, ActionCreateChangeRequest, in.MutationKey, &in.Source, in.HasBase, in.Base, true); err != nil {
		return ChangeRequest{}, err
	}

	b := []byte("CANOPY\x00REV\x00CREATE_CR\x00V1\x00")
	b = append(b, in.Scope.Repository[:]...)
	b = binary.BigEndian.AppendUint64(b, in.Scope.PolicyVersion)
	b = hashLenString(b, in.ChangeRequestID)
	b = hashLenString(b, in.PatchsetID)
	b = hashLenBytes(b, title)
	b = hashLenBytes(b, desc)
	b = hashSourceRevision(b, true, in.Source)
	b = hashSourceRevision(b, in.HasBase, in.Base)
	b = binary.BigEndian.AppendUint32(b, uint32(len(rel)))
	for _, rw := range rel {
		b = hashLenBytes(b, rw)
	}
	digest := sha256.Sum256(b)

	rs, err := s.repoForWrite(in.Scope.Repository)
	if err != nil {
		return ChangeRequest{}, err
	}
	ik := makeIdemKey(in.Scope, in.MutationKey)

	rs.mu.Lock()
	defer rs.mu.Unlock()

	if entry, hit, err := rs.checkIdempotency(ik, ActionCreateChangeRequest, digest, s.opts.MaxIdempotencyKeysPerRepo); err != nil {
		return ChangeRequest{}, err
	} else if hit {
		return entry.cr.clone(), nil
	}
	if _, exists := rs.crs[in.ChangeRequestID]; exists {
		return ChangeRequest{}, ErrConflict
	}
	if _, exists := rs.patchsetCR[in.PatchsetID]; exists {
		return ChangeRequest{}, ErrPatchsetImmutable
	}
	if len(rs.crs) >= s.opts.MaxChangeRequestsPerRepo {
		return ChangeRequest{}, ErrResourceExhausted
	}
	var basePtr *SourceRevision
	if in.HasBase {
		basePtr = &in.Base
	}
	ts, err := s.recheckCommitAuth(ctx, in.Scope, ActionCreateChangeRequest, &in.Source, basePtr)
	if err != nil {
		return ChangeRequest{}, err
	}
	meta := makeRecordMetadata(in.Scope, ts)
	ps := Patchset{
		Metadata: meta.clone(),
		Identity: PatchsetIdentity{
			ChangeRequestID: strings.Clone(in.ChangeRequestID),
			PatchsetID:      strings.Clone(in.PatchsetID),
			Ordinal:         0,
		},
		Source:  in.Source,
		HasBase: in.HasBase,
		Base:    in.Base,
	}
	cr := ChangeRequest{
		Metadata:        meta,
		ID:              strings.Clone(in.ChangeRequestID),
		Version:         0,
		Title:           title,
		Description:     desc,
		CurrentPatchset: ps,
		RelatedWork:     rel,
	}
	st := &crState{
		cr:        cr.clone(),
		patchsets: map[string]Patchset{ps.Identity.PatchsetID: ps.clone()},
		threads:   make(map[string]ThreadRecord),
		approvals: make(map[string]ApprovalRecord),
	}
	rs.crs[cr.ID] = st
	rs.patchsetCR[ps.Identity.PatchsetID] = cr.ID
	saved := cr.clone()
	rs.idempotency[ik] = idempotencyEntry{op: ActionCreateChangeRequest, digest: digest, cr: &saved}
	return cr.clone(), nil
}

// UpdateChangeRequestInput updates mutable title/description/related_work fields under ExpectedVersion.
type UpdateChangeRequestInput struct {
	Scope           RequestScope
	ChangeRequestID string
	ExpectedVersion uint64
	Title           []byte
	Description     []byte
	RelatedWork     [][]byte
	MutationKey     string
}

// UpdateChangeRequest mutates non-patchset CR metadata iff ExpectedVersion matches current CR version.
func (s *RecordStore) UpdateChangeRequest(ctx context.Context, in UpdateChangeRequestInput) (ChangeRequest, error) {
	if !validID(in.ChangeRequestID) || len(in.Title) == 0 || len(in.Title) > MaxTitleBytes || len(in.Description) > MaxDescriptionBytes {
		return ChangeRequest{}, ErrInvalidArgument
	}
	title := bytes.Clone(in.Title)
	desc := bytes.Clone(in.Description)
	rel, err := cloneRelatedWork(in.RelatedWork)
	if err != nil {
		return ChangeRequest{}, err
	}
	if _, err := s.preflightMutation(ctx, in.Scope, ActionUpdateChangeRequest, in.MutationKey, nil, false, SourceRevision{}, false); err != nil {
		return ChangeRequest{}, err
	}

	b := []byte("CANOPY\x00REV\x00UPDATE_CR\x00V1\x00")
	b = append(b, in.Scope.Repository[:]...)
	b = binary.BigEndian.AppendUint64(b, in.Scope.PolicyVersion)
	b = hashLenString(b, in.ChangeRequestID)
	b = binary.BigEndian.AppendUint64(b, in.ExpectedVersion)
	b = hashLenBytes(b, title)
	b = hashLenBytes(b, desc)
	b = binary.BigEndian.AppendUint32(b, uint32(len(rel)))
	for _, rw := range rel {
		b = hashLenBytes(b, rw)
	}
	digest := sha256.Sum256(b)

	rs := s.repoForRead(in.Scope.Repository)
	if rs == nil {
		return ChangeRequest{}, ErrNotFound
	}
	ik := makeIdemKey(in.Scope, in.MutationKey)

	rs.mu.Lock()
	defer rs.mu.Unlock()

	if entry, hit, err := rs.checkIdempotency(ik, ActionUpdateChangeRequest, digest, s.opts.MaxIdempotencyKeysPerRepo); err != nil {
		return ChangeRequest{}, err
	} else if hit {
		return entry.cr.clone(), nil
	}
	st, ok := rs.crs[in.ChangeRequestID]
	if !ok {
		return ChangeRequest{}, ErrNotFound
	}
	if st.cr.Version != in.ExpectedVersion {
		return ChangeRequest{}, ErrVersionConflict
	}
	if st.cr.Version == math.MaxUint64 {
		return ChangeRequest{}, ErrResourceExhausted
	}
	ts, err := s.recheckCommitAuth(ctx, in.Scope, ActionUpdateChangeRequest, nil, nil)
	if err != nil {
		return ChangeRequest{}, err
	}
	st.cr.Metadata = makeRecordMetadata(in.Scope, ts)
	st.cr.Version++
	st.cr.Title = title
	st.cr.Description = desc
	st.cr.RelatedWork = rel

	saved := st.cr.clone()
	rs.idempotency[ik] = idempotencyEntry{op: ActionUpdateChangeRequest, digest: digest, cr: &saved}
	return st.cr.clone(), nil
}

// AddPatchsetInput appends a new immutable Patchset to an existing ChangeRequest.
type AddPatchsetInput struct {
	Scope           RequestScope
	ChangeRequestID string
	PatchsetID      string
	ExpectedVersion uint64
	Source          SourceRevision
	HasBase         bool
	Base            SourceRevision
	MutationKey     string
}

// AddPatchset creates a new immutable patchset without mutating or overwriting any prior patchset.
func (s *RecordStore) AddPatchset(ctx context.Context, in AddPatchsetInput) (Patchset, error) {
	if !validID(in.ChangeRequestID) || !validID(in.PatchsetID) {
		return Patchset{}, ErrInvalidArgument
	}
	if _, err := s.preflightMutation(ctx, in.Scope, ActionAddPatchset, in.MutationKey, &in.Source, in.HasBase, in.Base, true); err != nil {
		return Patchset{}, err
	}

	b := []byte("CANOPY\x00REV\x00ADD_PATCHSET\x00V1\x00")
	b = append(b, in.Scope.Repository[:]...)
	b = binary.BigEndian.AppendUint64(b, in.Scope.PolicyVersion)
	b = hashLenString(b, in.ChangeRequestID)
	b = hashLenString(b, in.PatchsetID)
	b = binary.BigEndian.AppendUint64(b, in.ExpectedVersion)
	b = hashSourceRevision(b, true, in.Source)
	b = hashSourceRevision(b, in.HasBase, in.Base)
	digest := sha256.Sum256(b)

	rs := s.repoForRead(in.Scope.Repository)
	if rs == nil {
		return Patchset{}, ErrNotFound
	}
	ik := makeIdemKey(in.Scope, in.MutationKey)

	rs.mu.Lock()
	defer rs.mu.Unlock()

	if entry, hit, err := rs.checkIdempotency(ik, ActionAddPatchset, digest, s.opts.MaxIdempotencyKeysPerRepo); err != nil {
		return Patchset{}, err
	} else if hit {
		return entry.ps.clone(), nil
	}
	st, ok := rs.crs[in.ChangeRequestID]
	if !ok {
		return Patchset{}, ErrNotFound
	}
	if _, exists := rs.patchsetCR[in.PatchsetID]; exists {
		return Patchset{}, ErrPatchsetImmutable
	}
	if st.cr.Version != in.ExpectedVersion {
		return Patchset{}, ErrVersionConflict
	}
	if st.cr.Version == math.MaxUint64 || st.cr.CurrentPatchset.Identity.Ordinal == math.MaxUint64 || len(st.patchsets) >= s.opts.MaxPatchsetsPerCR {
		return Patchset{}, ErrResourceExhausted
	}
	var basePtr *SourceRevision
	if in.HasBase {
		basePtr = &in.Base
	}
	ts, err := s.recheckCommitAuth(ctx, in.Scope, ActionAddPatchset, &in.Source, basePtr)
	if err != nil {
		return Patchset{}, err
	}
	ps := Patchset{
		Metadata: makeRecordMetadata(in.Scope, ts),
		Identity: PatchsetIdentity{
			ChangeRequestID: st.cr.ID,
			PatchsetID:      strings.Clone(in.PatchsetID),
			Ordinal:         st.cr.CurrentPatchset.Identity.Ordinal + 1,
		},
		Source:  in.Source,
		HasBase: in.HasBase,
		Base:    in.Base,
	}
	st.patchsets[ps.Identity.PatchsetID] = ps.clone()
	rs.patchsetCR[ps.Identity.PatchsetID] = st.cr.ID
	st.cr.Version++
	st.cr.CurrentPatchset = ps.clone()

	saved := ps.clone()
	rs.idempotency[ik] = idempotencyEntry{op: ActionAddPatchset, digest: digest, ps: &saved}
	return ps.clone(), nil
}

// AddThreadInput creates a review thread anchored strictly to an existing immutable patchset's source revision.
type AddThreadInput struct {
	Scope       RequestScope
	ThreadID    string
	Patchset    PatchsetIdentity
	Anchor      RangeAnchor
	Comment     []byte
	MutationKey string
}

// AddThread stores a revision-linked thread after verifying Anchor.Source equals the stored immutable patchset source.
func (s *RecordStore) AddThread(ctx context.Context, in AddThreadInput) (ThreadRecord, error) {
	if !validID(in.ThreadID) || !validID(in.Patchset.ChangeRequestID) || !validID(in.Patchset.PatchsetID) ||
		in.Anchor.validate(in.Scope.Repository) != nil || len(in.Comment) == 0 || len(in.Comment) > MaxCommentBytes {
		return ThreadRecord{}, ErrInvalidArgument
	}
	anchor := in.Anchor.clone()
	comment := bytes.Clone(in.Comment)
	if _, err := s.preflightMutation(ctx, in.Scope, ActionAddThread, in.MutationKey, &anchor.Source, false, SourceRevision{}, false); err != nil {
		return ThreadRecord{}, err
	}

	b := []byte("CANOPY\x00REV\x00ADD_THREAD\x00V1\x00")
	b = append(b, in.Scope.Repository[:]...)
	b = binary.BigEndian.AppendUint64(b, in.Scope.PolicyVersion)
	b = hashLenString(b, in.ThreadID)
	b = hashLenString(b, in.Patchset.ChangeRequestID)
	b = hashLenString(b, in.Patchset.PatchsetID)
	b = binary.BigEndian.AppendUint64(b, in.Patchset.Ordinal)
	b = hashSourceRevision(b, true, anchor.Source)
	b = hashLenBytes(b, anchor.Path)
	b = binary.BigEndian.AppendUint64(b, anchor.StartLine)
	b = binary.BigEndian.AppendUint64(b, anchor.EndLineExclusive)
	b = hashLenBytes(b, comment)
	digest := sha256.Sum256(b)

	rs := s.repoForRead(in.Scope.Repository)
	if rs == nil {
		return ThreadRecord{}, ErrNotFound
	}
	ik := makeIdemKey(in.Scope, in.MutationKey)

	rs.mu.Lock()
	defer rs.mu.Unlock()

	if entry, hit, err := rs.checkIdempotency(ik, ActionAddThread, digest, s.opts.MaxIdempotencyKeysPerRepo); err != nil {
		return ThreadRecord{}, err
	} else if hit {
		return entry.thread.clone(), nil
	}
	st, ok := rs.crs[in.Patchset.ChangeRequestID]
	if !ok {
		return ThreadRecord{}, ErrNotFound
	}
	ps, ok := st.patchsets[in.Patchset.PatchsetID]
	if !ok {
		return ThreadRecord{}, ErrNotFound
	}
	if ps.Identity != in.Patchset || ps.Source != anchor.Source {
		return ThreadRecord{}, ErrSourceMismatch
	}
	if _, exists := rs.threadCR[in.ThreadID]; exists {
		return ThreadRecord{}, ErrConflict
	}
	if len(st.threads) >= s.opts.MaxThreadsPerCR {
		return ThreadRecord{}, ErrResourceExhausted
	}
	ts, err := s.recheckCommitAuth(ctx, in.Scope, ActionAddThread, &anchor.Source, nil)
	if err != nil {
		return ThreadRecord{}, err
	}
	tr := ThreadRecord{
		Metadata:    makeRecordMetadata(in.Scope, ts),
		ThreadID:    strings.Clone(in.ThreadID),
		Patchset:    ps.Identity,
		RangeAnchor: anchor,
		Comment:     comment,
		Version:     0,
		Resolved:    false,
	}
	st.threads[tr.ThreadID] = tr.clone()
	rs.threadCR[tr.ThreadID] = st.cr.ID
	saved := tr.clone()
	rs.idempotency[ik] = idempotencyEntry{op: ActionAddThread, digest: digest, thread: &saved}
	return tr.clone(), nil
}

// ResolveThreadInput updates a thread's resolution state with ExpectedVersion CAS.
type ResolveThreadInput struct {
	Scope           RequestScope
	ThreadID        string
	ExpectedVersion uint64
	Resolved        bool
	MutationKey     string
}

// ResolveThread transitions thread resolution iff ExpectedVersion matches the stored thread version.
func (s *RecordStore) ResolveThread(ctx context.Context, in ResolveThreadInput) (ThreadRecord, error) {
	if !validID(in.ThreadID) {
		return ThreadRecord{}, ErrInvalidArgument
	}
	if _, err := s.preflightMutation(ctx, in.Scope, ActionResolveThread, in.MutationKey, nil, false, SourceRevision{}, false); err != nil {
		return ThreadRecord{}, err
	}

	b := []byte("CANOPY\x00REV\x00RESOLVE_THREAD\x00V1\x00")
	b = append(b, in.Scope.Repository[:]...)
	b = binary.BigEndian.AppendUint64(b, in.Scope.PolicyVersion)
	b = hashLenString(b, in.ThreadID)
	b = binary.BigEndian.AppendUint64(b, in.ExpectedVersion)
	if in.Resolved {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	digest := sha256.Sum256(b)

	rs := s.repoForRead(in.Scope.Repository)
	if rs == nil {
		return ThreadRecord{}, ErrNotFound
	}
	ik := makeIdemKey(in.Scope, in.MutationKey)

	rs.mu.Lock()
	defer rs.mu.Unlock()

	if entry, hit, err := rs.checkIdempotency(ik, ActionResolveThread, digest, s.opts.MaxIdempotencyKeysPerRepo); err != nil {
		return ThreadRecord{}, err
	} else if hit {
		return entry.thread.clone(), nil
	}
	crID, ok := rs.threadCR[in.ThreadID]
	if !ok {
		return ThreadRecord{}, ErrNotFound
	}
	st, ok := rs.crs[crID]
	if !ok {
		return ThreadRecord{}, ErrCorruptData
	}
	tr, ok := st.threads[in.ThreadID]
	if !ok {
		return ThreadRecord{}, ErrCorruptData
	}
	ps, ok := st.patchsets[tr.Patchset.PatchsetID]
	if !ok || ps.Identity != tr.Patchset || ps.Source != tr.RangeAnchor.Source {
		return ThreadRecord{}, ErrCorruptData
	}
	ts, err := s.recheckCommitAuth(ctx, in.Scope, ActionResolveThread, &ps.Source, nil)
	if err != nil {
		return ThreadRecord{}, err
	}
	if tr.Version != in.ExpectedVersion {
		return ThreadRecord{}, ErrVersionConflict
	}
	if tr.Version == math.MaxUint64 {
		return ThreadRecord{}, ErrResourceExhausted
	}
	tr.Metadata = makeRecordMetadata(in.Scope, ts)
	tr.Version++
	tr.Resolved = in.Resolved
	st.threads[tr.ThreadID] = tr.clone()

	saved := tr.clone()
	rs.idempotency[ik] = idempotencyEntry{op: ActionResolveThread, digest: digest, thread: &saved}
	return tr.clone(), nil
}

// RecordApprovalInput stores an immutable approval record strictly bound to a patchset's source, base, and policy.
type RecordApprovalInput struct {
	Scope       RequestScope
	ApprovalID  string
	Subject     ApprovalSubject
	Decision    ReviewDecision
	MutationKey string
}

// RecordApproval records an immutable review decision iff Subject matches the stored patchset's exact Source and Base.
func (s *RecordStore) RecordApproval(ctx context.Context, in RecordApprovalInput) (ApprovalRecord, error) {
	if !validID(in.ApprovalID) || !validID(in.Subject.Patchset.ChangeRequestID) || !validID(in.Subject.Patchset.PatchsetID) {
		return ApprovalRecord{}, ErrInvalidArgument
	}
	switch in.Decision {
	case DecisionApprove, DecisionRequestChanges, DecisionAbstain:
	default:
		return ApprovalRecord{}, ErrInvalidArgument
	}
	if in.Subject.Policy.Repository != in.Scope.Repository || in.Subject.Policy.PolicyVersion != in.Scope.PolicyVersion {
		return ApprovalRecord{}, ErrFailedPrecondition
	}
	if in.Subject.Source.validate(in.Scope.Repository) != nil {
		return ApprovalRecord{}, ErrInvalidArgument
	}
	if in.Subject.HasTargetBase {
		if in.Subject.TargetBase.validate(in.Scope.Repository) != nil {
			return ApprovalRecord{}, ErrInvalidArgument
		}
	} else if in.Subject.TargetBase != (SourceRevision{}) {
		return ApprovalRecord{}, ErrInvalidArgument
	}
	if _, err := s.preflightMutation(ctx, in.Scope, ActionRecordApproval, in.MutationKey, &in.Subject.Source, in.Subject.HasTargetBase, in.Subject.TargetBase, false); err != nil {
		return ApprovalRecord{}, err
	}

	b := []byte("CANOPY\x00REV\x00RECORD_APPROVAL\x00V1\x00")
	b = append(b, in.Scope.Repository[:]...)
	b = binary.BigEndian.AppendUint64(b, in.Scope.PolicyVersion)
	b = hashLenString(b, in.ApprovalID)
	b = hashLenString(b, in.Subject.Patchset.ChangeRequestID)
	b = hashLenString(b, in.Subject.Patchset.PatchsetID)
	b = binary.BigEndian.AppendUint64(b, in.Subject.Patchset.Ordinal)
	b = hashSourceRevision(b, true, in.Subject.Source)
	b = hashSourceRevision(b, in.Subject.HasTargetBase, in.Subject.TargetBase)
	b = append(b, byte(in.Decision))
	digest := sha256.Sum256(b)

	rs := s.repoForRead(in.Scope.Repository)
	if rs == nil {
		return ApprovalRecord{}, ErrNotFound
	}
	ik := makeIdemKey(in.Scope, in.MutationKey)

	rs.mu.Lock()
	defer rs.mu.Unlock()

	if entry, hit, err := rs.checkIdempotency(ik, ActionRecordApproval, digest, s.opts.MaxIdempotencyKeysPerRepo); err != nil {
		return ApprovalRecord{}, err
	} else if hit {
		return entry.appr.clone(), nil
	}
	st, ok := rs.crs[in.Subject.Patchset.ChangeRequestID]
	if !ok {
		return ApprovalRecord{}, ErrNotFound
	}
	ps, ok := st.patchsets[in.Subject.Patchset.PatchsetID]
	if !ok {
		return ApprovalRecord{}, ErrNotFound
	}
	if ps.Identity != in.Subject.Patchset || ps.Source != in.Subject.Source ||
		ps.HasBase != in.Subject.HasTargetBase || (ps.HasBase && ps.Base != in.Subject.TargetBase) {
		return ApprovalRecord{}, ErrSourceMismatch
	}
	if _, exists := rs.approvalIDs[in.ApprovalID]; exists {
		return ApprovalRecord{}, ErrConflict
	}
	if len(st.approvals) >= s.opts.MaxApprovalsPerCR {
		return ApprovalRecord{}, ErrResourceExhausted
	}
	var basePtr *SourceRevision
	if in.Subject.HasTargetBase {
		basePtr = &in.Subject.TargetBase
	}
	ts, err := s.recheckCommitAuth(ctx, in.Scope, ActionRecordApproval, &in.Subject.Source, basePtr)
	if err != nil {
		return ApprovalRecord{}, err
	}
	ar := ApprovalRecord{
		Metadata:   makeRecordMetadata(in.Scope, ts),
		ApprovalID: strings.Clone(in.ApprovalID),
		Subject:    in.Subject,
		Decision:   in.Decision,
	}
	st.approvals[ar.ApprovalID] = ar.clone()
	rs.approvalIDs[ar.ApprovalID] = struct{}{}
	saved := ar.clone()
	rs.idempotency[ik] = idempotencyEntry{op: ActionRecordApproval, digest: digest, appr: &saved}
	return ar.clone(), nil
}

// RecordPublicationInput stores immutable detached publication provenance verified against metadata.Port.
type RecordPublicationInput struct {
	Scope         RequestScope
	PublicationID metadata.PublicationID
	Source        SourceRevision
	MutationKey   string
}

// RecordPublication verifies that PublicationID matches durable publication metadata for Source before recording.
func (s *RecordStore) RecordPublication(ctx context.Context, in RecordPublicationInput) (PublicationRecord, error) {
	if !validID(string(in.PublicationID)) {
		return PublicationRecord{}, ErrInvalidArgument
	}
	pub, err := s.preflightMutation(ctx, in.Scope, ActionRecordPublication, in.MutationKey, &in.Source, false, SourceRevision{}, true)
	if err != nil {
		return PublicationRecord{}, err
	}
	if pub.ID != in.PublicationID {
		return PublicationRecord{}, ErrSourceMismatch
	}

	b := []byte("CANOPY\x00REV\x00RECORD_PUB\x00V1\x00")
	b = append(b, in.Scope.Repository[:]...)
	b = binary.BigEndian.AppendUint64(b, in.Scope.PolicyVersion)
	b = hashLenString(b, string(in.PublicationID))
	b = hashSourceRevision(b, true, in.Source)
	digest := sha256.Sum256(b)

	rs, err := s.repoForWrite(in.Scope.Repository)
	if err != nil {
		return PublicationRecord{}, err
	}
	ik := makeIdemKey(in.Scope, in.MutationKey)

	rs.mu.Lock()
	defer rs.mu.Unlock()

	if entry, hit, err := rs.checkIdempotency(ik, ActionRecordPublication, digest, s.opts.MaxIdempotencyKeysPerRepo); err != nil {
		return PublicationRecord{}, err
	} else if hit {
		return entry.pub.clone(), nil
	}
	if _, exists := rs.publications[in.PublicationID]; exists {
		return PublicationRecord{}, ErrConflict
	}
	if len(rs.publications) >= s.opts.MaxPublicationsPerRepo {
		return PublicationRecord{}, ErrResourceExhausted
	}
	ts, err := s.recheckCommitAuth(ctx, in.Scope, ActionRecordPublication, &in.Source, nil)
	if err != nil {
		return PublicationRecord{}, err
	}
	rec := PublicationRecord{
		Metadata:      makeRecordMetadata(in.Scope, ts),
		PublicationID: metadata.PublicationID(strings.Clone(string(in.PublicationID))),
		Source:        in.Source,
		Policy: PolicyIdentity{
			Repository:    in.Scope.Repository,
			PolicyVersion: in.Scope.PolicyVersion,
		},
	}
	rs.publications[rec.PublicationID] = rec.clone()
	saved := rec.clone()
	rs.idempotency[ik] = idempotencyEntry{op: ActionRecordPublication, digest: digest, pub: &saved}
	return rec.clone(), nil
}

func (s *RecordStore) preflightRead(ctx context.Context, scope RequestScope, src *SourceRevision) error {
	if s == nil || ctx == nil || scope.validate() != nil {
		return ErrNotFound
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.auth.Authorize(ctx, scope, ActionReadDetails, src, nil); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrNotFound
	}
	return ctx.Err()
}

// ListQuery selects a bounded page ordered by record ID after optional exclusive Cursor.
type ListQuery struct {
	PatchsetID string // optional filter for threads or approvals
	Cursor     string
	Limit      uint32
}

func (q ListQuery) validate() error {
	if q.Limit == 0 || q.Limit > MaxPageSize || len(q.Cursor) > MaxRecordIDBytes ||
		(q.PatchsetID != "" && !validID(q.PatchsetID)) {
		return ErrInvalidArgument
	}
	return nil
}

// GetChangeRequest returns a cloned snapshot of the ChangeRequest after authorization.
func (s *RecordStore) GetChangeRequest(ctx context.Context, scope RequestScope, changeRequestID string) (ChangeRequest, error) {
	if !validID(changeRequestID) {
		return ChangeRequest{}, ErrNotFound
	}
	if err := s.preflightRead(ctx, scope, nil); err != nil {
		return ChangeRequest{}, err
	}
	rs := s.repoForRead(scope.Repository)
	if rs == nil {
		return ChangeRequest{}, ErrNotFound
	}
	rs.mu.Lock()
	st, ok := rs.crs[changeRequestID]
	if !ok {
		rs.mu.Unlock()
		return ChangeRequest{}, ErrNotFound
	}
	out := st.cr.clone()
	rs.mu.Unlock()
	var basePtr *SourceRevision
	if out.CurrentPatchset.HasBase {
		b := out.CurrentPatchset.Base
		basePtr = &b
	}
	if err := s.postReadAuthorize(ctx, scope, &out.CurrentPatchset.Source, basePtr); err != nil {
		return ChangeRequest{}, err
	}
	return out, nil
}

func (s *RecordStore) postReadAuthorize(ctx context.Context, scope RequestScope, src, base *SourceRevision) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.auth.Authorize(ctx, scope, ActionReadDetails, src, base); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrNotFound
	}
	return ctx.Err()
}

// GetPatchset returns a cloned copy of one immutable patchset belonging to changeRequestID.
func (s *RecordStore) GetPatchset(ctx context.Context, scope RequestScope, changeRequestID, patchsetID string) (Patchset, error) {
	if !validID(changeRequestID) || !validID(patchsetID) {
		return Patchset{}, ErrNotFound
	}
	if err := s.preflightRead(ctx, scope, nil); err != nil {
		return Patchset{}, err
	}
	rs := s.repoForRead(scope.Repository)
	if rs == nil {
		return Patchset{}, ErrNotFound
	}
	rs.mu.Lock()
	st, ok := rs.crs[changeRequestID]
	if !ok {
		rs.mu.Unlock()
		return Patchset{}, ErrNotFound
	}
	ps, ok := st.patchsets[patchsetID]
	rs.mu.Unlock()
	if !ok {
		return Patchset{}, ErrNotFound
	}
	out := ps.clone()
	var basePtr *SourceRevision
	if out.HasBase {
		b := out.Base
		basePtr = &b
	}
	if err := s.postReadAuthorize(ctx, scope, &out.Source, basePtr); err != nil {
		return Patchset{}, err
	}
	return out, nil
}

func (s *RecordStore) authorizePatchsetRead(ctx context.Context, scope RequestScope, ps Patchset) error {
	var basePtr *SourceRevision
	if ps.HasBase {
		b := ps.Base
		basePtr = &b
	}
	return s.postReadAuthorize(ctx, scope, &ps.Source, basePtr)
}

// ListPatchsets returns authorized patchsets for changeRequestID ordered by PatchsetID.
func (s *RecordStore) ListPatchsets(ctx context.Context, scope RequestScope, changeRequestID string, q ListQuery) ([]Patchset, string, error) {
	if !validID(changeRequestID) || q.validate() != nil || q.PatchsetID != "" {
		return nil, "", ErrInvalidArgument
	}
	if err := s.preflightRead(ctx, scope, nil); err != nil {
		return nil, "", err
	}
	rs := s.repoForRead(scope.Repository)
	if rs == nil {
		return nil, "", ErrNotFound
	}
	rs.mu.Lock()
	st, ok := rs.crs[changeRequestID]
	if !ok {
		rs.mu.Unlock()
		return nil, "", ErrNotFound
	}
	curPS := st.cr.CurrentPatchset.clone()
	all := make([]Patchset, 0, len(st.patchsets))
	for _, ps := range st.patchsets {
		if q.Cursor != "" && ps.Identity.PatchsetID <= q.Cursor {
			continue
		}
		all = append(all, ps.clone())
	}
	rs.mu.Unlock()

	if err := s.authorizePatchsetRead(ctx, scope, curPS); err != nil {
		return nil, "", err
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].Identity.PatchsetID < all[j].Identity.PatchsetID
	})
	visible := make([]Patchset, 0, len(all))
	for _, ps := range all {
		if err := s.authorizePatchsetRead(ctx, scope, ps); err != nil {
			if ctx.Err() != nil {
				return nil, "", ctx.Err()
			}
			continue
		}
		visible = append(visible, ps)
	}
	return paginateSlice(visible, q.Limit, func(p Patchset) string { return p.Identity.PatchsetID }, Patchset.clone)
}

// ListThreads returns authorized cloned ThreadRecord entries ordered by ThreadID.
func (s *RecordStore) ListThreads(ctx context.Context, scope RequestScope, changeRequestID string, q ListQuery) ([]ThreadRecord, string, error) {
	if !validID(changeRequestID) || q.validate() != nil {
		return nil, "", ErrInvalidArgument
	}
	if err := s.preflightRead(ctx, scope, nil); err != nil {
		return nil, "", err
	}
	rs := s.repoForRead(scope.Repository)
	if rs == nil {
		return nil, "", ErrNotFound
	}
	rs.mu.Lock()
	st, ok := rs.crs[changeRequestID]
	if !ok {
		rs.mu.Unlock()
		return nil, "", ErrNotFound
	}
	curPS := st.cr.CurrentPatchset.clone()
	var filterPS Patchset
	if q.PatchsetID != "" {
		ps, ok := st.patchsets[q.PatchsetID]
		if !ok {
			rs.mu.Unlock()
			return nil, "", ErrNotFound
		}
		filterPS = ps.clone()
	}
	all := make([]ThreadRecord, 0, len(st.threads))
	for _, tr := range st.threads {
		if q.PatchsetID != "" && tr.Patchset.PatchsetID != q.PatchsetID {
			continue
		}
		if q.Cursor != "" && tr.ThreadID <= q.Cursor {
			continue
		}
		all = append(all, tr.clone())
	}
	rs.mu.Unlock()

	if err := s.authorizePatchsetRead(ctx, scope, curPS); err != nil {
		return nil, "", err
	}
	if q.PatchsetID != "" {
		if err := s.authorizePatchsetRead(ctx, scope, filterPS); err != nil {
			return nil, "", err
		}
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].ThreadID < all[j].ThreadID
	})
	visible := make([]ThreadRecord, 0, len(all))
	for _, tr := range all {
		src := tr.RangeAnchor.Source
		if err := s.postReadAuthorize(ctx, scope, &src, nil); err != nil {
			if ctx.Err() != nil {
				return nil, "", ctx.Err()
			}
			continue
		}
		visible = append(visible, tr)
	}
	return paginateSlice(visible, q.Limit, func(t ThreadRecord) string { return t.ThreadID }, ThreadRecord.clone)
}

// ListApprovals returns authorized cloned ApprovalRecord entries ordered by ApprovalID.
func (s *RecordStore) ListApprovals(ctx context.Context, scope RequestScope, changeRequestID string, q ListQuery) ([]ApprovalRecord, string, error) {
	if !validID(changeRequestID) || q.validate() != nil {
		return nil, "", ErrInvalidArgument
	}
	if err := s.preflightRead(ctx, scope, nil); err != nil {
		return nil, "", err
	}
	rs := s.repoForRead(scope.Repository)
	if rs == nil {
		return nil, "", ErrNotFound
	}
	rs.mu.Lock()
	st, ok := rs.crs[changeRequestID]
	if !ok {
		rs.mu.Unlock()
		return nil, "", ErrNotFound
	}
	curPS := st.cr.CurrentPatchset.clone()
	var filterPS Patchset
	if q.PatchsetID != "" {
		ps, ok := st.patchsets[q.PatchsetID]
		if !ok {
			rs.mu.Unlock()
			return nil, "", ErrNotFound
		}
		filterPS = ps.clone()
	}
	all := make([]ApprovalRecord, 0, len(st.approvals))
	for _, ar := range st.approvals {
		if q.PatchsetID != "" && ar.Subject.Patchset.PatchsetID != q.PatchsetID {
			continue
		}
		if q.Cursor != "" && ar.ApprovalID <= q.Cursor {
			continue
		}
		all = append(all, ar.clone())
	}
	rs.mu.Unlock()

	if err := s.authorizePatchsetRead(ctx, scope, curPS); err != nil {
		return nil, "", err
	}
	if q.PatchsetID != "" {
		if err := s.authorizePatchsetRead(ctx, scope, filterPS); err != nil {
			return nil, "", err
		}
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].ApprovalID < all[j].ApprovalID
	})
	visible := make([]ApprovalRecord, 0, len(all))
	for _, ar := range all {
		src := ar.Subject.Source
		var basePtr *SourceRevision
		if ar.Subject.HasTargetBase {
			b := ar.Subject.TargetBase
			basePtr = &b
		}
		if err := s.postReadAuthorize(ctx, scope, &src, basePtr); err != nil {
			if ctx.Err() != nil {
				return nil, "", ctx.Err()
			}
			continue
		}
		visible = append(visible, ar)
	}
	return paginateSlice(visible, q.Limit, func(a ApprovalRecord) string { return a.ApprovalID }, ApprovalRecord.clone)
}

// GetPublication returns a cloned immutable PublicationRecord after authorization.
func (s *RecordStore) GetPublication(ctx context.Context, scope RequestScope, id metadata.PublicationID) (PublicationRecord, error) {
	if !validID(string(id)) {
		return PublicationRecord{}, ErrNotFound
	}
	if err := s.preflightRead(ctx, scope, nil); err != nil {
		return PublicationRecord{}, err
	}
	rs := s.repoForRead(scope.Repository)
	if rs == nil {
		return PublicationRecord{}, ErrNotFound
	}
	rs.mu.Lock()
	rec, ok := rs.publications[id]
	rs.mu.Unlock()
	if !ok {
		return PublicationRecord{}, ErrNotFound
	}
	out := rec.clone()
	if err := s.postReadAuthorize(ctx, scope, &out.Source, nil); err != nil {
		return PublicationRecord{}, err
	}
	return out, nil
}

func paginateSlice[T any](items []T, limit uint32, idOf func(T) string, clone func(T) T) ([]T, string, error) {
	if len(items) == 0 {
		return nil, "", nil
	}
	hasMore := uint32(len(items)) > limit
	take := len(items)
	if hasMore {
		take = int(limit)
	}
	out := make([]T, take)
	for i := 0; i < take; i++ {
		out[i] = clone(items[i])
	}
	var next string
	if hasMore {
		next = idOf(items[take-1])
	}
	return out, next, nil
}
