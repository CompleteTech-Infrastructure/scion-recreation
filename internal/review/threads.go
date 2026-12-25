// Package review implements line- and range-anchored review threads tied to
// immutable patchset revisions, with path-level authorization and diff-checked
// historical anchor projection across new patchsets.
package review

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/query"
	"canopy.local/canopy/internal/storage/metadata"
)

const (
	ThreadFormatVersion uint32 = 1

	MaxThreadIDBytes           = 128
	MaxThreadMutationKeyBytes  = metadata.MaxMutationKeyBytes
	MaxThreadCommentBytes      = 65536
	MaxCommentsPerThread       = 256
	MaxThreadsPerChangeRequest = 4096
	MaxThreadAnchorFileBytes   = 16 << 20
	MaxThreadDiffLines         = 200000
	MaxThreadPageSize          = 128
)

var (
	// ErrThreadVersionConflict reports an optimistic ExpectedVersion mismatch on thread mutation.
	ErrThreadVersionConflict = fmt.Errorf("%w: thread version mismatch", metadata.ErrConflict)
	// ErrThreadAnchorInvalid reports a malformed, out-of-range, or binary thread anchor.
	ErrThreadAnchorInvalid = fmt.Errorf("%w: invalid thread anchor", metadata.ErrInvalidArgument)
	// ErrThreadPatchsetMismatch reports thread input whose patchset identity disagrees with stored state.
	ErrThreadPatchsetMismatch = fmt.Errorf("%w: thread patchset mismatch", metadata.ErrConflict)
)

// ThreadAction identifies an authorized review-thread operation.
type ThreadAction string

const (
	ThreadActionRegisterPatchset ThreadAction = "review.thread.register_patchset"
	ThreadActionCreate           ThreadAction = "review.thread.create"
	ThreadActionReply            ThreadAction = "review.thread.reply"
	ThreadActionResolve          ThreadAction = "review.thread.resolve"
	ThreadActionRead             ThreadAction = "review.thread.read"
)

// LineSide selects whether a thread anchor points at the patchset's head or base revision.
type LineSide uint8

const (
	SideHead LineSide = iota + 1
	SideBase
)

func (s LineSide) valid() bool { return s == SideHead || s == SideBase }

// LineRange identifies an inclusive 1-based line span [StartLine, EndLine].
type LineRange struct {
	StartLine uint64
	EndLine   uint64
}

func (r LineRange) validate() error {
	if r.StartLine == 0 || r.EndLine < r.StartLine {
		return ErrThreadAnchorInvalid
	}
	return nil
}

// ThreadActor carries the authenticated caller identity, session binding,
// repository, and evaluated policy version for a single operation.
type ThreadActor struct {
	Repository     [16]byte
	Identity       authz.Identity
	SessionBinding []byte
	PolicyVersion  uint64
}

func (a ThreadActor) validate() error {
	if len(a.Identity.Principal.Issuer) == 0 || len(a.Identity.Principal.Issuer) > 256 ||
		len(a.Identity.Principal.Subject) == 0 || len(a.Identity.Principal.Subject) > 256 {
		return metadata.ErrInvalidArgument
	}
	switch a.Identity.Principal.Class {
	case authz.Human, authz.BuildJob, authz.ModelWorker, authz.ServiceAccount:
	default:
		return metadata.ErrInvalidArgument
	}
	if len(a.SessionBinding) == 0 || len(a.SessionBinding) > 128 {
		return metadata.ErrInvalidArgument
	}
	return nil
}

func (a ThreadActor) metadataScope() metadata.Scope {
	return metadata.Scope{
		Repository:    a.Repository,
		Principal:     a.Identity.Principal.Subject,
		Session:       string(a.SessionBinding),
		PolicyVersion: a.PolicyVersion,
	}
}

func (a ThreadActor) clone() ThreadActor {
	return ThreadActor{
		Repository:     a.Repository,
		Identity:       a.Identity,
		SessionBinding: bytes.Clone(a.SessionBinding),
		PolicyVersion:  a.PolicyVersion,
	}
}

// ThreadPatchset records an immutable patchset revision tracked for thread anchoring.
type ThreadPatchset struct {
	ChangeRequestID string
	PatchsetID      string
	Ordinal         uint64
	Source          model.ChangesetID
	HasBase         bool
	Base            model.ChangesetID
}

func (p ThreadPatchset) validate() error {
	if !validThreadID(p.ChangeRequestID) || !validThreadID(p.PatchsetID) || p.Ordinal == 0 || p.Source.Validate() != nil {
		return metadata.ErrInvalidArgument
	}
	if p.HasBase {
		if p.Base.Validate() != nil {
			return metadata.ErrInvalidArgument
		}
	} else if p.Base != (model.ChangesetID{}) {
		return metadata.ErrInvalidArgument
	}
	return nil
}

func (p ThreadPatchset) revisionForSide(side LineSide) (model.ChangesetID, bool) {
	switch side {
	case SideHead:
		return p.Source, true
	case SideBase:
		if !p.HasBase {
			return model.ChangesetID{}, false
		}
		return p.Base, true
	default:
		return model.ChangesetID{}, false
	}
}

func (p ThreadPatchset) clone() ThreadPatchset {
	p.ChangeRequestID = strings.Clone(p.ChangeRequestID)
	p.PatchsetID = strings.Clone(p.PatchsetID)
	return p
}

// ThreadAnchor binds a thread immutably to one exact patchset, side, raw path,
// 1-based line range, and exact line-slice SHA-256 fingerprint.
type ThreadAnchor struct {
	PatchsetID string
	Ordinal    uint64
	Source     model.ChangesetID
	Side       LineSide
	Path       []byte
	Range      LineRange
	LineHash   [32]byte
}

func (a ThreadAnchor) clone() ThreadAnchor {
	out := a
	out.PatchsetID = strings.Clone(a.PatchsetID)
	out.Path = bytes.Clone(a.Path)
	return out
}

// ThreadComment is one immutable comment entry inside a ReviewThread.
type ThreadComment struct {
	CommentID         string
	Author            authz.PrincipalID
	CreatedUnixMillis int64
	Body              []byte
}

func (c ThreadComment) clone() ThreadComment {
	out := c
	out.CommentID = strings.Clone(c.CommentID)
	out.Body = bytes.Clone(c.Body)
	return out
}

// ReviewThread captures an immutable line-range anchor, ordered comments, and
// optimistic-versioned resolution state.
type ReviewThread struct {
	FormatVersion     uint32
	Repository        [16]byte
	ThreadID          string
	ChangeRequestID   string
	Anchor            ThreadAnchor
	Comments          []ThreadComment
	Version           uint64
	Resolved          bool
	UpdatedBy         authz.PrincipalID
	UpdatedUnixMillis int64
}

func (t ReviewThread) clone() ReviewThread {
	out := t
	out.ThreadID = strings.Clone(t.ThreadID)
	out.ChangeRequestID = strings.Clone(t.ChangeRequestID)
	out.Anchor = t.Anchor.clone()
	if len(t.Comments) > 0 {
		out.Comments = make([]ThreadComment, len(t.Comments))
		for i, c := range t.Comments {
			out.Comments[i] = c.clone()
		}
	}
	return out
}

// AnchorApplicability describes whether a thread's historical anchor still
// applies unmodified to a projected target patchset.
type AnchorApplicability uint8

const (
	// ApplicabilityExact means the thread was created directly on the target patchset.
	ApplicabilityExact AnchorApplicability = iota + 1
	// ApplicabilityUnchanged means the thread originated on an earlier patchset and
	// bounded diff/line verification proved [1..EndLine] are byte-identical on target.
	ApplicabilityUnchanged
	// ApplicabilityOutdated means the target patchset modified, shifted, or deleted
	// the anchored path or lines (or lacks the anchored base side).
	ApplicabilityOutdated
	// ApplicabilityHistorical means the thread is from a different patchset and its
	// applicability to target was not proven (e.g. older target, unverified read, or binary/oversized).
	ApplicabilityHistorical
)

// ProjectedThread pairs a historical ReviewThread (retaining its untouched
// original Anchor) with its applicability against a target patchset.
type ProjectedThread struct {
	Thread           ReviewThread
	TargetPatchsetID string
	TargetOrdinal    uint64
	Applicability    AnchorApplicability
	Applicable       bool
}

// ThreadAuthorizer enforces authentication, session, policy freshness, and
// path-level source permissions before thread lookup, creation, mutation, or read.
// Implementations must be bounded and must not re-enter ThreadStore.
type ThreadAuthorizer interface {
	AuthorizeThread(ctx context.Context, actor ThreadActor, action ThreadAction, revision model.ChangesetID, path []byte) error
}

// PathEngineThreadAuthorizer adapts authz.PathPolicyEngine to ThreadAuthorizer,
// enforcing repository capability and exact path read/traverse permissions.
type PathEngineThreadAuthorizer struct {
	repository [16]byte
	repoScope  authz.RepositoryScope
	engine     func() *authz.PathPolicyEngine
}

// NewPathEngineThreadAuthorizer constructs a ThreadAuthorizer backed by a current
// PathPolicyEngine snapshot provider for one repository.
func NewPathEngineThreadAuthorizer(repository [16]byte, repoScope authz.RepositoryScope, engine func() *authz.PathPolicyEngine) (*PathEngineThreadAuthorizer, error) {
	if repoScope.TenantID == "" || repoScope.RepositoryID == "" || engine == nil {
		return nil, metadata.ErrInvalidArgument
	}
	return &PathEngineThreadAuthorizer{
		repository: repository,
		repoScope:  repoScope,
		engine:     engine,
	}, nil
}

// AuthorizeThread enforces current repository and path permissions via authz.PathPolicyEngine.
func (a *PathEngineThreadAuthorizer) AuthorizeThread(ctx context.Context, actor ThreadActor, action ThreadAction, revision model.ChangesetID, path []byte) error {
	if a == nil || a.engine == nil || actor.Repository != a.repository || actor.validate() != nil {
		return metadata.ErrPermissionDenied
	}
	if ctx == nil {
		return metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	eng := a.engine()
	if eng == nil {
		return metadata.ErrPermissionDenied
	}
	var sel authz.PathSelector
	var act authz.PathAction
	if len(path) == 0 {
		if action != ThreadActionRegisterPatchset && action != ThreadActionRead {
			return metadata.ErrPermissionDenied
		}
		sel = authz.PathSelector{Root: true}
		act = authz.PathTraverse
	} else {
		if model.ValidatePath(path) != nil {
			return metadata.ErrInvalidArgument
		}
		sel = authz.PathSelector{Path: path}
		act = authz.PathRead
	}
	decision, err := eng.EvaluateSourceAccess(ctx, actor.Identity, a.repoScope, actor.PolicyVersion, authz.SourceAccess{
		Paths:        []authz.SourcePathAccess{{Selection: sel, Action: act}},
		ReadMetadata: true,
		ReadHistory:  true,
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || !decision.Allowed || decision.PolicyVersion != actor.PolicyVersion {
		return metadata.ErrPermissionDenied
	}
	return nil
}

// ThreadSourceVerifier verifies that a patchset's changeset is durably published
// in scope.Repository. metadata.Port satisfies this interface directly.
type ThreadSourceVerifier interface {
	GetPublication(ctx context.Context, scope metadata.Scope, id model.ChangesetID) (metadata.Publication, error)
}

// SourceFileReader reads exact raw file bytes at one published source revision
// up to maxBytes. Callers treat NUL-bearing files as non-text for line anchors.
type SourceFileReader interface {
	ReadRevisionFile(ctx context.Context, actor ThreadActor, revision model.ChangesetID, path []byte, maxBytes uint64) ([]byte, error)
}

// ThreadClock supplies authoritative server UTC timestamps.
type ThreadClock func() (time.Time, error)

// ThreadStoreOptions configures finite memory and work ceilings for ThreadStore.
type ThreadStoreOptions struct {
	MaxRepositories           int
	MaxChangeRequestsPerRepo  int
	MaxPatchsetsPerCR         int
	MaxThreadsPerCR           int
	MaxCommentsPerThread      int
	MaxIdempotencyKeysPerRepo int
	MaxAnchorFileBytes        uint64
	MaxDiffLines              uint64
}

// DefaultThreadStoreOptions returns bounded defaults matching workflows-v1 and QRY-04 limits.
func DefaultThreadStoreOptions() ThreadStoreOptions {
	return ThreadStoreOptions{
		MaxRepositories:           64,
		MaxChangeRequestsPerRepo:  4096,
		MaxPatchsetsPerCR:         256,
		MaxThreadsPerCR:           MaxThreadsPerChangeRequest,
		MaxCommentsPerThread:      MaxCommentsPerThread,
		MaxIdempotencyKeysPerRepo: 16384,
		MaxAnchorFileBytes:        MaxThreadAnchorFileBytes,
		MaxDiffLines:              MaxThreadDiffLines,
	}
}

type threadIdemKey struct {
	principal string
	action    ThreadAction
	key       string
}

type threadIdemEntry struct {
	digest   [32]byte
	patchset *ThreadPatchset
	thread   *ReviewThread
}

type threadCRState struct {
	patchsets  map[string]ThreadPatchset
	latest     *ThreadPatchset
	maxOrdinal uint64
	threads    map[string]ReviewThread
}

type threadRepoState struct {
	mu          sync.Mutex
	crs         map[string]*threadCRState
	threadCR    map[string]string
	idempotency map[threadIdemKey]threadIdemEntry
}

func newThreadRepoState() *threadRepoState {
	return &threadRepoState{
		crs:         make(map[string]*threadCRState),
		threadCR:    make(map[string]string),
		idempotency: make(map[threadIdemKey]threadIdemEntry),
	}
}

// ThreadStore persists patchset-anchored line/range review threads, comments,
// and resolutions with per-repository isolation and path-permission checks.
type ThreadStore struct {
	mu       sync.Mutex
	repos    map[[16]byte]*threadRepoState
	auth     ThreadAuthorizer
	verifier ThreadSourceVerifier
	reader   SourceFileReader
	clock    ThreadClock
	opts     ThreadStoreOptions
}

func threadNilInterface(v any) bool {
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

// OpenThreadStore constructs a bounded ThreadStore with required authorizer,
// durable source verifier, revision file reader, and server clock.
func OpenThreadStore(auth ThreadAuthorizer, verifier ThreadSourceVerifier, reader SourceFileReader, clock ThreadClock, opts ThreadStoreOptions) (*ThreadStore, error) {
	if threadNilInterface(auth) || threadNilInterface(verifier) || threadNilInterface(reader) || clock == nil {
		return nil, metadata.ErrFailedPrecondition
	}
	if opts.MaxRepositories <= 0 || opts.MaxChangeRequestsPerRepo <= 0 ||
		opts.MaxPatchsetsPerCR <= 0 || opts.MaxThreadsPerCR <= 0 ||
		opts.MaxCommentsPerThread <= 0 || opts.MaxIdempotencyKeysPerRepo <= 0 ||
		opts.MaxAnchorFileBytes == 0 || opts.MaxAnchorFileBytes > 32<<20 ||
		opts.MaxDiffLines == 0 || opts.MaxDiffLines > 500000 {
		return nil, metadata.ErrInvalidArgument
	}
	return &ThreadStore{
		repos:    make(map[[16]byte]*threadRepoState),
		auth:     auth,
		verifier: verifier,
		reader:   reader,
		clock:    clock,
		opts:     opts,
	}, nil
}

func validThreadID(id string) bool {
	return len(id) > 0 && len(id) <= MaxThreadIDBytes
}

func validThreadMutationKey(key string) bool {
	return len(key) > 0 && len(key) <= MaxThreadMutationKeyBytes
}

func hashThreadString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func hashThreadBytes(b []byte, p []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
	return append(b, p...)
}

func (s *ThreadStore) nowMillis(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	ts, err := s.clock()
	if err != nil {
		return 0, metadata.ErrUnavailable
	}
	if ts.IsZero() {
		return 0, metadata.ErrUnavailable
	}
	return ts.UTC().UnixMilli(), nil
}

func (s *ThreadStore) repoForWrite(repo [16]byte) (*threadRepoState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rs, ok := s.repos[repo]; ok {
		return rs, nil
	}
	if len(s.repos) >= s.opts.MaxRepositories {
		return nil, metadata.ErrResourceExhausted
	}
	rs := newThreadRepoState()
	s.repos[repo] = rs
	return rs, nil
}

func (s *ThreadStore) repoForRead(repo [16]byte) *threadRepoState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.repos[repo]
}

func (s *ThreadStore) authorize(ctx context.Context, actor ThreadActor, action ThreadAction, rev model.ChangesetID, path []byte) error {
	if ctx == nil {
		return metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := actor.validate(); err != nil {
		return err
	}
	err := s.auth.AuthorizeThread(ctx, actor, action, rev, path)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (s *ThreadStore) verifyPublished(ctx context.Context, actor ThreadActor, id model.ChangesetID) error {
	pub, err := s.verifier.GetPublication(ctx, actor.metadataScope(), id)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if pub.Repository != actor.Repository || pub.Changeset != id || pub.ID == "" || pub.Event == "" {
		return metadata.ErrCorruptData
	}
	return nil
}

func (rs *threadRepoState) checkIdempotency(ik threadIdemKey, digest [32]byte, maxKeys int) (threadIdemEntry, bool, error) {
	if entry, ok := rs.idempotency[ik]; ok {
		if entry.digest != digest {
			return threadIdemEntry{}, false, metadata.ErrConflict
		}
		return entry, true, nil
	}
	if len(rs.idempotency) >= maxKeys {
		return threadIdemEntry{}, false, metadata.ErrResourceExhausted
	}
	return threadIdemEntry{}, false, nil
}

// splitExactLines splits text bytes identically to query.DiffText (LF/EOF lines,
// rejecting NUL-bearing binary data and bounding line count).
func splitExactLines(ctx context.Context, data []byte, maxBytes, maxLines uint64) ([]int, error) {
	if uint64(len(data)) > maxBytes {
		return nil, metadata.ErrResourceExhausted
	}
	var ends []int
	for i, b := range data {
		if i%(32<<10) == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if b == 0 {
			return nil, query.ErrDiffBinary
		}
		if b == '\n' || i == len(data)-1 {
			if uint64(len(ends)) == maxLines {
				return nil, metadata.ErrResourceExhausted
			}
			ends = append(ends, i+1)
		}
	}
	return ends, nil
}

func exactLineSlice(data []byte, ends []int, oneBased uint64) []byte {
	idx := int(oneBased - 1)
	start := 0
	if idx > 0 {
		start = ends[idx-1]
	}
	return data[start:ends[idx]]
}

func hashAnchoredLines(data []byte, ends []int, r LineRange) [32]byte {
	h := sha256.New()
	h.Write([]byte("CANOPY\x00REV\x00LINE_ANCHOR\x00V1\x00"))
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], r.StartLine)
	h.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], r.EndLine)
	h.Write(u64[:])
	var u32 [4]byte
	for line := r.StartLine; line <= r.EndLine; line++ {
		raw := exactLineSlice(data, ends, line)
		binary.BigEndian.PutUint32(u32[:], uint32(len(raw)))
		h.Write(u32[:])
		h.Write(raw)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (s *ThreadStore) readVerifiedFile(ctx context.Context, actor ThreadActor, rev model.ChangesetID, path []byte) ([]byte, []int, error) {
	data, err := s.reader.ReadRevisionFile(ctx, actor, rev, bytes.Clone(path), s.opts.MaxAnchorFileBytes)
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if err != nil {
		return nil, nil, err
	}
	ends, err := splitExactLines(ctx, data, s.opts.MaxAnchorFileBytes, s.opts.MaxDiffLines)
	if err != nil {
		return nil, nil, err
	}
	return data, ends, nil
}

// RegisterThreadPatchsetInput registers an immutable patchset snapshot in ThreadStore.
type RegisterThreadPatchsetInput struct {
	Actor       ThreadActor
	Patchset    ThreadPatchset
	MutationKey string
}

// RegisterPatchset records an immutable patchset snapshot for a change request
// without altering any historical threads anchored to earlier patchsets.
func (s *ThreadStore) RegisterPatchset(ctx context.Context, in RegisterThreadPatchsetInput) (ThreadPatchset, error) {
	if s == nil {
		return ThreadPatchset{}, metadata.ErrFailedPrecondition
	}
	if !validThreadMutationKey(in.MutationKey) || in.Patchset.validate() != nil {
		return ThreadPatchset{}, metadata.ErrInvalidArgument
	}
	actor := in.Actor.clone()
	ps := in.Patchset.clone()
	if err := s.authorize(ctx, actor, ThreadActionRegisterPatchset, ps.Source, nil); err != nil {
		return ThreadPatchset{}, err
	}
	if err := s.verifyPublished(ctx, actor, ps.Source); err != nil {
		return ThreadPatchset{}, err
	}
	if ps.HasBase {
		if err := s.verifyPublished(ctx, actor, ps.Base); err != nil {
			return ThreadPatchset{}, err
		}
	}

	b := []byte("CANOPY\x00REV\x00THREAD_PATCHSET\x00V1\x00")
	b = append(b, actor.Repository[:]...)
	b = hashThreadString(b, ps.ChangeRequestID)
	b = hashThreadString(b, ps.PatchsetID)
	b = binary.BigEndian.AppendUint64(b, ps.Ordinal)
	rawSrc, _ := ps.Source.TypedID().MarshalBinary()
	b = append(b, rawSrc...)
	if ps.HasBase {
		b = append(b, 1)
		rawBase, _ := ps.Base.TypedID().MarshalBinary()
		b = append(b, rawBase...)
	} else {
		b = append(b, 0)
	}
	digest := sha256.Sum256(b)

	rs, err := s.repoForWrite(actor.Repository)
	if err != nil {
		return ThreadPatchset{}, err
	}
	ik := threadIdemKey{
		principal: actor.Identity.Principal.Issuer + "\x00" + actor.Identity.Principal.Subject,
		action:    ThreadActionRegisterPatchset,
		key:       strings.Clone(in.MutationKey),
	}

	rs.mu.Lock()
	defer rs.mu.Unlock()

	if entry, hit, err := rs.checkIdempotency(ik, digest, s.opts.MaxIdempotencyKeysPerRepo); err != nil {
		return ThreadPatchset{}, err
	} else if hit {
		return entry.patchset.clone(), nil
	}

	cr, exists := rs.crs[ps.ChangeRequestID]
	if !exists {
		if len(rs.crs) >= s.opts.MaxChangeRequestsPerRepo {
			return ThreadPatchset{}, metadata.ErrResourceExhausted
		}
		cr = &threadCRState{
			patchsets: make(map[string]ThreadPatchset),
			threads:   make(map[string]ReviewThread),
		}
	}
	if _, dup := cr.patchsets[ps.PatchsetID]; dup {
		return ThreadPatchset{}, metadata.ErrConflict
	}
	if len(cr.patchsets) >= s.opts.MaxPatchsetsPerCR {
		return ThreadPatchset{}, metadata.ErrResourceExhausted
	}
	if ps.Ordinal <= cr.maxOrdinal {
		return ThreadPatchset{}, metadata.ErrConflict
	}
	if err := s.authorize(ctx, actor, ThreadActionRegisterPatchset, ps.Source, nil); err != nil {
		return ThreadPatchset{}, err
	}
	if !exists {
		rs.crs[ps.ChangeRequestID] = cr
	}
	cr.patchsets[ps.PatchsetID] = ps.clone()
	latestCopy := ps.clone()
	cr.latest = &latestCopy
	cr.maxOrdinal = ps.Ordinal
	saved := ps.clone()
	rs.idempotency[ik] = threadIdemEntry{digest: digest, patchset: &saved}
	return ps.clone(), nil
}

// CreateThreadInput attaches a new thread and initial comment to an exact
// patchset, side, path, and 1-based line range.
type CreateThreadInput struct {
	Actor           ThreadActor
	ThreadID        string
	CommentID       string
	ChangeRequestID string
	PatchsetID      string
	Side            LineSide
	Path            []byte
	Range           LineRange
	Body            []byte
	MutationKey     string
}

// CreateThread validates path permissions, patchset existence, and line-range
// bounds at the exact patchset revision before persisting the thread.
func (s *ThreadStore) CreateThread(ctx context.Context, in CreateThreadInput) (ReviewThread, error) {
	if s == nil {
		return ReviewThread{}, metadata.ErrFailedPrecondition
	}
	if !validThreadID(in.ThreadID) || !validThreadID(in.CommentID) ||
		!validThreadID(in.ChangeRequestID) || !validThreadID(in.PatchsetID) ||
		!in.Side.valid() || model.ValidatePath(in.Path) != nil ||
		len(in.Body) == 0 || len(in.Body) > MaxThreadCommentBytes ||
		!validThreadMutationKey(in.MutationKey) {
		return ReviewThread{}, metadata.ErrInvalidArgument
	}
	if err := in.Range.validate(); err != nil {
		return ReviewThread{}, err
	}
	actor := in.Actor.clone()
	path := bytes.Clone(in.Path)
	body := bytes.Clone(in.Body)

	// Check repo + path read/create permission before lookup or file read.
	if err := s.authorize(ctx, actor, ThreadActionCreate, model.ChangesetID{}, path); err != nil {
		return ReviewThread{}, err
	}

	b := []byte("CANOPY\x00REV\x00CREATE_THREAD\x00V1\x00")
	b = append(b, actor.Repository[:]...)
	b = hashThreadString(b, in.ThreadID)
	b = hashThreadString(b, in.CommentID)
	b = hashThreadString(b, in.ChangeRequestID)
	b = hashThreadString(b, in.PatchsetID)
	b = append(b, byte(in.Side))
	b = hashThreadBytes(b, path)
	b = binary.BigEndian.AppendUint64(b, in.Range.StartLine)
	b = binary.BigEndian.AppendUint64(b, in.Range.EndLine)
	b = hashThreadBytes(b, body)
	digest := sha256.Sum256(b)

	rs := s.repoForRead(actor.Repository)
	if rs == nil {
		return ReviewThread{}, metadata.ErrNotFound
	}
	ik := threadIdemKey{
		principal: actor.Identity.Principal.Issuer + "\x00" + actor.Identity.Principal.Subject,
		action:    ThreadActionCreate,
		key:       strings.Clone(in.MutationKey),
	}

	rs.mu.Lock()
	if entry, hit, err := rs.checkIdempotency(ik, digest, s.opts.MaxIdempotencyKeysPerRepo); err != nil {
		rs.mu.Unlock()
		return ReviewThread{}, err
	} else if hit {
		out := entry.thread.clone()
		rs.mu.Unlock()
		return out, nil
	}
	cr, ok := rs.crs[in.ChangeRequestID]
	if !ok {
		rs.mu.Unlock()
		return ReviewThread{}, metadata.ErrNotFound
	}
	ps, ok := cr.patchsets[in.PatchsetID]
	if !ok {
		rs.mu.Unlock()
		return ReviewThread{}, metadata.ErrNotFound
	}
	psCopy := ps.clone()
	rs.mu.Unlock()

	rev, ok := psCopy.revisionForSide(in.Side)
	if !ok {
		if err := s.authorize(ctx, actor, ThreadActionCreate, psCopy.Source, path); err != nil {
			if ctx.Err() != nil {
				return ReviewThread{}, ctx.Err()
			}
			return ReviewThread{}, metadata.ErrNotFound
		}
		return ReviewThread{}, ErrThreadAnchorInvalid
	}
	if err := s.authorize(ctx, actor, ThreadActionCreate, rev, path); err != nil {
		if ctx.Err() != nil {
			return ReviewThread{}, ctx.Err()
		}
		return ReviewThread{}, metadata.ErrNotFound
	}
	data, ends, err := s.readVerifiedFile(ctx, actor, rev, path)
	if err != nil {
		if errors.Is(err, query.ErrDiffBinary) {
			return ReviewThread{}, ErrThreadAnchorInvalid
		}
		return ReviewThread{}, err
	}
	if in.Range.EndLine > uint64(len(ends)) {
		return ReviewThread{}, ErrThreadAnchorInvalid
	}
	lineHash := hashAnchoredLines(data, ends, in.Range)

	rs.mu.Lock()
	defer rs.mu.Unlock()

	if entry, hit, err := rs.checkIdempotency(ik, digest, s.opts.MaxIdempotencyKeysPerRepo); err != nil {
		return ReviewThread{}, err
	} else if hit {
		return entry.thread.clone(), nil
	}
	cr, ok = rs.crs[in.ChangeRequestID]
	if !ok {
		return ReviewThread{}, metadata.ErrNotFound
	}
	if _, exists := rs.threadCR[in.ThreadID]; exists {
		return ReviewThread{}, metadata.ErrConflict
	}
	if len(cr.threads) >= s.opts.MaxThreadsPerCR {
		return ReviewThread{}, metadata.ErrResourceExhausted
	}
	if err := s.authorize(ctx, actor, ThreadActionCreate, rev, path); err != nil {
		return ReviewThread{}, err
	}
	ts, err := s.nowMillis(ctx)
	if err != nil {
		return ReviewThread{}, err
	}
	tr := ReviewThread{
		FormatVersion:   ThreadFormatVersion,
		Repository:      actor.Repository,
		ThreadID:        strings.Clone(in.ThreadID),
		ChangeRequestID: strings.Clone(in.ChangeRequestID),
		Anchor: ThreadAnchor{
			PatchsetID: psCopy.PatchsetID,
			Ordinal:    psCopy.Ordinal,
			Source:     rev,
			Side:       in.Side,
			Path:       path,
			Range:      in.Range,
			LineHash:   lineHash,
		},
		Comments: []ThreadComment{
			{
				CommentID:         strings.Clone(in.CommentID),
				Author:            actor.Identity.Principal,
				CreatedUnixMillis: ts,
				Body:              body,
			},
		},
		Version:           0,
		Resolved:          false,
		UpdatedBy:         actor.Identity.Principal,
		UpdatedUnixMillis: ts,
	}
	cr.threads[tr.ThreadID] = tr.clone()
	rs.threadCR[tr.ThreadID] = tr.ChangeRequestID
	saved := tr.clone()
	rs.idempotency[ik] = threadIdemEntry{digest: digest, thread: &saved}
	return tr.clone(), nil
}

// ReplyThreadInput appends a reply comment to an existing review thread.
type ReplyThreadInput struct {
	Actor       ThreadActor
	ThreadID    string
	CommentID   string
	Body        []byte
	MutationKey string
}

// ReplyThread appends an immutable comment to an existing thread after verifying
// path permissions on the thread's anchored path and revision.
func (s *ThreadStore) ReplyThread(ctx context.Context, in ReplyThreadInput) (ReviewThread, error) {
	if s == nil {
		return ReviewThread{}, metadata.ErrFailedPrecondition
	}
	if !validThreadID(in.ThreadID) || !validThreadID(in.CommentID) ||
		len(in.Body) == 0 || len(in.Body) > MaxThreadCommentBytes ||
		!validThreadMutationKey(in.MutationKey) {
		return ReviewThread{}, metadata.ErrInvalidArgument
	}
	actor := in.Actor.clone()
	body := bytes.Clone(in.Body)
	if err := s.authorize(ctx, actor, ThreadActionRead, model.ChangesetID{}, nil); err != nil {
		return ReviewThread{}, err
	}

	b := []byte("CANOPY\x00REV\x00REPLY_THREAD\x00V1\x00")
	b = append(b, actor.Repository[:]...)
	b = hashThreadString(b, in.ThreadID)
	b = hashThreadString(b, in.CommentID)
	b = hashThreadBytes(b, body)
	digest := sha256.Sum256(b)

	rs := s.repoForRead(actor.Repository)
	if rs == nil {
		return ReviewThread{}, metadata.ErrNotFound
	}
	ik := threadIdemKey{
		principal: actor.Identity.Principal.Issuer + "\x00" + actor.Identity.Principal.Subject,
		action:    ThreadActionReply,
		key:       strings.Clone(in.MutationKey),
	}

	rs.mu.Lock()
	defer rs.mu.Unlock()

	if entry, hit, err := rs.checkIdempotency(ik, digest, s.opts.MaxIdempotencyKeysPerRepo); err != nil {
		return ReviewThread{}, err
	} else if hit {
		if err := s.authorize(ctx, actor, ThreadActionReply, entry.thread.Anchor.Source, entry.thread.Anchor.Path); err != nil {
			if ctx.Err() != nil {
				return ReviewThread{}, ctx.Err()
			}
			return ReviewThread{}, metadata.ErrNotFound
		}
		return entry.thread.clone(), nil
	}
	crID, ok := rs.threadCR[in.ThreadID]
	if !ok {
		return ReviewThread{}, metadata.ErrNotFound
	}
	cr, ok := rs.crs[crID]
	if !ok {
		return ReviewThread{}, metadata.ErrCorruptData
	}
	tr, ok := cr.threads[in.ThreadID]
	if !ok {
		return ReviewThread{}, metadata.ErrCorruptData
	}
	// Normalize denied path access on an existing thread ID to ErrNotFound.
	if err := s.authorize(ctx, actor, ThreadActionReply, tr.Anchor.Source, tr.Anchor.Path); err != nil {
		if ctx.Err() != nil {
			return ReviewThread{}, ctx.Err()
		}
		return ReviewThread{}, metadata.ErrNotFound
	}
	for _, existing := range tr.Comments {
		if existing.CommentID == in.CommentID {
			return ReviewThread{}, metadata.ErrConflict
		}
	}
	if len(tr.Comments) >= s.opts.MaxCommentsPerThread {
		return ReviewThread{}, metadata.ErrResourceExhausted
	}
	if tr.Version == math.MaxUint64 {
		return ReviewThread{}, metadata.ErrResourceExhausted
	}
	ts, err := s.nowMillis(ctx)
	if err != nil {
		return ReviewThread{}, err
	}
	tr.Comments = append(tr.Comments, ThreadComment{
		CommentID:         strings.Clone(in.CommentID),
		Author:            actor.Identity.Principal,
		CreatedUnixMillis: ts,
		Body:              body,
	})
	tr.Version++
	tr.UpdatedBy = actor.Identity.Principal
	tr.UpdatedUnixMillis = ts
	cr.threads[tr.ThreadID] = tr.clone()

	saved := tr.clone()
	rs.idempotency[ik] = threadIdemEntry{digest: digest, thread: &saved}
	return tr.clone(), nil
}

// SetThreadResolutionInput transitions thread resolution using optimistic ExpectedVersion CAS.
type SetThreadResolutionInput struct {
	Actor           ThreadActor
	ThreadID        string
	ExpectedVersion uint64
	Resolved        bool
	MutationKey     string
}

// SetThreadResolution resolves or reopens a review thread iff ExpectedVersion
// matches and the caller holds path permission on the anchored path.
func (s *ThreadStore) SetThreadResolution(ctx context.Context, in SetThreadResolutionInput) (ReviewThread, error) {
	if s == nil {
		return ReviewThread{}, metadata.ErrFailedPrecondition
	}
	if !validThreadID(in.ThreadID) || !validThreadMutationKey(in.MutationKey) {
		return ReviewThread{}, metadata.ErrInvalidArgument
	}
	actor := in.Actor.clone()
	if err := s.authorize(ctx, actor, ThreadActionRead, model.ChangesetID{}, nil); err != nil {
		return ReviewThread{}, err
	}

	b := []byte("CANOPY\x00REV\x00RESOLVE_THREAD_CAS\x00V1\x00")
	b = append(b, actor.Repository[:]...)
	b = hashThreadString(b, in.ThreadID)
	b = binary.BigEndian.AppendUint64(b, in.ExpectedVersion)
	if in.Resolved {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	digest := sha256.Sum256(b)

	rs := s.repoForRead(actor.Repository)
	if rs == nil {
		return ReviewThread{}, metadata.ErrNotFound
	}
	ik := threadIdemKey{
		principal: actor.Identity.Principal.Issuer + "\x00" + actor.Identity.Principal.Subject,
		action:    ThreadActionResolve,
		key:       strings.Clone(in.MutationKey),
	}

	rs.mu.Lock()
	defer rs.mu.Unlock()

	if entry, hit, err := rs.checkIdempotency(ik, digest, s.opts.MaxIdempotencyKeysPerRepo); err != nil {
		return ReviewThread{}, err
	} else if hit {
		if err := s.authorize(ctx, actor, ThreadActionResolve, entry.thread.Anchor.Source, entry.thread.Anchor.Path); err != nil {
			if ctx.Err() != nil {
				return ReviewThread{}, ctx.Err()
			}
			return ReviewThread{}, metadata.ErrNotFound
		}
		return entry.thread.clone(), nil
	}
	crID, ok := rs.threadCR[in.ThreadID]
	if !ok {
		return ReviewThread{}, metadata.ErrNotFound
	}
	cr, ok := rs.crs[crID]
	if !ok {
		return ReviewThread{}, metadata.ErrCorruptData
	}
	tr, ok := cr.threads[in.ThreadID]
	if !ok {
		return ReviewThread{}, metadata.ErrCorruptData
	}
	if err := s.authorize(ctx, actor, ThreadActionResolve, tr.Anchor.Source, tr.Anchor.Path); err != nil {
		if ctx.Err() != nil {
			return ReviewThread{}, ctx.Err()
		}
		return ReviewThread{}, metadata.ErrNotFound
	}
	if tr.Version != in.ExpectedVersion {
		return ReviewThread{}, ErrThreadVersionConflict
	}
	if tr.Version == math.MaxUint64 {
		return ReviewThread{}, metadata.ErrResourceExhausted
	}
	ts, err := s.nowMillis(ctx)
	if err != nil {
		return ReviewThread{}, err
	}
	tr.Version++
	tr.Resolved = in.Resolved
	tr.UpdatedBy = actor.Identity.Principal
	tr.UpdatedUnixMillis = ts
	cr.threads[tr.ThreadID] = tr.clone()

	saved := tr.clone()
	rs.idempotency[ik] = threadIdemEntry{digest: digest, thread: &saved}
	return tr.clone(), nil
}

// GetThread returns one authorized ReviewThread snapshot. Hidden-path denials
// normalize to ErrNotFound.
func (s *ThreadStore) GetThread(ctx context.Context, actor ThreadActor, threadID string) (ReviewThread, error) {
	if s == nil {
		return ReviewThread{}, metadata.ErrFailedPrecondition
	}
	if !validThreadID(threadID) {
		return ReviewThread{}, metadata.ErrNotFound
	}
	if err := s.authorize(ctx, actor, ThreadActionRead, model.ChangesetID{}, nil); err != nil {
		return ReviewThread{}, err
	}
	rs := s.repoForRead(actor.Repository)
	if rs == nil {
		return ReviewThread{}, metadata.ErrNotFound
	}
	rs.mu.Lock()
	crID, ok := rs.threadCR[threadID]
	if !ok {
		rs.mu.Unlock()
		return ReviewThread{}, metadata.ErrNotFound
	}
	cr, ok := rs.crs[crID]
	if !ok {
		rs.mu.Unlock()
		return ReviewThread{}, metadata.ErrCorruptData
	}
	tr, ok := cr.threads[threadID]
	if !ok {
		rs.mu.Unlock()
		return ReviewThread{}, metadata.ErrCorruptData
	}
	out := tr.clone()
	rs.mu.Unlock()

	if err := s.authorize(ctx, actor, ThreadActionRead, out.Anchor.Source, out.Anchor.Path); err != nil {
		if ctx.Err() != nil {
			return ReviewThread{}, ctx.Err()
		}
		return ReviewThread{}, metadata.ErrNotFound
	}
	return out, nil
}

// ThreadQuery configures bounded projection and pagination across a change request's threads.
type ThreadQuery struct {
	TargetPatchsetID    string
	VerifyApplicability bool
	Cursor              string
	Limit               uint32
}

func (q ThreadQuery) validate() error {
	if q.Limit == 0 || q.Limit > MaxThreadPageSize {
		return metadata.ErrInvalidArgument
	}
	if q.TargetPatchsetID != "" && !validThreadID(q.TargetPatchsetID) {
		return metadata.ErrInvalidArgument
	}
	return nil
}

// ProjectThreadsForPatchset lists authorized threads on a change request while
// preserving each thread's original patchset anchor and evaluating applicability
// against TargetPatchsetID without falsely claiming applicability on modified,
// shifted, deleted, or unverified files.
func (s *ThreadStore) ProjectThreadsForPatchset(ctx context.Context, actor ThreadActor, changeRequestID string, q ThreadQuery) ([]ProjectedThread, string, error) {
	if s == nil {
		return nil, "", metadata.ErrFailedPrecondition
	}
	if !validThreadID(changeRequestID) || q.validate() != nil {
		return nil, "", metadata.ErrInvalidArgument
	}
	if err := s.authorize(ctx, actor, ThreadActionRead, model.ChangesetID{}, nil); err != nil {
		return nil, "", err
	}
	rs := s.repoForRead(actor.Repository)
	if rs == nil {
		return nil, "", metadata.ErrNotFound
	}
	rs.mu.Lock()
	cr, ok := rs.crs[changeRequestID]
	if !ok {
		rs.mu.Unlock()
		return nil, "", metadata.ErrNotFound
	}
	var targetPS ThreadPatchset
	hasTarget := q.TargetPatchsetID != ""
	if hasTarget {
		var exists bool
		targetPS, exists = cr.patchsets[q.TargetPatchsetID]
		if !exists {
			rs.mu.Unlock()
			return nil, "", metadata.ErrNotFound
		}
		targetPS = targetPS.clone()
	}
	var latestPS *ThreadPatchset
	if cr.latest != nil {
		lp := cr.latest.clone()
		latestPS = &lp
	}
	all := make([]ReviewThread, 0, len(cr.threads))
	for _, tr := range cr.threads {
		if q.Cursor != "" && tr.ThreadID <= q.Cursor {
			continue
		}
		all = append(all, tr.clone())
	}
	rs.mu.Unlock()

	if hasTarget {
		if err := s.authorize(ctx, actor, ThreadActionRead, targetPS.Source, nil); err != nil {
			if ctx.Err() != nil {
				return nil, "", ctx.Err()
			}
			return nil, "", metadata.ErrNotFound
		}
	} else if latestPS != nil {
		if err := s.authorize(ctx, actor, ThreadActionRead, latestPS.Source, nil); err != nil {
			if ctx.Err() != nil {
				return nil, "", ctx.Err()
			}
			return nil, "", metadata.ErrNotFound
		}
	}

	sort.Slice(all, func(i, j int) bool {
		return all[i].ThreadID < all[j].ThreadID
	})

	visible := make([]ProjectedThread, 0, min(len(all), int(q.Limit)+1))
	for _, tr := range all {
		if err := s.authorize(ctx, actor, ThreadActionRead, tr.Anchor.Source, tr.Anchor.Path); err != nil {
			if ctx.Err() != nil {
				return nil, "", ctx.Err()
			}
			continue
		}
		if hasTarget {
			targetCheckRev := targetPS.Source
			if tr.Anchor.Side == SideBase && targetPS.HasBase {
				targetCheckRev = targetPS.Base
			}
			if err := s.authorize(ctx, actor, ThreadActionRead, targetCheckRev, tr.Anchor.Path); err != nil {
				if ctx.Err() != nil {
					return nil, "", ctx.Err()
				}
				continue
			}
		}
		app, okApp, err := s.evaluateApplicability(ctx, actor, tr, hasTarget, targetPS, q.VerifyApplicability)
		if err != nil {
			return nil, "", err
		}
		visible = append(visible, ProjectedThread{
			Thread:           tr,
			TargetPatchsetID: targetPS.PatchsetID,
			TargetOrdinal:    targetPS.Ordinal,
			Applicability:    app,
			Applicable:       okApp,
		})
		if len(visible) > int(q.Limit) {
			break
		}
	}

	return paginateThreadSlice(visible, q.Limit)
}

func (s *ThreadStore) evaluateApplicability(ctx context.Context, actor ThreadActor, tr ReviewThread, hasTarget bool, target ThreadPatchset, verify bool) (AnchorApplicability, bool, error) {
	if !hasTarget {
		return ApplicabilityHistorical, false, nil
	}
	if tr.Anchor.PatchsetID == target.PatchsetID {
		return ApplicabilityExact, true, nil
	}
	if !verify || target.Ordinal <= tr.Anchor.Ordinal {
		return ApplicabilityHistorical, false, nil
	}
	targetRev, ok := target.revisionForSide(tr.Anchor.Side)
	if !ok {
		return ApplicabilityOutdated, false, nil
	}
	oldData, oldEnds, err := s.readVerifiedFile(ctx, actor, tr.Anchor.Source, tr.Anchor.Path)
	if err != nil {
		if ctx.Err() != nil {
			return 0, false, ctx.Err()
		}
		if errors.Is(err, metadata.ErrNotFound) {
			return ApplicabilityOutdated, false, nil
		}
		return ApplicabilityHistorical, false, nil
	}
	newData, newEnds, err := s.readVerifiedFile(ctx, actor, targetRev, tr.Anchor.Path)
	if err != nil {
		if ctx.Err() != nil {
			return 0, false, ctx.Err()
		}
		if errors.Is(err, metadata.ErrNotFound) {
			return ApplicabilityOutdated, false, nil
		}
		return ApplicabilityHistorical, false, nil
	}
	diff, err := query.DiffText(ctx, oldData, newData, query.TextDiffBudget{
		InputBytes:  2 * s.opts.MaxAnchorFileBytes,
		OutputBytes: 2 * s.opts.MaxAnchorFileBytes,
		Lines:       2 * s.opts.MaxDiffLines,
		Context:     0,
	})
	if err != nil {
		if ctx.Err() != nil {
			return 0, false, ctx.Err()
		}
		return ApplicabilityHistorical, false, nil
	}
	if uint64(len(oldEnds)) < tr.Anchor.Range.EndLine || uint64(len(newEnds)) < tr.Anchor.Range.EndLine {
		return ApplicabilityOutdated, false, nil
	}
	if diff.Hunk != nil {
		// Verify that every line from 1..EndLine is byte-identical so earlier
		// insertions/deletions shifting line numbers cannot claim applicability.
		for line := uint64(1); line <= tr.Anchor.Range.EndLine; line++ {
			if !bytes.Equal(exactLineSlice(oldData, oldEnds, line), exactLineSlice(newData, newEnds, line)) {
				return ApplicabilityOutdated, false, nil
			}
		}
	}
	if hashAnchoredLines(newData, newEnds, tr.Anchor.Range) != tr.Anchor.LineHash {
		return ApplicabilityOutdated, false, nil
	}
	return ApplicabilityUnchanged, true, nil
}

func paginateThreadSlice(items []ProjectedThread, limit uint32) ([]ProjectedThread, string, error) {
	if len(items) == 0 {
		return nil, "", nil
	}
	var next string
	if uint64(len(items)) > uint64(limit) {
		items = items[:limit]
		next = items[len(items)-1].Thread.ThreadID
	}
	out := make([]ProjectedThread, len(items))
	for i, item := range items {
		item.Thread = item.Thread.clone()
		out[i] = item
	}
	return out, next, nil
}
