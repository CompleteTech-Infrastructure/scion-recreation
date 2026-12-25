package authz

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
	"sync"

	"canopy.local/canopy/internal/model"
)

var (
	ErrAdmissionInvalid  = errors.New("invalid admission input")
	ErrAdmissionLimit    = errors.New("admission resource exhausted")
	ErrAdmissionReleased = errors.New("admission permit released")
)

// AdmissionResource identifies independent objects-v1/grants-v1 ceilings. Check
// scalar lengths/depths before decoding; Reserve cumulative costs before work.
type AdmissionResource uint8

const (
	AdmissionReadRequestBytes AdmissionResource = iota
	AdmissionUploadRequestBytes
	AdmissionResponseBytes
	AdmissionDepth
	AdmissionWholeFrameBytes
	AdmissionWholeEncodedBytes
	AdmissionStreamBytes
	AdmissionChunkBytes
	AdmissionWantedObjects
	AdmissionStreamFrames
	AdmissionMetadataBytes
	AdmissionGrantBytes
	AdmissionGrantTokenBytes
	AdmissionResumeTokenBytes
	AdmissionAudienceBytes
	AdmissionKeyIDBytes
	AdmissionRangeChunks
	AdmissionProofBytes
	AdmissionProofSiblings
	AdmissionRetries
	AdmissionDeadlineMillis
	AdmissionExpansionRatio
	AdmissionDecoderWindowBytes
	AdmissionSessionMillis
	AdmissionResolvedProofBytes
	AdmissionIntervals
	AdmissionStateBytes
	AdmissionCompletionRecords
	AdmissionRetainedSessions
	AdmissionLogicalBytes
	AdmissionWork
	AdmissionPolicyRules
	AdmissionVisits
	AdmissionTraversalDepth
	AdmissionStagingBytes
	AdmissionChunkAttempts
	AdmissionDistinctChunks
	AdmissionInputBytes
	AdmissionDecodedBytes
	AdmissionEnvelopeBytes
	AdmissionUploadIngressBytes
	AdmissionParents
	AdmissionOperations
	AdmissionPathBytes
	AdmissionPathComponents
	AdmissionIdentityBytes
	AdmissionMessageBytes
	AdmissionEncodingBytes
	AdmissionResourceCount
)

type AdmissionCost [AdmissionResourceCount]uint64
type AdmissionLimits struct {
	InFlight, PerPrincipal, Waiters, PerPrincipalWaiters uint64
	Bounds                                               AdmissionCost
}

// Defaults are the accepted protocol maxima, not measured service capacity.
// Queues are additionally bounded globally; principal quotas aggregate sessions.
func DefaultAdmissionLimits() AdmissionLimits {
	return AdmissionLimits{8, 8, 64, 8, AdmissionCost{
		2097152, 8388608, 16777216, 16, 67108886, 71303168,
		134217728, 4194304, 128, 8192, 16384, 8192, 4096, 4096,
		256, 64, 64, 65536, 64, 3, 30000, 64, 8388608, 3600000,
		1048576, 64, 2097152, 128, 8, 1 << 40, 16777216, 65536,
		1048576, 4096, (1 << 40) + 22, 1048580, 262145,
		(1 << 40) + 22, (1 << 40) + 22, 1024, 4 * ((1 << 40) + 22),
		1024, 1000000, 65535, 1024, 65536, 16777216, 256,
	}}
}

type Admission struct {
	mu         sync.Mutex
	limits     AdmissionLimits
	active     uint64
	verifying  uint64
	sessions   uint64
	principals map[PrincipalID]uint64
	reserved   map[PrincipalID]AdmissionCost
	queue      []*admissionWaiter
}
type admissionWaiter struct {
	principal PrincipalID
	ready     chan struct{}
	permit    *AdmissionPermit
	session   *admissionSession
	err       error
}
type admissionReservation struct {
	owner                 *Admission
	principal             PrincipalID
	used                  AdmissionCost
	held, closed, running bool
	readStarted           bool
	requestCopied         bool
	uploadFrame           uint64
	session               *admissionSession
	verifier              *SessionVerifier
	verified              *VerifiedSession
}

// Copies share one request reservation. Release is idempotent, including
// concurrent copies. The caller owns the request through copying AND processing;
// Release during a copy defers physical release until that copy returns.
type AdmissionPermit struct{ state *admissionReservation }

// AdmissionSession owns a retained ledger independently of transient requests.
// Copies share the ledger. Its owner must retain this handle with authenticated
// session state, reuse it across retries/reissues, and Release on expiry/cleanup.
// This local primitive does not authenticate, persist, or expire that state.
type AdmissionSession struct{ state *admissionSession }
type admissionSession struct {
	ledger admissionReservation
	active uint64 // at most one request/mutating upload call for this session
}
type AdmissionStats struct{ Active, Queued, Principals, Sessions uint64 }

func NewAdmission(limits AdmissionLimits) (*Admission, error) {
	max := DefaultAdmissionLimits()
	if limits.InFlight == 0 || limits.InFlight > max.InFlight || limits.PerPrincipal == 0 || limits.PerPrincipal > limits.InFlight || limits.Waiters > max.Waiters || limits.PerPrincipalWaiters > max.PerPrincipalWaiters {
		return nil, ErrAdmissionInvalid
	}
	for i, v := range limits.Bounds {
		if v > max.Bounds[i] {
			return nil, ErrAdmissionInvalid
		}
	}
	return &Admission{limits: limits, principals: make(map[PrincipalID]uint64), reserved: make(map[PrincipalID]AdmissionCost)}, nil
}
func (a *Admission) Check(resource AdmissionResource, value uint64) error {
	if a == nil || resource >= AdmissionResourceCount {
		return ErrAdmissionInvalid
	}
	if value > a.limits.Bounds[resource] {
		return ErrAdmissionLimit
	}
	return nil
}

type AdmissionRequestKind uint8

const (
	AdmissionReadRequest AdmissionRequestKind = iota
	AdmissionBeginRequest
	AdmissionUploadRequest
	AdmissionResponse
)

// RequestBound returns the configured uncompressed byte ceiling for kind.
func (a *Admission) RequestBound(kind AdmissionRequestKind) (uint64, error) {
	if a == nil {
		return 0, ErrAdmissionInvalid
	}
	switch kind {
	case AdmissionReadRequest, AdmissionBeginRequest:
		return a.limits.Bounds[AdmissionReadRequestBytes], nil
	case AdmissionUploadRequest:
		return a.limits.Bounds[AdmissionUploadRequestBytes], nil
	case AdmissionResponse:
		return a.limits.Bounds[AdmissionResponseBytes], nil
	default:
		return 0, ErrAdmissionInvalid
	}
}

// DepthBound returns the configured protobuf nesting depth ceiling.
func (a *Admission) DepthBound() (uint64, error) {
	if a == nil {
		return 0, ErrAdmissionInvalid
	}
	return a.limits.Bounds[AdmissionDepth], nil
}

// ConcurrencyBound returns the maximum concurrent active plus queued requests admitted.
func (a *Admission) ConcurrencyBound() uint64 {
	if a == nil {
		return 0
	}
	return a.limits.InFlight + a.limits.Waiters
}

// bytes excludes the exactly five transport framing bytes. Message compression
// is forbidden; actual streaming wire bytes must be checked as well as lengths.
func (a *Admission) CheckRequest(kind AdmissionRequestKind, bytes, depth uint64, compressed bool) error {
	resource := AdmissionReadRequestBytes
	switch kind {
	case AdmissionReadRequest, AdmissionBeginRequest:
	case AdmissionUploadRequest:
		resource = AdmissionUploadRequestBytes
	case AdmissionResponse:
		resource = AdmissionResponseBytes
	default:
		return ErrAdmissionInvalid
	}
	if compressed {
		return ErrAdmissionInvalid
	}
	if err := a.Check(AdmissionDepth, depth); err != nil {
		return err
	}
	return a.Check(resource, bytes)
}
func admissionPrincipalValid(p PrincipalID) bool {
	if !boundedIdentityClaim(p.Issuer) || !boundedIdentityClaim(p.Subject) {
		return false
	}
	switch p.Class {
	case Human, BuildJob, ModelWorker, ServiceAccount:
		return true
	}
	return false
}

func (v *SessionVerifier) sessionValidNow(ctx context.Context, c SessionClaims) bool {
	if v == nil || v.now == nil || ctx == nil || ctx.Err() != nil {
		return false
	}
	now, err := v.now()
	if err != nil || now.IsZero() || ctx.Err() != nil {
		return false
	}
	u := now.Unix()
	return u >= c.NotBeforeUnix && u < c.ExpiresAtUnix
}

// AcquireSession authenticates credential and session proof via verifier and
// acquires a per-principal admission permit bound to that VerifiedSession.
// In-flight verification work is bounded by InFlight + Waiters so revocation
// lookups and signature checks cannot accumulate unbounded pre-admission load.
func (a *Admission) AcquireSession(ctx context.Context, verifier *SessionVerifier, credential *IdentityCredential, proof *SessionProof) (*AdmissionPermit, VerifiedSession, error) {
	if a == nil || ctx == nil {
		return nil, VerifiedSession{}, ErrAdmissionInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, VerifiedSession{}, err
	}
	a.mu.Lock()
	if a.active+uint64(len(a.queue))+a.verifying >= a.limits.InFlight+a.limits.Waiters {
		a.mu.Unlock()
		return nil, VerifiedSession{}, ErrAdmissionLimit
	}
	a.verifying++
	a.mu.Unlock()

	verifyingReleased := false
	defer func() {
		if !verifyingReleased {
			a.mu.Lock()
			a.verifying--
			a.mu.Unlock()
		}
	}()

	vs, err := verifier.VerifySession(ctx, credential, proof)
	if err != nil {
		return nil, VerifiedSession{}, err
	}
	copyVS := vs
	principal := copyVS.Claims().Principal
	if !admissionPrincipalValid(principal) {
		return nil, VerifiedSession{}, ErrAdmissionInvalid
	}
	a.mu.Lock()
	verifyingReleased = true
	a.verifying--
	p, err := a.acquireLocked(ctx, principal, nil, verifier, &copyVS)
	if err != nil {
		return nil, VerifiedSession{}, err
	}
	return p, vs, nil
}

// AcquireWithVerifiedSession acquires a per-principal admission permit for a
// session previously produced by verifier, rechecking verifier provenance and
// current validity before and after queueing.
func (a *Admission) AcquireWithVerifiedSession(ctx context.Context, verifier *SessionVerifier, vs VerifiedSession) (*AdmissionPermit, error) {
	if a == nil {
		return nil, ErrAdmissionInvalid
	}
	if ctx == nil {
		return nil, ErrUnauthenticated
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if verifier == nil || !verifier.Owns(vs) || !verifier.sessionValidNow(ctx, vs.Claims()) {
		return nil, ErrUnauthenticated
	}
	return a.acquireVerified(ctx, verifier, vs)
}

func (a *Admission) acquireVerified(ctx context.Context, verifier *SessionVerifier, vs VerifiedSession) (*AdmissionPermit, error) {
	copyVS := vs
	return a.acquire(ctx, vs.Claims().Principal, nil, verifier, &copyVS)
}

// VerifiedSession returns the authenticated session bound to this permit, if any.
func (p *AdmissionPermit) VerifiedSession() (VerifiedSession, bool) {
	if p == nil || p.state == nil || p.state.verified == nil {
		return VerifiedSession{}, false
	}
	return *p.state.verified, true
}

func (p *AdmissionPermit) sessionValid(ctx context.Context) error {
	if p == nil || p.state == nil {
		return ErrAdmissionReleased
	}
	s := p.state
	a := s.owner
	a.mu.Lock()
	closed := s.closed || (s.session != nil && s.session.ledger.closed)
	v, vs := s.verifier, s.verified
	a.mu.Unlock()
	if closed {
		return ErrAdmissionReleased
	}
	if v != nil && vs != nil && !v.sessionValidNow(ctx, vs.Claims()) {
		return ErrUnauthenticated
	}
	return nil
}

// Acquire receives an already authenticated identity. It grants no repository
// rights. No goroutine is spawned; rejected callers create no retained state.
func (a *Admission) Acquire(ctx context.Context, principal PrincipalID) (*AdmissionPermit, error) {
	return a.acquire(ctx, principal, nil, nil, nil)
}
func (a *Admission) acquire(ctx context.Context, principal PrincipalID, session *admissionSession, verifier *SessionVerifier, verified *VerifiedSession) (*AdmissionPermit, error) {
	if a == nil || ctx == nil || !admissionPrincipalValid(principal) {
		return nil, ErrAdmissionInvalid
	}
	a.mu.Lock()
	return a.acquireLocked(ctx, principal, session, verifier, verified)
}

// acquireLocked requires a.mu held on entry and releases a.mu before returning.
func (a *Admission) acquireLocked(ctx context.Context, principal PrincipalID, session *admissionSession, verifier *SessionVerifier, verified *VerifiedSession) (*AdmissionPermit, error) {
	if err := ctx.Err(); err != nil {
		a.mu.Unlock()
		return nil, err
	}
	if session != nil && session.ledger.closed {
		a.mu.Unlock()
		return nil, ErrAdmissionReleased
	}
	var count uint64
	for _, w := range a.queue {
		if w.principal == principal {
			count++
		}
	}
	if a.principals[principal]+count >= 8 {
		a.mu.Unlock()
		return nil, ErrAdmissionLimit
	}
	if a.active < a.limits.InFlight && a.principals[principal] < a.limits.PerPrincipal && (session == nil || session.active == 0) {
		p := a.admissionGrant(principal, session, verifier, verified)
		a.mu.Unlock()
		if p != nil && verifier != nil && verified != nil && !verifier.sessionValidNow(ctx, verified.Claims()) {
			p.Release()
			return nil, ErrUnauthenticated
		}
		return p, nil
	}
	if uint64(len(a.queue)) >= a.limits.Waiters || count >= a.limits.PerPrincipalWaiters || a.active+uint64(len(a.queue))+a.verifying >= a.limits.InFlight+a.limits.Waiters {
		a.mu.Unlock()
		return nil, ErrAdmissionLimit
	}
	w := &admissionWaiter{principal: principal, session: session, ready: make(chan struct{})}
	a.queue = append(a.queue, w)
	a.mu.Unlock()
	select {
	case <-w.ready:
	case <-ctx.Done():
	}
	a.mu.Lock()
	if err := ctx.Err(); err != nil {
		if w.permit != nil {
			a.admissionRelease(w.permit.state)
		} else {
			for i, v := range a.queue {
				if v == w {
					a.admissionRemove(i)
					break
				}
			}
		}
		a.mu.Unlock()
		return nil, err
	}
	p := w.permit
	err := w.err
	if p != nil && verifier != nil && verified != nil {
		p.state.verifier = verifier
		p.state.verified = verified
	}
	a.mu.Unlock()
	if p != nil && err == nil && verifier != nil && verified != nil && !verifier.sessionValidNow(ctx, verified.Claims()) {
		p.Release()
		return nil, ErrUnauthenticated
	}
	return p, err
}
func (a *Admission) admissionGrant(p PrincipalID, session *admissionSession, verifier *SessionVerifier, verified *VerifiedSession) *AdmissionPermit {
	a.active++
	a.principals[p]++
	if session != nil {
		session.active++
	}
	return &AdmissionPermit{&admissionReservation{owner: a, principal: p, held: true, session: session, verifier: verifier, verified: verified}}
}
func (a *Admission) admissionRemove(i int) {
	copy(a.queue[i:], a.queue[i+1:])
	a.queue[len(a.queue)-1] = nil
	a.queue = a.queue[:len(a.queue)-1]
}

// All lifecycle transitions below run under mu. Retained ledgers have a
// separate bounded lifetime; no goroutines or per-session maps are created.
func (a *Admission) admissionDropCosts(s *admissionReservation) {
	shared := a.reserved[s.principal]
	shared[AdmissionStagingBytes] -= s.used[AdmissionStagingBytes]
	shared[AdmissionRetainedSessions] -= s.used[AdmissionRetainedSessions]
	if shared[AdmissionStagingBytes] == 0 && shared[AdmissionRetainedSessions] == 0 {
		delete(a.reserved, s.principal)
	} else {
		a.reserved[s.principal] = shared
	}
}
func (a *Admission) admissionDropSession(session *admissionSession) {
	s := &session.ledger
	if !s.held || !s.closed || session.active != 0 {
		return
	}
	s.held = false
	a.admissionDropCosts(s)
	a.sessions--
}
func (a *Admission) admissionRelease(s *admissionReservation) {
	if !s.held {
		return
	}
	s.held = false
	s.closed = true
	a.admissionDropCosts(s)
	a.active--
	a.principals[s.principal]--
	if a.principals[s.principal] == 0 {
		delete(a.principals, s.principal)
	}
	if s.session != nil {
		s.session.active--
		a.admissionDropSession(s.session)
	}
	a.admissionDrain()
}
func (a *Admission) admissionDrain() {
	for i := 0; i < len(a.queue); {
		w := a.queue[i]
		if w.session != nil && w.session.ledger.closed {
			w.err = ErrAdmissionReleased
		} else {
			if a.active >= a.limits.InFlight || a.principals[w.principal] >= a.limits.PerPrincipal || (w.session != nil && w.session.active != 0) {
				i++
				continue
			}
			w.permit = a.admissionGrant(w.principal, w.session, nil, nil)
		}
		a.admissionRemove(i)
		close(w.ready)
	}
}

// RetainSession creates a separate bounded ledger and attaches this request.
// cost may reserve staging/state/work but RetainedSessions is owned here (one).
// The global local-service ledger cap is InFlight+Waiters, independent of active
// request slots; this is an additional admission cap, not a protocol maximum.
// On failure no ledger/cost is retained. No existing request costs are moved.
func (p *AdmissionPermit) RetainSession(cost AdmissionCost) (*AdmissionSession, error) {
	if err := p.sessionValid(context.Background()); err != nil {
		return nil, err
	}
	s := p.state
	a := s.owner
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.closed || (s.session != nil && s.session.ledger.closed) {
		return nil, ErrAdmissionReleased
	}
	if s.session != nil || cost[AdmissionRetainedSessions] != 0 {
		return nil, ErrAdmissionInvalid
	}
	if a.sessions >= a.limits.InFlight+a.limits.Waiters {
		return nil, ErrAdmissionLimit
	}
	session := &admissionSession{ledger: admissionReservation{owner: a, principal: s.principal, held: true, verifier: s.verifier, verified: s.verified}, active: 1}
	cost[AdmissionRetainedSessions] = 1
	if err := a.admissionReserve(&session.ledger, cost); err != nil {
		return nil, err
	}
	a.sessions++
	s.session = session
	return &AdmissionSession{session}, nil
}

// Acquire admits a new call for this same authenticated session. Idle retained
// sessions hold no transient slot. One call at a time may own this session; its
// waiters share the controller's bounded global/per-principal queue.
func (session *AdmissionSession) Acquire(ctx context.Context) (*AdmissionPermit, error) {
	if session == nil || session.state == nil {
		return nil, ErrAdmissionReleased
	}
	s := session.state
	if s.ledger.verifier != nil && s.ledger.verified != nil && !s.ledger.verifier.sessionValidNow(ctx, s.ledger.verified.Claims()) {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrUnauthenticated
	}
	return s.ledger.owner.acquire(ctx, s.ledger.principal, s, s.ledger.verifier, s.ledger.verified)
}

// Release closes a session, wakes its queued calls, and rejects future work.
// Active requests pin its reservations until their own physical release, even
// if cleanup races with copying, cancellation, or repeated/copied releases.
func (session *AdmissionSession) Release() {
	if session == nil || session.state == nil {
		return
	}
	s := session.state
	a := s.ledger.owner
	a.mu.Lock()
	defer a.mu.Unlock()
	s.ledger.closed = true
	a.admissionDropSession(s)
	a.admissionDrain()
}

// ReserveSession consumes retained costs while this request owns the session.
// Unlike Reserve (per request), these credits survive release/retry/reissue.
// Staging and retained-session counts also aggregate across this principal.
func (p *AdmissionPermit) ReserveSession(cost AdmissionCost) error {
	if err := p.sessionValid(context.Background()); err != nil {
		return err
	}
	s := p.state
	a := s.owner
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.closed || (s.session != nil && s.session.ledger.closed) {
		return ErrAdmissionReleased
	}
	if s.session == nil || cost[AdmissionRetainedSessions] != 0 {
		return ErrAdmissionInvalid
	}
	return a.admissionReserve(&s.session.ledger, cost)
}
func (p *AdmissionPermit) Release() {
	if p == nil || p.state == nil {
		return
	}
	s := p.state
	a := s.owner
	a.mu.Lock()
	defer a.mu.Unlock()
	s.closed = true
	if !s.running {
		a.admissionRelease(s)
	}
}
func (a *Admission) Stats() AdmissionStats {
	if a == nil {
		return AdmissionStats{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return AdmissionStats{a.active, uint64(len(a.queue)), uint64(len(a.principals)), a.sessions}
}

// Reserve is all-or-nothing, with checked subtraction before any addition. A
// failed reservation changes nothing. Costs are consumed, never refunded here.
func (p *AdmissionPermit) Reserve(cost AdmissionCost) error {
	if err := p.sessionValid(context.Background()); err != nil {
		return err
	}
	s := p.state
	a := s.owner
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.admissionReserve(s, cost)
}
func (a *Admission) admissionReserve(s *admissionReservation, cost AdmissionCost) error {
	if s.closed || (s.session != nil && s.session.ledger.closed) {
		return ErrAdmissionReleased
	}
	for i, n := range cost {
		if n > a.limits.Bounds[i]-s.used[i] {
			return ErrAdmissionLimit
		}
	}
	shared := a.reserved[s.principal]
	for _, i := range [...]AdmissionResource{AdmissionStagingBytes, AdmissionRetainedSessions} {
		if cost[i] > a.limits.Bounds[i]-shared[i] {
			return ErrAdmissionLimit
		}
	}
	for i, n := range cost {
		s.used[i] += n
	}
	if cost[AdmissionStagingBytes] != 0 || cost[AdmissionRetainedSessions] != 0 {
		shared[AdmissionStagingBytes] += cost[AdmissionStagingBytes]
		shared[AdmissionRetainedSessions] += cost[AdmissionRetainedSessions]
		a.reserved[s.principal] = shared
	}
	return nil
}

// ReserveReadStream preserves mandatory terminals/final even when no object fits.
func (p *AdmissionPermit) ReserveReadStream() error {
	if err := p.sessionValid(context.Background()); err != nil {
		return err
	}
	s := p.state
	a := s.owner
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.closed || (s.session != nil && s.session.ledger.closed) {
		return ErrAdmissionReleased
	}
	if s.readStarted {
		return nil
	}
	if err := a.admissionReserve(s, AdmissionCost{AdmissionStreamBytes: 2162688, AdmissionStreamFrames: 129}); err != nil {
		return err
	}
	s.readStarted = true
	return nil
}
func (p *AdmissionPermit) ReserveReadObject(encoded, chunk uint64) error {
	if err := p.sessionValid(context.Background()); err != nil {
		return err
	}
	a := p.state.owner
	if chunk == 0 || encoded == 0 {
		return ErrAdmissionInvalid
	}
	if err := a.Check(AdmissionChunkBytes, chunk); err != nil {
		return err
	}
	if err := a.Check(AdmissionWholeEncodedBytes, encoded); err != nil {
		return err
	}
	frames := encoded / chunk
	if encoded%chunk != 0 {
		frames++
	}
	frames++ // start
	// encoded is already bounded; division checks precede multiplication.
	limit := a.limits.Bounds[AdmissionStreamBytes]
	if encoded > limit || frames > (limit-encoded)/16384 {
		return ErrAdmissionLimit
	}
	s := p.state
	a.mu.Lock()
	defer a.mu.Unlock()
	cost := AdmissionCost{AdmissionStreamBytes: encoded + frames*16384, AdmissionStreamFrames: frames, AdmissionWantedObjects: 1}
	if !s.readStarted {
		if cost[AdmissionStreamBytes] > limit || 2162688 > limit-cost[AdmissionStreamBytes] {
			return ErrAdmissionLimit
		}
		cost[AdmissionStreamBytes] += 2162688
		cost[AdmissionStreamFrames] += 129
	}
	if err := a.admissionReserve(s, cost); err != nil {
		return err
	}
	s.readStarted = true
	return nil
}
func (p *AdmissionPermit) ReserveRange(chunks, chunk uint64) error {
	if p == nil || p.state == nil {
		return ErrAdmissionReleased
	}
	a := p.state.owner
	if chunk == 0 {
		return ErrAdmissionInvalid
	}
	if err := a.Check(AdmissionRangeChunks, chunks); err != nil {
		return err
	}
	if err := a.Check(AdmissionChunkBytes, chunk); err != nil {
		return err
	}
	limit := a.limits.Bounds[AdmissionResponseBytes]
	if limit < 16384 || chunks > (limit-16384)/(chunk+65536+64) {
		return ErrAdmissionLimit
	}
	return p.Reserve(AdmissionCost{AdmissionResponseBytes: 16384 + chunks*(chunk+65536+64)})
}

// ReserveUploadChunk charges the retained session when attached, otherwise
// this request. Use RetainSession + session.Acquire for cross-call uploads;
// reserve session work/staging with RetainSession/ReserveSession. The frame
// binding and ingress/attempt costs survive retries and failed reservations.
func (p *AdmissionPermit) ReserveUploadChunk(frame, bytes uint64) error {
	if err := p.sessionValid(context.Background()); err != nil {
		return err
	}
	s := p.state
	a := s.owner
	if frame < 22 || frame > (1<<40)+22 {
		return ErrAdmissionLimit
	}
	if bytes == 0 {
		return ErrAdmissionInvalid
	}
	if err := a.Check(AdmissionChunkBytes, bytes); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.closed || (s.session != nil && s.session.ledger.closed) {
		return ErrAdmissionReleased
	}
	if s.session != nil {
		s = &s.session.ledger
	}
	if s.closed {
		return ErrAdmissionReleased
	}
	if s.uploadFrame != 0 && s.uploadFrame != frame {
		return ErrAdmissionInvalid
	}
	if s.used[AdmissionUploadIngressBytes] > 4*frame || bytes > 4*frame-s.used[AdmissionUploadIngressBytes] {
		return ErrAdmissionLimit
	}
	if err := a.admissionReserve(s, AdmissionCost{AdmissionUploadIngressBytes: bytes, AdmissionChunkAttempts: 1}); err != nil {
		return err
	}
	s.uploadFrame = frame
	return nil
}

type AdmissionCompression uint8

const (
	AdmissionRaw AdmissionCompression = iota
	AdmissionGZIP
)

type AdmissionObject struct {
	Kind                     model.ObjectKind
	PayloadBytes, InputBytes uint64
	Compression              AdmissionCompression
	Whole                    bool // false selects RAW upload, preserving the full 2^40 blob format
}

func (a *Admission) admissionObject(spec AdmissionObject) (uint64, error) {
	if err := model.ValidatePayloadLength(spec.Kind, spec.PayloadBytes); err != nil {
		return 0, ErrAdmissionLimit
	}
	frame := spec.PayloadBytes + 22 // format bound proved this addition safe
	if err := a.Check(AdmissionDecodedBytes, frame); err != nil {
		return 0, err
	}
	if err := a.Check(AdmissionInputBytes, spec.InputBytes); err != nil {
		return 0, err
	}
	if spec.Whole {
		if err := a.Check(AdmissionWholeFrameBytes, frame); err != nil {
			return 0, err
		}
		if err := a.Check(AdmissionWholeEncodedBytes, spec.InputBytes); err != nil {
			return 0, err
		}
	}
	switch spec.Compression {
	case AdmissionRaw:
		if frame != spec.InputBytes {
			return 0, ErrAdmissionInvalid
		}
	case AdmissionGZIP:
		ratio := a.limits.Bounds[AdmissionExpansionRatio]
		if !spec.Whole || ratio == 0 || a.limits.Bounds[AdmissionDecoderWindowBytes] < 32768 {
			return 0, ErrAdmissionInvalid
		}
		minimum := frame / ratio
		if frame%ratio != 0 {
			minimum++
		}
		if spec.InputBytes < minimum {
			return 0, ErrAdmissionLimit
		}
	default:
		return 0, ErrAdmissionInvalid
	}
	return frame, nil
}

// CopyObject copies exactly one declared canonical frame to UNVERIFIED staging;
// it does not parse/hash the frame or authorize delivery. It ends only the copy
// operation; the caller must Release the request after processing/cleanup on
// success AND error. RAW and single-member GZIP use fixed buffers.
// Cancellation is checked at each I/O boundary; caller-owned readers/writers
// must themselves support cancellation of blocking I/O. No escape goroutine is
// created. Staging must be discarded on error and verified before publication.
func (p *AdmissionPermit) CopyObject(ctx context.Context, dst io.Writer, src io.Reader, spec AdmissionObject) (written uint64, err error) {
	if err = p.admissionStart(false); err != nil {
		return 0, err
	}
	defer p.admissionFinish()
	a := p.state.owner
	if ctx == nil || dst == nil || src == nil {
		return 0, ErrAdmissionInvalid
	}
	if err = ctx.Err(); err != nil {
		return 0, err
	}
	if err = p.sessionValid(ctx); err != nil {
		return 0, err
	}
	frame, err := a.admissionObject(spec)
	if err != nil {
		return 0, err
	}
	if err = p.Reserve(AdmissionCost{AdmissionInputBytes: spec.InputBytes, AdmissionDecodedBytes: frame, AdmissionLogicalBytes: spec.PayloadBytes}); err != nil {
		return 0, err
	}
	if !spec.Whole {
		if err = p.admissionStaging(frame); err != nil {
			return 0, err
		}
	}
	in := &admissionInput{ctx: ctx, src: src, remaining: spec.InputBytes}
	defer func() {
		// A decoder may consume the bytes accompanying a source failure and
		// report cancellation or another error instead. Preserve both causes.
		if in.failure != nil && !errors.Is(err, in.failure) {
			err = errors.Join(err, in.failure)
		}
		if canceled := ctx.Err(); canceled != nil && !errors.Is(err, canceled) {
			err = errors.Join(err, canceled)
		}
	}()
	var decoded io.Reader = in
	if spec.Compression == AdmissionGZIP {
		g, e := gzip.NewReader(in)
		if e != nil {
			return 0, e
		}
		defer g.Close()
		g.Multistream(false)
		decoded = g
	}
	written, err = admissionCopy(ctx, dst, decoded, frame)
	if err != nil {
		return written, err
	}
	// ByteReader prevents gzip read-ahead from hiding trailing data/members.
	if in.remaining != 0 {
		return written, ErrAdmissionInvalid
	}
	var extra [1]byte
	if _, err = in.Read(extra[:]); err != io.EOF {
		if err == nil {
			err = ErrAdmissionInvalid
		}
		return written, err
	}
	return written, ctx.Err()
}

// Session staging is a retained reservation, not an ingress credit. A retry
// reuses the same reserved bytes; ingress/attempts must still be charged with
// ReserveUploadChunk per scheduled chunk. A standalone copy reserves per request.
func (p *AdmissionPermit) admissionStaging(frame uint64) error {
	s := p.state
	a := s.owner
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.closed || (s.session != nil && s.session.ledger.closed) {
		return ErrAdmissionReleased
	}
	if s.session == nil {
		return a.admissionReserve(s, AdmissionCost{AdmissionStagingBytes: frame})
	}
	ledger := &s.session.ledger
	if ledger.closed {
		return ErrAdmissionReleased
	}
	if ledger.uploadFrame != 0 && ledger.uploadFrame != frame {
		return ErrAdmissionInvalid
	}
	var additional uint64
	if ledger.used[AdmissionStagingBytes] < frame {
		additional = frame - ledger.used[AdmissionStagingBytes]
	}
	if err := a.admissionReserve(ledger, AdmissionCost{AdmissionStagingBytes: additional}); err != nil {
		return err
	}
	ledger.uploadFrame = frame
	return nil
}

// CopyRequest checks declared AND actual uncompressed message bytes before any
// decoder work. The request remains admitted for subsequent decoding/work;
// caller must Release it on every path. Only one message copy may be attempted
// per request; retries use a fresh admitted call and the same retained session.
// Depth/field checks on original wire remain the decoder's duty.
func (p *AdmissionPermit) CopyRequest(ctx context.Context, dst io.Writer, src io.Reader, kind AdmissionRequestKind, bytes, depth uint64, compressed bool) (uint64, error) {
	if err := p.admissionStart(true); err != nil {
		return 0, err
	}
	defer p.admissionFinish()
	if ctx == nil || dst == nil || src == nil {
		return 0, ErrAdmissionInvalid
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := p.sessionValid(ctx); err != nil {
		return 0, err
	}
	if err := p.state.owner.CheckRequest(kind, bytes, depth, compressed); err != nil {
		return 0, err
	}
	if err := p.Reserve(AdmissionCost{AdmissionInputBytes: bytes}); err != nil {
		return 0, err
	}
	return admissionCopy(ctx, dst, &admissionInput{ctx: ctx, src: src, remaining: bytes}, bytes)
}
func (p *AdmissionPermit) admissionStart(request bool) error {
	if p == nil || p.state == nil {
		return ErrAdmissionReleased
	}
	s := p.state
	a := s.owner
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.closed || (s.session != nil && s.session.ledger.closed) || s.running {
		return ErrAdmissionReleased
	}
	if request {
		if s.requestCopied {
			return ErrAdmissionInvalid
		}
		s.requestCopied = true
	}
	s.running = true
	return nil
}
func (p *AdmissionPermit) admissionFinish() {
	s := p.state
	a := s.owner
	a.mu.Lock()
	defer a.mu.Unlock()
	s.running = false
	if s.closed {
		a.admissionRelease(s)
	}
}
func admissionCopy(ctx context.Context, dst io.Writer, decoded io.Reader, frame uint64) (written uint64, err error) {
	var buffer [32768]byte
	var readFailure error
	defer func() {
		// Preserve a failed read even when its data cannot be forwarded due to
		// cancellation, or the subsequent write also fails.
		if readFailure != nil && !errors.Is(err, readFailure) {
			err = errors.Join(err, readFailure)
		}
		if canceled := ctx.Err(); canceled != nil && !errors.Is(err, canceled) {
			err = errors.Join(err, canceled)
		}
	}()
	for {
		if err = ctx.Err(); err != nil {
			return written, err
		}
		remaining := frame - written
		size := uint64(len(buffer))
		if remaining < size {
			size = remaining + 1
		}
		n, e := decoded.Read(buffer[:int(size)])
		if e != nil && e != io.EOF {
			readFailure = e
		}
		if n < 0 || n > int(size) {
			return written, ErrAdmissionInvalid
		}
		if uint64(n) > remaining {
			return written, ErrAdmissionLimit
		}
		if n > 0 {
			if err = ctx.Err(); err != nil {
				return written, err
			}
			m, we := dst.Write(buffer[:n])
			if m < 0 || m > n {
				return written, ErrAdmissionInvalid
			}
			written += uint64(m)
			if we != nil {
				return written, we
			}
			if m != n {
				return written, io.ErrShortWrite
			}
		}
		if e != nil {
			if e != io.EOF {
				return written, e
			}
		}
		// A successful final read/write may itself cancel the context. Do not
		// turn that cancellation into success merely because it also ends input.
		if err = ctx.Err(); err != nil {
			return written, err
		}
		if e == io.EOF {
			break
		}
		if n == 0 {
			return written, io.ErrNoProgress
		}
	}
	if written != frame {
		return written, io.ErrUnexpectedEOF
	}
	return written, nil
}

type admissionInput struct {
	ctx       context.Context
	src       io.Reader
	remaining uint64
	failure   error // sticky non-EOF source error, even if a decoder consumes its bytes
}

func (r *admissionInput) Read(b []byte) (int, error) {
	if r.failure != nil {
		return 0, r.failure
	}
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if len(b) == 0 {
		return 0, nil
	}
	if r.remaining == 0 {
		var extra [1]byte
		n, err := r.src.Read(extra[:])
		if err != nil && err != io.EOF {
			r.failure = err
		}
		if n != 0 {
			// Preserve both the limit violation and any original probe error.
			// Make rejection sticky so retries cannot read another sentinel.
			r.failure = errors.Join(ErrAdmissionLimit, r.failure)
			return 0, r.failure
		}
		if err == nil {
			return 0, io.ErrNoProgress
		}
		return 0, err
	}
	if uint64(len(b)) > r.remaining {
		b = b[:int(r.remaining)]
	}
	n, err := r.src.Read(b)
	if n < 0 || n > len(b) {
		return 0, ErrAdmissionInvalid
	}
	r.remaining -= uint64(n)
	// io.ReadFull may discard an error when these bytes complete its buffer.
	// Retain non-EOF failures so no decoder or final input probe can hide them.
	if err != nil && err != io.EOF {
		r.failure = err
	}
	if n == 0 && err == nil {
		return 0, io.ErrNoProgress
	}
	return n, err
}
func (r *admissionInput) ReadByte() (byte, error) {
	var b [1]byte
	n, err := r.Read(b[:])
	if err != nil && err != io.EOF {
		return 0, err
	}
	if n == 1 {
		return b[0], nil
	}
	return 0, err
}
