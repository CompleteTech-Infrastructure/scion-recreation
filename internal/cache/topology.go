//go:build darwin || linux

package cache

import (
	"context"
	"errors"
	"io"
	"reflect"
	"sync"
	"time"

	objectsv1 "canopy.local/canopy/api/gen/objects/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/objectrpc"
)

const (
	// MaxTopologyEndpoints caps configured upstream endpoints per router.
	MaxTopologyEndpoints = 64
	// MaxTopologyInFlight caps router-wide concurrent upstream streams.
	MaxTopologyInFlight = 4096
	// MaxEndpointInFlight caps per-endpoint concurrent upstream streams.
	MaxEndpointInFlight = 1024
	// MaxEndpointIDBytes caps opaque endpoint identifier strings.
	MaxEndpointIDBytes = 256
	// MaxShedCooldown caps how long an endpoint shed gate stays open.
	MaxShedCooldown = 60 * time.Second
)

var (
	// ErrTopologyDenied indicates a disallowed cache-tier upstream edge
	// (for example, a node miss attempting to reach authority directly).
	ErrTopologyDenied = errors.New("cache tier upstream not allowed")
	// ErrShed indicates the request was shed by bulkhead or circuit controls.
	ErrShed = errors.New("cache upstream shed")
)

// UpstreamEndpoint configures one static upstream tier endpoint behind a bulkhead.
type UpstreamEndpoint struct {
	ID          string
	Tier        objectrpc.Tier
	Store       objectrpc.ObjectStore
	MaxInFlight int
}

// TopologyConfig configures strict tier enforcement, bounded deadlines,
// bounded retries, bulkheads, and consecutive-failure load shedding.
type TopologyConfig struct {
	LocalTier             objectrpc.Tier
	Upstreams             []UpstreamEndpoint
	MaxConcurrentRequests int
	TotalDeadline         time.Duration
	AttemptDeadline       time.Duration
	MaxRetries            int
	RetryBackoff          time.Duration
	FailureThreshold      int
	ShedCooldown          time.Duration
	Clock                 func() time.Time
}

// TopologyStats summarizes routing, tier denials, retries, and shedding counts.
type TopologyStats struct {
	AllowedAttempts       uint64
	Successes             uint64
	TopologyDenials       uint64
	BulkheadRejections    uint64
	CircuitShedRejections uint64
	Retries               uint64
	UpstreamFailures      uint64
	Timeouts              uint64
	ActiveStreams         int
}

type endpointState struct {
	cfg            UpstreamEndpoint
	inFlight       int
	failures       int
	openUntil      time.Time
	halfOpenActive bool
}

// TopologyRouter enforces strict cache tiering (node -> regional -> authority)
// with per-request deadlines, bounded retries, router/endpoint bulkheads, and
// failure shedding. Regional failure never redirects node misses to authority.
type TopologyRouter struct {
	cfg       TopologyConfig
	endpoints []*endpointState
	maxRetry  int
	maxDead   time.Duration

	mu        sync.Mutex
	closed    bool
	closing   bool
	active    int
	nextStart int
	stats     TopologyStats
}

func nilObjectStore(s objectrpc.ObjectStore) bool {
	if s == nil {
		return true
	}
	v := reflect.ValueOf(s)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

// TierAllowedUpstream reports whether localTier is permitted to issue misses
// directly to upstreamTier under Canopy's strict cache-tier hierarchy.
func TierAllowedUpstream(localTier, upstreamTier objectrpc.Tier) bool {
	switch localTier {
	case objectrpc.TierNode:
		return upstreamTier == objectrpc.TierRegional
	case objectrpc.TierRegional:
		return upstreamTier == objectrpc.TierAuthority
	default:
		return false
	}
}

func validTierName(t objectrpc.Tier) bool {
	switch t {
	case objectrpc.TierNode, objectrpc.TierRegional, objectrpc.TierAuthority:
		return true
	default:
		return false
	}
}

// NewTopologyRouter constructs a fail-closed tier-enforcing object router.
func NewTopologyRouter(cfg TopologyConfig) (*TopologyRouter, error) {
	admLimits := authz.DefaultAdmissionLimits()
	maxRetry := int(admLimits.Bounds[authz.AdmissionRetries])
	maxDeadline := time.Duration(admLimits.Bounds[authz.AdmissionDeadlineMillis]) * time.Millisecond

	if !validTierName(cfg.LocalTier) {
		return nil, errors.Join(ErrTopologyDenied, ErrInvalidArgument)
	}
	if len(cfg.Upstreams) == 0 || len(cfg.Upstreams) > MaxTopologyEndpoints {
		return nil, ErrInvalidArgument
	}
	if cfg.MaxConcurrentRequests < 1 || cfg.MaxConcurrentRequests > MaxTopologyInFlight {
		return nil, ErrInvalidArgument
	}
	if cfg.TotalDeadline <= 0 || cfg.TotalDeadline > maxDeadline {
		return nil, ErrInvalidArgument
	}
	if cfg.AttemptDeadline <= 0 || cfg.AttemptDeadline > cfg.TotalDeadline {
		return nil, ErrInvalidArgument
	}
	if cfg.MaxRetries < 0 || cfg.MaxRetries > maxRetry {
		return nil, ErrInvalidArgument
	}
	if cfg.RetryBackoff < 0 || cfg.RetryBackoff > cfg.AttemptDeadline {
		return nil, ErrInvalidArgument
	}
	if cfg.FailureThreshold < 0 || cfg.ShedCooldown < 0 || cfg.ShedCooldown > MaxShedCooldown {
		return nil, ErrInvalidArgument
	}
	if cfg.FailureThreshold > 0 && cfg.ShedCooldown <= 0 {
		return nil, ErrInvalidArgument
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}

	seenIDs := make(map[string]bool, len(cfg.Upstreams))
	endpoints := make([]*endpointState, 0, len(cfg.Upstreams))
	for _, ep := range cfg.Upstreams {
		if len(ep.ID) == 0 || len(ep.ID) > MaxEndpointIDBytes || seenIDs[ep.ID] {
			return nil, ErrInvalidArgument
		}
		if !validTierName(ep.Tier) {
			return nil, errors.Join(ErrTopologyDenied, ErrInvalidArgument)
		}
		if !TierAllowedUpstream(cfg.LocalTier, ep.Tier) {
			return nil, errors.Join(ErrTopologyDenied, ErrInvalidArgument)
		}
		if nilObjectStore(ep.Store) || ep.MaxInFlight < 1 || ep.MaxInFlight > MaxEndpointInFlight {
			return nil, ErrInvalidArgument
		}
		seenIDs[ep.ID] = true
		endpoints = append(endpoints, &endpointState{cfg: ep})
	}

	copied := cfg
	copied.Upstreams = append([]UpstreamEndpoint(nil), cfg.Upstreams...)

	return &TopologyRouter{
		cfg:       copied,
		endpoints: endpoints,
		maxRetry:  maxRetry,
		maxDead:   maxDeadline,
	}, nil
}

// Close transitions the router to closed once active upstream streams drain.
func (t *TopologyRouter) Close() error {
	if t == nil {
		return ErrInvalidArgument
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closing = true
	if t.active != 0 {
		return ErrBusy
	}
	t.closed = true
	return nil
}

// Stats returns a point-in-time snapshot of topology and shedding metrics.
func (t *TopologyRouter) Stats() TopologyStats {
	if t == nil {
		return TopologyStats{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.stats
	s.ActiveStreams = t.active
	return s
}

// OpenObject routes an upstream miss strictly to configured allowed-tier
// endpoints under deadline, retry, bulkhead, and load-shedding controls.
func (t *TopologyRouter) OpenObject(ctx context.Context, kind objectsv1.ObjectKind, id model.TypedID, preferred []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
	if t == nil {
		return objectrpc.StoredObject{}, ErrInvalidArgument
	}
	var allowedTier objectrpc.Tier
	switch t.cfg.LocalTier {
	case objectrpc.TierNode:
		allowedTier = objectrpc.TierRegional
	case objectrpc.TierRegional:
		allowedTier = objectrpc.TierAuthority
	default:
		t.recordTopologyDenial()
		return objectrpc.StoredObject{}, ErrTopologyDenied
	}
	return t.OpenObjectFromTier(ctx, allowedTier, kind, id, preferred)
}

// OpenObjectFromTier enforces that targetTier is explicitly permitted for
// LocalTier before any upstream miss is attempted. Disallowed tiers (such as
// TierAuthority from TierNode) always fail closed even under regional failure.
func (t *TopologyRouter) OpenObjectFromTier(ctx context.Context, targetTier objectrpc.Tier, kind objectsv1.ObjectKind, id model.TypedID, preferred []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
	if t == nil || ctx == nil {
		return objectrpc.StoredObject{}, ErrInvalidArgument
	}
	if !TierAllowedUpstream(t.cfg.LocalTier, targetTier) {
		t.recordTopologyDenial()
		return objectrpc.StoredObject{}, ErrTopologyDenied
	}
	if err := validateRegionalRequest(kind, id); err != nil {
		return objectrpc.StoredObject{}, err
	}
	codecs := normalizePreferredCodecs(preferred)
	if len(codecs) == 0 {
		return objectrpc.StoredObject{}, ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return objectrpc.StoredObject{}, err
	}

	opCtx, opCancel := context.WithTimeout(ctx, t.cfg.TotalDeadline)
	defer func() {
		if opCancel != nil {
			opCancel()
		}
	}()

	if err := t.enterRouter(); err != nil {
		return objectrpc.StoredObject{}, err
	}

	var lastErr error
	maxAttempts := 1 + t.cfg.MaxRetries
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := opCtx.Err(); err != nil {
			t.leaveRouter()
			if errors.Is(err, context.DeadlineExceeded) {
				t.recordTimeout()
			}
			return objectrpc.StoredObject{}, err
		}
		if attempt > 0 {
			t.mu.Lock()
			t.stats.Retries++
			t.mu.Unlock()
			if t.cfg.RetryBackoff > 0 {
				timer := time.NewTimer(t.cfg.RetryBackoff)
				select {
				case <-timer.C:
				case <-opCtx.Done():
					timer.Stop()
					t.leaveRouter()
					if errors.Is(opCtx.Err(), context.DeadlineExceeded) {
						t.recordTimeout()
					}
					return objectrpc.StoredObject{}, opCtx.Err()
				}
				timer.Stop()
			}
		}

		ep, epErr := t.acquireEndpoint(targetTier)
		if epErr != nil {
			lastErr = epErr
			// Shedding/bulkhead saturation must fail fast without amplifying upstream load.
			break
		}

		t.mu.Lock()
		t.stats.AllowedAttempts++
		t.mu.Unlock()

		attemptCtx, attemptCancel := context.WithTimeout(opCtx, t.cfg.AttemptDeadline)
		stored, err := ep.cfg.Store.OpenObject(attemptCtx, kind, id, codecs)

		if err == nil {
			if stored.Envelope == nil || stored.Reader == nil {
				if stored.Reader != nil {
					_ = stored.Reader.Close()
				}
				attemptCancel()
				t.releaseEndpointFailure(ep, false)
				t.leaveRouter()
				return objectrpc.StoredObject{}, errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
			}
			if opCtx.Err() != nil {
				_ = stored.Reader.Close()
				attemptCancel()
				t.releaseEndpointFailure(ep, ctx.Err() == nil && errors.Is(opCtx.Err(), context.DeadlineExceeded))
				t.leaveRouter()
				if errors.Is(opCtx.Err(), context.DeadlineExceeded) {
					t.recordTimeout()
				}
				return objectrpc.StoredObject{}, opCtx.Err()
			}
			t.recordEndpointSuccess(ep, false)
			// Transfer cancel ownership so context-bound stream readers stay alive until Close().
			streamOpCancel := opCancel
			opCancel = nil
			return objectrpc.StoredObject{
				Envelope: stored.Envelope,
				Reader: &topologyStreamReader{
					rc:            stored.Reader,
					router:        t,
					ep:            ep,
					cancelAttempt: attemptCancel,
					cancelOp:      streamOpCancel,
				},
			}, nil
		}
		attemptCancel()

		if opCtx.Err() != nil {
			t.releaseEndpointFailure(ep, shouldCountTowardShed(ctx, opCtx, err))
			t.leaveRouter()
			if errors.Is(opCtx.Err(), context.DeadlineExceeded) {
				t.recordTimeout()
			}
			return objectrpc.StoredObject{}, opCtx.Err()
		}

		if isNonRetryableUpstreamError(err) || !isRetryableUpstreamError(opCtx, err) {
			// Authoritative NotFound proves endpoint liveness; denials/corruptions fail fast without retry.
			if errors.Is(err, ErrNotFound) || errors.Is(err, objectrpc.ErrObjectNotFound) {
				t.recordEndpointSuccess(ep, true)
			} else {
				t.releaseEndpointFailure(ep, false)
			}
			t.leaveRouter()
			return objectrpc.StoredObject{}, err
		}

		if errors.Is(err, context.DeadlineExceeded) {
			t.recordTimeout()
		}
		t.releaseEndpointFailure(ep, true)
		lastErr = err
	}

	t.leaveRouter()
	if lastErr == nil {
		lastErr = ErrUnavailable
	}
	return objectrpc.StoredObject{}, lastErr
}

func (t *TopologyRouter) recordTopologyDenial() {
	t.mu.Lock()
	t.stats.TopologyDenials++
	t.mu.Unlock()
}

func (t *TopologyRouter) recordTimeout() {
	t.mu.Lock()
	t.stats.Timeouts++
	t.mu.Unlock()
}

func (t *TopologyRouter) enterRouter() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.closing {
		return ErrClosed
	}
	if t.active >= t.cfg.MaxConcurrentRequests {
		t.stats.BulkheadRejections++
		return errors.Join(ErrShed, ErrResourceExhausted)
	}
	t.active++
	return nil
}

func (t *TopologyRouter) leaveRouter() {
	t.mu.Lock()
	t.active--
	if t.closing && t.active == 0 {
		t.closed = true
	}
	t.mu.Unlock()
}

func (t *TopologyRouter) acquireEndpoint(targetTier objectrpc.Tier) (*endpointState, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.closing {
		return nil, ErrClosed
	}
	now := t.cfg.Clock()
	n := len(t.endpoints)
	sawCircuitShed := false
	sawBulkheadShed := false

	for offset := 0; offset < n; offset++ {
		idx := (t.nextStart + offset) % n
		ep := t.endpoints[idx]
		if ep.cfg.Tier != targetTier {
			continue
		}
		if !ep.openUntil.IsZero() && now.Before(ep.openUntil) {
			sawCircuitShed = true
			continue
		}
		if !ep.openUntil.IsZero() && !now.Before(ep.openUntil) && ep.halfOpenActive {
			sawCircuitShed = true
			continue
		}
		if ep.inFlight >= ep.cfg.MaxInFlight {
			sawBulkheadShed = true
			continue
		}
		ep.inFlight++
		if !ep.openUntil.IsZero() {
			ep.halfOpenActive = true
		}
		t.nextStart = (idx + 1) % n
		return ep, nil
	}

	if sawCircuitShed {
		t.stats.CircuitShedRejections++
		return nil, errors.Join(ErrShed, ErrResourceExhausted)
	}
	if sawBulkheadShed {
		t.stats.BulkheadRejections++
		return nil, errors.Join(ErrShed, ErrResourceExhausted)
	}
	t.stats.TopologyDenials++
	return nil, ErrTopologyDenied
}

func (t *TopologyRouter) recordEndpointSuccess(ep *endpointState, releaseSlot bool) {
	t.mu.Lock()
	if releaseSlot {
		ep.inFlight--
	}
	ep.failures = 0
	ep.openUntil = time.Time{}
	ep.halfOpenActive = false
	t.stats.Successes++
	t.mu.Unlock()
}

func (t *TopologyRouter) releaseEndpointSlot(ep *endpointState) {
	t.mu.Lock()
	ep.inFlight--
	t.mu.Unlock()
}

func (t *TopologyRouter) releaseEndpointFailure(ep *endpointState, countsTowardShed bool) {
	t.mu.Lock()
	ep.inFlight--
	wasHalfOpen := ep.halfOpenActive
	ep.halfOpenActive = false
	t.stats.UpstreamFailures++
	if countsTowardShed && t.cfg.FailureThreshold > 0 {
		ep.failures++
		if wasHalfOpen || ep.failures >= t.cfg.FailureThreshold {
			ep.openUntil = t.cfg.Clock().Add(t.cfg.ShedCooldown)
			ep.failures = 0
		}
	}
	t.mu.Unlock()
}

func shouldCountTowardShed(callerCtx, opCtx context.Context, err error) bool {
	if callerCtx.Err() == nil && errors.Is(opCtx.Err(), context.DeadlineExceeded) {
		return true
	}
	return isRetryableUpstreamError(opCtx, err)
}

func isRetryableUpstreamError(opCtx context.Context, err error) bool {
	if errors.Is(err, ErrUnavailable) || errors.Is(err, ErrClosed) {
		return true
	}
	if opCtx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var authErr objectrpc.AuthorityError
	if errors.As(err, &authErr) && authErr.Code == objectrpc.AuthorityUnavailable {
		return true
	}
	return false
}

func isNonRetryableUpstreamError(err error) bool {
	if errors.Is(err, ErrNotFound) || errors.Is(err, objectrpc.ErrObjectNotFound) ||
		errors.Is(err, ErrCorruptData) || errors.Is(err, objectrpc.ErrCorruptObject) ||
		errors.Is(err, ErrInvalidArgument) || errors.Is(err, ErrTopologyDenied) ||
		errors.Is(err, ErrShed) || errors.Is(err, ErrResourceExhausted) {
		return true
	}
	return false
}

type topologyStreamReader struct {
	rc            io.ReadCloser
	router        *TopologyRouter
	ep            *endpointState
	cancelAttempt context.CancelFunc
	cancelOp      context.CancelFunc
	once          sync.Once
}

func (r *topologyStreamReader) Read(p []byte) (int, error) {
	return r.rc.Read(p)
}

func (r *topologyStreamReader) Close() error {
	var err error
	r.once.Do(func() {
		err = r.rc.Close()
		if r.cancelAttempt != nil {
			r.cancelAttempt()
		}
		if r.cancelOp != nil {
			r.cancelOp()
		}
		r.router.releaseEndpointSlot(r.ep)
		r.router.leaveRouter()
	})
	return err
}
