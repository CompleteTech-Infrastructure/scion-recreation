// Package observability provides bounded, in-process telemetry for later component
// adoption. It installs no exporters, endpoints, alerts or remediation actions.
package observability

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

// Dimensions are closed vocabularies, not service wire APIs. Casts from arbitrary
// strings are rejected before recording; identifiers and attributes are not labels.
type Component string
type Operation string
type Outcome string

const (
	Authority     Component = "authority"
	Derived       Component = "derived"
	RegionalCache Component = "regional_cache"
	NodeCache     Component = "node_cache"
	Review        Component = "review"
	Search        Component = "search"
	CI            Component = "ci"
	Migration     Component = "migration"

	Read     Operation = "read"
	Write    Operation = "write"
	Query    Operation = "query"
	Cache    Operation = "cache"
	Rebuild  Operation = "rebuild"
	Validate Operation = "validate"
	Migrate  Operation = "migrate"

	Success            Outcome = "success"
	Unauthenticated    Outcome = "unauthenticated"
	PermissionDenied   Outcome = "permission_denied"
	NotFound           Outcome = "not_found"
	InvalidArgument    Outcome = "invalid_argument"
	Conflict           Outcome = "conflict"
	FailedPrecondition Outcome = "failed_precondition"
	ResourceExhausted  Outcome = "resource_exhausted"
	Unavailable        Outcome = "unavailable"
	DeadlineExceeded   Outcome = "deadline_exceeded"
	CorruptData        Outcome = "corrupt_data"
	Internal           Outcome = "internal"
)

var components = [...]Component{Authority, Derived, RegionalCache, NodeCache, Review, Search, CI, Migration}
var operations = [...]Operation{Read, Write, Query, Cache, Rebuild, Validate, Migrate}
var outcomes = [...]Outcome{Success, Unauthenticated, PermissionDenied, NotFound, InvalidArgument, Conflict, FailedPrecondition, ResourceExhausted, Unavailable, DeadlineExceeded, CorruptData, Internal}

const (
	ComponentCount     = 8
	OperationCount     = 7
	OutcomeCount       = 12
	MetricDimensions   = ComponentCount * OperationCount * OutcomeCount // 672 tuples
	LatencyBucketCount = 6                                              // five finite upper bounds plus an overflow bucket
	MaxTraceCapacity   = 1024
	// Count, sum and six cumulative buckets per tuple; one health gauge per
	// component; three unlabeled diagnostic counters. No other series exist.
	MaxMetricSeries = MetricDimensions*(LatencyBucketCount+2) + ComponentCount + 3 // 5387
)

// LatencyBounds returns a copy. The final bucket has no finite upper bound.
func LatencyBounds() [LatencyBucketCount - 1]time.Duration {
	return [...]time.Duration{time.Millisecond, 10 * time.Millisecond, 100 * time.Millisecond, time.Second, 10 * time.Second}
}

type Health uint8

const (
	Unknown Health = iota
	Healthy
	Degraded
	Down
)

var (
	ErrInvalidDimension = errors.New("telemetry: invalid dimension")
	ErrInvalidCapacity  = errors.New("telemetry: invalid trace capacity")
	ErrUninitialized    = errors.New("telemetry: recorder requires NewRecorder")
)

// Metric contains only three finite labels. Buckets are cumulative inclusive
// counts in LatencyBounds order, followed by the all-observations bucket.
type Metric struct {
	Component          Component                  `json:"component"`
	Operation          Operation                  `json:"operation"`
	Outcome            Outcome                    `json:"outcome"`
	Count              uint64                     `json:"count"`
	LatencyNanoseconds uint64                     `json:"latency_nanoseconds"`
	Buckets            [LatencyBucketCount]uint64 `json:"buckets"`
}

// Trace is an allowlisted completion event, never a serialized request. Correlation
// is a recorder-local keyed digest of exactly 16 request-ID bytes, not a raw ID or
// metric label. Share a recorder across components to correlate their events.
type Trace struct {
	Component           Component `json:"component"`
	Operation           Operation `json:"operation"`
	Outcome             Outcome   `json:"outcome"`
	Correlation         string    `json:"correlation,omitempty"`
	LatencyNanoseconds  uint64    `json:"latency_nanoseconds"`
	CompletedAtUnixNano int64     `json:"completed_at_unix_nano"`
}

type ComponentHealth struct {
	Component Component `json:"component"`
	State     Health    `json:"state"`
}

type Snapshot struct {
	Metrics           []Metric                        `json:"metrics"`
	Health            [ComponentCount]ComponentHealth `json:"health"`
	Traces            []Trace                         `json:"traces"`
	DroppedTraces     uint64                          `json:"dropped_traces"`
	InvalidEvents     uint64                          `json:"invalid_events"`
	InvalidRequestIDs uint64                          `json:"invalid_request_ids"`
}

// Recorder is safe for concurrent use and must not be copied. Storage is fixed
// at construction: 672 metric tuples, eight health values and <=1024 traces.
// Record does bounded work (including <=16 input bytes), performs no I/O, and
// starts no goroutines. A short mutex protects only this recorder, not repository
// operations. Snapshots copy bounded state; consumers control their own retention.
type Recorder struct {
	mu                           sync.Mutex
	ready                        bool
	key                          [32]byte
	metrics                      [MetricDimensions]Metric
	health                       [ComponentCount]Health
	traces                       []Trace
	next, size                   int
	dropped, invalid, invalidIDs uint64
}

// NewRecorder rejects out-of-range capacities without allocating. Zero disables
// trace retention while keeping metrics; each unretained event counts as dropped.
// A full ring overwrites the oldest trace. Counters and latency sums saturate at
// uint64's maximum instead of wrapping. Negative durations are clamped to zero.
func NewRecorder(traceCapacity int) (*Recorder, error) {
	if traceCapacity < 0 || traceCapacity > MaxTraceCapacity {
		return nil, ErrInvalidCapacity
	}
	r := &Recorder{traces: make([]Trace, traceCapacity)}
	if _, err := rand.Read(r.key[:]); err != nil {
		return nil, errors.New("telemetry: correlation key unavailable")
	}
	r.ready = true
	return r, nil
}

func index[T ~string](value T, domain []T) int {
	// Check length before comparisons, bounding work even for huge hostile input.
	if len(value) > 24 {
		return -1
	}
	for i, allowed := range domain {
		if value == allowed {
			return i
		}
	}
	return -1
}

func add(a, b uint64) uint64 {
	if ^uint64(0)-a < b {
		return ^uint64(0)
	}
	return a + b
}

// Record records one completed operation. Request IDs are optional correlation
// input only: nil/empty means absent, nonempty lengths other than 16 are omitted
// and counted. Raw bytes are never retained, logged or returned, even on error.
// Callers must not attach paths, users, authorization or error text: the API has
// no such fields. Unknown dimensions fail with a constant error and no trace.
func (r *Recorder) Record(component Component, operation Operation, outcome Outcome, latency time.Duration, requestID []byte) error {
	if r == nil {
		return ErrUninitialized
	}
	return r.recordWithIDStatus(component, operation, outcome, latency, requestID, false)
}

func (r *Recorder) recordWithIDStatus(component Component, operation Operation, outcome Outcome, latency time.Duration, requestID []byte, forceInvalidID bool) error {
	c, o, s := index(component, components[:]), index(operation, operations[:]), index(outcome, outcomes[:])
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.ready {
		return ErrUninitialized
	}
	if c < 0 || o < 0 || s < 0 {
		r.invalid = add(r.invalid, 1)
		return ErrInvalidDimension
	}
	if latency < 0 {
		latency = 0
	}
	correlation := ""
	if forceInvalidID {
		r.invalidIDs = add(r.invalidIDs, 1)
	} else if len(requestID) == 16 {
		h := hmac.New(sha256.New, r.key[:])
		h.Write(requestID)
		correlation = hex.EncodeToString(h.Sum(nil)[:16])
	} else if len(requestID) != 0 {
		r.invalidIDs = add(r.invalidIDs, 1)
	}
	m := &r.metrics[(c*OperationCount+o)*OutcomeCount+s]
	m.Component, m.Operation, m.Outcome = components[c], operations[o], outcomes[s]
	m.Count = add(m.Count, 1)
	m.LatencyNanoseconds = add(m.LatencyNanoseconds, uint64(latency))
	for i, bound := range LatencyBounds() {
		if latency <= bound {
			m.Buckets[i] = add(m.Buckets[i], 1)
		}
	}
	m.Buckets[LatencyBucketCount-1] = add(m.Buckets[LatencyBucketCount-1], 1)
	if r.size == len(r.traces) {
		r.dropped = add(r.dropped, 1)
	}
	if len(r.traces) > 0 {
		r.traces[r.next] = Trace{components[c], operations[o], outcomes[s], correlation, uint64(latency), time.Now().UnixNano()}
		r.next = (r.next + 1) % len(r.traces)
		if r.size < len(r.traces) {
			r.size++
		}
	}
	return nil
}

// SetHealth records a caller-observed signal, not an autonomous diagnosis. It
// authorizes no remediation. Unknown is the initial state; invalid input fails.
func (r *Recorder) SetHealth(component Component, state Health) error {
	if r == nil {
		return ErrUninitialized
	}
	c := index(component, components[:])
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.ready {
		return ErrUninitialized
	}
	if c < 0 || state > Down {
		r.invalid = add(r.invalid, 1)
		return ErrInvalidDimension
	}
	r.health[c] = state
	return nil
}

// Snapshot returns an independent, read-only-by-convention copy, with metrics in
// fixed domain order and retained traces oldest first. It exposes no key/raw IDs.
func (r *Recorder) Snapshot() Snapshot {
	var s Snapshot
	for i, c := range components {
		s.Health[i] = ComponentHealth{Component: c, State: Unknown}
	}
	if r == nil {
		return s
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s.Metrics = make([]Metric, 0, MetricDimensions)
	s.Traces = make([]Trace, r.size)
	s.DroppedTraces = r.dropped
	s.InvalidEvents = r.invalid
	s.InvalidRequestIDs = r.invalidIDs
	for _, m := range r.metrics {
		if m.Count != 0 {
			s.Metrics = append(s.Metrics, m)
		}
	}
	for i := range components {
		s.Health[i].State = r.health[i]
	}
	if r.size != 0 {
		for i := range s.Traces {
			s.Traces[i] = r.traces[(r.next-r.size+len(r.traces)+i)%len(r.traces)]
		}
	}
	return s
}

// ExportJSON emits only the sanitized snapshot schema. Access control and secure
// transport/storage for telemetry readers belong to the eventual adopting service.
func (r *Recorder) ExportJSON() ([]byte, error) {
	if r == nil {
		return nil, ErrUninitialized
	}
	return json.Marshal(r.Snapshot())
}

type requestIDKey struct{}

type contextCorrelation struct {
	valid   bool
	invalid bool
	id      [16]byte
}

// WithRequestID attaches an optional 16-byte correlation selector to ctx.
// Non-16-byte inputs are flagged as invalid without copying or retaining any
// caller bytes in the context.
func WithRequestID(ctx context.Context, requestID []byte) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	var c contextCorrelation
	if len(requestID) == 16 {
		c.valid = true
		copy(c.id[:], requestID)
	} else if len(requestID) != 0 {
		c.invalid = true
	}
	return context.WithValue(ctx, requestIDKey{}, c)
}

func correlationFromContext(ctx context.Context) contextCorrelation {
	if ctx == nil {
		return contextCorrelation{}
	}
	c, _ := ctx.Value(requestIDKey{}).(contextCorrelation)
	return c
}

// OutcomeFromError maps a Go error to the closed Outcome vocabulary without
// retaining or inspecting error strings.
func OutcomeFromError(err error) Outcome {
	if err == nil {
		return Success
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return DeadlineExceeded
	}
	if errors.Is(err, context.Canceled) {
		return Unavailable
	}
	return Internal
}

// Span tracks one live in-process operation for bounded latency and trace
// recording. Calling Finish more than once is idempotent.
type Span struct {
	mu          sync.Mutex
	recorder    *Recorder
	component   Component
	operation   Operation
	started     time.Time
	correlation contextCorrelation
	done        bool
	err         error
}

// Start begins a live trace span using optional correlation attached via
// WithRequestID. Finish or FinishErr must be called when the operation completes.
func (r *Recorder) Start(ctx context.Context, component Component, operation Operation) *Span {
	return &Span{
		recorder:    r,
		component:   component,
		operation:   operation,
		started:     time.Now(),
		correlation: correlationFromContext(ctx),
	}
}

// Finish completes the span with an explicit allowlisted Outcome.
func (s *Span) Finish(outcome Outcome) error {
	if s == nil {
		return ErrUninitialized
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return s.err
	}
	s.done = true
	if s.recorder == nil {
		s.err = ErrUninitialized
		return s.err
	}
	var id []byte
	if s.correlation.valid {
		id = s.correlation.id[:]
	}
	s.err = s.recorder.recordWithIDStatus(s.component, s.operation, outcome, time.Since(s.started), id, s.correlation.invalid)
	return s.err
}

// FinishErr completes the span by classifying err into the closed Outcome
// vocabulary via OutcomeFromError without retaining err text.
func (s *Span) FinishErr(err error) error {
	return s.Finish(OutcomeFromError(err))
}

// ComponentMonitor binds one validated Component to a Recorder for live
// health reporting and operation tracing.
type ComponentMonitor struct {
	recorder  *Recorder
	component Component
}

// Instrument returns a monitor bound to one allowlisted Component.
func (r *Recorder) Instrument(component Component) (*ComponentMonitor, error) {
	if r == nil {
		return nil, ErrUninitialized
	}
	c := index(component, components[:])
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.ready {
		return nil, ErrUninitialized
	}
	if c < 0 {
		r.invalid = add(r.invalid, 1)
		return nil, ErrInvalidDimension
	}
	return &ComponentMonitor{recorder: r, component: components[c]}, nil
}

// SetHealth records a validated health state for this monitor's component.
func (m *ComponentMonitor) SetHealth(state Health) error {
	if m == nil || m.recorder == nil {
		return ErrUninitialized
	}
	return m.recorder.SetHealth(m.component, state)
}

// ProbeHealth evaluates a bounded read-only health check and updates this
// component's health gauge without emitting error text or unbounded labels.
func (m *ComponentMonitor) ProbeHealth(ctx context.Context, check func(context.Context) (Health, error)) (Health, error) {
	if m == nil || m.recorder == nil {
		return Unknown, ErrUninitialized
	}
	if check == nil {
		return Unknown, ErrInvalidDimension
	}
	if ctx == nil {
		if err := m.SetHealth(Degraded); err != nil {
			return Unknown, err
		}
		return Degraded, ErrInvalidDimension
	}
	if err := ctx.Err(); err != nil {
		if setErr := m.SetHealth(Degraded); setErr != nil {
			return Unknown, setErr
		}
		return Degraded, err
	}
	state, err := check(ctx)
	if err != nil {
		if state != Down {
			state = Degraded
		}
		if setErr := m.SetHealth(state); setErr != nil {
			return Unknown, setErr
		}
		return state, err
	}
	if setErr := m.SetHealth(state); setErr != nil {
		return Unknown, setErr
	}
	return state, nil
}

// Record records one completed operation for this monitor's component.
func (m *ComponentMonitor) Record(operation Operation, outcome Outcome, latency time.Duration, requestID []byte) error {
	if m == nil || m.recorder == nil {
		return ErrUninitialized
	}
	return m.recorder.Record(m.component, operation, outcome, latency, requestID)
}

// Start begins a live span bound to this monitor's component.
func (m *ComponentMonitor) Start(ctx context.Context, operation Operation) *Span {
	if m == nil || m.recorder == nil {
		return &Span{operation: operation, started: time.Now(), correlation: correlationFromContext(ctx)}
	}
	return m.recorder.Start(ctx, m.component, operation)
}

// Observe executes fn within a live span, recording its latency and classified
// outcome while never retaining raw error messages or payloads.
func (m *ComponentMonitor) Observe(ctx context.Context, operation Operation, fn func(context.Context) error) error {
	if m == nil || m.recorder == nil {
		return ErrUninitialized
	}
	if fn == nil {
		_ = m.recorder.Record(m.component, operation, InvalidArgument, 0, nil)
		return ErrInvalidDimension
	}
	span := m.Start(ctx, operation)
	err := fn(ctx)
	if recErr := span.FinishErr(err); recErr != nil && err == nil {
		return recErr
	}
	return err
}

// ReadOnlyView exposes sanitized snapshots and health queries for read-only
// health agents without permitting event or health mutation.
type ReadOnlyView struct {
	recorder *Recorder
}

// NewReadOnlyView returns a read-only telemetry reader for an initialized Recorder.
func NewReadOnlyView(r *Recorder) (*ReadOnlyView, error) {
	if r == nil {
		return nil, ErrUninitialized
	}
	r.mu.Lock()
	ready := r.ready
	r.mu.Unlock()
	if !ready {
		return nil, ErrUninitialized
	}
	return &ReadOnlyView{recorder: r}, nil
}

// Snapshot returns an independent sanitized snapshot.
func (v *ReadOnlyView) Snapshot() Snapshot {
	if v == nil || v.recorder == nil {
		return (&Recorder{}).Snapshot()
	}
	return v.recorder.Snapshot()
}

// ExportJSON returns the sanitized snapshot encoded as JSON.
func (v *ReadOnlyView) ExportJSON() ([]byte, error) {
	if v == nil || v.recorder == nil {
		return nil, ErrUninitialized
	}
	return v.recorder.ExportJSON()
}

// Health returns the current health reading for one allowlisted Component
// without mutating recorder diagnostics on invalid queries.
func (v *ReadOnlyView) Health(component Component) (ComponentHealth, error) {
	if v == nil || v.recorder == nil {
		return ComponentHealth{}, ErrUninitialized
	}
	c := index(component, components[:])
	if c < 0 {
		return ComponentHealth{}, ErrInvalidDimension
	}
	v.recorder.mu.Lock()
	defer v.recorder.mu.Unlock()
	if !v.recorder.ready {
		return ComponentHealth{}, ErrUninitialized
	}
	return ComponentHealth{Component: components[c], State: v.recorder.health[c]}, nil
}
