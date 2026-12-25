package metadata

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"time"

	"canopy.local/canopy/internal/model"
)

const (
	// MaxRefNameBytes matches the accepted metadata-v1 ref key ceiling.
	MaxRefNameBytes = SpannerMaxRefBytes

	// MaxRefClientTimeout and MaxRefClientConcurrency bound per-operation
	// deadlines and semaphore allocation for RefClient.
	MaxRefClientTimeout     = 30 * time.Second
	MaxRefClientConcurrency = 1024

	refCASIntentDomain = "CANOPY\x00INTERNAL-METADATA-REF-CAS\x00V1\x00"
	refCASOpCode       = uint16(1)
)

// IsSpecified reports whether e carries an explicit absent or existing expectation.
func (e RefExpectation) IsSpecified() bool { return e.specified }

// IsAbsent reports whether e explicitly requires the ref to be absent.
func (e RefExpectation) IsAbsent() bool { return e.specified && !e.exists }

// ExpectedValue returns the expected target and generation when e requires an
// existing ref, or (RefValue{}, false) otherwise.
func (e RefExpectation) ExpectedValue() (RefValue, bool) {
	if !e.specified || !e.exists {
		return RefValue{}, false
	}
	return e.value, true
}

// ValidateRefName checks bounded opaque ref name length without normalizing bytes.
func ValidateRefName(name string) error {
	if len(name) == 0 || len(name) > MaxRefNameBytes {
		return ErrInvalidArgument
	}
	return nil
}

// ValidateRefCAS validates ref CAS syntax, opaque byte ceilings, and explicit expectation.
func ValidateRefCAS(r RefCAS) error {
	if ValidateRefName(r.Name) != nil || !validMutationKey(r.Mutation.Key) {
		return ErrInvalidArgument
	}
	return r.Validate()
}

// ExpectedNextRef computes the next RefValue for an expectation satisfied by
// the current stored state, enforcing initial generation zero and overflow checks.
func ExpectedNextRef(expected RefExpectation, target model.ChangesetID) (RefValue, error) {
	var actual *RefValue
	if expected.specified && expected.exists {
		v := expected.value
		actual = &v
	}
	return NextRef(expected, actual, target)
}

// RefCASIntent is an owned canonical ref CAS operation identity. It binds the
// repository, mutation key, exact opaque ref name, expectation, and target
// without granting authorization or proving durable storage.
type RefCASIntent struct {
	repository [16]byte
	name       string
	expected   RefExpectation
	target     model.ChangesetID
	key        string
	digest     [32]byte
}

func (i RefCASIntent) Repository() [16]byte      { return i.repository }
func (i RefCASIntent) Name() string              { return i.name }
func (i RefCASIntent) Expected() RefExpectation  { return i.expected }
func (i RefCASIntent) Target() model.ChangesetID { return i.target }
func (i RefCASIntent) MutationKey() string       { return i.key }
func (i RefCASIntent) Digest() [32]byte          { return i.digest }

// Validate checks that i holds a well-formed, explicitly specified ref CAS intent.
func (i RefCASIntent) Validate() error {
	if i.digest == ([32]byte{}) {
		return ErrInvalidArgument
	}
	return ValidateRefCAS(RefCAS{
		Name:     i.name,
		Expected: i.expected,
		Target:   i.target,
		Mutation: Mutation{Key: i.key, RequestDigest: i.digest},
	})
}

func refCASIntent(ctx context.Context, s Scope, r RefCAS) (RefCASIntent, error) {
	var zero RefCASIntent
	if err := intentContext(ctx); err != nil {
		return zero, err
	}
	if err := ValidateRefCAS(r); err != nil {
		return zero, err
	}
	targetRaw, err := r.Target.TypedID().MarshalBinary()
	if err != nil {
		return zero, ErrInvalidArgument
	}
	b := binary.BigEndian.AppendUint16([]byte(refCASIntentDomain), refCASOpCode)
	b = append(b, s.Repository[:]...)
	b = intentString(b, r.Mutation.Key)
	b = intentString(b, r.Name)
	if r.Expected.exists {
		expRaw, err := r.Expected.value.Target.TypedID().MarshalBinary()
		if err != nil {
			return zero, ErrInvalidArgument
		}
		b = append(b, 1)
		b = append(b, expRaw...)
		b = binary.BigEndian.AppendUint64(b, r.Expected.value.Generation)
	} else {
		b = append(b, 0)
	}
	b = append(b, targetRaw...)
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	return RefCASIntent{
		repository: s.Repository,
		name:       strings.Clone(r.Name),
		expected:   r.Expected,
		target:     r.Target,
		key:        strings.Clone(r.Mutation.Key),
		digest:     sha256.Sum256(b),
	}, nil
}

// RefCASRequestDigest computes the deterministic retry digest for a ref CAS
// operation, ignoring caller-asserted RequestDigest and session/policy fields.
func RefCASRequestDigest(ctx context.Context, s Scope, r RefCAS) ([32]byte, error) {
	i, err := refCASIntent(ctx, s, r)
	if err != nil {
		return [32]byte{}, err
	}
	return i.digest, nil
}

// VerifyRefCASIntent validates r and requires Mutation.RequestDigest to match the
// recomputed canonical intent digest.
func VerifyRefCASIntent(ctx context.Context, s Scope, r RefCAS) (RefCASIntent, error) {
	i, err := refCASIntent(ctx, s, r)
	if err != nil {
		return RefCASIntent{}, err
	}
	if i.digest != r.Mutation.RequestDigest {
		return RefCASIntent{}, ErrInvalidArgument
	}
	return i, nil
}

// PrepareRefCAS returns an owned copy of r with Mutation.RequestDigest populated
// from the canonical ref CAS intent. A non-zero mismatched digest is rejected.
func PrepareRefCAS(ctx context.Context, s Scope, r RefCAS) (RefCAS, error) {
	i, err := refCASIntent(ctx, s, r)
	if err != nil {
		return RefCAS{}, err
	}
	if r.Mutation.RequestDigest != ([32]byte{}) && r.Mutation.RequestDigest != i.digest {
		return RefCAS{}, ErrInvalidArgument
	}
	return RefCAS{
		Name:     i.name,
		Expected: i.expected,
		Target:   i.target,
		Mutation: Mutation{Key: i.key, RequestDigest: i.digest},
	}, nil
}

// RefClientOptions bounds per-operation deadlines and concurrent slot usage.
type RefClientOptions struct {
	Timeout        time.Duration
	MaxConcurrency int
}

// DefaultRefClientOptions returns bounded defaults aligned with the local
// metadata foundation's transaction timeout and concurrency slot limits.
func DefaultRefClientOptions() RefClientOptions {
	return RefClientOptions{
		Timeout:        10 * time.Second,
		MaxConcurrency: 16,
	}
}

// RefClient executes bounded ref reads and single-transaction compare-and-swap
// updates against a metadata.Port without repository-wide locking.
type RefClient struct {
	port  Port
	opts  RefClientOptions
	slots chan struct{}
}

// NewRefClient constructs a bounded RefClient over port.
func NewRefClient(port Port, opts RefClientOptions) (*RefClient, error) {
	if nilDependency(port) {
		return nil, ErrFailedPrecondition
	}
	if opts.Timeout <= 0 || opts.Timeout > MaxRefClientTimeout ||
		opts.MaxConcurrency <= 0 || opts.MaxConcurrency > MaxRefClientConcurrency {
		return nil, ErrInvalidArgument
	}
	return &RefClient{
		port:  port,
		opts:  opts,
		slots: make(chan struct{}, opts.MaxConcurrency),
	}, nil
}

func (c *RefClient) beginOp(ctx context.Context) (context.Context, context.CancelFunc, func(), error) {
	if c == nil || nilDependency(c.port) || c.slots == nil ||
		c.opts.Timeout <= 0 || c.opts.Timeout > MaxRefClientTimeout ||
		cap(c.slots) == 0 || cap(c.slots) > MaxRefClientConcurrency {
		return nil, nil, nil, ErrFailedPrecondition
	}
	if ctx == nil {
		return nil, nil, nil, ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	select {
	case c.slots <- struct{}{}:
	default:
		return nil, nil, nil, ErrResourceExhausted
	}
	txCtx, cancel := context.WithTimeout(ctx, c.opts.Timeout)
	return txCtx, cancel, func() { <-c.slots }, nil
}

// Get reads the current RefValue for name in scope.
func (c *RefClient) Get(ctx context.Context, scope Scope, name string) (RefValue, error) {
	txCtx, cancel, release, err := c.beginOp(ctx)
	if err != nil {
		return RefValue{}, err
	}
	defer release()
	defer cancel()

	if err := ValidateRefName(name); err != nil {
		return RefValue{}, err
	}
	got, err := c.port.GetRef(txCtx, scope, strings.Clone(name))
	if err != nil {
		return RefValue{}, err
	}
	if err := txCtx.Err(); err != nil {
		return RefValue{}, err
	}
	if got.Target.Validate() != nil {
		return RefValue{}, ErrCorruptData
	}
	return got, nil
}

// CompareAndSwap updates a named ref in one bounded Port.CASRef call, binding
// the canonical intent digest and verifying the returned target and generation.
func (c *RefClient) CompareAndSwap(ctx context.Context, scope Scope, req RefCAS) (RefValue, error) {
	txCtx, cancel, release, err := c.beginOp(ctx)
	if err != nil {
		return RefValue{}, err
	}
	defer release()
	defer cancel()

	prepared, err := PrepareRefCAS(txCtx, scope, req)
	if err != nil {
		return RefValue{}, err
	}
	got, err := c.port.CASRef(txCtx, scope, prepared)
	if err != nil {
		return RefValue{}, err
	}
	want, err := ExpectedNextRef(prepared.Expected, prepared.Target)
	if err != nil || got != want {
		return RefValue{}, ErrCorruptData
	}
	return got, nil
}

// Create installs a new named ref at generation 0 iff it does not yet exist.
func (c *RefClient) Create(ctx context.Context, scope Scope, name string, target model.ChangesetID, mutationKey string) (RefValue, error) {
	return c.CompareAndSwap(ctx, scope, RefCAS{
		Name:     name,
		Expected: AbsentRef(),
		Target:   target,
		Mutation: Mutation{Key: mutationKey},
	})
}

// Advance updates an existing named ref iff its current target and generation
// match expected, advancing generation by 1.
func (c *RefClient) Advance(ctx context.Context, scope Scope, name string, expected RefValue, target model.ChangesetID, mutationKey string) (RefValue, error) {
	return c.CompareAndSwap(ctx, scope, RefCAS{
		Name:     name,
		Expected: ExistingRef(expected),
		Target:   target,
		Mutation: Mutation{Key: mutationKey},
	})
}
