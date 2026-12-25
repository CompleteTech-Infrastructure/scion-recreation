//go:build darwin || linux

package cache

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	objectsv1 "canopy.local/canopy/api/gen/objects/v1"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/objectrpc"
)

func baseTopologyConfig(ep ...UpstreamEndpoint) TopologyConfig {
	return TopologyConfig{
		LocalTier:             objectrpc.TierNode,
		Upstreams:             ep,
		MaxConcurrentRequests: 8,
		TotalDeadline:         2 * time.Second,
		AttemptDeadline:       500 * time.Millisecond,
		MaxRetries:            2,
		RetryBackoff:          time.Millisecond,
		FailureThreshold:      2,
		ShedCooldown:          5 * time.Second,
	}
}

func TestTopologyConfigurationRejectsDisallowedTiersAndInvalidBounds(t *testing.T) {
	up := &fakeUpstreamStore{
		objects: make(map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error)),
	}

	// Node CANNOT configure TierAuthority, TierNode, or unknown tiers.
	for _, tc := range []struct {
		name     string
		local    objectrpc.Tier
		upstream objectrpc.Tier
		wantDeny bool
	}{
		{"node_to_authority", objectrpc.TierNode, objectrpc.TierAuthority, true},
		{"node_to_node", objectrpc.TierNode, objectrpc.TierNode, true},
		{"node_to_unknown", objectrpc.TierNode, objectrpc.Tier("edge"), true},
		{"regional_to_node", objectrpc.TierRegional, objectrpc.TierNode, true},
		{"regional_to_regional", objectrpc.TierRegional, objectrpc.TierRegional, true},
		{"authority_to_regional", objectrpc.TierAuthority, objectrpc.TierRegional, true},
		{"unknown_local", objectrpc.Tier("unknown"), objectrpc.TierRegional, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseTopologyConfig(UpstreamEndpoint{
				ID:          "ep-1",
				Tier:        tc.upstream,
				Store:       up,
				MaxInFlight: 2,
			})
			cfg.LocalTier = tc.local
			r, err := NewTopologyRouter(cfg)
			if err == nil || r != nil {
				t.Fatalf("expected error for %s, got router=%v err=%v", tc.name, r, err)
			}
			if tc.wantDeny && !errors.Is(err, ErrTopologyDenied) {
				t.Fatalf("expected ErrTopologyDenied for %s, got %v", tc.name, err)
			}
		})
	}

	// Node with mixed regional + authority upstreams must still fail closed.
	mixedCfg := baseTopologyConfig(
		UpstreamEndpoint{ID: "reg-1", Tier: objectrpc.TierRegional, Store: up, MaxInFlight: 2},
		UpstreamEndpoint{ID: "auth-1", Tier: objectrpc.TierAuthority, Store: up, MaxInFlight: 2},
	)
	if _, err := NewTopologyRouter(mixedCfg); !errors.Is(err, ErrTopologyDenied) {
		t.Fatalf("expected ErrTopologyDenied on mixed authority upstream, got %v", err)
	}

	// Valid Node->Regional and Regional->Authority must succeed.
	if r, err := NewTopologyRouter(baseTopologyConfig(UpstreamEndpoint{ID: "reg-1", Tier: objectrpc.TierRegional, Store: up, MaxInFlight: 2})); err != nil {
		t.Fatalf("valid node->regional failed: %v", err)
	} else {
		_ = r.Close()
	}
	regCfg := baseTopologyConfig(UpstreamEndpoint{ID: "auth-1", Tier: objectrpc.TierAuthority, Store: up, MaxInFlight: 2})
	regCfg.LocalTier = objectrpc.TierRegional
	if r, err := NewTopologyRouter(regCfg); err != nil {
		t.Fatalf("valid regional->authority failed: %v", err)
	} else {
		_ = r.Close()
	}

	// Typed-nil store and IAM-10 bound violations.
	var typedNil *fakeUpstreamStore
	for _, mut := range []func(*TopologyConfig){
		func(c *TopologyConfig) { c.Upstreams = nil },
		func(c *TopologyConfig) { c.Upstreams[0].ID = "" },
		func(c *TopologyConfig) { c.Upstreams[0].Store = typedNil },
		func(c *TopologyConfig) { c.Upstreams[0].MaxInFlight = 0 },
		func(c *TopologyConfig) { c.Upstreams[0].MaxInFlight = MaxEndpointInFlight + 1 },
		func(c *TopologyConfig) { c.MaxConcurrentRequests = 0 },
		func(c *TopologyConfig) { c.MaxConcurrentRequests = MaxTopologyInFlight + 1 },
		func(c *TopologyConfig) { c.TotalDeadline = 0 },
		func(c *TopologyConfig) { c.TotalDeadline = 31 * time.Second },
		func(c *TopologyConfig) { c.AttemptDeadline = 3 * time.Second },
		func(c *TopologyConfig) { c.MaxRetries = 4 },
		func(c *TopologyConfig) { c.FailureThreshold = 1; c.ShedCooldown = 0 },
		func(c *TopologyConfig) {
			c.Upstreams = append(c.Upstreams, UpstreamEndpoint{ID: "reg-1", Tier: objectrpc.TierRegional, Store: up, MaxInFlight: 1})
		},
	} {
		cfg := baseTopologyConfig(UpstreamEndpoint{ID: "reg-1", Tier: objectrpc.TierRegional, Store: up, MaxInFlight: 2})
		mut(&cfg)
		if _, err := NewTopologyRouter(cfg); err == nil {
			t.Fatalf("expected invalid config rejection for %+v", cfg)
		}
	}
}

func TestTopologyNodeNeverRedirectsToAuthorityOnRegionalFailure(t *testing.T) {
	ctx := context.Background()
	dir := newPrivateCacheDir(t)
	blobID, rawFrame := makeCanonicalBlob(t, []byte("tier-isolation-payload"))

	// Authority HAS the object, and we verify zero calls reach it on regional failure.
	authority := &fakeUpstreamStore{
		objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
			blobID.TypedID(): func(_ context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
				return objectrpc.StoredObject{
					Envelope: makeTestEnvelope(blobID.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, rawFrame, rawFrame),
					Reader:   io.NopCloser(bytes.NewReader(rawFrame)),
				}, nil
			},
		},
	}

	// Regional cache fronts authority via a Regional->Authority TopologyRouter.
	store, err := OpenStore(dir, Options{
		MaxMemoryBytes: 64 << 10,
		MaxDiskBytes:   128 << 10,
		MaxObjectBytes: 64 << 10,
		RecoveryBatch:  64,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	regCfg := baseTopologyConfig(UpstreamEndpoint{
		ID:          "auth-origin",
		Tier:        objectrpc.TierAuthority,
		Store:       authority,
		MaxInFlight: 4,
	})
	regCfg.LocalTier = objectrpc.TierRegional
	regToAuth, err := NewTopologyRouter(regCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer regToAuth.Close()

	regionalCache, err := NewRegionalCache(store, regToAuth, RegionalConfig{
		MaxObjectBytes:           64 << 10,
		MaxChunkBytes:            4096,
		MaxConcurrentMisses:      4,
		MaxWaitersPerMiss:        4,
		MaxTotalPendingWaiters:   8,
		MaxUpstreamRequests:      10,
		MaxUpstreamBytes:         1 << 20,
		MaxInFlightUpstreamBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1000, 0)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	nodeCfg := baseTopologyConfig(UpstreamEndpoint{
		ID:          "regional-east",
		Tier:        objectrpc.TierRegional,
		Store:       regionalCache,
		MaxInFlight: 2,
	})
	nodeCfg.Clock = clock
	nodeCfg.FailureThreshold = 2
	nodeCfg.MaxRetries = 1
	nodeRouter, err := NewTopologyRouter(nodeCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeRouter.Close()

	// Explicit attempt by a node caller to select TierAuthority is always denied.
	if _, err := nodeRouter.OpenObjectFromTier(ctx, objectrpc.TierAuthority, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, ErrTopologyDenied) {
		t.Fatalf("expected ErrTopologyDenied for node->authority, got %v", err)
	}

	// Healthy node -> regional -> authority succeeds.
	stored, err := nodeRouter.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil)
	if err != nil {
		t.Fatalf("healthy node->regional->authority failed: %v", err)
	}
	gotBytes, err := io.ReadAll(stored.Reader)
	_ = stored.Reader.Close()
	if err != nil || !bytes.Equal(gotBytes, rawFrame) {
		t.Fatalf("payload mismatch: err=%v len=%d", err, len(gotBytes))
	}
	if authority.calls.Load() != 1 {
		t.Fatalf("expected 1 authority call, got %d", authority.calls.Load())
	}

	// Now simulate regional backing failure (store closed -> regional returns ErrUnavailable) while authority stays healthy.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	blob2, _ := makeCanonicalBlob(t, []byte("second-object-never-hits-authority"))

	// Attempt 1 (MaxRetries=1) sees 2 failures -> opens the shed gate; 0 calls reach authority.
	if _, err := nodeRouter.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blob2.TypedID(), nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable on regional outage, got %v", err)
	}
	if _, err := nodeRouter.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blob2.TypedID(), nil); !errors.Is(err, ErrShed) {
		t.Fatalf("expected ErrShed once circuit opens, got %v", err)
	}
	if err := regionalCache.Close(); err != nil {
		t.Fatal(err)
	}
	if authority.calls.Load() != 1 {
		t.Fatalf("C2 violated: regional failure leaked %d extra calls to authority", authority.calls.Load()-1)
	}
	// Even under open regional shed gate, direct TierAuthority call remains denied.
	if _, err := nodeRouter.OpenObjectFromTier(ctx, objectrpc.TierAuthority, objectsv1.ObjectKind_RAW_BLOB, blob2.TypedID(), nil); !errors.Is(err, ErrTopologyDenied) {
		t.Fatalf("expected ErrTopologyDenied under open shed gate, got %v", err)
	}
}

func TestTopologyDeadlineRetryAndNonRetryablePolicy(t *testing.T) {
	ctx := context.Background()
	blobID, rawFrame := makeCanonicalBlob(t, []byte("retry-deadline-blob"))

	t.Run("retries_transient_unavailable_and_recovers_on_second_regional", func(t *testing.T) {
		var reg1Calls atomic.Int32
		reg1 := &fakeUpstreamStore{
			objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
				blobID.TypedID(): func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
					reg1Calls.Add(1)
					return objectrpc.StoredObject{}, ErrUnavailable
				},
			},
		}
		reg2 := &fakeUpstreamStore{
			objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
				blobID.TypedID(): func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
					return objectrpc.StoredObject{
						Envelope: makeTestEnvelope(blobID.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, rawFrame, rawFrame),
						Reader:   io.NopCloser(bytes.NewReader(rawFrame)),
					}, nil
				},
			},
		}
		cfg := baseTopologyConfig(
			UpstreamEndpoint{ID: "reg-1", Tier: objectrpc.TierRegional, Store: reg1, MaxInFlight: 2},
			UpstreamEndpoint{ID: "reg-2", Tier: objectrpc.TierRegional, Store: reg2, MaxInFlight: 2},
		)
		cfg.FailureThreshold = 3
		router, err := NewTopologyRouter(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer router.Close()

		stored, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil)
		if err != nil {
			t.Fatalf("expected failover retry to succeed: %v", err)
		}
		_ = stored.Reader.Close()
		stats := router.Stats()
		if reg1Calls.Load() != 1 || stats.Retries != 1 || stats.Successes != 1 {
			t.Fatalf("unexpected retry stats: reg1=%d stats=%+v", reg1Calls.Load(), stats)
		}
	})

	t.Run("attempt_deadline_and_total_deadline_enforced", func(t *testing.T) {
		slow := &fakeUpstreamStore{
			objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
				blobID.TypedID(): func(actx context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
					<-actx.Done()
					return objectrpc.StoredObject{}, actx.Err()
				},
			},
		}
		cfg := baseTopologyConfig(UpstreamEndpoint{ID: "reg-slow", Tier: objectrpc.TierRegional, Store: slow, MaxInFlight: 4})
		cfg.TotalDeadline = 120 * time.Millisecond
		cfg.AttemptDeadline = 30 * time.Millisecond
		cfg.MaxRetries = 2
		cfg.FailureThreshold = 5
		router, err := NewTopologyRouter(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer router.Close()

		start := time.Now()
		_, err = router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded, got %v", err)
		}
		if elapsed > time.Second {
			t.Fatalf("total deadline not bounded: elapsed=%v", elapsed)
		}
		if slow.calls.Load() < 2 || router.Stats().Timeouts == 0 {
			t.Fatalf("expected attempt-timeout retries then timeout, calls=%d stats=%+v", slow.calls.Load(), router.Stats())
		}
	})

	t.Run("non_retryable_errors_stop_immediately", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"not_found", objectrpc.ErrObjectNotFound},
			{"corrupt", objectrpc.ErrCorruptObject},
			{"invalid", ErrInvalidArgument},
		} {
			t.Run(tc.name, func(t *testing.T) {
				up := &fakeUpstreamStore{
					objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
						blobID.TypedID(): func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
							return objectrpc.StoredObject{}, tc.err
						},
					},
				}
				cfg := baseTopologyConfig(UpstreamEndpoint{ID: "reg-1", Tier: objectrpc.TierRegional, Store: up, MaxInFlight: 2})
				cfg.MaxRetries = 3
				router, err := NewTopologyRouter(cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer router.Close()

				if _, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, tc.err) {
					t.Fatalf("expected %v, got %v", tc.err, err)
				}
				if up.calls.Load() != 1 || router.Stats().Retries != 0 {
					t.Fatalf("non-retryable error triggered retry: calls=%d stats=%+v", up.calls.Load(), router.Stats())
				}
			})
		}
	})
}

func TestTopologyBulkheadSheddingAndHalfOpenRecovery(t *testing.T) {
	ctx := context.Background()
	blobID, rawFrame := makeCanonicalBlob(t, []byte("bulkhead-shed-blob"))

	t.Run("endpoint_and_router_bulkheads_shed_excess_load", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		var enteredOnce sync.Once
		up := &fakeUpstreamStore{
			objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
				blobID.TypedID(): func(actx context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
					enteredOnce.Do(func() { close(entered) })
					select {
					case <-release:
					case <-actx.Done():
						return objectrpc.StoredObject{}, actx.Err()
					}
					return objectrpc.StoredObject{
						Envelope: makeTestEnvelope(blobID.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, rawFrame, rawFrame),
						Reader:   io.NopCloser(bytes.NewReader(rawFrame)),
					}, nil
				},
			},
		}
		cfg := baseTopologyConfig(UpstreamEndpoint{ID: "reg-1", Tier: objectrpc.TierRegional, Store: up, MaxInFlight: 1})
		cfg.MaxConcurrentRequests = 2
		cfg.MaxRetries = 0
		router, err := NewTopologyRouter(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer router.Close()

		var wg sync.WaitGroup
		wg.Add(1)
		var held objectrpc.StoredObject
		var heldErr error
		go func() {
			defer wg.Done()
			held, heldErr = router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil)
		}()
		<-entered

		// Second concurrent request exceeds endpoint MaxInFlight=1 and sheds immediately.
		if _, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, ErrShed) || !errors.Is(err, ErrResourceExhausted) {
			close(release)
			wg.Wait()
			t.Fatalf("expected ErrShed on bulkhead saturation, got %v", err)
		}
		close(release)
		wg.Wait()
		if heldErr != nil {
			t.Fatalf("first request failed: %v", heldErr)
		}
		// Stream is still open -> Close() must report ErrBusy until Reader.Close() completes.
		if err := router.Close(); !errors.Is(err, ErrBusy) {
			t.Fatalf("expected ErrBusy while stream open, got %v", err)
		}
		_ = held.Reader.Close()
		if router.Stats().ActiveStreams != 0 || router.Stats().BulkheadRejections == 0 {
			t.Fatalf("expected bulkhead rejection and drained stream, stats=%+v", router.Stats())
		}
		if _, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, ErrClosed) {
			t.Fatalf("expected ErrClosed after close, got %v", err)
		}
	})

	t.Run("half_open_probe_recovers_after_cooldown", func(t *testing.T) {
		var fail atomic.Bool
		fail.Store(true)
		up := &fakeUpstreamStore{
			objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
				blobID.TypedID(): func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
					if fail.Load() {
						return objectrpc.StoredObject{}, ErrUnavailable
					}
					return objectrpc.StoredObject{
						Envelope: makeTestEnvelope(blobID.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, rawFrame, rawFrame),
						Reader:   io.NopCloser(bytes.NewReader(rawFrame)),
					}, nil
				},
			},
		}
		var mu sync.Mutex
		now := time.Unix(2000, 0)
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}
		cfg := baseTopologyConfig(UpstreamEndpoint{ID: "reg-1", Tier: objectrpc.TierRegional, Store: up, MaxInFlight: 2})
		cfg.FailureThreshold = 2
		cfg.ShedCooldown = 10 * time.Second
		cfg.MaxRetries = 0
		cfg.Clock = clock
		router, err := NewTopologyRouter(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer router.Close()

		// Two failures open the shed gate.
		_, _ = router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil)
		_, _ = router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil)
		callsAtOpen := up.calls.Load()

		// Before cooldown expires, requests shed without calling upstream.
		if _, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, ErrShed) {
			t.Fatalf("expected ErrShed during cooldown, got %v", err)
		}
		if up.calls.Load() != callsAtOpen {
			t.Fatalf("shed gate leaked call to upstream")
		}

		// Advance clock past cooldown; upstream recovers and closes the shed gate.
		fail.Store(false)
		mu.Lock()
		now = now.Add(11 * time.Second)
		mu.Unlock()

		stored, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil)
		if err != nil {
			t.Fatalf("half-open recovery probe failed: %v", err)
		}
		_ = stored.Reader.Close()
		if router.Stats().CircuitShedRejections != 1 || router.Stats().Successes != 1 {
			t.Fatalf("unexpected recovery stats: %+v", router.Stats())
		}
	})

	t.Run("held_open_stream_enforces_bulkhead_until_reader_close_and_nil_safe", func(t *testing.T) {
		up := &fakeUpstreamStore{
			objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
				blobID.TypedID(): func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
					return objectrpc.StoredObject{
						Envelope: makeTestEnvelope(blobID.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, rawFrame, rawFrame),
						Reader:   io.NopCloser(bytes.NewReader(rawFrame)),
					}, nil
				},
			},
		}
		cfg := baseTopologyConfig(UpstreamEndpoint{ID: "reg-1", Tier: objectrpc.TierRegional, Store: up, MaxInFlight: 1})
		cfg.MaxConcurrentRequests = 1
		cfg.MaxRetries = 0
		router, err := NewTopologyRouter(cfg)
		if err != nil {
			t.Fatal(err)
		}

		// Open stream 1 and keep Reader open -> second call must shed with ErrShed!
		s1, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, ErrShed) {
			_ = s1.Reader.Close()
			t.Fatalf("expected ErrShed while stream 1 still open, got %v", err)
		}
		_ = s1.Reader.Close()

		// Once stream 1 closes, slot is freed and next request succeeds.
		s2, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil)
		if err != nil {
			t.Fatalf("expected request after reader close to succeed: %v", err)
		}
		_ = s2.Reader.Close()
		if err := router.Close(); err != nil {
			t.Fatalf("expected clean close: %v", err)
		}

		// Nil receiver safety.
		var nilRouter *TopologyRouter
		if _, err := nilRouter.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("nil OpenObject: %v", err)
		}
		if _, err := nilRouter.OpenObjectFromTier(ctx, objectrpc.TierRegional, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("nil OpenObjectFromTier: %v", err)
		}
		if err := nilRouter.Close(); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("nil Close: %v", err)
		}
		_ = nilRouter.Stats()
	})

	t.Run("half_open_failed_probe_rearms_shed_gate_even_with_threshold_gt_1", func(t *testing.T) {
		up := &fakeUpstreamStore{
			objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
				blobID.TypedID(): func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
					return objectrpc.StoredObject{}, ErrUnavailable
				},
			},
		}
		var mu sync.Mutex
		now := time.Unix(3000, 0)
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}
		cfg := baseTopologyConfig(UpstreamEndpoint{ID: "reg-1", Tier: objectrpc.TierRegional, Store: up, MaxInFlight: 2})
		cfg.FailureThreshold = 3
		cfg.ShedCooldown = 10 * time.Second
		cfg.MaxRetries = 0
		cfg.Clock = clock
		router, err := NewTopologyRouter(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer router.Close()

		// 3 failures open the shed gate.
		for i := 0; i < 3; i++ {
			if _, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("failure %d: got %v", i, err)
			}
		}
		// Advance past cooldown: single half-open probe fails -> must immediately re-arm!
		mu.Lock()
		now = now.Add(11 * time.Second)
		mu.Unlock()
		if _, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("half-open failing probe: got %v", err)
		}
		callsAfterHalfOpen := up.calls.Load()

		// Next request within new cooldown must shed immediately without calling upstream.
		if _, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, ErrShed) {
			t.Fatalf("expected immediate re-armed ErrShed, got %v", err)
		}
		if up.calls.Load() != callsAfterHalfOpen {
			t.Fatalf("half-open re-arm failed: leaked call to upstream (calls %d -> %d)", callsAfterHalfOpen, up.calls.Load())
		}
	})

	t.Run("context_bound_stream_reader_stays_alive_until_reader_close", func(t *testing.T) {
		var observedCtx atomic.Value
		up := &fakeUpstreamStore{
			objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
				blobID.TypedID(): func(actx context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
					observedCtx.Store(actx)
					return objectrpc.StoredObject{
						Envelope: makeTestEnvelope(blobID.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, rawFrame, rawFrame),
						Reader:   &ctxBoundReadCloser{ctx: actx, r: bytes.NewReader(rawFrame)},
					}, nil
				},
			},
		}
		cfg := baseTopologyConfig(UpstreamEndpoint{ID: "reg-ctx", Tier: objectrpc.TierRegional, Store: up, MaxInFlight: 2})
		router, err := NewTopologyRouter(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer router.Close()

		stored, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil)
		if err != nil {
			t.Fatalf("OpenObject failed: %v", err)
		}
		got, readErr := io.ReadAll(stored.Reader)
		if readErr != nil || !bytes.Equal(got, rawFrame) {
			_ = stored.Reader.Close()
			t.Fatalf("ctx-bound stream failed prematurely: err=%v len=%d", readErr, len(got))
		}
		if err := stored.Reader.Close(); err != nil {
			t.Fatalf("Reader.Close failed: %v", err)
		}
		if actx, ok := observedCtx.Load().(context.Context); !ok || actx.Err() == nil {
			t.Fatalf("expected attempt context to be canceled after Reader.Close, err=%v", actx.Err())
		}
	})

	t.Run("total_deadline_timeout_trips_and_rearms_shed_gate_while_caller_cancel_does_not", func(t *testing.T) {
		var hang atomic.Bool
		hang.Store(true)
		up := &fakeUpstreamStore{
			objects: map[model.TypedID]func(context.Context, []objectsv1.StorageCodec) (objectrpc.StoredObject, error){
				blobID.TypedID(): func(actx context.Context, _ []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
					if hang.Load() {
						<-actx.Done()
						return objectrpc.StoredObject{}, actx.Err()
					}
					return objectrpc.StoredObject{
						Envelope: makeTestEnvelope(blobID.TypedID(), objectsv1.ObjectKind_RAW_BLOB, objectsv1.StorageCodec_CODEC_RAW, rawFrame, rawFrame),
						Reader:   io.NopCloser(bytes.NewReader(rawFrame)),
					}, nil
				},
			},
		}
		var mu sync.Mutex
		now := time.Unix(4000, 0)
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}
		cfg := baseTopologyConfig(UpstreamEndpoint{ID: "reg-hung", Tier: objectrpc.TierRegional, Store: up, MaxInFlight: 2})
		cfg.TotalDeadline = 25 * time.Millisecond
		cfg.AttemptDeadline = 25 * time.Millisecond
		cfg.MaxRetries = 0
		cfg.FailureThreshold = 2
		cfg.ShedCooldown = 10 * time.Second
		cfg.Clock = clock
		router, err := NewTopologyRouter(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer router.Close()

		// 3 caller cancellations must NOT trip the shed gate.
		for i := 0; i < 3; i++ {
			cctx, cancel := context.WithCancel(context.Background())
			go func() {
				time.Sleep(5 * time.Millisecond)
				cancel()
			}()
			if _, err := router.OpenObject(cctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, context.Canceled) {
				t.Fatalf("caller cancel %d: got %v", i, err)
			}
		}
		// 2 router TotalDeadline timeouts (AttemptDeadline == TotalDeadline) MUST trip the gate.
		for i := 0; i < 2; i++ {
			if _, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("total deadline %d: got %v", i, err)
			}
		}
		callsAfterTrip := up.calls.Load()
		if _, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, ErrShed) {
			t.Fatalf("expected ErrShed after TotalDeadline trips, got %v", err)
		}
		if up.calls.Load() != callsAfterTrip {
			t.Fatalf("shed gate leaked call to upstream after TotalDeadline trip")
		}

		// Advance past cooldown: hung half-open probe hitting TotalDeadline must re-arm gate.
		mu.Lock()
		now = now.Add(11 * time.Second)
		mu.Unlock()
		if _, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("half-open TotalDeadline probe: got %v", err)
		}
		callsAfterHalfOpen := up.calls.Load()
		if _, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil); !errors.Is(err, ErrShed) {
			t.Fatalf("expected re-armed ErrShed after hung half-open probe, got %v", err)
		}
		if up.calls.Load() != callsAfterHalfOpen {
			t.Fatalf("half-open re-arm leaked call after TotalDeadline timeout")
		}

		// Advance past cooldown with healthy upstream -> recovers.
		hang.Store(false)
		mu.Lock()
		now = now.Add(11 * time.Second)
		mu.Unlock()
		stored, err := router.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, blobID.TypedID(), nil)
		if err != nil {
			t.Fatalf("recovery after TotalDeadline shed failed: %v", err)
		}
		_ = stored.Reader.Close()
	})
}

type ctxBoundReadCloser struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxBoundReadCloser) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

func (c *ctxBoundReadCloser) Close() error { return nil }
