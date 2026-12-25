//go:build darwin || linux

package metadata

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"canopy.local/canopy/internal/model"
)

type stubOutboxAuth struct {
	mu     sync.Mutex
	err    error
	denyOp map[string]error
	ops    []string
}

func (a *stubOutboxAuth) Authorize(_ context.Context, _ Scope, op string) error {
	a.mu.Lock()
	a.ops = append(a.ops, op)
	err := a.err
	if err == nil && a.denyOp != nil {
		err = a.denyOp[op]
	}
	a.mu.Unlock()
	return err
}

func defaultOutboxOpts() OutboxOptions {
	return OutboxOptions{
		MaxEventsPerPartition:    128,
		MaxConsumersPerPartition: 16,
		MaxMetadataBytes:         1024,
		MaxPartitionBytes:        1 << 20,
		MaxConcurrentOps:         32,
		RecoveryBatch:            16,
	}
}

func openTestOutbox(t *testing.T, auth OutboxAuthority, opts OutboxOptions) (*DurableOutbox, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "outbox")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := OpenDurableOutbox(dir, opts, auth)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	done, err := s.RecoverTemps(context.Background())
	if err != nil || !done {
		t.Fatalf("RecoverTemps failed: done=%v err=%v", done, err)
	}
	return s, dir
}

func testChangesetID(t *testing.T, tag byte) model.ChangesetID {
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

func testPublication(t *testing.T, repo [16]byte, tag byte, pubSuffix, event string) Publication {
	t.Helper()
	return Publication{
		Repository: repo,
		Changeset:  testChangesetID(t, tag),
		ID:         PublicationID(fmt.Sprintf("pub-%s-%02x", pubSuffix, tag)),
		Event:      EventID(event),
	}
}

// findEventsInSamePartition finds count distinct EventIDs that hash into the
// same deterministic 256-way partition for repo.
func findEventsInSamePartition(repo [16]byte, count int) (uint8, []EventID) {
	byShard := make(map[uint8][]EventID)
	for i := 0; i < 10000; i++ {
		ev := EventID(fmt.Sprintf("evt-same-%d", i))
		shard, err := OutboxPartition(repo, ev)
		if err != nil {
			continue
		}
		byShard[shard] = append(byShard[shard], ev)
		if len(byShard[shard]) == count {
			return shard, byShard[shard]
		}
	}
	panic("failed to find colliding partition events")
}

// stubOutboxPort implements Port for consumer tests, allowing controlled
// out-of-order, duplicate, and fault-injected ListOutbox/AckOutbox behaviors.
type stubOutboxPort struct {
	mu           sync.Mutex
	deliveries   []OutboxItem
	acked        map[string]int
	ackErr       error
	failAckOnce  map[EventID]error
	listErr      error
	tamperReturn bool
}

func newStubOutboxPort() *stubOutboxPort {
	return &stubOutboxPort{
		acked:       make(map[string]int),
		failAckOnce: make(map[EventID]error),
	}
}

func (p *stubOutboxPort) key(repo [16]byte, id EventID) string {
	return fmt.Sprintf("%x:%s", repo[:], string(id))
}

func (p *stubOutboxPort) Publish(context.Context, Scope, PublishRequest) (Publication, error) {
	return Publication{}, ErrFailedPrecondition
}
func (p *stubOutboxPort) GetPublication(context.Context, Scope, model.ChangesetID) (Publication, error) {
	return Publication{}, ErrNotFound
}
func (p *stubOutboxPort) GetPublicationStatus(context.Context, Scope, string) (PublicationStatus, error) {
	return PublicationStatus{}, ErrNotFound
}
func (p *stubOutboxPort) CASRef(context.Context, Scope, RefCAS) (RefValue, error) {
	return RefValue{}, ErrFailedPrecondition
}
func (p *stubOutboxPort) GetRef(context.Context, Scope, string) (RefValue, error) {
	return RefValue{}, ErrNotFound
}
func (p *stubOutboxPort) PutDerived(context.Context, Scope, DerivedWrite) (DerivedResult, error) {
	return DerivedResult{}, ErrFailedPrecondition
}
func (p *stubOutboxPort) GetDerived(context.Context, Scope, DerivedIdentity) (DerivedResult, error) {
	return DerivedResult{}, ErrNotFound
}

func (p *stubOutboxPort) ListOutbox(ctx context.Context, scope Scope, q OutboxQuery) (OutboxPage, error) {
	if err := ctx.Err(); err != nil {
		return OutboxPage{}, err
	}
	if err := q.Validate(); err != nil {
		return OutboxPage{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.listErr != nil {
		return OutboxPage{}, p.listErr
	}
	if p.tamperReturn {
		bad := OutboxItem{ID: "wrong-id", Publication: Publication{Repository: scope.Repository, Changeset: testChangesetID(&testing.T{}, 1), ID: "p1", Event: "other"}}
		return OutboxPage{Items: []OutboxItem{bad}}, nil
	}
	start := 0
	if q.Cursor != "" {
		_, _ = fmt.Sscanf(q.Cursor, "idx:%d", &start)
	}
	var items []OutboxItem
	idx := start
	for ; idx < len(p.deliveries) && len(items) < int(q.Limit); idx++ {
		it := p.deliveries[idx]
		if it.Publication.Repository != scope.Repository {
			continue
		}
		if p.acked[p.key(scope.Repository, it.ID)] > 0 {
			continue
		}
		items = append(items, it)
	}
	var next string
	for j := idx; j < len(p.deliveries); j++ {
		it := p.deliveries[j]
		if it.Publication.Repository == scope.Repository && p.acked[p.key(scope.Repository, it.ID)] == 0 {
			next = fmt.Sprintf("idx:%d", idx)
			break
		}
	}
	return OutboxPage{Items: items, NextCursor: next}, nil
}

func (p *stubOutboxPort) AckOutbox(ctx context.Context, scope Scope, id EventID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err, ok := p.failAckOnce[id]; ok {
		delete(p.failAckOnce, id)
		return err
	}
	if p.ackErr != nil {
		return p.ackErr
	}
	p.acked[p.key(scope.Repository, id)]++
	return nil
}

type durableOutboxPort struct {
	*stubOutboxPort
	outbox *DurableOutbox
}

func (p durableOutboxPort) ListOutbox(ctx context.Context, scope Scope, q OutboxQuery) (OutboxPage, error) {
	return p.outbox.ListOutbox(ctx, scope, q)
}

func (p durableOutboxPort) AckOutbox(ctx context.Context, scope Scope, id EventID) error {
	return p.outbox.AckOutbox(ctx, scope, id)
}

func TestOutboxPartitionDeterministicAndBounded(t *testing.T) {
	repo := [16]byte{1, 2, 3}
	seen := make(map[uint8]int)
	for i := 0; i < 64; i++ {
		ev := EventID(fmt.Sprintf("evt/\x00/%d/\xff", i))
		shard, err := OutboxPartition(repo, ev)
		if err != nil {
			t.Fatalf("OutboxPartition(%d) error: %v", i, err)
		}
		key, err := SpannerOutboxKey(repo, ev)
		if err != nil {
			t.Fatal(err)
		}
		if int64(shard) != SpannerOutboxShard(key) {
			t.Fatalf("shard %d != SpannerOutboxShard %d", shard, SpannerOutboxShard(key))
		}
		seen[shard]++
	}
	if len(seen) < 16 {
		t.Fatalf("expected events distributed across partitions, got %d unique", len(seen))
	}
	if _, err := OutboxPartition(repo, ""); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("empty event got %v, want ErrInvalidArgument", err)
	}
	if _, err := OutboxPartition(repo, EventID(bytes.Repeat([]byte("a"), MaxPublicationEventBytes+1))); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("oversize event got %v, want ErrInvalidArgument", err)
	}

	validPub := testPublication(t, repo, 1, "a", "evt-1")
	if err := ValidateOutboxItem(OutboxItem{ID: "evt-1", Publication: validPub}); err != nil {
		t.Fatalf("valid item rejected: %v", err)
	}
	badItems := []OutboxItem{
		{ID: "evt-other", Publication: validPub},
		{ID: "", Publication: Publication{Repository: repo, Changeset: validPub.Changeset, ID: validPub.ID, Event: ""}},
		{ID: "evt-1", Publication: Publication{Repository: repo, Changeset: validPub.Changeset, ID: "", Event: "evt-1"}},
		{ID: "evt-1", Publication: Publication{Repository: repo, Changeset: validPub.Changeset, ID: PublicationID(bytes.Repeat([]byte("x"), SpannerMaxOpaqueBytes+1)), Event: "evt-1"}},
		{ID: "evt-1", Publication: Publication{Repository: repo, ID: validPub.ID, Event: "evt-1"}},
	}
	for i, bad := range badItems {
		if err := ValidateOutboxItem(bad); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("bad item %d got %v, want ErrInvalidArgument", i, err)
		}
	}
}

func TestDurableOutboxConstructorAndLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var typedNil *stubOutboxAuth
	if _, err := OpenDurableOutbox(dir, defaultOutboxOpts(), nil); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("nil auth got %v", err)
	}
	if _, err := OpenDurableOutbox(dir, defaultOutboxOpts(), typedNil); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("typed-nil auth got %v", err)
	}
	auth := &stubOutboxAuth{}
	if _, err := OpenDurableOutbox(dir, OutboxOptions{}, auth); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("zero opts got %v", err)
	}

	s, err := OpenDurableOutbox(dir, defaultOutboxOpts(), auth)
	if err != nil {
		t.Fatal(err)
	}
	// Operations before RecoverTemps must fail closed.
	scope := Scope{Repository: [16]byte{1}, Principal: "p", Session: "s"}
	if _, err := s.ListOutbox(context.Background(), scope, OutboxQuery{Limit: 10}); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("pre-recovery ListOutbox got %v", err)
	}
	// Plant orphan .tmp files in .staging and verify bounded batch recovery.
	for i := 0; i < 20; i++ {
		name := fmt.Sprintf("%032x.tmp", i)
		if err := os.WriteFile(filepath.Join(dir, ".staging", name), []byte("orphan"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	done, err := s.RecoverTemps(context.Background())
	if err != nil || done {
		t.Fatalf("expected partial batch recovery, got done=%v err=%v", done, err)
	}
	steps := 1
	for !done {
		steps++
		if steps > 10 {
			t.Fatal("RecoverTemps did not terminate")
		}
		done, err = s.RecoverTemps(context.Background())
		if err != nil {
			t.Fatalf("RecoverTemps step %d failed: %v", steps, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ListOutbox(context.Background(), scope, OutboxQuery{Limit: 10}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("post-close ListOutbox got %v", err)
	}

	// Non-temp unexpected file in .staging must fail recovery with ErrCorruptData.
	if err := os.WriteFile(filepath.Join(dir, ".staging", "unexpected"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	s2, err := OpenDurableOutbox(dir, defaultOutboxOpts(), auth)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, err := s2.RecoverTemps(context.Background()); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("unexpected staging entry got %v, want ErrCorruptData", err)
	}
}

func TestDurableOutboxAuthorityAndRepoIsolation(t *testing.T) {
	auth := &stubOutboxAuth{}
	s, _ := openTestOutbox(t, auth, defaultOutboxOpts())
	repoA := [16]byte{0x0a}
	repoB := [16]byte{0x0b}
	scopeA := Scope{Repository: repoA, Principal: "alice", Session: "s1"}
	scopeB := Scope{Repository: repoB, Principal: "alice", Session: "s1"}

	pubA := testPublication(t, repoA, 1, "a", "shared-event-id")
	pubB := testPublication(t, repoB, 2, "b", "shared-event-id")

	// Cross-repo publication mismatch fails before writing.
	if _, err := s.PersistEvent(context.Background(), scopeA, OutboxEventInput{Publication: pubB}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("cross-repo event got %v", err)
	}

	if _, err := s.PersistEvent(context.Background(), scopeA, OutboxEventInput{Publication: pubA, Metadata: []byte("meta-a")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PersistEvent(context.Background(), scopeB, OutboxEventInput{Publication: pubB, Metadata: []byte("meta-b")}); err != nil {
		t.Fatal(err)
	}

	// Ack in repoA does not affect repoB's event with the same EventID.
	if err := s.AckOutbox(context.Background(), scopeA, "shared-event-id"); err != nil {
		t.Fatal(err)
	}
	pageA, err := s.ListOutbox(context.Background(), scopeA, OutboxQuery{Limit: 10})
	if err != nil || len(pageA.Items) != 0 {
		t.Fatalf("repoA should have 0 pending items, got %d (%v)", len(pageA.Items), err)
	}
	pageB, err := s.ListOutbox(context.Background(), scopeB, OutboxQuery{Limit: 10})
	if err != nil || len(pageB.Items) != 1 || pageB.Items[0].Publication != pubB {
		t.Fatalf("repoB pending items corrupted: %+v (%v)", pageB, err)
	}

	// Denied authorization fails closed with redacted sentinel.
	auth.err = errors.New("internal DB secret detail")
	if _, err := s.ListOutbox(context.Background(), scopeB, OutboxQuery{Limit: 10}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("arbitrary auth error leaked or wrong sentinel: %v", err)
	}
	auth.err = ErrUnauthenticated
	if err := s.AckOutbox(context.Background(), scopeB, "shared-event-id"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("unauthenticated got %v", err)
	}
}

func TestDurableOutboxPersistAtomicWithMetadataAndCheckpoint(t *testing.T) {
	auth := &stubOutboxAuth{}
	opts := defaultOutboxOpts()
	opts.MaxEventsPerPartition = 4
	s, dir := openTestOutbox(t, auth, opts)
	repo := [16]byte{0x11}
	scope := Scope{Repository: repo, Principal: "svc", Session: "sess"}

	shard, events := findEventsInSamePartition(repo, 4)
	pub0 := testPublication(t, repo, 10, "p0", string(events[0]))
	pub1 := testPublication(t, repo, 11, "p1", string(events[1]))

	cpMeta := []byte("consumer-state-v1")
	evMeta0 := []byte("ev-meta-0")
	evMeta1 := []byte("ev-meta-1")
	entryMeta0 := []byte("entry-meta-0")
	cpCursor := "cur-part-1"

	err := s.PersistAndCheckpoint(context.Background(), scope,
		[]OutboxEventInput{
			{Publication: pub0, Metadata: evMeta0},
			{Publication: pub1, Metadata: evMeta1},
		},
		&CheckpointUpdate{
			ConsumerID: "search-indexer",
			Partition:  shard,
			Cursor:     cpCursor,
			Metadata:   cpMeta,
			Processed: []CheckpointEntry{{
				Event:         pub0.Event,
				Changeset:     pub0.Changeset,
				PublicationID: pub0.ID,
				PortAcked:     true,
				Metadata:      entryMeta0,
			}},
			AckEvents: true,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	// Mutating caller slices must not affect persisted state.
	evMeta0[0] ^= 0xff
	cpMeta[0] ^= 0xff
	entryMeta0[0] ^= 0xff

	// Atomic rejection: a batch containing a conflict must leave partition unchanged.
	pub2 := testPublication(t, repo, 12, "p2", string(events[2]))
	pubConflict := testPublication(t, repo, 99, "conflict", string(events[1]))
	err = s.PersistAndCheckpoint(context.Background(), scope,
		[]OutboxEventInput{
			{Publication: pub2, Metadata: []byte("new")},
			{Publication: pubConflict, Metadata: []byte("bad")},
		},
		nil,
	)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on atomic batch, got %v", err)
	}
	if _, err := s.GetRecord(context.Background(), scope, events[2]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("partial event from failed batch leaked: %v", err)
	}

	// Reopen from disk and verify events, metadata, ack flags, and checkpoint survived.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenDurableOutbox(dir, opts, auth)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if done, err := reopened.RecoverTemps(context.Background()); err != nil || !done {
		t.Fatalf("reopen RecoverTemps: done=%v err=%v", done, err)
	}

	rec0, err := reopened.GetRecord(context.Background(), scope, events[0])
	if err != nil || !rec0.Acknowledged || string(rec0.Metadata) != "ev-meta-0" || rec0.Partition != shard {
		t.Fatalf("rec0 after reopen = %+v, %v", rec0, err)
	}
	rec1, err := reopened.GetRecord(context.Background(), scope, events[1])
	if err != nil || rec1.Acknowledged || string(rec1.Metadata) != "ev-meta-1" {
		t.Fatalf("rec1 after reopen = %+v, %v", rec1, err)
	}
	cp, err := reopened.GetCheckpoint(context.Background(), scope, "search-indexer", shard)
	if err != nil || cp.Cursor != cpCursor || string(cp.Metadata) != "consumer-state-v1" || len(cp.Entries) != 1 || !cp.Entries[0].PortAcked || string(cp.Entries[0].Metadata) != "entry-meta-0" {
		t.Fatalf("checkpoint after reopen = %+v, %v", cp, err)
	}
	// Mutating returned slices must not alias store state.
	rec0.Metadata[0] ^= 0xff
	cp.Metadata[0] ^= 0xff
	rec0Again, _ := reopened.GetRecord(context.Background(), scope, events[0])
	if string(rec0Again.Metadata) != "ev-meta-0" {
		t.Fatal("GetRecord aliased internal metadata")
	}
}

func TestDurableOutboxPaginationPermanentBindingAndReplay(t *testing.T) {
	auth := &stubOutboxAuth{}
	s, _ := openTestOutbox(t, auth, defaultOutboxOpts())
	repo := [16]byte{0x22}
	scope := Scope{Repository: repo, Principal: "svc", Session: "s1"}

	expected := make(map[EventID]Publication)
	for i := 0; i < 15; i++ {
		ev := EventID(fmt.Sprintf("ev-\x00-%02d-\xff", i))
		pub := testPublication(t, repo, byte(i+1), fmt.Sprintf("k%d", i), string(ev))
		expected[ev] = pub
		if _, err := s.PersistEvent(context.Background(), scope, OutboxEventInput{
			Publication: pub,
			Metadata:    []byte(fmt.Sprintf("m-%d", i)),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Paginate with Limit=4 while acknowledging delivered items mid-stream.
	seen := make(map[EventID]Publication)
	var prevShard uint8
	var prevRoute [32]byte
	var prevEv EventID
	first := true
	cursor := ""
	for {
		page, err := s.ListOutbox(context.Background(), scope, OutboxQuery{Cursor: cursor, Limit: 4})
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range page.Items {
			if _, dup := seen[item.ID]; dup {
				t.Fatalf("duplicate item %q across pages", item.ID)
			}
			seen[item.ID] = item.Publication
			route, shard, err := outboxRoute(repo, item.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !first {
				if shard < prevShard || (shard == prevShard && bytes.Compare(route[:], prevRoute[:]) < 0) {
					t.Fatal("outbox order not monotonic by (shard, route, event)")
				}
			}
			first = false
			prevShard, prevRoute, prevEv = shard, route, item.ID
			_ = prevEv
			// Ack every other item mid-pagination; keyset cursor must not skip items.
			if len(seen)%2 == 1 {
				if err := s.AckOutbox(context.Background(), scope, item.ID); err != nil {
					t.Fatal(err)
				}
			}
		}
		if page.NextCursor == "" {
			break
		}
		// Tampered or cross-repo cursor must reject.
		if _, err := s.ListOutbox(context.Background(), Scope{Repository: [16]byte{0x99}}, OutboxQuery{Cursor: page.NextCursor, Limit: 4}); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("cross-repo cursor got %v", err)
		}
		cursor = page.NextCursor
	}
	if len(seen) != len(expected) {
		t.Fatalf("paginated %d items, want %d", len(seen), len(expected))
	}

	// Ack all items and verify idempotent ack + permanent binding + replayability.
	for ev := range expected {
		if err := s.AckOutbox(context.Background(), scope, ev); err != nil {
			t.Fatal(err)
		}
		// Idempotent repeat ack.
		if err := s.AckOutbox(context.Background(), scope, ev); err != nil {
			t.Fatal(err)
		}
	}
	pending, err := s.ListOutbox(context.Background(), scope, OutboxQuery{Limit: 256})
	if err != nil || len(pending.Items) != 0 {
		t.Fatalf("expected 0 pending after ack, got %d (%v)", len(pending.Items), err)
	}
	for i := 0; i < 15; i++ {
		ev := EventID(fmt.Sprintf("ev-\x00-%02d-\xff", i))
		pub := expected[ev]
		rec, err := s.PersistEvent(context.Background(), scope, OutboxEventInput{
			Publication: pub,
			Metadata:    []byte(fmt.Sprintf("m-%d", i)),
		})
		if err != nil || !rec.Acknowledged {
			t.Fatalf("duplicate persist lost ack or failed: rec=%+v err=%v", rec, err)
		}
		// Reassigning an acknowledged EventID to another publication must fail ErrConflict.
		conflictPub := testPublication(t, repo, 200, "rebind", string(ev))
		if _, err := s.PersistEvent(context.Background(), scope, OutboxEventInput{Publication: conflictPub}); !errors.Is(err, ErrConflict) {
			t.Fatalf("rebind of acked event got %v, want ErrConflict", err)
		}
		// Replay via ListPartition(includeAcked=true) still sees the permanent event.
		shard, _ := OutboxPartition(repo, ev)
		replayed, err := s.ListPartition(context.Background(), scope, shard, true, OutboxQuery{Limit: 256})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, it := range replayed.Items {
			if it.ID == ev && it.Publication == pub {
				found = true
			}
		}
		if !found {
			t.Fatalf("acked event %q missing from partition replay", ev)
		}
	}
}

func TestOutboxConsumerDuplicateAndOutOfOrderSiblings(t *testing.T) {
	auth := &stubOutboxAuth{}
	s, dir := openTestOutbox(t, auth, defaultOutboxOpts())
	repo := [16]byte{0x33}
	scope := Scope{Repository: repo, Principal: "worker", Session: "s1"}

	// Create 3 sibling events in the SAME partition plus 2 in other partitions.
	sameShard, sameEvs := findEventsInSamePartition(repo, 3)
	pubA := testPublication(t, repo, 1, "a", string(sameEvs[0]))
	pubB := testPublication(t, repo, 2, "b", string(sameEvs[1]))
	pubC := testPublication(t, repo, 3, "c", string(sameEvs[2]))
	pubD := testPublication(t, repo, 4, "d", "sibling-other-1")
	pubE := testPublication(t, repo, 5, "e", "sibling-other-2")

	// Deliver out-of-order and with duplicates (both intra-page and cross-page).
	port := newStubOutboxPort()
	port.deliveries = []OutboxItem{
		{ID: pubC.Event, Publication: pubC}, // out-of-order: C before A
		{ID: pubC.Event, Publication: pubC}, // intra-page duplicate!
		{ID: pubE.Event, Publication: pubE},
		{ID: pubA.Event, Publication: pubA}, // A arrives after C
		{ID: pubD.Event, Publication: pubD},
		{ID: pubB.Event, Publication: pubB}, // B arrives last
	}

	consumer, err := NewOutboxConsumer(port, s, "derived-indexer")
	if err != nil {
		t.Fatal(err)
	}

	handled := make(map[EventID]int)
	res, err := consumer.ConsumeAll(context.Background(), scope, 2, 16, func(_ context.Context, item OutboxItem) ([]byte, error) {
		handled[item.ID]++
		return []byte("idx:" + string(item.ID)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Processed != 5 || res.Deduplicated != 1 || res.Acked != 5 {
		t.Fatalf("unexpected consume result: %+v", res)
	}
	for _, pub := range []Publication{pubA, pubB, pubC, pubD, pubE} {
		if handled[pub.Event] != 1 {
			t.Fatalf("event %q handled %d times, want 1", pub.Event, handled[pub.Event])
		}
	}

	// Simulate Port redelivering duplicates of already-acknowledged out-of-order siblings
	// after a process restart (new DurableOutbox + new OutboxConsumer).
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := OpenDurableOutbox(dir, defaultOutboxOpts(), auth)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if done, err := s2.RecoverTemps(context.Background()); err != nil || !done {
		t.Fatal(done, err)
	}
	port.mu.Lock()
	port.acked = make(map[string]int) // Reset port acks to force at-least-once redelivery!
	port.deliveries = []OutboxItem{
		{ID: pubB.Event, Publication: pubB},
		{ID: pubA.Event, Publication: pubA},
		{ID: pubC.Event, Publication: pubC},
	}
	port.mu.Unlock()

	consumer2, err := NewOutboxConsumer(port, s2, "derived-indexer")
	if err != nil {
		t.Fatal(err)
	}
	res2, err := consumer2.ConsumeAll(context.Background(), scope, 2, 8, func(_ context.Context, item OutboxItem) ([]byte, error) {
		handled[item.ID]++
		return nil, errors.New("handler must not be re-invoked for checkpointed duplicate")
	})
	if err != nil {
		t.Fatal(err)
	}
	if res2.Processed != 0 || res2.Deduplicated != 3 || res2.Acked != 3 {
		t.Fatalf("expected 3 deduplicated+acked redeliveries, got %+v", res2)
	}
	leftover, err := port.ListOutbox(context.Background(), scope, OutboxQuery{Limit: 10})
	if err != nil || len(leftover.Items) != 0 {
		t.Fatalf("redelivered items left unacked on port: %+v (%v)", leftover, err)
	}

	// Independent second consumer can still replay all persisted events in sameShard
	// without disturbing the original consumer's checkpoint.
	page, err := s2.ListPartition(context.Background(), scope, sameShard, true, OutboxQuery{Limit: 10})
	if err != nil || len(page.Items) != 3 {
		t.Fatalf("expected 3 replayable events in shard %d, got %+v (%v)", sameShard, page, err)
	}
	replayPort := newStubOutboxPort()
	replayPort.deliveries = page.Items
	replayConsumer, err := NewOutboxConsumer(replayPort, s2, "search-rebuild-v2")
	if err != nil {
		t.Fatal(err)
	}
	replayRes, err := replayConsumer.ConsumeAll(context.Background(), scope, 10, 4, func(_ context.Context, item OutboxItem) ([]byte, error) {
		return []byte("rebuilt:" + string(item.ID)), nil
	})
	if err != nil || replayRes.Processed != 3 || replayRes.Acked != 3 {
		t.Fatalf("independent replay consumer failed: res=%+v err=%v", replayRes, err)
	}
	origCP, err := s2.GetCheckpoint(context.Background(), scope, "derived-indexer", sameShard)
	if err != nil || len(origCP.Entries) != 3 {
		t.Fatalf("original consumer checkpoint disturbed by replay: %+v (%v)", origCP, err)
	}

	// Conflicting publication under an already-checkpointed EventID fails closed.
	badPub := testPublication(t, repo, 99, "bad", string(pubA.Event))
	port.mu.Lock()
	delete(port.acked, port.key(repo, badPub.Event))
	port.deliveries = []OutboxItem{{ID: badPub.Event, Publication: badPub}}
	port.mu.Unlock()
	if _, err := consumer2.ConsumePage(context.Background(), scope, OutboxQuery{Limit: 4}, func(context.Context, OutboxItem) ([]byte, error) {
		return nil, nil
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting sibling replay got %v, want ErrConflict", err)
	}
}

func TestOutboxConsumerCrashBeforeAndAfterPortAck(t *testing.T) {
	auth := &stubOutboxAuth{}
	s, dir := openTestOutbox(t, auth, defaultOutboxOpts())
	repo := [16]byte{0x44}
	scope := Scope{Repository: repo, Principal: "worker", Session: "s1"}

	pub1 := testPublication(t, repo, 1, "1", "evt-crash-1")
	pub2 := testPublication(t, repo, 2, "2", "evt-crash-2")
	port := newStubOutboxPort()
	port.deliveries = []OutboxItem{
		{ID: pub1.Event, Publication: pub1},
		{ID: pub2.Event, Publication: pub2},
	}
	// Inject AckOutbox failure on pub1 to simulate crash after durable local
	// checkpoint commit and before Port.AckOutbox completes.
	port.failAckOnce[pub1.Event] = ErrUnavailable

	c, err := NewOutboxConsumer(port, s, "relay-1")
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	_, err = c.ConsumePage(context.Background(), scope, OutboxQuery{Limit: 10}, func(_ context.Context, item OutboxItem) ([]byte, error) {
		calls++
		return []byte("done"), nil
	})
	if !errors.Is(err, ErrUnavailable) || calls != 1 {
		t.Fatalf("expected ErrUnavailable after 1 call, got err=%v calls=%d", err, calls)
	}

	// Reopen store after simulated crash.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := OpenDurableOutbox(dir, defaultOutboxOpts(), auth)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if done, err := s2.RecoverTemps(context.Background()); err != nil || !done {
		t.Fatal(done, err)
	}

	c2, err := NewOutboxConsumer(port, s2, "relay-1")
	if err != nil {
		t.Fatal(err)
	}
	processed, entry, err := c2.IsProcessed(context.Background(), scope, pub1.Event)
	if err != nil || !processed || entry.PortAcked {
		t.Fatalf("expected durable checkpoint with PortAcked=false, got processed=%v entry=%+v err=%v", processed, entry, err)
	}

	// ConsumeAll reconciles pub1's pending ack without re-running handler, then processes pub2.
	res, err := c2.ConsumeAll(context.Background(), scope, 10, 4, func(_ context.Context, item OutboxItem) ([]byte, error) {
		if item.ID == pub1.Event {
			t.Fatal("handler must not rerun for durably checkpointed pub1")
		}
		calls++
		return []byte("done-2"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Acked != 2 || res.Processed != 1 || calls != 2 {
		t.Fatalf("unexpected recovery result: res=%+v calls=%d", res, calls)
	}
	processed, entry, err = c2.IsProcessed(context.Background(), scope, pub1.Event)
	if err != nil || !processed || !entry.PortAcked {
		t.Fatalf("expected PortAcked=true after recovery, got processed=%v entry=%+v err=%v", processed, entry, err)
	}

	// Standalone checkpoint with PortAcked=false (without prior PersistEvent) reconciles cleanly.
	pub3 := testPublication(t, repo, 3, "3", "evt-crash-3")
	shard3, _ := OutboxPartition(repo, pub3.Event)
	if _, err := s2.CommitCheckpoint(context.Background(), scope, CheckpointUpdate{
		ConsumerID: "relay-1",
		Partition:  shard3,
		Processed: []CheckpointEntry{{
			Event:         pub3.Event,
			Changeset:     pub3.Changeset,
			PublicationID: pub3.ID,
			PortAcked:     false,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	reconciled, err := c2.ReconcilePendingAcks(context.Background(), scope, 10)
	if err != nil || reconciled != 1 {
		t.Fatalf("ReconcilePendingAcks got count=%d err=%v, want 1, nil", reconciled, err)
	}
	processed, entry, err = c2.IsProcessed(context.Background(), scope, pub3.Event)
	if err != nil || !processed || !entry.PortAcked {
		t.Fatalf("expected pub3 PortAcked=true after reconcile, got processed=%v entry=%+v err=%v", processed, entry, err)
	}
}

func TestDurableOutboxDiskFaultInjectionAndTamperDetection(t *testing.T) {
	auth := &stubOutboxAuth{}
	opts := defaultOutboxOpts()
	repo := [16]byte{0x55}
	scope := Scope{Repository: repo, Principal: "svc", Session: "s1"}
	pub1 := testPublication(t, repo, 1, "1", "evt-fault-1")
	pub2 := testPublication(t, repo, 2, "2", "evt-fault-2")

	// Seed pub1 cleanly.
	dir := filepath.Join(t.TempDir(), "outbox")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var failPoint string
	ops := outboxDiskOps{
		before: func(pt string) error {
			if pt == failPoint {
				return errors.New("injected disk fault")
			}
			return nil
		},
	}
	s, err := openDurableOutbox(dir, opts, auth, ops)
	if err != nil {
		t.Fatal(err)
	}
	if done, err := s.RecoverTemps(context.Background()); err != nil || !done {
		t.Fatal(done, err)
	}
	if _, err := s.PersistEvent(context.Background(), scope, OutboxEventInput{Publication: pub1, Metadata: []byte("m1")}); err != nil {
		t.Fatal(err)
	}
	if err := s.AckOutbox(context.Background(), scope, pub1.Event); err != nil {
		t.Fatal(err)
	}

	// Pre-rename faults leave existing acknowledged work intact and clean temp files.
	for _, pt := range []string{"write", "fileSync", "beforeRename"} {
		failPoint = pt
		if _, err := s.PersistEvent(context.Background(), scope, OutboxEventInput{Publication: pub2}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("fault at %s got %v, want ErrUnavailable", pt, err)
		}
		if errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("pre-rename fault at %s must not report ErrOutcomeUnknown: %v", pt, err)
		}
	}
	failPoint = ""

	// Post-rename fault (dirSync) must return ErrOutcomeUnknown while preserving committed data.
	shard2, _ := OutboxPartition(repo, pub2.Event)
	failPoint = "dirSync"
	_, err = s.PersistEvent(context.Background(), scope, OutboxEventInput{Publication: pub2, Metadata: []byte("m2")})
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("post-rename dirSync fault got %v, want ErrOutcomeUnknown", err)
	}
	failPoint = ""
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen and verify both pub1 (acknowledged) and pub2 (renamed) survived.
	s2, err := OpenDurableOutbox(dir, opts, auth)
	if err != nil {
		t.Fatal(err)
	}
	if done, err := s2.RecoverTemps(context.Background()); err != nil || !done {
		t.Fatal(done, err)
	}
	r1, err := s2.GetRecord(context.Background(), scope, pub1.Event)
	if err != nil || !r1.Acknowledged {
		t.Fatalf("pub1 ack lost across fault: %+v, %v", r1, err)
	}
	r2, err := s2.GetRecord(context.Background(), scope, pub2.Event)
	if err != nil || string(r2.Metadata) != "m2" || r2.Partition != shard2 {
		t.Fatalf("pub2 after rename fault: %+v, %v", r2, err)
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}

	// Flipping one byte in partition file must fail closed with ErrCorruptData.
	partPath := filepath.Join(dir, "partitions", outboxPartitionFile(shard2, repo))
	raw, err := os.ReadFile(partPath)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(partPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	s3, err := OpenDurableOutbox(dir, opts, auth)
	if err != nil {
		t.Fatal(err)
	}
	defer s3.Close()
	if done, err := s3.RecoverTemps(context.Background()); err != nil || !done {
		t.Fatal(done, err)
	}
	if _, err := s3.GetRecord(context.Background(), scope, pub2.Event); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("tampered partition file got %v, want ErrCorruptData", err)
	}
}

func TestDurableOutboxBoundsAndCancellation(t *testing.T) {
	auth := &stubOutboxAuth{}
	opts := defaultOutboxOpts()
	opts.MaxEventsPerPartition = 2
	opts.MaxConsumersPerPartition = 1
	opts.MaxMetadataBytes = 8
	s, _ := openTestOutbox(t, auth, opts)
	repo := [16]byte{0x77}
	scope := Scope{Repository: repo, Principal: "svc", Session: "s1"}

	shard, evs := findEventsInSamePartition(repo, 3)
	pub0 := testPublication(t, repo, 1, "b0", string(evs[0]))
	pub1 := testPublication(t, repo, 2, "b1", string(evs[1]))
	pub2 := testPublication(t, repo, 3, "b2", string(evs[2]))

	// Metadata cap enforced before writing.
	if _, err := s.PersistEvent(context.Background(), scope, OutboxEventInput{
		Publication: pub0,
		Metadata:    []byte("012345678"),
	}); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("oversize metadata got %v, want ErrResourceExhausted", err)
	}
	if _, err := s.PersistEvent(context.Background(), scope, OutboxEventInput{Publication: pub0, Metadata: []byte("ok")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PersistEvent(context.Background(), scope, OutboxEventInput{Publication: pub1, Metadata: []byte("ok")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PersistEvent(context.Background(), scope, OutboxEventInput{Publication: pub2, Metadata: []byte("ok")}); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("partition event cap got %v, want ErrResourceExhausted", err)
	}

	// Consumer cap enforced.
	if _, err := s.CommitCheckpoint(context.Background(), scope, CheckpointUpdate{ConsumerID: "c1", Partition: shard}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitCheckpoint(context.Background(), scope, CheckpointUpdate{ConsumerID: "c2", Partition: shard}); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("consumer cap got %v, want ErrResourceExhausted", err)
	}

	// Canceled context fails with context.Canceled without writing.
	canceled, stop := context.WithCancel(context.Background())
	stop()
	if err := s.AckOutbox(canceled, scope, pub0.Event); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled AckOutbox got %v, want context.Canceled", err)
	}
	rec0, err := s.GetRecord(context.Background(), scope, pub0.Event)
	if err != nil || rec0.Acknowledged {
		t.Fatalf("canceled AckOutbox mutated state: %+v (%v)", rec0, err)
	}
}

func TestDurableOutboxConcurrentPartitionsRace(t *testing.T) {
	auth := &stubOutboxAuth{}
	s, dir := openTestOutbox(t, auth, defaultOutboxOpts())
	repo := [16]byte{0x66}
	scope := Scope{Repository: repo, Principal: "svc", Session: "s1"}

	const workers = 8
	const perWorker = 8
	var wg sync.WaitGroup
	var errCount atomic.Int64

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				tag := byte(worker*perWorker + i + 1)
				ev := EventID(fmt.Sprintf("concurrent-%d-%d", worker, i))
				pub := testPublication(t, repo, tag, fmt.Sprintf("w%d", worker), string(ev))
				if _, err := s.PersistEvent(context.Background(), scope, OutboxEventInput{
					Publication: pub,
					Metadata:    []byte{tag},
				}); err != nil {
					errCount.Add(1)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	if errCount.Load() != 0 {
		t.Fatalf("concurrent PersistEvent errors: %d", errCount.Load())
	}

	consumer, err := NewOutboxConsumer(durableOutboxPort{stubOutboxPort: newStubOutboxPort(), outbox: s}, s, "concurrent-consumer")
	if err != nil {
		t.Fatal(err)
	}
	var handled atomic.Int64
	res, err := consumer.ConsumeAll(context.Background(), scope, 7, 32, func(_ context.Context, item OutboxItem) ([]byte, error) {
		handled.Add(1)
		return []byte("ok"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Processed != workers*perWorker || res.Acked != workers*perWorker || handled.Load() != workers*perWorker {
		t.Fatalf("unexpected concurrent consume result: %+v handled=%d", res, handled.Load())
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := OpenDurableOutbox(dir, defaultOutboxOpts(), auth)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if done, err := s2.RecoverTemps(context.Background()); err != nil || !done {
		t.Fatal(done, err)
	}
	pending, err := s2.ListOutbox(context.Background(), scope, OutboxQuery{Limit: 256})
	if err != nil || len(pending.Items) != 0 {
		t.Fatalf("expected 0 pending items after reopen, got %d (%v)", len(pending.Items), err)
	}
}

func TestDurableOutboxPerOpAuthCheckpointConflictAndFlockContention(t *testing.T) {
	auth := &stubOutboxAuth{denyOp: make(map[string]error)}
	s, dir := openTestOutbox(t, auth, defaultOutboxOpts())
	repo := [16]byte{0x88}
	scope := Scope{Repository: repo, Principal: "svc", Session: "s1"}

	// Finding 4: second concurrent OpenDurableOutbox on same directory must fail closed.
	if _, err := OpenDurableOutbox(dir, defaultOutboxOpts(), auth); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("concurrent open got %v, want ErrUnavailable", err)
	}

	pub := testPublication(t, repo, 1, "auth", "evt-auth-1")
	shard, _ := OutboxPartition(repo, pub.Event)
	if _, err := s.PersistEvent(context.Background(), scope, OutboxEventInput{Publication: pub, Metadata: []byte("m")}); err != nil {
		t.Fatal(err)
	}

	// Finding 1: PersistAndCheckpoint must independently authorize OutboxOpPublish and OutboxOpAck.
	pub2 := testPublication(t, repo, 2, "auth2", "evt-auth-2")
	shard2, _ := OutboxPartition(repo, pub2.Event)
	auth.mu.Lock()
	auth.denyOp[OutboxOpPublish] = ErrPermissionDenied
	auth.mu.Unlock()
	if err := s.PersistAndCheckpoint(context.Background(), scope,
		[]OutboxEventInput{{Publication: pub2}},
		&CheckpointUpdate{ConsumerID: "c1", Partition: shard2},
	); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("PersistAndCheckpoint without OutboxOpPublish got %v, want ErrPermissionDenied", err)
	}
	auth.mu.Lock()
	delete(auth.denyOp, OutboxOpPublish)
	auth.denyOp[OutboxOpAck] = ErrPermissionDenied
	auth.mu.Unlock()
	if err := s.PersistAndCheckpoint(context.Background(), scope,
		[]OutboxEventInput{{Publication: pub2}},
		&CheckpointUpdate{
			ConsumerID: "c1",
			Partition:  shard2,
			Processed:  []CheckpointEntry{{Event: pub2.Event, Changeset: pub2.Changeset, PublicationID: pub2.ID, PortAcked: true}},
			AckEvents:  true,
		},
	); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("PersistAndCheckpoint(AckEvents=true) without OutboxOpAck got %v, want ErrPermissionDenied", err)
	}
	if _, err := s.CommitCheckpoint(context.Background(), scope, CheckpointUpdate{
		ConsumerID: "c1",
		Partition:  shard,
		Processed:  []CheckpointEntry{{Event: pub.Event, Changeset: pub.Changeset, PublicationID: pub.ID, PortAcked: true}},
		AckEvents:  true,
	}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("CommitCheckpoint(AckEvents=true) without OutboxOpAck got %v, want ErrPermissionDenied", err)
	}
	auth.mu.Lock()
	delete(auth.denyOp, OutboxOpAck)
	auth.mu.Unlock()

	// Finding 3: CommitCheckpoint with AckEvents=false must still reject conflicting (Changeset, PublicationID) against st.events.
	conflictPub := testPublication(t, repo, 99, "conflict", string(pub.Event))
	if _, err := s.CommitCheckpoint(context.Background(), scope, CheckpointUpdate{
		ConsumerID: "c1",
		Partition:  shard,
		Processed:  []CheckpointEntry{{Event: pub.Event, Changeset: conflictPub.Changeset, PublicationID: conflictPub.ID}},
		AckEvents:  false,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CommitCheckpoint(AckEvents=false) conflicting binding got %v, want ErrConflict", err)
	}

	// Finding 3 (decodePartitionState): contradictory event/checkpoint state with valid SHA-256 fails ErrCorruptData.
	badState := &partitionState{
		shard: shard,
		repo:  repo,
		events: []storedEvent{{
			route:     func() [32]byte { r, _, _ := outboxRoute(repo, pub.Event); return r }(),
			event:     pub.Event,
			changeset: pub.Changeset,
			pubID:     pub.ID,
		}},
		checkpoints: []storedCheckpoint{{
			consumerID: "c1",
			entries: []storedCheckpointEntry{{
				event:     pub.Event,
				changeset: conflictPub.Changeset,
				pubID:     conflictPub.ID,
			}},
		}},
	}
	encoded, err := encodePartitionState(badState, defaultOutboxOpts())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodePartitionState(encoded, repo, shard, defaultOutboxOpts()); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("contradictory partition decode got %v, want ErrCorruptData", err)
	}

	// Releasing flock on Close allows reopening the same directory.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := OpenDurableOutbox(dir, defaultOutboxOpts(), auth)
	if err != nil {
		t.Fatalf("reopen after Close failed: %v", err)
	}
	_ = s2.Close()
}
