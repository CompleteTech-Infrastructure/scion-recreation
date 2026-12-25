package changesets

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

type storedMutation struct {
	req    metadata.PublishRequest
	status metadata.PublicationStatus
}

// fakePublicationStore models an atomic metadata publication & idempotency ledger
// with scriptable post-commit ambiguity and failure injection for COM-03 tests.
type fakePublicationStore struct {
	mu          sync.Mutex
	mutations   map[string]storedMutation
	byChangeset map[model.ChangesetID]metadata.Publication
	byEvent     map[metadata.EventID]model.ChangesetID
	outbox      []metadata.Publication
	pubSeq      int

	publishCalls int
	statusCalls  int

	// Fault injection hooks (invoked with mu held or outside as noted).
	onPublish func(attempt int, req metadata.PublishRequest) (commitFirst bool, retErr error, wait time.Duration)
	onStatus  func(call int, key string) (override *metadata.PublicationStatus, retErr error)
}

func newFakePublicationStore() *fakePublicationStore {
	return &fakePublicationStore{
		mutations:   make(map[string]storedMutation),
		byChangeset: make(map[model.ChangesetID]metadata.Publication),
		byEvent:     make(map[metadata.EventID]model.ChangesetID),
	}
}

func (f *fakePublicationStore) commitLocked(scope metadata.Scope, req metadata.PublishRequest) (metadata.Publication, error) {
	if err := req.Validate(scope); err != nil {
		return metadata.Publication{}, err
	}
	if _, err := metadata.NewPublicationIntent(context.Background(), scope, req); err != nil {
		return metadata.Publication{}, err
	}
	if prev, ok := f.mutations[req.Mutation.Key]; ok {
		if err := metadata.CheckReplay(prev.req.Mutation, req.Mutation); err != nil {
			return metadata.Publication{}, err
		}
		if prev.status.State == metadata.WriteCommitted {
			return prev.status.Result, nil
		}
		if prev.status.State == metadata.WriteFailed {
			return metadata.Publication{}, prev.status.Failure
		}
	}
	if existing, ok := f.byChangeset[req.ID]; ok {
		f.mutations[req.Mutation.Key] = storedMutation{
			req:    req,
			status: metadata.PublicationStatus{State: metadata.WriteCommitted, Result: existing},
		}
		return existing, nil
	}
	if boundID, ok := f.byEvent[req.Event]; ok && boundID != req.ID {
		return metadata.Publication{}, metadata.ErrConflict
	}
	f.pubSeq++
	pub := metadata.Publication{
		Repository: scope.Repository,
		Changeset:  req.ID,
		ID:         metadata.PublicationID(fmt.Sprintf("pub-%d", f.pubSeq)),
		Event:      req.Event,
	}
	f.byChangeset[req.ID] = pub
	f.byEvent[req.Event] = req.ID
	f.outbox = append(f.outbox, pub)
	f.mutations[req.Mutation.Key] = storedMutation{
		req:    req,
		status: metadata.PublicationStatus{State: metadata.WriteCommitted, Result: pub},
	}
	return pub, nil
}

func (f *fakePublicationStore) Publish(ctx context.Context, scope metadata.Scope, req metadata.PublishRequest) (metadata.Publication, error) {
	if err := ctx.Err(); err != nil {
		return metadata.Publication{}, err
	}
	f.mu.Lock()
	f.publishCalls++
	call := f.publishCalls
	hook := f.onPublish
	f.mu.Unlock()

	if hook != nil {
		commitFirst, retErr, wait := hook(call, req)
		if commitFirst {
			f.mu.Lock()
			_, cerr := f.commitLocked(scope, req)
			f.mu.Unlock()
			if cerr != nil {
				return metadata.Publication{}, cerr
			}
		}
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
				return metadata.Publication{}, ctx.Err()
			}
			t.Stop()
		}
		if retErr != nil {
			return metadata.Publication{}, retErr
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return metadata.Publication{}, err
	}
	return f.commitLocked(scope, req)
}

func (f *fakePublicationStore) GetPublicationStatus(ctx context.Context, _ metadata.Scope, key string) (metadata.PublicationStatus, error) {
	if err := ctx.Err(); err != nil {
		return metadata.PublicationStatus{}, err
	}
	f.mu.Lock()
	f.statusCalls++
	call := f.statusCalls
	hook := f.onStatus
	rec, ok := f.mutations[key]
	f.mu.Unlock()

	if hook != nil {
		override, retErr := hook(call, key)
		if retErr != nil {
			return metadata.PublicationStatus{}, retErr
		}
		if override != nil {
			return *override, nil
		}
	}
	if !ok {
		return metadata.PublicationStatus{}, metadata.ErrNotFound
	}
	return rec.status, nil
}

func testChangeset(t *testing.T, repo [16]byte, msg string) model.Changeset {
	t.Helper()
	author, err := model.NewMetadata([]byte("com03-author"), 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	op := edit(t, "dir/file.txt", model.SetRegular)
	cs, err := model.NewChangeset(model.ChangesetInput{
		RepoID:     repo,
		Author:     author,
		Message:    []byte(msg),
		Operations: []model.Operation{op},
	})
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func defaultRecoveryOpts() RecoveryOptions {
	return RecoveryOptions{
		MaxAttempts: 4,
		MaxDuration: 5 * time.Second,
	}
}

func TestPublishWithRecoveryReplayAndTimeoutAfterCommit(t *testing.T) {
	repo := [16]byte{0x11}
	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "sess-1"}
	csA := testChangeset(t, repo, "payload-A")

	t.Run("exact_key_replay_has_no_duplicate_effect", func(t *testing.T) {
		store := newFakePublicationStore()
		pub1, err := PublishWithRecovery(context.Background(), store, scope, "key-1", "evt-1", csA, defaultRecoveryOpts())
		if err != nil {
			t.Fatalf("initial publish failed: %v", err)
		}
		pub2, err := PublishWithRecovery(context.Background(), store, scope, "key-1", "evt-1", csA, defaultRecoveryOpts())
		if err != nil {
			t.Fatalf("replay publish failed: %v", err)
		}
		if pub1 != pub2 {
			t.Fatalf("replay returned different outcome: %+v vs %+v", pub1, pub2)
		}
		if len(store.outbox) != 1 || store.pubSeq != 1 {
			t.Fatalf("expected 1 logical publication, got outbox=%d pubSeq=%d", len(store.outbox), store.pubSeq)
		}
	})

	t.Run("timeout_after_commit_recovers_via_status", func(t *testing.T) {
		store := newFakePublicationStore()
		store.onPublish = func(attempt int, _ metadata.PublishRequest) (bool, error, time.Duration) {
			if attempt == 1 {
				// Commit succeeded on backend, then response was lost / outcome unknown.
				return true, errors.Join(metadata.ErrOutcomeUnknown, metadata.ErrDeadlineExceeded), 0
			}
			return false, errors.New("unexpected second Publish when status already committed"), 0
		}
		pub, err := PublishWithRecovery(context.Background(), store, scope, "key-tac", "evt-tac", csA, defaultRecoveryOpts())
		if err != nil {
			t.Fatalf("timeout-after-commit recovery failed: %v", err)
		}
		if pub.Event != "evt-tac" || pub.ID != "pub-1" || store.publishCalls != 1 || store.statusCalls != 1 {
			t.Fatalf("unexpected recovery result: pub=%+v pubCalls=%d statusCalls=%d", pub, store.publishCalls, store.statusCalls)
		}
		if len(store.outbox) != 1 {
			t.Fatalf("duplicate logical effect: outbox=%d", len(store.outbox))
		}
	})

	t.Run("attempt_deadline_after_commit_recovers_in_same_call", func(t *testing.T) {
		store := newFakePublicationStore()
		store.onPublish = func(attempt int, _ metadata.PublishRequest) (bool, error, time.Duration) {
			if attempt == 1 {
				return true, nil, 500 * time.Millisecond
			}
			return false, nil, 0
		}
		opts := RecoveryOptions{
			MaxAttempts:    3,
			MaxDuration:    5 * time.Second,
			AttemptTimeout: 30 * time.Millisecond,
		}
		pub, err := PublishWithRecovery(context.Background(), store, scope, "key-attempt-to", "evt-attempt-to", csA, opts)
		if err != nil {
			t.Fatalf("attempt-timeout recovery failed: %v", err)
		}
		if pub.Event != "evt-attempt-to" || store.publishCalls != 1 || store.statusCalls != 1 || len(store.outbox) != 1 {
			t.Fatalf("unexpected attempt recovery: pub=%+v pubCalls=%d statusCalls=%d outbox=%d", pub, store.publishCalls, store.statusCalls, len(store.outbox))
		}
	})

	t.Run("outer_timeout_after_commit_recovers_via_RecoverPublication", func(t *testing.T) {
		store := newFakePublicationStore()
		store.onPublish = func(attempt int, _ metadata.PublishRequest) (bool, error, time.Duration) {
			if attempt == 1 {
				return true, nil, 500 * time.Millisecond
			}
			return false, nil, 0
		}
		shortCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		pub, err := PublishWithRecovery(shortCtx, store, scope, "key-outer", "evt-outer", csA, defaultRecoveryOpts())
		if err == nil || !errors.Is(err, metadata.ErrOutcomeUnknown) || pub != (metadata.Publication{}) {
			t.Fatalf("expected ErrOutcomeUnknown on outer deadline, got pub=%+v err=%v", pub, err)
		}
		store.onPublish = func(int, metadata.PublishRequest) (bool, error, time.Duration) {
			t.Fatal("RecoverPublication should resolve WriteCommitted without re-issuing Publish")
			return false, nil, 0
		}
		recovered, err := RecoverPublication(context.Background(), store, scope, "key-outer", "evt-outer", csA, defaultRecoveryOpts())
		if err != nil {
			t.Fatalf("RecoverPublication failed: %v", err)
		}
		if recovered.Event != "evt-outer" || recovered.ID != "pub-1" || len(store.outbox) != 1 {
			t.Fatalf("unexpected recovered publication: %+v outbox=%d", recovered, len(store.outbox))
		}
	})

	t.Run("pending_and_not_found_retry_to_commit_without_duplicates", func(t *testing.T) {
		store := newFakePublicationStore()
		store.onPublish = func(attempt int, _ metadata.PublishRequest) (bool, error, time.Duration) {
			if attempt == 1 {
				return false, metadata.ErrUnavailable, 0
			}
			if attempt == 2 {
				return false, metadata.ErrOutcomeUnknown, 0
			}
			return false, nil, 0
		}
		store.onStatus = func(call int, _ string) (*metadata.PublicationStatus, error) {
			if call == 1 {
				return nil, metadata.ErrNotFound
			}
			if call == 2 {
				st := metadata.PublicationStatus{State: metadata.WritePending}
				return &st, nil
			}
			return nil, nil
		}
		opts := RecoveryOptions{MaxAttempts: 4, MaxDuration: 5 * time.Second, Backoff: time.Millisecond}
		pub, err := PublishWithRecovery(context.Background(), store, scope, "key-retry", "evt-retry", csA, opts)
		if err != nil {
			t.Fatalf("retry recovery failed: %v", err)
		}
		if pub.Event != "evt-retry" || store.publishCalls != 3 || len(store.outbox) != 1 {
			t.Fatalf("unexpected retry counts: pub=%+v calls=%d outbox=%d", pub, store.publishCalls, len(store.outbox))
		}
	})

	t.Run("content_dedup_timeout_after_commit_recovers_original_event", func(t *testing.T) {
		store := newFakePublicationStore()
		orig, err := PublishWithRecovery(context.Background(), store, scope, "key-orig", "evt-orig", csA, defaultRecoveryOpts())
		if err != nil {
			t.Fatal(err)
		}
		store.onPublish = func(attempt int, _ metadata.PublishRequest) (bool, error, time.Duration) {
			if attempt == 2 {
				return true, metadata.ErrOutcomeUnknown, 0
			}
			return false, nil, 0
		}
		deduped, err := PublishWithRecovery(context.Background(), store, scope, "key-dedup", "evt-dedup", csA, defaultRecoveryOpts())
		if err != nil {
			t.Fatalf("content-dedup recovery failed: %v", err)
		}
		if deduped != orig || len(store.outbox) != 1 {
			t.Fatalf("expected original publication %+v, got %+v outbox=%d", orig, deduped, len(store.outbox))
		}
	})
}

func TestKeyReuseConflictAndPermanentFailures(t *testing.T) {
	repo := [16]byte{0x22}
	scope := metadata.Scope{Repository: repo, Principal: "bob", Session: "sess-2"}
	csA := testChangeset(t, repo, "payload-A")
	csB := testChangeset(t, repo, "payload-B")

	t.Run("reusing_key_for_different_payload_fails_with_conflict", func(t *testing.T) {
		store := newFakePublicationStore()
		orig, err := PublishWithRecovery(context.Background(), store, scope, "shared-key", "evt-A", csA, defaultRecoveryOpts())
		if err != nil {
			t.Fatal(err)
		}
		got, err := PublishWithRecovery(context.Background(), store, scope, "shared-key", "evt-A", csB, defaultRecoveryOpts())
		if !errors.Is(err, metadata.ErrConflict) || got != (metadata.Publication{}) {
			t.Fatalf("expected ErrConflict on payload reuse, got pub=%+v err=%v", got, err)
		}
		if err.Error() != "changeset validation failed" {
			t.Fatalf("unexpected error text: %q", err.Error())
		}
		if len(store.outbox) != 1 || store.outbox[0] != orig {
			t.Fatalf("duplicate or altered outbox on conflict: %+v", store.outbox)
		}
	})

	t.Run("reusing_key_for_different_event_fails_with_conflict", func(t *testing.T) {
		store := newFakePublicationStore()
		if _, err := PublishWithRecovery(context.Background(), store, scope, "shared-key", "evt-A", csA, defaultRecoveryOpts()); err != nil {
			t.Fatal(err)
		}
		got, err := PublishWithRecovery(context.Background(), store, scope, "shared-key", "evt-B", csA, defaultRecoveryOpts())
		if !errors.Is(err, metadata.ErrConflict) || got != (metadata.Publication{}) {
			t.Fatalf("expected ErrConflict on event mismatch, got pub=%+v err=%v", got, err)
		}
		// RecoverPublication must also detect event mismatch via Publish RequestDigest.
		recGot, recErr := RecoverPublication(context.Background(), store, scope, "shared-key", "evt-B", csA, defaultRecoveryOpts())
		if !errors.Is(recErr, metadata.ErrConflict) || recGot != (metadata.Publication{}) {
			t.Fatalf("expected ErrConflict from RecoverPublication on event mismatch, got pub=%+v err=%v", recGot, recErr)
		}
	})

	t.Run("recover_publication_rejects_key_committed_to_other_payload_without_calling_publish", func(t *testing.T) {
		store := newFakePublicationStore()
		if _, err := PublishWithRecovery(context.Background(), store, scope, "shared-key", "evt-A", csA, defaultRecoveryOpts()); err != nil {
			t.Fatal(err)
		}
		callsBefore := store.publishCalls
		got, err := RecoverPublication(context.Background(), store, scope, "shared-key", "evt-A", csB, defaultRecoveryOpts())
		if !errors.Is(err, metadata.ErrConflict) || got != (metadata.Publication{}) {
			t.Fatalf("expected ErrConflict, got pub=%+v err=%v", got, err)
		}
		if store.publishCalls != callsBefore {
			t.Fatalf("expected zero extra Publish calls on committed changeset mismatch, got %d", store.publishCalls-callsBefore)
		}
	})

	t.Run("ambiguous_timeout_then_key_reuse_with_other_payload_fails_conflict", func(t *testing.T) {
		store := newFakePublicationStore()
		store.onPublish = func(attempt int, _ metadata.PublishRequest) (bool, error, time.Duration) {
			if attempt == 1 {
				return true, metadata.ErrOutcomeUnknown, 0
			}
			return false, nil, 0
		}
		// First call commits A, then times out/disconnects before client learns outcome.
		_, err := PublishWithRecovery(context.Background(), store, scope, "shared-key", "evt-A", csA, RecoveryOptions{MaxAttempts: 1, MaxDuration: time.Second})
		// Note: attempt 1 committed csA and GetPublicationStatus recovered it!
		if err != nil {
			t.Fatalf("expected recovery on attempt 1 status check: %v", err)
		}
		// Reusing shared-key for csB must fail with ErrConflict and never create csB publication.
		got, err := PublishWithRecovery(context.Background(), store, scope, "shared-key", "evt-B", csB, defaultRecoveryOpts())
		if !errors.Is(err, metadata.ErrConflict) || got != (metadata.Publication{}) || len(store.outbox) != 1 {
			t.Fatalf("expected conflict without duplicate effects: pub=%+v err=%v outbox=%d", got, err, len(store.outbox))
		}
	})

	t.Run("exhausted_ambiguous_retries_preserve_ErrOutcomeUnknown", func(t *testing.T) {
		store := newFakePublicationStore()
		store.onPublish = func(int, metadata.PublishRequest) (bool, error, time.Duration) {
			return false, metadata.ErrOutcomeUnknown, 0
		}
		store.onStatus = func(int, string) (*metadata.PublicationStatus, error) {
			st := metadata.PublicationStatus{State: metadata.WriteUnknown}
			return &st, nil
		}
		got, err := PublishWithRecovery(context.Background(), store, scope, "stuck-key", "evt-stuck", csA, RecoveryOptions{MaxAttempts: 3, MaxDuration: time.Second})
		if !errors.Is(err, metadata.ErrOutcomeUnknown) || got != (metadata.Publication{}) {
			t.Fatalf("expected ErrOutcomeUnknown, got pub=%+v err=%v", got, err)
		}
		if store.publishCalls != 3 || store.statusCalls != 3 {
			t.Fatalf("expected 3 publish and 3 status calls, got %d/%d", store.publishCalls, store.statusCalls)
		}
	})

	t.Run("permanent_write_failed_status_stops_retrying", func(t *testing.T) {
		store := newFakePublicationStore()
		store.onPublish = func(attempt int, _ metadata.PublishRequest) (bool, error, time.Duration) {
			if attempt == 1 {
				return false, metadata.ErrOutcomeUnknown, 0
			}
			t.Fatal("should not retry after permanent WriteFailed status")
			return false, nil, 0
		}
		store.onStatus = func(int, string) (*metadata.PublicationStatus, error) {
			st := metadata.PublicationStatus{State: metadata.WriteFailed, Failure: metadata.ErrPermissionDenied}
			return &st, nil
		}
		got, err := PublishWithRecovery(context.Background(), store, scope, "perm-fail", "evt-fail", csA, defaultRecoveryOpts())
		if !errors.Is(err, metadata.ErrPermissionDenied) || got != (metadata.Publication{}) {
			t.Fatalf("expected ErrPermissionDenied, got pub=%+v err=%v", got, err)
		}
	})

	t.Run("corrupt_status_or_result_fails_closed", func(t *testing.T) {
		store := newFakePublicationStore()
		store.onPublish = func(int, metadata.PublishRequest) (bool, error, time.Duration) {
			return false, metadata.ErrOutcomeUnknown, 0
		}
		store.onStatus = func(int, string) (*metadata.PublicationStatus, error) {
			st := metadata.PublicationStatus{
				State: metadata.WriteCommitted,
				Result: metadata.Publication{
					Repository: [16]byte{0xff}, // wrong repository
					Changeset:  parentID(1),
					ID:         "pub-corrupt",
					Event:      "evt-corrupt",
				},
			}
			return &st, nil
		}
		got, err := PublishWithRecovery(context.Background(), store, scope, "corrupt-key", "evt-corrupt", csA, defaultRecoveryOpts())
		if !errors.Is(err, metadata.ErrCorruptData) || got != (metadata.Publication{}) {
			t.Fatalf("expected ErrCorruptData, got pub=%+v err=%v", got, err)
		}
	})

	t.Run("outer_context_cancel_or_deadline_during_status_preserves_ErrOutcomeUnknown", func(t *testing.T) {
		for _, mode := range []string{"cancel", "deadline"} {
			t.Run(mode, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				if mode == "deadline" {
					ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
				}
				defer cancel()

				store := newFakePublicationStore()
				store.onPublish = func(int, metadata.PublishRequest) (bool, error, time.Duration) {
					return false, metadata.ErrOutcomeUnknown, 0
				}
				store.onStatus = func(int, string) (*metadata.PublicationStatus, error) {
					if mode == "cancel" {
						cancel()
						return nil, context.Canceled
					}
					time.Sleep(40 * time.Millisecond)
					return nil, context.DeadlineExceeded
				}
				got, err := PublishWithRecovery(ctx, store, scope, "status-ctx-"+mode, metadata.EventID("evt-status-"+mode), csA, defaultRecoveryOpts())
				if !errors.Is(err, metadata.ErrOutcomeUnknown) || got != (metadata.Publication{}) {
					t.Fatalf("PublishWithRecovery dropped ErrOutcomeUnknown during status %s: pub=%+v err=%v", mode, got, err)
				}

				recCtx, recCancel := context.WithCancel(context.Background())
				if mode == "deadline" {
					recCtx, recCancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
				}
				defer recCancel()
				store.onStatus = func(int, string) (*metadata.PublicationStatus, error) {
					if mode == "cancel" {
						recCancel()
						return nil, context.Canceled
					}
					time.Sleep(40 * time.Millisecond)
					return nil, context.DeadlineExceeded
				}
				recGot, recErr := RecoverPublication(recCtx, store, scope, "status-ctx-"+mode, metadata.EventID("evt-status-"+mode), csA, defaultRecoveryOpts())
				if !errors.Is(recErr, metadata.ErrOutcomeUnknown) || recGot != (metadata.Publication{}) {
					t.Fatalf("RecoverPublication dropped ErrOutcomeUnknown during status %s: pub=%+v err=%v", mode, recGot, recErr)
				}
			})
		}
	})
}

func TestValidateAndPublishWithRecoveryAndValidationBounds(t *testing.T) {
	repo := [16]byte{0x33}
	scope := metadata.Scope{Repository: repo, Principal: "carol", Session: "sess-3"}
	_, in, budget := fixture()
	in.RepoID = repo
	in.Operations = []model.Operation{edit(t, "a/b", model.SetRegular)}
	ports := noCalls(t)
	ports.Trees = treeFake(func(context.Context, metadata.Scope, TreeInput, TreeBudget) error { return nil })

	store := newFakePublicationStore()
	cs, pub, err := ValidateAndPublishWithRecovery(context.Background(), scope, in, BaseExpectation{Mode: BaseRoot}, budget, ports, store, "vp-1", "evt-vp-1", defaultRecoveryOpts())
	if err != nil || cs.Validate() != nil || pub.Event != "evt-vp-1" || len(store.outbox) != 1 {
		t.Fatalf("ValidateAndPublishWithRecovery failed: pub=%+v err=%v", pub, err)
	}

	// Validation failure (SET ancestor conflict) must never touch store.
	badIn := in
	badIn.Operations = []model.Operation{edit(t, "a", model.SetRegular), edit(t, "a/b", model.SetRegular)}
	badCS, badPub, badErr := ValidateAndPublishWithRecovery(context.Background(), scope, badIn, BaseExpectation{Mode: BaseRoot}, budget, ports, store, "vp-bad", "evt-vp-bad", defaultRecoveryOpts())
	if !errors.Is(badErr, metadata.ErrInvalidArgument) || badCS.Validate() == nil || badPub != (metadata.Publication{}) {
		t.Fatalf("expected validation error, got pub=%+v err=%v", badPub, badErr)
	}
	if store.publishCalls != 1 || store.statusCalls != 0 {
		t.Fatalf("validation failure invoked store: pubCalls=%d statusCalls=%d", store.publishCalls, store.statusCalls)
	}

	// Invalid arguments / typed-nil store / bounds checks.
	var typedNilStore *fakePublicationStore
	validCS := testChangeset(t, repo, "valid")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := PublishWithRecovery(nil, store, scope, "k", "e", validCS, defaultRecoveryOpts()); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("nil ctx: %v", err)
	}
	if _, err := PublishWithRecovery(canceled, store, scope, "k", "e", validCS, defaultRecoveryOpts()); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx: %v", err)
	}
	if _, err := PublishWithRecovery(context.Background(), typedNilStore, scope, "k", "e", validCS, defaultRecoveryOpts()); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("typed nil store: %v", err)
	}
	if _, err := PublishWithRecovery(context.Background(), store, scope, "", "e", validCS, defaultRecoveryOpts()); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("empty key: %v", err)
	}
	if _, err := PublishWithRecovery(context.Background(), store, scope, string(make([]byte, metadata.MaxMutationKeyBytes+1)), "e", validCS, defaultRecoveryOpts()); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("oversized key: %v", err)
	}
	if _, err := PublishWithRecovery(context.Background(), store, scope, "k", "", validCS, defaultRecoveryOpts()); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("empty event: %v", err)
	}
	if _, err := PublishWithRecovery(context.Background(), store, scope, "k", metadata.EventID(make([]byte, metadata.MaxPublicationEventBytes+1)), validCS, defaultRecoveryOpts()); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("oversized event: %v", err)
	}
	if _, err := PublishWithRecovery(context.Background(), store, scope, "k", "e", validCS, RecoveryOptions{MaxAttempts: 0, MaxDuration: time.Second}); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("zero attempts: %v", err)
	}
	if _, err := PublishWithRecovery(context.Background(), store, scope, "k", "e", validCS, RecoveryOptions{MaxAttempts: 1, MaxDuration: time.Minute}); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("excessive duration: %v", err)
	}
}

func TestConcurrentIdempotentRecoveryAndConflict(t *testing.T) {
	repo := [16]byte{0x44}
	scope := metadata.Scope{Repository: repo, Principal: "dave", Session: "sess-4"}
	csA := testChangeset(t, repo, "concurrent-A")
	csB := testChangeset(t, repo, "concurrent-B")

	store := newFakePublicationStore()
	store.onPublish = func(attempt int, _ metadata.PublishRequest) (bool, error, time.Duration) {
		if attempt == 1 {
			return true, metadata.ErrOutcomeUnknown, 0
		}
		return false, nil, 0
	}

	const workers = 16
	var wg sync.WaitGroup
	pubs := make([]metadata.Publication, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pubs[idx], errs[idx] = PublishWithRecovery(context.Background(), store, scope, "race-key", "race-evt", csA, defaultRecoveryOpts())
		}(i)
	}
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d failed: %v", i, errs[i])
		}
		if pubs[i] != pubs[0] {
			t.Fatalf("worker %d saw different publication: %+v vs %+v", i, pubs[i], pubs[0])
		}
	}
	if len(store.outbox) != 1 || store.pubSeq != 1 {
		t.Fatalf("expected 1 logical publication, got outbox=%d pubSeq=%d", len(store.outbox), store.pubSeq)
	}

	// Racing conflicting payload against the same key must all fail with ErrConflict.
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pubs[idx], errs[idx] = PublishWithRecovery(context.Background(), store, scope, "race-key", "race-evt", csB, defaultRecoveryOpts())
		}(i)
	}
	wg.Wait()
	for i := 0; i < workers; i++ {
		if !errors.Is(errs[i], metadata.ErrConflict) || pubs[i] != (metadata.Publication{}) {
			t.Fatalf("conflicting worker %d did not fail with ErrConflict: pub=%+v err=%v", i, pubs[i], errs[i])
		}
	}
	if len(store.outbox) != 1 || store.pubSeq != 1 {
		t.Fatalf("conflicting workers created duplicate effects: outbox=%d pubSeq=%d", len(store.outbox), store.pubSeq)
	}
}
