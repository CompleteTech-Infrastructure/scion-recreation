package simulation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

func TestPublicationCrashInterleavingsAndRecovery(t *testing.T) {
	RunPublicationCrashSimulation(t)
}

func TestPublicationCrashConcurrentRecoveryInterleavings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := [16]byte{0x68, 0x11, 0x22}
	scope := metadata.Scope{Repository: repo, Principal: "bob", Session: "sess-conc", PolicyVersion: 0}

	h, err := NewPubSimHarness(ctx, t.TempDir(), repo)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Seed a root commit cleanly first.
	rootPayload := []byte("root-payload-v1")
	rootRep, err := h.PublishWithInjectedCrash(ctx, scope, "key-root", "evt-root", []byte("root.txt"), rootPayload, nil, PubSimCrashNone)
	if err != nil || rootRep.Outcome != PubSimOutcomeAcknowledged {
		t.Fatalf("root publish failed: rep=%+v err=%v", rootRep, err)
	}

	// Inject crashes at post-commit / outbox-enqueue uncertain boundaries, then race concurrent retries.
	parent := []model.ChangesetID{rootRep.ChangesetID}
	for idx, crashPt := range []PubSimCrashPoint{PubSimCrashAfterMetadataCommit, PubSimCrashBeforeEventEnqueue, PubSimCrashBeforeResponse} {
		key := fmt.Sprintf("key-conc-%d", idx)
		event := metadata.EventID(fmt.Sprintf("evt-conc-%d", idx))
		pathBytes := []byte(fmt.Sprintf("conc/%d.bin", idx))
		payload := []byte(fmt.Sprintf("concurrent-recovery-payload-%d", idx))

		rep, err := h.PublishWithInjectedCrash(ctx, scope, key, event, pathBytes, payload, parent, crashPt)
		if err != nil {
			t.Fatalf("PublishWithInjectedCrash(%s): %v", crashPt, err)
		}
		if !rep.Triggered || rep.Outcome != PubSimOutcomeUncertain {
			t.Fatalf("point %s unexpected outcome=%v triggered=%v err=%v", crashPt, rep.Outcome, rep.Triggered, rep.Err)
		}

		const workers = 8
		var wg sync.WaitGroup
		pubs := make([]metadata.Publication, workers)
		errs := make([]error, workers)
		conflictErrs := make([]error, 4)

		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(slot int) {
				defer wg.Done()
				pubs[slot], errs[slot] = h.RecoverOrRetry(ctx, scope, key, event, pathBytes, payload, parent)
			}(w)
		}
		for c := 0; c < 4; c++ {
			wg.Add(1)
			go func(slot int) {
				defer wg.Done()
				conflictErrs[slot] = h.VerifyConflictingKeyReuse(ctx, scope, key, event, []byte(fmt.Sprintf("conc/bad-%d-%d.bin", idx, slot)), parent)
			}(c)
		}
		wg.Wait()

		for w := 0; w < workers; w++ {
			if errs[w] != nil {
				t.Fatalf("worker %d failed at %s: %v", w, crashPt, errs[w])
			}
			if pubs[w] != pubs[0] || pubs[w].Changeset != rep.ChangesetID {
				t.Fatalf("worker %d diverged at %s: got=%+v want=%+v (cs=%v)", w, crashPt, pubs[w], pubs[0], rep.ChangesetID)
			}
		}
		for c := 0; c < 4; c++ {
			if conflictErrs[c] != nil {
				t.Fatalf("conflict check %d failed at %s: %v", c, crashPt, conflictErrs[c])
			}
		}

		parent = []model.ChangesetID{pubs[0].Changeset}
	}

	if err := h.VerifyEveryAcknowledgedReachable(ctx, scope); err != nil {
		t.Fatalf("reachability audit failed: %v", err)
	}
	items, err := h.DrainAndCountOutbox(ctx, scope)
	if err != nil {
		t.Fatalf("DrainAndCountOutbox failed: %v", err)
	}
	if len(items) != 4 {
		t.Fatalf("expected 4 unique outbox items (1 root + 3 recovered), got %d", len(items))
	}
}

func TestPublicationAbandonedOrphanSweptWhileAcknowledgedPreserved(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := [16]byte{0x68, 0x33, 0x44}
	scope := metadata.Scope{Repository: repo, Principal: "carol", Session: "sess-orphan", PolicyVersion: 0}

	h, err := NewPubSimHarness(ctx, t.TempDir(), repo)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// 1. Crash after blob write WITHOUT retry: blob sits staged/uploaded but unreferenced by any changeset.
	orphanPayload := []byte("abandoned-pre-commit-orphan-blob")
	orphanID, err := model.HashBlob(ctx, uint64(len(orphanPayload)), bytes.NewReader(orphanPayload))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := h.PublishWithInjectedCrash(ctx, scope, "key-abandoned", "evt-abandoned", []byte("orphan.txt"), orphanPayload, nil, PubSimCrashAfterBlobWrite)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Triggered || rep.Outcome != PubSimOutcomeFailed {
		t.Fatalf("expected triggered failed pre-commit outcome, got outcome=%v triggered=%v", rep.Outcome, rep.Triggered)
	}

	// 2. Stage another unpublished orphan blob without metadata commit alongside a clean acknowledged publish.
	orphan2Payload := []byte("expired-staging-orphan-blob")
	orphan2ID, err := h.StageUnpublishedOrphanBlob(ctx, scope, orphan2Payload)
	if err != nil {
		t.Fatalf("StageUnpublishedOrphanBlob failed: %v", err)
	}
	ackPayload := []byte("acknowledged-durable-blob")
	ackID, err := model.HashBlob(ctx, uint64(len(ackPayload)), bytes.NewReader(ackPayload))
	if err != nil {
		t.Fatal(err)
	}
	ackRep, err := h.PublishWithInjectedCrash(ctx, scope, "key-ack", "evt-ack", []byte("ack.txt"), ackPayload, nil, PubSimCrashNone)
	if err != nil || ackRep.Outcome != PubSimOutcomeAcknowledged {
		t.Fatalf("clean ack publish failed: rep=%+v err=%v", ackRep, err)
	}

	// SweepExpired (inside VerifyEveryAcknowledgedReachable) reclaims the unpublished orphan while preserving ackID.
	if err := h.VerifyEveryAcknowledgedReachable(ctx, scope); err != nil {
		t.Fatalf("VerifyEveryAcknowledgedReachable failed: %v", err)
	}
	if !h.IsBlobSwept(orphan2ID) {
		t.Fatalf("expected expired unpublished orphan blob %v to be swept", orphan2ID)
	}
	if h.IsBlobSwept(ackID) {
		t.Fatalf("acknowledged blob %v was unexpectedly swept", ackID)
	}
	if _, err := h.meta.GetPublication(ctx, scope, rep.ChangesetID); !errors.Is(err, metadata.ErrNotFound) {
		t.Fatalf("abandoned changeset should not exist in metadata, got %v", err)
	}
	if orphanID == ackID {
		t.Fatalf("expected distinct blob IDs for orphan and ack fixtures")
	}
}
