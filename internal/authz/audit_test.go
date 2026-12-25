//go:build darwin || linux

package authz

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

func openTestAuditStore(t *testing.T, clock IdentityClock, limits AuditStoreLimits) (string, *DurableAuditStore) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "audit")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := OpenDurableAuditStore(dir, clock, limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return dir, s
}

func testVerifiedSessionForAudit(t *testing.T) (VerifiedSession, *IdentityCredential, *SessionProof) {
	t.Helper()
	ctx := context.Background()
	now := func() (time.Time, error) { return time.Unix(150, 0), nil }
	idPub, idPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sessPub, sessPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := NewIdentityResolver("aud-audit", map[string]map[string]ed25519.PublicKey{
		"issuer-A": {"id-k1": idPub},
	}, now, func(context.Context, IdentityClaims) (RevocationState, error) {
		return RevocationActive, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewSessionVerifier(resolver, "aud-audit", map[string]map[string]ed25519.PublicKey{
		"auth-A": {"sess-k1": sessPub},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	idClaims := IdentityClaims{
		Issuer:        "issuer-A",
		KeyID:         "id-k1",
		Subject:       "opaque-secret-subject",
		Audience:      "aud-audit",
		Class:         Human,
		NotBeforeUnix: 100,
		ExpiresAtUnix: 500,
	}
	cred := &IdentityCredential{
		Claims:    idClaims,
		Signature: ed25519.Sign(idPriv, identityTranscript(idClaims)),
	}
	credHash, err := IdentityCredentialHash(cred)
	if err != nil {
		t.Fatal(err)
	}
	sClaims := SessionClaims{
		AuthorityIssuer: "auth-A",
		KeyID:           "sess-k1",
		Principal:       PrincipalID{Issuer: "issuer-A", Subject: "opaque-secret-subject", Class: Human},
		CredentialHash:  credHash,
		Audience:        "aud-audit",
		Tenant:          "tenant-1",
		Repository:      [16]byte{0x01, 0x02},
		Session:         [32]byte{0xaa, 0xbb},
		Generation:      7,
		NotBeforeUnix:   120,
		ExpiresAtUnix:   400,
	}
	st, err := SessionTranscript(sClaims)
	if err != nil {
		t.Fatal(err)
	}
	proof := &SessionProof{
		Version:   1,
		Claims:    sClaims,
		Signature: ed25519.Sign(sessPriv, st),
	}
	verified, err := verifier.VerifySession(ctx, cred, proof)
	if err != nil {
		t.Fatalf("VerifySession: %v", err)
	}
	return verified, cred, proof
}

func testChangesetIDForAudit(t *testing.T) model.ChangesetID {
	t.Helper()
	id, err := model.ParseChangesetIDText("canopy:1:02:f6737fd55f7bd71004146b225ab018e6146aee88859063fe5064c0dd83973eee")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAuditRecordsDecisionsAcrossCategoriesAndSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	var tick atomic.Int64
	tick.Store(1000)
	clock := func() (time.Time, error) {
		return time.Unix(tick.Add(1), 0), nil
	}
	dir, store := openTestAuditStore(t, clock, AuditStoreHardLimits())

	verified, _, _ := testVerifiedSessionForAudit(t)
	actor, err := AuditActorFromSession(verified)
	if err != nil {
		t.Fatalf("AuditActorFromSession: %v", err)
	}
	revID := testChangesetIDForAudit(t)
	scope := RepositoryScope{TenantID: "tenant-1", RepositoryID: "repo-1"}

	inputs := []AuditDecisionInput{
		{
			Category:        AuditCategoryPolicy,
			Action:          "administer-policy",
			ResourceClass:   AuditResourcePolicy,
			Outcome:         AuditOutcomeAllow,
			Scope:           scope,
			Actor:           actor,
			PolicyVersion:   12,
			EffectiveViewID: "view-admin-12",
			TraceID:         "trace-0001",
			ReasonCode:      "policy-published",
			MutationKey:     "audit/policy/12",
		},
		{
			Category:        AuditCategoryApproval,
			Action:          "approve",
			ResourceClass:   AuditResourceApproval,
			Outcome:         AuditOutcomeAllow,
			Scope:           scope,
			Actor:           actor,
			PolicyVersion:   12,
			EffectiveViewID: "view-review-12",
			HasRevision:     true,
			Revision:        revID,
			TraceID:         "trace-0002",
			ReasonCode:      "quorum-satisfied",
			MutationKey:     "audit/approval/1",
		},
		{
			Category:       AuditCategoryPermission,
			Action:         "read",
			ResourceClass:  AuditResourceChangeset,
			Outcome:        AuditOutcomeDeny,
			Scope:          scope,
			Actor:          actor,
			PolicyVersion:  12,
			HasRevision:    true,
			Revision:       revID,
			HiddenResource: true, // Hidden resource must strip revision from chain & safe logs.
			TraceID:        "trace-0003",
			ReasonCode:     "hidden-or-missing",
			MutationKey:    "audit/perm/deny-1",
		},
	}

	var recorded []AuditRecord
	for i, in := range inputs {
		rec, err := store.Record(ctx, in)
		if err != nil {
			t.Fatalf("Record[%d]: %v", i, err)
		}
		if rec.Sequence != uint64(i+1) {
			t.Fatalf("seq=%d want %d", rec.Sequence, i+1)
		}
		if i == 0 && rec.PrevHash != ([32]byte{}) {
			t.Fatal("first record must use zero genesis prev hash")
		}
		if i > 0 && rec.PrevHash != recorded[i-1].RecordHash {
			t.Fatalf("chain link mismatch at %d", i)
		}
		if i == 2 && (rec.HasRevision || rec.Revision != (model.ChangesetID{})) {
			t.Fatalf("HiddenResource failed to scrub revision on record: %+v", rec)
		}
		recorded = append(recorded, rec)
	}

	// Idempotent retry replays existing record without advancing sequence.
	replay, err := store.Record(ctx, inputs[1])
	if err != nil || !reflect.DeepEqual(replay, recorded[1]) {
		t.Fatalf("idempotent retry mismatch: err=%v replay=%+v", err, replay)
	}

	// Altered intent under same MutationKey rejects ErrAuditConflict.
	conflictIn := inputs[1]
	conflictIn.Outcome = AuditOutcomeDeny
	if _, err := store.Record(ctx, conflictIn); !errors.Is(err, ErrAuditConflict) {
		t.Fatalf("conflict under same MutationKey err=%v, want ErrAuditConflict", err)
	}

	cp, err := store.Checkpoint()
	if err != nil || cp.Sequence != 3 || cp.HeadHash != recorded[2].RecordHash {
		t.Fatalf("unexpected checkpoint: %+v err=%v", cp, err)
	}
	if err := store.Verify(ctx, &cp); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen and verify durable persistence and redacted safe logs.
	reopened, err := OpenDurableAuditStore(dir, clock, AuditStoreHardLimits())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	if err := reopened.Verify(ctx, &cp); err != nil {
		t.Fatalf("reopened Verify: %v", err)
	}
	entries, err := reopened.ListSafe(ctx, 1, 10)
	if err != nil || len(entries) != 3 {
		t.Fatalf("ListSafe len=%d err=%v", len(entries), err)
	}
	if entries[1].Revision != revID.TypedID().String() || entries[2].Revision != "" || !entries[2].HiddenResource {
		t.Fatalf("unexpected log revisions: %+v", entries)
	}
}

func TestAuditOmitsTokensAndProtectedContent(t *testing.T) {
	ctx := context.Background()
	clock := func() (time.Time, error) { return time.Unix(2000, 0), nil }
	_, store := openTestAuditStore(t, clock, AuditStoreHardLimits())

	verified, cred, proof := testVerifiedSessionForAudit(t)
	actor, err := AuditActorFromSession(verified)
	if err != nil {
		t.Fatal(err)
	}
	scope := RepositoryScope{TenantID: "tenant-1", RepositoryID: "repo-1"}

	rec, err := store.Record(ctx, AuditDecisionInput{
		Category:        AuditCategoryPermission,
		Action:          "read",
		ResourceClass:   AuditResourceBlob,
		Outcome:         AuditOutcomeAllow,
		Scope:           scope,
		Actor:           actor,
		PolicyVersion:   9,
		EffectiveViewID: "view-9",
		HasRevision:     true,
		Revision:        testChangesetIDForAudit(t),
		TraceID:         "trace-redact-1",
		ReasonCode:      "allowed",
		MutationKey:     "audit/secret-test/1",
	})
	if err != nil {
		t.Fatal(err)
	}
	rawJSON, err := rec.MarshalSafeJSON()
	if err != nil {
		t.Fatal(err)
	}
	// Verify credential signature, proof signature, session bytes, and MutationKey never appear in logs.
	for name, sensitive := range map[string][]byte{
		"cred-sig-hex":  []byte(hex.EncodeToString(cred.Signature)),
		"proof-sig-hex": []byte(hex.EncodeToString(proof.Signature)),
		"cred-sig-raw":  cred.Signature,
		"proof-sig-raw": proof.Signature,
		"session-hex":   []byte(hex.EncodeToString(proof.Claims.Session[:])),
		"mutation-key":  []byte("audit/secret-test/1"),
	} {
		if bytes.Contains(rawJSON, sensitive) {
			t.Fatalf("serialized audit log leaked %s: %s", name, rawJSON)
		}
	}

	// Reject token-like, PEM, JWT, canonical object, or hidden-path values injected into loggable fields.
	base := AuditDecisionInput{
		Category:        AuditCategoryPermission,
		Action:          "read",
		ResourceClass:   AuditResourcePath,
		Outcome:         AuditOutcomeDeny,
		Scope:           scope,
		Actor:           actor,
		PolicyVersion:   9,
		EffectiveViewID: "view-9",
		TraceID:         "trace-bad",
		ReasonCode:      "explicit-deny",
	}
	badInputs := []struct {
		name string
		edit func(*AuditDecisionInput)
	}{
		{"bearer-sp", func(d *AuditDecisionInput) { d.ReasonCode = "Bearer secret" }},
		{"jwt-in-view", func(d *AuditDecisionInput) { d.EffectiveViewID = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature" }},
		{"pem-in-action", func(d *AuditDecisionInput) { d.Action = "-----BEGIN" }},
		{"secret-param", func(d *AuditDecisionInput) { d.ReasonCode = "token=abc" }},
		{"hidden-path", func(d *AuditDecisionInput) { d.EffectiveViewID = "secret/plan.txt" }},
		{"canonical-obj", func(d *AuditDecisionInput) { d.TraceID = "CANOPY\x00OBJ\x00foo" }},
	}
	for _, tc := range badInputs {
		in := base
		tc.edit(&in)
		if _, err := store.Record(ctx, in); !errors.Is(err, ErrAuditSensitive) {
			t.Fatalf("%s: err=%v, want ErrAuditSensitive", tc.name, err)
		}
	}

	// Legitimate strings containing "eyj" (e.g. Reykjavik issuer, heyjoe subject, keyjson trace) must NOT trigger ErrAuditSensitive.
	okActor := AuditActor{
		Principal:     PrincipalID{Issuer: "https://auth.reykjavik.example", Subject: "heyjoe", Class: Human},
		SessionDigest: [32]byte{0x42},
	}
	eyjOK := base
	eyjOK.Actor = okActor
	eyjOK.TraceID = "trace-keyjson-1"
	eyjOK.EffectiveViewID = "view-heyjoe"
	eyjOK.MutationKey = "audit/reykjavik/heyjoe/1"
	if _, err := store.Record(ctx, eyjOK); err != nil {
		t.Fatalf("legitimate 'eyj' substring rejected: %v", err)
	}

	// Invalid MutationKey containing '/' (whitespace or >1024 bytes) must return ErrAuditInvalid, NOT ErrAuditSensitive.
	for _, badKey := range []string{"bad /key", strings.Repeat("a/", 520)} {
		in := base
		in.MutationKey = badKey
		if _, err := store.Record(ctx, in); !errors.Is(err, ErrAuditInvalid) {
			t.Fatalf("invalid MutationKey %q err=%v, want ErrAuditInvalid", badKey, err)
		}
	}

	// Successful permission/approval decisions require EffectiveViewID.
	allowNoView := base
	allowNoView.Outcome = AuditOutcomeAllow
	allowNoView.EffectiveViewID = ""
	if _, err := store.Record(ctx, allowNoView); !errors.Is(err, ErrAuditInvalid) {
		t.Fatalf("allow without EffectiveViewID err=%v, want ErrAuditInvalid", err)
	}
}

func TestAuditDetectsMissingOrAlteredChainRecords(t *testing.T) {
	ctx := context.Background()
	clock := func() (time.Time, error) { return time.Unix(3000, 0), nil }
	dir, store := openTestAuditStore(t, clock, AuditStoreHardLimits())

	verified, _, _ := testVerifiedSessionForAudit(t)
	actor, _ := AuditActorFromSession(verified)
	scope := RepositoryScope{TenantID: "tenant-1", RepositoryID: "repo-2"}

	var records []AuditRecord
	for i := 0; i < 4; i++ {
		rec, err := store.Record(ctx, AuditDecisionInput{
			Category:        AuditCategoryPermission,
			Action:          "read",
			ResourceClass:   AuditResourcePath,
			Outcome:         AuditOutcomeAllow,
			Scope:           scope,
			Actor:           actor,
			PolicyVersion:   uint64(i + 1),
			EffectiveViewID: "view-1",
			TraceID:         "trace-chain",
			ReasonCode:      "allowed",
		})
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, rec)
	}
	cp, err := store.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAuditChain(records, &cp); err != nil {
		t.Fatalf("VerifyAuditChain valid: %v", err)
	}

	// 1. Detect missing middle record (gap + PrevHash mismatch).
	missingMid := append([]AuditRecord(nil), records[0], records[2], records[3])
	if err := VerifyAuditChain(missingMid, nil); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("missing middle record err=%v, want ErrAuditTampered", err)
	}

	// 2. Detect missing trailing record against retained checkpoint.
	if err := VerifyAuditChain(records[:3], &cp); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("truncated tail vs checkpoint err=%v, want ErrAuditTampered", err)
	}

	// 3. Detect altered field inside record 2.
	altered := append([]AuditRecord(nil), records...)
	altered[1].Outcome = AuditOutcomeDeny
	if err := VerifyAuditChain(altered, &cp); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("altered record field err=%v, want ErrAuditTampered", err)
	}

	// 4. Detect swapped order.
	swapped := append([]AuditRecord(nil), records...)
	swapped[1], swapped[2] = swapped[2], swapped[1]
	if err := VerifyAuditChain(swapped, &cp); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("swapped records err=%v, want ErrAuditTampered", err)
	}

	// 4b. Detect mismatched InputDigest and HiddenResource leaking Revision in VerifyAuditChain & replayLog.
	badDigest := append([]AuditRecord(nil), records...)
	badDigest[0].InputDigest[0] ^= 0xff
	badDigest[0].RecordHash = computeAuditRecordHash(badDigest[0])
	if err := VerifyAuditChain(badDigest, nil); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("mismatched InputDigest err=%v, want ErrAuditTampered", err)
	}
	revID := testChangesetIDForAudit(t)
	hiddenLeakRec := AuditRecord{
		Version:        AuditProfileVersion,
		Sequence:       1,
		RecordedAtUnix: 3000,
		Category:       AuditCategoryPermission,
		Action:         "read",
		ResourceClass:  AuditResourceChangeset,
		Outcome:        AuditOutcomeDeny,
		Scope:          scope,
		Actor:          actor,
		PolicyVersion:  1,
		HasRevision:    true,
		Revision:       revID,
		HiddenResource: true,
		TraceID:        "trace-hidden-leak",
		ReasonCode:     "hidden-or-missing",
	}
	hiddenLeakRec.InputDigest = computeAuditInputDigest(AuditDecisionInput{
		Category:       hiddenLeakRec.Category,
		Action:         hiddenLeakRec.Action,
		ResourceClass:  hiddenLeakRec.ResourceClass,
		Outcome:        hiddenLeakRec.Outcome,
		Scope:          hiddenLeakRec.Scope,
		Actor:          hiddenLeakRec.Actor,
		PolicyVersion:  hiddenLeakRec.PolicyVersion,
		HiddenResource: true,
		TraceID:        hiddenLeakRec.TraceID,
		ReasonCode:     hiddenLeakRec.ReasonCode,
	})
	hiddenLeakRec.RecordHash = computeAuditRecordHash(hiddenLeakRec)
	if err := VerifyAuditChain([]AuditRecord{hiddenLeakRec}, nil); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("HiddenResource with leaked HasRevision/Revision err=%v, want ErrAuditTampered", err)
	}
	leakPayload := encodeChainAuditRecord(hiddenLeakRec)
	leakFrame := make([]byte, auditLogHeaderSize+len(leakPayload)+auditDigestSize)
	copy(leakFrame[:8], auditLogMagic)
	binary.BigEndian.PutUint16(leakFrame[8:10], AuditProfileVersion)
	binary.BigEndian.PutUint32(leakFrame[10:14], uint32(len(leakPayload)))
	copy(leakFrame[14:14+len(leakPayload)], leakPayload)
	leakSum := computeFrameChecksumForTest(leakFrame[:14+len(leakPayload)])
	copy(leakFrame[14+len(leakPayload):], leakSum[:])
	leakDir := filepath.Join(t.TempDir(), "hidden-leak-disk")
	if err := os.MkdirAll(leakDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leakDir, "audit.log"), leakFrame, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDurableAuditStore(leakDir, clock, AuditStoreHardLimits()); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("replayLog HiddenResource leaked revision err=%v, want ErrAuditTampered", err)
	}

	// 5. Corrupt audit.log frame directly on disk and test fail-closed Verify and reopen.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "audit.log")
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}

	// Locate first record size from header and test deleting trailing record vs checkpoint.
	rec1Len := int(auditLogHeaderSize) + int(binary.BigEndian.Uint32(raw[10:14])) + auditDigestSize
	if err := os.WriteFile(logPath, raw[:rec1Len], 0600); err != nil {
		t.Fatal(err)
	}
	truncatedStore, err := OpenDurableAuditStore(dir, clock, AuditStoreHardLimits())
	if err != nil {
		t.Fatalf("reopen truncated cleanly on frame boundary: %v", err)
	}
	if err := truncatedStore.Verify(ctx, &cp); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("truncated tail against checkpoint err=%v, want ErrAuditTampered", err)
	}
	_ = truncatedStore.Close()

	// Bit-flip inside audit.log fails OpenDurableAuditStore immediately.
	corrupted := append([]byte(nil), raw...)
	corrupted[len(corrupted)-5] ^= 0xff
	if err := os.WriteFile(logPath, corrupted, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDurableAuditStore(dir, clock, AuditStoreHardLimits()); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("bit-flipped audit.log err=%v, want ErrAuditTampered", err)
	}

	// Partial frame truncation fails ErrAuditTampered.
	if err := os.WriteFile(logPath, raw[:len(raw)-3], 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDurableAuditStore(dir, clock, AuditStoreHardLimits()); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("partial frame audit.log err=%v, want ErrAuditTampered", err)
	}
}

func TestAuditLimitsFlockAndConcurrentRace(t *testing.T) {
	ctx := context.Background()
	clock := func() (time.Time, error) { return time.Unix(4000, 0), nil }
	dir, store := openTestAuditStore(t, clock, AuditStoreLimits{MaxRecords: 10, MaxRecordBytes: 4096, MaxTotalBytes: 64 << 10})

	verified, _, _ := testVerifiedSessionForAudit(t)
	actor, _ := AuditActorFromSession(verified)
	scope := RepositoryScope{TenantID: "tenant-1", RepositoryID: "repo-3"}

	// Concurrent flock rejects second writer.
	if _, err := OpenDurableAuditStore(dir, clock, AuditStoreHardLimits()); !errors.Is(err, ErrAuditConflict) {
		t.Fatalf("concurrent flock open err=%v, want ErrAuditConflict", err)
	}

	// Concurrent goroutines safely append 10 unique records and hit MaxRecords on the 11th.
	const workers = 10
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			_, e := store.Record(ctx, AuditDecisionInput{
				Category:        AuditCategorySession,
				Action:          "verify-session",
				ResourceClass:   AuditResourceSession,
				Outcome:         AuditOutcomeAllow,
				Scope:           scope,
				Actor:           actor,
				PolicyVersion:   1,
				EffectiveViewID: "view-1",
				TraceID:         "trace-concurrent",
				ReasonCode:      "active",
			})
			errs <- e
		}(i)
	}
	for i := 0; i < workers; i++ {
		if e := <-errs; e != nil {
			t.Fatalf("concurrent Record error: %v", e)
		}
	}
	if _, err := store.Record(ctx, AuditDecisionInput{
		Category:        AuditCategorySession,
		Action:          "verify-session",
		ResourceClass:   AuditResourceSession,
		Outcome:         AuditOutcomeAllow,
		Scope:           scope,
		Actor:           actor,
		PolicyVersion:   1,
		EffectiveViewID: "view-1",
		TraceID:         "trace-11",
		ReasonCode:      "active",
	}); !errors.Is(err, ErrAuditLimit) {
		t.Fatalf("exceeding MaxRecords err=%v, want ErrAuditLimit", err)
	}
	if err := store.Verify(ctx, nil); err != nil {
		t.Fatalf("Verify after concurrent writes: %v", err)
	}
}

func computeFrameChecksumForTest(headerAndPayload []byte) [32]byte {
	return sha256.Sum256(headerAndPayload)
}

func TestAuditFSHardeningUncertainSyncAndNilReceiver(t *testing.T) {
	ctx := context.Background()
	clock := func() (time.Time, error) { return time.Unix(5000, 0), nil }

	// 1. Nil receiver returns ErrAuditInvalid cleanly without panicking.
	var nilStore *DurableAuditStore
	if err := nilStore.Close(); !errors.Is(err, ErrAuditInvalid) {
		t.Fatalf("nil Close err=%v, want ErrAuditInvalid", err)
	}
	if _, err := nilStore.Record(ctx, AuditDecisionInput{}); !errors.Is(err, ErrAuditInvalid) {
		t.Fatalf("nil Record err=%v, want ErrAuditInvalid", err)
	}
	if _, err := nilStore.Checkpoint(); !errors.Is(err, ErrAuditInvalid) {
		t.Fatalf("nil Checkpoint err=%v, want ErrAuditInvalid", err)
	}
	if err := nilStore.Verify(ctx, nil); !errors.Is(err, ErrAuditInvalid) {
		t.Fatalf("nil Verify err=%v, want ErrAuditInvalid", err)
	}
	if _, err := nilStore.ListSafe(ctx, 1, 10); !errors.Is(err, ErrAuditInvalid) {
		t.Fatalf("nil ListSafe err=%v, want ErrAuditInvalid", err)
	}

	// 2. Non-private dir (0755), symlink dir, and symlink/0644 LOCK & audit.log rejected.
	pubDir := filepath.Join(t.TempDir(), "pub")
	if err := os.MkdirAll(pubDir, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(pubDir, 0755)
	if _, err := OpenDurableAuditStore(pubDir, clock, AuditStoreHardLimits()); !errors.Is(err, ErrAuditInvalid) {
		t.Fatalf("0755 dir err=%v, want ErrAuditInvalid", err)
	}

	realDir := filepath.Join(t.TempDir(), "real")
	if err := os.MkdirAll(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(t.TempDir(), "sym-dir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDurableAuditStore(symDir, clock, AuditStoreHardLimits()); !errors.Is(err, ErrAuditInvalid) {
		t.Fatalf("symlink dir err=%v, want ErrAuditInvalid", err)
	}

	for _, name := range []string{"LOCK", "audit.log"} {
		symFileDir := filepath.Join(t.TempDir(), "sym-"+name)
		if err := os.MkdirAll(symFileDir, 0700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(realDir, name+".target")
		if err := os.WriteFile(target, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(symFileDir, name)); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenDurableAuditStore(symFileDir, clock, AuditStoreHardLimits()); !errors.Is(err, ErrAuditInvalid) {
			t.Fatalf("symlink %s err=%v, want ErrAuditInvalid", name, err)
		}

		badModeDir := filepath.Join(t.TempDir(), "mode-"+name)
		if err := os.MkdirAll(badModeDir, 0700); err != nil {
			t.Fatal(err)
		}
		badPath := filepath.Join(badModeDir, name)
		if err := os.WriteFile(badPath, nil, 0644); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(badPath, 0644)
		if _, err := OpenDurableAuditStore(badModeDir, clock, AuditStoreHardLimits()); !errors.Is(err, ErrAuditInvalid) {
			t.Fatalf("0644 %s err=%v, want ErrAuditInvalid", name, err)
		}
	}

	// 3. Post-write Sync() failure returns ErrAuditOutcomeUnknown (+ metadata.ErrOutcomeUnknown),
	// rolls back cleanly on successful rollback Sync(), and taints store on rollback Sync() failure.
	verified, _, _ := testVerifiedSessionForAudit(t)
	actor, _ := AuditActorFromSession(verified)
	scope := RepositoryScope{TenantID: "tenant-1", RepositoryID: "repo-sync"}
	in := AuditDecisionInput{
		Category:        AuditCategorySession,
		Action:          "verify-session",
		ResourceClass:   AuditResourceSession,
		Outcome:         AuditOutcomeAllow,
		Scope:           scope,
		Actor:           actor,
		PolicyVersion:   1,
		EffectiveViewID: "view-sync",
		TraceID:         "trace-sync",
		ReasonCode:      "active",
		MutationKey:     "sync-key-1",
	}

	syncFailDir := filepath.Join(t.TempDir(), "sync-fail")
	if err := os.MkdirAll(syncFailDir, 0700); err != nil {
		t.Fatal(err)
	}
	failSyncErr := errors.New("injected audit fsync error")
	calls := 0
	syncStore, err := openDurableAuditStore(syncFailDir, clock, AuditStoreHardLimits(), func(f *os.File) error {
		calls++
		if calls == 1 {
			return failSyncErr
		}
		return f.Sync()
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := syncStore.Record(ctx, in); !errors.Is(err, ErrAuditOutcomeUnknown) || !errors.Is(err, metadata.ErrOutcomeUnknown) || !errors.Is(err, failSyncErr) {
		t.Fatalf("post-write sync err=%v, want ErrAuditOutcomeUnknown + metadata.ErrOutcomeUnknown", err)
	}
	if cp, err := syncStore.Checkpoint(); err != nil || cp.Sequence != 0 {
		t.Fatalf("rolled-back store checkpoint=%+v err=%v", cp, err)
	}
	if _, err := syncStore.Record(ctx, in); err != nil {
		t.Fatalf("retry after clean rollback failed: %v", err)
	}
	_ = syncStore.Close()

	taintDir := filepath.Join(t.TempDir(), "sync-taint")
	if err := os.MkdirAll(taintDir, 0700); err != nil {
		t.Fatal(err)
	}
	taintStore, err := openDurableAuditStore(taintDir, clock, AuditStoreHardLimits(), func(*os.File) error {
		return failSyncErr
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := taintStore.Record(ctx, in); !errors.Is(err, ErrAuditOutcomeUnknown) || !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("double sync err=%v, want ErrAuditOutcomeUnknown + ErrAuditTampered", err)
	}
	if _, err := taintStore.Checkpoint(); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("tainted checkpoint err=%v, want ErrAuditTampered", err)
	}
	_ = taintStore.Close()
}
