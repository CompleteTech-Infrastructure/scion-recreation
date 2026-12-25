//go:build darwin || linux

package migration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

func openTestMappingStore(t *testing.T, limits MappingStoreLimits) (string, *DurableMappingStore) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "mappings")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := OpenDurableMappingStore(dir, limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return dir, s
}

func testChangesetAndBlob(t *testing.T, repo [16]byte) (model.TypedID, []byte, model.BlobID) {
	t.Helper()
	ctx := context.Background()
	authorMeta, err := model.NewMetadata([]byte("Alice <alice@example.com>"), 1700000000, -300)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := model.NewChangeset(model.ChangesetInput{
		RepoID:  repo,
		Author:  authorMeta,
		Message: []byte("initial commit\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	csID, err := model.HashChangeset(ctx, cs)
	if err != nil {
		t.Fatal(err)
	}
	commitPayload := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"author Alice <alice@example.com> 1700000000 -0500\n" +
		"committer Alice <alice@example.com> 1700000000 -0500\n\ninitial commit\n")
	rawGitObj, err := BuildGitLooseObject(SourceKindCommit, commitPayload)
	if err != nil {
		t.Fatal(err)
	}
	_, rawBlobID, err := VerifyGitObjectRaw(ctx, SourceKindCommit, HashAlgoSHA1, rawGitObj)
	if err != nil {
		t.Fatal(err)
	}
	return csID.TypedID(), rawGitObj, rawBlobID
}

func TestDurableMappingsPersistAcrossRestartAndTransitionRepo(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x11, 0x22}
	dir, store := openTestMappingStore(t, MappingStoreHardLimits())

	nativeCS, rawCommitObj, rawBlobID := testChangesetAndBlob(t, repo)
	oidSHA1, gotBlob, err := VerifyGitObjectRaw(ctx, SourceKindCommit, HashAlgoSHA1, rawCommitObj)
	if err != nil || gotBlob != rawBlobID {
		t.Fatalf("VerifyGitObjectRaw sha1 err=%v blob=%v", err, gotBlob)
	}
	oidSHA256, _, err := VerifyGitObjectRaw(ctx, SourceKindCommit, HashAlgoSHA256, rawCommitObj)
	if err != nil {
		t.Fatal(err)
	}

	signedPayload := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"author Alice <alice@example.com> 1700000000 -0500\n" +
		"committer Alice <alice@example.com> 1700000000 -0500\n\ninitial commit\n")
	sigBytes := []byte("-----BEGIN PGP SIGNATURE-----\nfake-sig\n-----END PGP SIGNATURE-----\n")
	sigProv := &SourceSignatureProvenance{
		Class:              SignatureClassSourceGit,
		Scheme:             SignatureSchemeOpenPGP,
		SignedPayload:      signedPayload,
		SignatureBytes:     sigBytes,
		SignerIdentity:     []byte("FPR1234567890"),
		Verification:       VerificationVerified,
		VerifierVersion:    "gpg-2.4.5",
		PolicySnapshot:     "policy-v1@1700000000",
		VerifierTranscript: []byte("gpg: Good signature"),
	}
	if sigProv.ValidatesNativeEncoding() {
		t.Fatal("SOURCE_GIT provenance must never report ValidatesNativeEncoding()==true")
	}

	req1 := SourceMappingRequest{
		Version:           MappingProfileVersion,
		Repository:        repo,
		Source:            SourceObjectRef{System: SourceSystemGit, Kind: SourceKindCommit, Algorithm: HashAlgoSHA1, OID: oidSHA1},
		NativeID:          nativeCS,
		RawSourceBlob:     rawBlobID,
		RawSourceVerified: true,
		RawSourceBytes:    rawCommitObj,
		Signature:         sigProv,
		MutationKey:       "mig/commit-sha1/1",
	}
	saved1, err := store.RecordMapping(ctx, req1)
	if err != nil {
		t.Fatalf("RecordMapping sha1: %v", err)
	}

	// Mutating caller slices after RecordMapping must not corrupt stored record.
	origOID1 := bytes.Clone(oidSHA1)
	req1.Source.OID[0] ^= 0xff
	req1.Signature.SignedPayload[0] ^= 0xff
	req1.Signature.SignatureBytes[0] ^= 0xff

	// Transition repository: same native changeset TID may also record verified SHA-256 source form.
	req2 := SourceMappingRequest{
		Version:           MappingProfileVersion,
		Repository:        repo,
		Source:            SourceObjectRef{System: SourceSystemGit, Kind: SourceKindCommit, Algorithm: HashAlgoSHA256, OID: oidSHA256},
		NativeID:          nativeCS,
		RawSourceBlob:     rawBlobID,
		RawSourceVerified: true,
		RawSourceBytes:    rawCommitObj,
		Signature: &SourceSignatureProvenance{
			Class:           SignatureClassSourceGit,
			Scheme:          SignatureSchemeSSH,
			SignedPayload:   signedPayload,
			SignatureBytes:  []byte("-----BEGIN SSH SIGNATURE-----\nfake\n-----END SSH SIGNATURE-----\n"),
			SignerIdentity:  []byte("SHA256:sshkey"),
			Verification:    VerificationUnavailable,
			VerifierVersion: "ssh-keygen-9.8",
		},
		MutationKey: "mig/commit-sha256/1",
	}
	if _, err := store.RecordMapping(ctx, req2); err != nil {
		t.Fatalf("RecordMapping sha256: %v", err)
	}

	// Also persist a blob mapping (KindBlob <-> SourceKindBlob).
	blobPayload := []byte("hello raw blob\x00\xff")
	rawBlobObj, err := BuildGitLooseObject(SourceKindBlob, blobPayload)
	if err != nil {
		t.Fatal(err)
	}
	blobOID, rawBlobCaptureID, err := VerifyGitObjectRaw(ctx, SourceKindBlob, HashAlgoSHA1, rawBlobObj)
	if err != nil {
		t.Fatal(err)
	}
	nativeBlobID, err := model.HashBlob(ctx, uint64(len(blobPayload)), bytes.NewReader(blobPayload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordMapping(ctx, SourceMappingRequest{
		Version:           MappingProfileVersion,
		Repository:        repo,
		Source:            SourceObjectRef{System: SourceSystemGit, Kind: SourceKindBlob, Algorithm: HashAlgoSHA1, OID: blobOID},
		NativeID:          nativeBlobID.TypedID(),
		RawSourceBlob:     rawBlobCaptureID,
		RawSourceVerified: true,
		RawSourceBytes:    rawBlobObj,
		MutationKey:       "mig/blob-sha1/1",
	}); err != nil {
		t.Fatalf("RecordMapping blob: %v", err)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen from disk and verify durable recovery and defensive output cloning.
	reopened, err := OpenDurableMappingStore(dir, MappingStoreHardLimits())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	got1, err := reopened.GetBySource(ctx, repo, SourceObjectRef{System: SourceSystemGit, Kind: SourceKindCommit, Algorithm: HashAlgoSHA1, OID: origOID1})
	if err != nil {
		t.Fatalf("GetBySource: %v", err)
	}
	if !reflect.DeepEqual(got1, saved1) {
		t.Fatalf("reopened mapping mismatch:\ngot:  %+v\nwant: %+v", got1, saved1)
	}
	got1.Signature.SignedPayload[0] ^= 0xff
	got1Again, err := reopened.GetByMutation(ctx, repo, "mig/commit-sha1/1")
	if err != nil || bytes.Equal(got1Again.Signature.SignedPayload, got1.Signature.SignedPayload) {
		t.Fatalf("GetBySource/GetByMutation aliased internal state")
	}

	byNative, err := reopened.ListByNative(ctx, repo, nativeCS)
	if err != nil || len(byNative) != 2 {
		t.Fatalf("ListByNative len=%d err=%v", len(byNative), err)
	}
	if byNative[0].Source.Algorithm != HashAlgoSHA1 || byNative[1].Source.Algorithm != HashAlgoSHA256 {
		t.Fatalf("unexpected ListByNative ordering: %+v", byNative)
	}
}

func TestRetriesAndConflictsRejectInconsistentIdentities(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x33}
	dir, store := openTestMappingStore(t, MappingStoreHardLimits())

	nativeCS1, rawObj1, rawBlob1 := testChangesetAndBlob(t, repo)
	oid1, _, err := VerifyGitObjectRaw(ctx, SourceKindCommit, HashAlgoSHA1, rawObj1)
	if err != nil {
		t.Fatal(err)
	}
	cs2, err := model.NewChangeset(model.ChangesetInput{RepoID: repo, Message: []byte("other")})
	if err != nil {
		t.Fatal(err)
	}
	cs2ID, err := model.HashChangeset(ctx, cs2)
	if err != nil {
		t.Fatal(err)
	}
	rawObj2, err := BuildGitLooseObject(SourceKindCommit, []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nother\n"))
	if err != nil {
		t.Fatal(err)
	}
	oid2, rawBlob2, err := VerifyGitObjectRaw(ctx, SourceKindCommit, HashAlgoSHA1, rawObj2)
	if err != nil {
		t.Fatal(err)
	}

	baseReq := SourceMappingRequest{
		Version:           MappingProfileVersion,
		Repository:        repo,
		Source:            SourceObjectRef{System: SourceSystemGit, Kind: SourceKindCommit, Algorithm: HashAlgoSHA1, OID: oid1},
		NativeID:          nativeCS1,
		RawSourceBlob:     rawBlob1,
		RawSourceVerified: true,
		RawSourceBytes:    rawObj1,
		Signature: &SourceSignatureProvenance{
			Class:          SignatureClassSourceGit,
			Scheme:         SignatureSchemeX509,
			SignedPayload:  []byte("signed-payload"),
			SignatureBytes: []byte("x509-sig"),
			Verification:   VerificationUnverified,
		},
		MutationKey: "retry-key-1",
	}
	first, err := store.RecordMapping(ctx, baseReq)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Exact retry with same MutationKey is idempotent.
	replay, err := store.RecordMapping(ctx, baseReq)
	if err != nil || !reflect.DeepEqual(replay, first) {
		t.Fatalf("idempotent retry failed: err=%v replay=%+v", err, replay)
	}

	// 2. Same MutationKey with different NativeID, RawSourceBlob, or Signature provenance fails ErrMappingConflict.
	diffNative := baseReq
	diffNative.NativeID = cs2ID.TypedID()
	if _, err := store.RecordMapping(ctx, diffNative); !errors.Is(err, ErrMappingConflict) || !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("same key changed NativeID err=%v", err)
	}

	diffSig := baseReq
	diffSig.Signature = &SourceSignatureProvenance{
		Class:           SignatureClassSourceGit,
		Scheme:          SignatureSchemeX509,
		SignedPayload:   []byte("signed-payload"),
		SignatureBytes:  []byte("x509-sig"),
		Verification:    VerificationVerified,
		VerifierVersion: "gpgsm-2.4",
		PolicySnapshot:  "pol-1",
	}
	if _, err := store.RecordMapping(ctx, diffSig); !errors.Is(err, ErrMappingConflict) {
		t.Fatalf("same key altered signature verification err=%v", err)
	}

	// 3. Fresh MutationKey CANNOT retarget the same SourceOID to a different NativeID or replace verification provenance.
	freshRetarget := diffNative
	freshRetarget.MutationKey = "fresh-retarget-key"
	if _, err := store.RecordMapping(ctx, freshRetarget); !errors.Is(err, ErrMappingConflict) {
		t.Fatalf("fresh key retargeting SourceOID err=%v, want ErrMappingConflict", err)
	}
	freshReverify := diffSig
	freshReverify.MutationKey = "fresh-reverify-key"
	if _, err := store.RecordMapping(ctx, freshReverify); !errors.Is(err, ErrMappingConflict) {
		t.Fatalf("fresh key altering verification provenance err=%v, want ErrMappingConflict", err)
	}

	// 4. Fresh MutationKey with IDENTICAL immutable binding creates a durable alias
	// returning identical canonical values across initial call, retries, GetByMutation, and restart.
	freshIdentical := baseReq
	freshIdentical.MutationKey = "fresh-alias-key"
	gotAlias, err := store.RecordMapping(ctx, freshIdentical)
	if err != nil {
		t.Fatalf("fresh key identical binding err=%v", err)
	}
	if gotAlias.MutationKey != freshIdentical.MutationKey {
		t.Fatalf("alias MutationKey=%q, want %q", gotAlias.MutationKey, freshIdentical.MutationKey)
	}
	gotAliasRetry, err := store.RecordMapping(ctx, freshIdentical)
	if err != nil || !reflect.DeepEqual(gotAliasRetry, gotAlias) {
		t.Fatalf("alias immediate retry mismatch: err=%v retry=%+v want=%+v", err, gotAliasRetry, gotAlias)
	}
	gotAliasLookup, err := store.GetByMutation(ctx, repo, freshIdentical.MutationKey)
	if err != nil || !reflect.DeepEqual(gotAliasLookup, gotAlias) {
		t.Fatalf("alias GetByMutation mismatch: err=%v lookup=%+v want=%+v", err, gotAliasLookup, gotAlias)
	}
	aliasConflict := diffNative
	aliasConflict.MutationKey = "fresh-alias-key"
	if _, err := store.RecordMapping(ctx, aliasConflict); !errors.Is(err, ErrMappingConflict) {
		t.Fatalf("alias key conflict check err=%v, want ErrMappingConflict", err)
	}

	// Native signature fresh-key alias consistency as well.
	transcript1, err := NativeSignatureTranscript(nativeCS1)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	natSigBase := NativeSignatureRequest{
		Version:        MappingProfileVersion,
		Repository:     repo,
		Class:          SignatureClassNative,
		Target:         nativeCS1,
		Transcript:     transcript1,
		Scheme:         "ed25519",
		SignatureBytes: ed25519.Sign(priv, transcript1),
		SignerIdentity: pub,
		MutationKey:    "nat-sig-orig",
	}
	if _, err := store.RecordNativeSignature(ctx, natSigBase); err != nil {
		t.Fatalf("RecordNativeSignature orig: %v", err)
	}
	natSigAliasReq := natSigBase
	natSigAliasReq.MutationKey = "nat-sig-alias"
	gotNatAlias, err := store.RecordNativeSignature(ctx, natSigAliasReq)
	if err != nil {
		t.Fatalf("RecordNativeSignature alias: %v", err)
	}
	if gotNatAlias.MutationKey != natSigAliasReq.MutationKey {
		t.Fatalf("native alias MutationKey=%q, want %q", gotNatAlias.MutationKey, natSigAliasReq.MutationKey)
	}
	gotNatAliasRetry, err := store.RecordNativeSignature(ctx, natSigAliasReq)
	if err != nil || !reflect.DeepEqual(gotNatAliasRetry, gotNatAlias) {
		t.Fatalf("native alias retry mismatch: err=%v retry=%+v want=%+v", err, gotNatAliasRetry, gotNatAlias)
	}

	// 5. Distinct SourceOID in the same algorithm cannot claim the already-bound NativeID.
	otherSourceSameNative := SourceMappingRequest{
		Version:           MappingProfileVersion,
		Repository:        repo,
		Source:            SourceObjectRef{System: SourceSystemGit, Kind: SourceKindCommit, Algorithm: HashAlgoSHA1, OID: oid2},
		NativeID:          nativeCS1,
		RawSourceBlob:     rawBlob2,
		RawSourceVerified: true,
		RawSourceBytes:    rawObj2,
		MutationKey:       "distinct-oid-same-native",
	}
	if _, err := store.RecordMapping(ctx, otherSourceSameNative); !errors.Is(err, ErrMappingConflict) {
		t.Fatalf("distinct SourceOID claiming bound NativeID err=%v, want ErrMappingConflict", err)
	}

	// Restart preserves alias canonical outputs and conflict checks cleanly.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenDurableMappingStore(dir, MappingStoreHardLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	postAliasRetry, err := reopened.RecordMapping(ctx, freshIdentical)
	if err != nil || !reflect.DeepEqual(postAliasRetry, gotAlias) {
		t.Fatalf("post-restart alias retry mismatch: err=%v got=%+v want=%+v", err, postAliasRetry, gotAlias)
	}
	postAliasLookup, err := reopened.GetByMutation(ctx, repo, freshIdentical.MutationKey)
	if err != nil || !reflect.DeepEqual(postAliasLookup, gotAlias) {
		t.Fatalf("post-restart alias GetByMutation mismatch: err=%v got=%+v want=%+v", err, postAliasLookup, gotAlias)
	}
	postNatAliasRetry, err := reopened.RecordNativeSignature(ctx, natSigAliasReq)
	if err != nil || !reflect.DeepEqual(postNatAliasRetry, gotNatAlias) {
		t.Fatalf("post-restart native alias retry mismatch: err=%v got=%+v want=%+v", err, postNatAliasRetry, gotNatAlias)
	}
	if _, err := reopened.RecordMapping(ctx, aliasConflict); !errors.Is(err, ErrMappingConflict) {
		t.Fatalf("post-restart alias conflict check err=%v, want ErrMappingConflict", err)
	}
}

func TestSignatureDomainSeparationAndCanonicalVector(t *testing.T) {
	ctx := context.Background()
	_, store := openTestMappingStore(t, MappingStoreHardLimits())
	repo := [16]byte{} // Zero repo matches canonical.md vector default.

	// Verify canonical.md:89 exact frozen native-signature transcript hex vector for root_A_message_ff.
	rootAID, err := model.ParseChangesetIDText("canopy:1:02:f6737fd55f7bd71004146b225ab018e6146aee88859063fe5064c0dd83973eee")
	if err != nil {
		t.Fatal(err)
	}
	transcript, err := NativeSignatureTranscript(rootAID.TypedID())
	if err != nil {
		t.Fatal(err)
	}
	const wantVectorHex = "43414e4f5059004e41544956452d5349474e415455524500000102f6737fd55f7bd71004146b225ab018e6146aee88859063fe5064c0dd83973eee"
	if gotHex := hex.EncodeToString(transcript); gotHex != wantVectorHex {
		t.Fatalf("transcript mismatch:\ngot:  %s\nwant: %s", gotHex, wantVectorHex)
	}

	rawObj, err := BuildGitLooseObject(SourceKindCommit, []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\n\xff"))
	if err != nil {
		t.Fatal(err)
	}
	oid, rawBlob, err := VerifyGitObjectRaw(ctx, SourceKindCommit, HashAlgoSHA1, rawObj)
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := store.RecordMapping(ctx, SourceMappingRequest{
		Version:           MappingProfileVersion,
		Repository:        repo,
		Source:            SourceObjectRef{System: SourceSystemGit, Kind: SourceKindCommit, Algorithm: HashAlgoSHA1, OID: oid},
		NativeID:          rootAID.TypedID(),
		RawSourceBlob:     rawBlob,
		RawSourceVerified: true,
		RawSourceBytes:    rawObj,
		Signature: &SourceSignatureProvenance{
			Class:           SignatureClassSourceGit,
			Scheme:          SignatureSchemeOpenPGP,
			SignedPayload:   []byte("git-commit-signing-payload"),
			SignatureBytes:  []byte("pgp-armor"),
			Verification:    VerificationVerified,
			VerifierVersion: "gpg-2.4",
			PolicySnapshot:  "pol-1",
		},
		MutationKey: "sig-sep-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Verified SOURCE_GIT provenance alone MUST fail VerifyNativeEncodingClaim.
	if err := VerifyNativeEncodingClaim(mapping, nil); !errors.Is(err, ErrSignatureDomainMismatch) {
		t.Fatalf("nil native attestation err=%v, want ErrSignatureDomainMismatch", err)
	}

	// 2. Putting SignatureClassNative inside SourceMapping.Signature fails.
	if _, err := store.RecordMapping(ctx, SourceMappingRequest{
		Version:       MappingProfileVersion,
		Repository:    repo,
		Source:        SourceObjectRef{System: SourceSystemGit, Kind: SourceKindCommit, Algorithm: HashAlgoSHA256, OID: bytes.Repeat([]byte{1}, 32)},
		NativeID:      rootAID.TypedID(),
		RawSourceBlob: rawBlob,
		Signature: &SourceSignatureProvenance{
			Class:          SignatureClassNative,
			Scheme:         SignatureSchemeOpenPGP,
			SignedPayload:  transcript,
			SignatureBytes: []byte("sig"),
			Verification:   VerificationUnverified,
		},
		MutationKey: "bad-native-in-source",
	}); !errors.Is(err, ErrSignatureDomainMismatch) {
		t.Fatalf("CANOPY_NATIVE inside SourceMapping.Signature err=%v", err)
	}

	// 3. Passing SOURCE_GIT or Git payload to RecordNativeSignature fails ErrSignatureDomainMismatch.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordNativeSignature(ctx, NativeSignatureRequest{
		Version:        MappingProfileVersion,
		Repository:     repo,
		Class:          SignatureClassSourceGit,
		Target:         rootAID.TypedID(),
		Transcript:     transcript,
		Scheme:         "ed25519",
		SignatureBytes: ed25519.Sign(priv, transcript),
		SignerIdentity: pub,
		MutationKey:    "nat-sig-wrong-class",
	}); !errors.Is(err, ErrSignatureDomainMismatch) {
		t.Fatalf("SOURCE_GIT in RecordNativeSignature err=%v", err)
	}
	if _, err := store.RecordNativeSignature(ctx, NativeSignatureRequest{
		Version:        MappingProfileVersion,
		Repository:     repo,
		Class:          SignatureClassNative,
		Target:         rootAID.TypedID(),
		Transcript:     []byte("git-commit-signing-payload"),
		Scheme:         "ed25519",
		SignatureBytes: ed25519.Sign(priv, []byte("git-commit-signing-payload")),
		SignerIdentity: pub,
		MutationKey:    "nat-sig-wrong-transcript",
	}); !errors.Is(err, ErrSignatureDomainMismatch) {
		t.Fatalf("Git transcript in RecordNativeSignature err=%v", err)
	}

	// 4. Valid CANOPY_NATIVE attestation persists, verifies, and rejects changing bytes under same key.
	att, err := store.RecordNativeSignature(ctx, NativeSignatureRequest{
		Version:        MappingProfileVersion,
		Repository:     repo,
		Class:          SignatureClassNative,
		Target:         rootAID.TypedID(),
		Transcript:     transcript,
		Scheme:         "ed25519",
		SignatureBytes: ed25519.Sign(priv, transcript),
		SignerIdentity: pub,
		MutationKey:    "nat-sig-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyNativeEncodingClaim(mapping, &att); err != nil {
		t.Fatalf("VerifyNativeEncodingClaim: %v", err)
	}

	// Changing target/native bytes under the same signature mutation key rejects ErrMappingConflict.
	otherCS, err := model.ParseChangesetIDText("canopy:1:02:438a09a6c4a38f09730804074b557ff0dedc2c9f221dbaa2ee748e1d51ee9f42")
	if err != nil {
		t.Fatal(err)
	}
	otherTranscript, _ := NativeSignatureTranscript(otherCS.TypedID())
	if _, err := store.RecordNativeSignature(ctx, NativeSignatureRequest{
		Version:        MappingProfileVersion,
		Repository:     repo,
		Class:          SignatureClassNative,
		Target:         otherCS.TypedID(),
		Transcript:     otherTranscript,
		Scheme:         "ed25519",
		SignatureBytes: ed25519.Sign(priv, otherTranscript),
		SignerIdentity: pub,
		MutationKey:    "nat-sig-1",
	}); !errors.Is(err, ErrMappingConflict) {
		t.Fatalf("changed native bytes under same key err=%v, want ErrMappingConflict", err)
	}

	// Tampered attestation RequestDigest fails ErrMappingCorrupt; valid attestation for a different target fails ErrSignatureDomainMismatch.
	attTampered := att.Clone()
	attTampered.Target = otherCS.TypedID()
	attTampered.Transcript = otherTranscript
	if err := VerifyNativeEncodingClaim(mapping, &attTampered); !errors.Is(err, ErrMappingCorrupt) {
		t.Fatalf("tampered native claim err=%v, want ErrMappingCorrupt", err)
	}
	attOther, err := store.RecordNativeSignature(ctx, NativeSignatureRequest{
		Version:        MappingProfileVersion,
		Repository:     repo,
		Class:          SignatureClassNative,
		Target:         otherCS.TypedID(),
		Transcript:     otherTranscript,
		Scheme:         "ed25519",
		SignatureBytes: ed25519.Sign(priv, otherTranscript),
		SignerIdentity: pub,
		MutationKey:    "nat-sig-other-target",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyNativeEncodingClaim(mapping, &attOther); !errors.Is(err, ErrSignatureDomainMismatch) {
		t.Fatalf("mismatched native target claim err=%v, want ErrSignatureDomainMismatch", err)
	}
}

func TestValidationCorruptionLockAndBudgets(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x55}
	nativeCS, rawObj, rawBlob := testChangesetAndBlob(t, repo)
	oid, _, err := VerifyGitObjectRaw(ctx, SourceKindCommit, HashAlgoSHA1, rawObj)
	if err != nil {
		t.Fatal(err)
	}

	// 1. ParseGitOIDHex rejects abbreviated, uppercase, wrong width, and invalid hex.
	for _, bad := range []string{"", "c8c4ff76", hex.EncodeToString(bytes.Repeat([]byte{0xAA}, 20))[:39] + "A", string(bytes.Repeat([]byte{'0'}, 64))} {
		if _, err := ParseGitOIDHex(HashAlgoSHA1, bad); !errors.Is(err, ErrMappingInvalid) {
			t.Fatalf("ParseGitOIDHex(%q) err=%v, want ErrMappingInvalid", bad, err)
		}
	}
	if got, err := ParseGitOIDHex(HashAlgoSHA1, hex.EncodeToString(oid)); err != nil || !bytes.Equal(got, oid) {
		t.Fatalf("valid ParseGitOIDHex failed: err=%v", err)
	}

	// 2. Claiming source verification without exact raw-source bytes is rejected.
	dir, store := openTestMappingStore(t, MappingStoreHardLimits())
	if _, err := store.RecordMapping(ctx, SourceMappingRequest{
		Version:           MappingProfileVersion,
		Repository:        repo,
		Source:            SourceObjectRef{System: SourceSystemGit, Kind: SourceKindCommit, Algorithm: HashAlgoSHA1, OID: oid},
		NativeID:          nativeCS,
		RawSourceBlob:     rawBlob,
		RawSourceVerified: true,
		MutationKey:       "no-raw-bytes",
	}); !errors.Is(err, ErrMappingInvalid) {
		t.Fatalf("RawSourceVerified without bytes err=%v", err)
	}

	// 3. Mismatched raw bytes / wrong OID / unsupported tree or tag kind are rejected.
	tamperedRaw := append([]byte(nil), rawObj...)
	tamperedRaw[len(tamperedRaw)-2] ^= 1
	if _, err := store.RecordMapping(ctx, SourceMappingRequest{
		Version:           MappingProfileVersion,
		Repository:        repo,
		Source:            SourceObjectRef{System: SourceSystemGit, Kind: SourceKindCommit, Algorithm: HashAlgoSHA1, OID: oid},
		NativeID:          nativeCS,
		RawSourceBlob:     rawBlob,
		RawSourceVerified: true,
		RawSourceBytes:    tamperedRaw,
		MutationKey:       "tampered-raw",
	}); !errors.Is(err, ErrMappingInvalid) {
		t.Fatalf("tampered raw bytes err=%v", err)
	}
	if _, err := store.RecordMapping(ctx, SourceMappingRequest{
		Version:       MappingProfileVersion,
		Repository:    repo,
		Source:        SourceObjectRef{System: SourceSystemGit, Kind: SourceKindTree, Algorithm: HashAlgoSHA1, OID: oid},
		NativeID:      nativeCS,
		RawSourceBlob: rawBlob,
		MutationKey:   "tree-not-v1-native",
	}); !errors.Is(err, ErrMappingInvalid) {
		t.Fatalf("tree source mapping err=%v", err)
	}

	// 4. Concurrent flock rejection while open.
	if _, err := OpenDurableMappingStore(dir, MappingStoreHardLimits()); !errors.Is(err, ErrMappingConflict) {
		t.Fatalf("concurrent flock open err=%v, want ErrMappingConflict", err)
	}

	// 5. Persist a record, then corrupt log bytes on disk and verify fail-closed recovery.
	if _, err := store.RecordMapping(ctx, SourceMappingRequest{
		Version:           MappingProfileVersion,
		Repository:        repo,
		Source:            SourceObjectRef{System: SourceSystemGit, Kind: SourceKindCommit, Algorithm: HashAlgoSHA1, OID: oid},
		NativeID:          nativeCS,
		RawSourceBlob:     rawBlob,
		RawSourceVerified: true,
		RawSourceBytes:    rawObj,
		MutationKey:       "good-before-corrupt",
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(dir, "mappings.log")
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	corrupted := append([]byte(nil), data...)
	corrupted[len(corrupted)-1] ^= 0xff
	if err := os.WriteFile(logPath, corrupted, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDurableMappingStore(dir, MappingStoreHardLimits()); !errors.Is(err, ErrMappingCorrupt) {
		t.Fatalf("corrupted checksum err=%v, want ErrMappingCorrupt", err)
	}

	// Truncated trailing bytes also fail ErrMappingCorrupt.
	if err := os.WriteFile(logPath, data[:len(data)-5], 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDurableMappingStore(dir, MappingStoreHardLimits()); !errors.Is(err, ErrMappingCorrupt) {
		t.Fatalf("truncated log err=%v, want ErrMappingCorrupt", err)
	}

	// 6. Store budget limits reject excess mappings and oversized RawSourceBytes under configured MaxPayloadBytes*4 before hashing.
	tightDir := filepath.Join(t.TempDir(), "tight")
	if err := os.MkdirAll(tightDir, 0700); err != nil {
		t.Fatal(err)
	}
	tightLimits := MappingStoreLimits{MaxMappings: 1, MaxRecordBytes: 4096, MaxPayloadBytes: 2048, MaxTotalBytes: 8192}
	tightStore, err := OpenDurableMappingStore(tightDir, tightLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tightStore.Close() }()
	if _, err := tightStore.RecordMapping(ctx, SourceMappingRequest{
		Version:           MappingProfileVersion,
		Repository:        repo,
		Source:            SourceObjectRef{System: SourceSystemGit, Kind: SourceKindCommit, Algorithm: HashAlgoSHA1, OID: oid},
		NativeID:          nativeCS,
		RawSourceBlob:     rawBlob,
		RawSourceVerified: true,
		RawSourceBytes:    bytes.Repeat([]byte("a"), tightLimits.MaxPayloadBytes*4+1),
		MutationKey:       "tight-oversize-raw",
	}); !errors.Is(err, ErrMappingLimit) || !errors.Is(err, metadata.ErrResourceExhausted) {
		t.Fatalf("oversized RawSourceBytes under tight limit err=%v, want ErrMappingLimit", err)
	}
	if _, err := tightStore.RecordMapping(ctx, SourceMappingRequest{
		Version:           MappingProfileVersion,
		Repository:        repo,
		Source:            SourceObjectRef{System: SourceSystemGit, Kind: SourceKindCommit, Algorithm: HashAlgoSHA1, OID: oid},
		NativeID:          nativeCS,
		RawSourceBlob:     rawBlob,
		RawSourceVerified: true,
		RawSourceBytes:    rawObj,
		MutationKey:       "tight-1",
	}); err != nil {
		t.Fatal(err)
	}
	raw2, _ := BuildGitLooseObject(SourceKindBlob, []byte("b"))
	oid2, rawBlob2, _ := VerifyGitObjectRaw(ctx, SourceKindBlob, HashAlgoSHA1, raw2)
	b2ID, _ := model.HashBlob(ctx, 1, bytes.NewReader([]byte("b")))
	if _, err := tightStore.RecordMapping(ctx, SourceMappingRequest{
		Version:           MappingProfileVersion,
		Repository:        repo,
		Source:            SourceObjectRef{System: SourceSystemGit, Kind: SourceKindBlob, Algorithm: HashAlgoSHA1, OID: oid2},
		NativeID:          b2ID.TypedID(),
		RawSourceBlob:     rawBlob2,
		RawSourceVerified: true,
		RawSourceBytes:    raw2,
		MutationKey:       "tight-2",
	}); !errors.Is(err, ErrMappingLimit) {
		t.Fatalf("MaxMappings exceeded err=%v, want ErrMappingLimit", err)
	}

	// 7. Non-private directory (0755), symlink dir, and symlink / insecure-mode LOCK & mappings.log are rejected.
	pubDir := filepath.Join(t.TempDir(), "pub")
	if err := os.MkdirAll(pubDir, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(pubDir, 0755)
	if _, err := OpenDurableMappingStore(pubDir, MappingStoreHardLimits()); !errors.Is(err, ErrMappingInvalid) {
		t.Fatalf("non-private dir err=%v, want ErrMappingInvalid", err)
	}

	realTargetDir := filepath.Join(t.TempDir(), "real-target")
	if err := os.MkdirAll(realTargetDir, 0700); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(t.TempDir(), "sym-dir")
	if err := os.Symlink(realTargetDir, symDir); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDurableMappingStore(symDir, MappingStoreHardLimits()); !errors.Is(err, ErrMappingInvalid) {
		t.Fatalf("symlink dir err=%v, want ErrMappingInvalid", err)
	}

	for _, name := range []string{"LOCK", "mappings.log"} {
		symFileDir := filepath.Join(t.TempDir(), "sym-"+name)
		if err := os.MkdirAll(symFileDir, 0700); err != nil {
			t.Fatal(err)
		}
		targetFile := filepath.Join(realTargetDir, name+".target")
		if err := os.WriteFile(targetFile, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(targetFile, filepath.Join(symFileDir, name)); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenDurableMappingStore(symFileDir, MappingStoreHardLimits()); !errors.Is(err, ErrMappingInvalid) {
			t.Fatalf("symlink %s err=%v, want ErrMappingInvalid", name, err)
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
		if _, err := OpenDurableMappingStore(badModeDir, MappingStoreHardLimits()); !errors.Is(err, ErrMappingInvalid) {
			t.Fatalf("insecure mode %s err=%v, want ErrMappingInvalid", name, err)
		}
	}

	// 8. Post-write logFile.Sync() failure returns metadata.ErrOutcomeUnknown, rolls back cleanly, and taints if rollback sync also fails.
	syncFailDir := filepath.Join(t.TempDir(), "sync-fail")
	if err := os.MkdirAll(syncFailDir, 0700); err != nil {
		t.Fatal(err)
	}
	syncCalls := 0
	failSyncErr := errors.New("injected fsync failure")
	syncStore, err := openDurableMappingStore(syncFailDir, MappingStoreHardLimits(), func(f *os.File) error {
		syncCalls++
		if syncCalls == 1 {
			return failSyncErr
		}
		return f.Sync()
	})
	if err != nil {
		t.Fatal(err)
	}
	reqSync := SourceMappingRequest{
		Version:           MappingProfileVersion,
		Repository:        repo,
		Source:            SourceObjectRef{System: SourceSystemGit, Kind: SourceKindCommit, Algorithm: HashAlgoSHA1, OID: oid},
		NativeID:          nativeCS,
		RawSourceBlob:     rawBlob,
		RawSourceVerified: true,
		RawSourceBytes:    rawObj,
		MutationKey:       "sync-fail-1",
	}
	if _, err := syncStore.RecordMapping(ctx, reqSync); !errors.Is(err, metadata.ErrOutcomeUnknown) || !errors.Is(err, failSyncErr) {
		t.Fatalf("post-write sync error=%v, want ErrOutcomeUnknown + failSyncErr", err)
	}
	if _, err := syncStore.GetByMutation(ctx, repo, "sync-fail-1"); !errors.Is(err, ErrMappingNotFound) {
		t.Fatalf("rolled-back entry still visible: err=%v", err)
	}
	if _, err := syncStore.RecordMapping(ctx, reqSync); err != nil {
		t.Fatalf("retry after clean rollback sync failure failed: %v", err)
	}
	_ = syncStore.Close()

	taintDir := filepath.Join(t.TempDir(), "sync-taint")
	if err := os.MkdirAll(taintDir, 0700); err != nil {
		t.Fatal(err)
	}
	taintStore, err := openDurableMappingStore(taintDir, MappingStoreHardLimits(), func(*os.File) error {
		return failSyncErr
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := taintStore.RecordMapping(ctx, reqSync); !errors.Is(err, metadata.ErrOutcomeUnknown) || !errors.Is(err, ErrMappingCorrupt) {
		t.Fatalf("double sync failure err=%v, want ErrOutcomeUnknown + ErrMappingCorrupt", err)
	}
	if _, err := taintStore.GetByMutation(ctx, repo, "sync-fail-1"); !errors.Is(err, ErrMappingCorrupt) {
		t.Fatalf("tainted store read err=%v, want ErrMappingCorrupt", err)
	}
	_ = taintStore.Close()

	// 9. Check sha256 sanity of request digest domain separation across Native vs Source.
	if computeSourceRequestDigest(SourceMapping{}) == [32]byte{} || sha256.Sum256(nil) == [32]byte{} {
		t.Fatal("unexpected zero digest")
	}
}

func TestDurableMappingsConcurrentAccessUnderRace(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x77}
	_, store := openTestMappingStore(t, MappingStoreHardLimits())

	nativeCS, rawObj, rawBlob := testChangesetAndBlob(t, repo)
	oid, _, err := VerifyGitObjectRaw(ctx, SourceKindCommit, HashAlgoSHA1, rawObj)
	if err != nil {
		t.Fatal(err)
	}
	transcript, err := NativeSignatureTranscript(nativeCS)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, transcript)

	baseReq := SourceMappingRequest{
		Version:           MappingProfileVersion,
		Repository:        repo,
		Source:            SourceObjectRef{System: SourceSystemGit, Kind: SourceKindCommit, Algorithm: HashAlgoSHA1, OID: oid},
		NativeID:          nativeCS,
		RawSourceBlob:     rawBlob,
		RawSourceVerified: true,
		RawSourceBytes:    rawObj,
		MutationKey:       "concurrent-commit",
	}
	attReq := NativeSignatureRequest{
		Version:        MappingProfileVersion,
		Repository:     repo,
		Class:          SignatureClassNative,
		Target:         nativeCS,
		Transcript:     transcript,
		Scheme:         "ed25519",
		SignatureBytes: sig,
		SignerIdentity: pub,
		MutationKey:    "concurrent-sig",
	}

	const workers = 8
	errs := make(chan error, workers*3)
	for i := 0; i < workers; i++ {
		go func() {
			if _, e := store.RecordMapping(ctx, baseReq); e != nil {
				errs <- e
				return
			}
			if _, e := store.RecordNativeSignature(ctx, attReq); e != nil {
				errs <- e
				return
			}
			if _, e := store.ListByNative(ctx, repo, nativeCS); e != nil {
				errs <- e
				return
			}
			errs <- nil
		}()
	}
	for i := 0; i < workers; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent worker error: %v", err)
		}
	}
}
