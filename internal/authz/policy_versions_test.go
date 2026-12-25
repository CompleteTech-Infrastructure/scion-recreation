//go:build darwin || linux

package authz_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
)

type pvClock struct {
	mu  sync.Mutex
	now time.Time
	err error
}

func newPVClock(t time.Time) *pvClock { return &pvClock{now: t} }

func (c *pvClock) Now() (time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now, c.err
}

func (c *pvClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t
	c.err = nil
	c.mu.Unlock()
}

func (c *pvClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func (c *pvClock) SetError(err error) {
	c.mu.Lock()
	c.err = err
	c.mu.Unlock()
}

type pvHarness struct {
	store          *authz.LocalPolicyStore
	authority      *authz.PolicyAuthority
	verifier       *authz.SessionVerifier
	clock          *pvClock
	dir            string
	scope          authz.RepositoryScope
	repoBytes      [16]byte
	idPriv         ed25519.PrivateKey
	sessPriv       ed25519.PrivateKey
	authPriv       ed25519.PrivateKey
	authPub        ed25519.PublicKey
	freshnessBound time.Duration
	clockError     time.Duration
}

func pvIdentityTranscript(c authz.IdentityClaims) []byte {
	var b bytes.Buffer
	b.WriteString("CANOPY\x00INTERNAL-IDENTITY\x00V1\x00")
	for _, s := range []string{c.Issuer, c.KeyID, c.Subject, string(c.Class), c.Audience} {
		_ = binary.Write(&b, binary.BigEndian, uint32(len(s)))
		b.WriteString(s)
	}
	_ = binary.Write(&b, binary.BigEndian, c.NotBeforeUnix)
	_ = binary.Write(&b, binary.BigEndian, c.ExpiresAtUnix)
	return b.Bytes()
}

func pvSessionTranscript(c authz.SessionClaims) []byte {
	var b bytes.Buffer
	b.WriteString("CANOPY\x00INTERNAL-SESSION\x00V1\x00")
	for _, s := range []string{c.AuthorityIssuer, c.KeyID, c.Principal.Issuer, c.Principal.Subject, string(c.Principal.Class), c.Audience, c.Tenant} {
		_ = binary.Write(&b, binary.BigEndian, uint32(len(s)))
		b.WriteString(s)
	}
	b.Write(c.CredentialHash[:])
	b.Write(c.Repository[:])
	b.Write(c.Session[:])
	_ = binary.Write(&b, binary.BigEndian, c.Generation)
	_ = binary.Write(&b, binary.BigEndian, c.NotBeforeUnix)
	_ = binary.Write(&b, binary.BigEndian, c.ExpiresAtUnix)
	return b.Bytes()
}

func newPVHarness(t *testing.T, dir string, clock *pvClock, clockErr, freshnessBound time.Duration) *pvHarness {
	t.Helper()
	if dir == "" {
		dir = filepath.Join(t.TempDir(), "policy-store")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatalf("Mkdir 0700: %v", err)
		}
	}
	if clock == nil {
		clock = newPVClock(time.Unix(1000, 0))
	}
	store, err := authz.OpenLocalPolicyStore(dir)
	if err != nil {
		t.Fatalf("OpenLocalPolicyStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	idPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, 32))
	sessPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, 32))
	authPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x33}, 32))
	idPub := idPriv.Public().(ed25519.PublicKey)
	sessPub := sessPriv.Public().(ed25519.PublicKey)
	authPub := authPriv.Public().(ed25519.PublicKey)

	resolver, err := authz.NewIdentityResolver(
		"authority-A",
		map[string]map[string]ed25519.PublicKey{"issuer-A": {"id-key-1": idPub}},
		clock.Now,
		func(context.Context, authz.IdentityClaims) (authz.RevocationState, error) {
			return authz.RevocationActive, nil
		},
	)
	if err != nil {
		t.Fatalf("NewIdentityResolver: %v", err)
	}
	verifier, err := authz.NewSessionVerifier(
		resolver,
		"authority-A",
		map[string]map[string]ed25519.PublicKey{"session-auth": {"sess-key-1": sessPub}},
		clock.Now,
	)
	if err != nil {
		t.Fatalf("NewSessionVerifier: %v", err)
	}
	authority, err := authz.NewPolicyAuthority(authz.PolicyAuthorityConfig{
		Store:    store,
		Verifier: verifier,
		Clock: authz.PolicyClockConfig{
			Now:             clock.Now,
			ClockError:      clockErr,
			ClockErrorKnown: true,
		},
		FreshnessBound: freshnessBound,
		SignerIssuer:   "policy-authority",
		SignerKeyID:    "auth-key-1",
		SignerKey:      authPriv,
	})
	if err != nil {
		t.Fatalf("NewPolicyAuthority: %v", err)
	}
	var repoBytes [16]byte
	repoBytes[0] = 0xab
	repoBytes[15] = 0xcd
	return &pvHarness{
		store:          store,
		authority:      authority,
		verifier:       verifier,
		clock:          clock,
		dir:            dir,
		scope:          authz.RepositoryScope{TenantID: "tenant-1", RepositoryID: hex.EncodeToString(repoBytes[:])},
		repoBytes:      repoBytes,
		idPriv:         idPriv,
		sessPriv:       sessPriv,
		authPriv:       authPriv,
		authPub:        authPub,
		freshnessBound: freshnessBound,
		clockError:     clockErr,
	}
}

func (h *pvHarness) signActor(t *testing.T, subject string, repo [16]byte, sessSeed byte, startUnix, endUnix int64) (*authz.IdentityCredential, *authz.SessionProof) {
	t.Helper()
	idClaims := authz.IdentityClaims{
		Issuer:        "issuer-A",
		KeyID:         "id-key-1",
		Subject:       subject,
		Class:         authz.Human,
		Audience:      "authority-A",
		NotBeforeUnix: startUnix - 100,
		ExpiresAtUnix: endUnix + 100,
	}
	cred := &authz.IdentityCredential{
		Claims:    idClaims,
		Signature: ed25519.Sign(h.idPriv, pvIdentityTranscript(idClaims)),
	}
	credHash, err := authz.IdentityCredentialHash(cred)
	if err != nil {
		t.Fatalf("IdentityCredentialHash: %v", err)
	}
	var sessID [32]byte
	sessID[0] = sessSeed
	sessID[31] = 0x99
	sessClaims := authz.SessionClaims{
		AuthorityIssuer: "session-auth",
		KeyID:           "sess-key-1",
		Principal:       authz.PrincipalID{Issuer: "issuer-A", Subject: subject, Class: authz.Human},
		CredentialHash:  credHash,
		Audience:        "authority-A",
		Tenant:          h.scope.TenantID,
		Repository:      repo,
		Session:         sessID,
		Generation:      1,
		NotBeforeUnix:   startUnix,
		ExpiresAtUnix:   endUnix,
	}
	proof := &authz.SessionProof{
		Version:   1,
		Claims:    sessClaims,
		Signature: ed25519.Sign(h.sessPriv, pvSessionTranscript(sessClaims)),
	}
	return cred, proof
}

func (h *pvHarness) authActor(t *testing.T, subject string, sessSeed byte, startUnix, endUnix int64) authz.VerifiedSession {
	t.Helper()
	cred, proof := h.signActor(t, subject, h.repoBytes, sessSeed, startUnix, endUnix)
	vs, err := h.authority.Authenticate(context.Background(), h.scope, cred, proof)
	if err != nil {
		t.Fatalf("Authenticate(%s): %v", subject, err)
	}
	return vs
}

func (h *pvHarness) policySnapshot(version uint64, admin, writer authz.PrincipalID) authz.PolicySnapshot {
	return authz.PolicySnapshot{
		Repository: authz.RepositoryPolicy{
			Scope:   h.scope,
			Version: version,
			Roles: []authz.RepositoryRole{
				{Name: "admin", Allow: []authz.RepositoryCapability{authz.RepositoryAdmin, authz.RepositoryRead, authz.RepositoryMetadataRead, authz.RepositoryHistoryRead}},
				{Name: "writer", Allow: []authz.RepositoryCapability{authz.RepositoryRead, authz.RepositoryWrite}},
			},
			Members: []authz.RepositoryMember{
				{Principal: admin, Active: true, Roles: []string{"admin"}},
				{Principal: writer, Active: true, Roles: []string{"writer"}},
			},
		},
		Paths: authz.PathPolicy{
			Scope:   h.scope,
			Version: version,
			Rules: []authz.PathRule{
				{Principal: admin, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
				{Principal: writer, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList}},
				{Principal: writer, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathRead, authz.PathWrite}},
				{Principal: writer, Selector: authz.PathSelector{Path: []byte("secret")}, Deny: []authz.PathAction{authz.PathTraverse, authz.PathRead, authz.PathWrite}},
			},
		},
	}
}

func (h *pvHarness) newGuard(t *testing.T, audience string, clock *pvClock, clockErr, bound time.Duration, feed authz.PolicyFeed, autoSync bool) *authz.PolicyFreshnessGuard {
	t.Helper()
	g, err := authz.NewPolicyFreshnessGuard(authz.PolicyFreshnessGuardConfig{
		Scope:    h.scope,
		Audience: audience,
		Clock: authz.PolicyClockConfig{
			Now:             clock.Now,
			ClockError:      clockErr,
			ClockErrorKnown: true,
		},
		FreshnessBound: bound,
		AuthorityKeys:  map[string]map[string]ed25519.PublicKey{"policy-authority": {"auth-key-1": h.authPub}},
		Feed:           feed,
		AutoSync:       autoSync,
		AuditSink:      h.store,
	})
	if err != nil {
		t.Fatalf("NewPolicyFreshnessGuard: %v", err)
	}
	return g
}

func pvBlobTarget(seed byte) [35]byte {
	tid, _ := model.NewTypedID(model.BlobKind, sha256.Sum256([]byte{seed}))
	raw, _ := tid.MarshalBinary()
	var out [35]byte
	copy(out[:], raw)
	return out
}

func pvChangesetTarget(seed byte) [35]byte {
	tid, _ := model.NewTypedID(model.ChangesetKind, sha256.Sum256([]byte{seed}))
	raw, _ := tid.MarshalBinary()
	var out [35]byte
	copy(out[:], raw)
	return out
}

type scriptableFeed struct {
	mu    sync.Mutex
	calls atomic.Int64
	fn    func(ctx context.Context, scope authz.RepositoryScope, audience string, sinceSeq uint64) (authz.PolicyFeedUpdate, error)
}

func (f *scriptableFeed) PullPolicyFeed(ctx context.Context, scope authz.RepositoryScope, audience string, sinceSeq uint64) (authz.PolicyFeedUpdate, error) {
	f.calls.Add(1)
	f.mu.Lock()
	fn := f.fn
	f.mu.Unlock()
	return fn(ctx, scope, audience, sinceSeq)
}

func TestPolicyVersionsPersistenceCASAndReopen(t *testing.T) {
	ctx := context.Background()
	h := newPVHarness(t, "", nil, 0, authz.MaxFreshnessBound)
	admin := h.authActor(t, "admin-secret", 1, 900, 2000)
	writer := h.authActor(t, "writer-secret", 2, 900, 2000)

	v0 := h.policySnapshot(0, admin.Claims().Principal, writer.Claims().Principal)
	// Non-admin cannot bootstrap.
	if _, _, err := h.authority.BootstrapPolicy(ctx, h.scope, writer, v0); !errors.Is(err, authz.ErrRepositoryDenied) {
		t.Fatalf("non-admin bootstrap = %v; want denied", err)
	}
	// Non-zero initial version rejected.
	badVer := h.policySnapshot(1, admin.Claims().Principal, writer.Claims().Principal)
	if _, _, err := h.authority.BootstrapPolicy(ctx, h.scope, admin, badVer); !errors.Is(err, authz.ErrPolicyInvalidArgument) {
		t.Fatalf("version 1 bootstrap = %v; want invalid", err)
	}

	rec0, audit0, err := h.authority.BootstrapPolicy(ctx, h.scope, admin, v0)
	if err != nil || rec0.Version != 0 || audit0.Sequence != 1 || audit0.Kind != authz.AuditPolicyBootstrap {
		t.Fatalf("BootstrapPolicy: rec=%v audit=%v err=%v", rec0, audit0, err)
	}
	// Duplicate bootstrap rejected.
	if _, _, err := h.authority.BootstrapPolicy(ctx, h.scope, admin, v0); !errors.Is(err, authz.ErrPolicyConflict) {
		t.Fatalf("duplicate bootstrap = %v; want conflict", err)
	}

	// Self-escalation via UpdatePolicy is rejected under old head.
	escalated := h.policySnapshot(1, admin.Claims().Principal, writer.Claims().Principal)
	escalated.Repository.Roles[0].Allow = append(escalated.Repository.Roles[0].Allow, authz.RepositoryApprove)
	if _, _, err := h.authority.UpdatePolicy(ctx, h.scope, admin, 0, rec0.Digest, escalated); !errors.Is(err, authz.ErrRepositoryDenied) {
		t.Fatalf("self-escalation update = %v; want denied", err)
	}

	// Valid CAS v0 -> v1.
	v1 := h.policySnapshot(1, admin.Claims().Principal, writer.Claims().Principal)
	v1.Paths.Rules = append(v1.Paths.Rules, authz.PathRule{
		Principal: writer.Claims().Principal,
		Selector:  authz.PathSelector{Path: []byte("docs")},
		Allow:     []authz.PathAction{authz.PathRead},
	})
	rec1, audit1, err := h.authority.UpdatePolicy(ctx, h.scope, admin, 0, rec0.Digest, v1)
	if err != nil || rec1.Version != 1 || audit1.PreviousVersion != 0 || audit1.PreviousDigest != rec0.Digest {
		t.Fatalf("UpdatePolicy v1: rec=%v audit=%v err=%v", rec1, audit1, err)
	}

	// Stale CAS with v0 expectation fails with conflict.
	if _, _, err := h.authority.UpdatePolicy(ctx, h.scope, admin, 0, rec0.Digest, v1); !errors.Is(err, authz.ErrPolicyConflict) {
		t.Fatalf("stale CAS = %v; want conflict", err)
	}

	// Close and reopen store + authority on the same disk directory.
	if err := h.store.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
	if _, err := h.store.CurrentPolicyHead(ctx, h.scope); !errors.Is(err, authz.ErrPolicyPersistence) {
		t.Fatalf("closed store read = %v; want persistence error", err)
	}

	reopened := newPVHarness(t, h.dir, h.clock, 0, authz.MaxFreshnessBound)
	admin2 := reopened.authActor(t, "admin-secret", 1, 900, 2000)
	writer2 := reopened.authActor(t, "writer-secret", 2, 900, 2000)

	head, _, err := reopened.authority.CurrentPolicy(ctx, h.scope, admin2)
	if err != nil || head.Version != 1 || head.Digest != rec1.Digest || !bytes.Equal(head.Canonical, rec1.Canonical) {
		t.Fatalf("CurrentPolicy after reopen = %v, err=%v", head, err)
	}
	got0, _, err := reopened.authority.GetPolicyVersion(ctx, h.scope, admin2, 0)
	if err != nil || got0.Version != 0 || got0.Digest != rec0.Digest || !bytes.Equal(got0.Canonical, rec0.Canonical) {
		t.Fatalf("GetPolicyVersion(0) after reopen = %v, err=%v", got0, err)
	}
	// Mutating returned snapshot bytes cannot alias persisted state.
	got0.Snapshot.Paths.Rules[0].Selector.Root = false
	got0Again, _, err := reopened.authority.GetPolicyVersion(ctx, h.scope, admin2, 0)
	if err != nil || !got0Again.Snapshot.Paths.Rules[0].Selector.Root {
		t.Fatal("returned PolicySnapshot retained mutable alias")
	}

	// Evaluate repository & paths at v1 (allowing docs, denying secret/hidden).
	if dec, _, err := reopened.authority.EvaluatePath(ctx, h.scope, writer2, 1, authz.PathSelector{Path: []byte("docs/readme")}, authz.PathRead); err != nil || !dec.Allowed || dec.PolicyVersion != 1 {
		t.Fatalf("EvaluatePath docs = %v, %v", dec, err)
	}
	if _, _, err := reopened.authority.EvaluatePath(ctx, h.scope, writer2, 1, authz.PathSelector{Path: []byte("secret/hidden-file-name")}, authz.PathRead); !errors.Is(err, authz.ErrPathDenied) {
		t.Fatalf("EvaluatePath secret = %v; want denied", err)
	}
	// Old version v0 rejected at evaluation.
	if _, _, err := reopened.authority.EvaluateRepository(ctx, h.scope, writer2, 0, authz.RepositoryRead); !errors.Is(err, authz.ErrRepositoryDenied) {
		t.Fatalf("EvaluateRepository stale v0 = %v; want denied", err)
	}

	// Audit records persist across reopen and never contain credential signatures or hidden path bytes.
	audits, err := reopened.authority.ListAuditRecords(ctx, h.scope, admin2, 0, 50)
	if err != nil || len(audits) < 5 {
		t.Fatalf("ListAuditRecords = %d, %v", len(audits), err)
	}
	for i, a := range audits {
		if a.Sequence != uint64(i+1) {
			t.Fatalf("audit seq gap at %d: got %d", i, a.Sequence)
		}
		if bytes.Contains([]byte(a.ReasonCode), []byte("hidden-file-name")) ||
			bytes.Contains([]byte(a.Action), []byte("hidden-file-name")) ||
			bytes.Contains([]byte(a.ResourceClass), []byte("hidden-file-name")) {
			t.Fatalf("hidden path leaked in audit record %+v", a)
		}
	}
}

func TestPolicyStoreTamperAndHostileScopeIsolation(t *testing.T) {
	ctx := context.Background()
	h := newPVHarness(t, "", nil, 0, authz.MaxFreshnessBound)

	// Hostile tenant/repo bytes (slashes, NUL, non-UTF-8, dot-dot) stay confined.
	hostileScope := authz.RepositoryScope{TenantID: "../../etc/\x00\xff", RepositoryID: "../secret/\x00"}
	rawBytes := []byte("hostile-scope-policy")
	snap := authz.PolicySnapshot{
		Repository: authz.RepositoryPolicy{Scope: hostileScope, Version: 0},
		Paths:      authz.PathPolicy{Scope: hostileScope, Version: 0},
	}
	canon, err := authz.EncodePolicySnapshot(snap)
	if err != nil {
		t.Fatal(err)
	}
	_ = rawBytes
	audit := authz.PolicyAuditRecord{
		TimestampMillis: 1000_000,
		Kind:            authz.AuditPolicyBootstrap,
		Scope:           hostileScope,
		Action:          "administer-policy",
		ResourceClass:   "policy",
		Result:          authz.AuditResultAllow,
		PolicyDigest:    sha256.Sum256(canon),
		ReasonCode:      "bootstrap",
	}
	if _, err := h.store.BootstrapPolicy(ctx, authz.PolicyVersionRecord{
		Scope: hostileScope, Version: 0, Canonical: canon, Snapshot: snap,
	}, audit); err != nil {
		t.Fatalf("hostile scope bootstrap failed: %v", err)
	}
	got, err := h.store.CurrentPolicyHead(ctx, hostileScope)
	if err != nil || got.Scope != hostileScope {
		t.Fatalf("hostile scope read = %v, %v", got, err)
	}

	// Concurrent second open on the same directory fails due to exclusive flock.
	if second, err := authz.OpenLocalPolicyStore(h.dir); second != nil || !errors.Is(err, authz.ErrPolicyPersistence) {
		t.Fatalf("concurrent open bypassed flock: store=%v err=%v", second, err)
	}
	// Close first store before reopening cleanly to confirm persistence.
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	reopenedClean, err := authz.OpenLocalPolicyStore(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	gotClean, err := reopenedClean.CurrentPolicyHead(ctx, hostileScope)
	_ = reopenedClean.Close()
	if err != nil || gotClean.Scope != hostileScope {
		t.Fatalf("clean reopen hostile scope failed: %v %v", gotClean, err)
	}

	// Non-0700 or symlinked root directory is rejected by OpenLocalPolicyStore.
	badModeDir := filepath.Join(t.TempDir(), "world-read")
	if err := os.Mkdir(badModeDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badModeDir, 0755); err != nil {
		t.Fatal(err)
	}
	if s, err := authz.OpenLocalPolicyStore(badModeDir); s != nil || !errors.Is(err, authz.ErrPolicyPersistence) {
		t.Fatalf("non-0700 dir accepted: store=%v err=%v", s, err)
	}
	symlinkDir := filepath.Join(t.TempDir(), "sym-root")
	if err := os.Symlink(h.dir, symlinkDir); err != nil {
		t.Fatal(err)
	}
	if s, err := authz.OpenLocalPolicyStore(symlinkDir); s != nil || !errors.Is(err, authz.ErrPolicyPersistence) {
		t.Fatalf("symlink root accepted: store=%v err=%v", s, err)
	}

	// Corrupting head.bin on disk causes fail-closed ErrPolicyPersistence on reopen.
	var matches []string
	err = filepath.WalkDir(h.dir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && filepath.Base(path) == "head.bin" {
			matches = append(matches, path)
		}
		return nil
	})
	if err != nil || len(matches) != 1 {
		t.Fatalf("walk head.bin: matches=%v err=%v", matches, err)
	}
	data, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 0xff
	if err := os.WriteFile(matches[0], data, 0600); err != nil {
		t.Fatal(err)
	}
	reopened, err := authz.OpenLocalPolicyStore(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.CurrentPolicyHead(ctx, hostileScope); !errors.Is(err, authz.ErrPolicyPersistence) {
		t.Fatalf("tampered head.bin accepted: %v", err)
	}
}

func TestPolicyAuditableRevocationsTerminalAndCrossRepoIsolation(t *testing.T) {
	ctx := context.Background()
	h := newPVHarness(t, "", nil, 250*time.Millisecond, authz.MaxFreshnessBound)
	admin := h.authActor(t, "admin", 1, 900, 2000)
	writer := h.authActor(t, "writer", 2, 900, 2000)
	writerSess2 := h.authActor(t, "writer", 3, 900, 2000)

	if _, _, err := h.authority.BootstrapPolicy(ctx, h.scope, admin, h.policySnapshot(0, admin.Claims().Principal, writer.Claims().Principal)); err != nil {
		t.Fatal(err)
	}

	// Set up an independent second repository using the EXACT same writer credential!
	var otherRepo [16]byte
	otherRepo[0] = 0xfe
	otherScope := authz.RepositoryScope{TenantID: h.scope.TenantID, RepositoryID: hex.EncodeToString(otherRepo[:])}
	otherAdminCred, otherAdminProof := h.signActor(t, "admin", otherRepo, 10, 900, 2000)
	otherAdmin, err := h.authority.Authenticate(ctx, otherScope, otherAdminCred, otherAdminProof)
	if err != nil {
		t.Fatal(err)
	}
	otherWriterCred, otherWriterProof := h.signActor(t, "writer", otherRepo, 11, 900, 2000)
	otherWriter, err := h.authority.Authenticate(ctx, otherScope, otherWriterCred, otherWriterProof)
	if err != nil {
		t.Fatal(err)
	}
	if otherWriter.Claims().CredentialHash != writer.Claims().CredentialHash {
		t.Fatal("fixture did not share credential hash across repositories")
	}
	otherSnap := h.policySnapshot(0, otherAdmin.Claims().Principal, otherWriter.Claims().Principal)
	otherSnap.Repository.Scope = otherScope
	otherSnap.Paths.Scope = otherScope
	if _, _, err := h.authority.BootstrapPolicy(ctx, otherScope, otherAdmin, otherSnap); err != nil {
		t.Fatal(err)
	}

	// Issue two read grants on writer session 2 and one on writer session 1.
	g1, _, err := h.authority.IssueGrant(ctx, h.scope, writer, authz.GrantRequest{
		Purpose:    authz.GrantPurposeRead,
		TargetKind: authz.GrantTargetBlob,
		TargetID:   pvBlobTarget(1),
		Audience:   "node-A",
		Selection:  authz.PathSelector{Path: []byte("public/a.txt")},
	})
	if err != nil {
		t.Fatal(err)
	}
	g2, _, err := h.authority.IssueGrant(ctx, h.scope, writerSess2, authz.GrantRequest{
		Purpose:    authz.GrantPurposeRead,
		TargetKind: authz.GrantTargetBlob,
		TargetID:   pvBlobTarget(2),
		Audience:   "node-A",
		Selection:  authz.PathSelector{Path: []byte("public/b.txt")},
	})
	if err != nil {
		t.Fatal(err)
	}
	g3, _, err := h.authority.IssueGrant(ctx, h.scope, writerSess2, authz.GrantRequest{
		Purpose:    authz.GrantPurposeRead,
		TargetKind: authz.GrantTargetBlob,
		TargetID:   pvBlobTarget(3),
		Audience:   "node-A",
		Selection:  authz.PathSelector{Path: []byte("public/c.txt")},
	})
	if err != nil {
		t.Fatal(err)
	}

	guard := h.newGuard(t, "node-A", h.clock, 250*time.Millisecond, authz.MaxFreshnessBound, h.authority, true)
	if err := guard.SyncFeed(ctx); err != nil {
		t.Fatalf("SyncFeed: %v", err)
	}
	if dec, err := guard.VerifyGrant(ctx, g1, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); err != nil || !dec.Allowed {
		t.Fatalf("initial g1 verify: %v %v", dec, err)
	}

	// Non-admin cannot revoke.
	if _, err := h.authority.RevokeGrant(ctx, h.scope, writer, g1.GrantID, "unauthorized"); !errors.Is(err, authz.ErrRepositoryDenied) {
		t.Fatalf("non-admin revoke = %v; want denied", err)
	}

	// 1. Grant revocation invalidates g1 immediately on feed sync while leaving g2 valid.
	if _, err := h.authority.RevokeGrant(ctx, h.scope, admin, g1.GrantID, "compromised_grant"); err != nil {
		t.Fatal(err)
	}
	if err := guard.SyncFeed(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := guard.VerifyGrant(ctx, g1, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); !errors.Is(err, authz.ErrGrantDenied) {
		t.Fatalf("revoked grant g1 accepted: %v", err)
	}
	if dec, err := guard.VerifyGrant(ctx, g2, authz.GrantPurposeRead, writerSess2.Claims().Principal, writerSess2.Claims().Session); err != nil || !dec.Allowed {
		t.Fatalf("unrelated grant g2 failed: %v %v", dec, err)
	}

	// 2. Session revocation invalidates writer session 1 while leaving writer session 2 valid.
	if _, err := h.authority.RevokeSession(ctx, h.scope, admin, writer.Claims().Session, "session_logout"); err != nil {
		t.Fatal(err)
	}
	writerCred, writerProof := h.signActor(t, "writer", h.repoBytes, 2, 900, 2000)
	if _, err := h.authority.Authenticate(ctx, h.scope, writerCred, writerProof); !errors.Is(err, authz.ErrUnauthenticated) {
		t.Fatalf("revoked session re-authenticated: %v", err)
	}
	if _, _, err := h.authority.IssueGrant(ctx, h.scope, writer, authz.GrantRequest{
		Purpose: authz.GrantPurposeRead, TargetKind: authz.GrantTargetBlob, TargetID: pvBlobTarget(4), Audience: "node-A", Selection: authz.PathSelector{Path: []byte("public/d.txt")},
	}); !errors.Is(err, authz.ErrUnauthenticated) {
		t.Fatalf("revoked session issued grant: %v", err)
	}
	if dec, err := guard.VerifyGrant(ctx, g2, authz.GrantPurposeRead, writerSess2.Claims().Principal, writerSess2.Claims().Session); err != nil || !dec.Allowed {
		t.Fatalf("other session grant g2 failed: %v %v", dec, err)
	}

	// 3. Credential revocation fences writerSess2 AND g2/g3 in h.scope,
	// while otherScope using the same credential remains valid!
	if _, err := h.authority.RevokeCredential(ctx, h.scope, admin, writer.Claims().CredentialHash, "credential_compromise"); err != nil {
		t.Fatal(err)
	}
	if err := guard.SyncFeed(ctx); err != nil {
		t.Fatal(err)
	}
	for _, g := range []authz.IssuedGrant{g2, g3} {
		if _, err := guard.VerifyGrant(ctx, g, authz.GrantPurposeRead, writerSess2.Claims().Principal, writerSess2.Claims().Session); !errors.Is(err, authz.ErrGrantDenied) {
			t.Fatalf("grant under revoked credential accepted: %v", err)
		}
	}
	if _, err := h.authority.Authenticate(ctx, otherScope, otherWriterCred, otherWriterProof); err != nil {
		t.Fatalf("unrelated repo with same credential failed: %v", err)
	}

	// 4. Policy version revocation fails closed and survives reopen.
	if _, err := h.authority.RevokePolicyVersion(ctx, h.scope, admin, 0, "emergency_lockdown"); err != nil {
		t.Fatal(err)
	}
	if err := guard.SyncFeed(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.authority.IssueGrant(ctx, h.scope, admin, authz.GrantRequest{
		Purpose: authz.GrantPurposeRead, TargetKind: authz.GrantTargetChangeset, TargetID: pvChangesetTarget(1), Audience: "node-A", Selection: authz.PathSelector{Root: true},
	}); !errors.Is(err, authz.ErrPolicyRestartRequired) {
		t.Fatalf("revoked policy issued grant: %v", err)
	}

	// Reopen store and confirm all revocations and audit records remain enforced.
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	h2 := newPVHarness(t, h.dir, h.clock, 250*time.Millisecond, authz.MaxFreshnessBound)
	adminReopened := h2.authActor(t, "admin", 1, 900, 2000)
	if _, _, err := h2.authority.IssueGrant(ctx, h.scope, adminReopened, authz.GrantRequest{
		Purpose: authz.GrantPurposeRead, TargetKind: authz.GrantTargetChangeset, TargetID: pvChangesetTarget(1), Audience: "node-A", Selection: authz.PathSelector{Root: true},
	}); !errors.Is(err, authz.ErrPolicyRestartRequired) {
		t.Fatalf("revoked policy accepted after reopen: %v", err)
	}
	audits, err := h2.authority.ListAuditRecords(ctx, h.scope, adminReopened, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	seenRev := map[authz.PolicyAuditKind]bool{}
	for _, a := range audits {
		seenRev[a.Kind] = true
	}
	for _, want := range []authz.PolicyAuditKind{
		authz.AuditGrantRevocation, authz.AuditSessionRevocation,
		authz.AuditCredentialRevocation, authz.AuditPolicyRevocation,
	} {
		if !seenRev[want] {
			t.Fatalf("missing audit record kind %d after reopen", want)
		}
	}
}

func TestGrantExpiryClockUncertaintyAndPolicyVersionInvalidation(t *testing.T) {
	ctx := context.Background()
	clk := newPVClock(time.Unix(1000, 0)) // 1_000_000 ms
	h := newPVHarness(t, "", clk, 250*time.Millisecond, authz.MaxFreshnessBound)
	admin := h.authActor(t, "admin", 1, 900, 2000)
	writer := h.authActor(t, "writer", 2, 900, 2000)

	rec0, _, err := h.authority.BootstrapPolicy(ctx, h.scope, admin, h.policySnapshot(0, admin.Claims().Principal, writer.Claims().Principal))
	if err != nil {
		t.Fatal(err)
	}

	grant, _, err := h.authority.IssueGrant(ctx, h.scope, writer, authz.GrantRequest{
		Purpose:    authz.GrantPurposeRead,
		TargetKind: authz.GrantTargetBlob,
		TargetID:   pvBlobTarget(9),
		Audience:   "node-A",
		Selection:  authz.PathSelector{Path: []byte("public/file")},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Authority issued at 1_000_000ms with 250ms clock error -> 1_029_750ms.
	if grant.IssuedAtMillis != 1_000_000 || grant.ExpiresAtMillis != 1_029_750 {
		t.Fatalf("unexpected grant times: issued=%d expires=%d", grant.IssuedAtMillis, grant.ExpiresAtMillis)
	}

	// Serving tier clock has 250ms error: valid strictly below 1_029_750 - 250 = 1_029_500ms.
	guard := h.newGuard(t, "node-A", clk, 250*time.Millisecond, authz.MaxFreshnessBound, h.authority, false)
	if err := guard.SyncFeed(ctx); err != nil {
		t.Fatal(err)
	}

	clk.Set(time.UnixMilli(1_029_499))
	if dec, err := guard.VerifyGrant(ctx, grant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); err != nil || !dec.Allowed || dec.RemainingWindow != time.Millisecond {
		t.Fatalf("last ms before expiry failed: dec=%+v err=%v", dec, err)
	}
	// Sub-millisecond before expiry is still valid; exact equality is expired.
	clk.Set(time.UnixMilli(1_029_499).Add(999_999 * time.Nanosecond))
	if dec, err := guard.VerifyGrant(ctx, grant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); err != nil || !dec.Allowed || dec.RemainingWindow != time.Nanosecond {
		t.Fatalf("last ns before expiry failed: dec=%+v err=%v", dec, err)
	}
	clk.Set(time.UnixMilli(1_029_500))
	if _, err := guard.VerifyGrant(ctx, grant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); !errors.Is(err, authz.ErrPolicyFreshnessUnavailable) && !errors.Is(err, authz.ErrGrantDenied) {
		t.Fatalf("expired boundary admitted: %v", err)
	}

	// Refreshing ONLY the freshness lease at 1_029_500ms cannot revive the expired grant!
	if err := guard.SyncFeed(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := guard.VerifyGrant(ctx, grant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); !errors.Is(err, authz.ErrGrantDenied) {
		t.Fatalf("fresh lease revived expired grant: %v", err)
	}

	// Issue a fresh grant at 1_029_500ms, then advance policy v0 -> v1.
	freshGrant, _, err := h.authority.IssueGrant(ctx, h.scope, writer, authz.GrantRequest{
		Purpose:    authz.GrantPurposeRead,
		TargetKind: authz.GrantTargetBlob,
		TargetID:   pvBlobTarget(9),
		Audience:   "node-A",
		Selection:  authz.PathSelector{Path: []byte("public/file")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if dec, err := guard.VerifyGrant(ctx, freshGrant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); err != nil || !dec.Allowed {
		t.Fatalf("freshGrant before CAS failed: %v", err)
	}

	// Cross-audience, cross-purpose, cross-principal, cross-session, tampered scope binding all fail closed.
	if _, err := guard.VerifyGrant(ctx, freshGrant, authz.GrantPurposeUpload, writer.Claims().Principal, writer.Claims().Session); !errors.Is(err, authz.ErrGrantDenied) {
		t.Fatalf("read grant accepted for upload: %v", err)
	}
	if _, err := guard.VerifyGrant(ctx, freshGrant, authz.GrantPurposeRead, admin.Claims().Principal, writer.Claims().Session); !errors.Is(err, authz.ErrGrantDenied) {
		t.Fatalf("wrong principal accepted: %v", err)
	}
	otherSess := writer.Claims().Session
	otherSess[0] ^= 1
	if _, err := guard.VerifyGrant(ctx, freshGrant, authz.GrantPurposeRead, writer.Claims().Principal, otherSess); !errors.Is(err, authz.ErrGrantDenied) {
		t.Fatalf("wrong session accepted: %v", err)
	}
	otherGuard := h.newGuard(t, "node-B", clk, 250*time.Millisecond, authz.MaxFreshnessBound, h.authority, true)
	if _, err := otherGuard.VerifyGrant(ctx, freshGrant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); !errors.Is(err, authz.ErrGrantDenied) {
		t.Fatalf("cross-audience grant accepted: %v", err)
	}
	tampered := freshGrant
	tampered.ExactScopeBinding[0] ^= 1
	if _, err := guard.VerifyGrant(ctx, tampered, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); !errors.Is(err, authz.ErrGrantDenied) {
		t.Fatalf("tampered binding accepted: %v", err)
	}

	// Policy update v0 -> v1 invalidates freshGrant immediately after SyncFeed.
	v1 := h.policySnapshot(1, admin.Claims().Principal, writer.Claims().Principal)
	if _, _, err := h.authority.UpdatePolicy(ctx, h.scope, admin, 0, rec0.Digest, v1); err != nil {
		t.Fatal(err)
	}
	if err := guard.SyncFeed(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := guard.VerifyGrant(ctx, freshGrant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); !errors.Is(err, authz.ErrPolicyRestartRequired) {
		t.Fatalf("superseded v0 grant accepted after v1 sync: %v", err)
	}

	// Grant capped by short-remaining session expiry (< 30s left).
	shortSess := h.authActor(t, "writer", 7, 900, 1040) // expires at 1_040_000ms (10.5s from 1_029_500ms)
	shortGrant, _, err := h.authority.IssueGrant(ctx, h.scope, shortSess, authz.GrantRequest{
		Purpose:    authz.GrantPurposeUpload,
		TargetKind: authz.GrantTargetBlob,
		TargetID:   pvBlobTarget(12),
		Audience:   "node-A",
		Selection:  authz.PathSelector{Path: []byte("public/upload.bin")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if shortGrant.ExpiresAtMillis != 1_040_000 {
		t.Fatalf("grant not capped by session expiry: got %d want 1040000", shortGrant.ExpiresAtMillis)
	}
}

func TestDelayedPolicyFeedFailsClosedBeyondDeclaredFreshnessBound(t *testing.T) {
	ctx := context.Background()
	clk := newPVClock(time.Unix(1000, 0))
	h := newPVHarness(t, "", clk, 250*time.Millisecond, authz.MaxFreshnessBound)
	admin := h.authActor(t, "admin", 1, 900, 2000)
	writer := h.authActor(t, "writer", 2, 900, 2000)
	if _, _, err := h.authority.BootstrapPolicy(ctx, h.scope, admin, h.policySnapshot(0, admin.Claims().Principal, writer.Claims().Principal)); err != nil {
		t.Fatal(err)
	}

	grant, _, err := h.authority.IssueGrant(ctx, h.scope, writer, authz.GrantRequest{
		Purpose:    authz.GrantPurposeRead,
		TargetKind: authz.GrantTargetBlob,
		TargetID:   pvBlobTarget(20),
		Audience:   "node-A",
		Selection:  authz.PathSelector{Path: []byte("public/data")},
	})
	if err != nil {
		t.Fatal(err)
	}

	var stalled atomic.Bool
	var delayedUpdate atomic.Pointer[authz.PolicyFeedUpdate]
	feed := &scriptableFeed{
		fn: func(ctx context.Context, scope authz.RepositoryScope, audience string, sinceSeq uint64) (authz.PolicyFeedUpdate, error) {
			if stalled.Load() {
				return authz.PolicyFeedUpdate{}, errors.New("feed unreachable")
			}
			if u := delayedUpdate.Load(); u != nil {
				return *u, nil
			}
			return h.authority.PullPolicyFeed(ctx, scope, audience, sinceSeq)
		},
	}

	// Guard declares a tighter 5s freshness bound with 250ms local clock error.
	// Authority issued lease at 1_000_000ms with 250ms authority error, so:
	// effective bound deadline = 1_000_000 - 250 + 5000 = 1_004_750ms.
	// With local 250ms clock error, last valid serving time is < 1_004_500ms.
	declaredBound := 5 * time.Second
	guard := h.newGuard(t, "node-A", clk, 250*time.Millisecond, declaredBound, feed, true)

	// Initial auto-sync succeeds at t = 1000.000s.
	if dec, err := guard.VerifyGrant(ctx, grant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); err != nil || !dec.Allowed {
		t.Fatalf("initial auto-sync failed: %v", err)
	}

	// Stall the policy feed; within bound (t = 1004.499s) the existing lease is still valid.
	stalled.Store(true)
	clk.Set(time.UnixMilli(1_004_499))
	if dec, err := guard.VerifyGrant(ctx, grant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); err != nil || !dec.Allowed {
		t.Fatalf("within declared bound failed: dec=%+v err=%v", dec, err)
	}

	// At exact declared freshness boundary (1_004_500ms + 250ms = 1_004_750ms),
	// VerifyGrant attempts SyncFeed, hits stalled feed, and FAILS CLOSED!
	clk.Set(time.UnixMilli(1_004_500))
	if _, err := guard.VerifyGrant(ctx, grant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); !errors.Is(err, authz.ErrPolicyFreshnessUnavailable) {
		t.Fatalf("delayed/stalled feed beyond declared bound admitted: %v", err)
	}

	// Even if the feed delivers a delayed old update (issued at 1000s, now 1005s > 5s bound)
	// that ALSO carries a revocation of grant, the revocation MUST still be recorded while
	// the stale lease is rejected!
	if _, err := h.authority.RevokeGrant(ctx, h.scope, admin, grant.GrantID, "late_revocation"); err != nil {
		t.Fatal(err)
	}
	// Capture update at t = 1000s so its IssuedAtMillis is stale at t = 1005s.
	clk.Set(time.Unix(1000, 0))
	oldUpdate, err := h.authority.PullPolicyFeed(ctx, h.scope, "node-A", 1)
	if err != nil {
		t.Fatal(err)
	}
	clk.Set(time.Unix(1005, 0))
	delayedUpdate.Store(&oldUpdate)
	stalled.Store(false)

	if err := guard.SyncFeed(ctx); !errors.Is(err, authz.ErrPolicyFreshnessUnavailable) {
		t.Fatalf("stale delayed update accepted as fresh: %v", err)
	}
	// Now even when feed recovers with a brand-new fresh lease at t = 1005s,
	// the revoked grant stays permanently denied!
	delayedUpdate.Store(nil)
	if err := guard.SyncFeed(ctx); err != nil {
		t.Fatalf("recovery SyncFeed failed: %v", err)
	}
	if _, err := guard.VerifyGrant(ctx, grant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); !errors.Is(err, authz.ErrGrantDenied) {
		t.Fatalf("revoked grant from delayed update succeeded after recovery: %v", err)
	}
}

func TestPolicyGuardsRejectMalformedClocksAndTamperedFeeds(t *testing.T) {
	ctx := context.Background()
	clk := newPVClock(time.Unix(1000, 0))
	h := newPVHarness(t, "", clk, 250*time.Millisecond, authz.MaxFreshnessBound)
	admin := h.authActor(t, "admin", 1, 900, 2000)
	writer := h.authActor(t, "writer", 2, 900, 2000)
	if _, _, err := h.authority.BootstrapPolicy(ctx, h.scope, admin, h.policySnapshot(0, admin.Claims().Principal, writer.Claims().Principal)); err != nil {
		t.Fatal(err)
	}
	grant, _, err := h.authority.IssueGrant(ctx, h.scope, writer, authz.GrantRequest{
		Purpose:    authz.GrantPurposeRead,
		TargetKind: authz.GrantTargetBlob,
		TargetID:   pvBlobTarget(30),
		Audience:   "node-A",
		Selection:  authz.PathSelector{Path: []byte("public/x")},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Constructor rejects unknown/excessive clock errors and invalid bounds.
	for _, cfg := range []authz.PolicyFreshnessGuardConfig{
		{Scope: h.scope, Audience: "node-A", Clock: authz.PolicyClockConfig{Now: clk.Now, ClockError: 0, ClockErrorKnown: false}, FreshnessBound: time.Second, AuthorityKeys: map[string]map[string]ed25519.PublicKey{"policy-authority": {"auth-key-1": h.authPub}}},
		{Scope: h.scope, Audience: "node-A", Clock: authz.PolicyClockConfig{Now: clk.Now, ClockError: -1, ClockErrorKnown: true}, FreshnessBound: time.Second, AuthorityKeys: map[string]map[string]ed25519.PublicKey{"policy-authority": {"auth-key-1": h.authPub}}},
		{Scope: h.scope, Audience: "node-A", Clock: authz.PolicyClockConfig{Now: clk.Now, ClockError: 31 * time.Second, ClockErrorKnown: true}, FreshnessBound: authz.MaxFreshnessBound, AuthorityKeys: map[string]map[string]ed25519.PublicKey{"policy-authority": {"auth-key-1": h.authPub}}},
		{Scope: h.scope, Audience: "node-A", Clock: authz.PolicyClockConfig{Now: clk.Now, ClockError: 5 * time.Second, ClockErrorKnown: true}, FreshnessBound: 5 * time.Second, AuthorityKeys: map[string]map[string]ed25519.PublicKey{"policy-authority": {"auth-key-1": h.authPub}}},
		{Scope: h.scope, Audience: "node-A", Clock: authz.PolicyClockConfig{Now: clk.Now, ClockError: 0, ClockErrorKnown: true}, FreshnessBound: 31 * time.Second, AuthorityKeys: map[string]map[string]ed25519.PublicKey{"policy-authority": {"auth-key-1": h.authPub}}},
	} {
		if _, err := authz.NewPolicyFreshnessGuard(cfg); err == nil {
			t.Fatalf("accepted invalid guard config %+v", cfg)
		}
	}

	guard := h.newGuard(t, "node-A", clk, 250*time.Millisecond, authz.MaxFreshnessBound, h.authority, false)
	validUpdate, err := h.authority.PullPolicyFeed(ctx, h.scope, "node-A", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := guard.ApplyFeedUpdate(ctx, validUpdate); err != nil {
		t.Fatal(err)
	}

	// Tampered feed signatures and wrong-scope/audience updates fail closed.
	badSig := validUpdate
	badSig.Signature = append([]byte(nil), validUpdate.Signature...)
	badSig.Signature[0] ^= 1
	if err := guard.ApplyFeedUpdate(ctx, badSig); !errors.Is(err, authz.ErrPolicyFreshnessUnavailable) {
		t.Fatalf("tampered update signature accepted: %v", err)
	}
	badLeaseSig := validUpdate
	badLeaseSig.Lease.Signature = append([]byte(nil), validUpdate.Lease.Signature...)
	badLeaseSig.Lease.Signature[0] ^= 1
	if err := guard.ApplyFeedUpdate(ctx, badLeaseSig); !errors.Is(err, authz.ErrPolicyFreshnessUnavailable) {
		t.Fatalf("tampered lease signature accepted: %v", err)
	}

	// Canceled context and invalid/overflow/zero/error clocks fail closed.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := guard.VerifyGrant(cctx, grant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); !errors.Is(err, authz.ErrPolicyFreshnessUnavailable) {
		t.Fatalf("canceled context admitted: %v", err)
	}
	for _, badTime := range []time.Time{{}, time.Unix(-1, 0), time.Unix(math.MaxInt64, 0), time.Unix(253402300800, 0), time.Unix(999, 0)} {
		clk.Set(badTime)
		if _, err := guard.VerifyGrant(ctx, grant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); !errors.Is(err, authz.ErrPolicyFreshnessUnavailable) {
			t.Fatalf("bad/regressed clock %v admitted: %v", badTime, err)
		}
	}
	clk.SetError(errors.New("clock offline"))
	if _, err := guard.VerifyGrant(ctx, grant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); !errors.Is(err, authz.ErrPolicyFreshnessUnavailable) {
		t.Fatalf("erroring clock admitted: %v", err)
	}
}

func TestPolicyVersionsConcurrentCASAndGuardVerification(t *testing.T) {
	ctx := context.Background()
	clk := newPVClock(time.Unix(1000, 0))
	h := newPVHarness(t, "", clk, 100*time.Millisecond, authz.MaxFreshnessBound)
	admin := h.authActor(t, "admin", 1, 900, 2000)
	writer := h.authActor(t, "writer", 2, 900, 2000)
	rec0, _, err := h.authority.BootstrapPolicy(ctx, h.scope, admin, h.policySnapshot(0, admin.Claims().Principal, writer.Claims().Principal))
	if err != nil {
		t.Fatal(err)
	}

	// Concurrent CAS at v0: exactly 1 succeeds, others get ErrPolicyConflict.
	const racers = 8
	start := make(chan struct{})
	errs := make(chan error, racers)
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			next := h.policySnapshot(1, admin.Claims().Principal, writer.Claims().Principal)
			next.Paths.Rules = append(next.Paths.Rules, authz.PathRule{
				Principal: writer.Claims().Principal,
				Selector:  authz.PathSelector{Path: []byte{byte('a' + idx)}},
				Allow:     []authz.PathAction{authz.PathRead},
			})
			_, _, err := h.authority.UpdatePolicy(ctx, h.scope, admin, 0, rec0.Digest, next)
			errs <- err
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)

	wins, conflicts := 0, 0
	for err := range errs {
		switch {
		case err == nil:
			wins++
		case errors.Is(err, authz.ErrPolicyConflict):
			conflicts++
		default:
			t.Fatalf("unexpected concurrent CAS error: %v", err)
		}
	}
	if wins != 1 || conflicts != racers-1 {
		t.Fatalf("concurrent CAS wins=%d conflicts=%d; want 1/%d", wins, conflicts, racers-1)
	}

	// Concurrent IssueGrant, SyncFeed, and VerifyGrant under -race.
	guard := h.newGuard(t, "node-A", clk, 100*time.Millisecond, authz.MaxFreshnessBound, h.authority, true)
	g, _, err := h.authority.IssueGrant(ctx, h.scope, writer, authz.GrantRequest{
		Purpose:    authz.GrantPurposeRead,
		TargetKind: authz.GrantTargetBlob,
		TargetID:   pvBlobTarget(50),
		Audience:   "node-A",
		Selection:  authz.PathSelector{Path: []byte("public/ok")},
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg2 sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg2.Add(1)
		go func(idx int) {
			defer wg2.Done()
			if idx%3 == 0 {
				_ = guard.SyncFeed(ctx)
				return
			}
			dec, err := guard.VerifyGrant(ctx, g, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session)
			if err != nil || !dec.Allowed {
				t.Errorf("concurrent VerifyGrant failed: %v %v", dec, err)
			}
		}(i)
	}
	wg2.Wait()
}

func TestGrantTargetKindsCapabilitiesAndPersistence(t *testing.T) {
	ctx := context.Background()
	clk := newPVClock(time.Unix(1000, 0))
	h := newPVHarness(t, "", clk, 100*time.Millisecond, authz.MaxFreshnessBound)
	admin := h.authActor(t, "admin", 1, 900, 2000)
	writer := h.authActor(t, "writer", 2, 900, 2000)
	if _, _, err := h.authority.BootstrapPolicy(ctx, h.scope, admin, h.policySnapshot(0, admin.Claims().Principal, writer.Claims().Principal)); err != nil {
		t.Fatal(err)
	}

	// Raw changeset read requires RepositoryRead + MetadataRead + HistoryRead;
	// writer lacks MetadataRead/HistoryRead so raw changeset grant is denied, while admin succeeds.
	if _, _, err := h.authority.IssueGrant(ctx, h.scope, writer, authz.GrantRequest{
		Purpose: authz.GrantPurposeRead, TargetKind: authz.GrantTargetChangeset, TargetID: pvChangesetTarget(1), Audience: "node-A", Selection: authz.PathSelector{Root: true},
	}); !errors.Is(err, authz.ErrGrantDenied) {
		t.Fatalf("writer issued raw changeset grant without metadata/history: %v", err)
	}
	csGrant, _, err := h.authority.IssueGrant(ctx, h.scope, admin, authz.GrantRequest{
		Purpose: authz.GrantPurposeRead, TargetKind: authz.GrantTargetChangeset, TargetID: pvChangesetTarget(1), Audience: "node-A", Selection: authz.PathSelector{Root: true},
	})
	if err != nil {
		t.Fatalf("admin changeset grant: %v", err)
	}

	// Projection read grant succeeds; projection upload grant is invalid.
	var projID [35]byte
	copy(projID[:32], bytes.Repeat([]byte{0x7a}, 32))
	projGrant, _, err := h.authority.IssueGrant(ctx, h.scope, writer, authz.GrantRequest{
		Purpose: authz.GrantPurposeRead, TargetKind: authz.GrantTargetProjection, TargetID: projID, Audience: "node-A", Selection: authz.PathSelector{Path: []byte("public")},
	})
	if err != nil {
		t.Fatalf("projection read grant: %v", err)
	}
	if _, _, err := h.authority.IssueGrant(ctx, h.scope, writer, authz.GrantRequest{
		Purpose: authz.GrantPurposeUpload, TargetKind: authz.GrantTargetProjection, TargetID: projID, Audience: "node-A", Selection: authz.PathSelector{Path: []byte("public")},
	}); !errors.Is(err, authz.ErrPolicyInvalidArgument) {
		t.Fatalf("projection upload grant accepted: %v", err)
	}

	// Upload grant with ROOT boundary or writable prefix succeeds; denied prefix fails.
	if _, _, err := h.authority.IssueGrant(ctx, h.scope, writer, authz.GrantRequest{
		Purpose: authz.GrantPurposeUpload, TargetKind: authz.GrantTargetChangeset, TargetID: pvChangesetTarget(2), Audience: "authority-A", Selection: authz.PathSelector{Root: true},
	}); err != nil {
		t.Fatalf("root upload grant: %v", err)
	}
	if _, _, err := h.authority.IssueGrant(ctx, h.scope, writer, authz.GrantRequest{
		Purpose: authz.GrantPurposeUpload, TargetKind: authz.GrantTargetBlob, TargetID: pvBlobTarget(3), Audience: "authority-A", Selection: authz.PathSelector{Path: []byte("secret/x")},
	}); !errors.Is(err, authz.ErrGrantDenied) {
		t.Fatalf("denied path upload grant accepted: %v", err)
	}

	// ExpectedPolicyVersion mismatch fails with ErrPolicyConflict; RequestedLifetime <= ClockError fails closed.
	wrongVer := uint64(99)
	if _, _, err := h.authority.IssueGrant(ctx, h.scope, writer, authz.GrantRequest{
		Purpose: authz.GrantPurposeRead, TargetKind: authz.GrantTargetBlob, TargetID: pvBlobTarget(4), Audience: "node-A", Selection: authz.PathSelector{Path: []byte("public/x")}, ExpectedPolicyVersion: &wrongVer,
	}); !errors.Is(err, authz.ErrPolicyConflict) {
		t.Fatalf("expected version mismatch = %v; want conflict", err)
	}
	if _, _, err := h.authority.IssueGrant(ctx, h.scope, writer, authz.GrantRequest{
		Purpose: authz.GrantPurposeRead, TargetKind: authz.GrantTargetBlob, TargetID: pvBlobTarget(4), Audience: "node-A", Selection: authz.PathSelector{Path: []byte("public/x")}, RequestedLifetime: 100 * time.Millisecond,
	}); !errors.Is(err, authz.ErrPolicyFreshnessUnavailable) {
		t.Fatalf("window exhausted by clock error accepted: %v", err)
	}

	// Grants persist across LocalPolicyStore close/reopen.
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := authz.OpenLocalPolicyStore(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	for _, want := range []authz.IssuedGrant{csGrant, projGrant} {
		got, ok, err := reopened.GetGrant(ctx, h.scope, want.GrantID)
		if err != nil || !ok || !reflect.DeepEqual(got, want) {
			t.Fatalf("GetGrant after reopen = %+v, %v, %v", got, ok, err)
		}
	}
}

func TestGrantForgeryAndRawChangesetFullObjectRead(t *testing.T) {
	ctx := context.Background()
	clk := newPVClock(time.Unix(1000, 0))
	h := newPVHarness(t, "", clk, 100*time.Millisecond, authz.MaxFreshnessBound)
	admin := h.authActor(t, "admin", 1, 900, 2000)
	partial := h.authActor(t, "partial", 2, 900, 2000)
	descDenied := h.authActor(t, "desc-denied", 3, 900, 2000)
	writeDenied := h.authActor(t, "write-denied", 4, 900, 2000)

	snap := authz.PolicySnapshot{
		Repository: authz.RepositoryPolicy{
			Scope: h.scope,
			Roles: []authz.RepositoryRole{
				{Name: "full", Allow: []authz.RepositoryCapability{authz.RepositoryAdmin, authz.RepositoryRead, authz.RepositoryMetadataRead, authz.RepositoryHistoryRead}},
			},
			Members: []authz.RepositoryMember{
				{Principal: admin.Claims().Principal, Active: true, Roles: []string{"full"}},
				{Principal: partial.Claims().Principal, Active: true, Roles: []string{"full"}},
				{Principal: descDenied.Claims().Principal, Active: true, Roles: []string{"full"}},
				{Principal: writeDenied.Claims().Principal, Active: true, Roles: []string{"full"}},
			},
		},
		Paths: authz.PathPolicy{
			Scope: h.scope,
			Rules: []authz.PathRule{
				{Principal: admin.Claims().Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
				// partial has Traverse+List on ROOT without PathRead.
				{Principal: partial.Claims().Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList}},
				// descDenied has ROOT Traverse+List+Read, plus a descendant Deny: [PathRead] on secret/.
				{Principal: descDenied.Claims().Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
				{Principal: descDenied.Claims().Principal, Selector: authz.PathSelector{Path: []byte("secret")}, Deny: []authz.PathAction{authz.PathRead}},
				// writeDenied has ROOT Traverse+List+Read, plus only Deny: [PathWrite] on ro/.
				{Principal: writeDenied.Claims().Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
				{Principal: writeDenied.Claims().Principal, Selector: authz.PathSelector{Path: []byte("ro")}, Deny: []authz.PathAction{authz.PathWrite}},
			},
		},
	}
	if _, _, err := h.authority.BootstrapPolicy(ctx, h.scope, admin, snap); err != nil {
		t.Fatal(err)
	}

	// Missing ROOT PathRead and descendant read-deny must both reject GrantTargetChangeset.
	for _, deniedActor := range []authz.VerifiedSession{partial, descDenied} {
		if _, _, err := h.authority.IssueGrant(ctx, h.scope, deniedActor, authz.GrantRequest{
			Purpose: authz.GrantPurposeRead, TargetKind: authz.GrantTargetChangeset, TargetID: pvChangesetTarget(10), Audience: "node-A", Selection: authz.PathSelector{Root: true},
		}); !errors.Is(err, authz.ErrGrantDenied) {
			t.Fatalf("actor %s bypassed raw changeset full-object-read: %v", deniedActor.Claims().Principal.Subject, err)
		}
	}
	// Descendant write-only deny still permits full-object-read.
	validGrant, _, err := h.authority.IssueGrant(ctx, h.scope, writeDenied, authz.GrantRequest{
		Purpose: authz.GrantPurposeRead, TargetKind: authz.GrantTargetChangeset, TargetID: pvChangesetTarget(10), Audience: "node-A", Selection: authz.PathSelector{Root: true},
	})
	if err != nil {
		t.Fatalf("writeDenied full-object-read grant failed: %v", err)
	}

	guard := h.newGuard(t, "node-A", clk, 100*time.Millisecond, authz.MaxFreshnessBound, h.authority, true)
	if dec, err := guard.VerifyGrant(ctx, validGrant, authz.GrantPurposeRead, writeDenied.Claims().Principal, writeDenied.Claims().Session); err != nil || !dec.Allowed {
		t.Fatalf("validGrant verify: %v %v", dec, err)
	}

	// Forged / tampered / unsigned grants must all be rejected by VerifyGrant.
	forgedNoSig := validGrant
	forgedNoSig.Signature = nil
	forgedBadKey := validGrant
	attackerPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x77}, 32))
	forgedBadKey.Signature = ed25519.Sign(attackerPriv, []byte("forged"))
	tamperedTarget := validGrant
	tamperedTarget.TargetID[34] ^= 1
	tamperedExpires := validGrant
	tamperedExpires.ExpiresAtMillis--
	tamperedIssuer := validGrant
	tamperedIssuer.Issuer = "other-authority"

	for _, bad := range []authz.IssuedGrant{forgedNoSig, forgedBadKey, tamperedTarget, tamperedExpires, tamperedIssuer} {
		if _, err := guard.VerifyGrant(ctx, bad, authz.GrantPurposeRead, writeDenied.Claims().Principal, writeDenied.Claims().Session); !errors.Is(err, authz.ErrGrantDenied) {
			t.Fatalf("forged/tampered grant accepted: %v", err)
		}
	}
}

func TestTighterGuardFreshnessBoundCapsLongerGrantAndReconcilesCrash(t *testing.T) {
	ctx := context.Background()
	clk := newPVClock(time.Unix(1000, 0))
	h := newPVHarness(t, "", clk, 100*time.Millisecond, authz.MaxFreshnessBound)
	admin := h.authActor(t, "admin", 1, 900, 2000)
	writer := h.authActor(t, "writer", 2, 900, 2000)
	if _, _, err := h.authority.BootstrapPolicy(ctx, h.scope, admin, h.policySnapshot(0, admin.Claims().Principal, writer.Claims().Principal)); err != nil {
		t.Fatal(err)
	}

	// Authority issues a 30s-bounded grant at t = 1000s (IssuedAt=1_000_000, AuthErr=100ms, Expires=1_029_900ms).
	longGrant, _, err := h.authority.IssueGrant(ctx, h.scope, writer, authz.GrantRequest{
		Purpose: authz.GrantPurposeRead, TargetKind: authz.GrantTargetBlob, TargetID: pvBlobTarget(60), Audience: "node-A", Selection: authz.PathSelector{Path: []byte("public/item")},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Serving guard has a tighter 5s FreshnessBound (100ms local clock error).
	// Effective bound deadline for longGrant is 1_000_000 - 100 + 5000 = 1_004_900ms.
	// With 100ms local error, valid strictly < 1_004_800ms.
	tightGuard := h.newGuard(t, "node-A", clk, 100*time.Millisecond, 5*time.Second, h.authority, true)
	dec, err := tightGuard.VerifyGrant(ctx, longGrant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session)
	if err != nil || !dec.Allowed || dec.RemainingWindow != 4800*time.Millisecond {
		t.Fatalf("tightGuard initial verify = %+v, %v", dec, err)
	}

	// At t = 1004.800s, refresh a BRAND-NEW lease (so lease itself is fresh to 1009.8s).
	// longGrant (issued at 1000s) MUST STILL be rejected because it exceeded the guard's 5s FreshnessBound!
	clk.Set(time.UnixMilli(1_004_800))
	if err := tightGuard.SyncFeed(ctx); err != nil {
		t.Fatalf("SyncFeed at 1004.8s: %v", err)
	}
	if _, err := tightGuard.VerifyGrant(ctx, longGrant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); !errors.Is(err, authz.ErrGrantDenied) {
		t.Fatalf("longGrant outlived tighter guard FreshnessBound: %v", err)
	}

	// Future-dated grant beyond combined clock bounds is rejected.
	clk.Set(time.Unix(999, 0))
	freshGuard := h.newGuard(t, "node-A", clk, 100*time.Millisecond, authz.MaxFreshnessBound, h.authority, false)
	if err := freshGuard.SyncFeed(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := freshGuard.VerifyGrant(ctx, longGrant, authz.GrantPurposeRead, writer.Claims().Principal, writer.Claims().Session); !errors.Is(err, authz.ErrGrantDenied) {
		t.Fatalf("future-issued grant accepted: %v", err)
	}

	// Simulate crash between revocations/feed/ and revocations/grants/:
	// revoke grant, close store, delete revocations/grants/<id>.rev, reopen and verify reconciliation!
	clk.Set(time.Unix(1005, 0))
	if _, err := h.authority.RevokeGrant(ctx, h.scope, admin, longGrant.GrantID, "crash_test"); err != nil {
		t.Fatal(err)
	}
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	grantRevName := hex.EncodeToString(longGrant.GrantID[:]) + ".rev"
	var removed int
	if err := filepath.WalkDir(h.dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && filepath.Base(p) == grantRevName {
			if rerr := os.Remove(p); rerr != nil {
				return rerr
			}
			removed++
		}
		return nil
	}); err != nil || removed != 1 {
		t.Fatalf("simulate partial revocation crash: removed=%d err=%v", removed, err)
	}
	reopened, err := authz.OpenLocalPolicyStore(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if rev, err := reopened.IsGrantRevoked(ctx, h.scope, longGrant.GrantID); err != nil || !rev {
		t.Fatalf("crash reconciliation failed to restore IsGrantRevoked: rev=%v err=%v", rev, err)
	}
}

func TestPolicyFeedRegressionEquivocationAndWatermarkMismatch(t *testing.T) {
	ctx := context.Background()
	clk := newPVClock(time.Unix(1000, 0))
	h := newPVHarness(t, "", clk, 100*time.Millisecond, authz.MaxFreshnessBound)
	admin := h.authActor(t, "admin", 1, 900, 2000)
	writer := h.authActor(t, "writer", 2, 900, 2000)
	rec0, _, err := h.authority.BootstrapPolicy(ctx, h.scope, admin, h.policySnapshot(0, admin.Claims().Principal, writer.Claims().Principal))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.authority.RevokeGrant(ctx, h.scope, admin, [32]byte{1}, "init_rev"); err != nil {
		t.Fatal(err)
	}
	u1, err := h.authority.PullPolicyFeed(ctx, h.scope, "node-A", 0)
	if err != nil {
		t.Fatal(err)
	}
	v1 := h.policySnapshot(1, admin.Claims().Principal, writer.Claims().Principal)
	if _, _, err := h.authority.UpdatePolicy(ctx, h.scope, admin, 0, rec0.Digest, v1); err != nil {
		t.Fatal(err)
	}
	u2, err := h.authority.PullPolicyFeed(ctx, h.scope, "node-A", u1.Sequence)
	if err != nil {
		t.Fatal(err)
	}

	guard := h.newGuard(t, "node-A", clk, 100*time.Millisecond, authz.MaxFreshnessBound, nil, false)
	if err := guard.ApplyFeedUpdate(ctx, u2); !errors.Is(err, authz.ErrPolicyFreshnessUnavailable) {
		t.Fatalf("delta without prior revocation watermark accepted: %v", err)
	}
	// Apply full update from seq 0, then verify regressed seq/version and future timestamps reject.
	u2Full, err := h.authority.PullPolicyFeed(ctx, h.scope, "node-A", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := guard.ApplyFeedUpdate(ctx, u2Full); err != nil {
		t.Fatalf("full update failed: %v", err)
	}
	if err := guard.ApplyFeedUpdate(ctx, u1); !errors.Is(err, authz.ErrPolicyStale) {
		t.Fatalf("regressed sequence/version accepted: %v", err)
	}

	// Future timestamp beyond combined clock error fails closed.
	clk.Set(time.Unix(900, 0))
	if err := guard.ApplyFeedUpdate(ctx, u2Full); !errors.Is(err, authz.ErrPolicyFreshnessUnavailable) {
		t.Fatalf("future-issued lease beyond clock error accepted: %v", err)
	}
}
