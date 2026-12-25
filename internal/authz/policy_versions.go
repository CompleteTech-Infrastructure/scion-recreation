//go:build darwin || linux

package authz

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"canopy.local/canopy/internal/model"
)

const (
	MaxFreshnessBound         = 30 * time.Second
	MaxFreshnessBoundMillis   = int64(30_000)
	MaxGrantUnixMillis        = int64(253402300799999) // 9999-12-31T23:59:59.999Z
	MaxPolicyAudienceBytes    = 256
	MaxAuditReasonBytes       = 128
	MaxPersistedVersions      = 65536
	MaxPersistedRevocations   = 65536
	MaxPersistedGrants        = 65536
	MaxPersistedAuditRecords  = 65536
	MaxPolicyAuditReadLimit   = 256
	maxPersistedRecordBytes   = 65536
	policyHeadMagic           = "CANOPY\x00POLICY-HEAD\x00V1\x00"
	policyRevocationMagic     = "CANOPY\x00POLICY-REV\x00V1\x00"
	policyGrantMagic          = "CANOPY\x00POLICY-GRANT\x00V1\x00"
	policyAuditMagic          = "CANOPY\x00POLICY-AUDIT\x00V1\x00"
	policyLeaseDomain         = "CANOPY\x00POLICY-LEASE\x00V1\x00"
	policyFeedDomain          = "CANOPY\x00POLICY-FEED\x00V1\x00"
	policyScopeDomain         = "CANOPY\x00POLICY-SCOPE\x00V1\x00"
	policyEffectiveViewDomain = "CANOPY\x00EFFECTIVE-VIEW\x00V1\x00"
	policyRevWatermarkDomain  = "CANOPY\x00REV-WATERMARK\x00V1\x00"
	policyGrantBindingDomain  = "CANOPY\x00GRANT-SCOPE\x00V1\x00"
	policyGrantSigDomain      = "CANOPY\x00POLICY-GRANT-SIG\x00V1\x00"
)

var (
	ErrPolicyInvalidArgument      = errors.New("invalid policy argument")
	ErrPolicyConflict             = errors.New("policy version conflict")
	ErrPolicyStale                = errors.New("policy version stale")
	ErrPolicyRestartRequired      = errors.New("policy restart required")
	ErrPolicyFreshnessUnavailable = errors.New("policy freshness unavailable")
	ErrGrantDenied                = errors.New("grant unavailable")
	ErrPolicyPersistence          = errors.New("policy persistence unavailable")
	ErrPolicyCapacity             = errors.New("policy capacity exhausted")
)

// PolicyClockConfig is trusted deployment clock configuration. ClockErrorKnown
// distinguishes an explicit zero bound from an absent/unknown clock error.
type PolicyClockConfig struct {
	Now             IdentityClock
	ClockError      time.Duration
	ClockErrorKnown bool
}

// PolicyVersionRecord is one persisted immutable canonical policy version.
type PolicyVersionRecord struct {
	Scope     RepositoryScope
	Version   uint64
	Digest    [32]byte
	Canonical []byte
	Snapshot  PolicySnapshot
}

type RevocationTargetKind uint8

const (
	RevocationTargetPolicyVersion RevocationTargetKind = iota + 1
	RevocationTargetCredential
	RevocationTargetSession
	RevocationTargetGrant
)

// RevocationRecord is a terminal persisted revocation bound to one scope.
type RevocationRecord struct {
	Sequence        uint64
	Scope           RepositoryScope
	Kind            RevocationTargetKind
	PolicyVersion   uint64
	TargetID        [32]byte
	RevokedAtMillis int64
	Actor           PrincipalID
	ActorSession    [32]byte
	ReasonCode      string
}

type PolicyAuditKind uint8

const (
	AuditPolicyBootstrap PolicyAuditKind = iota + 1
	AuditPolicyUpdate
	AuditPolicyRevocation
	AuditCredentialRevocation
	AuditSessionRevocation
	AuditGrantRevocation
	AuditGrantIssue
	AuditGrantVerify
	AuditAuthzDecision
	AuditFeedSync
)

type PolicyAuditResult string

const (
	AuditResultAllow       PolicyAuditResult = "allow"
	AuditResultDeny        PolicyAuditResult = "deny"
	AuditResultRevoked     PolicyAuditResult = "revoked"
	AuditResultExpired     PolicyAuditResult = "expired"
	AuditResultStale       PolicyAuditResult = "stale"
	AuditResultUnavailable PolicyAuditResult = "unavailable"
	AuditResultConflict    PolicyAuditResult = "conflict"
)

// PolicyAuditRecord captures an auditable policy, grant, or revocation decision.
// It deliberately omits credential secrets and hidden/raw path bytes.
type PolicyAuditRecord struct {
	Sequence        uint64
	AuditID         [32]byte
	TimestampMillis int64
	Kind            PolicyAuditKind
	Scope           RepositoryScope
	Principal       PrincipalID
	SessionID       [32]byte
	Action          string
	ResourceClass   string
	Result          PolicyAuditResult
	PolicyVersion   uint64
	PolicyDigest    [32]byte
	PreviousVersion uint64
	PreviousDigest  [32]byte
	EffectiveViewID [32]byte
	TargetID        [32]byte
	ReasonCode      string
}

type GrantPurpose uint8

const (
	GrantPurposeRead GrantPurpose = iota + 1
	GrantPurposeUpload
)

type GrantTargetKind uint8

const (
	GrantTargetBlob GrantTargetKind = iota + 1
	GrantTargetChangeset
	GrantTargetProjection
)

// IssuedGrant is an authority-issued short-lived read or upload grant bound to
// an exact principal, session, repository, policy version, view, and audience,
// and signed by the authority's Ed25519 key.
type IssuedGrant struct {
	Issuer                 string
	KeyID                  string
	GrantID                [32]byte
	ExactScopeBinding      [32]byte
	Scope                  RepositoryScope
	Purpose                GrantPurpose
	TargetKind             GrantTargetKind
	TargetID               [35]byte
	Principal              PrincipalID
	CredentialHash         [32]byte
	SessionID              [32]byte
	Audience               string
	PolicyVersion          uint64
	PolicyDigest           [32]byte
	EffectiveViewID        [32]byte
	IssuedAtMillis         int64
	ExpiresAtMillis        int64
	SessionExpiresAtMillis int64
	AuthorityClockErrorMs  int64
	Signature              []byte
}

// GrantRequest describes an authenticated request for a bounded read/upload grant.
type GrantRequest struct {
	Purpose               GrantPurpose
	TargetKind            GrantTargetKind
	TargetID              [35]byte
	Audience              string
	Selection             PathSelector
	ExpectedPolicyVersion *uint64
	RequestedLifetime     time.Duration
}

// GrantDecision is the verified result of enforcing grant expiry, freshness, and revocation.
type GrantDecision struct {
	Allowed         bool
	PolicyVersion   uint64
	PolicyDigest    [32]byte
	EffectiveViewID [32]byte
	ExpiresAtMillis int64
	RemainingWindow time.Duration
}

// PolicyFreshnessLease is an authority-signed bounded freshness attestation
// for one repository scope and serving audience.
type PolicyFreshnessLease struct {
	Issuer                    string
	KeyID                     string
	Scope                     RepositoryScope
	Audience                  string
	PolicyVersion             uint64
	PolicyDigest              [32]byte
	FeedSequence              uint64
	IssuedAtMillis            int64
	ExpiresAtMillis           int64
	AuthorityClockErrorMillis int64
	RevocationWatermark       [32]byte
	Signature                 []byte
}

// PolicyFeedUpdate is an authority-signed policy/revocation feed snapshot.
type PolicyFeedUpdate struct {
	Issuer                string
	KeyID                 string
	Sequence              uint64
	Lease                 PolicyFreshnessLease
	RevokedPolicyVersions []uint64
	RevokedCredentials    [][32]byte
	RevokedSessions       [][32]byte
	RevokedGrants         [][32]byte
	Signature             []byte
}

// PolicyFeed pulls signed policy head and revocation updates from an authority.
type PolicyFeed interface {
	PullPolicyFeed(ctx context.Context, scope RepositoryScope, audience string, sinceSequence uint64) (PolicyFeedUpdate, error)
}

// PolicyVersionStore persists immutable policy versions, revocations, grants, and audit records.
type PolicyVersionStore interface {
	BootstrapPolicy(ctx context.Context, record PolicyVersionRecord, audit PolicyAuditRecord) (PolicyAuditRecord, error)
	CompareAndSwapPolicy(ctx context.Context, scope RepositoryScope, expectedVersion uint64, expectedDigest [32]byte, next PolicyVersionRecord, audit PolicyAuditRecord) (PolicyAuditRecord, error)
	CurrentPolicyHead(ctx context.Context, scope RepositoryScope) (PolicyVersionRecord, error)
	GetPolicyVersion(ctx context.Context, scope RepositoryScope, version uint64) (PolicyVersionRecord, error)

	SaveGrant(ctx context.Context, grant IssuedGrant, audit PolicyAuditRecord) (PolicyAuditRecord, error)
	GetGrant(ctx context.Context, scope RepositoryScope, grantID [32]byte) (IssuedGrant, bool, error)

	RecordRevocation(ctx context.Context, rev RevocationRecord, audit PolicyAuditRecord) (PolicyAuditRecord, error)
	ListRevocationsSince(ctx context.Context, scope RepositoryScope, sinceSeq uint64) ([]RevocationRecord, uint64, error)
	IsPolicyVersionRevoked(ctx context.Context, scope RepositoryScope, version uint64) (bool, error)
	IsCredentialRevoked(ctx context.Context, scope RepositoryScope, credentialHash [32]byte) (bool, error)
	IsSessionRevoked(ctx context.Context, scope RepositoryScope, sessionID [32]byte) (bool, error)
	IsGrantRevoked(ctx context.Context, scope RepositoryScope, grantID [32]byte) (bool, error)

	AppendAudit(ctx context.Context, audit PolicyAuditRecord) (PolicyAuditRecord, error)
	ListAuditRecords(ctx context.Context, scope RepositoryScope, afterSeq uint64, limit int) ([]PolicyAuditRecord, error)
}

// ScopeForSession converts SessionClaims' tenant and 16-byte repository ID into a RepositoryScope.
func ScopeForSession(c SessionClaims) RepositoryScope {
	return RepositoryScope{
		TenantID:     c.Tenant,
		RepositoryID: hex.EncodeToString(c.Repository[:]),
	}
}

func readSafeClock(ctx context.Context, cfg PolicyClockConfig) (time.Time, int64, error) {
	if ctx == nil || ctx.Err() != nil || cfg.Now == nil || !cfg.ClockErrorKnown || cfg.ClockError < 0 || cfg.ClockError > MaxFreshnessBound {
		return time.Time{}, 0, ErrPolicyFreshnessUnavailable
	}
	now, err := cfg.Now()
	if err != nil || now.IsZero() || ctx.Err() != nil {
		return time.Time{}, 0, ErrPolicyFreshnessUnavailable
	}
	u := now.Unix()
	ms := now.UnixMilli()
	if u <= 0 || u > maxIdentityUnix || ms <= 0 || ms > MaxGrantUnixMillis {
		return time.Time{}, 0, ErrPolicyFreshnessUnavailable
	}
	return now, ms, nil
}

func ceilDurationMillis(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	ns := d.Nanoseconds()
	return (ns + 999_999) / 1_000_000
}

func validReasonCode(s string) bool {
	if len(s) == 0 || len(s) > MaxAuditReasonBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == 0 || s[i] == '\n' || s[i] == '\r' {
			return false
		}
	}
	return true
}

func validAudience(s string) bool {
	return len(s) > 0 && len(s) <= MaxPolicyAudienceBytes
}

func appendFramedString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func appendScope(b []byte, s RepositoryScope) []byte {
	b = appendFramedString(b, s.TenantID)
	return appendFramedString(b, s.RepositoryID)
}

func appendPrincipal(b []byte, p PrincipalID) []byte {
	b = appendFramedString(b, p.Issuer)
	b = appendFramedString(b, p.Subject)
	return appendFramedString(b, string(p.Class))
}

func scopeDigest(s RepositoryScope) [32]byte {
	b := append([]byte(nil), policyScopeDomain...)
	b = appendScope(b, s)
	return sha256.Sum256(b)
}

func computeEffectiveViewID(scope RepositoryScope, principal PrincipalID, sessionID [32]byte, policyVersion uint64, policyDigest [32]byte) [32]byte {
	b := append([]byte(nil), policyEffectiveViewDomain...)
	b = appendScope(b, scope)
	b = appendPrincipal(b, principal)
	b = append(b, sessionID[:]...)
	b = binary.BigEndian.AppendUint64(b, policyVersion)
	b = append(b, policyDigest[:]...)
	return sha256.Sum256(b)
}

func computeGrantScopeBinding(scope RepositoryScope, purpose GrantPurpose, kind GrantTargetKind, targetID [35]byte, viewID [32]byte, policyVersion uint64, policyDigest [32]byte) [32]byte {
	b := append([]byte(nil), policyGrantBindingDomain...)
	b = appendScope(b, scope)
	b = append(b, byte(purpose), byte(kind))
	b = append(b, targetID[:]...)
	b = append(b, viewID[:]...)
	b = binary.BigEndian.AppendUint64(b, policyVersion)
	b = append(b, policyDigest[:]...)
	return sha256.Sum256(b)
}

func validateGrantTarget(kind GrantTargetKind, targetID [35]byte) error {
	switch kind {
	case GrantTargetBlob:
		tid, err := model.ParseTypedID(targetID[:])
		if err != nil || tid.Kind() != model.BlobKind {
			return ErrPolicyInvalidArgument
		}
		return nil
	case GrantTargetChangeset:
		tid, err := model.ParseTypedID(targetID[:])
		if err != nil || tid.Kind() != model.ChangesetKind {
			return ErrPolicyInvalidArgument
		}
		return nil
	case GrantTargetProjection:
		var zero32 [32]byte
		if bytes.Equal(targetID[:32], zero32[:]) || targetID[32] != 0 || targetID[33] != 0 || targetID[34] != 0 {
			return ErrPolicyInvalidArgument
		}
		return nil
	default:
		return ErrPolicyInvalidArgument
	}
}

func grantTranscript(g IssuedGrant) ([]byte, error) {
	if !boundedIdentityClaim(g.Issuer) || !boundedIdentityClaim(g.KeyID) ||
		g.GrantID == ([32]byte{}) || g.ExactScopeBinding == ([32]byte{}) ||
		!repositoryScopeValid(g.Scope) || !repositoryPrincipalValid(g.Principal) ||
		g.CredentialHash == ([32]byte{}) || g.SessionID == ([32]byte{}) ||
		g.EffectiveViewID == ([32]byte{}) || !validAudience(g.Audience) ||
		(g.Purpose != GrantPurposeRead && g.Purpose != GrantPurposeUpload) ||
		validateGrantTarget(g.TargetKind, g.TargetID) != nil ||
		g.AuthorityClockErrorMs < 0 || g.AuthorityClockErrorMs > MaxFreshnessBoundMillis ||
		g.IssuedAtMillis <= 0 || g.ExpiresAtMillis <= g.IssuedAtMillis ||
		g.ExpiresAtMillis > MaxGrantUnixMillis ||
		g.ExpiresAtMillis-g.IssuedAtMillis > MaxFreshnessBoundMillis ||
		g.SessionExpiresAtMillis <= 0 || g.SessionExpiresAtMillis > MaxGrantUnixMillis ||
		g.ExpiresAtMillis > g.SessionExpiresAtMillis {
		return nil, ErrGrantDenied
	}
	expectedBinding := computeGrantScopeBinding(g.Scope, g.Purpose, g.TargetKind, g.TargetID, g.EffectiveViewID, g.PolicyVersion, g.PolicyDigest)
	if g.ExactScopeBinding != expectedBinding {
		return nil, ErrGrantDenied
	}
	b := append([]byte(nil), policyGrantSigDomain...)
	b = appendFramedString(b, g.Issuer)
	b = appendFramedString(b, g.KeyID)
	b = append(b, g.GrantID[:]...)
	b = append(b, g.ExactScopeBinding[:]...)
	b = appendScope(b, g.Scope)
	b = append(b, byte(g.Purpose), byte(g.TargetKind))
	b = append(b, g.TargetID[:]...)
	b = appendPrincipal(b, g.Principal)
	b = append(b, g.CredentialHash[:]...)
	b = append(b, g.SessionID[:]...)
	b = appendFramedString(b, g.Audience)
	b = binary.BigEndian.AppendUint64(b, g.PolicyVersion)
	b = append(b, g.PolicyDigest[:]...)
	b = append(b, g.EffectiveViewID[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(g.IssuedAtMillis))
	b = binary.BigEndian.AppendUint64(b, uint64(g.ExpiresAtMillis))
	b = binary.BigEndian.AppendUint64(b, uint64(g.SessionExpiresAtMillis))
	b = binary.BigEndian.AppendUint64(b, uint64(g.AuthorityClockErrorMs))
	return b, nil
}

func validateIssuedGrant(g IssuedGrant) error {
	if len(g.Signature) != ed25519.SignatureSize {
		return ErrGrantDenied
	}
	_, err := grantTranscript(g)
	return err
}

func clonePolicySnapshot(p PolicySnapshot) (PolicySnapshot, []byte, [32]byte, error) {
	raw, err := EncodePolicySnapshot(p)
	if err != nil {
		return PolicySnapshot{}, nil, [32]byte{}, ErrPolicyInvalidArgument
	}
	decoded, err := DecodePolicySnapshot(raw)
	if err != nil {
		return PolicySnapshot{}, nil, [32]byte{}, ErrPolicyInvalidArgument
	}
	return decoded, raw, sha256.Sum256(raw), nil
}

func clonePolicyRecord(r PolicyVersionRecord) (PolicyVersionRecord, error) {
	if !repositoryScopeValid(r.Scope) {
		return PolicyVersionRecord{}, ErrPolicyInvalidArgument
	}
	snap, raw, digest, err := clonePolicySnapshot(r.Snapshot)
	if err != nil {
		return PolicyVersionRecord{}, err
	}
	if snap.Repository.Scope != r.Scope || snap.Repository.Version != r.Version {
		return PolicyVersionRecord{}, ErrPolicyInvalidArgument
	}
	if r.Digest != ([32]byte{}) && r.Digest != digest {
		return PolicyVersionRecord{}, ErrPolicyInvalidArgument
	}
	if len(r.Canonical) > 0 && !bytes.Equal(r.Canonical, raw) {
		return PolicyVersionRecord{}, ErrPolicyInvalidArgument
	}
	return PolicyVersionRecord{
		Scope:     r.Scope,
		Version:   r.Version,
		Digest:    digest,
		Canonical: raw,
		Snapshot:  snap,
	}, nil
}

func validateAuditInput(a PolicyAuditRecord) error {
	if !repositoryScopeValid(a.Scope) || a.Kind < AuditPolicyBootstrap || a.Kind > AuditFeedSync ||
		a.TimestampMillis <= 0 || a.TimestampMillis > MaxGrantUnixMillis ||
		len(a.Action) == 0 || len(a.Action) > MaxAuditReasonBytes ||
		len(a.ResourceClass) == 0 || len(a.ResourceClass) > MaxAuditReasonBytes ||
		len(a.ReasonCode) > MaxAuditReasonBytes ||
		!validReasonCode(a.Action) || !validReasonCode(a.ResourceClass) {
		return ErrPolicyInvalidArgument
	}
	if a.ReasonCode != "" && !validReasonCode(a.ReasonCode) {
		return ErrPolicyInvalidArgument
	}
	switch a.Result {
	case AuditResultAllow, AuditResultDeny, AuditResultRevoked, AuditResultExpired, AuditResultStale, AuditResultUnavailable, AuditResultConflict:
	default:
		return ErrPolicyInvalidArgument
	}
	if a.Principal != (PrincipalID{}) && !repositoryPrincipalValid(a.Principal) {
		return ErrPolicyInvalidArgument
	}
	return nil
}

func validateRevocationInput(r RevocationRecord) error {
	if !repositoryScopeValid(r.Scope) || r.RevokedAtMillis <= 0 || r.RevokedAtMillis > MaxGrantUnixMillis ||
		!repositoryPrincipalValid(r.Actor) || r.ActorSession == ([32]byte{}) || !validReasonCode(r.ReasonCode) {
		return ErrPolicyInvalidArgument
	}
	switch r.Kind {
	case RevocationTargetPolicyVersion:
		var verBytes [32]byte
		binary.BigEndian.PutUint64(verBytes[:8], r.PolicyVersion)
		if r.TargetID != ([32]byte{}) && r.TargetID != verBytes {
			return ErrPolicyInvalidArgument
		}
	case RevocationTargetCredential, RevocationTargetSession, RevocationTargetGrant:
		if r.TargetID == ([32]byte{}) {
			return ErrPolicyInvalidArgument
		}
	default:
		return ErrPolicyInvalidArgument
	}
	return nil
}

func revocationTargetKey(r RevocationRecord) [32]byte {
	if r.Kind == RevocationTargetPolicyVersion {
		var b [32]byte
		binary.BigEndian.PutUint64(b[:8], r.PolicyVersion)
		return b
	}
	return r.TargetID
}

// --- Binary codecs for LocalPolicyStore ---

type binaryReader struct {
	b   []byte
	bad bool
}

func (r *binaryReader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *binaryReader) u8() uint8 {
	b := r.take(1)
	if len(b) != 1 {
		return 0
	}
	return b[0]
}

func (r *binaryReader) u64() uint64 {
	b := r.take(8)
	if len(b) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func (r *binaryReader) bytes32() [32]byte {
	var out [32]byte
	b := r.take(32)
	if len(b) == 32 {
		copy(out[:], b)
	}
	return out
}

func (r *binaryReader) bytes35() [35]byte {
	var out [35]byte
	b := r.take(35)
	if len(b) == 35 {
		copy(out[:], b)
	}
	return out
}

func (r *binaryReader) str(maxLen int) string {
	b := r.take(4)
	if len(b) != 4 {
		return ""
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(maxLen) {
		r.bad = true
		return ""
	}
	return string(r.take(int(n)))
}

func (r *binaryReader) scope() RepositoryScope {
	return RepositoryScope{TenantID: r.str(maxIdentityClaimBytes), RepositoryID: r.str(maxIdentityClaimBytes)}
}

func (r *binaryReader) principal() PrincipalID {
	return PrincipalID{
		Issuer:  r.str(maxIdentityClaimBytes),
		Subject: r.str(maxIdentityClaimBytes),
		Class:   PrincipalClass(r.str(64)),
	}
}

func withSHA256Trailer(payload []byte) []byte {
	sum := sha256.Sum256(payload)
	return append(payload, sum[:]...)
}

func verifySHA256Trailer(raw []byte, magic string) ([]byte, bool) {
	if len(raw) < len(magic)+32 || !bytes.HasPrefix(raw, []byte(magic)) {
		return nil, false
	}
	body := raw[:len(raw)-32]
	sum := sha256.Sum256(body)
	if !bytes.Equal(sum[:], raw[len(raw)-32:]) {
		return nil, false
	}
	return body[len(magic):], true
}

type persistedHead struct {
	ScopeHash [32]byte
	Version   uint64
	Digest    [32]byte
	FeedSeq   uint64
	AuditSeq  uint64
}

func encodePersistedHead(h persistedHead) []byte {
	b := make([]byte, 0, len(policyHeadMagic)+88+32)
	b = append(b, policyHeadMagic...)
	b = append(b, h.ScopeHash[:]...)
	b = binary.BigEndian.AppendUint64(b, h.Version)
	b = append(b, h.Digest[:]...)
	b = binary.BigEndian.AppendUint64(b, h.FeedSeq)
	b = binary.BigEndian.AppendUint64(b, h.AuditSeq)
	return withSHA256Trailer(b)
}

func decodePersistedHead(raw []byte, expectedScope [32]byte) (persistedHead, error) {
	body, ok := verifySHA256Trailer(raw, policyHeadMagic)
	if !ok || len(body) != 88 {
		return persistedHead{}, ErrPolicyPersistence
	}
	r := binaryReader{b: body}
	h := persistedHead{
		ScopeHash: r.bytes32(),
		Version:   r.u64(),
		Digest:    r.bytes32(),
		FeedSeq:   r.u64(),
		AuditSeq:  r.u64(),
	}
	if r.bad || len(r.b) != 0 || h.ScopeHash != expectedScope {
		return persistedHead{}, ErrPolicyPersistence
	}
	return h, nil
}

func encodeRevocationRecord(rev RevocationRecord) []byte {
	b := append([]byte(nil), policyRevocationMagic...)
	b = binary.BigEndian.AppendUint64(b, rev.Sequence)
	b = appendScope(b, rev.Scope)
	b = append(b, byte(rev.Kind))
	b = binary.BigEndian.AppendUint64(b, rev.PolicyVersion)
	target := revocationTargetKey(rev)
	b = append(b, target[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(rev.RevokedAtMillis))
	b = appendPrincipal(b, rev.Actor)
	b = append(b, rev.ActorSession[:]...)
	b = appendFramedString(b, rev.ReasonCode)
	return withSHA256Trailer(b)
}

func decodeRevocationRecord(raw []byte, expectedScope RepositoryScope) (RevocationRecord, error) {
	body, ok := verifySHA256Trailer(raw, policyRevocationMagic)
	if !ok {
		return RevocationRecord{}, ErrPolicyPersistence
	}
	r := binaryReader{b: body}
	rev := RevocationRecord{
		Sequence:        r.u64(),
		Scope:           r.scope(),
		Kind:            RevocationTargetKind(r.u8()),
		PolicyVersion:   r.u64(),
		TargetID:        r.bytes32(),
		RevokedAtMillis: int64(r.u64()),
		Actor:           r.principal(),
		ActorSession:    r.bytes32(),
		ReasonCode:      r.str(MaxAuditReasonBytes),
	}
	if r.bad || len(r.b) != 0 || rev.Sequence == 0 || rev.Scope != expectedScope || validateRevocationInput(rev) != nil {
		return RevocationRecord{}, ErrPolicyPersistence
	}
	return rev, nil
}

func encodeAuditRecord(a PolicyAuditRecord) []byte {
	b := append([]byte(nil), policyAuditMagic...)
	b = binary.BigEndian.AppendUint64(b, a.Sequence)
	b = append(b, a.AuditID[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(a.TimestampMillis))
	b = append(b, byte(a.Kind))
	b = appendScope(b, a.Scope)
	b = appendPrincipal(b, a.Principal)
	b = append(b, a.SessionID[:]...)
	b = appendFramedString(b, a.Action)
	b = appendFramedString(b, a.ResourceClass)
	b = appendFramedString(b, string(a.Result))
	b = binary.BigEndian.AppendUint64(b, a.PolicyVersion)
	b = append(b, a.PolicyDigest[:]...)
	b = binary.BigEndian.AppendUint64(b, a.PreviousVersion)
	b = append(b, a.PreviousDigest[:]...)
	b = append(b, a.EffectiveViewID[:]...)
	b = append(b, a.TargetID[:]...)
	b = appendFramedString(b, a.ReasonCode)
	return withSHA256Trailer(b)
}

func decodeAuditRecord(raw []byte, expectedScope RepositoryScope) (PolicyAuditRecord, error) {
	body, ok := verifySHA256Trailer(raw, policyAuditMagic)
	if !ok {
		return PolicyAuditRecord{}, ErrPolicyPersistence
	}
	r := binaryReader{b: body}
	a := PolicyAuditRecord{
		Sequence:        r.u64(),
		AuditID:         r.bytes32(),
		TimestampMillis: int64(r.u64()),
		Kind:            PolicyAuditKind(r.u8()),
		Scope:           r.scope(),
		Principal:       r.principal(),
		SessionID:       r.bytes32(),
		Action:          r.str(MaxAuditReasonBytes),
		ResourceClass:   r.str(MaxAuditReasonBytes),
		Result:          PolicyAuditResult(r.str(32)),
		PolicyVersion:   r.u64(),
		PolicyDigest:    r.bytes32(),
		PreviousVersion: r.u64(),
		PreviousDigest:  r.bytes32(),
		EffectiveViewID: r.bytes32(),
		TargetID:        r.bytes32(),
		ReasonCode:      r.str(MaxAuditReasonBytes),
	}
	if r.bad || len(r.b) != 0 || a.Sequence == 0 || a.AuditID == ([32]byte{}) || a.Scope != expectedScope || validateAuditInput(a) != nil {
		return PolicyAuditRecord{}, ErrPolicyPersistence
	}
	return a, nil
}

func encodeGrantRecord(g IssuedGrant) []byte {
	b := append([]byte(nil), policyGrantMagic...)
	b = appendFramedString(b, g.Issuer)
	b = appendFramedString(b, g.KeyID)
	b = append(b, g.GrantID[:]...)
	b = append(b, g.ExactScopeBinding[:]...)
	b = appendScope(b, g.Scope)
	b = append(b, byte(g.Purpose), byte(g.TargetKind))
	b = append(b, g.TargetID[:]...)
	b = appendPrincipal(b, g.Principal)
	b = append(b, g.CredentialHash[:]...)
	b = append(b, g.SessionID[:]...)
	b = appendFramedString(b, g.Audience)
	b = binary.BigEndian.AppendUint64(b, g.PolicyVersion)
	b = append(b, g.PolicyDigest[:]...)
	b = append(b, g.EffectiveViewID[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(g.IssuedAtMillis))
	b = binary.BigEndian.AppendUint64(b, uint64(g.ExpiresAtMillis))
	b = binary.BigEndian.AppendUint64(b, uint64(g.SessionExpiresAtMillis))
	b = binary.BigEndian.AppendUint64(b, uint64(g.AuthorityClockErrorMs))
	b = append(b, g.Signature...)
	return withSHA256Trailer(b)
}

func decodeGrantRecord(raw []byte, expectedScope RepositoryScope) (IssuedGrant, error) {
	body, ok := verifySHA256Trailer(raw, policyGrantMagic)
	if !ok {
		return IssuedGrant{}, ErrPolicyPersistence
	}
	r := binaryReader{b: body}
	g := IssuedGrant{
		Issuer:                 r.str(maxIdentityClaimBytes),
		KeyID:                  r.str(maxIdentityClaimBytes),
		GrantID:                r.bytes32(),
		ExactScopeBinding:      r.bytes32(),
		Scope:                  r.scope(),
		Purpose:                GrantPurpose(r.u8()),
		TargetKind:             GrantTargetKind(r.u8()),
		TargetID:               r.bytes35(),
		Principal:              r.principal(),
		CredentialHash:         r.bytes32(),
		SessionID:              r.bytes32(),
		Audience:               r.str(MaxPolicyAudienceBytes),
		PolicyVersion:          r.u64(),
		PolicyDigest:           r.bytes32(),
		EffectiveViewID:        r.bytes32(),
		IssuedAtMillis:         int64(r.u64()),
		ExpiresAtMillis:        int64(r.u64()),
		SessionExpiresAtMillis: int64(r.u64()),
		AuthorityClockErrorMs:  int64(r.u64()),
	}
	sig := r.take(ed25519.SignatureSize)
	if len(sig) == ed25519.SignatureSize {
		g.Signature = append([]byte(nil), sig...)
	}
	if r.bad || len(r.b) != 0 || g.Scope != expectedScope || validateIssuedGrant(g) != nil {
		return IssuedGrant{}, ErrPolicyPersistence
	}
	return g, nil
}

// --- LocalPolicyStore: durable local os.Root-backed PolicyVersionStore ---

type scopeDiskState struct {
	mu          sync.Mutex
	initialized bool
	hasHead     bool
	head        persistedHead
	maxFeedSeq  uint64
	maxAuditSeq uint64
	versions    int
	revocations int
	grants      int
}

// LocalPolicyStore is a durable local filesystem PolicyVersionStore using
// os.Root, exclusive flock, 0700+euid checks, fsync, atomic rename/link, and
// SHA-256 verification. Per-scope locks keep independent repositories concurrent.
type LocalPolicyStore struct {
	dirFile *os.File
	root    *os.Root
	mu      sync.Mutex
	closed  bool
	scopes  map[[32]byte]*scopeDiskState
}

func securePolicyDirInfo(info os.FileInfo) bool {
	if info == nil || !info.IsDir() || info.Mode() != (os.ModeDir|0700) {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid())
}

func ensureSecureSubdir(root *os.Root, rel string) error {
	if err := root.Mkdir(rel, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return ErrPolicyPersistence
	}
	info, err := root.Lstat(rel)
	if err != nil || !securePolicyDirInfo(info) {
		return ErrPolicyPersistence
	}
	return nil
}

func cleanTempStaging(root *os.Root) error {
	d, err := root.Open(".tmp")
	if err != nil {
		return ErrPolicyPersistence
	}
	defer d.Close()
	removed := 0
	for {
		names, err := d.Readdirnames(256)
		if err != nil && !errors.Is(err, io.EOF) {
			return ErrPolicyPersistence
		}
		if len(names) == 0 {
			break
		}
		for _, name := range names {
			removed++
			if removed > MaxPersistedRevocations {
				return ErrPolicyPersistence
			}
			if rerr := root.Remove(filepath.Join(".tmp", name)); rerr != nil {
				return ErrPolicyPersistence
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return syncRootDir(root, ".tmp")
}

// OpenLocalPolicyStore opens or initializes a private policy version directory,
// enforcing 0700+euid ownership, O_NOFOLLOW, and an exclusive non-blocking flock.
func OpenLocalPolicyStore(rootPath string) (*LocalPolicyStore, error) {
	if rootPath == "" {
		return nil, ErrPolicyInvalidArgument
	}
	dirFile, err := os.OpenFile(rootPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, ErrPolicyPersistence
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = syscall.Flock(int(dirFile.Fd()), syscall.LOCK_UN)
			_ = dirFile.Close()
		}
	}()
	dirInfo, err := dirFile.Stat()
	if err != nil || !securePolicyDirInfo(dirInfo) {
		return nil, ErrPolicyPersistence
	}
	lstatInfo, err := os.Lstat(rootPath)
	if err != nil || !securePolicyDirInfo(lstatInfo) || !os.SameFile(dirInfo, lstatInfo) {
		return nil, ErrPolicyPersistence
	}
	if err := syscall.Flock(int(dirFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, ErrPolicyPersistence
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return nil, ErrPolicyPersistence
	}
	defer func() {
		if cleanup {
			_ = root.Close()
		}
	}()
	rootInfo, err := root.Lstat(".")
	if err != nil || !securePolicyDirInfo(rootInfo) || !os.SameFile(dirInfo, rootInfo) {
		return nil, ErrPolicyPersistence
	}
	for _, dir := range []string{"repos", ".tmp"} {
		if err := ensureSecureSubdir(root, dir); err != nil {
			return nil, err
		}
	}
	if err := cleanTempStaging(root); err != nil {
		return nil, err
	}
	if err := dirFile.Sync(); err != nil {
		return nil, ErrPolicyPersistence
	}
	cleanup = false
	return &LocalPolicyStore{
		dirFile: dirFile,
		root:    root,
		scopes:  make(map[[32]byte]*scopeDiskState),
	}, nil
}

// Close closes the underlying os.Root, releases the exclusive flock, and rejects subsequent operations.
func (s *LocalPolicyStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	root := s.root
	dirFile := s.dirFile
	s.root = nil
	s.dirFile = nil
	s.mu.Unlock()
	var err error
	if root != nil {
		err = errors.Join(err, root.Close())
	}
	if dirFile != nil {
		err = errors.Join(err, syscall.Flock(int(dirFile.Fd()), syscall.LOCK_UN), dirFile.Close())
	}
	return err
}

func (s *LocalPolicyStore) rootHandle() (*os.Root, error) {
	if s == nil {
		return nil, ErrPolicyPersistence
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.root == nil {
		return nil, ErrPolicyPersistence
	}
	return s.root, nil
}

func (s *LocalPolicyStore) scopeState(scope RepositoryScope) (*scopeDiskState, [32]byte, error) {
	if !repositoryScopeValid(scope) {
		return nil, [32]byte{}, ErrPolicyInvalidArgument
	}
	key := scopeDigest(scope)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.root == nil {
		return nil, [32]byte{}, ErrPolicyPersistence
	}
	st := s.scopes[key]
	if st == nil {
		st = &scopeDiskState{}
		s.scopes[key] = st
	}
	return st, key, nil
}

func readLimitedFromRoot(root *os.Root, rel string, maxBytes int64) ([]byte, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, ErrPolicyPersistence
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrPolicyPersistence
	}
	return data, nil
}

func syncRootDir(root *os.Root, relDir string) error {
	d, err := root.Open(relDir)
	if err != nil {
		return ErrPolicyPersistence
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil || closeErr != nil {
		return ErrPolicyPersistence
	}
	return nil
}

func writeTempFile(root *os.Root, data []byte) (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", ErrPolicyPersistence
	}
	tmpRel := filepath.Join(".tmp", hex.EncodeToString(id[:])+".tmp")
	f, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", ErrPolicyPersistence
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpRel)
		return "", ErrPolicyPersistence
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpRel)
		return "", ErrPolicyPersistence
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return "", ErrPolicyPersistence
	}
	return tmpRel, nil
}

func writeAtomicReplace(root *os.Root, targetRel string, data []byte) error {
	tmpRel, err := writeTempFile(root, data)
	if err != nil {
		return err
	}
	if err := root.Rename(tmpRel, targetRel); err != nil {
		_ = root.Remove(tmpRel)
		return ErrPolicyPersistence
	}
	return syncRootDir(root, filepath.Dir(targetRel))
}

func writeImmutableOnce(root *os.Root, targetRel string, data []byte) error {
	tmpRel, err := writeTempFile(root, data)
	if err != nil {
		return err
	}
	err = root.Link(tmpRel, targetRel)
	_ = root.Remove(tmpRel)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrPolicyConflict
		}
		return ErrPolicyPersistence
	}
	return syncRootDir(root, filepath.Dir(targetRel))
}

func scopeBaseDir(scopeKey [32]byte) string {
	return filepath.Join("repos", hex.EncodeToString(scopeKey[:]))
}

func u64FileName(v uint64, ext string) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return hex.EncodeToString(b[:]) + ext
}

func (s *LocalPolicyStore) ensureScopeDirs(root *os.Root, base string) error {
	for _, sub := range []string{
		base,
		filepath.Join(base, "versions"),
		filepath.Join(base, "audit"),
		filepath.Join(base, "grants"),
		filepath.Join(base, "revocations"),
		filepath.Join(base, "revocations", "feed"),
		filepath.Join(base, "revocations", "policy"),
		filepath.Join(base, "revocations", "credentials"),
		filepath.Join(base, "revocations", "sessions"),
		filepath.Join(base, "revocations", "grants"),
	} {
		if err := root.Mkdir(sub, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return ErrPolicyPersistence
		}
	}
	return nil
}

func countDirEntries(root *os.Root, dirRel string, maxEntries int) ([]string, error) {
	d, err := root.Open(dirRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, ErrPolicyPersistence
	}
	defer d.Close()
	names, err := d.Readdirnames(maxEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, ErrPolicyPersistence
	}
	if len(names) > maxEntries {
		return nil, ErrPolicyPersistence
	}
	sort.Strings(names)
	return names, nil
}

func parseHexU64Name(name, ext string) (uint64, bool) {
	if !strings.HasSuffix(name, ext) || len(name) != 16+len(ext) {
		return 0, false
	}
	raw, err := hex.DecodeString(name[:16])
	if err != nil || len(raw) != 8 {
		return 0, false
	}
	return binary.BigEndian.Uint64(raw), true
}

func (s *LocalPolicyStore) initScopeLocked(root *os.Root, st *scopeDiskState, scope RepositoryScope, scopeKey [32]byte) error {
	if st.initialized {
		return nil
	}
	base := scopeBaseDir(scopeKey)
	if _, err := root.Stat(base); errors.Is(err, os.ErrNotExist) {
		st.initialized = true
		return nil
	} else if err != nil {
		return ErrPolicyPersistence
	}
	headRaw, err := readLimitedFromRoot(root, filepath.Join(base, "head.bin"), 256)
	if err == nil {
		head, derr := decodePersistedHead(headRaw, scopeKey)
		if derr != nil {
			return derr
		}
		if _, verr := s.readVersionFromDisk(root, base, scope, head.Version, &head.Digest); verr != nil {
			return verr
		}
		st.hasHead = true
		st.head = head
		st.maxFeedSeq = head.FeedSeq
		st.maxAuditSeq = head.AuditSeq
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrPolicyPersistence
	}
	vers, err := countDirEntries(root, filepath.Join(base, "versions"), MaxPersistedVersions)
	if err != nil {
		return err
	}
	st.versions = len(vers)

	revs, err := countDirEntries(root, filepath.Join(base, "revocations", "feed"), MaxPersistedRevocations)
	if err != nil {
		return err
	}
	st.revocations = len(revs)
	for _, name := range revs {
		seq, ok := parseHexU64Name(name, ".rev")
		if !ok {
			return ErrPolicyPersistence
		}
		raw, err := readLimitedFromRoot(root, filepath.Join(base, "revocations", "feed", name), maxPersistedRecordBytes)
		if err != nil {
			return ErrPolicyPersistence
		}
		rec, err := decodeRevocationRecord(raw, scope)
		if err != nil || rec.Sequence != seq {
			return ErrPolicyPersistence
		}
		if seq > st.maxFeedSeq {
			st.maxFeedSeq = seq
		}
		// Reconcile feed/ <-> <subdir>/ in case a prior crash occurred between writing
		// the durable feed commit point and materializing the O(1) lookup marker.
		subdir, ok := revocationSubdir(rec.Kind)
		if !ok {
			return ErrPolicyPersistence
		}
		targetKey := revocationTargetKey(rec)
		targetRel := filepath.Join(base, "revocations", subdir, hex.EncodeToString(targetKey[:])+".rev")
		if existingRaw, err := readLimitedFromRoot(root, targetRel, maxPersistedRecordBytes); err == nil {
			existingRec, derr := decodeRevocationRecord(existingRaw, scope)
			if derr != nil || existingRec.Kind != rec.Kind || revocationTargetKey(existingRec) != targetKey {
				return ErrPolicyPersistence
			}
		} else if errors.Is(err, os.ErrNotExist) {
			if werr := writeImmutableOnce(root, targetRel, raw); werr != nil && !errors.Is(werr, ErrPolicyConflict) {
				return ErrPolicyPersistence
			}
		} else {
			return ErrPolicyPersistence
		}
	}

	audits, err := countDirEntries(root, filepath.Join(base, "audit"), MaxPersistedAuditRecords)
	if err != nil {
		return err
	}
	for _, name := range audits {
		seq, ok := parseHexU64Name(name, ".aud")
		if !ok {
			return ErrPolicyPersistence
		}
		if seq > st.maxAuditSeq {
			st.maxAuditSeq = seq
		}
	}

	grants, err := countDirEntries(root, filepath.Join(base, "grants"), MaxPersistedGrants)
	if err != nil {
		return err
	}
	st.grants = len(grants)
	st.initialized = true
	return nil
}

func (s *LocalPolicyStore) readVersionFromDisk(root *os.Root, base string, scope RepositoryScope, version uint64, expectedDigest *[32]byte) (PolicyVersionRecord, error) {
	rel := filepath.Join(base, "versions", u64FileName(version, ".bin"))
	raw, err := readLimitedFromRoot(root, rel, MaxPolicyEncoding)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PolicyVersionRecord{}, ErrPolicyPersistence
		}
		return PolicyVersionRecord{}, ErrPolicyPersistence
	}
	sum := sha256.Sum256(raw)
	if expectedDigest != nil && sum != *expectedDigest {
		return PolicyVersionRecord{}, ErrPolicyPersistence
	}
	snap, err := DecodePolicySnapshot(raw)
	if err != nil || snap.Repository.Scope != scope || snap.Repository.Version != version {
		return PolicyVersionRecord{}, ErrPolicyPersistence
	}
	return PolicyVersionRecord{
		Scope:     scope,
		Version:   version,
		Digest:    sum,
		Canonical: raw,
		Snapshot:  snap,
	}, nil
}

func (s *LocalPolicyStore) prepareAuditLocked(st *scopeDiskState, audit PolicyAuditRecord) (PolicyAuditRecord, error) {
	if err := validateAuditInput(audit); err != nil {
		return PolicyAuditRecord{}, err
	}
	if st.maxAuditSeq >= MaxPersistedAuditRecords {
		return PolicyAuditRecord{}, ErrPolicyCapacity
	}
	next := audit
	next.Sequence = st.maxAuditSeq + 1
	if next.AuditID == ([32]byte{}) {
		if _, err := rand.Read(next.AuditID[:]); err != nil {
			return PolicyAuditRecord{}, ErrPolicyPersistence
		}
	}
	return next, nil
}

func (s *LocalPolicyStore) commitAuditLocked(root *os.Root, st *scopeDiskState, base string, audit PolicyAuditRecord) error {
	rel := filepath.Join(base, "audit", u64FileName(audit.Sequence, ".aud"))
	if err := writeImmutableOnce(root, rel, encodeAuditRecord(audit)); err != nil {
		return err
	}
	st.maxAuditSeq = audit.Sequence
	return nil
}

func (s *LocalPolicyStore) BootstrapPolicy(ctx context.Context, record PolicyVersionRecord, audit PolicyAuditRecord) (PolicyAuditRecord, error) {
	if ctx == nil || ctx.Err() != nil {
		return PolicyAuditRecord{}, ErrPolicyPersistence
	}
	rec, err := clonePolicyRecord(record)
	if err != nil || rec.Version != 0 || audit.Scope != rec.Scope {
		return PolicyAuditRecord{}, ErrPolicyInvalidArgument
	}
	root, err := s.rootHandle()
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	st, key, err := s.scopeState(rec.Scope)
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := s.initScopeLocked(root, st, rec.Scope, key); err != nil {
		return PolicyAuditRecord{}, err
	}
	if st.hasHead {
		return PolicyAuditRecord{}, ErrPolicyConflict
	}
	base := scopeBaseDir(key)
	if err := s.ensureScopeDirs(root, base); err != nil {
		return PolicyAuditRecord{}, err
	}
	preparedAudit, err := s.prepareAuditLocked(st, audit)
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	verRel := filepath.Join(base, "versions", u64FileName(0, ".bin"))
	if err := writeImmutableOnce(root, verRel, rec.Canonical); err != nil {
		return PolicyAuditRecord{}, err
	}
	if err := s.commitAuditLocked(root, st, base, preparedAudit); err != nil {
		_ = root.Remove(verRel)
		return PolicyAuditRecord{}, err
	}
	feedSeq := st.maxFeedSeq + 1
	head := persistedHead{
		ScopeHash: key,
		Version:   0,
		Digest:    rec.Digest,
		FeedSeq:   feedSeq,
		AuditSeq:  preparedAudit.Sequence,
	}
	if err := writeAtomicReplace(root, filepath.Join(base, "head.bin"), encodePersistedHead(head)); err != nil {
		_ = root.Remove(verRel)
		return PolicyAuditRecord{}, err
	}
	st.hasHead = true
	st.head = head
	st.maxFeedSeq = feedSeq
	st.versions = 1
	return preparedAudit, nil
}

func (s *LocalPolicyStore) CompareAndSwapPolicy(ctx context.Context, scope RepositoryScope, expectedVersion uint64, expectedDigest [32]byte, next PolicyVersionRecord, audit PolicyAuditRecord) (PolicyAuditRecord, error) {
	if ctx == nil || ctx.Err() != nil {
		return PolicyAuditRecord{}, ErrPolicyPersistence
	}
	rec, err := clonePolicyRecord(next)
	if err != nil || rec.Scope != scope || expectedVersion == ^uint64(0) || rec.Version != expectedVersion+1 || audit.Scope != scope {
		return PolicyAuditRecord{}, ErrPolicyInvalidArgument
	}
	root, err := s.rootHandle()
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	st, key, err := s.scopeState(scope)
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := s.initScopeLocked(root, st, scope, key); err != nil {
		return PolicyAuditRecord{}, err
	}
	if !st.hasHead {
		return PolicyAuditRecord{}, ErrPolicyPersistence
	}
	if st.head.Version != expectedVersion || st.head.Digest != expectedDigest {
		return PolicyAuditRecord{}, ErrPolicyConflict
	}
	if st.versions >= MaxPersistedVersions {
		return PolicyAuditRecord{}, ErrPolicyCapacity
	}
	preparedAudit, err := s.prepareAuditLocked(st, audit)
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	base := scopeBaseDir(key)
	verRel := filepath.Join(base, "versions", u64FileName(rec.Version, ".bin"))
	if err := writeImmutableOnce(root, verRel, rec.Canonical); err != nil {
		return PolicyAuditRecord{}, err
	}
	if err := s.commitAuditLocked(root, st, base, preparedAudit); err != nil {
		_ = root.Remove(verRel)
		return PolicyAuditRecord{}, err
	}
	feedSeq := st.maxFeedSeq + 1
	head := persistedHead{
		ScopeHash: key,
		Version:   rec.Version,
		Digest:    rec.Digest,
		FeedSeq:   feedSeq,
		AuditSeq:  preparedAudit.Sequence,
	}
	if err := writeAtomicReplace(root, filepath.Join(base, "head.bin"), encodePersistedHead(head)); err != nil {
		_ = root.Remove(verRel)
		return PolicyAuditRecord{}, err
	}
	st.head = head
	st.maxFeedSeq = feedSeq
	st.versions++
	return preparedAudit, nil
}

func (s *LocalPolicyStore) CurrentPolicyHead(ctx context.Context, scope RepositoryScope) (PolicyVersionRecord, error) {
	if ctx == nil || ctx.Err() != nil {
		return PolicyVersionRecord{}, ErrPolicyPersistence
	}
	root, err := s.rootHandle()
	if err != nil {
		return PolicyVersionRecord{}, err
	}
	st, key, err := s.scopeState(scope)
	if err != nil {
		return PolicyVersionRecord{}, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := s.initScopeLocked(root, st, scope, key); err != nil {
		return PolicyVersionRecord{}, err
	}
	if !st.hasHead {
		return PolicyVersionRecord{}, ErrPolicyPersistence
	}
	return s.readVersionFromDisk(root, scopeBaseDir(key), scope, st.head.Version, &st.head.Digest)
}

func (s *LocalPolicyStore) GetPolicyVersion(ctx context.Context, scope RepositoryScope, version uint64) (PolicyVersionRecord, error) {
	if ctx == nil || ctx.Err() != nil {
		return PolicyVersionRecord{}, ErrPolicyPersistence
	}
	root, err := s.rootHandle()
	if err != nil {
		return PolicyVersionRecord{}, err
	}
	st, key, err := s.scopeState(scope)
	if err != nil {
		return PolicyVersionRecord{}, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := s.initScopeLocked(root, st, scope, key); err != nil {
		return PolicyVersionRecord{}, err
	}
	if !st.hasHead {
		return PolicyVersionRecord{}, ErrPolicyPersistence
	}
	return s.readVersionFromDisk(root, scopeBaseDir(key), scope, version, nil)
}

func (s *LocalPolicyStore) SaveGrant(ctx context.Context, grant IssuedGrant, audit PolicyAuditRecord) (PolicyAuditRecord, error) {
	if ctx == nil || ctx.Err() != nil {
		return PolicyAuditRecord{}, ErrPolicyPersistence
	}
	if validateIssuedGrant(grant) != nil || audit.Scope != grant.Scope {
		return PolicyAuditRecord{}, ErrPolicyInvalidArgument
	}
	root, err := s.rootHandle()
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	st, key, err := s.scopeState(grant.Scope)
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := s.initScopeLocked(root, st, grant.Scope, key); err != nil {
		return PolicyAuditRecord{}, err
	}
	if !st.hasHead {
		return PolicyAuditRecord{}, ErrPolicyPersistence
	}
	if st.grants >= MaxPersistedGrants {
		return PolicyAuditRecord{}, ErrPolicyCapacity
	}
	preparedAudit, err := s.prepareAuditLocked(st, audit)
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	base := scopeBaseDir(key)
	grantRel := filepath.Join(base, "grants", hex.EncodeToString(grant.GrantID[:])+".bin")
	if err := writeImmutableOnce(root, grantRel, encodeGrantRecord(grant)); err != nil {
		return PolicyAuditRecord{}, err
	}
	if err := s.commitAuditLocked(root, st, base, preparedAudit); err != nil {
		_ = root.Remove(grantRel)
		return PolicyAuditRecord{}, err
	}
	st.grants++
	return preparedAudit, nil
}

func (s *LocalPolicyStore) GetGrant(ctx context.Context, scope RepositoryScope, grantID [32]byte) (IssuedGrant, bool, error) {
	if ctx == nil || ctx.Err() != nil {
		return IssuedGrant{}, false, ErrPolicyPersistence
	}
	if grantID == ([32]byte{}) {
		return IssuedGrant{}, false, ErrPolicyInvalidArgument
	}
	root, err := s.rootHandle()
	if err != nil {
		return IssuedGrant{}, false, err
	}
	st, key, err := s.scopeState(scope)
	if err != nil {
		return IssuedGrant{}, false, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := s.initScopeLocked(root, st, scope, key); err != nil {
		return IssuedGrant{}, false, err
	}
	rel := filepath.Join(scopeBaseDir(key), "grants", hex.EncodeToString(grantID[:])+".bin")
	raw, err := readLimitedFromRoot(root, rel, maxPersistedRecordBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return IssuedGrant{}, false, nil
		}
		return IssuedGrant{}, false, ErrPolicyPersistence
	}
	g, err := decodeGrantRecord(raw, scope)
	if err != nil {
		return IssuedGrant{}, false, err
	}
	return g, true, nil
}

func revocationSubdir(kind RevocationTargetKind) (string, bool) {
	switch kind {
	case RevocationTargetPolicyVersion:
		return "policy", true
	case RevocationTargetCredential:
		return "credentials", true
	case RevocationTargetSession:
		return "sessions", true
	case RevocationTargetGrant:
		return "grants", true
	default:
		return "", false
	}
}

func (s *LocalPolicyStore) RecordRevocation(ctx context.Context, rev RevocationRecord, audit PolicyAuditRecord) (PolicyAuditRecord, error) {
	if ctx == nil || ctx.Err() != nil {
		return PolicyAuditRecord{}, ErrPolicyPersistence
	}
	if err := validateRevocationInput(rev); err != nil || audit.Scope != rev.Scope {
		return PolicyAuditRecord{}, ErrPolicyInvalidArgument
	}
	subdir, ok := revocationSubdir(rev.Kind)
	if !ok {
		return PolicyAuditRecord{}, ErrPolicyInvalidArgument
	}
	root, err := s.rootHandle()
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	st, key, err := s.scopeState(rev.Scope)
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := s.initScopeLocked(root, st, rev.Scope, key); err != nil {
		return PolicyAuditRecord{}, err
	}
	if !st.hasHead {
		return PolicyAuditRecord{}, ErrPolicyPersistence
	}
	base := scopeBaseDir(key)
	targetKey := revocationTargetKey(rev)
	targetRel := filepath.Join(base, "revocations", subdir, hex.EncodeToString(targetKey[:])+".rev")

	// Check existing terminal revocation; never erase or overwrite it.
	if existingRaw, err := readLimitedFromRoot(root, targetRel, maxPersistedRecordBytes); err == nil {
		if _, derr := decodeRevocationRecord(existingRaw, rev.Scope); derr != nil {
			return PolicyAuditRecord{}, derr
		}
		preparedAudit, err := s.prepareAuditLocked(st, audit)
		if err != nil {
			return PolicyAuditRecord{}, err
		}
		if err := s.commitAuditLocked(root, st, base, preparedAudit); err != nil {
			return PolicyAuditRecord{}, err
		}
		return preparedAudit, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return PolicyAuditRecord{}, ErrPolicyPersistence
	}

	if st.revocations >= MaxPersistedRevocations {
		return PolicyAuditRecord{}, ErrPolicyCapacity
	}
	preparedAudit, err := s.prepareAuditLocked(st, audit)
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	nextRev := rev
	nextRev.TargetID = targetKey
	nextRev.Sequence = st.maxFeedSeq + 1
	encodedRev := encodeRevocationRecord(nextRev)
	feedRel := filepath.Join(base, "revocations", "feed", u64FileName(nextRev.Sequence, ".rev"))

	if err := writeImmutableOnce(root, feedRel, encodedRev); err != nil {
		return PolicyAuditRecord{}, err
	}
	if err := writeImmutableOnce(root, targetRel, encodedRev); err != nil && !errors.Is(err, ErrPolicyConflict) {
		if rerr := root.Remove(feedRel); rerr != nil {
			st.maxFeedSeq = nextRev.Sequence
			st.revocations++
		}
		return PolicyAuditRecord{}, err
	}
	if err := s.commitAuditLocked(root, st, base, preparedAudit); err != nil {
		r1 := root.Remove(targetRel)
		r2 := root.Remove(feedRel)
		if r1 != nil || r2 != nil {
			st.maxFeedSeq = nextRev.Sequence
			st.revocations++
		}
		return PolicyAuditRecord{}, err
	}
	st.maxFeedSeq = nextRev.Sequence
	st.revocations++
	return preparedAudit, nil
}

func (s *LocalPolicyStore) ListRevocationsSince(ctx context.Context, scope RepositoryScope, sinceSeq uint64) ([]RevocationRecord, uint64, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, 0, ErrPolicyPersistence
	}
	root, err := s.rootHandle()
	if err != nil {
		return nil, 0, err
	}
	st, key, err := s.scopeState(scope)
	if err != nil {
		return nil, 0, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := s.initScopeLocked(root, st, scope, key); err != nil {
		return nil, 0, err
	}
	if !st.hasHead {
		return nil, 0, ErrPolicyPersistence
	}
	base := scopeBaseDir(key)
	names, err := countDirEntries(root, filepath.Join(base, "revocations", "feed"), MaxPersistedRevocations)
	if err != nil {
		return nil, 0, err
	}
	var out []RevocationRecord
	for _, name := range names {
		seq, ok := parseHexU64Name(name, ".rev")
		if !ok {
			return nil, 0, ErrPolicyPersistence
		}
		if seq <= sinceSeq {
			continue
		}
		raw, err := readLimitedFromRoot(root, filepath.Join(base, "revocations", "feed", name), maxPersistedRecordBytes)
		if err != nil {
			return nil, 0, ErrPolicyPersistence
		}
		rec, err := decodeRevocationRecord(raw, scope)
		if err != nil || rec.Sequence != seq {
			return nil, 0, ErrPolicyPersistence
		}
		out = append(out, rec)
	}
	return out, st.maxFeedSeq, nil
}

func (s *LocalPolicyStore) isRevoked(ctx context.Context, scope RepositoryScope, kind RevocationTargetKind, target [32]byte) (bool, error) {
	if ctx == nil || ctx.Err() != nil {
		return false, ErrPolicyPersistence
	}
	subdir, ok := revocationSubdir(kind)
	if !ok {
		return false, ErrPolicyInvalidArgument
	}
	root, err := s.rootHandle()
	if err != nil {
		return false, err
	}
	st, key, err := s.scopeState(scope)
	if err != nil {
		return false, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := s.initScopeLocked(root, st, scope, key); err != nil {
		return false, err
	}
	rel := filepath.Join(scopeBaseDir(key), "revocations", subdir, hex.EncodeToString(target[:])+".rev")
	raw, err := readLimitedFromRoot(root, rel, maxPersistedRecordBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, ErrPolicyPersistence
	}
	rec, err := decodeRevocationRecord(raw, scope)
	if err != nil || rec.Kind != kind || revocationTargetKey(rec) != target {
		return false, ErrPolicyPersistence
	}
	return true, nil
}

func (s *LocalPolicyStore) IsPolicyVersionRevoked(ctx context.Context, scope RepositoryScope, version uint64) (bool, error) {
	var target [32]byte
	binary.BigEndian.PutUint64(target[:8], version)
	return s.isRevoked(ctx, scope, RevocationTargetPolicyVersion, target)
}

func (s *LocalPolicyStore) IsCredentialRevoked(ctx context.Context, scope RepositoryScope, credentialHash [32]byte) (bool, error) {
	if credentialHash == ([32]byte{}) {
		return false, ErrPolicyInvalidArgument
	}
	return s.isRevoked(ctx, scope, RevocationTargetCredential, credentialHash)
}

func (s *LocalPolicyStore) IsSessionRevoked(ctx context.Context, scope RepositoryScope, sessionID [32]byte) (bool, error) {
	if sessionID == ([32]byte{}) {
		return false, ErrPolicyInvalidArgument
	}
	return s.isRevoked(ctx, scope, RevocationTargetSession, sessionID)
}

func (s *LocalPolicyStore) IsGrantRevoked(ctx context.Context, scope RepositoryScope, grantID [32]byte) (bool, error) {
	if grantID == ([32]byte{}) {
		return false, ErrPolicyInvalidArgument
	}
	return s.isRevoked(ctx, scope, RevocationTargetGrant, grantID)
}

func (s *LocalPolicyStore) AppendAudit(ctx context.Context, audit PolicyAuditRecord) (PolicyAuditRecord, error) {
	if ctx == nil || ctx.Err() != nil {
		return PolicyAuditRecord{}, ErrPolicyPersistence
	}
	root, err := s.rootHandle()
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	st, key, err := s.scopeState(audit.Scope)
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := s.initScopeLocked(root, st, audit.Scope, key); err != nil {
		return PolicyAuditRecord{}, err
	}
	base := scopeBaseDir(key)
	if err := s.ensureScopeDirs(root, base); err != nil {
		return PolicyAuditRecord{}, err
	}
	prepared, err := s.prepareAuditLocked(st, audit)
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	if err := s.commitAuditLocked(root, st, base, prepared); err != nil {
		return PolicyAuditRecord{}, err
	}
	return prepared, nil
}

func (s *LocalPolicyStore) ListAuditRecords(ctx context.Context, scope RepositoryScope, afterSeq uint64, limit int) ([]PolicyAuditRecord, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrPolicyPersistence
	}
	if limit <= 0 || limit > MaxPolicyAuditReadLimit {
		return nil, ErrPolicyInvalidArgument
	}
	root, err := s.rootHandle()
	if err != nil {
		return nil, err
	}
	st, key, err := s.scopeState(scope)
	if err != nil {
		return nil, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := s.initScopeLocked(root, st, scope, key); err != nil {
		return nil, err
	}
	base := scopeBaseDir(key)
	names, err := countDirEntries(root, filepath.Join(base, "audit"), MaxPersistedAuditRecords)
	if err != nil {
		return nil, err
	}
	out := make([]PolicyAuditRecord, 0, min(limit, len(names)))
	for _, name := range names {
		if len(out) >= limit {
			break
		}
		seq, ok := parseHexU64Name(name, ".aud")
		if !ok {
			return nil, ErrPolicyPersistence
		}
		if seq <= afterSeq {
			continue
		}
		raw, err := readLimitedFromRoot(root, filepath.Join(base, "audit", name), maxPersistedRecordBytes)
		if err != nil {
			return nil, ErrPolicyPersistence
		}
		rec, err := decodeAuditRecord(raw, scope)
		if err != nil || rec.Sequence != seq {
			return nil, ErrPolicyPersistence
		}
		out = append(out, rec)
	}
	return out, nil
}

// --- Lease & Feed Transcripts / Signatures ---

func leaseTranscript(l PolicyFreshnessLease) ([]byte, error) {
	if !boundedIdentityClaim(l.Issuer) || !boundedIdentityClaim(l.KeyID) ||
		!repositoryScopeValid(l.Scope) || !validAudience(l.Audience) ||
		l.AuthorityClockErrorMillis < 0 || l.AuthorityClockErrorMillis > MaxFreshnessBoundMillis ||
		l.IssuedAtMillis <= 0 || l.ExpiresAtMillis <= l.IssuedAtMillis ||
		l.ExpiresAtMillis > MaxGrantUnixMillis ||
		l.ExpiresAtMillis-l.IssuedAtMillis > MaxFreshnessBoundMillis {
		return nil, ErrPolicyFreshnessUnavailable
	}
	b := append([]byte(nil), policyLeaseDomain...)
	b = appendFramedString(b, l.Issuer)
	b = appendFramedString(b, l.KeyID)
	b = appendScope(b, l.Scope)
	b = appendFramedString(b, l.Audience)
	b = binary.BigEndian.AppendUint64(b, l.PolicyVersion)
	b = append(b, l.PolicyDigest[:]...)
	b = binary.BigEndian.AppendUint64(b, l.FeedSequence)
	b = binary.BigEndian.AppendUint64(b, uint64(l.IssuedAtMillis))
	b = binary.BigEndian.AppendUint64(b, uint64(l.ExpiresAtMillis))
	b = binary.BigEndian.AppendUint64(b, uint64(l.AuthorityClockErrorMillis))
	b = append(b, l.RevocationWatermark[:]...)
	return b, nil
}

func sortAndDedupU64(in []uint64) []uint64 {
	if len(in) == 0 {
		return nil
	}
	out := append([]uint64(nil), in...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	w := 0
	for _, v := range out {
		if w == 0 || out[w-1] != v {
			out[w] = v
			w++
		}
	}
	return out[:w]
}

func sortAndDedup32(in [][32]byte) [][32]byte {
	if len(in) == 0 {
		return nil
	}
	out := append([][32]byte(nil), in...)
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i][:], out[j][:]) < 0 })
	w := 0
	for _, v := range out {
		if w == 0 || out[w-1] != v {
			out[w] = v
			w++
		}
	}
	return out[:w]
}

func computeRevocationWatermark(versions []uint64, creds, sessions, grants [][32]byte) [32]byte {
	b := append([]byte(nil), policyRevWatermarkDomain...)
	vs := sortAndDedupU64(versions)
	cs := sortAndDedup32(creds)
	ss := sortAndDedup32(sessions)
	gs := sortAndDedup32(grants)
	b = binary.BigEndian.AppendUint32(b, uint32(len(vs)))
	for _, v := range vs {
		b = binary.BigEndian.AppendUint64(b, v)
	}
	for _, list := range [][][32]byte{cs, ss, gs} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(list)))
		for _, item := range list {
			b = append(b, item[:]...)
		}
	}
	return sha256.Sum256(b)
}

func feedUpdateTranscript(u PolicyFeedUpdate) ([]byte, error) {
	if !boundedIdentityClaim(u.Issuer) || !boundedIdentityClaim(u.KeyID) ||
		u.Sequence != u.Lease.FeedSequence || len(u.Lease.Signature) != ed25519.SignatureSize {
		return nil, ErrPolicyFreshnessUnavailable
	}
	if len(u.RevokedPolicyVersions)+len(u.RevokedCredentials)+len(u.RevokedSessions)+len(u.RevokedGrants) > MaxPersistedRevocations {
		return nil, ErrPolicyFreshnessUnavailable
	}
	leaseBytes, err := leaseTranscript(u.Lease)
	if err != nil {
		return nil, err
	}
	b := append([]byte(nil), policyFeedDomain...)
	b = appendFramedString(b, u.Issuer)
	b = appendFramedString(b, u.KeyID)
	b = binary.BigEndian.AppendUint64(b, u.Sequence)
	b = binary.BigEndian.AppendUint32(b, uint32(len(leaseBytes)))
	b = append(b, leaseBytes...)
	b = append(b, u.Lease.Signature...)

	vs := sortAndDedupU64(u.RevokedPolicyVersions)
	cs := sortAndDedup32(u.RevokedCredentials)
	ss := sortAndDedup32(u.RevokedSessions)
	gs := sortAndDedup32(u.RevokedGrants)
	if len(vs) != len(u.RevokedPolicyVersions) || len(cs) != len(u.RevokedCredentials) ||
		len(ss) != len(u.RevokedSessions) || len(gs) != len(u.RevokedGrants) {
		return nil, ErrPolicyFreshnessUnavailable
	}
	for i, v := range vs {
		if u.RevokedPolicyVersions[i] != v {
			return nil, ErrPolicyFreshnessUnavailable
		}
	}
	for i, v := range cs {
		if v == ([32]byte{}) || u.RevokedCredentials[i] != v {
			return nil, ErrPolicyFreshnessUnavailable
		}
	}
	for i, v := range ss {
		if v == ([32]byte{}) || u.RevokedSessions[i] != v {
			return nil, ErrPolicyFreshnessUnavailable
		}
	}
	for i, v := range gs {
		if v == ([32]byte{}) || u.RevokedGrants[i] != v {
			return nil, ErrPolicyFreshnessUnavailable
		}
	}
	b = binary.BigEndian.AppendUint32(b, uint32(len(vs)))
	for _, v := range vs {
		b = binary.BigEndian.AppendUint64(b, v)
	}
	for _, list := range [][][32]byte{cs, ss, gs} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(list)))
		for _, item := range list {
			b = append(b, item[:]...)
		}
	}
	return b, nil
}

func cloneAuthorityKeyMap(src map[string]map[string]ed25519.PublicKey) (map[string]map[string]ed25519.PublicKey, error) {
	if len(src) == 0 {
		return nil, ErrPolicyInvalidArgument
	}
	out := make(map[string]map[string]ed25519.PublicKey, len(src))
	for issuer, ids := range src {
		if !boundedIdentityClaim(issuer) || len(ids) == 0 {
			return nil, ErrPolicyInvalidArgument
		}
		out[issuer] = make(map[string]ed25519.PublicKey, len(ids))
		for id, key := range ids {
			if !boundedIdentityClaim(id) || len(key) != ed25519.PublicKeySize {
				return nil, ErrPolicyInvalidArgument
			}
			out[issuer][id] = append(ed25519.PublicKey(nil), key...)
		}
	}
	return out, nil
}

// --- PolicyAuthority ---

type PolicyAuthorityConfig struct {
	Store          PolicyVersionStore
	Verifier       *SessionVerifier
	Clock          PolicyClockConfig
	FreshnessBound time.Duration
	SignerIssuer   string
	SignerKeyID    string
	SignerKey      ed25519.PrivateKey
}

// PolicyAuthority manages persisted policy versions, auditable revocations,
// short-lived grants, and signed freshness feeds for repository scopes.
type PolicyAuthority struct {
	store          PolicyVersionStore
	verifier       *SessionVerifier
	clock          PolicyClockConfig
	freshnessBound time.Duration
	signerIssuer   string
	signerKeyID    string
	signerKey      ed25519.PrivateKey
}

func NewPolicyAuthority(cfg PolicyAuthorityConfig) (*PolicyAuthority, error) {
	if cfg.Store == nil || cfg.Verifier == nil || cfg.Clock.Now == nil || !cfg.Clock.ClockErrorKnown ||
		cfg.Clock.ClockError < 0 || cfg.Clock.ClockError > MaxFreshnessBound ||
		cfg.FreshnessBound <= 0 || cfg.FreshnessBound > MaxFreshnessBound ||
		!boundedIdentityClaim(cfg.SignerIssuer) || !boundedIdentityClaim(cfg.SignerKeyID) ||
		len(cfg.SignerKey) != ed25519.PrivateKeySize {
		return nil, ErrPolicyInvalidArgument
	}
	if ceilDurationMillis(cfg.Clock.ClockError) >= cfg.FreshnessBound.Milliseconds() {
		return nil, ErrPolicyFreshnessUnavailable
	}
	keyCopy := append(ed25519.PrivateKey(nil), cfg.SignerKey...)
	return &PolicyAuthority{
		store:          cfg.Store,
		verifier:       cfg.Verifier,
		clock:          cfg.Clock,
		freshnessBound: cfg.FreshnessBound,
		signerIssuer:   cfg.SignerIssuer,
		signerKeyID:    cfg.SignerKeyID,
		signerKey:      keyCopy,
	}, nil
}

// Authenticate verifies credential and session signatures and checks persisted
// scope-bound credential/session revocations and clock-error-adjusted validity.
func (a *PolicyAuthority) Authenticate(ctx context.Context, scope RepositoryScope, cred *IdentityCredential, proof *SessionProof) (VerifiedSession, error) {
	if a == nil || a.verifier == nil || a.store == nil || ctx == nil || ctx.Err() != nil || !repositoryScopeValid(scope) {
		return VerifiedSession{}, ErrUnauthenticated
	}
	vs, err := a.verifier.VerifySession(ctx, cred, proof)
	if err != nil {
		return VerifiedSession{}, ErrUnauthenticated
	}
	if err := a.checkActorSession(ctx, scope, vs); err != nil {
		return VerifiedSession{}, ErrUnauthenticated
	}
	return vs, nil
}

func (a *PolicyAuthority) checkActorSession(ctx context.Context, scope RepositoryScope, actor VerifiedSession) error {
	if a == nil || a.verifier == nil || a.store == nil || !a.verifier.Owns(actor) {
		return ErrUnauthenticated
	}
	claims := actor.Claims()
	if ScopeForSession(claims) != scope {
		return ErrUnauthenticated
	}
	now, _, err := readSafeClock(ctx, a.clock)
	if err != nil {
		return ErrUnauthenticated
	}
	if claims.NotBeforeUnix <= 0 || claims.ExpiresAtUnix <= claims.NotBeforeUnix || claims.ExpiresAtUnix > maxIdentityUnix {
		return ErrUnauthenticated
	}
	notBefore := time.Unix(claims.NotBeforeUnix, 0)
	expiresAt := time.Unix(claims.ExpiresAtUnix, 0)
	if now.Add(-a.clock.ClockError).Before(notBefore) || !now.Add(a.clock.ClockError).Before(expiresAt) {
		return ErrUnauthenticated
	}
	credRevoked, err := a.store.IsCredentialRevoked(ctx, scope, claims.CredentialHash)
	if err != nil || credRevoked {
		return ErrUnauthenticated
	}
	sessRevoked, err := a.store.IsSessionRevoked(ctx, scope, claims.Session)
	if err != nil || sessRevoked {
		return ErrUnauthenticated
	}
	if ctx.Err() != nil {
		return ErrUnauthenticated
	}
	return nil
}

func (a *PolicyAuthority) compileEngines(snap PolicySnapshot) (*RepositoryPolicyEngine, *PathPolicyEngine, error) {
	repoEngine, err := NewRepositoryPolicy(snap.Repository, a.verifier.audience, a.clock.Now)
	if err != nil {
		return nil, nil, ErrPolicyPersistence
	}
	pathEngine, err := NewPathPolicy(snap.Paths, repoEngine)
	if err != nil {
		return nil, nil, ErrPolicyPersistence
	}
	return repoEngine, pathEngine, nil
}

func (a *PolicyAuthority) auditFail(ctx context.Context, scope RepositoryScope, claims SessionClaims, kind PolicyAuditKind, action, resource string, result PolicyAuditResult, ver uint64, digest, target [32]byte, reason string) {
	if a == nil || a.store == nil || !repositoryScopeValid(scope) || !repositoryPrincipalValid(claims.Principal) {
		return
	}
	_, ms, err := readSafeClock(ctx, a.clock)
	if err != nil {
		return
	}
	if !validReasonCode(reason) {
		reason = "denied"
	}
	_, _ = a.store.AppendAudit(ctx, PolicyAuditRecord{
		TimestampMillis: ms,
		Kind:            kind,
		Scope:           scope,
		Principal:       claims.Principal,
		SessionID:       claims.Session,
		Action:          action,
		ResourceClass:   resource,
		Result:          result,
		PolicyVersion:   ver,
		PolicyDigest:    digest,
		TargetID:        target,
		ReasonCode:      reason,
	})
}

func identityFromSession(claims SessionClaims, audience string) Identity {
	return Identity{
		Principal: claims.Principal,
		Audience:  audience,
		ExpiresAt: time.Unix(claims.ExpiresAtUnix, 0),
	}
}

// BootstrapPolicy initializes version 0 for an uninitialized repository scope.
func (a *PolicyAuthority) BootstrapPolicy(ctx context.Context, scope RepositoryScope, actor VerifiedSession, snapshot PolicySnapshot) (PolicyVersionRecord, PolicyAuditRecord, error) {
	if err := a.checkActorSession(ctx, scope, actor); err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	_, ms, err := readSafeClock(ctx, a.clock)
	if err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	decoded, raw, digest, err := clonePolicySnapshot(snapshot)
	if err != nil || decoded.Repository.Scope != scope || decoded.Repository.Version != 0 {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, ErrPolicyInvalidArgument
	}
	repoEngine, _, err := a.compileEngines(decoded)
	if err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, ErrPolicyInvalidArgument
	}
	claims := actor.Claims()
	if _, err := repoEngine.Evaluate(ctx, identityFromSession(claims, a.verifier.audience), scope, 0, RepositoryAdmin); err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, ErrRepositoryDenied
	}
	rec := PolicyVersionRecord{
		Scope:     scope,
		Version:   0,
		Digest:    digest,
		Canonical: raw,
		Snapshot:  decoded,
	}
	audit := PolicyAuditRecord{
		TimestampMillis: ms,
		Kind:            AuditPolicyBootstrap,
		Scope:           scope,
		Principal:       claims.Principal,
		SessionID:       claims.Session,
		Action:          string(RepositoryAdmin),
		ResourceClass:   "policy",
		Result:          AuditResultAllow,
		PolicyVersion:   0,
		PolicyDigest:    digest,
		ReasonCode:      "bootstrap",
	}
	persistedAudit, err := a.store.BootstrapPolicy(ctx, rec, audit)
	if err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	return rec, persistedAudit, nil
}

// UpdatePolicy atomically advances the persisted policy head via CAS, authorizing
// under the old head and enforcing no self-escalation of admin/approve rights.
func (a *PolicyAuthority) UpdatePolicy(ctx context.Context, scope RepositoryScope, actor VerifiedSession, expectedVersion uint64, expectedDigest [32]byte, next PolicySnapshot) (PolicyVersionRecord, PolicyAuditRecord, error) {
	if err := a.checkActorSession(ctx, scope, actor); err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	_, ms, err := readSafeClock(ctx, a.clock)
	if err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	claims := actor.Claims()
	decoded, raw, digest, err := clonePolicySnapshot(next)
	if err != nil || decoded.Repository.Scope != scope || expectedVersion == ^uint64(0) || decoded.Repository.Version != expectedVersion+1 {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, ErrPolicyInvalidArgument
	}
	head, err := a.store.CurrentPolicyHead(ctx, scope)
	if err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	if head.Version != expectedVersion || head.Digest != expectedDigest {
		a.auditFail(ctx, scope, claims, AuditPolicyUpdate, string(RepositoryAdmin), "policy", AuditResultConflict, head.Version, head.Digest, [32]byte{}, "cas_mismatch")
		return PolicyVersionRecord{}, PolicyAuditRecord{}, ErrPolicyConflict
	}
	revoked, err := a.store.IsPolicyVersionRevoked(ctx, scope, head.Version)
	if err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	if revoked {
		a.auditFail(ctx, scope, claims, AuditPolicyUpdate, string(RepositoryAdmin), "policy", AuditResultRevoked, head.Version, head.Digest, [32]byte{}, "head_revoked")
		return PolicyVersionRecord{}, PolicyAuditRecord{}, ErrPolicyRestartRequired
	}
	repoEngine, _, err := a.compileEngines(head.Snapshot)
	if err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	if err := repoEngine.Update(ctx, identityFromSession(claims, a.verifier.audience), scope, expectedVersion, decoded.Repository); err != nil {
		a.auditFail(ctx, scope, claims, AuditPolicyUpdate, string(RepositoryAdmin), "policy", AuditResultDeny, head.Version, head.Digest, [32]byte{}, "update_denied")
		return PolicyVersionRecord{}, PolicyAuditRecord{}, ErrRepositoryDenied
	}
	rec := PolicyVersionRecord{
		Scope:     scope,
		Version:   decoded.Repository.Version,
		Digest:    digest,
		Canonical: raw,
		Snapshot:  decoded,
	}
	audit := PolicyAuditRecord{
		TimestampMillis: ms,
		Kind:            AuditPolicyUpdate,
		Scope:           scope,
		Principal:       claims.Principal,
		SessionID:       claims.Session,
		Action:          string(RepositoryAdmin),
		ResourceClass:   "policy",
		Result:          AuditResultAllow,
		PolicyVersion:   rec.Version,
		PolicyDigest:    rec.Digest,
		PreviousVersion: head.Version,
		PreviousDigest:  head.Digest,
		ReasonCode:      "cas_update",
	}
	persistedAudit, err := a.store.CompareAndSwapPolicy(ctx, scope, expectedVersion, expectedDigest, rec, audit)
	if err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	return rec, persistedAudit, nil
}

func (a *PolicyAuthority) authorizeAdminHead(ctx context.Context, scope RepositoryScope, actor VerifiedSession) (PolicyVersionRecord, *RepositoryPolicyEngine, *PathPolicyEngine, error) {
	if err := a.checkActorSession(ctx, scope, actor); err != nil {
		return PolicyVersionRecord{}, nil, nil, err
	}
	head, err := a.store.CurrentPolicyHead(ctx, scope)
	if err != nil {
		return PolicyVersionRecord{}, nil, nil, err
	}
	repoEngine, pathEngine, err := a.compileEngines(head.Snapshot)
	if err != nil {
		return PolicyVersionRecord{}, nil, nil, err
	}
	claims := actor.Claims()
	if _, err := repoEngine.Evaluate(ctx, identityFromSession(claims, a.verifier.audience), scope, head.Version, RepositoryAdmin); err != nil {
		a.auditFail(ctx, scope, claims, AuditAuthzDecision, string(RepositoryAdmin), "policy", AuditResultDeny, head.Version, head.Digest, [32]byte{}, "admin_required")
		return PolicyVersionRecord{}, nil, nil, ErrRepositoryDenied
	}
	return head, repoEngine, pathEngine, nil
}

func (a *PolicyAuthority) CurrentPolicy(ctx context.Context, scope RepositoryScope, actor VerifiedSession) (PolicyVersionRecord, PolicyAuditRecord, error) {
	head, _, _, err := a.authorizeAdminHead(ctx, scope, actor)
	if err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	_, ms, err := readSafeClock(ctx, a.clock)
	if err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	claims := actor.Claims()
	audit, err := a.store.AppendAudit(ctx, PolicyAuditRecord{
		TimestampMillis: ms,
		Kind:            AuditAuthzDecision,
		Scope:           scope,
		Principal:       claims.Principal,
		SessionID:       claims.Session,
		Action:          "read_policy",
		ResourceClass:   "policy",
		Result:          AuditResultAllow,
		PolicyVersion:   head.Version,
		PolicyDigest:    head.Digest,
		ReasonCode:      "admin_read_head",
	})
	if err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	return head, audit, nil
}

func (a *PolicyAuthority) GetPolicyVersion(ctx context.Context, scope RepositoryScope, actor VerifiedSession, version uint64) (PolicyVersionRecord, PolicyAuditRecord, error) {
	head, _, _, err := a.authorizeAdminHead(ctx, scope, actor)
	if err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	_, ms, err := readSafeClock(ctx, a.clock)
	if err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	rec, err := a.store.GetPolicyVersion(ctx, scope, version)
	if err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	claims := actor.Claims()
	audit, err := a.store.AppendAudit(ctx, PolicyAuditRecord{
		TimestampMillis: ms,
		Kind:            AuditAuthzDecision,
		Scope:           scope,
		Principal:       claims.Principal,
		SessionID:       claims.Session,
		Action:          "read_policy_version",
		ResourceClass:   "policy",
		Result:          AuditResultAllow,
		PolicyVersion:   rec.Version,
		PolicyDigest:    rec.Digest,
		PreviousVersion: head.Version,
		PreviousDigest:  head.Digest,
		ReasonCode:      "admin_read_version",
	})
	if err != nil {
		return PolicyVersionRecord{}, PolicyAuditRecord{}, err
	}
	return rec, audit, nil
}

func (a *PolicyAuthority) revokeTarget(ctx context.Context, scope RepositoryScope, actor VerifiedSession, kind RevocationTargetKind, version uint64, targetID [32]byte, reasonCode string) (PolicyAuditRecord, error) {
	if !validReasonCode(reasonCode) {
		return PolicyAuditRecord{}, ErrPolicyInvalidArgument
	}
	head, _, _, err := a.authorizeAdminHead(ctx, scope, actor)
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	_, ms, err := readSafeClock(ctx, a.clock)
	if err != nil {
		return PolicyAuditRecord{}, err
	}
	var auditKind PolicyAuditKind
	var resource, action string
	switch kind {
	case RevocationTargetPolicyVersion:
		if _, err := a.store.GetPolicyVersion(ctx, scope, version); err != nil {
			return PolicyAuditRecord{}, err
		}
		auditKind, resource, action = AuditPolicyRevocation, "policy", "revoke_policy_version"
	case RevocationTargetCredential:
		auditKind, resource, action = AuditCredentialRevocation, "credential", "revoke_credential"
	case RevocationTargetSession:
		auditKind, resource, action = AuditSessionRevocation, "session", "revoke_session"
	case RevocationTargetGrant:
		auditKind, resource, action = AuditGrantRevocation, "grant", "revoke_grant"
	default:
		return PolicyAuditRecord{}, ErrPolicyInvalidArgument
	}
	claims := actor.Claims()
	rev := RevocationRecord{
		Scope:           scope,
		Kind:            kind,
		PolicyVersion:   version,
		TargetID:        targetID,
		RevokedAtMillis: ms,
		Actor:           claims.Principal,
		ActorSession:    claims.Session,
		ReasonCode:      reasonCode,
	}
	audit := PolicyAuditRecord{
		TimestampMillis: ms,
		Kind:            auditKind,
		Scope:           scope,
		Principal:       claims.Principal,
		SessionID:       claims.Session,
		Action:          action,
		ResourceClass:   resource,
		Result:          AuditResultRevoked,
		PolicyVersion:   head.Version,
		PolicyDigest:    head.Digest,
		TargetID:        revocationTargetKey(rev),
		ReasonCode:      reasonCode,
	}
	return a.store.RecordRevocation(ctx, rev, audit)
}

func (a *PolicyAuthority) RevokePolicyVersion(ctx context.Context, scope RepositoryScope, actor VerifiedSession, version uint64, reasonCode string) (PolicyAuditRecord, error) {
	return a.revokeTarget(ctx, scope, actor, RevocationTargetPolicyVersion, version, [32]byte{}, reasonCode)
}

func (a *PolicyAuthority) RevokeCredential(ctx context.Context, scope RepositoryScope, actor VerifiedSession, credentialHash [32]byte, reasonCode string) (PolicyAuditRecord, error) {
	if credentialHash == ([32]byte{}) {
		return PolicyAuditRecord{}, ErrPolicyInvalidArgument
	}
	return a.revokeTarget(ctx, scope, actor, RevocationTargetCredential, 0, credentialHash, reasonCode)
}

func (a *PolicyAuthority) RevokeSession(ctx context.Context, scope RepositoryScope, actor VerifiedSession, sessionID [32]byte, reasonCode string) (PolicyAuditRecord, error) {
	if sessionID == ([32]byte{}) {
		return PolicyAuditRecord{}, ErrPolicyInvalidArgument
	}
	return a.revokeTarget(ctx, scope, actor, RevocationTargetSession, 0, sessionID, reasonCode)
}

func (a *PolicyAuthority) RevokeGrant(ctx context.Context, scope RepositoryScope, actor VerifiedSession, grantID [32]byte, reasonCode string) (PolicyAuditRecord, error) {
	if grantID == ([32]byte{}) {
		return PolicyAuditRecord{}, ErrPolicyInvalidArgument
	}
	return a.revokeTarget(ctx, scope, actor, RevocationTargetGrant, 0, grantID, reasonCode)
}

func (a *PolicyAuthority) EvaluateRepository(ctx context.Context, scope RepositoryScope, actor VerifiedSession, expectedVersion uint64, cap RepositoryCapability) (RepositoryDecision, PolicyAuditRecord, error) {
	if err := a.checkActorSession(ctx, scope, actor); err != nil {
		return RepositoryDecision{}, PolicyAuditRecord{}, err
	}
	_, ms, err := readSafeClock(ctx, a.clock)
	if err != nil {
		return RepositoryDecision{}, PolicyAuditRecord{}, err
	}
	head, err := a.store.CurrentPolicyHead(ctx, scope)
	if err != nil {
		return RepositoryDecision{}, PolicyAuditRecord{}, err
	}
	claims := actor.Claims()
	if head.Version != expectedVersion {
		a.auditFail(ctx, scope, claims, AuditAuthzDecision, string(cap), "repository", AuditResultStale, head.Version, head.Digest, [32]byte{}, "version_mismatch")
		return RepositoryDecision{}, PolicyAuditRecord{}, ErrRepositoryDenied
	}
	if rev, err := a.store.IsPolicyVersionRevoked(ctx, scope, head.Version); err != nil || rev {
		a.auditFail(ctx, scope, claims, AuditAuthzDecision, string(cap), "repository", AuditResultRevoked, head.Version, head.Digest, [32]byte{}, "policy_revoked")
		return RepositoryDecision{}, PolicyAuditRecord{}, ErrRepositoryDenied
	}
	repoEngine, _, err := a.compileEngines(head.Snapshot)
	if err != nil {
		return RepositoryDecision{}, PolicyAuditRecord{}, ErrRepositoryDenied
	}
	dec, err := repoEngine.Evaluate(ctx, identityFromSession(claims, a.verifier.audience), scope, expectedVersion, cap)
	if err != nil {
		a.auditFail(ctx, scope, claims, AuditAuthzDecision, string(cap), "repository", AuditResultDeny, head.Version, head.Digest, [32]byte{}, "cap_denied")
		return RepositoryDecision{}, PolicyAuditRecord{}, ErrRepositoryDenied
	}
	audit, err := a.store.AppendAudit(ctx, PolicyAuditRecord{
		TimestampMillis: ms,
		Kind:            AuditAuthzDecision,
		Scope:           scope,
		Principal:       claims.Principal,
		SessionID:       claims.Session,
		Action:          string(cap),
		ResourceClass:   "repository",
		Result:          AuditResultAllow,
		PolicyVersion:   head.Version,
		PolicyDigest:    head.Digest,
		EffectiveViewID: computeEffectiveViewID(scope, claims.Principal, claims.Session, head.Version, head.Digest),
		ReasonCode:      "allow",
	})
	if err != nil {
		return RepositoryDecision{}, PolicyAuditRecord{}, err
	}
	return dec, audit, nil
}

func (a *PolicyAuthority) EvaluatePath(ctx context.Context, scope RepositoryScope, actor VerifiedSession, expectedVersion uint64, sel PathSelector, action PathAction) (PathDecision, PolicyAuditRecord, error) {
	if err := a.checkActorSession(ctx, scope, actor); err != nil {
		return PathDecision{}, PolicyAuditRecord{}, err
	}
	_, ms, err := readSafeClock(ctx, a.clock)
	if err != nil {
		return PathDecision{}, PolicyAuditRecord{}, err
	}
	head, err := a.store.CurrentPolicyHead(ctx, scope)
	if err != nil {
		return PathDecision{}, PolicyAuditRecord{}, err
	}
	claims := actor.Claims()
	if head.Version != expectedVersion {
		a.auditFail(ctx, scope, claims, AuditAuthzDecision, string(action), "path", AuditResultStale, head.Version, head.Digest, [32]byte{}, "version_mismatch")
		return PathDecision{}, PolicyAuditRecord{}, ErrPathDenied
	}
	if rev, err := a.store.IsPolicyVersionRevoked(ctx, scope, head.Version); err != nil || rev {
		a.auditFail(ctx, scope, claims, AuditAuthzDecision, string(action), "path", AuditResultRevoked, head.Version, head.Digest, [32]byte{}, "policy_revoked")
		return PathDecision{}, PolicyAuditRecord{}, ErrPathDenied
	}
	_, pathEngine, err := a.compileEngines(head.Snapshot)
	if err != nil {
		return PathDecision{}, PolicyAuditRecord{}, ErrPathDenied
	}
	dec, err := pathEngine.Evaluate(ctx, identityFromSession(claims, a.verifier.audience), scope, expectedVersion, sel, action)
	if err != nil {
		// Audit omits path bytes so hidden paths cannot leak.
		a.auditFail(ctx, scope, claims, AuditAuthzDecision, string(action), "path", AuditResultDeny, head.Version, head.Digest, [32]byte{}, "path_denied")
		return PathDecision{}, PolicyAuditRecord{}, ErrPathDenied
	}
	audit, err := a.store.AppendAudit(ctx, PolicyAuditRecord{
		TimestampMillis: ms,
		Kind:            AuditAuthzDecision,
		Scope:           scope,
		Principal:       claims.Principal,
		SessionID:       claims.Session,
		Action:          string(action),
		ResourceClass:   "path",
		Result:          AuditResultAllow,
		PolicyVersion:   head.Version,
		PolicyDigest:    head.Digest,
		EffectiveViewID: computeEffectiveViewID(scope, claims.Principal, claims.Session, head.Version, head.Digest),
		ReasonCode:      "allow",
	})
	if err != nil {
		return PathDecision{}, PolicyAuditRecord{}, err
	}
	return dec, audit, nil
}

func grantResourceClass(kind GrantTargetKind) string {
	switch kind {
	case GrantTargetBlob:
		return "blob"
	case GrantTargetChangeset:
		return "changeset"
	case GrantTargetProjection:
		return "projection"
	default:
		return "unknown"
	}
}

func (a *PolicyAuthority) authorizeGrantRequest(ctx context.Context, scope RepositoryScope, claims SessionClaims, head PolicyVersionRecord, req GrantRequest) error {
	repoEngine, pathEngine, err := a.compileEngines(head.Snapshot)
	if err != nil {
		return ErrPolicyPersistence
	}
	id := identityFromSession(claims, a.verifier.audience)
	switch req.Purpose {
	case GrantPurposeRead:
		switch req.TargetKind {
		case GrantTargetBlob:
			if req.Selection.Root {
				return ErrPolicyInvalidArgument
			}
			if _, err := pathEngine.Evaluate(ctx, id, scope, head.Version, req.Selection, PathRead); err != nil {
				return ErrGrantDenied
			}
			return nil
		case GrantTargetChangeset:
			if !req.Selection.Root {
				return ErrPolicyInvalidArgument
			}
			for _, cap := range []RepositoryCapability{RepositoryRead, RepositoryMetadataRead, RepositoryHistoryRead} {
				if _, err := repoEngine.Evaluate(ctx, id, scope, head.Version, cap); err != nil {
					return ErrGrantDenied
				}
			}
			if _, err := pathEngine.Evaluate(ctx, id, scope, head.Version, PathSelector{Root: true}, PathList); err != nil {
				return ErrGrantDenied
			}
			// Full-object-read for raw changesets requires ROOT read+list+traverse AND
			// zero applicable descendant denies on traverse, list, or read.
			pRules := pathEngine.rules[claims.Principal]
			readBits := pathBit(PathTraverse) | pathBit(PathList) | pathBit(PathRead)
			if !pRules[""].permits(readBits) {
				return ErrGrantDenied
			}
			for _, rights := range pRules {
				if rights.deny&readBits != 0 {
					return ErrGrantDenied
				}
			}
			return nil
		case GrantTargetProjection:
			if !pathSelectorValid(req.Selection) {
				return ErrPolicyInvalidArgument
			}
			action := PathRead
			if req.Selection.Root {
				action = PathList
			}
			if _, err := pathEngine.Evaluate(ctx, id, scope, head.Version, req.Selection, action); err != nil {
				return ErrGrantDenied
			}
			return nil
		}
	case GrantPurposeUpload:
		if req.TargetKind == GrantTargetProjection || !pathSelectorValid(req.Selection) {
			return ErrPolicyInvalidArgument
		}
		if _, err := repoEngine.Evaluate(ctx, id, scope, head.Version, RepositoryWrite); err != nil {
			return ErrGrantDenied
		}
		if req.Selection.Root {
			if _, err := pathEngine.Evaluate(ctx, id, scope, head.Version, PathSelector{Root: true}, PathTraverse); err != nil {
				return ErrGrantDenied
			}
			return nil
		}
		if _, err := pathEngine.Evaluate(ctx, id, scope, head.Version, req.Selection, PathWrite); err != nil {
			return ErrGrantDenied
		}
		return nil
	}
	return ErrPolicyInvalidArgument
}

// IssueGrant authorizes and persists a short-lived grant bounded by the
// authority's freshness window (<= 30s minus authority clock error) and session expiry.
func (a *PolicyAuthority) IssueGrant(ctx context.Context, scope RepositoryScope, actor VerifiedSession, req GrantRequest) (IssuedGrant, PolicyAuditRecord, error) {
	if err := a.checkActorSession(ctx, scope, actor); err != nil {
		return IssuedGrant{}, PolicyAuditRecord{}, err
	}
	if !validAudience(req.Audience) || validateGrantTarget(req.TargetKind, req.TargetID) != nil ||
		(req.Purpose != GrantPurposeRead && req.Purpose != GrantPurposeUpload) ||
		req.RequestedLifetime < 0 {
		return IssuedGrant{}, PolicyAuditRecord{}, ErrPolicyInvalidArgument
	}
	_, ms, err := readSafeClock(ctx, a.clock)
	if err != nil {
		return IssuedGrant{}, PolicyAuditRecord{}, err
	}
	head, err := a.store.CurrentPolicyHead(ctx, scope)
	if err != nil {
		return IssuedGrant{}, PolicyAuditRecord{}, err
	}
	claims := actor.Claims()
	action := "issue_read_grant"
	if req.Purpose == GrantPurposeUpload {
		action = "issue_upload_grant"
	}
	resource := grantResourceClass(req.TargetKind)
	if req.ExpectedPolicyVersion != nil && *req.ExpectedPolicyVersion != head.Version {
		a.auditFail(ctx, scope, claims, AuditGrantIssue, action, resource, AuditResultConflict, head.Version, head.Digest, [32]byte{}, "policy_version_mismatch")
		return IssuedGrant{}, PolicyAuditRecord{}, ErrPolicyConflict
	}
	if rev, err := a.store.IsPolicyVersionRevoked(ctx, scope, head.Version); err != nil {
		return IssuedGrant{}, PolicyAuditRecord{}, err
	} else if rev {
		a.auditFail(ctx, scope, claims, AuditGrantIssue, action, resource, AuditResultRevoked, head.Version, head.Digest, [32]byte{}, "policy_revoked")
		return IssuedGrant{}, PolicyAuditRecord{}, ErrPolicyRestartRequired
	}
	if err := a.authorizeGrantRequest(ctx, scope, claims, head, req); err != nil {
		if errors.Is(err, ErrGrantDenied) {
			a.auditFail(ctx, scope, claims, AuditGrantIssue, action, resource, AuditResultDeny, head.Version, head.Digest, [32]byte{}, "grant_authz_denied")
		}
		return IssuedGrant{}, PolicyAuditRecord{}, err
	}
	authErrCeilMs := ceilDurationMillis(a.clock.ClockError)
	windowMs := a.freshnessBound.Milliseconds()
	if req.RequestedLifetime > 0 && req.RequestedLifetime.Milliseconds() < windowMs {
		windowMs = req.RequestedLifetime.Milliseconds()
	}
	if windowMs <= authErrCeilMs {
		a.auditFail(ctx, scope, claims, AuditGrantIssue, action, resource, AuditResultUnavailable, head.Version, head.Digest, [32]byte{}, "clock_error_exhausts_window")
		return IssuedGrant{}, PolicyAuditRecord{}, ErrPolicyFreshnessUnavailable
	}
	// Charge authority clock uncertainty against maximum grant lifetime so
	// commit/issue-to-last-byte remains within the declared freshness bound.
	effectiveLifetimeMs := windowMs - authErrCeilMs
	if ms > MaxGrantUnixMillis-effectiveLifetimeMs {
		return IssuedGrant{}, PolicyAuditRecord{}, ErrPolicyFreshnessUnavailable
	}
	expiresMs := ms + effectiveLifetimeMs
	sessionExpiresMs := claims.ExpiresAtUnix * 1000
	if sessionExpiresMs < expiresMs {
		expiresMs = sessionExpiresMs
	}
	if expiresMs <= ms+authErrCeilMs {
		a.auditFail(ctx, scope, claims, AuditGrantIssue, action, resource, AuditResultExpired, head.Version, head.Digest, [32]byte{}, "session_window_exhausted")
		return IssuedGrant{}, PolicyAuditRecord{}, ErrPolicyFreshnessUnavailable
	}
	var grantID [32]byte
	if _, err := rand.Read(grantID[:]); err != nil {
		return IssuedGrant{}, PolicyAuditRecord{}, ErrPolicyPersistence
	}
	viewID := computeEffectiveViewID(scope, claims.Principal, claims.Session, head.Version, head.Digest)
	grant := IssuedGrant{
		Issuer:                 a.signerIssuer,
		KeyID:                  a.signerKeyID,
		GrantID:                grantID,
		ExactScopeBinding:      computeGrantScopeBinding(scope, req.Purpose, req.TargetKind, req.TargetID, viewID, head.Version, head.Digest),
		Scope:                  scope,
		Purpose:                req.Purpose,
		TargetKind:             req.TargetKind,
		TargetID:               req.TargetID,
		Principal:              claims.Principal,
		CredentialHash:         claims.CredentialHash,
		SessionID:              claims.Session,
		Audience:               req.Audience,
		PolicyVersion:          head.Version,
		PolicyDigest:           head.Digest,
		EffectiveViewID:        viewID,
		IssuedAtMillis:         ms,
		ExpiresAtMillis:        expiresMs,
		SessionExpiresAtMillis: sessionExpiresMs,
		AuthorityClockErrorMs:  authErrCeilMs,
	}
	transcript, err := grantTranscript(grant)
	if err != nil {
		return IssuedGrant{}, PolicyAuditRecord{}, err
	}
	grant.Signature = ed25519.Sign(a.signerKey, transcript)
	audit := PolicyAuditRecord{
		TimestampMillis: ms,
		Kind:            AuditGrantIssue,
		Scope:           scope,
		Principal:       claims.Principal,
		SessionID:       claims.Session,
		Action:          action,
		ResourceClass:   resource,
		Result:          AuditResultAllow,
		PolicyVersion:   head.Version,
		PolicyDigest:    head.Digest,
		EffectiveViewID: viewID,
		TargetID:        grantID,
		ReasonCode:      "issued",
	}
	persistedAudit, err := a.store.SaveGrant(ctx, grant, audit)
	if err != nil {
		return IssuedGrant{}, PolicyAuditRecord{}, err
	}
	grant.Signature = append([]byte(nil), grant.Signature...)
	return grant, persistedAudit, nil
}

func (a *PolicyAuthority) ListAuditRecords(ctx context.Context, scope RepositoryScope, actor VerifiedSession, afterSeq uint64, limit int) ([]PolicyAuditRecord, error) {
	if _, _, _, err := a.authorizeAdminHead(ctx, scope, actor); err != nil {
		return nil, err
	}
	return a.store.ListAuditRecords(ctx, scope, afterSeq, limit)
}

// PullPolicyFeed signs and returns a current freshness lease and any revocations
// recorded after sinceSequence for the named scope and serving audience.
func (a *PolicyAuthority) PullPolicyFeed(ctx context.Context, scope RepositoryScope, audience string, sinceSequence uint64) (PolicyFeedUpdate, error) {
	if a == nil || a.store == nil || ctx == nil || ctx.Err() != nil || !repositoryScopeValid(scope) || !validAudience(audience) {
		return PolicyFeedUpdate{}, ErrPolicyFreshnessUnavailable
	}
	_, ms, err := readSafeClock(ctx, a.clock)
	if err != nil {
		return PolicyFeedUpdate{}, err
	}
	head, err := a.store.CurrentPolicyHead(ctx, scope)
	if err != nil {
		return PolicyFeedUpdate{}, ErrPolicyFreshnessUnavailable
	}
	allRevs, feedSeq, err := a.store.ListRevocationsSince(ctx, scope, 0)
	if err != nil {
		return PolicyFeedUpdate{}, ErrPolicyFreshnessUnavailable
	}
	var allVers, deltaVers []uint64
	var allCreds, allSess, allGrants [][32]byte
	var deltaCreds, deltaSess, deltaGrants [][32]byte
	for _, r := range allRevs {
		switch r.Kind {
		case RevocationTargetPolicyVersion:
			allVers = append(allVers, r.PolicyVersion)
			if r.Sequence > sinceSequence {
				deltaVers = append(deltaVers, r.PolicyVersion)
			}
		case RevocationTargetCredential:
			allCreds = append(allCreds, r.TargetID)
			if r.Sequence > sinceSequence {
				deltaCreds = append(deltaCreds, r.TargetID)
			}
		case RevocationTargetSession:
			allSess = append(allSess, r.TargetID)
			if r.Sequence > sinceSequence {
				deltaSess = append(deltaSess, r.TargetID)
			}
		case RevocationTargetGrant:
			allGrants = append(allGrants, r.TargetID)
			if r.Sequence > sinceSequence {
				deltaGrants = append(deltaGrants, r.TargetID)
			}
		}
	}
	if feedSeq == 0 {
		feedSeq = 1
	}
	authErrCeilMs := ceilDurationMillis(a.clock.ClockError)
	windowMs := a.freshnessBound.Milliseconds() - authErrCeilMs
	if windowMs <= 0 || ms > MaxGrantUnixMillis-windowMs {
		return PolicyFeedUpdate{}, ErrPolicyFreshnessUnavailable
	}
	lease := PolicyFreshnessLease{
		Issuer:                    a.signerIssuer,
		KeyID:                     a.signerKeyID,
		Scope:                     scope,
		Audience:                  audience,
		PolicyVersion:             head.Version,
		PolicyDigest:              head.Digest,
		FeedSequence:              feedSeq,
		IssuedAtMillis:            ms,
		ExpiresAtMillis:           ms + windowMs,
		AuthorityClockErrorMillis: authErrCeilMs,
		RevocationWatermark:       computeRevocationWatermark(allVers, allCreds, allSess, allGrants),
	}
	leaseBytes, err := leaseTranscript(lease)
	if err != nil {
		return PolicyFeedUpdate{}, ErrPolicyFreshnessUnavailable
	}
	lease.Signature = ed25519.Sign(a.signerKey, leaseBytes)

	update := PolicyFeedUpdate{
		Issuer:                a.signerIssuer,
		KeyID:                 a.signerKeyID,
		Sequence:              feedSeq,
		Lease:                 lease,
		RevokedPolicyVersions: sortAndDedupU64(deltaVers),
		RevokedCredentials:    sortAndDedup32(deltaCreds),
		RevokedSessions:       sortAndDedup32(deltaSess),
		RevokedGrants:         sortAndDedup32(deltaGrants),
	}
	updateBytes, err := feedUpdateTranscript(update)
	if err != nil {
		return PolicyFeedUpdate{}, ErrPolicyFreshnessUnavailable
	}
	update.Signature = ed25519.Sign(a.signerKey, updateBytes)
	if ctx.Err() != nil {
		return PolicyFeedUpdate{}, ErrPolicyFreshnessUnavailable
	}
	return update, nil
}

// --- PolicyFreshnessGuard (serving-tier freshness & revocation enforcer) ---

type PolicyFreshnessGuardConfig struct {
	Scope          RepositoryScope
	Audience       string
	Clock          PolicyClockConfig
	FreshnessBound time.Duration
	AuthorityKeys  map[string]map[string]ed25519.PublicKey
	Feed           PolicyFeed
	AutoSync       bool
	AuditSink      PolicyVersionStore
}

// PolicyFreshnessGuard enforces grant expiry, policy freshness leases,
// immediate revocation updates, and fail-closed behavior on delayed policy feeds.
type PolicyFreshnessGuard struct {
	scope          RepositoryScope
	audience       string
	clock          PolicyClockConfig
	freshnessBound time.Duration
	keys           map[string]map[string]ed25519.PublicKey
	feed           PolicyFeed
	autoSync       bool
	auditSink      PolicyVersionStore

	mu                sync.Mutex
	hasLease          bool
	lease             PolicyFreshnessLease
	lastSeq           uint64
	highestVersion    uint64
	highestDigest     [32]byte
	hasPolicy         bool
	lastSyncLocalTime time.Time
	revokedVersions   map[uint64]struct{}
	revokedCreds      map[[32]byte]struct{}
	revokedSessions   map[[32]byte]struct{}
	revokedGrants     map[[32]byte]struct{}
}

func NewPolicyFreshnessGuard(cfg PolicyFreshnessGuardConfig) (*PolicyFreshnessGuard, error) {
	if !repositoryScopeValid(cfg.Scope) || !validAudience(cfg.Audience) ||
		cfg.Clock.Now == nil || !cfg.Clock.ClockErrorKnown ||
		cfg.Clock.ClockError < 0 || cfg.Clock.ClockError > MaxFreshnessBound ||
		cfg.FreshnessBound <= 0 || cfg.FreshnessBound > MaxFreshnessBound ||
		ceilDurationMillis(cfg.Clock.ClockError) >= cfg.FreshnessBound.Milliseconds() {
		return nil, ErrPolicyInvalidArgument
	}
	keys, err := cloneAuthorityKeyMap(cfg.AuthorityKeys)
	if err != nil {
		return nil, err
	}
	return &PolicyFreshnessGuard{
		scope:           cfg.Scope,
		audience:        cfg.Audience,
		clock:           cfg.Clock,
		freshnessBound:  cfg.FreshnessBound,
		keys:            keys,
		feed:            cfg.Feed,
		autoSync:        cfg.AutoSync,
		auditSink:       cfg.AuditSink,
		revokedVersions: make(map[uint64]struct{}),
		revokedCreds:    make(map[[32]byte]struct{}),
		revokedSessions: make(map[[32]byte]struct{}),
		revokedGrants:   make(map[[32]byte]struct{}),
	}, nil
}

func (g *PolicyFreshnessGuard) verifySignedUpdate(u PolicyFeedUpdate) error {
	if u.Lease.Scope != g.scope || u.Lease.Audience != g.audience || u.Issuer != u.Lease.Issuer || u.KeyID != u.Lease.KeyID {
		return ErrPolicyFreshnessUnavailable
	}
	leaseBytes, err := leaseTranscript(u.Lease)
	if err != nil {
		return ErrPolicyFreshnessUnavailable
	}
	key := g.keys[u.Lease.Issuer][u.Lease.KeyID]
	if len(key) != ed25519.PublicKeySize || len(u.Lease.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(key, leaseBytes, u.Lease.Signature) {
		return ErrPolicyFreshnessUnavailable
	}
	updateBytes, err := feedUpdateTranscript(u)
	if err != nil {
		return ErrPolicyFreshnessUnavailable
	}
	if len(u.Signature) != ed25519.SignatureSize || !ed25519.Verify(key, updateBytes, u.Signature) {
		return ErrPolicyFreshnessUnavailable
	}
	return nil
}

func (g *PolicyFreshnessGuard) leaseFreshLocked(now time.Time, nowMs int64) bool {
	if !g.hasLease || !g.hasPolicy || g.lease.Scope != g.scope || g.lease.Audience != g.audience {
		return false
	}
	if now.Before(g.lastSyncLocalTime) {
		return false
	}
	if g.lease.PolicyVersion != g.highestVersion || g.lease.PolicyDigest != g.highestDigest {
		return false
	}
	if _, revoked := g.revokedVersions[g.lease.PolicyVersion]; revoked {
		return false
	}
	// Check local clock + local error strictly < lease expiry AND strictly < issued - authErr + declared freshnessBound.
	localErr := g.clock.ClockError
	if nowMs > MaxGrantUnixMillis-ceilDurationMillis(localErr) {
		return false
	}
	if !now.Add(localErr).Before(time.UnixMilli(g.lease.ExpiresAtMillis)) {
		return false
	}
	boundDeadline := time.UnixMilli(g.lease.IssuedAtMillis).
		Add(-time.Duration(g.lease.AuthorityClockErrorMillis) * time.Millisecond).
		Add(g.freshnessBound)
	if !now.Add(localErr).Before(boundDeadline) {
		return false
	}
	if !now.Add(localErr).Before(g.lastSyncLocalTime.Add(g.freshnessBound)) {
		return false
	}
	return true
}

// ApplyFeedUpdate verifies and applies an authority-signed policy/revocation update.
// Verified revocations and higher policy versions always ratchet forward immediately;
// delayed updates whose freshness window has already elapsed fail closed without
// installing a fresh lease.
func (g *PolicyFreshnessGuard) ApplyFeedUpdate(ctx context.Context, update PolicyFeedUpdate) error {
	if g == nil || ctx == nil || ctx.Err() != nil {
		return ErrPolicyFreshnessUnavailable
	}
	if err := g.verifySignedUpdate(update); err != nil {
		return err
	}
	now, nowMs, err := readSafeClock(ctx, g.clock)
	if err != nil {
		return err
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if update.Sequence < g.lastSeq {
		return ErrPolicyStale
	}
	if g.hasPolicy {
		if update.Lease.PolicyVersion < g.highestVersion {
			return ErrPolicyStale
		}
		if update.Lease.PolicyVersion == g.highestVersion && update.Lease.PolicyDigest != g.highestDigest {
			return ErrPolicyFreshnessUnavailable
		}
	}
	// Ratchet revocations and policy head forward immediately once signature is authentic.
	for _, v := range update.RevokedPolicyVersions {
		if len(g.revokedVersions) >= MaxPersistedRevocations {
			return ErrPolicyCapacity
		}
		g.revokedVersions[v] = struct{}{}
	}
	for _, c := range update.RevokedCredentials {
		if len(g.revokedCreds) >= MaxPersistedRevocations {
			return ErrPolicyCapacity
		}
		g.revokedCreds[c] = struct{}{}
	}
	for _, s := range update.RevokedSessions {
		if len(g.revokedSessions) >= MaxPersistedRevocations {
			return ErrPolicyCapacity
		}
		g.revokedSessions[s] = struct{}{}
	}
	for _, id := range update.RevokedGrants {
		if len(g.revokedGrants) >= MaxPersistedRevocations {
			return ErrPolicyCapacity
		}
		g.revokedGrants[id] = struct{}{}
	}
	if !g.hasPolicy || update.Lease.PolicyVersion > g.highestVersion {
		g.hasPolicy = true
		g.highestVersion = update.Lease.PolicyVersion
		g.highestDigest = update.Lease.PolicyDigest
	}

	watermark := computeRevocationWatermark(
		mapKeysU64(g.revokedVersions),
		mapKeys32(g.revokedCreds),
		mapKeys32(g.revokedSessions),
		mapKeys32(g.revokedGrants),
	)
	if watermark != update.Lease.RevocationWatermark {
		g.hasLease = false
		return ErrPolicyFreshnessUnavailable
	}

	// Reject delayed/stale leases or future timestamps beyond combined clock bounds.
	localErrCeilMs := ceilDurationMillis(g.clock.ClockError)
	if update.Lease.IssuedAtMillis-update.Lease.AuthorityClockErrorMillis > nowMs+localErrCeilMs {
		g.hasLease = false
		return ErrPolicyFreshnessUnavailable
	}
	leaseDeadline := time.UnixMilli(update.Lease.ExpiresAtMillis)
	boundDeadline := time.UnixMilli(update.Lease.IssuedAtMillis).
		Add(-time.Duration(update.Lease.AuthorityClockErrorMillis) * time.Millisecond).
		Add(g.freshnessBound)
	if !now.Add(g.clock.ClockError).Before(leaseDeadline) || !now.Add(g.clock.ClockError).Before(boundDeadline) {
		g.hasLease = false
		return ErrPolicyFreshnessUnavailable
	}

	leaseCopy := update.Lease
	leaseCopy.Signature = append([]byte(nil), update.Lease.Signature...)
	g.lease = leaseCopy
	g.hasLease = true
	g.lastSeq = update.Sequence
	g.lastSyncLocalTime = now
	if ctx.Err() != nil {
		g.hasLease = false
		return ErrPolicyFreshnessUnavailable
	}
	return nil
}

// SyncFeed pulls the latest update from the configured PolicyFeed and applies it.
func (g *PolicyFreshnessGuard) SyncFeed(ctx context.Context) error {
	if g == nil || g.feed == nil || ctx == nil || ctx.Err() != nil {
		return ErrPolicyFreshnessUnavailable
	}
	g.mu.Lock()
	sinceSeq := g.lastSeq
	g.mu.Unlock()

	update, err := g.feed.PullPolicyFeed(ctx, g.scope, g.audience, sinceSeq)
	if err != nil || ctx.Err() != nil {
		return ErrPolicyFreshnessUnavailable
	}
	err = g.ApplyFeedUpdate(ctx, update)
	if err == nil {
		return nil
	}
	// If the guard missed intermediate deltas and hit a watermark mismatch,
	// retry once from sequence 0 to recover full revocation state.
	if sinceSeq > 0 && errors.Is(err, ErrPolicyFreshnessUnavailable) {
		fullUpdate, ferr := g.feed.PullPolicyFeed(ctx, g.scope, g.audience, 0)
		if ferr != nil || ctx.Err() != nil {
			return ErrPolicyFreshnessUnavailable
		}
		return g.ApplyFeedUpdate(ctx, fullUpdate)
	}
	return err
}

// CurrentLease returns a copy of the guard's last accepted lease, if any.
func (g *PolicyFreshnessGuard) CurrentLease() (PolicyFreshnessLease, bool) {
	if g == nil {
		return PolicyFreshnessLease{}, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.hasLease {
		return PolicyFreshnessLease{}, false
	}
	cp := g.lease
	cp.Signature = append([]byte(nil), g.lease.Signature...)
	return cp, true
}

func (g *PolicyFreshnessGuard) auditVerify(ctx context.Context, nowMs int64, grant IssuedGrant, result PolicyAuditResult, reason string) {
	if g.auditSink == nil || !repositoryScopeValid(g.scope) || !repositoryPrincipalValid(grant.Principal) || nowMs <= 0 || nowMs > MaxGrantUnixMillis {
		return
	}
	action := "verify_read_grant"
	if grant.Purpose == GrantPurposeUpload {
		action = "verify_upload_grant"
	}
	_, _ = g.auditSink.AppendAudit(ctx, PolicyAuditRecord{
		TimestampMillis: nowMs,
		Kind:            AuditGrantVerify,
		Scope:           g.scope,
		Principal:       grant.Principal,
		SessionID:       grant.SessionID,
		Action:          action,
		ResourceClass:   grantResourceClass(grant.TargetKind),
		Result:          result,
		PolicyVersion:   grant.PolicyVersion,
		PolicyDigest:    grant.PolicyDigest,
		EffectiveViewID: grant.EffectiveViewID,
		TargetID:        grant.GrantID,
		ReasonCode:      reason,
	})
}

func (g *PolicyFreshnessGuard) verifyGrantSignature(grant IssuedGrant) error {
	transcript, err := grantTranscript(grant)
	if err != nil || len(grant.Signature) != ed25519.SignatureSize {
		return ErrGrantDenied
	}
	key := g.keys[grant.Issuer][grant.KeyID]
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, transcript, grant.Signature) {
		return ErrGrantDenied
	}
	return nil
}

// VerifyGrant enforces exact scope, authority signature, audience, purpose,
// principal/session binding, immediate revocations, grant expiry, and policy
// freshness with clock uncertainty.
func (g *PolicyFreshnessGuard) VerifyGrant(ctx context.Context, grant IssuedGrant, expectedPurpose GrantPurpose, expectedPrincipal PrincipalID, expectedSession [32]byte) (GrantDecision, error) {
	if g == nil {
		return GrantDecision{}, ErrPolicyFreshnessUnavailable
	}
	now, nowMs, err := readSafeClock(ctx, g.clock)
	if err != nil {
		return GrantDecision{}, ErrPolicyFreshnessUnavailable
	}
	if validateIssuedGrant(grant) != nil || g.verifyGrantSignature(grant) != nil ||
		grant.Scope != g.scope || grant.Audience != g.audience ||
		grant.Purpose != expectedPurpose || grant.Principal != expectedPrincipal ||
		expectedSession == ([32]byte{}) || grant.SessionID != expectedSession {
		auditGrant := grant
		if !repositoryPrincipalValid(auditGrant.Principal) && repositoryPrincipalValid(expectedPrincipal) {
			auditGrant.Principal = expectedPrincipal
		}
		g.auditVerify(ctx, nowMs, auditGrant, AuditResultDeny, "grant_mismatch")
		return GrantDecision{}, ErrGrantDenied
	}

	if g.autoSync && g.feed != nil {
		g.mu.Lock()
		fresh := g.leaseFreshLocked(now, nowMs)
		g.mu.Unlock()
		if !fresh {
			if err := g.SyncFeed(ctx); err != nil {
				g.auditVerify(ctx, nowMs, grant, AuditResultUnavailable, "feed_sync_failed")
				return GrantDecision{}, ErrPolicyFreshnessUnavailable
			}
			now, nowMs, err = readSafeClock(ctx, g.clock)
			if err != nil {
				return GrantDecision{}, ErrPolicyFreshnessUnavailable
			}
		}
	}

	g.mu.Lock()
	dec, auditRes, reason, verifyErr := g.verifyGrantLocked(ctx, now, nowMs, grant)
	g.mu.Unlock()
	g.auditVerify(ctx, nowMs, grant, auditRes, reason)
	return dec, verifyErr
}

func (g *PolicyFreshnessGuard) verifyGrantLocked(ctx context.Context, now time.Time, nowMs int64, grant IssuedGrant) (GrantDecision, PolicyAuditResult, string, error) {
	if _, revoked := g.revokedGrants[grant.GrantID]; revoked {
		return GrantDecision{}, AuditResultRevoked, "grant_revoked", ErrGrantDenied
	}
	if _, revoked := g.revokedSessions[grant.SessionID]; revoked {
		return GrantDecision{}, AuditResultRevoked, "session_revoked", ErrGrantDenied
	}
	if _, revoked := g.revokedCreds[grant.CredentialHash]; revoked {
		return GrantDecision{}, AuditResultRevoked, "credential_revoked", ErrGrantDenied
	}
	if _, revoked := g.revokedVersions[grant.PolicyVersion]; revoked {
		return GrantDecision{}, AuditResultRevoked, "policy_version_revoked", ErrPolicyRestartRequired
	}
	if !g.leaseFreshLocked(now, nowMs) {
		return GrantDecision{}, AuditResultStale, "freshness_lease_unavailable", ErrPolicyFreshnessUnavailable
	}
	if grant.PolicyVersion != g.lease.PolicyVersion || grant.PolicyDigest != g.lease.PolicyDigest {
		return GrantDecision{}, AuditResultStale, "policy_version_superseded", ErrPolicyRestartRequired
	}

	// Reject future-dated grants beyond combined declared clock error bounds.
	localErrCeilMs := ceilDurationMillis(g.clock.ClockError)
	if grant.IssuedAtMillis-grant.AuthorityClockErrorMs > nowMs+localErrCeilMs {
		return GrantDecision{}, AuditResultStale, "grant_future_issued", ErrGrantDenied
	}

	// Enforce strict < expiry for grant, session, and guard's declared freshness bound,
	// charging local clock error. Renewing a freshness lease never extends an old grant.
	localPlusErr := now.Add(g.clock.ClockError)
	grantBoundDeadline := time.UnixMilli(grant.IssuedAtMillis).
		Add(-time.Duration(grant.AuthorityClockErrorMs) * time.Millisecond).
		Add(g.freshnessBound)
	if !localPlusErr.Before(time.UnixMilli(grant.ExpiresAtMillis)) ||
		!localPlusErr.Before(time.UnixMilli(grant.SessionExpiresAtMillis)) ||
		!localPlusErr.Before(grantBoundDeadline) {
		return GrantDecision{}, AuditResultExpired, "grant_expired", ErrGrantDenied
	}
	if ctx.Err() != nil {
		return GrantDecision{}, AuditResultUnavailable, "context_canceled", ErrPolicyFreshnessUnavailable
	}

	leaseRem := time.UnixMilli(g.lease.ExpiresAtMillis).Sub(localPlusErr)
	boundRem := time.UnixMilli(g.lease.IssuedAtMillis).
		Add(-time.Duration(g.lease.AuthorityClockErrorMillis) * time.Millisecond).
		Add(g.freshnessBound).
		Sub(localPlusErr)
	grantRem := time.UnixMilli(grant.ExpiresAtMillis).Sub(localPlusErr)
	grantBoundRem := grantBoundDeadline.Sub(localPlusErr)
	rem := min(min(leaseRem, boundRem), min(grantRem, grantBoundRem))
	if rem <= 0 {
		return GrantDecision{}, AuditResultExpired, "remaining_window_exhausted", ErrGrantDenied
	}

	return GrantDecision{
		Allowed:         true,
		PolicyVersion:   grant.PolicyVersion,
		PolicyDigest:    grant.PolicyDigest,
		EffectiveViewID: grant.EffectiveViewID,
		ExpiresAtMillis: grant.ExpiresAtMillis,
		RemainingWindow: rem,
	}, AuditResultAllow, "verified", nil
}

func mapKeysU64(m map[uint64]struct{}) []uint64 {
	if len(m) == 0 {
		return nil
	}
	out := make([]uint64, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func mapKeys32(m map[[32]byte]struct{}) [][32]byte {
	if len(m) == 0 {
		return nil
	}
	out := make([][32]byte, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
