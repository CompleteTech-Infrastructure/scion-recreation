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
	"sync"
	"time"

	commonv1 "canopy.local/canopy/api/gen/common/v1"
	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

const (
	MaxObjectGrantBatchItems       = 128
	MaxObjectGrantIntervals        = 64
	MaxObjectGrantStreamLifetime   = time.Hour
	MaxObjectGrantByteBudget       = uint64(1) << 40
	MaxObjectGrantChangesetBytes   = uint64(model.MaxChangesetPayload)
	MaxObjectGrantSessionsPerActor = 8
	MaxObjectGrantRetainedBatches  = 4096

	objGrantSessionBindingDomain = "CANOPY\x00PRINCIPAL-SESSION\x00V1\x00"
	objGrantTokenDomain          = "CANOPY\x00OBJECT-GRANT-TOKEN\x00V1\x00"
	objGrantStreamDomain         = "CANOPY\x00STREAM-SESSION\x00V1\x00"
)

var (
	ErrObjectGrantInvalid     = errors.New("invalid object grant request")
	ErrObjectGrantDenied      = errors.New("object grant unavailable")
	ErrObjectGrantStale       = errors.New("object grant policy stale")
	ErrObjectGrantConflict    = errors.New("object grant state conflict")
	ErrObjectGrantExhausted   = errors.New("object grant quota exhausted")
	ErrObjectGrantUnavailable = errors.New("object grant authority unavailable")
)

// ObjectMetadataSource resolves verified logical payload bytes and canonical
// changeset payloads for reachability and full-object-read enforcement.
// Implementations must be trusted server-side stores, never caller input.
type ObjectMetadataSource interface {
	ResolveBlobSize(ctx context.Context, scope RepositoryScope, id model.BlobID) (uint64, error)
	ResolveChangeset(ctx context.Context, scope RepositoryScope, id model.ChangesetID) (model.Changeset, error)
}

// ObjectGrantConfig bounds issuance, retained read streams, and reachability checks.
type ObjectGrantConfig struct {
	AllowedAudiences     map[string]struct{}
	MaxStreamLifetime    time.Duration
	MaxSessionsPerActor  int
	MaxRetainedStreams   int
	MaxIdempotencyKeys   int
	MaxByteBudget        uint64
	MaxLookupPages       uint64
	MaxLookupPageBytes   uint64
	ProjectionLogicalCap uint64
}

// DefaultObjectGrantConfig returns conservative limits aligned with grants-v1.
func DefaultObjectGrantConfig() ObjectGrantConfig {
	return ObjectGrantConfig{
		MaxStreamLifetime:    MaxObjectGrantStreamLifetime,
		MaxSessionsPerActor:  MaxObjectGrantSessionsPerActor,
		MaxRetainedStreams:   MaxObjectGrantRetainedBatches,
		MaxIdempotencyKeys:   MaxObjectGrantRetainedBatches,
		MaxByteBudget:        MaxObjectGrantByteBudget,
		MaxLookupPages:       MaxProjectedTreePages,
		MaxLookupPageBytes:   MaxProjectedTreePages * derived.MaxTreePageBytes,
		ProjectionLogicalCap: MaxProjectedPathBytes,
	}
}

func (c ObjectGrantConfig) validate() error {
	if c.MaxStreamLifetime <= 0 || c.MaxStreamLifetime > MaxObjectGrantStreamLifetime ||
		c.MaxSessionsPerActor < 1 || c.MaxSessionsPerActor > MaxObjectGrantSessionsPerActor ||
		c.MaxRetainedStreams < 1 || c.MaxRetainedStreams > MaxObjectGrantRetainedBatches ||
		c.MaxIdempotencyKeys < 1 || c.MaxIdempotencyKeys > MaxObjectGrantRetainedBatches ||
		c.MaxByteBudget > MaxObjectGrantByteBudget ||
		c.MaxLookupPages == 0 || c.MaxLookupPages > MaxProjectedTreePages ||
		c.MaxLookupPageBytes < derived.MaxTreePageBytes || c.MaxLookupPageBytes > MaxProjectedTreePages*derived.MaxTreePageBytes {
		return ErrObjectGrantInvalid
	}
	for aud := range c.AllowedAudiences {
		if !validAudience(aud) {
			return ErrObjectGrantInvalid
		}
	}
	return nil
}

// VerifiedObjectGrant is the result of validating a wire ObjectGrant against a
// PolicyFreshnessGuard, exact target scope, ReadContext, and active stream session.
type VerifiedObjectGrant struct {
	Decision        GrantDecision
	StreamSessionID [32]byte
	BatchBinding    [32]byte
	TargetKind      GrantTargetKind
	TargetID        [35]byte
	Audience        string
	RemainingBytes  uint64
}

// ObjectGrantLedgerReservation holds an atomic logical-byte reservation against
// a stream's shared budget across all serving audiences.
type ObjectGrantLedgerReservation struct {
	svc       *ObjectGrantService
	streamID  [32]byte
	reserved  uint64
	finalized bool
	mu        sync.Mutex
}

type objGrantInterval struct {
	offset uint64
	length uint64
}

type objGrantNormalizedSelection struct {
	targetKind   GrantTargetKind
	targetID     [35]byte
	scopeKey     string
	sourceRev    model.ChangesetID
	sourceIsProj bool
	sourceProjID [32]byte
	pathSel      PathSelector
	fullPayload  bool
	intervals    []objGrantInterval
}

type objGrantAuthorizedOutcome struct {
	allowed             bool
	selection           objGrantNormalizedSelection
	logicalPayloadBytes uint64
	intervals           []*commonv1.PayloadInterval
}

type objGrantStreamState struct {
	streamID          [32]byte
	batchBinding      [32]byte
	scope             RepositoryScope
	repoBytes         [16]byte
	principal         PrincipalID
	sessionID         [32]byte
	sessionBinding    [32]byte
	policyVersion     uint64
	policyDigest      [32]byte
	effectiveViewID   [32]byte
	expiresAtMillis   int64
	logicalByteBudget uint64
	consumedBytes     uint64
	reservedBytes     uint64
	canonicalDigest   [32]byte
	outcomes          []objGrantAuthorizedOutcome
	originalWireSels  []*commonv1.ReadSelection
}

type objGrantActorSessionKey struct {
	scope     RepositoryScope
	principal PrincipalID
	sessionID [32]byte
}

type objGrantIdemKey struct {
	scope     RepositoryScope
	principal PrincipalID
	sessionID [32]byte
	key       string
}

type objGrantIdemEntry struct {
	requestDigest [32]byte
	streamID      [32]byte
}

// ObjectGrantService issues and verifies reachability-proven ObjectGrants and
// enforces shared read-stream budgets under PolicyAuthority and PolicyFreshnessGuard.
type ObjectGrantService struct {
	authority *PolicyAuthority
	trees     derived.TreeCandidateReader
	roots     TreeRootResolver
	manifests *ProjectedManifestService
	objects   ObjectMetadataSource
	cfg       ObjectGrantConfig

	mu          sync.Mutex
	streams     map[[32]byte]*objGrantStreamState
	actorIndex  map[objGrantActorSessionKey][][32]byte
	idempotency map[objGrantIdemKey]objGrantIdemEntry
	idemOrder   []objGrantIdemKey
	tokenGrants map[[32]byte]objGrantTokenRecord
	tokenOrder  [][32]byte
}

type objGrantTokenRecord struct {
	grant           IssuedGrant
	streamSessionID [32]byte
	batchBinding    [32]byte
	sessionBinding  [32]byte
}

// NewObjectGrantService constructs a bounded ObjectGrant issuer and verifier.
// manifests may be nil only if projection-scoped/anchored grants are unused.
func NewObjectGrantService(
	authority *PolicyAuthority,
	trees derived.TreeCandidateReader,
	roots TreeRootResolver,
	manifests *ProjectedManifestService,
	objects ObjectMetadataSource,
	cfg ObjectGrantConfig,
) (*ObjectGrantService, error) {
	if authority == nil || isNilInterface(trees) || isNilInterface(roots) || isNilInterface(objects) || cfg.validate() != nil {
		return nil, ErrObjectGrantInvalid
	}
	audCopy := make(map[string]struct{}, len(cfg.AllowedAudiences))
	for k := range cfg.AllowedAudiences {
		audCopy[k] = struct{}{}
	}
	cfg.AllowedAudiences = audCopy
	return &ObjectGrantService{
		authority:   authority,
		trees:       trees,
		roots:       roots,
		manifests:   manifests,
		objects:     objects,
		cfg:         cfg,
		streams:     make(map[[32]byte]*objGrantStreamState),
		actorIndex:  make(map[objGrantActorSessionKey][][32]byte),
		idempotency: make(map[objGrantIdemKey]objGrantIdemEntry),
		tokenGrants: make(map[[32]byte]objGrantTokenRecord),
	}, nil
}

func computePrincipalSessionBinding(scope RepositoryScope, principal PrincipalID, sessionID [32]byte) [32]byte {
	b := []byte(objGrantSessionBindingDomain)
	b = appendScope(b, scope)
	b = appendPrincipal(b, principal)
	b = append(b, sessionID[:]...)
	return sha256.Sum256(b)
}

func objGrantFailureOutput(code commonv1.GrantFailure) *commonv1.IssueObjectGrantsOutput {
	return &commonv1.IssueObjectGrantsOutput{
		Result: &commonv1.IssueObjectGrantsOutput_Failure{
			Failure: &commonv1.Failure{Code: code},
		},
	}
}

func objGrantWireGrant(issued IssuedGrant, sessionBinding [32]byte, token []byte) *commonv1.ObjectGrant {
	ver := commonv1.GrantVersion_GRANTS_V1
	purpose := commonv1.GrantPurpose_READ
	polVer := issued.PolicyVersion
	expMs := issued.ExpiresAtMillis
	var repoID [16]byte
	if b, err := hex.DecodeString(issued.Scope.RepositoryID); err == nil && len(b) == 16 {
		copy(repoID[:], b)
	}
	return &commonv1.ObjectGrant{
		OpaqueAuthorityToken:    bytes.Clone(token),
		ExactScopeBinding:       append([]byte(nil), issued.ExactScopeBinding[:]...),
		Audience:                []byte(issued.Audience),
		PolicyVersion:           &polVer,
		EffectiveViewId:         append([]byte(nil), issued.EffectiveViewID[:]...),
		ExpiresUnixMillis:       &expMs,
		RepositoryId:            repoID[:],
		PrincipalSessionBinding: append([]byte(nil), sessionBinding[:]...),
		Version:                 &ver,
		Purpose:                 &purpose,
	}
}

func objGrantTokenPayload(issued IssuedGrant, streamID, batchBinding, sessionBinding [32]byte) []byte {
	b := make([]byte, 0, len(objGrantTokenDomain)+5*32)
	b = append(b, objGrantTokenDomain...)
	b = append(b, issued.GrantID[:]...)
	b = append(b, issued.ExactScopeBinding[:]...)
	b = append(b, streamID[:]...)
	b = append(b, batchBinding[:]...)
	b = append(b, sessionBinding[:]...)
	return b
}

func objGrantMintToken(signerKey ed25519.PrivateKey, issued IssuedGrant, streamID, batchBinding, sessionBinding [32]byte) ([]byte, [32]byte, error) {
	if len(signerKey) != ed25519.PrivateKeySize {
		return nil, [32]byte{}, ErrObjectGrantUnavailable
	}
	payload := objGrantTokenPayload(issued, streamID, batchBinding, sessionBinding)
	sig := ed25519.Sign(signerKey, payload)
	tok := make([]byte, len(payload)+len(sig))
	copy(tok, payload)
	copy(tok[len(payload):], sig)
	return tok, sha256.Sum256(tok), nil
}

func objGrantVerifyToken(pub ed25519.PublicKey, token []byte, issued IssuedGrant, streamID, batchBinding, sessionBinding [32]byte) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	payload := objGrantTokenPayload(issued, streamID, batchBinding, sessionBinding)
	if len(token) != len(payload)+ed25519.SignatureSize {
		return false
	}
	if !bytes.Equal(token[:len(payload)], payload) {
		return false
	}
	return ed25519.Verify(pub, payload, token[len(payload):])
}

func objGrantVerifyDiscovery(ctx *commonv1.DiscoveryContext, repoBytes [16]byte) bool {
	if ctx == nil || ctx.ApiVersion == nil || *ctx.ApiVersion != 1 ||
		len(ctx.RepositoryId) != 16 || !bytes.Equal(ctx.RepositoryId, repoBytes[:]) ||
		len(ctx.RequestId) != 16 {
		return false
	}
	return true
}

func objGrantNormalizeSelection(sel *commonv1.ReadSelection) (objGrantNormalizedSelection, error) {
	var out objGrantNormalizedSelection
	if sel == nil || sel.Scope == nil || sel.Source == nil || sel.Path == nil {
		return out, ErrObjectGrantInvalid
	}
	switch sc := sel.Scope.Identity.(type) {
	case *commonv1.ReadScope_Object:
		if sc.Object == nil || len(sc.Object.Tid) != model.TypedIDSize {
			return out, ErrObjectGrantInvalid
		}
		tid, err := model.ParseTypedID(sc.Object.Tid)
		if err != nil {
			return out, ErrObjectGrantInvalid
		}
		switch sc.Object.Kind {
		case commonv1.CanonicalKind_BLOB:
			if tid.Kind() != model.BlobKind {
				return out, ErrObjectGrantInvalid
			}
			out.targetKind = GrantTargetBlob
			copy(out.targetID[:], sc.Object.Tid)
			out.scopeKey = "B:" + hex.EncodeToString(out.targetID[:])
		case commonv1.CanonicalKind_CHANGESET:
			if tid.Kind() != model.ChangesetKind {
				return out, ErrObjectGrantInvalid
			}
			out.targetKind = GrantTargetChangeset
			copy(out.targetID[:], sc.Object.Tid)
			out.scopeKey = "C:" + hex.EncodeToString(out.targetID[:])
		default:
			return out, ErrObjectGrantInvalid
		}
	case *commonv1.ReadScope_ProjectionId:
		if len(sc.ProjectionId) != 32 {
			return out, ErrObjectGrantInvalid
		}
		var zero [32]byte
		if bytes.Equal(sc.ProjectionId, zero[:]) {
			return out, ErrObjectGrantInvalid
		}
		out.targetKind = GrantTargetProjection
		copy(out.targetID[:32], sc.ProjectionId)
		out.scopeKey = "P:" + hex.EncodeToString(out.targetID[:32])
	default:
		return out, ErrObjectGrantInvalid
	}

	switch src := sel.Source.Source.(type) {
	case *commonv1.SourceAnchor_RevisionTid:
		if len(src.RevisionTid) != model.TypedIDSize {
			return out, ErrObjectGrantInvalid
		}
		tid, err := model.ParseTypedID(src.RevisionTid)
		if err != nil || tid.Kind() != model.ChangesetKind {
			return out, ErrObjectGrantInvalid
		}
		csID, err := model.NewChangesetID(tid)
		if err != nil {
			return out, ErrObjectGrantInvalid
		}
		out.sourceRev = csID
	case *commonv1.SourceAnchor_ProjectionId:
		if len(src.ProjectionId) != 32 {
			return out, ErrObjectGrantInvalid
		}
		var zero [32]byte
		if bytes.Equal(src.ProjectionId, zero[:]) {
			return out, ErrObjectGrantInvalid
		}
		out.sourceIsProj = true
		copy(out.sourceProjID[:], src.ProjectionId)
	case *commonv1.SourceAnchor_EmptyRepository:
		// empty_repository is upload-only, invalid for read selection.
		return out, ErrObjectGrantInvalid
	default:
		return out, ErrObjectGrantInvalid
	}

	switch p := sel.Path.Selector.(type) {
	case *commonv1.PathSelector_Root:
		if !p.Root {
			return out, ErrObjectGrantInvalid
		}
		out.pathSel = PathSelector{Root: true}
	case *commonv1.PathSelector_Path:
		if model.ValidatePath(p.Path) != nil {
			return out, ErrObjectGrantInvalid
		}
		out.pathSel = PathSelector{Path: bytes.Clone(p.Path)}
	default:
		return out, ErrObjectGrantInvalid
	}

	switch ext := sel.Extent.(type) {
	case *commonv1.ReadSelection_FullPayload:
		if !ext.FullPayload {
			return out, ErrObjectGrantInvalid
		}
		out.fullPayload = true
	case *commonv1.ReadSelection_Ranges:
		if out.targetKind != GrantTargetBlob || ext.Ranges == nil ||
			len(ext.Ranges.Intervals) == 0 || len(ext.Ranges.Intervals) > MaxObjectGrantIntervals {
			return out, ErrObjectGrantInvalid
		}
		out.intervals = make([]objGrantInterval, len(ext.Ranges.Intervals))
		for i, iv := range ext.Ranges.Intervals {
			if iv == nil || iv.Offset == nil || iv.Length == nil {
				return out, ErrObjectGrantInvalid
			}
			off, ln := *iv.Offset, *iv.Length
			if off > MaxObjectGrantByteBudget || ln > MaxObjectGrantByteBudget-off {
				return out, ErrObjectGrantInvalid
			}
			if i > 0 {
				prevEnd := out.intervals[i-1].offset + out.intervals[i-1].length
				// Intervals must be strictly sorted, disjoint, and nonadjacent.
				if off <= prevEnd {
					return out, ErrObjectGrantInvalid
				}
			}
			out.intervals[i] = objGrantInterval{
				offset: off,
				length: ln,
			}
		}
	default:
		return out, ErrObjectGrantInvalid
	}

	// Cross-field invariants from grants.md / grants.proto.
	switch out.targetKind {
	case GrantTargetBlob:
		if out.pathSel.Root {
			return out, ErrObjectGrantInvalid
		}
	case GrantTargetChangeset:
		if !out.pathSel.Root || !out.fullPayload || out.sourceIsProj {
			return out, ErrObjectGrantInvalid
		}
		srcBytes, err := out.sourceRev.TypedID().MarshalBinary()
		if err != nil || !bytes.Equal(out.targetID[:], srcBytes) {
			return out, ErrObjectGrantInvalid
		}
	case GrantTargetProjection:
		if !out.fullPayload || !out.sourceIsProj || !bytes.Equal(out.sourceProjID[:], out.targetID[:32]) {
			return out, ErrObjectGrantInvalid
		}
	}

	return out, nil
}

func objGrantValidateIntervalsAgainstSize(fullPayload bool, reqIntervals []objGrantInterval, payloadSize uint64) ([]*commonv1.PayloadInterval, error) {
	if payloadSize > MaxObjectGrantByteBudget {
		return nil, ErrObjectGrantInvalid
	}
	if fullPayload {
		off := uint64(0)
		ln := payloadSize
		return []*commonv1.PayloadInterval{{Offset: &off, Length: &ln}}, nil
	}
	if len(reqIntervals) == 0 {
		return nil, ErrObjectGrantInvalid
	}
	if payloadSize == 0 {
		if len(reqIntervals) != 1 || reqIntervals[0].offset != 0 || reqIntervals[0].length != 0 {
			return nil, ErrObjectGrantInvalid
		}
		off, ln := uint64(0), uint64(0)
		return []*commonv1.PayloadInterval{{Offset: &off, Length: &ln}}, nil
	}
	out := make([]*commonv1.PayloadInterval, len(reqIntervals))
	for i, iv := range reqIntervals {
		off, ln := iv.offset, iv.length
		if ln == 0 || off > payloadSize || ln > payloadSize-off {
			return nil, ErrObjectGrantInvalid
		}
		out[i] = &commonv1.PayloadInterval{Offset: &off, Length: &ln}
	}
	return out, nil
}

func objGrantCanonicalSelectionDigest(audience string, budget uint64, sels []objGrantNormalizedSelection) [32]byte {
	b := make([]byte, 0, 256)
	b = append(b, "CANOPY\x00GRANT-BATCH-SPEC\x00V1\x00"...)
	b = appendFramedString(b, audience)
	b = binary.BigEndian.AppendUint64(b, budget)
	b = binary.BigEndian.AppendUint32(b, uint32(len(sels)))
	for _, s := range sels {
		b = append(b, byte(s.targetKind))
		b = append(b, s.targetID[:]...)
		if s.sourceIsProj {
			b = append(b, 1)
			b = append(b, s.sourceProjID[:]...)
		} else {
			b = append(b, 0)
			srcRaw, _ := s.sourceRev.TypedID().MarshalBinary()
			b = append(b, srcRaw...)
		}
		if s.pathSel.Root {
			b = append(b, 1)
		} else {
			b = append(b, 0)
			b = binary.BigEndian.AppendUint32(b, uint32(len(s.pathSel.Path)))
			b = append(b, s.pathSel.Path...)
		}
		if s.fullPayload {
			b = append(b, 1)
		} else {
			b = append(b, 0)
			b = binary.BigEndian.AppendUint32(b, uint32(len(s.intervals)))
			for _, iv := range s.intervals {
				b = binary.BigEndian.AppendUint64(b, iv.offset)
				b = binary.BigEndian.AppendUint64(b, iv.length)
			}
		}
	}
	return sha256.Sum256(b)
}

func objGrantCloneWireSelections(in []*commonv1.ReadSelection) []*commonv1.ReadSelection {
	out := make([]*commonv1.ReadSelection, len(in))
	for i, s := range in {
		if s == nil {
			continue
		}
		cp := &commonv1.ReadSelection{}
		if s.Scope != nil {
			switch sc := s.Scope.Identity.(type) {
			case *commonv1.ReadScope_Object:
				if sc.Object != nil {
					cp.Scope = &commonv1.ReadScope{
						Identity: &commonv1.ReadScope_Object{
							Object: &commonv1.CanonicalObject{
								Kind: sc.Object.Kind,
								Tid:  bytes.Clone(sc.Object.Tid),
							},
						},
					}
				}
			case *commonv1.ReadScope_ProjectionId:
				cp.Scope = &commonv1.ReadScope{
					Identity: &commonv1.ReadScope_ProjectionId{
						ProjectionId: bytes.Clone(sc.ProjectionId),
					},
				}
			}
		}
		if s.Source != nil {
			switch src := s.Source.Source.(type) {
			case *commonv1.SourceAnchor_RevisionTid:
				cp.Source = &commonv1.SourceAnchor{
					Source: &commonv1.SourceAnchor_RevisionTid{RevisionTid: bytes.Clone(src.RevisionTid)},
				}
			case *commonv1.SourceAnchor_ProjectionId:
				cp.Source = &commonv1.SourceAnchor{
					Source: &commonv1.SourceAnchor_ProjectionId{ProjectionId: bytes.Clone(src.ProjectionId)},
				}
			}
		}
		if s.Path != nil {
			switch p := s.Path.Selector.(type) {
			case *commonv1.PathSelector_Root:
				cp.Path = &commonv1.PathSelector{Selector: &commonv1.PathSelector_Root{Root: p.Root}}
			case *commonv1.PathSelector_Path:
				cp.Path = &commonv1.PathSelector{Selector: &commonv1.PathSelector_Path{Path: bytes.Clone(p.Path)}}
			}
		}
		switch ext := s.Extent.(type) {
		case *commonv1.ReadSelection_FullPayload:
			cp.Extent = &commonv1.ReadSelection_FullPayload{FullPayload: ext.FullPayload}
		case *commonv1.ReadSelection_Ranges:
			if ext.Ranges != nil {
				ivs := make([]*commonv1.PayloadInterval, len(ext.Ranges.Intervals))
				for j, iv := range ext.Ranges.Intervals {
					if iv != nil {
						off, ln := iv.GetOffset(), iv.GetLength()
						ivs[j] = &commonv1.PayloadInterval{Offset: &off, Length: &ln}
					}
				}
				cp.Extent = &commonv1.ReadSelection_Ranges{
					Ranges: &commonv1.IntervalSelection{Intervals: ivs},
				}
			}
		}
		out[i] = cp
	}
	return out
}

func objGrantAuthorizeChangesetOps(
	ctx context.Context,
	repoEngine *RepositoryPolicyEngine,
	pathEngine *PathPolicyEngine,
	id Identity,
	scope RepositoryScope,
	polVer uint64,
	cs model.Changeset,
) error {
	snap := cs.Snapshot()
	if uint64(len(snap.Operations)) > 1_000_000 {
		return ErrObjectGrantDenied
	}
	if _, err := repoEngine.Evaluate(ctx, id, scope, polVer, RepositoryMetadataRead); err != nil {
		return ErrObjectGrantDenied
	}
	if _, err := repoEngine.Evaluate(ctx, id, scope, polVer, RepositoryHistoryRead); err != nil {
		return ErrObjectGrantDenied
	}
	for i, op := range snap.Operations {
		if i&1023 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		sel := PathSelector{Path: op.Path().Bytes()}
		act := PathRead
		if op.Tag() == model.Delete {
			act = PathTraverse
		}
		if _, err := pathEngine.Evaluate(ctx, id, scope, polVer, sel, act); err != nil {
			return ErrObjectGrantDenied
		}
	}
	return nil
}

func (s *ObjectGrantService) resolveSourceRevision(
	ctx context.Context,
	scope RepositoryScope,
	claims SessionClaims,
	head PolicyVersionRecord,
	viewID [32]byte,
	norm objGrantNormalizedSelection,
) (model.ChangesetID, error) {
	if !norm.sourceIsProj {
		return norm.sourceRev, nil
	}
	if s.manifests == nil {
		return model.ChangesetID{}, ErrObjectGrantDenied
	}
	rec, ok := s.manifests.lookupCatalogRecord(norm.sourceProjID)
	if !ok || rec.scope != scope || rec.principal != claims.Principal || rec.sessionID != claims.Session {
		return model.ChangesetID{}, ErrObjectGrantDenied
	}
	if rec.effectiveViewID != viewID || rec.policyVersion != head.Version || rec.policyDigest != head.Digest {
		return model.ChangesetID{}, ErrObjectGrantStale
	}
	if !rec.selection.Root && norm.targetKind == GrantTargetBlob {
		p := norm.pathSel.Path
		prefix := rec.selection.Path
		if !bytes.Equal(p, prefix) && !(len(p) > len(prefix) && bytes.HasPrefix(p, prefix) && p[len(prefix)] == '/') {
			return model.ChangesetID{}, ErrObjectGrantDenied
		}
	}
	return rec.sourceRevision, nil
}

func (s *ObjectGrantService) verifyItemReachabilityAndSize(
	ctx context.Context,
	scope RepositoryScope,
	claims SessionClaims,
	head PolicyVersionRecord,
	viewID [32]byte,
	repoEngine *RepositoryPolicyEngine,
	pathEngine *PathPolicyEngine,
	norm objGrantNormalizedSelection,
) (objGrantAuthorizedOutcome, error) {
	denied := objGrantAuthorizedOutcome{allowed: false, selection: norm}
	id := identityFromSession(claims, s.authority.verifier.audience)

	// 1. Evaluate repository/path ACLs BEFORE resolving source trees or probing storage!
	switch norm.targetKind {
	case GrantTargetBlob:
		if _, err := pathEngine.Evaluate(ctx, id, scope, head.Version, norm.pathSel, PathRead); err != nil {
			return denied, nil
		}
	case GrantTargetChangeset:
		if _, err := repoEngine.Evaluate(ctx, id, scope, head.Version, RepositoryRead); err != nil {
			return denied, nil
		}
		if _, err := repoEngine.Evaluate(ctx, id, scope, head.Version, RepositoryMetadataRead); err != nil {
			return denied, nil
		}
		if _, err := repoEngine.Evaluate(ctx, id, scope, head.Version, RepositoryHistoryRead); err != nil {
			return denied, nil
		}
		if _, err := pathEngine.Evaluate(ctx, id, scope, head.Version, PathSelector{Root: true}, PathList); err != nil {
			return denied, nil
		}
		pRules := pathEngine.rules[claims.Principal]
		readBits := pathBit(PathTraverse) | pathBit(PathList) | pathBit(PathRead)
		if !pRules[""].permits(readBits) {
			return denied, nil
		}
		for _, rights := range pRules {
			if rights.deny&readBits != 0 {
				return denied, nil
			}
		}
	case GrantTargetProjection:
		if s.manifests == nil {
			return denied, nil
		}
		var projID [32]byte
		copy(projID[:], norm.targetID[:32])
		catRec, ok := s.manifests.lookupCatalogRecord(projID)
		if !ok || catRec.scope != scope || catRec.principal != claims.Principal || catRec.sessionID != claims.Session {
			return denied, nil
		}
		if catRec.effectiveViewID != viewID || catRec.policyVersion != head.Version || catRec.policyDigest != head.Digest {
			return denied, ErrObjectGrantStale
		}
		if _, err := pathEngine.Evaluate(ctx, id, scope, head.Version, catRec.selection, PathList); err != nil {
			return denied, nil
		}
		if norm.pathSel.Root != catRec.selection.Root || !bytes.Equal(norm.pathSel.Path, catRec.selection.Path) {
			return denied, nil
		}
		sizeCap := min(s.cfg.ProjectionLogicalCap, MaxObjectGrantByteBudget)
		off := uint64(0)
		return objGrantAuthorizedOutcome{
			allowed:             true,
			selection:           norm,
			logicalPayloadBytes: sizeCap,
			intervals:           []*commonv1.PayloadInterval{{Offset: &off, Length: &sizeCap}},
		}, nil
	default:
		return denied, nil
	}

	// 2. Resolve authoritative source revision & verify reachability.
	srcRev, err := s.resolveSourceRevision(ctx, scope, claims, head, viewID, norm)
	if err != nil {
		if errors.Is(err, ErrObjectGrantStale) {
			return denied, ErrObjectGrantStale
		}
		return denied, nil
	}
	rootTree, err := s.roots.ResolveTreeRoot(ctx, scope, srcRev)
	if err != nil {
		if ctx.Err() != nil {
			return denied, ctx.Err()
		}
		if errors.Is(err, metadata.ErrUnavailable) || errors.Is(err, ErrProjectionUnavailable) {
			return denied, ErrObjectGrantUnavailable
		}
		return denied, nil
	}
	if rootTree.Validate() != nil {
		return denied, nil
	}

	if norm.targetKind == GrantTargetBlob {
		p, err := model.NewPath(norm.pathSel.Path)
		if err != nil {
			return denied, nil
		}
		op, _, err := derived.LookupStoredTreeLeaf(ctx, rootTree, s.trees, p, derived.TreeLookupBudget{
			Pages:     s.cfg.MaxLookupPages,
			ReadBytes: s.cfg.MaxLookupPageBytes,
		})
		if err != nil {
			if ctx.Err() != nil {
				return denied, ctx.Err()
			}
			if errors.Is(err, metadata.ErrResourceExhausted) {
				return denied, ErrObjectGrantExhausted
			}
			if errors.Is(err, metadata.ErrUnavailable) {
				return denied, ErrObjectGrantUnavailable
			}
			return denied, nil
		}
		if op.Tag() == model.Delete {
			return denied, nil
		}
		wantBlob, err := model.ParseBlobID(norm.targetID[:])
		targetBlob, hasTarget := op.Target()
		if err != nil || !hasTarget || targetBlob != wantBlob {
			// Known digest at another path or mismatched leaf NEVER authorizes access.
			return denied, nil
		}
		blobSize, err := s.objects.ResolveBlobSize(ctx, scope, wantBlob)
		if err != nil {
			if ctx.Err() != nil {
				return denied, ctx.Err()
			}
			if errors.Is(err, metadata.ErrUnavailable) {
				return denied, ErrObjectGrantUnavailable
			}
			return denied, nil
		}
		ivs, err := objGrantValidateIntervalsAgainstSize(norm.fullPayload, norm.intervals, blobSize)
		if err != nil {
			return denied, err
		}
		return objGrantAuthorizedOutcome{
			allowed:             true,
			selection:           norm,
			logicalPayloadBytes: blobSize,
			intervals:           ivs,
		}, nil
	}

	// GrantTargetChangeset: verify canonical payload + all operations readable.
	csID, err := model.ParseChangesetID(norm.targetID[:])
	if err != nil {
		return denied, nil
	}
	cs, err := s.objects.ResolveChangeset(ctx, scope, csID)
	if err != nil {
		if ctx.Err() != nil {
			return denied, ctx.Err()
		}
		if errors.Is(err, metadata.ErrUnavailable) {
			return denied, ErrObjectGrantUnavailable
		}
		return denied, nil
	}
	hashed, err := model.HashChangeset(ctx, cs)
	if err != nil {
		if ctx.Err() != nil {
			return denied, ctx.Err()
		}
		return denied, nil
	}
	if hashed != csID || cs.Snapshot().RepoID != scopeRepoBytes(scope) {
		return denied, nil
	}
	if err := objGrantAuthorizeChangesetOps(ctx, repoEngine, pathEngine, id, scope, head.Version, cs); err != nil {
		if ctx.Err() != nil {
			return denied, ctx.Err()
		}
		return denied, nil
	}
	payloadSize := cs.PayloadSize()
	if payloadSize > MaxObjectGrantChangesetBytes {
		return denied, ErrObjectGrantInvalid
	}
	ivs, err := objGrantValidateIntervalsAgainstSize(true, nil, payloadSize)
	if err != nil {
		return denied, err
	}
	return objGrantAuthorizedOutcome{
		allowed:             true,
		selection:           norm,
		logicalPayloadBytes: payloadSize,
		intervals:           ivs,
	}, nil
}

func scopeRepoBytes(scope RepositoryScope) [16]byte {
	var out [16]byte
	if b, err := hex.DecodeString(scope.RepositoryID); err == nil && len(b) == 16 {
		copy(out[:], b)
	}
	return out
}

func (s *ObjectGrantService) pruneExpiredStreamsLocked(nowMs int64, actorKey objGrantActorSessionKey) int {
	ids := s.actorIndex[actorKey]
	active := make([][32]byte, 0, len(ids))
	for _, id := range ids {
		st, ok := s.streams[id]
		if !ok {
			continue
		}
		if nowMs >= st.expiresAtMillis {
			delete(s.streams, id)
			continue
		}
		active = append(active, id)
	}
	if len(active) == 0 {
		delete(s.actorIndex, actorKey)
	} else {
		s.actorIndex[actorKey] = active
	}
	return len(active)
}

func (s *ObjectGrantService) pruneAllExpiredStreamsLocked(nowMs int64) {
	for id, st := range s.streams {
		if nowMs < st.expiresAtMillis {
			continue
		}
		delete(s.streams, id)
		ak := objGrantActorSessionKey{scope: st.scope, principal: st.principal, sessionID: st.sessionID}
		ids := s.actorIndex[ak]
		active := ids[:0]
		for _, existingID := range ids {
			if existingID != id {
				active = append(active, existingID)
			}
		}
		if len(active) == 0 {
			delete(s.actorIndex, ak)
		} else {
			s.actorIndex[ak] = active
		}
	}
}

func (s *ObjectGrantService) hasCapacityForNewStreamLocked(nowMs int64, actorKey objGrantActorSessionKey) bool {
	if activeCount := s.pruneExpiredStreamsLocked(nowMs, actorKey); activeCount >= s.cfg.MaxSessionsPerActor {
		return false
	}
	if len(s.streams) >= s.cfg.MaxRetainedStreams {
		s.pruneAllExpiredStreamsLocked(nowMs)
		if len(s.streams) >= s.cfg.MaxRetainedStreams {
			return false
		}
	}
	return true
}

func (s *ObjectGrantService) rollbackInitialStream(streamID [32]byte, actorKey objGrantActorSessionKey, idemKey objGrantIdemKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.streams, streamID)
	if ids, ok := s.actorIndex[actorKey]; ok {
		kept := ids[:0]
		for _, id := range ids {
			if id != streamID {
				kept = append(kept, id)
			}
		}
		if len(kept) == 0 {
			delete(s.actorIndex, actorKey)
		} else {
			s.actorIndex[actorKey] = kept
		}
	}
	if cur, ok := s.idempotency[idemKey]; ok && cur.streamID == streamID {
		delete(s.idempotency, idemKey)
		keptOrder := s.idemOrder[:0]
		for _, k := range s.idemOrder {
			if k != idemKey {
				keptOrder = append(keptOrder, k)
			}
		}
		s.idemOrder = keptOrder
	}
}

func (s *ObjectGrantService) mintOutcomesForStream(
	ctx context.Context,
	scope RepositoryScope,
	actor VerifiedSession,
	claims SessionClaims,
	reqID []byte,
	audience string,
	head PolicyVersionRecord,
	st *objGrantStreamState,
) (*commonv1.IssueObjectGrantsOutput, error) {
	sessionBinding := computePrincipalSessionBinding(scope, claims.Principal, claims.Session)
	outcomes := make([]*commonv1.ReadItemOutcome, len(st.outcomes))
	mintedRecords := make([]objGrantTokenRecord, 0, len(st.outcomes))
	mintedHashes := make([][32]byte, 0, len(st.outcomes))

	for i, item := range st.outcomes {
		idx := uint32(i)
		if !item.allowed {
			outcomes[i] = &commonv1.ReadItemOutcome{
				Index:   &idx,
				Outcome: &commonv1.ReadItemOutcome_Denied{Denied: &commonv1.Failure{Code: commonv1.GrantFailure_NOT_AVAILABLE}},
			}
			continue
		}
		expPol := head.Version
		issued, _, err := s.authority.IssueGrant(ctx, scope, actor, GrantRequest{
			Purpose:               GrantPurposeRead,
			TargetKind:            item.selection.targetKind,
			TargetID:              item.selection.targetID,
			Audience:              audience,
			Selection:             item.selection.pathSel,
			ExpectedPolicyVersion: &expPol,
		})
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(err, ErrUnauthenticated) {
				return nil, ErrUnauthenticated
			}
			if errors.Is(err, ErrPolicyConflict) || errors.Is(err, ErrPolicyRestartRequired) {
				return objGrantFailureOutput(commonv1.GrantFailure_RESTART_REQUIRED), ErrObjectGrantStale
			}
			if errors.Is(err, ErrPolicyFreshnessUnavailable) || errors.Is(err, ErrPolicyPersistence) {
				return objGrantFailureOutput(commonv1.GrantFailure_UNAVAILABLE), ErrObjectGrantUnavailable
			}
			outcomes[i] = &commonv1.ReadItemOutcome{
				Index:   &idx,
				Outcome: &commonv1.ReadItemOutcome_Denied{Denied: &commonv1.Failure{Code: commonv1.GrantFailure_NOT_AVAILABLE}},
			}
			continue
		}
		tok, tokHash, err := objGrantMintToken(s.authority.signerKey, issued, st.streamID, st.batchBinding, sessionBinding)
		if err != nil {
			return objGrantFailureOutput(commonv1.GrantFailure_UNAVAILABLE), ErrObjectGrantUnavailable
		}
		mintedRecords = append(mintedRecords, objGrantTokenRecord{
			grant:           issued,
			streamSessionID: st.streamID,
			batchBinding:    st.batchBinding,
			sessionBinding:  sessionBinding,
		})
		mintedHashes = append(mintedHashes, tokHash)

		var wireScope *commonv1.ReadScope
		switch item.selection.targetKind {
		case GrantTargetBlob:
			wireScope = &commonv1.ReadScope{
				Identity: &commonv1.ReadScope_Object{
					Object: &commonv1.CanonicalObject{
						Kind: commonv1.CanonicalKind_BLOB,
						Tid:  append([]byte(nil), item.selection.targetID[:]...),
					},
				},
			}
		case GrantTargetChangeset:
			wireScope = &commonv1.ReadScope{
				Identity: &commonv1.ReadScope_Object{
					Object: &commonv1.CanonicalObject{
						Kind: commonv1.CanonicalKind_CHANGESET,
						Tid:  append([]byte(nil), item.selection.targetID[:]...),
					},
				},
			}
		case GrantTargetProjection:
			wireScope = &commonv1.ReadScope{
				Identity: &commonv1.ReadScope_ProjectionId{
					ProjectionId: append([]byte(nil), item.selection.targetID[:32]...),
				},
			}
		}
		lbytes := item.logicalPayloadBytes
		ivs := make([]*commonv1.PayloadInterval, len(item.intervals))
		for j, iv := range item.intervals {
			off, ln := iv.GetOffset(), iv.GetLength()
			ivs[j] = &commonv1.PayloadInterval{Offset: &off, Length: &ln}
		}
		outcomes[i] = &commonv1.ReadItemOutcome{
			Index: &idx,
			Outcome: &commonv1.ReadItemOutcome_Value{
				Value: &commonv1.ReadItemGrant{
					Scope:               wireScope,
					Grant:               objGrantWireGrant(issued, sessionBinding, tok),
					LogicalPayloadBytes: &lbytes,
					AuthorizedIntervals: ivs,
				},
			},
		}
	}

	s.mu.Lock()
	s.consumedSyncSnapshotLocked(mintedHashes, mintedRecords)
	consumed := st.consumedBytes
	budget := st.logicalByteBudget
	streamExp := st.expiresAtMillis
	polVer := st.policyVersion
	viewID := st.effectiveViewID
	streamID := st.streamID
	batchBinding := st.batchBinding
	s.mu.Unlock()

	apiVer := uint32(1)
	return &commonv1.IssueObjectGrantsOutput{
		Result: &commonv1.IssueObjectGrantsOutput_Batch{
			Batch: &commonv1.IssuedReadBatch{
				Context: &commonv1.ReadContext{
					Request: &commonv1.DiscoveryContext{
						ApiVersion:   &apiVer,
						RepositoryId: append([]byte(nil), st.repoBytes[:]...),
						RequestId:    bytes.Clone(reqID),
					},
					StreamSessionId:         append([]byte(nil), streamID[:]...),
					BatchBinding:            append([]byte(nil), batchBinding[:]...),
					EffectiveViewId:         append([]byte(nil), viewID[:]...),
					PolicyVersion:           &polVer,
					PrincipalSessionBinding: append([]byte(nil), sessionBinding[:]...),
					Audience:                []byte(audience),
				},
				Outcomes:                outcomes,
				StreamExpiresUnixMillis: &streamExp,
				LogicalByteBudget:       &budget,
				ConsumedLogicalBytes:    &consumed,
			},
		},
	}, nil
}

func (s *ObjectGrantService) consumedSyncSnapshotLocked(hashes [][32]byte, recs []objGrantTokenRecord) {
	maxTokens := s.cfg.MaxRetainedStreams * MaxObjectGrantBatchItems
	for i, h := range hashes {
		if _, exists := s.tokenGrants[h]; exists {
			s.tokenGrants[h] = recs[i]
			continue
		}
		for len(s.tokenOrder) >= maxTokens {
			evict := s.tokenOrder[0]
			s.tokenOrder = s.tokenOrder[1:]
			delete(s.tokenGrants, evict)
		}
		s.tokenGrants[h] = recs[i]
		s.tokenOrder = append(s.tokenOrder, h)
	}
}

// IssueObjectGrants enforces grants-v1 initial issuance and renewal against
// active policy, exact path reachability, and bounded read-stream quotas.
func (s *ObjectGrantService) IssueObjectGrants(
	ctx context.Context,
	scope RepositoryScope,
	actor VerifiedSession,
	in *commonv1.IssueObjectGrantsInput,
) (*commonv1.IssueObjectGrantsOutput, error) {
	if s == nil || ctx == nil {
		return nil, ErrObjectGrantInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !repositoryScopeValid(scope) || in == nil {
		return objGrantFailureOutput(commonv1.GrantFailure_INVALID_INPUT), ErrObjectGrantInvalid
	}
	if err := s.authority.checkActorSession(ctx, scope, actor); err != nil {
		return nil, ErrUnauthenticated
	}
	claims := actor.Claims()
	repoBytes := scopeRepoBytes(scope)
	if !objGrantVerifyDiscovery(in.Context, repoBytes) {
		return objGrantFailureOutput(commonv1.GrantFailure_INVALID_INPUT), ErrObjectGrantInvalid
	}
	audience := string(in.Audience)
	if !validAudience(audience) {
		return objGrantFailureOutput(commonv1.GrantFailure_INVALID_INPUT), ErrObjectGrantInvalid
	}
	if len(s.cfg.AllowedAudiences) > 0 {
		if _, ok := s.cfg.AllowedAudiences[audience]; !ok {
			return objGrantFailureOutput(commonv1.GrantFailure_NOT_AVAILABLE), ErrObjectGrantDenied
		}
	}

	_, nowMs, err := readSafeClock(ctx, s.authority.clock)
	if err != nil {
		return objGrantFailureOutput(commonv1.GrantFailure_UNAVAILABLE), ErrObjectGrantUnavailable
	}
	head, err := s.authority.store.CurrentPolicyHead(ctx, scope)
	if err != nil {
		if errors.Is(err, metadata.ErrNotFound) {
			return objGrantFailureOutput(commonv1.GrantFailure_NOT_AVAILABLE), ErrObjectGrantDenied
		}
		return objGrantFailureOutput(commonv1.GrantFailure_UNAVAILABLE), ErrObjectGrantUnavailable
	}
	if rev, err := s.authority.store.IsPolicyVersionRevoked(ctx, scope, head.Version); err != nil {
		return objGrantFailureOutput(commonv1.GrantFailure_UNAVAILABLE), ErrObjectGrantUnavailable
	} else if rev {
		return objGrantFailureOutput(commonv1.GrantFailure_RESTART_REQUIRED), ErrObjectGrantStale
	}
	repoEngine, pathEngine, err := s.authority.compileEngines(head.Snapshot)
	if err != nil {
		return objGrantFailureOutput(commonv1.GrantFailure_UNAVAILABLE), ErrObjectGrantUnavailable
	}
	viewID := computeEffectiveViewID(scope, claims.Principal, claims.Session, head.Version, head.Digest)

	switch ex := in.Exchange.(type) {
	case *commonv1.IssueObjectGrantsInput_Initial:
		return s.handleInitialRead(ctx, scope, actor, claims, repoBytes, in.Context.RequestId, audience, in.ExpectedPolicyVersion, ex.Initial, nowMs, head, viewID, repoEngine, pathEngine)
	case *commonv1.IssueObjectGrantsInput_Renew:
		if in.ExpectedPolicyVersion != nil {
			// Initial expectation must be absent on renewal (grants.md).
			return objGrantFailureOutput(commonv1.GrantFailure_INVALID_INPUT), ErrObjectGrantInvalid
		}
		return s.handleRenewRead(ctx, scope, actor, claims, in.Context.RequestId, audience, ex.Renew, nowMs, head, viewID, repoEngine, pathEngine)
	default:
		return objGrantFailureOutput(commonv1.GrantFailure_INVALID_INPUT), ErrObjectGrantInvalid
	}
}

func objGrantParseSelections(rawSels []*commonv1.ReadSelection) ([]objGrantNormalizedSelection, error) {
	if len(rawSels) == 0 || len(rawSels) > MaxObjectGrantBatchItems {
		return nil, ErrObjectGrantInvalid
	}
	normSels := make([]objGrantNormalizedSelection, len(rawSels))
	seenScopes := make(map[string]struct{}, len(rawSels))
	for i, rs := range rawSels {
		norm, err := objGrantNormalizeSelection(rs)
		if err != nil {
			return nil, err
		}
		if _, dup := seenScopes[norm.scopeKey]; dup {
			return nil, ErrObjectGrantInvalid
		}
		seenScopes[norm.scopeKey] = struct{}{}
		normSels[i] = norm
	}
	return normSels, nil
}

func (s *ObjectGrantService) handleInitialRead(
	ctx context.Context,
	scope RepositoryScope,
	actor VerifiedSession,
	claims SessionClaims,
	repoBytes [16]byte,
	reqID []byte,
	audience string,
	expPolicy *uint64,
	initReq *commonv1.InitialRead,
	nowMs int64,
	head PolicyVersionRecord,
	viewID [32]byte,
	repoEngine *RepositoryPolicyEngine,
	pathEngine *PathPolicyEngine,
) (*commonv1.IssueObjectGrantsOutput, error) {
	if initReq == nil || initReq.RequestedLogicalByteBudget == nil ||
		len(initReq.IdempotencyKey) < 16 || len(initReq.IdempotencyKey) > 128 {
		return objGrantFailureOutput(commonv1.GrantFailure_INVALID_INPUT), ErrObjectGrantInvalid
	}
	reqBudget := *initReq.RequestedLogicalByteBudget
	if reqBudget > MaxObjectGrantByteBudget {
		return objGrantFailureOutput(commonv1.GrantFailure_INVALID_INPUT), ErrObjectGrantInvalid
	}
	normSels, err := objGrantParseSelections(initReq.Selection)
	if err != nil {
		return objGrantFailureOutput(commonv1.GrantFailure_INVALID_INPUT), err
	}
	if expPolicy != nil && *expPolicy != head.Version {
		return objGrantFailureOutput(commonv1.GrantFailure_RESTART_REQUIRED), ErrObjectGrantStale
	}

	reqDigest := objGrantCanonicalSelectionDigest(audience, reqBudget, normSels)
	idemKey := objGrantIdemKey{
		scope:     scope,
		principal: claims.Principal,
		sessionID: claims.Session,
		key:       string(initReq.IdempotencyKey),
	}

	// Check idempotency state.
	s.mu.Lock()
	if existing, ok := s.idempotency[idemKey]; ok {
		if existing.requestDigest != reqDigest {
			s.mu.Unlock()
			return objGrantFailureOutput(commonv1.GrantFailure_CONFLICT), ErrObjectGrantConflict
		}
		st, found := s.streams[existing.streamID]
		if !found || nowMs >= st.expiresAtMillis {
			s.mu.Unlock()
			return objGrantFailureOutput(commonv1.GrantFailure_RESTART_REQUIRED), ErrObjectGrantStale
		}
		if st.policyVersion != head.Version || st.policyDigest != head.Digest || st.effectiveViewID != viewID {
			s.mu.Unlock()
			return objGrantFailureOutput(commonv1.GrantFailure_RESTART_REQUIRED), ErrObjectGrantStale
		}
		s.mu.Unlock()
		return s.mintOutcomesForStream(ctx, scope, actor, claims, reqID, audience, head, st)
	}
	actorKey := objGrantActorSessionKey{scope: scope, principal: claims.Principal, sessionID: claims.Session}
	if !s.hasCapacityForNewStreamLocked(nowMs, actorKey) {
		s.mu.Unlock()
		return objGrantFailureOutput(commonv1.GrantFailure_RESOURCE_EXHAUSTED), ErrObjectGrantExhausted
	}
	s.mu.Unlock()

	outcomes := make([]objGrantAuthorizedOutcome, len(normSels))
	for i, norm := range normSels {
		out, itemErr := s.verifyItemReachabilityAndSize(ctx, scope, claims, head, viewID, repoEngine, pathEngine, norm)
		if itemErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(itemErr, ErrObjectGrantStale) {
				return objGrantFailureOutput(commonv1.GrantFailure_RESTART_REQUIRED), ErrObjectGrantStale
			}
			if errors.Is(itemErr, ErrObjectGrantExhausted) {
				return objGrantFailureOutput(commonv1.GrantFailure_RESOURCE_EXHAUSTED), ErrObjectGrantExhausted
			}
			if errors.Is(itemErr, ErrObjectGrantUnavailable) {
				return objGrantFailureOutput(commonv1.GrantFailure_UNAVAILABLE), ErrObjectGrantUnavailable
			}
			return objGrantFailureOutput(commonv1.GrantFailure_INVALID_INPUT), itemErr
		}
		outcomes[i] = out
	}

	// Re-check policy head, revocation, and actor session after external lookups before committing stream state.
	if failOut, err := s.recheckPostProbePolicyAndSession(ctx, scope, actor, head); err != nil {
		return failOut, err
	}

	var streamID, batchBinding [32]byte
	if _, err := rand.Read(streamID[:]); err != nil {
		return objGrantFailureOutput(commonv1.GrantFailure_UNAVAILABLE), ErrObjectGrantUnavailable
	}
	if _, err := rand.Read(batchBinding[:]); err != nil {
		return objGrantFailureOutput(commonv1.GrantFailure_UNAVAILABLE), ErrObjectGrantUnavailable
	}

	streamExpMs := nowMs + s.cfg.MaxStreamLifetime.Milliseconds()
	if sessExpMs := claims.ExpiresAtUnix * 1000; sessExpMs < streamExpMs {
		streamExpMs = sessExpMs
	}
	if streamExpMs <= nowMs {
		return objGrantFailureOutput(commonv1.GrantFailure_RESTART_REQUIRED), ErrObjectGrantStale
	}
	authBudget := min(reqBudget, s.cfg.MaxByteBudget)
	sessionBinding := computePrincipalSessionBinding(scope, claims.Principal, claims.Session)

	st := &objGrantStreamState{
		streamID:          streamID,
		batchBinding:      batchBinding,
		scope:             scope,
		repoBytes:         repoBytes,
		principal:         claims.Principal,
		sessionID:         claims.Session,
		sessionBinding:    sessionBinding,
		policyVersion:     head.Version,
		policyDigest:      head.Digest,
		effectiveViewID:   viewID,
		expiresAtMillis:   streamExpMs,
		logicalByteBudget: authBudget,
		canonicalDigest:   objGrantCanonicalSelectionDigest("", 0, normSels),
		outcomes:          outcomes,
		originalWireSels:  objGrantCloneWireSelections(initReq.Selection),
	}

	s.mu.Lock()
	if existing, ok := s.idempotency[idemKey]; ok {
		if existing.requestDigest != reqDigest {
			s.mu.Unlock()
			return objGrantFailureOutput(commonv1.GrantFailure_CONFLICT), ErrObjectGrantConflict
		}
		prevSt, found := s.streams[existing.streamID]
		s.mu.Unlock()
		if !found || nowMs >= prevSt.expiresAtMillis || prevSt.policyVersion != head.Version || prevSt.policyDigest != head.Digest {
			return objGrantFailureOutput(commonv1.GrantFailure_RESTART_REQUIRED), ErrObjectGrantStale
		}
		return s.mintOutcomesForStream(ctx, scope, actor, claims, reqID, audience, head, prevSt)
	}
	if !s.hasCapacityForNewStreamLocked(nowMs, actorKey) {
		s.mu.Unlock()
		return objGrantFailureOutput(commonv1.GrantFailure_RESOURCE_EXHAUSTED), ErrObjectGrantExhausted
	}
	s.streams[streamID] = st
	s.actorIndex[actorKey] = append(s.actorIndex[actorKey], streamID)
	for len(s.idemOrder) >= s.cfg.MaxIdempotencyKeys {
		evict := s.idemOrder[0]
		s.idemOrder = s.idemOrder[1:]
		delete(s.idempotency, evict)
	}
	s.idempotency[idemKey] = objGrantIdemEntry{requestDigest: reqDigest, streamID: streamID}
	s.idemOrder = append(s.idemOrder, idemKey)
	s.mu.Unlock()

	out, mintErr := s.mintOutcomesForStream(ctx, scope, actor, claims, reqID, audience, head, st)
	if mintErr != nil {
		s.rollbackInitialStream(streamID, actorKey, idemKey)
		return out, mintErr
	}
	return out, nil
}

func (s *ObjectGrantService) handleRenewRead(
	ctx context.Context,
	scope RepositoryScope,
	actor VerifiedSession,
	claims SessionClaims,
	reqID []byte,
	audience string,
	renew *commonv1.RenewRead,
	nowMs int64,
	head PolicyVersionRecord,
	viewID [32]byte,
	repoEngine *RepositoryPolicyEngine,
	pathEngine *PathPolicyEngine,
) (*commonv1.IssueObjectGrantsOutput, error) {
	if renew == nil || len(renew.StreamSessionId) != 32 || len(renew.BatchBinding) != 32 ||
		len(renew.EffectiveViewId) != 32 || renew.ExpectedPolicyVersion == nil {
		return objGrantFailureOutput(commonv1.GrantFailure_INVALID_INPUT), ErrObjectGrantInvalid
	}
	normSels, err := objGrantParseSelections(renew.Selection)
	if err != nil {
		return objGrantFailureOutput(commonv1.GrantFailure_INVALID_INPUT), err
	}
	var streamID, batchBinding, reqViewID [32]byte
	copy(streamID[:], renew.StreamSessionId)
	copy(batchBinding[:], renew.BatchBinding)
	copy(reqViewID[:], renew.EffectiveViewId)

	s.mu.Lock()
	st, ok := s.streams[streamID]
	if !ok {
		s.mu.Unlock()
		return objGrantFailureOutput(commonv1.GrantFailure_NOT_AVAILABLE), ErrObjectGrantDenied
	}
	// Another principal/session/repo cannot distinguish existence.
	if st.scope != scope || st.principal != claims.Principal || st.sessionID != claims.Session {
		s.mu.Unlock()
		return objGrantFailureOutput(commonv1.GrantFailure_NOT_AVAILABLE), ErrObjectGrantDenied
	}
	if st.batchBinding != batchBinding || st.effectiveViewID != reqViewID {
		s.mu.Unlock()
		return objGrantFailureOutput(commonv1.GrantFailure_CONFLICT), ErrObjectGrantConflict
	}
	if nowMs >= st.expiresAtMillis ||
		*renew.ExpectedPolicyVersion != st.policyVersion ||
		st.policyVersion != head.Version ||
		st.policyDigest != head.Digest ||
		st.effectiveViewID != viewID {
		s.mu.Unlock()
		return objGrantFailureOutput(commonv1.GrantFailure_RESTART_REQUIRED), ErrObjectGrantStale
	}
	selDigest := objGrantCanonicalSelectionDigest("", 0, normSels)
	if selDigest != st.canonicalDigest {
		s.mu.Unlock()
		return objGrantFailureOutput(commonv1.GrantFailure_CONFLICT), ErrObjectGrantConflict
	}
	s.mu.Unlock()

	// Re-verify reachability and current permissions for every previously allowed item.
	for _, prev := range st.outcomes {
		if !prev.allowed {
			continue
		}
		curOut, itemErr := s.verifyItemReachabilityAndSize(ctx, scope, claims, head, viewID, repoEngine, pathEngine, prev.selection)
		if itemErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(itemErr, ErrObjectGrantUnavailable) {
				return objGrantFailureOutput(commonv1.GrantFailure_UNAVAILABLE), ErrObjectGrantUnavailable
			}
			if errors.Is(itemErr, ErrObjectGrantExhausted) {
				return objGrantFailureOutput(commonv1.GrantFailure_RESOURCE_EXHAUSTED), ErrObjectGrantExhausted
			}
			return objGrantFailureOutput(commonv1.GrantFailure_RESTART_REQUIRED), ErrObjectGrantStale
		}
		if !curOut.allowed || curOut.logicalPayloadBytes != prev.logicalPayloadBytes {
			return objGrantFailureOutput(commonv1.GrantFailure_RESTART_REQUIRED), ErrObjectGrantStale
		}
	}
	if failOut, err := s.recheckPostProbePolicyAndSession(ctx, scope, actor, head); err != nil {
		return failOut, err
	}

	return s.mintOutcomesForStream(ctx, scope, actor, claims, reqID, audience, head, st)
}

func (s *ObjectGrantService) recheckPostProbePolicyAndSession(
	ctx context.Context,
	scope RepositoryScope,
	actor VerifiedSession,
	expected PolicyVersionRecord,
) (*commonv1.IssueObjectGrantsOutput, error) {
	latestHead, err := s.authority.store.CurrentPolicyHead(ctx, scope)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return objGrantFailureOutput(commonv1.GrantFailure_UNAVAILABLE), ErrObjectGrantUnavailable
	}
	if latestHead.Version != expected.Version || latestHead.Digest != expected.Digest {
		return objGrantFailureOutput(commonv1.GrantFailure_RESTART_REQUIRED), ErrObjectGrantStale
	}
	revoked, err := s.authority.store.IsPolicyVersionRevoked(ctx, scope, latestHead.Version)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return objGrantFailureOutput(commonv1.GrantFailure_UNAVAILABLE), ErrObjectGrantUnavailable
	}
	if revoked {
		return objGrantFailureOutput(commonv1.GrantFailure_RESTART_REQUIRED), ErrObjectGrantStale
	}
	if err := s.authority.checkActorSession(ctx, scope, actor); err != nil {
		return nil, ErrUnauthenticated
	}
	return nil, nil
}

// VerifyObjectGrant enforces grants-v1 and security-v1 verification at serving
// boundaries: verifies Ed25519 signature, freshness via PolicyFreshnessGuard,
// principal/session/repo/view/audience/policy mirrors, ReadContext stream binding,
// and exact ReadScope equality (digest or unrelated tree/projection grants fail).
func (s *ObjectGrantService) VerifyObjectGrant(
	ctx context.Context,
	scope RepositoryScope,
	actor VerifiedSession,
	guard *PolicyFreshnessGuard,
	expectedAudience string,
	rc *commonv1.ReadContext,
	itemScope *commonv1.ReadScope,
	grant *commonv1.ObjectGrant,
) (VerifiedObjectGrant, error) {
	if s == nil || ctx == nil || guard == nil {
		return VerifiedObjectGrant{}, ErrObjectGrantInvalid
	}
	if err := ctx.Err(); err != nil {
		return VerifiedObjectGrant{}, err
	}
	if !repositoryScopeValid(scope) || !validAudience(expectedAudience) || rc == nil || itemScope == nil || grant == nil {
		return VerifiedObjectGrant{}, ErrObjectGrantInvalid
	}
	if err := s.authority.checkActorSession(ctx, scope, actor); err != nil {
		return VerifiedObjectGrant{}, ErrUnauthenticated
	}
	claims := actor.Claims()
	repoBytes := scopeRepoBytes(scope)
	expectedSessionBinding := computePrincipalSessionBinding(scope, claims.Principal, claims.Session)

	if grant.Version == nil || *grant.Version != commonv1.GrantVersion_GRANTS_V1 ||
		grant.Purpose == nil || *grant.Purpose != commonv1.GrantPurpose_READ ||
		grant.PolicyVersion == nil || grant.ExpiresUnixMillis == nil ||
		len(grant.OpaqueAuthorityToken) == 0 || len(grant.OpaqueAuthorityToken) > 4096 ||
		len(grant.ExactScopeBinding) != 32 ||
		len(grant.EffectiveViewId) != 32 ||
		len(grant.RepositoryId) != 16 ||
		len(grant.PrincipalSessionBinding) != 32 ||
		!validAudience(string(grant.Audience)) {
		return VerifiedObjectGrant{}, ErrObjectGrantInvalid
	}
	if !objGrantVerifyDiscovery(rc.Request, repoBytes) ||
		len(rc.StreamSessionId) != 32 || len(rc.BatchBinding) != 32 ||
		len(rc.EffectiveViewId) != 32 || rc.PolicyVersion == nil ||
		len(rc.PrincipalSessionBinding) != 32 || !validAudience(string(rc.Audience)) {
		return VerifiedObjectGrant{}, ErrObjectGrantInvalid
	}
	if string(grant.Audience) != expectedAudience || string(rc.Audience) != expectedAudience ||
		!bytes.Equal(grant.RepositoryId, repoBytes[:]) ||
		!bytes.Equal(grant.PrincipalSessionBinding, expectedSessionBinding[:]) ||
		!bytes.Equal(rc.PrincipalSessionBinding, expectedSessionBinding[:]) ||
		!bytes.Equal(grant.EffectiveViewId, rc.EffectiveViewId) ||
		*grant.PolicyVersion != *rc.PolicyVersion {
		return VerifiedObjectGrant{}, ErrObjectGrantDenied
	}

	tokHash := sha256.Sum256(grant.OpaqueAuthorityToken)
	s.mu.Lock()
	tokRec, found := s.tokenGrants[tokHash]
	st, streamOK := s.streams[tokRec.streamSessionID]
	s.mu.Unlock()
	if !found || !streamOK {
		return VerifiedObjectGrant{}, ErrObjectGrantDenied
	}
	if tokRec.grant.Audience != expectedAudience ||
		tokRec.grant.Scope != scope ||
		tokRec.sessionBinding != expectedSessionBinding ||
		!bytes.Equal(rc.StreamSessionId, tokRec.streamSessionID[:]) ||
		!bytes.Equal(rc.BatchBinding, tokRec.batchBinding[:]) ||
		!bytes.Equal(grant.ExactScopeBinding, tokRec.grant.ExactScopeBinding[:]) ||
		*grant.PolicyVersion != tokRec.grant.PolicyVersion ||
		*grant.ExpiresUnixMillis != tokRec.grant.ExpiresAtMillis ||
		!bytes.Equal(grant.EffectiveViewId, tokRec.grant.EffectiveViewID[:]) {
		return VerifiedObjectGrant{}, ErrObjectGrantDenied
	}
	pub, pubOK := s.authority.signerKey.Public().(ed25519.PublicKey)
	if !pubOK || !objGrantVerifyToken(pub, grant.OpaqueAuthorityToken, tokRec.grant, tokRec.streamSessionID, tokRec.batchBinding, tokRec.sessionBinding) {
		return VerifiedObjectGrant{}, ErrObjectGrantDenied
	}

	// Verify grant signature, freshness lease, revocations, and policy head via guard.
	dec, err := guard.VerifyGrant(ctx, tokRec.grant, GrantPurposeRead, claims.Principal, claims.Session)
	if err != nil {
		if errors.Is(err, ErrPolicyRestartRequired) || errors.Is(err, ErrPolicyStale) {
			return VerifiedObjectGrant{}, ErrObjectGrantStale
		}
		if errors.Is(err, ErrPolicyFreshnessUnavailable) {
			return VerifiedObjectGrant{}, ErrObjectGrantUnavailable
		}
		return VerifiedObjectGrant{}, ErrObjectGrantDenied
	}
	if !bytes.Equal(grant.EffectiveViewId, dec.EffectiveViewID[:]) {
		return VerifiedObjectGrant{}, ErrObjectGrantDenied
	}

	// Verify requested ReadScope matches the granted targetKind and targetID EXACTLY.
	wantKind, wantID, err := objGrantExtractScope(itemScope)
	if err != nil {
		return VerifiedObjectGrant{}, err
	}
	if tokRec.grant.TargetKind != wantKind || tokRec.grant.TargetID != wantID {
		return VerifiedObjectGrant{}, ErrObjectGrantDenied
	}

	// Verify active stream expiry and policy match.
	_, nowMs, err := readSafeClock(ctx, s.authority.clock)
	if err != nil {
		return VerifiedObjectGrant{}, ErrObjectGrantUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.principal != claims.Principal || st.sessionID != claims.Session || st.scope != scope {
		return VerifiedObjectGrant{}, ErrObjectGrantDenied
	}
	if nowMs >= st.expiresAtMillis || st.policyVersion != dec.PolicyVersion || st.policyDigest != dec.PolicyDigest {
		return VerifiedObjectGrant{}, ErrObjectGrantStale
	}
	rem := uint64(0)
	if st.logicalByteBudget > st.consumedBytes+st.reservedBytes {
		rem = st.logicalByteBudget - st.consumedBytes - st.reservedBytes
	}
	return VerifiedObjectGrant{
		Decision:        dec,
		StreamSessionID: tokRec.streamSessionID,
		BatchBinding:    tokRec.batchBinding,
		TargetKind:      tokRec.grant.TargetKind,
		TargetID:        tokRec.grant.TargetID,
		Audience:        tokRec.grant.Audience,
		RemainingBytes:  rem,
	}, nil
}

func objGrantExtractScope(scope *commonv1.ReadScope) (GrantTargetKind, [35]byte, error) {
	var zero [35]byte
	if scope == nil {
		return 0, zero, ErrObjectGrantInvalid
	}
	switch sc := scope.Identity.(type) {
	case *commonv1.ReadScope_Object:
		if sc.Object == nil || len(sc.Object.Tid) != model.TypedIDSize {
			return 0, zero, ErrObjectGrantInvalid
		}
		tid, err := model.ParseTypedID(sc.Object.Tid)
		if err != nil {
			return 0, zero, ErrObjectGrantInvalid
		}
		var id [35]byte
		copy(id[:], sc.Object.Tid)
		switch sc.Object.Kind {
		case commonv1.CanonicalKind_BLOB:
			if tid.Kind() != model.BlobKind {
				return 0, zero, ErrObjectGrantInvalid
			}
			return GrantTargetBlob, id, nil
		case commonv1.CanonicalKind_CHANGESET:
			if tid.Kind() != model.ChangesetKind {
				return 0, zero, ErrObjectGrantInvalid
			}
			return GrantTargetChangeset, id, nil
		default:
			return 0, zero, ErrObjectGrantInvalid
		}
	case *commonv1.ReadScope_ProjectionId:
		if len(sc.ProjectionId) != 32 {
			return 0, zero, ErrObjectGrantInvalid
		}
		var zero32 [32]byte
		if bytes.Equal(sc.ProjectionId, zero32[:]) {
			return 0, zero, ErrObjectGrantInvalid
		}
		var id [35]byte
		copy(id[:32], sc.ProjectionId)
		return GrantTargetProjection, id, nil
	default:
		return 0, zero, ErrObjectGrantInvalid
	}
}

// ReserveLogicalBytes atomically reserves payload bytes against the stream's
// shared budget across all audiences prior to reading object content.
func (s *ObjectGrantService) ReserveLogicalBytes(
	ctx context.Context,
	scope RepositoryScope,
	actor VerifiedSession,
	streamSessionID [32]byte,
	amount uint64,
) (*ObjectGrantLedgerReservation, error) {
	if s == nil || ctx == nil {
		return nil, ErrObjectGrantInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !repositoryScopeValid(scope) || amount > MaxObjectGrantByteBudget {
		return nil, ErrObjectGrantInvalid
	}
	if err := s.authority.checkActorSession(ctx, scope, actor); err != nil {
		return nil, ErrUnauthenticated
	}
	claims := actor.Claims()
	_, nowMs, err := readSafeClock(ctx, s.authority.clock)
	if err != nil {
		return nil, ErrObjectGrantUnavailable
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.streams[streamSessionID]
	if !ok || st.scope != scope || st.principal != claims.Principal || st.sessionID != claims.Session {
		return nil, ErrObjectGrantDenied
	}
	if nowMs >= st.expiresAtMillis {
		return nil, ErrObjectGrantStale
	}
	if st.consumedBytes+st.reservedBytes >= st.logicalByteBudget {
		return nil, ErrObjectGrantExhausted
	}
	avail := st.logicalByteBudget - st.consumedBytes - st.reservedBytes
	if amount > avail {
		return nil, ErrObjectGrantExhausted
	}
	st.reservedBytes += amount
	return &ObjectGrantLedgerReservation{
		svc:      s,
		streamID: streamSessionID,
		reserved: amount,
	}, nil
}

// CommitOrRelease debits actually exposed logical bytes (consumed bytes are
// never refunded) and releases any unused portion of the reservation.
func (r *ObjectGrantLedgerReservation) CommitOrRelease(exposedBytes uint64) error {
	if r == nil {
		return ErrObjectGrantInvalid
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finalized {
		return nil
	}
	if exposedBytes > r.reserved {
		return ErrObjectGrantInvalid
	}
	r.finalized = true

	r.svc.mu.Lock()
	defer r.svc.mu.Unlock()
	st, ok := r.svc.streams[r.streamID]
	if !ok {
		return nil
	}
	if st.reservedBytes >= r.reserved {
		st.reservedBytes -= r.reserved
	} else {
		st.reservedBytes = 0
	}
	st.consumedBytes += exposedBytes
	return nil
}

// ConsumedBytes returns the authoritative consumed byte snapshot for streamSessionID.
func (s *ObjectGrantService) ConsumedBytes(streamSessionID [32]byte) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.streams[streamSessionID]
	if !ok {
		return 0, false
	}
	return st.consumedBytes, true
}
