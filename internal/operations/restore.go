//go:build darwin || linux

// Package operations implements OPS-06 consistent metadata/object backup
// capture, isolated restore drills, reachability verification, and obsolete
// grant / missing-object promotion gating.
package operations

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"syscall"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/blob"
	"canopy.local/canopy/internal/storage/metadata"
	"canopy.local/canopy/internal/storage/objects"
)

var (
	ErrInvalidArgument   = errors.New("invalid backup/restore argument")
	ErrPermissionDenied  = errors.New("backup/restore permission denied")
	ErrNotFound          = errors.New("backup/restore entry not found")
	ErrMissingObject     = errors.New("reachable object missing")
	ErrCorruptData       = errors.New("corrupt backup/restore data")
	ErrObsoleteGrant     = errors.New("obsolete or revoked grant blocks promotion")
	ErrNotIsolated       = errors.New("restore target environment is not isolated")
	ErrPromotionBlocked  = errors.New("restored system promotion blocked")
	ErrResourceExhausted = errors.New("backup/restore resource limit exceeded")
	ErrUnavailable       = errors.New("backup/restore storage unavailable")
	ErrOutcomeUnknown    = errors.New("promotion outcome unknown")
)

type OperationKind string

const (
	OpCapture      OperationKind = "capture"
	OpRestoreDrill OperationKind = "restore_drill"
	OpPromote      OperationKind = "promote"
)

const (
	consistencyMagic = "CANOPY\x00CKPT\x00V1\x00"
	receiptMagic     = "CANOPY\x00RCPT\x00V1\x00"

	DefaultMaxRefs             = 1024
	DefaultMaxPublications     = 4096
	DefaultMaxDerived          = 4096
	DefaultMaxOutbox           = 4096
	DefaultMaxGrants           = 4096
	DefaultMaxReachableObjects = 16384
	DefaultMaxPayload          = 16 << 20
	DefaultMaxClockError       = int64(5)
)

// Limits caps metadata/graph/object work and payload sizes before decoding.
type Limits struct {
	MaxRefs               int
	MaxPublications       int
	MaxDerived            int
	MaxOutbox             int
	MaxGrants             int
	MaxReachableObjects   int
	MaxChangesetPayload   uint64
	MaxBlobPayload        uint64
	MaxEncodedPolicyBytes int
	MaxClockError         int64
}

// DefaultLimits returns conservative finite limits aligned with repository protocol caps.
func DefaultLimits() Limits {
	return Limits{
		MaxRefs:               DefaultMaxRefs,
		MaxPublications:       DefaultMaxPublications,
		MaxDerived:            DefaultMaxDerived,
		MaxOutbox:             DefaultMaxOutbox,
		MaxGrants:             DefaultMaxGrants,
		MaxReachableObjects:   DefaultMaxReachableObjects,
		MaxChangesetPayload:   DefaultMaxPayload,
		MaxBlobPayload:        DefaultMaxPayload,
		MaxEncodedPolicyBytes: authz.MaxPolicyEncoding,
		MaxClockError:         DefaultMaxClockError,
	}
}

func (l Limits) validate() error {
	if l.MaxRefs <= 0 || l.MaxPublications <= 0 || l.MaxDerived <= 0 ||
		l.MaxOutbox <= 0 || l.MaxGrants <= 0 || l.MaxReachableObjects <= 0 {
		return ErrInvalidArgument
	}
	if l.MaxChangesetPayload == 0 || l.MaxChangesetPayload > model.MaxChangesetPayload {
		return ErrInvalidArgument
	}
	if l.MaxBlobPayload > model.MaxBlobPayload {
		return ErrInvalidArgument
	}
	if l.MaxEncodedPolicyBytes < 0 || l.MaxEncodedPolicyBytes > authz.MaxPolicyEncoding {
		return ErrInvalidArgument
	}
	if l.MaxClockError < 0 {
		return ErrInvalidArgument
	}
	return nil
}

// Authorizer enforces caller authority before backup capture, restore drill, or promotion.
type Authorizer interface {
	Authorize(ctx context.Context, op OperationKind, repo [16]byte) error
}

// Clock returns trusted current Unix seconds for fail-closed grant expiry checks.
type Clock interface {
	NowUnix() int64
}

// GrantRecord captures an issued capability/session grant present in metadata at
// checkpoint time or discovered in restored metadata before promotion.
type GrantRecord struct {
	GrantID             string
	Repository          [16]byte
	Principal           authz.PrincipalID
	Session             [32]byte
	CredentialHash      [32]byte
	PolicyVersion       uint64
	PolicyDigest        [32]byte
	EffectiveViewDigest [32]byte
	NotBeforeUnix       int64
	ExpiresAtUnix       int64
	Revoked             bool
}

func (g GrantRecord) validate(repo [16]byte) error {
	if g.GrantID == "" || len(g.GrantID) > 256 || g.Repository != repo || g.ExpiresAtUnix <= g.NotBeforeUnix {
		return ErrCorruptData
	}
	if g.Principal.Issuer == "" || len(g.Principal.Issuer) > 512 ||
		g.Principal.Subject == "" || len(g.Principal.Subject) > 512 ||
		!validPrincipalClass(g.Principal.Class) {
		return ErrCorruptData
	}
	return nil
}

func validPrincipalClass(c authz.PrincipalClass) bool {
	switch c {
	case authz.Human, authz.BuildJob, authz.ModelWorker, authz.ServiceAccount:
		return true
	default:
		return false
	}
}

// MetadataSnapshot holds a repository-scoped point-in-time consistent metadata view.
type MetadataSnapshot struct {
	Repository         [16]byte
	CapturedAtUnix     int64
	PolicyVersion      uint64
	PolicyDigest       [32]byte
	EncodedPolicy      []byte
	Refs               map[string]metadata.RefValue
	Publications       []metadata.Publication
	Derived            []metadata.DerivedResult
	Outbox             []metadata.OutboxItem
	ActiveGrants       []GrantRecord
	ExplicitExtraBlobs []model.BlobID
}

// MetadataSource reads an authoritative consistency snapshot for backup capture.
type MetadataSource interface {
	CaptureMetadata(ctx context.Context, repo [16]byte) (MetadataSnapshot, error)
}

// MetadataTarget installs restored metadata into an isolated environment and allows
// reading it back for independent verification prior to promotion.
type MetadataTarget interface {
	Environment() EnvironmentInfo
	RestoreMetadata(ctx context.Context, snapshot MetadataSnapshot) error
	InspectMetadata(ctx context.Context, repo [16]byte) (MetadataSnapshot, error)
}

// ObjectSource reads canonical v1 changesets and blobs for verification or copy.
type ObjectSource interface {
	GetChangeset(ctx context.Context, id model.ChangesetID, maxPayload uint64) (model.Changeset, error)
	OpenCanonicalBlob(ctx context.Context, id model.BlobID) (io.ReadCloser, error)
}

// ObjectTarget writes canonical v1 objects into an isolated environment and provides
// read access so post-restore reachability verification reads the restored store itself.
type ObjectTarget interface {
	ObjectSource
	Environment() EnvironmentInfo
	PutChangeset(ctx context.Context, id model.ChangesetID, canonical io.Reader) error
	PutBlob(ctx context.Context, id model.BlobID, declaredPayload uint64, canonicalFrame io.Reader) error
}

// PolicyFloor defines the minimum authoritative security state required to allow
// promotion of a restored system without re-admitting obsolete or revoked grants.
type PolicyFloor struct {
	Repository              [16]byte
	MinPolicyVersion        uint64
	HasPolicyDigest         bool
	PolicyDigest            [32]byte
	HasEffectiveViewDigest  bool
	EffectiveViewDigest     [32]byte
	RevokedGrantIDs         map[string]struct{}
	RevokedSessions         map[[32]byte]struct{}
	RevokedCredentialHashes map[[32]byte]struct{}
}

// PolicyFloorProvider resolves the live authoritative security floor and optionally
// performs additional policy/revocation validation on each restored grant.
type PolicyFloorProvider interface {
	CurrentPolicyFloor(ctx context.Context, repo [16]byte) (PolicyFloor, error)
}

// GrantValidator allows callers to plug in external IAM/revocation checks per grant.
type GrantValidator interface {
	ValidateGrant(ctx context.Context, repo [16]byte, grant GrantRecord, nowUnix int64, maxClockError int64) error
}

// EnvironmentInfo describes whether a restore target is an isolated staging
// workspace vs live production state.
type EnvironmentInfo struct {
	Name         string
	WorkspaceDir string
	IsLive       bool
}

// IsolationPolicy lists live source/production directories that an isolated restore
// workspace must never alias, share, or contain.
type IsolationPolicy struct {
	ForbiddenLivePaths []string
}

// Promoter performs the atomic cutover of a verified isolated restore into service.
// Unconfirmed cutover outcomes MUST return ErrOutcomeUnknown.
type Promoter interface {
	Promote(ctx context.Context, receipt *RestoreDrillReceipt) error
}

// ConsistencyPoint is a self-verifying, deterministic backup checkpoint binding
// metadata state, policy state, active grants, and the full reachable object graph.
type ConsistencyPoint struct {
	CheckpointID       string
	Repository         [16]byte
	CapturedAtUnix     int64
	PolicyVersion      uint64
	PolicyDigest       [32]byte
	EncodedPolicy      []byte
	Refs               map[string]metadata.RefValue
	Publications       []metadata.Publication
	Derived            []metadata.DerivedResult
	Outbox             []metadata.OutboxItem
	ActiveGrants       []GrantRecord
	RetainedChangesets []model.ChangesetID
	RetainedBlobs      []model.BlobID
	ManifestDigest     [32]byte
}

// RestoreDrillReceipt attests that an isolated restore succeeded and passed full
// reachability and obsolete-grant checks for a specific checkpoint and environment.
type RestoreDrillReceipt struct {
	CheckpointID       string
	Repository         [16]byte
	ManifestDigest     [32]byte
	EnvironmentName    string
	WorkspaceDir       string
	ObjectWorkspaceDir string
	VerifiedAtUnix     int64
	PolicyVersion      uint64
	PolicyDigest       [32]byte
	VerifiedChangesets int
	VerifiedBlobs      int
	VerifiedGrants     int
	ReceiptDigest      [32]byte
}

// PromotionResult reports an unambiguously completed promotion.
type PromotionResult struct {
	CheckpointID       string
	Repository         [16]byte
	EnvironmentName    string
	PromotedAtUnix     int64
	PolicyVersion      uint64
	VerifiedChangesets int
	VerifiedBlobs      int
}

// Coordinator orchestrates backup capture, isolated restore drills, and gated promotion.
type Coordinator struct {
	auth   Authorizer
	clock  Clock
	limits Limits
	extra  GrantValidator

	mu        sync.Mutex
	promoting map[[32]byte]bool
	promoted  map[[32]byte]bool
}

// NewCoordinator constructs a Coordinator with explicit authority, clock, and bounds.
func NewCoordinator(auth Authorizer, clock Clock, limits Limits, extra GrantValidator) (*Coordinator, error) {
	if nilDependency(auth) || nilDependency(clock) || limits.validate() != nil {
		return nil, ErrInvalidArgument
	}
	return &Coordinator{
		auth:      auth,
		clock:     clock,
		limits:    limits,
		extra:     extra,
		promoting: make(map[[32]byte]bool),
		promoted:  make(map[[32]byte]bool),
	}, nil
}

// CaptureConsistencyPoint authorizes the caller, captures a bounded metadata
// snapshot, verifies every reachable changeset and blob against canonical v1
// digests, and emits a digest-sealed ConsistencyPoint.
func (c *Coordinator) CaptureConsistencyPoint(
	ctx context.Context,
	checkpointID string,
	repo [16]byte,
	metaSrc MetadataSource,
	objSrc ObjectSource,
) (*ConsistencyPoint, error) {
	if err := c.validateDeps(ctx, metaSrc, objSrc); err != nil {
		return nil, err
	}
	if !validCheckpointID(checkpointID) {
		return nil, ErrInvalidArgument
	}
	if err := c.authorize(ctx, OpCapture, repo); err != nil {
		return nil, err
	}

	rawSnap, err := metaSrc.CaptureMetadata(ctx, repo)
	if err != nil {
		return nil, classifyStorageErr(err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	snap, err := cloneAndValidateSnapshot(rawSnap, repo, c.limits)
	if err != nil {
		return nil, err
	}

	graph, err := verifyReachableGraph(ctx, snap, objSrc, c.limits)
	if err != nil {
		return nil, err
	}

	pt := &ConsistencyPoint{
		CheckpointID:       checkpointID,
		Repository:         repo,
		CapturedAtUnix:     snap.CapturedAtUnix,
		PolicyVersion:      snap.PolicyVersion,
		PolicyDigest:       snap.PolicyDigest,
		EncodedPolicy:      snap.EncodedPolicy,
		Refs:               snap.Refs,
		Publications:       snap.Publications,
		Derived:            snap.Derived,
		Outbox:             snap.Outbox,
		ActiveGrants:       snap.ActiveGrants,
		RetainedChangesets: graph.changesets,
		RetainedBlobs:      graph.blobs,
	}
	pt.ManifestDigest = pt.computeDigest()
	return pt, nil
}

// RestoreIntoIsolated verifies the backup manifest, asserts strict target workspace
// isolation, writes metadata and all reachable objects into the isolated store,
// re-verifies reachability from the isolated target itself, and checks all grants
// against the authoritative policy floor before issuing a RestoreDrillReceipt.
func (c *Coordinator) RestoreIntoIsolated(
	ctx context.Context,
	point *ConsistencyPoint,
	metaTarget MetadataTarget,
	objTarget ObjectTarget,
	objSrc ObjectSource,
	floorProvider PolicyFloorProvider,
	isolation IsolationPolicy,
) (*RestoreDrillReceipt, error) {
	if err := c.validateDeps(ctx, metaTarget, objTarget, objSrc, floorProvider); err != nil {
		return nil, err
	}
	if point == nil {
		return nil, ErrInvalidArgument
	}
	if err := c.authorize(ctx, OpRestoreDrill, point.Repository); err != nil {
		return nil, err
	}
	if err := point.Verify(c.limits); err != nil {
		return nil, errors.Join(ErrPromotionBlocked, err)
	}

	env, objRoot, err := validateIsolatedEnvironment(metaTarget.Environment(), objTarget.Environment(), isolation)
	if err != nil {
		return nil, errors.Join(ErrPromotionBlocked, err)
	}

	if err := copyObjectsToTarget(ctx, point, objSrc, objTarget, c.limits); err != nil {
		return nil, errors.Join(ErrPromotionBlocked, err)
	}
	if err := metaTarget.RestoreMetadata(ctx, point.snapshot()); err != nil {
		return nil, errors.Join(ErrPromotionBlocked, classifyStorageErr(err))
	}

	verified, err := c.verifyRestoredState(ctx, point, metaTarget, objTarget, floorProvider)
	if err != nil {
		return nil, errors.Join(ErrPromotionBlocked, err)
	}

	receipt := &RestoreDrillReceipt{
		CheckpointID:       point.CheckpointID,
		Repository:         point.Repository,
		ManifestDigest:     point.ManifestDigest,
		EnvironmentName:    env.Name,
		WorkspaceDir:       env.WorkspaceDir,
		ObjectWorkspaceDir: objRoot,
		VerifiedAtUnix:     c.clock.NowUnix(),
		PolicyVersion:      verified.policyVersion,
		PolicyDigest:       verified.policyDigest,
		VerifiedChangesets: verified.changesets,
		VerifiedBlobs:      verified.blobs,
		VerifiedGrants:     verified.grants,
	}
	receipt.ReceiptDigest = receipt.computeDigest()
	return receipt, nil
}

// Promote re-authorizes, re-validates receipt integrity, isolation, post-restore
// object reachability, and current obsolete-grant / revocation policy floor right
// before invoking promoter. Missing objects or obsolete grants block promotion.
func (c *Coordinator) Promote(
	ctx context.Context,
	receipt *RestoreDrillReceipt,
	point *ConsistencyPoint,
	metaTarget MetadataTarget,
	objTarget ObjectTarget,
	floorProvider PolicyFloorProvider,
	isolation IsolationPolicy,
	promoter Promoter,
) (PromotionResult, error) {
	if err := c.validateDeps(ctx, metaTarget, objTarget, floorProvider, promoter); err != nil {
		return PromotionResult{}, err
	}
	if receipt == nil || point == nil {
		return PromotionResult{}, ErrInvalidArgument
	}
	if err := c.authorize(ctx, OpPromote, point.Repository); err != nil {
		return PromotionResult{}, err
	}
	if err := receipt.Verify(); err != nil {
		return PromotionResult{}, errors.Join(ErrPromotionBlocked, err)
	}
	if err := point.Verify(c.limits); err != nil {
		return PromotionResult{}, errors.Join(ErrPromotionBlocked, err)
	}
	if receipt.CheckpointID != point.CheckpointID ||
		receipt.Repository != point.Repository ||
		receipt.ManifestDigest != point.ManifestDigest {
		return PromotionResult{}, errors.Join(ErrPromotionBlocked, ErrCorruptData)
	}

	env, err := validateEnvironmentBinding(metaTarget.Environment(), objTarget.Environment(), receipt.WorkspaceDir, receipt.ObjectWorkspaceDir, isolation)
	if err != nil {
		return PromotionResult{}, errors.Join(ErrPromotionBlocked, err)
	}

	c.mu.Lock()
	if c.promoted[receipt.ReceiptDigest] || c.promoting[receipt.ReceiptDigest] {
		c.mu.Unlock()
		return PromotionResult{}, errors.Join(ErrPromotionBlocked, ErrInvalidArgument)
	}
	c.promoting[receipt.ReceiptDigest] = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.promoting, receipt.ReceiptDigest)
		c.mu.Unlock()
	}()

	verified, err := c.verifyRestoredState(ctx, point, metaTarget, objTarget, floorProvider)
	if err != nil {
		return PromotionResult{}, errors.Join(ErrPromotionBlocked, err)
	}

	clonedReceipt := *receipt
	if err := promoter.Promote(ctx, &clonedReceipt); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return PromotionResult{}, errors.Join(ErrPromotionBlocked, ErrOutcomeUnknown, err, ctxErr)
		}
		return PromotionResult{}, errors.Join(ErrPromotionBlocked, classifyPromoteErr(err))
	}
	if err := ctx.Err(); err != nil {
		return PromotionResult{}, errors.Join(ErrPromotionBlocked, ErrOutcomeUnknown, err)
	}

	c.mu.Lock()
	c.promoted[receipt.ReceiptDigest] = true
	c.mu.Unlock()

	return PromotionResult{
		CheckpointID:       point.CheckpointID,
		Repository:         point.Repository,
		EnvironmentName:    env.Name,
		PromotedAtUnix:     c.clock.NowUnix(),
		PolicyVersion:      verified.policyVersion,
		VerifiedChangesets: verified.changesets,
		VerifiedBlobs:      verified.blobs,
	}, nil
}

type verifiedSummary struct {
	policyVersion uint64
	policyDigest  [32]byte
	changesets    int
	blobs         int
	grants        int
}

func (c *Coordinator) verifyRestoredState(
	ctx context.Context,
	point *ConsistencyPoint,
	metaTarget MetadataTarget,
	objTarget ObjectTarget,
	floorProvider PolicyFloorProvider,
) (verifiedSummary, error) {
	restoredRaw, err := metaTarget.InspectMetadata(ctx, point.Repository)
	if err != nil {
		return verifiedSummary{}, classifyStorageErr(err)
	}
	restored, err := cloneAndValidateSnapshot(restoredRaw, point.Repository, c.limits)
	if err != nil {
		return verifiedSummary{}, err
	}
	if !snapshotsConsistent(point.snapshot(), restored) {
		return verifiedSummary{}, ErrCorruptData
	}

	graph, err := verifyReachableGraph(ctx, restored, objTarget, c.limits)
	if err != nil {
		return verifiedSummary{}, err
	}
	if err := verifyInventoryMatch(point.RetainedChangesets, graph.changesets, point.RetainedBlobs, graph.blobs); err != nil {
		return verifiedSummary{}, err
	}
	verifiedBlobs := make(map[model.BlobID]struct{}, len(graph.blobs))
	for _, bid := range graph.blobs {
		verifiedBlobs[bid] = struct{}{}
	}
	for _, bid := range point.RetainedBlobs {
		if _, done := verifiedBlobs[bid]; done {
			continue
		}
		if err := ctx.Err(); err != nil {
			return verifiedSummary{}, err
		}
		if err := verifyBlobFromSource(ctx, objTarget, bid, c.limits.MaxBlobPayload); err != nil {
			return verifiedSummary{}, err
		}
	}

	floor, err := floorProvider.CurrentPolicyFloor(ctx, point.Repository)
	if err != nil {
		return verifiedSummary{}, classifyStorageErr(err)
	}
	if err := ctx.Err(); err != nil {
		return verifiedSummary{}, err
	}
	if err := verifyPolicyAndGrants(ctx, restored, floor, c.clock.NowUnix(), c.limits.MaxClockError, c.extra); err != nil {
		return verifiedSummary{}, err
	}

	return verifiedSummary{
		policyVersion: restored.PolicyVersion,
		policyDigest:  restored.PolicyDigest,
		changesets:    len(graph.changesets),
		blobs:         len(graph.blobs),
		grants:        len(restored.ActiveGrants),
	}, nil
}

func (c *Coordinator) validateDeps(ctx context.Context, deps ...any) error {
	if c == nil || nilDependency(c.auth) || nilDependency(c.clock) || c.limits.validate() != nil {
		return ErrInvalidArgument
	}
	if ctx == nil {
		return ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, d := range deps {
		if nilDependency(d) {
			return ErrInvalidArgument
		}
	}
	return nil
}

func (c *Coordinator) authorize(ctx context.Context, op OperationKind, repo [16]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := c.auth.Authorize(ctx, op, repo)
	if cancel := ctx.Err(); cancel != nil {
		return cancel
	}
	if err != nil {
		return ErrPermissionDenied
	}
	return nil
}

// Verify checks digest sealing, structural consistency, policy snapshot integrity,
// and finite bounds of a ConsistencyPoint.
func (p *ConsistencyPoint) Verify(limits Limits) error {
	if p == nil || !validCheckpointID(p.CheckpointID) || limits.validate() != nil {
		return ErrInvalidArgument
	}
	if p.ManifestDigest == ([32]byte{}) || p.computeDigest() != p.ManifestDigest {
		return ErrCorruptData
	}
	snap, err := cloneAndValidateSnapshot(p.snapshot(), p.Repository, limits)
	if err != nil {
		return err
	}
	if len(p.RetainedChangesets) > limits.MaxReachableObjects || len(p.RetainedBlobs) > limits.MaxReachableObjects {
		return ErrResourceExhausted
	}
	for _, cid := range p.RetainedChangesets {
		if cid.Validate() != nil {
			return ErrCorruptData
		}
	}
	for _, bid := range p.RetainedBlobs {
		if bid.Validate() != nil {
			return ErrCorruptData
		}
	}
	_ = snap
	return nil
}

func (p *ConsistencyPoint) snapshot() MetadataSnapshot {
	return cloneSnapshot(MetadataSnapshot{
		Repository:     p.Repository,
		CapturedAtUnix: p.CapturedAtUnix,
		PolicyVersion:  p.PolicyVersion,
		PolicyDigest:   p.PolicyDigest,
		EncodedPolicy:  p.EncodedPolicy,
		Refs:           p.Refs,
		Publications:   p.Publications,
		Derived:        p.Derived,
		Outbox:         p.Outbox,
		ActiveGrants:   p.ActiveGrants,
	})
}

func (p *ConsistencyPoint) computeDigest() [32]byte {
	h := sha256.New()
	h.Write([]byte(consistencyMagic))
	writeStr := func(s string) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(s)))
		h.Write(l[:])
		h.Write([]byte(s))
	}
	writeBytes := func(b []byte) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(b)))
		h.Write(l[:])
		h.Write(b)
	}
	writeU64 := func(v uint64) {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], v)
		h.Write(b[:])
	}
	writeU32 := func(v uint32) {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], v)
		h.Write(b[:])
	}

	writeStr(p.CheckpointID)
	h.Write(p.Repository[:])
	writeU64(uint64(p.CapturedAtUnix))
	writeU64(p.PolicyVersion)
	h.Write(p.PolicyDigest[:])
	writeBytes(p.EncodedPolicy)

	refNames := make([]string, 0, len(p.Refs))
	for name := range p.Refs {
		refNames = append(refNames, name)
	}
	sort.Strings(refNames)
	writeU32(uint32(len(refNames)))
	for _, name := range refNames {
		v := p.Refs[name]
		writeStr(name)
		raw, _ := v.Target.TypedID().MarshalBinary()
		h.Write(raw)
		writeU64(v.Generation)
	}

	pubs := append([]metadata.Publication(nil), p.Publications...)
	sort.Slice(pubs, func(i, j int) bool {
		if pubs[i].ID != pubs[j].ID {
			return pubs[i].ID < pubs[j].ID
		}
		if pubs[i].Event != pubs[j].Event {
			return pubs[i].Event < pubs[j].Event
		}
		return changesetLess(pubs[i].Changeset, pubs[j].Changeset)
	})
	writeU32(uint32(len(pubs)))
	for _, pub := range pubs {
		h.Write(pub.Repository[:])
		raw, _ := pub.Changeset.TypedID().MarshalBinary()
		h.Write(raw)
		writeStr(string(pub.ID))
		writeStr(string(pub.Event))
	}

	derived := append([]metadata.DerivedResult(nil), p.Derived...)
	sort.Slice(derived, func(i, j int) bool {
		if derived[i].Identity.Kind != derived[j].Identity.Kind {
			return derived[i].Identity.Kind < derived[j].Identity.Kind
		}
		if derived[i].Identity.Version != derived[j].Identity.Version {
			return derived[i].Identity.Version < derived[j].Identity.Version
		}
		return changesetLess(derived[i].Identity.Changeset, derived[j].Identity.Changeset)
	})
	writeU32(uint32(len(derived)))
	for _, d := range derived {
		h.Write(d.Identity.Repository[:])
		raw, _ := d.Identity.Changeset.TypedID().MarshalBinary()
		h.Write(raw)
		writeStr(d.Identity.Kind)
		writeU32(d.Identity.Version)
		h.Write(d.Value.Bytes())
	}

	outbox := append([]metadata.OutboxItem(nil), p.Outbox...)
	sort.Slice(outbox, func(i, j int) bool {
		return outbox[i].ID < outbox[j].ID
	})
	writeU32(uint32(len(outbox)))
	for _, o := range outbox {
		writeStr(string(o.ID))
		h.Write(o.Publication.Repository[:])
		raw, _ := o.Publication.Changeset.TypedID().MarshalBinary()
		h.Write(raw)
		writeStr(string(o.Publication.ID))
		writeStr(string(o.Publication.Event))
	}

	grants := append([]GrantRecord(nil), p.ActiveGrants...)
	sort.Slice(grants, func(i, j int) bool {
		return grants[i].GrantID < grants[j].GrantID
	})
	writeU32(uint32(len(grants)))
	for _, g := range grants {
		writeStr(g.GrantID)
		h.Write(g.Repository[:])
		writeStr(g.Principal.Issuer)
		writeStr(g.Principal.Subject)
		writeStr(string(g.Principal.Class))
		h.Write(g.Session[:])
		h.Write(g.CredentialHash[:])
		writeU64(g.PolicyVersion)
		h.Write(g.PolicyDigest[:])
		h.Write(g.EffectiveViewDigest[:])
		writeU64(uint64(g.NotBeforeUnix))
		writeU64(uint64(g.ExpiresAtUnix))
		if g.Revoked {
			h.Write([]byte{1})
		} else {
			h.Write([]byte{0})
		}
	}

	cids := append([]model.ChangesetID(nil), p.RetainedChangesets...)
	sort.Slice(cids, func(i, j int) bool { return changesetLess(cids[i], cids[j]) })
	writeU32(uint32(len(cids)))
	for _, cid := range cids {
		raw, _ := cid.TypedID().MarshalBinary()
		h.Write(raw)
	}

	bids := append([]model.BlobID(nil), p.RetainedBlobs...)
	sort.Slice(bids, func(i, j int) bool { return blobLess(bids[i], bids[j]) })
	writeU32(uint32(len(bids)))
	for _, bid := range bids {
		raw, _ := bid.TypedID().MarshalBinary()
		h.Write(raw)
	}

	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Verify ensures a RestoreDrillReceipt has not been tampered with or zero-constructed.
func (r *RestoreDrillReceipt) Verify() error {
	if r == nil || !validCheckpointID(r.CheckpointID) || r.EnvironmentName == "" || r.WorkspaceDir == "" || r.ObjectWorkspaceDir == "" {
		return ErrInvalidArgument
	}
	if r.ManifestDigest == ([32]byte{}) || r.ReceiptDigest == ([32]byte{}) ||
		r.VerifiedChangesets < 0 || r.VerifiedBlobs < 0 || r.VerifiedGrants < 0 {
		return ErrCorruptData
	}
	if r.computeDigest() != r.ReceiptDigest {
		return ErrCorruptData
	}
	return nil
}

func (r *RestoreDrillReceipt) computeDigest() [32]byte {
	h := sha256.New()
	h.Write([]byte(receiptMagic))
	writeStr := func(s string) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(s)))
		h.Write(l[:])
		h.Write([]byte(s))
	}
	writeU64 := func(v uint64) {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], v)
		h.Write(b[:])
	}
	writeStr(r.CheckpointID)
	h.Write(r.Repository[:])
	h.Write(r.ManifestDigest[:])
	writeStr(r.EnvironmentName)
	writeStr(r.WorkspaceDir)
	writeStr(r.ObjectWorkspaceDir)
	writeU64(uint64(r.VerifiedAtUnix))
	writeU64(r.PolicyVersion)
	h.Write(r.PolicyDigest[:])
	writeU64(uint64(r.VerifiedChangesets))
	writeU64(uint64(r.VerifiedBlobs))
	writeU64(uint64(r.VerifiedGrants))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

type reachableGraph struct {
	changesets []model.ChangesetID
	blobs      []model.BlobID
}

func verifyReachableGraph(ctx context.Context, snap MetadataSnapshot, src ObjectSource, limits Limits) (reachableGraph, error) {
	seenCS := make(map[model.ChangesetID]struct{})
	seenBlob := make(map[model.BlobID]struct{})
	queue := make([]model.ChangesetID, 0, len(snap.Refs)+len(snap.Publications))

	published := make(map[model.ChangesetID]struct{}, len(snap.Publications))
	for _, pub := range snap.Publications {
		published[pub.Changeset] = struct{}{}
	}

	enqueueCS := func(id model.ChangesetID) error {
		if _, ok := seenCS[id]; ok {
			return nil
		}
		if len(seenCS) >= limits.MaxReachableObjects {
			return ErrResourceExhausted
		}
		seenCS[id] = struct{}{}
		queue = append(queue, id)
		return nil
	}

	// Refs must point to published changesets.
	for name, ref := range snap.Refs {
		if name == "" || ref.Target.Validate() != nil {
			return reachableGraph{}, ErrCorruptData
		}
		if _, ok := published[ref.Target]; !ok {
			return reachableGraph{}, ErrCorruptData
		}
		if err := enqueueCS(ref.Target); err != nil {
			return reachableGraph{}, err
		}
	}
	for _, pub := range snap.Publications {
		if err := enqueueCS(pub.Changeset); err != nil {
			return reachableGraph{}, err
		}
	}
	for _, d := range snap.Derived {
		if _, ok := published[d.Identity.Changeset]; !ok {
			return reachableGraph{}, ErrCorruptData
		}
		if err := enqueueCS(d.Identity.Changeset); err != nil {
			return reachableGraph{}, err
		}
	}
	for _, o := range snap.Outbox {
		if _, ok := published[o.Publication.Changeset]; !ok {
			return reachableGraph{}, ErrCorruptData
		}
		if err := enqueueCS(o.Publication.Changeset); err != nil {
			return reachableGraph{}, err
		}
	}
	for _, bid := range snap.ExplicitExtraBlobs {
		if bid.Validate() != nil {
			return reachableGraph{}, ErrCorruptData
		}
		if len(seenBlob) >= limits.MaxReachableObjects {
			return reachableGraph{}, ErrResourceExhausted
		}
		seenBlob[bid] = struct{}{}
	}

	for head := 0; head < len(queue); head++ {
		if err := ctx.Err(); err != nil {
			return reachableGraph{}, err
		}
		id := queue[head]
		cs, err := src.GetChangeset(ctx, id, limits.MaxChangesetPayload)
		if err != nil {
			return reachableGraph{}, classifyObjectErr(err)
		}
		if err := cs.Validate(); err != nil {
			return reachableGraph{}, errors.Join(ErrCorruptData, err)
		}
		gotID, err := model.HashChangeset(ctx, cs)
		if err != nil {
			return reachableGraph{}, errors.Join(ErrCorruptData, err)
		}
		if gotID != id {
			return reachableGraph{}, ErrCorruptData
		}
		body := cs.Snapshot()
		if body.RepoID != snap.Repository {
			return reachableGraph{}, ErrCorruptData
		}
		for _, parent := range body.Parents {
			if err := enqueueCS(parent); err != nil {
				return reachableGraph{}, err
			}
		}
		for _, op := range body.Operations {
			bid, hasTarget := op.Target()
			if !hasTarget {
				continue
			}
			if _, ok := seenBlob[bid]; !ok {
				if len(seenBlob) >= limits.MaxReachableObjects {
					return reachableGraph{}, ErrResourceExhausted
				}
				seenBlob[bid] = struct{}{}
			}
		}
	}

	blobs := make([]model.BlobID, 0, len(seenBlob))
	for bid := range seenBlob {
		blobs = append(blobs, bid)
	}
	sort.Slice(blobs, func(i, j int) bool { return blobLess(blobs[i], blobs[j]) })

	for _, bid := range blobs {
		if err := ctx.Err(); err != nil {
			return reachableGraph{}, err
		}
		if err := verifyBlobFromSource(ctx, src, bid, limits.MaxBlobPayload); err != nil {
			return reachableGraph{}, err
		}
	}

	changesets := make([]model.ChangesetID, 0, len(seenCS))
	for cid := range seenCS {
		changesets = append(changesets, cid)
	}
	sort.Slice(changesets, func(i, j int) bool { return changesetLess(changesets[i], changesets[j]) })
	return reachableGraph{changesets: changesets, blobs: blobs}, nil
}

func verifyBlobFromSource(ctx context.Context, src ObjectSource, id model.BlobID, maxPayload uint64) error {
	rc, err := src.OpenCanonicalBlob(ctx, id)
	if err != nil {
		return classifyObjectErr(err)
	}
	defer func() { _ = rc.Close() }()

	_, decErr := model.DecodeBlob(ctx, rc, id, io.Discard, maxPayload)
	if decErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return errors.Join(ErrCorruptData, decErr)
	}
	return nil
}

func copyObjectsToTarget(
	ctx context.Context,
	point *ConsistencyPoint,
	src ObjectSource,
	target ObjectTarget,
	limits Limits,
) error {
	for _, cid := range point.RetainedChangesets {
		if err := ctx.Err(); err != nil {
			return err
		}
		cs, err := src.GetChangeset(ctx, cid, limits.MaxChangesetPayload)
		if err != nil {
			return classifyObjectErr(err)
		}
		var buf bytes.Buffer
		if err := model.EncodeChangeset(ctx, &buf, cs); err != nil {
			return errors.Join(ErrCorruptData, err)
		}
		if err := target.PutChangeset(ctx, cid, &buf); err != nil {
			return classifyObjectErr(err)
		}
	}

	for _, bid := range point.RetainedBlobs {
		if err := ctx.Err(); err != nil {
			return err
		}
		rc, err := src.OpenCanonicalBlob(ctx, bid)
		if err != nil {
			return classifyObjectErr(err)
		}
		var hdr [22]byte
		_, readErr := io.ReadFull(rc, hdr[:])
		if readErr != nil {
			_ = rc.Close()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			return errors.Join(ErrCorruptData, readErr)
		}
		if string(hdr[:11]) != "CANOPY\x00OBJ\x00" {
			_ = rc.Close()
			return ErrCorruptData
		}
		declaredPayload := binary.BigEndian.Uint64(hdr[14:])
		if err := model.ValidateObjectHeader(
			binary.BigEndian.Uint16(hdr[11:13]),
			model.ObjectKind(hdr[13]),
			declaredPayload,
			bid.TypedID(),
		); err != nil || declaredPayload > limits.MaxBlobPayload {
			_ = rc.Close()
			return ErrCorruptData
		}
		frame := io.MultiReader(bytes.NewReader(hdr[:]), rc)
		putErr := target.PutBlob(ctx, bid, declaredPayload, frame)
		closeErr := rc.Close()
		if putErr != nil {
			return classifyObjectErr(putErr)
		}
		if closeErr != nil {
			return classifyObjectErr(closeErr)
		}
	}
	return nil
}

func verifyPolicyAndGrants(
	ctx context.Context,
	snap MetadataSnapshot,
	floor PolicyFloor,
	nowUnix int64,
	maxClockError int64,
	extra GrantValidator,
) error {
	if floor.Repository != snap.Repository {
		return ErrCorruptData
	}
	if snap.PolicyVersion < floor.MinPolicyVersion {
		return errors.Join(ErrObsoleteGrant, errors.New("restored policy version behind authoritative floor"))
	}
	if floor.HasPolicyDigest && snap.PolicyDigest != floor.PolicyDigest {
		return errors.Join(ErrObsoleteGrant, errors.New("restored policy digest does not match authoritative floor"))
	}

	if len(snap.EncodedPolicy) > 0 {
		decoded, err := authz.DecodePolicySnapshot(snap.EncodedPolicy)
		if err != nil {
			return errors.Join(ErrCorruptData, err)
		}
		if decoded.Repository.Version != snap.PolicyVersion {
			return ErrCorruptData
		}
		if sha256.Sum256(snap.EncodedPolicy) != snap.PolicyDigest {
			return ErrCorruptData
		}
	}

	for _, grant := range snap.ActiveGrants {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := verifySingleGrant(ctx, snap, grant, floor, nowUnix, maxClockError, extra); err != nil {
			return err
		}
	}
	return nil
}

func verifySingleGrant(
	ctx context.Context,
	snap MetadataSnapshot,
	grant GrantRecord,
	floor PolicyFloor,
	nowUnix int64,
	maxClockError int64,
	extra GrantValidator,
) error {
	if err := grant.validate(snap.Repository); err != nil {
		return err
	}
	if snap.PolicyVersion == 0 || snap.PolicyDigest == ([32]byte{}) {
		return ErrObsoleteGrant
	}
	if grant.Revoked {
		return ErrObsoleteGrant
	}
	if _, revoked := floor.RevokedGrantIDs[grant.GrantID]; revoked {
		return ErrObsoleteGrant
	}
	if _, revoked := floor.RevokedSessions[grant.Session]; revoked {
		return ErrObsoleteGrant
	}
	if _, revoked := floor.RevokedCredentialHashes[grant.CredentialHash]; revoked {
		return ErrObsoleteGrant
	}
	if grant.PolicyVersion < floor.MinPolicyVersion || grant.PolicyVersion != snap.PolicyVersion {
		return ErrObsoleteGrant
	}
	if grant.PolicyDigest != snap.PolicyDigest {
		return ErrObsoleteGrant
	}
	if floor.HasPolicyDigest && grant.PolicyDigest != floor.PolicyDigest {
		return ErrObsoleteGrant
	}
	if floor.HasEffectiveViewDigest && grant.EffectiveViewDigest != floor.EffectiveViewDigest {
		return ErrObsoleteGrant
	}
	if nowUnix > math.MaxInt64-maxClockError || nowUnix < math.MinInt64+maxClockError {
		return ErrObsoleteGrant
	}
	if nowUnix+maxClockError >= grant.ExpiresAtUnix {
		return ErrObsoleteGrant
	}
	if nowUnix-maxClockError < grant.NotBeforeUnix {
		return ErrObsoleteGrant
	}
	if !nilDependency(extra) {
		if err := extra.ValidateGrant(ctx, snap.Repository, grant, nowUnix, maxClockError); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			return errors.Join(ErrObsoleteGrant, err)
		}
	}
	return nil
}

func validateIsolatedEnvironment(metaEnv, objEnv EnvironmentInfo, isolation IsolationPolicy) (EnvironmentInfo, string, error) {
	if metaEnv.IsLive || objEnv.IsLive {
		return EnvironmentInfo{}, "", ErrNotIsolated
	}
	if metaEnv.Name == "" || objEnv.Name == "" || metaEnv.Name != objEnv.Name {
		return EnvironmentInfo{}, "", ErrNotIsolated
	}
	metaRoot, err := validatePrivateEmptyDir(metaEnv.WorkspaceDir, true)
	if err != nil {
		return EnvironmentInfo{}, "", err
	}
	objRoot, err := validatePrivateEmptyDir(objEnv.WorkspaceDir, false)
	if err != nil {
		return EnvironmentInfo{}, "", err
	}
	if err := checkNoLiveOverlap(metaRoot, isolation.ForbiddenLivePaths); err != nil {
		return EnvironmentInfo{}, "", err
	}
	if err := checkNoLiveOverlap(objRoot, isolation.ForbiddenLivePaths); err != nil {
		return EnvironmentInfo{}, "", err
	}
	return EnvironmentInfo{
		Name:         metaEnv.Name,
		WorkspaceDir: metaRoot,
		IsLive:       false,
	}, objRoot, nil
}

func validateEnvironmentBinding(metaEnv, objEnv EnvironmentInfo, expectedMetaWorkspace, expectedObjWorkspace string, isolation IsolationPolicy) (EnvironmentInfo, error) {
	if metaEnv.IsLive || objEnv.IsLive {
		return EnvironmentInfo{}, ErrNotIsolated
	}
	if metaEnv.Name == "" || metaEnv.Name != objEnv.Name {
		return EnvironmentInfo{}, ErrNotIsolated
	}
	metaRoot, err := validatePrivateEmptyDir(metaEnv.WorkspaceDir, false)
	if err != nil {
		return EnvironmentInfo{}, err
	}
	objRoot, err := validatePrivateEmptyDir(objEnv.WorkspaceDir, false)
	if err != nil {
		return EnvironmentInfo{}, err
	}
	if metaRoot != expectedMetaWorkspace || objRoot != expectedObjWorkspace {
		return EnvironmentInfo{}, ErrNotIsolated
	}
	if err := checkNoLiveOverlap(metaRoot, isolation.ForbiddenLivePaths); err != nil {
		return EnvironmentInfo{}, err
	}
	if err := checkNoLiveOverlap(objRoot, isolation.ForbiddenLivePaths); err != nil {
		return EnvironmentInfo{}, err
	}
	return EnvironmentInfo{
		Name:         metaEnv.Name,
		WorkspaceDir: metaRoot,
		IsLive:       false,
	}, nil
}

func validatePrivateEmptyDir(path string, requireEmpty bool) (string, error) {
	if path == "" {
		return "", ErrNotIsolated
	}
	abs, err := filepath.Abs(filepath.Clean(path))
	if err != nil || abs == "/" {
		return "", ErrNotIsolated
	}
	eval, err := filepath.EvalSymlinks(abs)
	if err != nil || hasSymlinkAncestor(abs, eval) {
		return "", ErrNotIsolated
	}
	linfo, err := os.Lstat(abs)
	if err != nil {
		return "", ErrNotIsolated
	}
	if !secureStat(linfo, os.ModeDir|0700, true) {
		return "", ErrNotIsolated
	}
	f, err := os.OpenFile(abs, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return "", ErrNotIsolated
	}
	defer func() { _ = f.Close() }()

	finfo, err := f.Stat()
	if err != nil || !secureStat(finfo, os.ModeDir|0700, true) || !os.SameFile(linfo, finfo) {
		return "", ErrNotIsolated
	}
	if requireEmpty {
		entries, readErr := f.ReadDir(1)
		if readErr != io.EOF || len(entries) != 0 {
			return "", ErrNotIsolated
		}
	}
	return abs, nil
}

func hasSymlinkAncestor(absPath, evalPath string) bool {
	if absPath == evalPath {
		return false
	}
	// Allow Darwin /var -> /private/var and /tmp -> /private/tmp firmlinks only when
	// the system temp root itself resolves with the /private prefix.
	if tmpEval, err := filepath.EvalSymlinks("/tmp"); err == nil && tmpEval == "/private/tmp" {
		if strings.TrimPrefix(evalPath, "/private") == absPath {
			return false
		}
	}
	return true
}

func checkNoLiveOverlap(candidateAbs string, forbidden []string) error {
	candInfo, err := os.Lstat(candidateAbs)
	if err != nil {
		return ErrNotIsolated
	}
	candEval, err := filepath.EvalSymlinks(candidateAbs)
	if err != nil {
		return ErrNotIsolated
	}
	for _, raw := range forbidden {
		if raw == "" {
			continue
		}
		forbAbs, err := filepath.Abs(filepath.Clean(raw))
		if err != nil {
			return ErrNotIsolated
		}
		if pathOverlaps(candidateAbs, forbAbs) {
			return ErrNotIsolated
		}
		forbEval, err := resolveCanonicalPath(forbAbs)
		if err != nil {
			return ErrNotIsolated
		}
		if pathOverlaps(candEval, forbEval) {
			return ErrNotIsolated
		}
		if forbInfo, err := os.Lstat(forbAbs); err == nil && os.SameFile(candInfo, forbInfo) {
			return ErrNotIsolated
		}
		if forbEvalInfo, err := os.Lstat(forbEval); err == nil && os.SameFile(candInfo, forbEvalInfo) {
			return ErrNotIsolated
		}
	}
	return nil
}

// resolveCanonicalPath resolves symlinks along the longest existing ancestor so
// even nonexistent forbidden targets still canonicalize parent symlinks.
func resolveCanonicalPath(absPath string) (string, error) {
	resolved, err := filepath.EvalSymlinks(absPath)
	if err == nil {
		return resolved, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	cur := absPath
	var tail []string
	for {
		parent := filepath.Dir(cur)
		base := filepath.Base(cur)
		if parent == cur {
			return absPath, nil
		}
		tail = append(tail, base)
		cur = parent
		r, rErr := filepath.EvalSymlinks(cur)
		if rErr == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				r = filepath.Join(r, tail[i])
			}
			return r, nil
		}
		if !errors.Is(rErr, os.ErrNotExist) {
			return "", rErr
		}
	}
}

func pathOverlaps(a, b string) bool {
	if a == b {
		return true
	}
	if strings.HasPrefix(a, b+string(filepath.Separator)) {
		return true
	}
	if strings.HasPrefix(b, a+string(filepath.Separator)) {
		return true
	}
	return false
}

func cloneAndValidateSnapshot(in MetadataSnapshot, repo [16]byte, limits Limits) (MetadataSnapshot, error) {
	if in.Repository != repo {
		return MetadataSnapshot{}, ErrCorruptData
	}
	if len(in.Refs) > limits.MaxRefs ||
		len(in.Publications) > limits.MaxPublications ||
		len(in.Derived) > limits.MaxDerived ||
		len(in.Outbox) > limits.MaxOutbox ||
		len(in.ActiveGrants) > limits.MaxGrants ||
		len(in.EncodedPolicy) > limits.MaxEncodedPolicyBytes {
		return MetadataSnapshot{}, ErrResourceExhausted
	}
	if len(in.EncodedPolicy) > 0 {
		decoded, err := authz.DecodePolicySnapshot(in.EncodedPolicy)
		if err != nil {
			return MetadataSnapshot{}, errors.Join(ErrCorruptData, err)
		}
		if decoded.Repository.Version != in.PolicyVersion || sha256.Sum256(in.EncodedPolicy) != in.PolicyDigest {
			return MetadataSnapshot{}, ErrCorruptData
		}
	}

	out := cloneSnapshot(in)
	for name, ref := range out.Refs {
		if name == "" || len(name) > 4096 || ref.Target.Validate() != nil {
			return MetadataSnapshot{}, ErrCorruptData
		}
	}
	seenPub := make(map[metadata.EventID]metadata.Publication, len(out.Publications))
	for _, pub := range out.Publications {
		if pub.Repository != repo || pub.Changeset.Validate() != nil ||
			pub.ID == "" || len(pub.ID) > 4096 ||
			pub.Event == "" || len(pub.Event) > 4096 {
			return MetadataSnapshot{}, ErrCorruptData
		}
		if prev, exists := seenPub[pub.Event]; exists && prev != pub {
			return MetadataSnapshot{}, ErrCorruptData
		}
		seenPub[pub.Event] = pub
	}
	seenDerived := make(map[metadata.DerivedIdentity]struct{}, len(out.Derived))
	for _, d := range out.Derived {
		if d.Identity.Validate() != nil || len(d.Identity.Kind) > 256 ||
			d.Value.Validate() != nil || d.Identity.Repository != repo {
			return MetadataSnapshot{}, ErrCorruptData
		}
		if _, dup := seenDerived[d.Identity]; dup {
			return MetadataSnapshot{}, ErrCorruptData
		}
		seenDerived[d.Identity] = struct{}{}
	}
	seenOutbox := make(map[metadata.EventID]struct{}, len(out.Outbox))
	for _, o := range out.Outbox {
		if o.ID == "" || len(o.ID) > 4096 || o.ID != o.Publication.Event ||
			o.Publication.Repository != repo || o.Publication.Changeset.Validate() != nil ||
			o.Publication.ID == "" || len(o.Publication.ID) > 4096 {
			return MetadataSnapshot{}, ErrCorruptData
		}
		if _, dup := seenOutbox[o.ID]; dup {
			return MetadataSnapshot{}, ErrCorruptData
		}
		seenOutbox[o.ID] = struct{}{}
		pub, ok := seenPub[o.ID]
		if !ok || pub != o.Publication {
			return MetadataSnapshot{}, ErrCorruptData
		}
	}
	seenGrant := make(map[string]struct{}, len(out.ActiveGrants))
	for _, g := range out.ActiveGrants {
		if err := g.validate(repo); err != nil {
			return MetadataSnapshot{}, err
		}
		if _, dup := seenGrant[g.GrantID]; dup {
			return MetadataSnapshot{}, ErrCorruptData
		}
		seenGrant[g.GrantID] = struct{}{}
	}
	for _, bid := range out.ExplicitExtraBlobs {
		if bid.Validate() != nil {
			return MetadataSnapshot{}, ErrCorruptData
		}
	}
	return out, nil
}

func cloneSnapshot(in MetadataSnapshot) MetadataSnapshot {
	out := MetadataSnapshot{
		Repository:     in.Repository,
		CapturedAtUnix: in.CapturedAtUnix,
		PolicyVersion:  in.PolicyVersion,
		PolicyDigest:   in.PolicyDigest,
	}
	if in.EncodedPolicy != nil {
		out.EncodedPolicy = append([]byte(nil), in.EncodedPolicy...)
	}
	if in.Refs != nil {
		out.Refs = make(map[string]metadata.RefValue, len(in.Refs))
		for k, v := range in.Refs {
			out.Refs[k] = v
		}
	}
	if in.Publications != nil {
		out.Publications = append([]metadata.Publication(nil), in.Publications...)
	}
	if in.Derived != nil {
		out.Derived = append([]metadata.DerivedResult(nil), in.Derived...)
	}
	if in.Outbox != nil {
		out.Outbox = append([]metadata.OutboxItem(nil), in.Outbox...)
	}
	if in.ActiveGrants != nil {
		out.ActiveGrants = append([]GrantRecord(nil), in.ActiveGrants...)
	}
	if in.ExplicitExtraBlobs != nil {
		out.ExplicitExtraBlobs = append([]model.BlobID(nil), in.ExplicitExtraBlobs...)
	}
	return out
}

func snapshotsConsistent(expected, actual MetadataSnapshot) bool {
	a := ConsistencyPoint{
		CheckpointID:   "cmp",
		Repository:     expected.Repository,
		CapturedAtUnix: expected.CapturedAtUnix,
		PolicyVersion:  expected.PolicyVersion,
		PolicyDigest:   expected.PolicyDigest,
		EncodedPolicy:  expected.EncodedPolicy,
		Refs:           expected.Refs,
		Publications:   expected.Publications,
		Derived:        expected.Derived,
		Outbox:         expected.Outbox,
		ActiveGrants:   expected.ActiveGrants,
	}
	b := ConsistencyPoint{
		CheckpointID:   "cmp",
		Repository:     actual.Repository,
		CapturedAtUnix: actual.CapturedAtUnix,
		PolicyVersion:  actual.PolicyVersion,
		PolicyDigest:   actual.PolicyDigest,
		EncodedPolicy:  actual.EncodedPolicy,
		Refs:           actual.Refs,
		Publications:   actual.Publications,
		Derived:        actual.Derived,
		Outbox:         actual.Outbox,
		ActiveGrants:   actual.ActiveGrants,
	}
	return a.computeDigest() == b.computeDigest()
}

func verifyInventoryMatch(expCS, gotCS []model.ChangesetID, expBlobs, gotBlobs []model.BlobID) error {
	expCSSet := make(map[model.ChangesetID]struct{}, len(expCS))
	for _, id := range expCS {
		expCSSet[id] = struct{}{}
	}
	gotCSSet := make(map[model.ChangesetID]struct{}, len(gotCS))
	for _, id := range gotCS {
		gotCSSet[id] = struct{}{}
	}
	if len(expCSSet) != len(gotCSSet) {
		return ErrMissingObject
	}
	for id := range expCSSet {
		if _, ok := gotCSSet[id]; !ok {
			return ErrMissingObject
		}
	}

	expBlobSet := make(map[model.BlobID]struct{}, len(expBlobs))
	for _, id := range expBlobs {
		expBlobSet[id] = struct{}{}
	}
	gotBlobSet := make(map[model.BlobID]struct{}, len(gotBlobs))
	for _, id := range gotBlobs {
		gotBlobSet[id] = struct{}{}
	}
	for id := range gotBlobSet {
		if _, ok := expBlobSet[id]; !ok {
			return ErrCorruptData
		}
	}
	return nil
}

// SaveConsistencyPoint durably persists a sealed ConsistencyPoint inside a
// private 0700 directory using staging + fsync + O_NOFOLLOW + read-only 0400 semantics.
func SaveConsistencyPoint(ctx context.Context, archiveDir string, point *ConsistencyPoint, limits Limits) error {
	if ctx == nil || archiveDir == "" || point == nil {
		return ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := point.Verify(limits); err != nil {
		return err
	}
	dirPath, err := validatePrivateEmptyDir(archiveDir, false)
	if err != nil {
		return ErrUnavailable
	}
	dirFile, err := os.OpenFile(dirPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = dirFile.Close() }()
	root, err := os.OpenRoot(dirPath)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = root.Close() }()

	encoded := encodeConsistencyPoint(point)
	var tmpRand [16]byte
	if _, err := rand.Read(tmpRand[:]); err != nil {
		return ErrUnavailable
	}
	tmpName := "." + hex.EncodeToString(tmpRand[:]) + ".tmp"
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return ErrUnavailable
	}
	cleanup := true
	defer func() {
		if f != nil {
			_ = f.Close()
		}
		if cleanup {
			_ = root.Remove(tmpName)
		}
	}()

	if _, err := f.Write(encoded); err != nil {
		return ErrUnavailable
	}
	if err := f.Chmod(0400); err != nil {
		return ErrUnavailable
	}
	if err := f.Sync(); err != nil {
		return ErrUnavailable
	}
	if err := f.Close(); err != nil {
		f = nil
		return ErrUnavailable
	}
	f = nil

	finalName := checkpointFileName(point.CheckpointID)
	if err := root.Link(tmpName, finalName); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrInvalidArgument
		}
		return ErrUnavailable
	}
	if err := root.Remove(tmpName); err != nil {
		cleanup = false
		return ErrOutcomeUnknown
	}
	cleanup = false
	if err := dirFile.Sync(); err != nil {
		return ErrOutcomeUnknown
	}
	return nil
}

// LoadConsistencyPoint loads and verifies a persisted ConsistencyPoint.
func LoadConsistencyPoint(ctx context.Context, archiveDir string, checkpointID string, limits Limits) (*ConsistencyPoint, error) {
	if ctx == nil || archiveDir == "" || !validCheckpointID(checkpointID) || limits.validate() != nil {
		return nil, ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dirPath, err := validatePrivateEmptyDir(archiveDir, false)
	if err != nil {
		return nil, ErrUnavailable
	}
	root, err := os.OpenRoot(dirPath)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() { _ = root.Close() }()

	name := checkpointFileName(checkpointID)
	before, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil || !secureStat(before, 0400, false) {
		return nil, ErrCorruptData
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !secureStat(info, 0400, false) || !os.SameFile(before, info) {
		return nil, ErrCorruptData
	}
	maxBytes, err := maxArchiveSize(limits)
	if err != nil {
		return nil, ErrInvalidArgument
	}
	if info.Size() > maxBytes {
		return nil, ErrResourceExhausted
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, ErrUnavailable
	}
	if int64(len(raw)) > maxBytes {
		return nil, ErrResourceExhausted
	}
	pt, err := decodeConsistencyPoint(raw, limits)
	if err != nil {
		return nil, err
	}
	if pt.CheckpointID != checkpointID {
		return nil, ErrCorruptData
	}
	return pt, nil
}

func maxArchiveSize(limits Limits) (int64, error) {
	// Per-entry upper bound on canonical checkpoint frame bytes.
	total := uint64(len(consistencyMagic) + 256 + 16 + 8 + 8 + 32 + 4 + limits.MaxEncodedPolicyBytes + 32)
	addBound := func(count int, perEntry uint64) error {
		if count < 0 {
			return ErrInvalidArgument
		}
		c := uint64(count)
		if c > 0 && perEntry > (math.MaxInt64-total)/c {
			return ErrResourceExhausted
		}
		total += c * perEntry
		return nil
	}
	if err := addBound(limits.MaxRefs, 4+4096+model.TypedIDSize+8); err != nil {
		return 0, err
	}
	if err := addBound(limits.MaxPublications, 16+model.TypedIDSize+4+4096+4+4096); err != nil {
		return 0, err
	}
	if err := addBound(limits.MaxDerived, 16+model.TypedIDSize+4+256+4+39); err != nil {
		return 0, err
	}
	if err := addBound(limits.MaxOutbox, 4+4096+16+model.TypedIDSize+4+4096+4+4096); err != nil {
		return 0, err
	}
	if err := addBound(limits.MaxGrants, 4+256+16+4+512+4+512+4+64+32+32+8+32+32+8+8+1); err != nil {
		return 0, err
	}
	if err := addBound(limits.MaxReachableObjects, 2*model.TypedIDSize); err != nil {
		return 0, err
	}
	if total > math.MaxInt64-1 {
		return 0, ErrInvalidArgument
	}
	return int64(total), nil
}

// ChangesetStoreAdapter adapts *objects.Changesets to ObjectTarget/ObjectSource.
type ChangesetStoreAdapter struct {
	env   EnvironmentInfo
	store *objects.Changesets
	blobs *blob.Filesystem
}

// NewLocalObjectAdapter bridges concrete *objects.Changesets and *blob.Filesystem stores.
func NewLocalObjectAdapter(env EnvironmentInfo, cs *objects.Changesets, bs *blob.Filesystem) (*ChangesetStoreAdapter, error) {
	if env.Name == "" || env.WorkspaceDir == "" || cs == nil || bs == nil {
		return nil, ErrInvalidArgument
	}
	return &ChangesetStoreAdapter{env: env, store: cs, blobs: bs}, nil
}

func (a *ChangesetStoreAdapter) Environment() EnvironmentInfo { return a.env }

func (a *ChangesetStoreAdapter) GetChangeset(ctx context.Context, id model.ChangesetID, maxPayload uint64) (model.Changeset, error) {
	cs, err := a.store.Get(ctx, id)
	if err != nil {
		return model.Changeset{}, err
	}
	if maxPayload > 0 && cs.PayloadSize() > maxPayload {
		return model.Changeset{}, ErrResourceExhausted
	}
	return cs, nil
}

func (a *ChangesetStoreAdapter) OpenCanonicalBlob(ctx context.Context, id model.BlobID) (io.ReadCloser, error) {
	return a.blobs.OpenCanonical(ctx, id)
}

func (a *ChangesetStoreAdapter) PutChangeset(ctx context.Context, id model.ChangesetID, canonical io.Reader) error {
	_, err := a.store.Put(ctx, id, canonical)
	return err
}

func (a *ChangesetStoreAdapter) PutBlob(ctx context.Context, id model.BlobID, declaredPayload uint64, canonicalFrame io.Reader) error {
	_, err := a.blobs.Put(ctx, id, declaredPayload, canonicalFrame)
	return err
}

func checkpointFileName(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "ckpt-v1-" + hex.EncodeToString(sum[:])
}

func encodeConsistencyPoint(p *ConsistencyPoint) []byte {
	var b bytes.Buffer
	b.WriteString(consistencyMagic)
	writeStr := func(s string) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(s)))
		b.Write(l[:])
		b.WriteString(s)
	}
	writeBytes := func(raw []byte) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(raw)))
		b.Write(l[:])
		b.Write(raw)
	}
	writeU64 := func(v uint64) {
		var x [8]byte
		binary.BigEndian.PutUint64(x[:], v)
		b.Write(x[:])
	}
	writeU32 := func(v uint32) {
		var x [4]byte
		binary.BigEndian.PutUint32(x[:], v)
		b.Write(x[:])
	}

	writeStr(p.CheckpointID)
	b.Write(p.Repository[:])
	writeU64(uint64(p.CapturedAtUnix))
	writeU64(p.PolicyVersion)
	b.Write(p.PolicyDigest[:])
	writeBytes(p.EncodedPolicy)

	refNames := make([]string, 0, len(p.Refs))
	for name := range p.Refs {
		refNames = append(refNames, name)
	}
	sort.Strings(refNames)
	writeU32(uint32(len(refNames)))
	for _, name := range refNames {
		v := p.Refs[name]
		writeStr(name)
		raw, _ := v.Target.TypedID().MarshalBinary()
		b.Write(raw)
		writeU64(v.Generation)
	}

	writeU32(uint32(len(p.Publications)))
	for _, pub := range p.Publications {
		b.Write(pub.Repository[:])
		raw, _ := pub.Changeset.TypedID().MarshalBinary()
		b.Write(raw)
		writeStr(string(pub.ID))
		writeStr(string(pub.Event))
	}

	writeU32(uint32(len(p.Derived)))
	for _, d := range p.Derived {
		b.Write(d.Identity.Repository[:])
		raw, _ := d.Identity.Changeset.TypedID().MarshalBinary()
		b.Write(raw)
		writeStr(d.Identity.Kind)
		writeU32(d.Identity.Version)
		b.Write(d.Value.Bytes())
	}

	writeU32(uint32(len(p.Outbox)))
	for _, o := range p.Outbox {
		writeStr(string(o.ID))
		b.Write(o.Publication.Repository[:])
		raw, _ := o.Publication.Changeset.TypedID().MarshalBinary()
		b.Write(raw)
		writeStr(string(o.Publication.ID))
		writeStr(string(o.Publication.Event))
	}

	writeU32(uint32(len(p.ActiveGrants)))
	for _, g := range p.ActiveGrants {
		writeStr(g.GrantID)
		b.Write(g.Repository[:])
		writeStr(g.Principal.Issuer)
		writeStr(g.Principal.Subject)
		writeStr(string(g.Principal.Class))
		b.Write(g.Session[:])
		b.Write(g.CredentialHash[:])
		writeU64(g.PolicyVersion)
		b.Write(g.PolicyDigest[:])
		b.Write(g.EffectiveViewDigest[:])
		writeU64(uint64(g.NotBeforeUnix))
		writeU64(uint64(g.ExpiresAtUnix))
		if g.Revoked {
			b.WriteByte(1)
		} else {
			b.WriteByte(0)
		}
	}

	writeU32(uint32(len(p.RetainedChangesets)))
	for _, cid := range p.RetainedChangesets {
		raw, _ := cid.TypedID().MarshalBinary()
		b.Write(raw)
	}

	writeU32(uint32(len(p.RetainedBlobs)))
	for _, bid := range p.RetainedBlobs {
		raw, _ := bid.TypedID().MarshalBinary()
		b.Write(raw)
	}

	b.Write(p.ManifestDigest[:])
	return b.Bytes()
}

func decodeConsistencyPoint(raw []byte, limits Limits) (*ConsistencyPoint, error) {
	if len(raw) < len(consistencyMagic)+32 || string(raw[:len(consistencyMagic)]) != consistencyMagic {
		return nil, ErrCorruptData
	}
	pos := len(consistencyMagic)
	readBytes := func(n int) ([]byte, error) {
		if n < 0 || pos+n > len(raw) {
			return nil, ErrCorruptData
		}
		out := raw[pos : pos+n]
		pos += n
		return out, nil
	}
	readU32 := func() (uint32, error) {
		b, err := readBytes(4)
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint32(b), nil
	}
	readU64 := func() (uint64, error) {
		b, err := readBytes(8)
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint64(b), nil
	}
	readStr := func(max int) (string, error) {
		n, err := readU32()
		if err != nil || max < 0 || uint64(n) > uint64(max) {
			return "", ErrCorruptData
		}
		b, err := readBytes(int(n))
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	readCS := func() (model.ChangesetID, error) {
		b, err := readBytes(model.TypedIDSize)
		if err != nil {
			return model.ChangesetID{}, err
		}
		tid, err := model.ParseTypedID(b)
		if err != nil {
			return model.ChangesetID{}, ErrCorruptData
		}
		id, err := model.NewChangesetID(tid)
		if err != nil {
			return model.ChangesetID{}, ErrCorruptData
		}
		return id, nil
	}
	readBlob := func() (model.BlobID, error) {
		b, err := readBytes(model.TypedIDSize)
		if err != nil {
			return model.BlobID{}, err
		}
		tid, err := model.ParseTypedID(b)
		if err != nil {
			return model.BlobID{}, ErrCorruptData
		}
		id, err := model.NewBlobID(tid)
		if err != nil {
			return model.BlobID{}, ErrCorruptData
		}
		return id, nil
	}

	var err error
	pt := &ConsistencyPoint{}
	if pt.CheckpointID, err = readStr(256); err != nil {
		return nil, err
	}
	repoBytes, err := readBytes(16)
	if err != nil {
		return nil, err
	}
	copy(pt.Repository[:], repoBytes)
	capUnix, err := readU64()
	if err != nil {
		return nil, err
	}
	pt.CapturedAtUnix = int64(capUnix)
	if pt.PolicyVersion, err = readU64(); err != nil {
		return nil, err
	}
	pdBytes, err := readBytes(32)
	if err != nil {
		return nil, err
	}
	copy(pt.PolicyDigest[:], pdBytes)
	epLen, err := readU32()
	if err != nil || int(epLen) > limits.MaxEncodedPolicyBytes {
		return nil, ErrCorruptData
	}
	if epLen > 0 {
		epBytes, err := readBytes(int(epLen))
		if err != nil {
			return nil, err
		}
		pt.EncodedPolicy = append([]byte(nil), epBytes...)
	}

	refCount, err := readU32()
	if err != nil || int(refCount) > limits.MaxRefs {
		return nil, ErrCorruptData
	}
	pt.Refs = make(map[string]metadata.RefValue, refCount)
	for i := 0; i < int(refCount); i++ {
		name, err := readStr(4096)
		if err != nil {
			return nil, err
		}
		if _, dup := pt.Refs[name]; dup {
			return nil, ErrCorruptData
		}
		csID, err := readCS()
		if err != nil {
			return nil, err
		}
		gen, err := readU64()
		if err != nil {
			return nil, err
		}
		pt.Refs[name] = metadata.RefValue{Target: csID, Generation: gen}
	}

	pubCount, err := readU32()
	if err != nil || int(pubCount) > limits.MaxPublications {
		return nil, ErrCorruptData
	}
	pt.Publications = make([]metadata.Publication, pubCount)
	for i := 0; i < int(pubCount); i++ {
		rb, err := readBytes(16)
		if err != nil {
			return nil, err
		}
		copy(pt.Publications[i].Repository[:], rb)
		if pt.Publications[i].Changeset, err = readCS(); err != nil {
			return nil, err
		}
		pid, err := readStr(4096)
		if err != nil {
			return nil, err
		}
		eid, err := readStr(4096)
		if err != nil {
			return nil, err
		}
		pt.Publications[i].ID = metadata.PublicationID(pid)
		pt.Publications[i].Event = metadata.EventID(eid)
	}

	drvCount, err := readU32()
	if err != nil || int(drvCount) > limits.MaxDerived {
		return nil, ErrCorruptData
	}
	pt.Derived = make([]metadata.DerivedResult, drvCount)
	for i := 0; i < int(drvCount); i++ {
		rb, err := readBytes(16)
		if err != nil {
			return nil, err
		}
		copy(pt.Derived[i].Identity.Repository[:], rb)
		if pt.Derived[i].Identity.Changeset, err = readCS(); err != nil {
			return nil, err
		}
		if pt.Derived[i].Identity.Kind, err = readStr(256); err != nil {
			return nil, err
		}
		if pt.Derived[i].Identity.Version, err = readU32(); err != nil {
			return nil, err
		}
		vb, err := readBytes(39)
		if err != nil {
			return nil, err
		}
		val, err := metadata.NewDerivedValueID(vb)
		if err != nil {
			return nil, ErrCorruptData
		}
		pt.Derived[i].Value = val
	}

	outCount, err := readU32()
	if err != nil || int(outCount) > limits.MaxOutbox {
		return nil, ErrCorruptData
	}
	pt.Outbox = make([]metadata.OutboxItem, outCount)
	for i := 0; i < int(outCount); i++ {
		idStr, err := readStr(4096)
		if err != nil {
			return nil, err
		}
		pt.Outbox[i].ID = metadata.EventID(idStr)
		rb, err := readBytes(16)
		if err != nil {
			return nil, err
		}
		copy(pt.Outbox[i].Publication.Repository[:], rb)
		if pt.Outbox[i].Publication.Changeset, err = readCS(); err != nil {
			return nil, err
		}
		pid, err := readStr(4096)
		if err != nil {
			return nil, err
		}
		eid, err := readStr(4096)
		if err != nil {
			return nil, err
		}
		pt.Outbox[i].Publication.ID = metadata.PublicationID(pid)
		pt.Outbox[i].Publication.Event = metadata.EventID(eid)
	}

	grantCount, err := readU32()
	if err != nil || int(grantCount) > limits.MaxGrants {
		return nil, ErrCorruptData
	}
	pt.ActiveGrants = make([]GrantRecord, grantCount)
	for i := 0; i < int(grantCount); i++ {
		g := &pt.ActiveGrants[i]
		if g.GrantID, err = readStr(256); err != nil {
			return nil, err
		}
		rb, err := readBytes(16)
		if err != nil {
			return nil, err
		}
		copy(g.Repository[:], rb)
		if g.Principal.Issuer, err = readStr(512); err != nil {
			return nil, err
		}
		if g.Principal.Subject, err = readStr(512); err != nil {
			return nil, err
		}
		cls, err := readStr(64)
		if err != nil {
			return nil, err
		}
		g.Principal.Class = authz.PrincipalClass(cls)
		sb, err := readBytes(32)
		if err != nil {
			return nil, err
		}
		copy(g.Session[:], sb)
		cb, err := readBytes(32)
		if err != nil {
			return nil, err
		}
		copy(g.CredentialHash[:], cb)
		if g.PolicyVersion, err = readU64(); err != nil {
			return nil, err
		}
		pdb, err := readBytes(32)
		if err != nil {
			return nil, err
		}
		copy(g.PolicyDigest[:], pdb)
		evb, err := readBytes(32)
		if err != nil {
			return nil, err
		}
		copy(g.EffectiveViewDigest[:], evb)
		nb, err := readU64()
		if err != nil {
			return nil, err
		}
		ex, err := readU64()
		if err != nil {
			return nil, err
		}
		g.NotBeforeUnix = int64(nb)
		g.ExpiresAtUnix = int64(ex)
		rev, err := readBytes(1)
		if err != nil || rev[0] > 1 {
			return nil, ErrCorruptData
		}
		g.Revoked = rev[0] == 1
	}

	csCount, err := readU32()
	if err != nil || int(csCount) > limits.MaxReachableObjects {
		return nil, ErrCorruptData
	}
	pt.RetainedChangesets = make([]model.ChangesetID, csCount)
	for i := 0; i < int(csCount); i++ {
		if pt.RetainedChangesets[i], err = readCS(); err != nil {
			return nil, err
		}
	}

	blobCount, err := readU32()
	if err != nil || int(blobCount) > limits.MaxReachableObjects {
		return nil, ErrCorruptData
	}
	pt.RetainedBlobs = make([]model.BlobID, blobCount)
	for i := 0; i < int(blobCount); i++ {
		if pt.RetainedBlobs[i], err = readBlob(); err != nil {
			return nil, err
		}
	}

	digBytes, err := readBytes(32)
	if err != nil || pos != len(raw) {
		return nil, ErrCorruptData
	}
	copy(pt.ManifestDigest[:], digBytes)
	if err := pt.Verify(limits); err != nil {
		return nil, err
	}
	return pt, nil
}

func classifyStorageErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, metadata.ErrOutcomeUnknown), errors.Is(err, objects.ErrOutcomeUnknown), errors.Is(err, blob.ErrOutcomeUnknown), errors.Is(err, ErrOutcomeUnknown):
		return errors.Join(ErrOutcomeUnknown, err)
	case errors.Is(err, metadata.ErrNotFound), errors.Is(err, objects.ErrNotFound), errors.Is(err, blob.ErrNotFound), errors.Is(err, ErrNotFound):
		return errors.Join(ErrNotFound, err)
	case errors.Is(err, metadata.ErrCorruptData), errors.Is(err, objects.ErrCorruptData), errors.Is(err, blob.ErrCorruptData), errors.Is(err, ErrCorruptData):
		return errors.Join(ErrCorruptData, err)
	case errors.Is(err, metadata.ErrResourceExhausted), errors.Is(err, objects.ErrResourceExhausted), errors.Is(err, blob.ErrResourceExhausted), errors.Is(err, ErrResourceExhausted):
		return errors.Join(ErrResourceExhausted, err)
	case errors.Is(err, metadata.ErrPermissionDenied), errors.Is(err, objects.ErrPermissionDenied), errors.Is(err, ErrPermissionDenied):
		return errors.Join(ErrPermissionDenied, err)
	case errors.Is(err, ErrObsoleteGrant):
		return err
	case errors.Is(err, ErrNotIsolated):
		return err
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	default:
		return errors.Join(ErrUnavailable, err)
	}
}

func classifyObjectErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, objects.ErrNotFound), errors.Is(err, blob.ErrNotFound), errors.Is(err, ErrNotFound), errors.Is(err, ErrMissingObject):
		return errors.Join(ErrMissingObject, err)
	default:
		return classifyStorageErr(err)
	}
}

func classifyPromoteErr(err error) error {
	if errors.Is(err, ErrOutcomeUnknown) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return errors.Join(ErrOutcomeUnknown, err)
	}
	return classifyStorageErr(err)
}

func secureStat(info os.FileInfo, mode os.FileMode, dir bool) bool {
	if info == nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && info.Mode() == mode && info.IsDir() == dir
}

func validCheckpointID(id string) bool {
	return len(id) > 0 && len(id) <= 256 && !strings.ContainsRune(id, '\x00')
}

func changesetLess(a, b model.ChangesetID) bool {
	ab, _ := a.TypedID().MarshalBinary()
	bb, _ := b.TypedID().MarshalBinary()
	return bytes.Compare(ab, bb) < 0
}

func blobLess(a, b model.BlobID) bool {
	ab, _ := a.TypedID().MarshalBinary()
	bb, _ := b.TypedID().MarshalBinary()
	return bytes.Compare(ab, bb) < 0
}

func nilDependency(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return r.IsNil()
	}
	return false
}
