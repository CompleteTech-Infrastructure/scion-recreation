package changesets

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

const (
	defaultPatchMessagePrefix = "api-patch:"
	maxPatchMessagePrefix     = 64
	maxPatchAuthorBytes       = 1024
)

// PatchApplierConfig bounds detached incremental edit and merge-API execution.
type PatchApplierConfig struct {
	Budget              Budget
	TreeBudget          derived.StoredTreeChangesetBudget
	CommitMessagePrefix string
}

// BaseGenerationVerifier optionally checks ExpectedBaseGeneration when non-zero.
type BaseGenerationVerifier interface {
	VerifyBaseGeneration(ctx context.Context, scope metadata.Scope, base model.ChangesetID, expectedGen uint64) error
}

// PatchApplierPorts provides trusted storage, metadata, tree-page, and authorization dependencies.
type PatchApplierPorts struct {
	Publisher      DetachedPublisher
	Metadata       metadata.Port
	Trees          derived.TreeCandidateStore
	TreeBlobs      derived.TreeBlobVerifier // optional; validates changed SET blobs only
	Authorizer     ChangesetAuthorizer
	BaseGeneration BaseGenerationVerifier // optional; required when ExpectedBaseGeneration > 0
}

// IncrementalMergeRequest creates a bounded detached merge changeset from >=2
// already-published parent changesets and applies resolved path deltas onto parent 0's tree.
type IncrementalMergeRequest struct {
	MutationKey            string
	Parents                []model.ChangesetID
	ExpectedPolicyVersion  uint64
	ExpectedBaseGeneration uint64
	Operations             []model.Operation
	Session                authz.VerifiedSession
}

// IncrementalPatchResult returns the published detached changeset identity,
// incremental TREE v1 root transition, and exact tree I/O usage.
type IncrementalPatchResult struct {
	ChangesetID   model.ChangesetID
	PublicationID metadata.PublicationID
	BaseTreeRoot  derived.TreePageID
	NewTreeRoot   derived.TreePageID
	DerivedResult metadata.DerivedResult
	TreeUsage     derived.StoredTreeChangesetUsage
}

// IncrementalPatchApplier implements checkout-free server-side incremental path
// edits (PathEditsApplier) and bounded merge-API detached changeset creation
// using persistent TREE v1 pages without rewriting unrelated full-tree data.
type IncrementalPatchApplier struct {
	cfg    PatchApplierConfig
	ports  PatchApplierPorts
	prefix string
}

// NewIncrementalPatchApplier validates configuration and ports and returns an
// incremental checkout-free patch/merge applier.
func NewIncrementalPatchApplier(cfg PatchApplierConfig, ports PatchApplierPorts) (*IncrementalPatchApplier, error) {
	if !validBudget(cfg.Budget) || !validPatchTreeBudget(cfg.TreeBudget, !nilPort(ports.TreeBlobs)) {
		return nil, failure(metadata.ErrInvalidArgument)
	}
	if len(cfg.CommitMessagePrefix) > maxPatchMessagePrefix {
		return nil, failure(metadata.ErrInvalidArgument)
	}
	if nilPort(ports.Publisher) || nilPort(ports.Metadata) || nilPort(ports.Trees) || nilPort(ports.Authorizer) {
		return nil, failure(metadata.ErrInvalidArgument)
	}
	prefix := cfg.CommitMessagePrefix
	if prefix == "" {
		prefix = defaultPatchMessagePrefix
	}
	return &IncrementalPatchApplier{
		cfg:    cfg,
		ports:  ports,
		prefix: prefix,
	}, nil
}

// ApplyPathEdits implements PathEditsApplier for ChangesetServiceHandler.ApplyPathEdits.
func (a *IncrementalPatchApplier) ApplyPathEdits(ctx context.Context, scope metadata.Scope, req PathEditsRequest) (model.ChangesetID, error) {
	res, err := a.ApplyIncrementalPatch(ctx, scope, req)
	if err != nil {
		return model.ChangesetID{}, err
	}
	return res.ChangesetID, nil
}

// ApplyIncrementalPatch applies bounded path edits on top of req.BaseChangeset
// without any full-tree checkout or rewrite, publishing only changed tree pages
// and the new detached canonical changeset.
func (a *IncrementalPatchApplier) ApplyIncrementalPatch(ctx context.Context, scope metadata.Scope, req PathEditsRequest) (IncrementalPatchResult, error) {
	var zero IncrementalPatchResult
	if a == nil || ctx == nil {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	if req.BaseChangeset.Validate() != nil || len(req.Operations) == 0 {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	return a.applyIncrementalDelta(ctx, scope, incrementalDeltaSpec{
		MutationKey:            req.MutationKey,
		Parents:                []model.ChangesetID{req.BaseChangeset},
		ExpectedPolicyVersion:  req.ExpectedPolicyVersion,
		ExpectedBaseGeneration: req.ExpectedBaseGeneration,
		Operations:             req.Operations,
		Session:                req.Session,
	})
}

// CreateIncrementalMerge creates a bounded detached merge changeset from >=2
// published parents, verifying every parent publication and TREE v1 root while
// staging only newly required tree pages onto parent 0's tree.
func (a *IncrementalPatchApplier) CreateIncrementalMerge(ctx context.Context, scope metadata.Scope, req IncrementalMergeRequest) (IncrementalPatchResult, error) {
	var zero IncrementalPatchResult
	if a == nil || ctx == nil {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	if len(req.Parents) < 2 {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	return a.applyIncrementalDelta(ctx, scope, incrementalDeltaSpec{
		MutationKey:            req.MutationKey,
		Parents:                req.Parents,
		ExpectedPolicyVersion:  req.ExpectedPolicyVersion,
		ExpectedBaseGeneration: req.ExpectedBaseGeneration,
		Operations:             req.Operations,
		Session:                req.Session,
	})
}

type incrementalDeltaSpec struct {
	MutationKey            string
	Parents                []model.ChangesetID
	ExpectedPolicyVersion  uint64
	ExpectedBaseGeneration uint64
	Operations             []model.Operation
	Session                authz.VerifiedSession
}

func (a *IncrementalPatchApplier) applyIncrementalDelta(ctx context.Context, scope metadata.Scope, spec incrementalDeltaSpec) (IncrementalPatchResult, error) {
	var zero IncrementalPatchResult
	if err := contextFailure(ctx); err != nil {
		return zero, err
	}
	if scope.Principal == "" || scope.Session == "" {
		return zero, failure(metadata.ErrUnauthenticated)
	}
	if len(spec.MutationKey) == 0 || len(spec.MutationKey) > metadata.MaxMutationKeyBytes {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	if spec.ExpectedPolicyVersion != scope.PolicyVersion {
		return zero, failure(metadata.ErrFailedPrecondition)
	}
	if len(spec.Parents) == 0 {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	if uint64(len(spec.Parents)) > a.cfg.Budget.MaxParents ||
		uint64(len(spec.Operations)) > a.cfg.Budget.MaxOperations ||
		uint64(len(spec.Operations)) > a.cfg.TreeBudget.Operations {
		return zero, failure(metadata.ErrResourceExhausted)
	}

	claims := spec.Session.Claims()
	if claims.Principal.Subject != "" {
		if claims.Repository != scope.Repository || scope.Principal != formatPrincipalScopeID(claims.Principal) {
			return zero, failure(metadata.ErrPermissionDenied)
		}
	}

	parents := make([]model.ChangesetID, len(spec.Parents))
	seenParents := make(map[model.ChangesetID]struct{}, len(spec.Parents))
	for i, pid := range spec.Parents {
		if err := pid.Validate(); err != nil {
			return zero, failure(metadata.ErrInvalidArgument, err)
		}
		if _, dup := seenParents[pid]; dup {
			return zero, failure(metadata.ErrInvalidArgument)
		}
		seenParents[pid] = struct{}{}
		parents[i] = pid
	}

	ops := make([]model.Operation, len(spec.Operations))
	copy(ops, spec.Operations)

	ctx, cancel := context.WithTimeout(ctx, a.cfg.Budget.MaxDuration)
	defer cancel()

	if err := checkSets(ctx, ops); err != nil {
		return zero, err
	}

	author, err := patchDeterministicAuthor(spec.Session, scope)
	if err != nil {
		return zero, err
	}
	msg := patchDeterministicMessage(a.prefix, spec.MutationKey, parents)
	input := model.ChangesetInput{
		RepoID:     scope.Repository,
		Parents:    parents,
		Author:     author,
		Message:    msg,
		Operations: ops,
	}
	size, err := model.ValidateChangeset(input)
	if err != nil {
		return zero, failure(metadata.ErrInvalidArgument, err)
	}
	if size > a.cfg.Budget.MaxPayloadBytes || size > a.cfg.TreeBudget.InputBytes {
		return zero, failure(metadata.ErrResourceExhausted)
	}
	owned, err := model.NewChangeset(input)
	if err != nil {
		return zero, failure(metadata.ErrInvalidArgument, err)
	}
	targetID, err := model.HashChangeset(ctx, owned)
	if err != nil {
		return zero, portFailure(ctx, err)
	}

	// Authorize exact candidate changeset and scope BEFORE reading parent publications,
	// tree pages, or mutation status.
	if err := a.ports.Authorizer.AuthorizePublish(ctx, spec.Session, scope, owned.Snapshot(), targetID); err != nil {
		return zero, portFailure(ctx, err)
	}

	// Verify all declared parents are durably published in this repository.
	for _, pid := range parents {
		pub, err := a.ports.Metadata.GetPublication(ctx, scope, pid)
		if err != nil {
			return zero, portFailure(ctx, err)
		}
		if pub.Repository != scope.Repository || pub.Changeset != pid {
			return zero, failure(metadata.ErrCorruptData)
		}
	}

	// Resolve all parent TREE v1 derived identities cleanly without any tree checkout.
	parentDeriveds := make([]metadata.DerivedResult, len(parents))
	for i, pid := range parents {
		d, err := a.ports.Metadata.GetDerived(ctx, scope, metadata.DerivedIdentity{
			Repository: scope.Repository,
			Changeset:  pid,
			Kind:       derived.TreeDerivedKind,
			Version:    derived.TreeDerivedVersion,
		})
		if err != nil {
			return zero, portFailure(ctx, err)
		}
		if d.Identity.Repository != scope.Repository || d.Identity.Changeset != pid || d.Value.Validate() != nil {
			return zero, failure(metadata.ErrCorruptData)
		}
		parentDeriveds[i] = d
	}
	baseRoot, err := derived.ParseTreePageID(parentDeriveds[0].Value.Bytes())
	if err != nil {
		return zero, failure(metadata.ErrCorruptData, err)
	}

	// Check existing idempotency status BEFORE ExpectedBaseGeneration and tree writes
	// so post-commit retries after base-generation drift or PutDerived failure converge.
	status, stErr := a.ports.Metadata.GetPublicationStatus(ctx, scope, spec.MutationKey)
	if stErr != nil && !errors.Is(stErr, metadata.ErrNotFound) {
		return zero, portFailure(ctx, stErr)
	}
	if stErr == nil {
		if err := status.Validate(); err != nil {
			return zero, failure(metadata.ErrCorruptData, err)
		}
		switch status.State {
		case metadata.WritePending, metadata.WriteUnknown:
			return zero, failure(metadata.ErrOutcomeUnknown)
		case metadata.WriteFailed:
			return zero, dependencyFailure(status.Failure)
		case metadata.WriteCommitted:
			if status.Result.Repository != scope.Repository || status.Result.Changeset != targetID {
				return zero, failure(metadata.ErrConflict)
			}
			// Publication already committed; ensure TREE v1 derived mapping is durably recorded.
			return a.ensureDerivedRecorded(ctx, scope, targetID, status.Result.ID, baseRoot, parentDeriveds, owned)
		}
	}

	if spec.ExpectedBaseGeneration > 0 {
		if nilPort(a.ports.BaseGeneration) {
			return zero, failure(metadata.ErrFailedPrecondition)
		}
		if err := a.ports.BaseGeneration.VerifyBaseGeneration(ctx, scope, parents[0], spec.ExpectedBaseGeneration); err != nil {
			return zero, portFailure(ctx, err)
		}
	}

	// Incrementally mutate ONLY the touched path(s) on top of parent 0's persistent tree
	// root without touching unrelated sibling directory pages or blobs.
	newRoot, usage, err := derived.ApplyStoredTreeChangeset(ctx, scope, baseRoot, a.ports.Trees, a.ports.TreeBlobs, owned.Snapshot(), a.cfg.TreeBudget)
	if err != nil {
		return zero, patchMapTreeError(ctx, err)
	}

	var expBaseGen *uint64
	if spec.ExpectedBaseGeneration > 0 {
		v := spec.ExpectedBaseGeneration
		expBaseGen = &v
	}
	pubRes, err := a.ports.Publisher.PublishDetached(ctx, scope, PublishDetachedRequest{
		MutationKey:           spec.MutationKey,
		ExpectedPolicyVersion: spec.ExpectedPolicyVersion,
		ExpectedBaseGen:       expBaseGen,
		Input:                 owned.Snapshot(),
		ID:                    targetID,
		Changeset:             owned,
		Session:               spec.Session,
	})
	if err != nil {
		return zero, publishCommitFailure(ctx, err)
	}
	if pubRes.ChangesetID != targetID || pubRes.PublicationID == "" {
		return zero, failure(metadata.ErrCorruptData)
	}

	drvRes, err := a.recordTreeDerived(ctx, scope, targetID, newRoot, parentDeriveds)
	if err != nil {
		return zero, err
	}

	return IncrementalPatchResult{
		ChangesetID:   targetID,
		PublicationID: pubRes.PublicationID,
		BaseTreeRoot:  baseRoot,
		NewTreeRoot:   newRoot,
		DerivedResult: drvRes,
		TreeUsage:     usage,
	}, nil
}

func (a *IncrementalPatchApplier) ensureDerivedRecorded(
	ctx context.Context,
	scope metadata.Scope,
	targetID model.ChangesetID,
	pubID metadata.PublicationID,
	baseRoot derived.TreePageID,
	parentDeriveds []metadata.DerivedResult,
	owned model.Changeset,
) (IncrementalPatchResult, error) {
	var zero IncrementalPatchResult
	wantID := metadata.DerivedIdentity{
		Repository: scope.Repository,
		Changeset:  targetID,
		Kind:       derived.TreeDerivedKind,
		Version:    derived.TreeDerivedVersion,
	}
	existing, err := a.ports.Metadata.GetDerived(ctx, scope, wantID)
	if err == nil {
		if existing.Identity != wantID || existing.Value.Validate() != nil {
			return zero, failure(metadata.ErrCorruptData)
		}
		newRoot, pErr := derived.ParseTreePageID(existing.Value.Bytes())
		if pErr != nil {
			return zero, failure(metadata.ErrCorruptData, pErr)
		}
		return IncrementalPatchResult{
			ChangesetID:   targetID,
			PublicationID: pubID,
			BaseTreeRoot:  baseRoot,
			NewTreeRoot:   newRoot,
			DerivedResult: existing,
		}, nil
	}
	if !errors.Is(err, metadata.ErrNotFound) {
		return zero, portFailure(ctx, err)
	}

	newRoot, usage, err := derived.ApplyStoredTreeChangeset(ctx, scope, baseRoot, a.ports.Trees, a.ports.TreeBlobs, owned.Snapshot(), a.cfg.TreeBudget)
	if err != nil {
		return zero, patchMapTreeError(ctx, err)
	}
	drvRes, err := a.recordTreeDerived(ctx, scope, targetID, newRoot, parentDeriveds)
	if err != nil {
		return zero, err
	}
	return IncrementalPatchResult{
		ChangesetID:   targetID,
		PublicationID: pubID,
		BaseTreeRoot:  baseRoot,
		NewTreeRoot:   newRoot,
		DerivedResult: drvRes,
		TreeUsage:     usage,
	}, nil
}

func (a *IncrementalPatchApplier) recordTreeDerived(
	ctx context.Context,
	scope metadata.Scope,
	targetID model.ChangesetID,
	newRoot derived.TreePageID,
	parentDeriveds []metadata.DerivedResult,
) (metadata.DerivedResult, error) {
	raw, err := newRoot.MarshalBinary()
	if err != nil {
		return metadata.DerivedResult{}, failure(metadata.ErrCorruptData, err)
	}
	val, err := metadata.NewDerivedValueID(raw)
	if err != nil {
		return metadata.DerivedResult{}, failure(metadata.ErrCorruptData, err)
	}
	write := metadata.DerivedWrite{
		Result: metadata.DerivedResult{
			Identity: metadata.DerivedIdentity{
				Repository: scope.Repository,
				Changeset:  targetID,
				Kind:       derived.TreeDerivedKind,
				Version:    derived.TreeDerivedVersion,
			},
			Value: val,
		},
		Parents: parentDeriveds,
	}
	res, err := a.ports.Metadata.PutDerived(ctx, scope, write)
	if err := publishCommitFailure(ctx, err); err != nil {
		return metadata.DerivedResult{}, err
	}
	if err := metadata.CompareDerived(write.Result, res); err != nil {
		return metadata.DerivedResult{}, failure(metadata.ErrCorruptData, err)
	}
	return res, nil
}

func patchDeterministicAuthor(session authz.VerifiedSession, scope metadata.Scope) (model.Metadata, error) {
	claims := session.Claims()
	var ident string
	if claims.Principal.Subject != "" {
		ident = fmt.Sprintf("%s:%s", claims.Principal.Issuer, claims.Principal.Subject)
	} else {
		ident = scope.Principal
	}
	if len(ident) > maxPatchAuthorBytes {
		sum := sha256.Sum256([]byte(ident))
		ident = "principal:" + hex.EncodeToString(sum[:])
	}
	// Timestamp stays 0 so retries with renewed sessions produce the exact same
	// canonical changeset and ChangesetID.
	m, err := model.NewMetadata([]byte(ident), 0, 0)
	if err != nil {
		return model.Metadata{}, failure(metadata.ErrInvalidArgument, err)
	}
	return m, nil
}

func patchDeterministicMessage(prefix, mutKey string, parents []model.ChangesetID) []byte {
	h := sha256.New()
	h.Write([]byte("CANOPY\x00PATCH-MSG\x00"))
	h.Write([]byte(mutKey))
	for _, p := range parents {
		raw, _ := p.TypedID().MarshalBinary()
		h.Write(raw)
	}
	tag := hex.EncodeToString(h.Sum(nil)[:8])
	return []byte(prefix + tag)
}

func validPatchTreeBudget(b derived.StoredTreeChangesetBudget, hasVerifier bool) bool {
	if b.Operations == 0 || b.Operations > 4096 ||
		b.InputBytes == 0 || b.InputBytes > model.MaxChangesetPayload ||
		b.Limits.Actions == 0 || b.Limits.Actions > math.MaxInt64 ||
		b.Limits.Terminals == 0 || b.Limits.Terminals > math.MaxInt64 ||
		b.Limits.PageBytes < derived.MaxTreePageBytes || b.Limits.PageBytes > math.MaxInt64 ||
		b.Limits.MaxDepth < 1 || b.Limits.MaxDepth > 65536 ||
		b.Quantum.Actions == 0 || b.Quantum.Actions > 4096 ||
		b.Quantum.Terminals == 0 || b.Quantum.Terminals > 4096 ||
		b.Quantum.PageBytes < derived.MaxTreePageBytes || b.Quantum.PageBytes > 4096*derived.MaxTreePageBytes {
		return false
	}
	if hasVerifier && (b.BlobBytes == 0 || b.BlobBytes > math.MaxInt64) {
		return false
	}
	return true
}

func patchMapTreeError(ctx context.Context, err error) error {
	if ctxErr := contextFailure(ctx); ctxErr != nil {
		return failure(ctxErr, err)
	}
	if errors.Is(err, derived.ErrTreePage) || errors.Is(err, metadata.ErrCorruptData) {
		return failure(metadata.ErrCorruptData, err)
	}
	if errors.Is(err, metadata.ErrConflict) {
		return failure(metadata.ErrConflict, err)
	}
	if errors.Is(err, metadata.ErrResourceExhausted) {
		return failure(metadata.ErrResourceExhausted, err)
	}
	if errors.Is(err, derived.ErrTreePageMissing) || errors.Is(err, derived.ErrTreeBlobMissing) ||
		errors.Is(err, metadata.ErrNotFound) || errors.Is(err, metadata.ErrFailedPrecondition) {
		return failure(metadata.ErrFailedPrecondition, err)
	}
	return storagePortFailure(ctx, err)
}

var _ PathEditsApplier = (*IncrementalPatchApplier)(nil)
