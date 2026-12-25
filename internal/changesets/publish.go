package changesets

import (
	"bytes"
	"context"
	"errors"
	"io"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/blob"
	"canopy.local/canopy/internal/storage/metadata"
	"canopy.local/canopy/internal/storage/objects"
)

// PublishAuthorizer verifies authenticated principal, session, repository,
// operation, and path/parent/metadata permissions BEFORE storage access.
type PublishAuthorizer interface {
	AuthorizePublish(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error
}

// BlobDurabilityChecker proves that a referenced kind-01 blob is durably stored
// and retained before any changeset object write or metadata commit.
type BlobDurabilityChecker interface {
	VerifyBlobDurable(context.Context, metadata.Scope, model.BlobID) error
}

// ChangesetObjectWriter durably persists canonical kind-02 bytes before metadata commit.
type ChangesetObjectWriter interface {
	PutChangeset(context.Context, metadata.Scope, model.ChangesetID, io.Reader) error
}

// PublishPorts supplies trusted dependencies for detached publication.
// PublishDetached never invokes CASRef or mutates any ref.
type PublishPorts struct {
	Authorize  PublishAuthorizer
	Blobs      BlobDurabilityChecker
	Changesets ChangesetObjectWriter
	Metadata   metadata.Port
	Parents    ParentLookup
	Trees      TreeValidator
}

// PublishInput binds the caller's idempotency key, outbox event identity,
// canonical changeset input, and explicit detached/root base expectation.
type PublishInput struct {
	MutationKey string
	Event       metadata.EventID
	Changeset   model.ChangesetInput
	Base        BaseExpectation
}

// PublishResult returns the committed immutable metadata tuple only after all
// durability barriers and the atomic metadata + outbox commit succeed.
type PublishResult struct {
	Publication     metadata.Publication
	ID              model.ChangesetID
	CanonicalLength uint64
	DurableBlobs    int
}

// BlobReceiptChecker adapts blob.IngestStore to BlobDurabilityChecker, verifying
// both receipt existence and zero-value exclusion via Lookup.
func BlobReceiptChecker(store *blob.IngestStore) BlobDurabilityChecker {
	return blobReceiptAdapter{store: store}
}

type blobReceiptAdapter struct {
	store *blob.IngestStore
}

func (a blobReceiptAdapter) VerifyBlobDurable(ctx context.Context, _ metadata.Scope, id model.BlobID) error {
	if a.store == nil {
		return metadata.ErrInvalidArgument
	}
	rec, err := a.store.Lookup(ctx, id)
	if err != nil {
		return err
	}
	if rec == (blob.IngestRecord{}) {
		return metadata.ErrFailedPrecondition
	}
	return nil
}

// ObjectsStoreWriter adapts objects.Changesets to ChangesetObjectWriter.
func ObjectsStoreWriter(store *objects.Changesets) ChangesetObjectWriter {
	return objectsStoreAdapter{store: store}
}

type objectsStoreAdapter struct {
	store *objects.Changesets
}

func (a objectsStoreAdapter) PutChangeset(ctx context.Context, _ metadata.Scope, id model.ChangesetID, canonical io.Reader) error {
	if a.store == nil {
		return metadata.ErrInvalidArgument
	}
	res, err := a.store.Put(ctx, id, canonical)
	if err != nil {
		return err
	}
	if res.ID != id {
		return metadata.ErrCorruptData
	}
	return nil
}

// PublishDetached validates, authorizes, verifies blob/parent durability, stores
// canonical kind-02 bytes, and commits atomic publication metadata + outbox without
// reading or mutating any ref.
func PublishDetached(ctx context.Context, scope metadata.Scope, in PublishInput, budget Budget, ports PublishPorts) (PublishResult, error) {
	var zero PublishResult
	if ctx == nil {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	if err := contextFailure(ctx); err != nil {
		return zero, err
	}
	if !validBudget(budget) || in.MutationKey == "" || len(in.MutationKey) > metadata.MaxMutationKeyBytes ||
		in.Event == "" || len(in.Event) > metadata.MaxPublicationEventBytes {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	if in.Base.Mode != BaseRoot && in.Base.Mode != BaseDetached {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	if nilPort(ports.Authorize) || nilPort(ports.Blobs) || nilPort(ports.Changesets) ||
		nilPort(ports.Metadata) || nilPort(ports.Trees) {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	parentLookup := ports.Parents
	if nilPort(parentLookup) {
		parentLookup = ports.Metadata
	}

	ctx, cancel := context.WithTimeout(ctx, budget.MaxDuration)
	defer cancel()

	// Cheap cardinality/structural bounds and target ID calculation before
	// authorizing so authorization binds the exact target changeset and scope.
	if !validBase(in.Base, in.Changeset.Parents) {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	if uint64(len(in.Changeset.Parents)) > budget.MaxParents ||
		uint64(len(in.Changeset.Operations)) > budget.MaxOperations ||
		uint64(len(in.Base.Alias)) > budget.MaxAliasBytes {
		return zero, failure(metadata.ErrResourceExhausted)
	}
	size, err := model.ValidateChangeset(in.Changeset)
	if ctxErr := contextFailure(ctx); ctxErr != nil {
		return zero, ctxErr
	}
	if err != nil {
		return zero, failure(metadata.ErrInvalidArgument, err)
	}
	if in.Changeset.RepoID != scope.Repository {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	if size > budget.MaxPayloadBytes {
		return zero, failure(metadata.ErrResourceExhausted)
	}
	if err := checkSets(ctx, in.Changeset.Operations); err != nil {
		return zero, err
	}
	preOwned, err := model.NewChangeset(in.Changeset)
	if ctxErr := contextFailure(ctx); ctxErr != nil {
		return zero, ctxErr
	}
	if err != nil {
		return zero, failure(metadata.ErrInvalidArgument, err)
	}
	preID, err := model.HashChangeset(ctx, preOwned)
	if err != nil {
		return zero, portFailure(ctx, err)
	}

	// Stage 0a: Validate and bind complete publication request digest before
	// authorization, parent/tree lookups, blob checks, or object writes.
	pubReq := metadata.PublishRequest{
		Mutation:  metadata.Mutation{Key: in.MutationKey},
		ID:        preID,
		Changeset: preOwned,
		Event:     in.Event,
	}
	if err := pubReq.Validate(scope); err != nil {
		return zero, portFailure(ctx, err)
	}
	digest, err := metadata.PublicationRequestDigest(ctx, scope, pubReq)
	if err != nil {
		return zero, portFailure(ctx, err)
	}
	pubReq.Mutation.RequestDigest = digest

	// Stage 0b: Authorize on an independent snapshot before touching parents,
	// trees, blobs, objects, or metadata.
	if err := ports.Authorize.AuthorizePublish(ctx, scope, preOwned.Snapshot(), preID); err != nil {
		return zero, portFailure(ctx, err)
	}

	// Stage 0c: Full COM-01 validation on an independent snapshot.
	owned, err := Validate(ctx, scope, preOwned.Snapshot(), in.Base, budget, Ports{
		Parents: parentLookup,
		Trees:   ports.Trees,
	})
	if err != nil {
		return zero, err
	}
	id, err := model.HashChangeset(ctx, owned)
	if err != nil {
		return zero, portFailure(ctx, err)
	}
	if id != preID {
		return zero, failure(metadata.ErrInvalidArgument)
	}

	// Stage 1: Verify every referenced SET blob is durable before object write or metadata publish.
	blobs := collectUniqueBlobs(owned.Snapshot().Operations)
	for _, blobID := range blobs {
		if err := contextFailure(ctx); err != nil {
			return zero, err
		}
		if err := ports.Blobs.VerifyBlobDurable(ctx, scope, blobID); err != nil {
			return zero, storagePortFailure(ctx, err)
		}
	}

	// Stage 2: Encode canonical kind-02 bytes and persist durably BEFORE metadata commit.
	var encoded bytes.Buffer
	if err := model.EncodeChangeset(ctx, &encoded, owned); err != nil {
		return zero, portFailure(ctx, err)
	}
	canonicalLen := uint64(encoded.Len())
	if canonicalLen != owned.PayloadSize()+22 {
		return zero, failure(metadata.ErrCorruptData)
	}
	if err := contextFailure(ctx); err != nil {
		return zero, err
	}
	if err := ports.Changesets.PutChangeset(ctx, scope, id, bytes.NewReader(encoded.Bytes())); err != nil {
		return zero, storagePortFailure(ctx, err)
	}

	// Stage 3: Commit atomic metadata + outbox (never CASRef); any cancellation,
	// deadline expiry, or ambiguous error around Publish preserves ErrOutcomeUnknown.
	if err := contextFailure(ctx); err != nil {
		return zero, err
	}
	pub, err := ports.Metadata.Publish(ctx, scope, pubReq)
	if err := publishCommitFailure(ctx, err); err != nil {
		return zero, err
	}
	if pub.Repository != scope.Repository || pub.Changeset != id || pub.ID == "" || pub.Event == "" {
		return zero, failure(metadata.ErrCorruptData)
	}
	return PublishResult{
		Publication:     pub,
		ID:              id,
		CanonicalLength: canonicalLen,
		DurableBlobs:    len(blobs),
	}, nil
}

func collectUniqueBlobs(ops []model.Operation) []model.BlobID {
	if len(ops) == 0 {
		return nil
	}
	seen := make(map[model.BlobID]struct{}, len(ops))
	out := make([]model.BlobID, 0, len(ops))
	for _, op := range ops {
		if id, ok := op.Target(); ok {
			if _, exists := seen[id]; !exists {
				seen[id] = struct{}{}
				out = append(out, id)
			}
		}
	}
	return out
}

func publishCommitFailure(ctx context.Context, err error) error {
	if ctxErr := contextFailure(ctx); ctxErr != nil {
		if err != nil {
			return failure(metadata.ErrOutcomeUnknown, ctxErr, dependencyFailure(err))
		}
		return failure(metadata.ErrOutcomeUnknown, ctxErr)
	}
	if err == nil {
		return nil
	}
	dep := dependencyFailure(err)
	switch {
	case errors.Is(dep, metadata.ErrOutcomeUnknown),
		errors.Is(dep, metadata.ErrDeadlineExceeded),
		errors.Is(dep, metadata.ErrUnavailable),
		errors.Is(dep, context.DeadlineExceeded),
		errors.Is(dep, context.Canceled):
		return failure(metadata.ErrOutcomeUnknown, dep)
	default:
		return dep
	}
}

func storagePortFailure(ctx context.Context, err error) error {
	if ctxErr := contextFailure(ctx); ctxErr != nil {
		if err != nil {
			return failure(ctxErr, storageDependencyFailure(err))
		}
		return ctxErr
	}
	if err != nil {
		return storageDependencyFailure(err)
	}
	return nil
}

func storageDependencyFailure(err error) error {
	switch {
	case errors.Is(err, blob.ErrOutcomeUnknown), errors.Is(err, objects.ErrOutcomeUnknown), errors.Is(err, metadata.ErrOutcomeUnknown):
		return failure(metadata.ErrOutcomeUnknown, err)
	case errors.Is(err, blob.ErrNotFound), errors.Is(err, objects.ErrNotFound), errors.Is(err, metadata.ErrNotFound):
		return failure(metadata.ErrNotFound, err)
	case errors.Is(err, blob.ErrCorruptData), errors.Is(err, objects.ErrCorruptData), errors.Is(err, metadata.ErrCorruptData):
		return failure(metadata.ErrCorruptData, err)
	case errors.Is(err, blob.ErrResourceExhausted), errors.Is(err, objects.ErrResourceExhausted), errors.Is(err, metadata.ErrResourceExhausted):
		return failure(metadata.ErrResourceExhausted, err)
	case errors.Is(err, objects.ErrPermissionDenied), errors.Is(err, metadata.ErrPermissionDenied):
		return failure(metadata.ErrPermissionDenied, err)
	case errors.Is(err, blob.ErrInvalidArgument), errors.Is(err, objects.ErrInvalidArgument), errors.Is(err, metadata.ErrInvalidArgument):
		return failure(metadata.ErrInvalidArgument, err)
	case errors.Is(err, blob.ErrUnavailable), errors.Is(err, blob.ErrBusy), errors.Is(err, blob.ErrClosed),
		errors.Is(err, objects.ErrUnavailable), errors.Is(err, objects.ErrBusy), errors.Is(err, objects.ErrClosed):
		return failure(metadata.ErrUnavailable, err)
	default:
		return dependencyFailure(err)
	}
}
