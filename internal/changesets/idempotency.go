package changesets

import (
	"context"
	"errors"
	"time"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

const (
	maxRecoveryAttempts = 16
	maxRecoveryDuration = 30 * time.Second
)

// PublicationStore is the narrow metadata port subset needed for idempotent
// changeset publication and ambiguous-write recovery. metadata.Port satisfies it.
type PublicationStore interface {
	Publish(context.Context, metadata.Scope, metadata.PublishRequest) (metadata.Publication, error)
	GetPublicationStatus(context.Context, metadata.Scope, string) (metadata.PublicationStatus, error)
}

// RecoveryOptions bounds ambiguous-write recovery attempts, deadlines, and backoff.
// MaxAttempts must be 1..16; MaxDuration must be >0 and <=30s.
type RecoveryOptions struct {
	MaxAttempts    int
	MaxDuration    time.Duration
	AttemptTimeout time.Duration
	Backoff        time.Duration
}

func validRecoveryOptions(opts RecoveryOptions) bool {
	return opts.MaxAttempts >= 1 && opts.MaxAttempts <= maxRecoveryAttempts &&
		opts.MaxDuration > 0 && opts.MaxDuration <= maxRecoveryDuration &&
		opts.AttemptTimeout >= 0 && opts.AttemptTimeout <= opts.MaxDuration &&
		opts.Backoff >= 0 && opts.Backoff <= opts.MaxDuration
}

// PreparePublishRequest hashes changeset, validates key/event bounds and
// repository matching, and binds an immutable metadata.PublishRequest via
// metadata.PublicationRequestDigest.
func PreparePublishRequest(ctx context.Context, scope metadata.Scope, key string, event metadata.EventID, changeset model.Changeset) (metadata.PublishRequest, error) {
	var zero metadata.PublishRequest
	if ctx == nil {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	if err := contextFailure(ctx); err != nil {
		return zero, err
	}
	if len(key) == 0 || len(key) > metadata.MaxMutationKeyBytes ||
		len(event) == 0 || len(event) > metadata.MaxPublicationEventBytes || changeset.Validate() != nil {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	if changeset.Snapshot().RepoID != scope.Repository {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	id, err := model.HashChangeset(ctx, changeset)
	if ctxErr := contextFailure(ctx); ctxErr != nil {
		return zero, ctxErr
	}
	if err != nil {
		return zero, failure(metadata.ErrInvalidArgument, err)
	}
	req := metadata.PublishRequest{
		Mutation:  metadata.Mutation{Key: key},
		ID:        id,
		Changeset: changeset,
		Event:     event,
	}
	digest, err := metadata.PublicationRequestDigest(ctx, scope, req)
	if ctxErr := contextFailure(ctx); ctxErr != nil {
		return zero, ctxErr
	}
	if err != nil {
		return zero, dependencyFailure(err)
	}
	req.Mutation.RequestDigest = digest
	return req, nil
}

func validatePublicationResult(scope metadata.Scope, req metadata.PublishRequest, pub metadata.Publication) error {
	if pub.Repository != scope.Repository || pub.ID == "" || pub.Event == "" || pub.Changeset.Validate() != nil {
		return failure(metadata.ErrCorruptData)
	}
	if pub.Changeset != req.ID {
		return failure(metadata.ErrConflict)
	}
	return nil
}

func isAmbiguousPublishError(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, metadata.ErrOutcomeUnknown) || errors.Is(err, metadata.ErrUnavailable) || errors.Is(err, metadata.ErrDeadlineExceeded) {
		return true
	}
	// An attempt-local deadline/cancellation while the outer ctx remains active
	// leaves the backend commit state unknown and must be recovered, not assumed rolled back.
	if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	return false
}

func callWithAttemptBudget(ctx context.Context, attemptTimeout time.Duration) (context.Context, context.CancelFunc) {
	if attemptTimeout > 0 {
		return context.WithTimeout(ctx, attemptTimeout)
	}
	return ctx, func() {}
}

func waitBackoff(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return contextFailure(ctx)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return contextFailure(ctx)
	case <-ctx.Done():
		return dependencyFailure(ctx.Err())
	}
}

func inspectCommittedStatus(scope metadata.Scope, req metadata.PublishRequest, status metadata.PublicationStatus) (metadata.Publication, bool, error) {
	if err := status.Validate(); err != nil {
		return metadata.Publication{}, false, failure(metadata.ErrCorruptData, err)
	}
	switch status.State {
	case metadata.WriteCommitted:
		if err := validatePublicationResult(scope, req, status.Result); err != nil {
			return metadata.Publication{}, false, err
		}
		if status.Result.Event == req.Event {
			return status.Result, true, nil
		}
		// Result.Event differs from req.Event: either this was a fresh key that
		// content-deduplicated onto an earlier Event, or a key reuse with a different
		// Event. Confirm via Publish so RequestDigest enforces C2.
		return metadata.Publication{}, false, nil
	case metadata.WriteFailed:
		return metadata.Publication{}, false, dependencyFailure(status.Failure)
	case metadata.WritePending, metadata.WriteUnknown:
		return metadata.Publication{}, false, nil
	default:
		return metadata.Publication{}, false, failure(metadata.ErrCorruptData)
	}
}

func checkPublicationStatus(ctx context.Context, store PublicationStore, scope metadata.Scope, req metadata.PublishRequest, attemptTimeout time.Duration, lastErr error) (metadata.Publication, bool, error) {
	statusCtx, statusCancel := callWithAttemptBudget(ctx, attemptTimeout)
	status, statusErr := store.GetPublicationStatus(statusCtx, scope, req.Mutation.Key)
	statusCancel()

	if statusErr != nil {
		if ctxErr := contextFailure(ctx); ctxErr != nil {
			causes := []error{metadata.ErrOutcomeUnknown, ctxErr, dependencyFailure(statusErr)}
			if lastErr != nil {
				causes = append(causes, lastErr)
			}
			return metadata.Publication{}, false, failure(causes...)
		}
		if errors.Is(statusErr, metadata.ErrNotFound) || isAmbiguousPublishError(ctx, statusErr) {
			return metadata.Publication{}, false, nil
		}
		return metadata.Publication{}, false, dependencyFailure(statusErr)
	}
	if ctxErr := contextFailure(ctx); ctxErr != nil {
		causes := []error{metadata.ErrOutcomeUnknown, ctxErr}
		if lastErr != nil {
			causes = append(causes, lastErr)
		}
		return metadata.Publication{}, false, failure(causes...)
	}
	return inspectCommittedStatus(scope, req, status)
}

// PublishWithRecovery publishes changeset idempotently, recovering ambiguous
// outcomes (ErrOutcomeUnknown, ErrUnavailable, ErrDeadlineExceeded, or per-attempt
// timeout) via GetPublicationStatus and bounded same-intent retries. Reusing key
// for a different payload fails with ErrConflict without duplicate effects.
func PublishWithRecovery(ctx context.Context, store PublicationStore, scope metadata.Scope, key string, event metadata.EventID, changeset model.Changeset, opts RecoveryOptions) (metadata.Publication, error) {
	var zero metadata.Publication
	if !validRecoveryOptions(opts) || nilPort(store) {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	req, err := PreparePublishRequest(ctx, scope, key, event, changeset)
	if err != nil {
		return zero, err
	}
	return publishPreparedWithRecovery(ctx, store, scope, req, opts)
}

func publishPreparedWithRecovery(ctx context.Context, store PublicationStore, scope metadata.Scope, req metadata.PublishRequest, opts RecoveryOptions) (metadata.Publication, error) {
	var zero metadata.Publication
	ctx, cancel := context.WithTimeout(ctx, opts.MaxDuration)
	defer cancel()

	var lastErr error
	for attempt := 0; attempt < opts.MaxAttempts; attempt++ {
		if err := contextFailure(ctx); err != nil {
			if lastErr != nil {
				return zero, failure(metadata.ErrOutcomeUnknown, err, lastErr)
			}
			return zero, err
		}

		attemptCtx, attemptCancel := callWithAttemptBudget(ctx, opts.AttemptTimeout)
		pub, err := store.Publish(attemptCtx, scope, req)
		attemptCancel()

		if err == nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return zero, failure(metadata.ErrOutcomeUnknown, ctxErr)
			}
			if valErr := validatePublicationResult(scope, req, pub); valErr != nil {
				return zero, valErr
			}
			return pub, nil
		}

		if !isAmbiguousPublishError(ctx, err) {
			if ctxErr := contextFailure(ctx); ctxErr != nil {
				return zero, failure(metadata.ErrOutcomeUnknown, ctxErr, dependencyFailure(err))
			}
			return zero, dependencyFailure(err)
		}
		lastErr = dependencyFailure(err)

		if ctx.Err() != nil {
			return zero, failure(metadata.ErrOutcomeUnknown, dependencyFailure(ctx.Err()), lastErr)
		}

		recovered, done, checkErr := checkPublicationStatus(ctx, store, scope, req, opts.AttemptTimeout, lastErr)
		if checkErr != nil {
			return zero, checkErr
		}
		if done {
			return recovered, nil
		}

		if attempt+1 < opts.MaxAttempts {
			if waitErr := waitBackoff(ctx, opts.Backoff); waitErr != nil {
				return zero, failure(metadata.ErrOutcomeUnknown, waitErr, lastErr)
			}
		}
	}
	return zero, failure(metadata.ErrOutcomeUnknown, lastErr)
}

// RecoverPublication checks stored mutation status for a previously issued
// request and completes recovery if needed. When the stored committed outcome
// matches the exact key, repository, changeset ID, and event, it returns that
// outcome directly without issuing another Publish call.
func RecoverPublication(ctx context.Context, store PublicationStore, scope metadata.Scope, key string, event metadata.EventID, changeset model.Changeset, opts RecoveryOptions) (metadata.Publication, error) {
	var zero metadata.Publication
	if !validRecoveryOptions(opts) || nilPort(store) {
		return zero, failure(metadata.ErrInvalidArgument)
	}
	req, err := PreparePublishRequest(ctx, scope, key, event, changeset)
	if err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(ctx, opts.MaxDuration)
	defer cancel()

	recovered, done, checkErr := checkPublicationStatus(ctx, store, scope, req, opts.AttemptTimeout, nil)
	if checkErr != nil {
		return zero, checkErr
	}
	if done {
		return recovered, nil
	}
	return publishPreparedWithRecovery(ctx, store, scope, req, opts)
}

// ValidateAndPublishWithRecovery validates input against budget and ports
// before issuing an idempotent, recovery-capable publication.
func ValidateAndPublishWithRecovery(ctx context.Context, scope metadata.Scope, input model.ChangesetInput,
	base BaseExpectation, budget Budget, ports Ports, store PublicationStore,
	key string, event metadata.EventID, opts RecoveryOptions) (model.Changeset, metadata.Publication, error) {
	var zeroChange model.Changeset
	var zeroPub metadata.Publication
	if !validRecoveryOptions(opts) || nilPort(store) {
		return zeroChange, zeroPub, failure(metadata.ErrInvalidArgument)
	}
	validated, err := Validate(ctx, scope, input, base, budget, ports)
	if err != nil {
		return zeroChange, zeroPub, err
	}
	pub, err := PublishWithRecovery(ctx, store, scope, key, event, validated, opts)
	if err != nil {
		return zeroChange, zeroPub, err
	}
	return validated, pub, nil
}
