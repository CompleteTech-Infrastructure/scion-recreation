package policy

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/storage/metadata"
	"github.com/jackc/pgx/v5"
)

var (
	_ metadata.PostgresAuthorization       = (*PostgresAuthorizer)(nil)
	_ metadata.PostgresIntentAuthorization = (*PostgresAuthorizer)(nil)
)

// PostgresAuthorizer adapts a Store and CurrentGuard to
// metadata.PostgresAuthorization and metadata.PostgresIntentAuthorization.
// Read-only Authorize/Recheck calls verify real PostgreSQL enrollment and
// policy state without permitting string-only mutations; mutations require
// AuthorizeIntent, RecheckIntent and FinalizeIntent bound to a validated
// OperationIntent.
type PostgresAuthorizer struct {
	store  *Store
	closed atomic.Bool
	mu     sync.Mutex
	guards map[pgx.Tx]*authorizerGuard
}

type authorizerGuard struct {
	guard  *CurrentGuard
	ctx    context.Context
	scope  metadata.Scope
	intent metadata.OperationIntent
	op     string
}

// NewPostgresAuthorizer constructs a live policy-backed metadata authorizer.
func NewPostgresAuthorizer(store *Store) (*PostgresAuthorizer, error) {
	if store == nil || store.closed.Load() {
		return nil, metadata.ErrFailedPrecondition
	}
	return &PostgresAuthorizer{
		store:  store,
		guards: make(map[pgx.Tx]*authorizerGuard),
	}, nil
}

// Close marks the authorizer closed and releases all tracked transaction guards.
// The caller retains ownership of the underlying Store.
func (a *PostgresAuthorizer) Close() error {
	if a == nil {
		return nil
	}
	a.closed.Store(true)
	a.mu.Lock()
	stale := make([]*CurrentGuard, 0, len(a.guards))
	for tx, entry := range a.guards {
		stale = append(stale, entry.guard)
		delete(a.guards, tx)
	}
	a.mu.Unlock()
	for _, g := range stale {
		_ = g.Close()
	}
	return nil
}

func (a *PostgresAuthorizer) pruneGuards() {
	if a == nil {
		return
	}
	now := time.Now()
	a.mu.Lock()
	var stale []*CurrentGuard
	for tx, entry := range a.guards {
		if a.closed.Load() || !currentRealTx(tx) || !now.Before(entry.guard.deadline) {
			stale = append(stale, entry.guard)
			delete(a.guards, tx)
		}
	}
	a.mu.Unlock()
	for _, g := range stale {
		_ = g.Close()
	}
}

func capabilityForOp(op string) (authz.RepositoryCapability, bool) {
	switch op {
	case "read":
		return authz.RepositoryRead, true
	case "metadata-read":
		return authz.RepositoryMetadataRead, true
	case "history-read":
		return authz.RepositoryHistoryRead, true
	default:
		return "", false
	}
}

func capabilityForIntent(intent metadata.OperationIntent) (authz.RepositoryCapability, bool) {
	if intent.Validate() != nil {
		return "", false
	}
	if intent.Kind() == metadata.IntentPublication {
		return authz.RepositoryWrite, true
	}
	return authz.RepositoryMetadataRead, true
}

func (a *PostgresAuthorizer) authorize(ctx context.Context, scope metadata.Scope, minimum authz.RepositoryCapability) error {
	if a == nil || a.store == nil || a.closed.Load() {
		return metadata.ErrPermissionDenied
	}
	a.pruneGuards()
	want, err := a.store.MetadataScope(ctx, scope.PolicyVersion)
	if err != nil || scope != want {
		return metadata.ErrPermissionDenied
	}
	return a.store.runTx(ctx, func(work context.Context, tx pgx.Tx) error {
		act, err := a.store.guardAuthentication(ctx)
		if err != nil {
			return err
		}
		g := &CurrentGuard{owner: a.store, ctx: ctx, work: work, tx: tx, scope: scope, actor: act}
		p, _, err := loadHead(work, tx, act.session.Claims())
		if err != nil {
			return err
		}
		if p.Repository.Version != scope.PolicyVersion {
			return metadata.ErrPermissionDenied
		}
		if err = g.enrolled(); err != nil {
			return err
		}
		c := act.session.Claims()
		g.repository, err = authz.NewRepositoryPolicy(p.Repository, c.Audience, a.store.now)
		if err != nil {
			return metadata.ErrCorruptData
		}
		if err = g.requireRepository(minimum); err != nil {
			return err
		}
		if _, err = a.store.guardAuthentication(ctx); err != nil || !a.store.safeTime(work, c) {
			return metadata.ErrPermissionDenied
		}
		return nil
	})
}

func (a *PostgresAuthorizer) recheckEntry(ctx context.Context, tx pgx.Tx, scope metadata.Scope, intent metadata.OperationIntent, op string, minimum authz.RepositoryCapability) error {
	if a == nil || a.store == nil || a.closed.Load() || !currentRealTx(tx) {
		return metadata.ErrPermissionDenied
	}
	a.pruneGuards()
	a.mu.Lock()
	existing := a.guards[tx]
	a.mu.Unlock()
	if existing != nil {
		if existing.op != op || existing.ctx != ctx || existing.scope != scope || existing.intent != intent {
			return metadata.ErrPermissionDenied
		}
		return existing.guard.RequireRepository(ctx, tx, scope, intent, minimum)
	}
	var (
		g   *CurrentGuard
		err error
	)
	if op != "" {
		g, err = a.store.recheckLegacyRead(ctx, tx, scope, minimum)
	} else {
		g, err = a.store.RecheckCurrent(ctx, tx, scope, intent)
	}
	if err != nil {
		return err
	}
	a.mu.Lock()
	if a.closed.Load() || a.guards[tx] != nil {
		a.mu.Unlock()
		_ = g.Close()
		return metadata.ErrPermissionDenied
	}
	a.guards[tx] = &authorizerGuard{guard: g, ctx: ctx, scope: scope, intent: intent, op: op}
	a.mu.Unlock()
	return nil
}

// Authorize checks current PostgreSQL policy and enrollment for read-only
// legacy metadata operations. Mutations and unknown operations are denied and
// must use AuthorizeIntent.
func (a *PostgresAuthorizer) Authorize(ctx context.Context, scope metadata.Scope, op string) error {
	minimum, ok := capabilityForOp(op)
	if !ok {
		return metadata.ErrPermissionDenied
	}
	return a.authorize(ctx, scope, minimum)
}

// Recheck acquires and holds shared HEAD -> credential -> session fences in tx
// for read-only legacy operations. Mutations must use RecheckIntent.
func (a *PostgresAuthorizer) Recheck(ctx context.Context, tx pgx.Tx, scope metadata.Scope, op string) error {
	minimum, ok := capabilityForOp(op)
	if !ok {
		return metadata.ErrPermissionDenied
	}
	return a.recheckEntry(ctx, tx, scope, metadata.OperationIntent{}, op, minimum)
}

// AuthorizeIntent verifies authentication, scope, intent validity and current
// PostgreSQL policy/enrollment state before a metadata transaction begins.
func (a *PostgresAuthorizer) AuthorizeIntent(ctx context.Context, scope metadata.Scope, intent metadata.OperationIntent) error {
	minimum, ok := capabilityForIntent(intent)
	if !ok || intent.Repository() != scope.Repository {
		return metadata.ErrPermissionDenied
	}
	return a.authorize(ctx, scope, minimum)
}

// RecheckIntent acquires and retains shared policy/credential/session fences on
// tx bound to the exact context, scope and OperationIntent until FinalizeIntent
// or transaction termination.
func (a *PostgresAuthorizer) RecheckIntent(ctx context.Context, tx pgx.Tx, scope metadata.Scope, intent metadata.OperationIntent) error {
	minimum, ok := capabilityForIntent(intent)
	if !ok || intent.Repository() != scope.Repository {
		return metadata.ErrPermissionDenied
	}
	return a.recheckEntry(ctx, tx, scope, intent, "", minimum)
}

// RequirePath enforces path traversal/read/write policy under the active fenced
// transaction guard established by RecheckIntent.
func (a *PostgresAuthorizer) RequirePath(ctx context.Context, tx pgx.Tx, scope metadata.Scope, intent metadata.OperationIntent, selection authz.PathSelector, action authz.PathAction) error {
	if a == nil || a.store == nil || a.closed.Load() || !currentRealTx(tx) || intent.Validate() != nil || intent.Repository() != scope.Repository {
		return metadata.ErrPermissionDenied
	}
	a.pruneGuards()
	a.mu.Lock()
	entry := a.guards[tx]
	a.mu.Unlock()
	if entry == nil || entry.op != "" || entry.ctx != ctx || entry.scope != scope || entry.intent != intent {
		return metadata.ErrPermissionDenied
	}
	return entry.guard.RequirePath(ctx, tx, scope, intent, selection, action)
}

// FinalizeIntent re-verifies transaction binding, shared fences and clock
// expiry immediately before commit, then closes and releases the guard slot.
func (a *PostgresAuthorizer) FinalizeIntent(ctx context.Context, tx pgx.Tx, scope metadata.Scope, intent metadata.OperationIntent) error {
	if a == nil || a.store == nil || a.closed.Load() || !currentRealTx(tx) || intent.Validate() != nil || intent.Repository() != scope.Repository {
		return metadata.ErrPermissionDenied
	}
	a.pruneGuards()
	a.mu.Lock()
	entry := a.guards[tx]
	if entry != nil {
		delete(a.guards, tx)
	}
	a.mu.Unlock()
	if entry == nil {
		return metadata.ErrPermissionDenied
	}
	defer func() { _ = entry.guard.Close() }()
	if entry.op != "" || entry.ctx != ctx || entry.scope != scope || entry.intent != intent {
		return metadata.ErrPermissionDenied
	}
	return entry.guard.Finalize(ctx, tx, scope, intent)
}
