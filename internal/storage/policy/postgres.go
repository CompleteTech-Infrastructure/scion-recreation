package policy

import (
	"context"
	"reflect"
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
	guard    *CurrentGuard
	ctx      context.Context
	conn     *pgx.Conn
	deadline time.Time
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

// pruneGuards removes expired, canceled, closed, or same-connection-superseded
// intent guards using only goroutine-safe fields (never inspecting another
// goroutine's live pgx.Tx or pgConn state).
func (a *PostgresAuthorizer) pruneGuards(currentTx pgx.Tx, currentConn *pgx.Conn) {
	if a == nil {
		return
	}
	now := time.Now()
	a.mu.Lock()
	var stale []*CurrentGuard
	for tx, entry := range a.guards {
		sameConnSuperseded := currentConn != nil && entry.conn == currentConn && tx != currentTx
		if a.closed.Load() || !now.Before(entry.deadline) || entry.ctx.Err() != nil || sameConnSuperseded {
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
	a.pruneGuards(nil, nil)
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
		if _, err = authz.NewPathPolicy(p.Paths, g.repository); err != nil {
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

// Recheck acquires shared HEAD -> credential -> session fences in tx for
// read-only legacy operations, leaving PostgreSQL row locks and anchored
// timeouts in force through commit/rollback and releasing the Go slot
// immediately. Mixing onto an active intent guard poisons that guard.
func (a *PostgresAuthorizer) Recheck(ctx context.Context, tx pgx.Tx, scope metadata.Scope, op string) error {
	if a == nil || a.store == nil || a.closed.Load() || !currentRealTx(tx) {
		return metadata.ErrPermissionDenied
	}
	conn := tx.Conn()
	a.pruneGuards(tx, conn)
	a.mu.Lock()
	existing := a.guards[tx]
	a.mu.Unlock()
	if existing != nil {
		// Poison the active intent guard before failing closed.
		_ = existing.guard.RequireRepository(ctx, tx, scope, metadata.OperationIntent{}, authz.RepositoryMetadataRead)
		return metadata.ErrPermissionDenied
	}
	minimum, ok := capabilityForOp(op)
	if !ok {
		return metadata.ErrPermissionDenied
	}
	g, err := a.store.recheckLegacyRead(ctx, tx, scope, minimum)
	if g != nil {
		_ = g.Close()
	}
	return err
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
// tx bound to the exact context, scope and OperationIntent until FinalizeIntent,
// ReleaseIntent, context cancellation/expiry, or connection reuse.
func (a *PostgresAuthorizer) RecheckIntent(ctx context.Context, tx pgx.Tx, scope metadata.Scope, intent metadata.OperationIntent) error {
	if a == nil || a.store == nil || a.closed.Load() || !currentRealTx(tx) {
		return metadata.ErrPermissionDenied
	}
	conn := tx.Conn()
	a.pruneGuards(tx, conn)
	a.mu.Lock()
	existing := a.guards[tx]
	a.mu.Unlock()
	minimum, ok := capabilityForIntent(intent)
	if existing != nil {
		if !ok || intent.Repository() != scope.Repository {
			_ = existing.guard.RequireRepository(ctx, tx, scope, intent, authz.RepositoryMetadataRead)
			return metadata.ErrPermissionDenied
		}
		return existing.guard.RequireRepository(ctx, tx, scope, intent, minimum)
	}
	if !ok || intent.Repository() != scope.Repository {
		return metadata.ErrPermissionDenied
	}
	g, err := a.store.RecheckCurrent(ctx, tx, scope, intent)
	if err != nil {
		return err
	}
	a.mu.Lock()
	if a.closed.Load() || a.guards[tx] != nil {
		a.mu.Unlock()
		_ = g.Close()
		return metadata.ErrPermissionDenied
	}
	a.guards[tx] = &authorizerGuard{guard: g, ctx: ctx, conn: g.conn, deadline: g.deadline}
	a.mu.Unlock()
	return nil
}

// RequirePath enforces path traversal/read/write policy under the active fenced
// transaction guard established by RecheckIntent.
func (a *PostgresAuthorizer) RequirePath(ctx context.Context, tx pgx.Tx, scope metadata.Scope, intent metadata.OperationIntent, selection authz.PathSelector, action authz.PathAction) error {
	if a == nil || a.store == nil || a.closed.Load() || !currentRealTx(tx) {
		return metadata.ErrPermissionDenied
	}
	a.pruneGuards(tx, tx.Conn())
	a.mu.Lock()
	entry := a.guards[tx]
	a.mu.Unlock()
	if entry == nil {
		return metadata.ErrPermissionDenied
	}
	if intent.Validate() != nil || intent.Repository() != scope.Repository {
		_ = entry.guard.RequirePath(ctx, tx, scope, intent, selection, action)
		return metadata.ErrPermissionDenied
	}
	return entry.guard.RequirePath(ctx, tx, scope, intent, selection, action)
}

func dbTxPointer(tx pgx.Tx) bool {
	if tx == nil {
		return false
	}
	v := reflect.ValueOf(tx)
	if !v.IsValid() || v.Kind() != reflect.Pointer || v.IsNil() {
		return false
	}
	t := v.Type().Elem()
	return t.PkgPath() == "github.com/jackc/pgx/v5" && t.Name() == "dbTx"
}

// FinalizeIntent re-verifies transaction binding, shared fences and clock
// expiry immediately before commit, then closes and releases the guard slot.
func (a *PostgresAuthorizer) FinalizeIntent(ctx context.Context, tx pgx.Tx, scope metadata.Scope, intent metadata.OperationIntent) error {
	if a == nil || a.store == nil || a.closed.Load() {
		return metadata.ErrPermissionDenied
	}
	if !currentRealTx(tx) {
		a.ReleaseIntent(tx)
		return metadata.ErrPermissionDenied
	}
	a.pruneGuards(tx, tx.Conn())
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
	return entry.guard.Finalize(ctx, tx, scope, intent)
}

// ReleaseIntent explicitly closes and releases the tracked guard for tx on
// caller rollback, commit, or cleanup paths that do not call FinalizeIntent.
func (a *PostgresAuthorizer) ReleaseIntent(tx pgx.Tx) {
	if a == nil || !dbTxPointer(tx) {
		return
	}
	a.mu.Lock()
	entry := a.guards[tx]
	if entry != nil {
		delete(a.guards, tx)
	}
	a.mu.Unlock()
	if entry != nil {
		_ = entry.guard.Close()
	}
}
