package policy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"reflect"
	"sync"
	"time"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/storage/metadata"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// MetadataScope derives selectors from this Store's authenticated record. The
// explicit policy version (including zero) is an expectation, never authority.
func (s *Store) MetadataScope(ctx context.Context, version uint64) (metadata.Scope, error) {
	a, err := s.guardAuthentication(ctx)
	if err != nil {
		return metadata.Scope{}, err
	}
	c := a.session.Claims()
	p := principalIndex(c.Principal)
	return metadata.Scope{Repository: c.Repository, Principal: string(p[:]), Session: string(c.Session[:]), PolicyVersion: version}, nil
}

func (s *Store) guardAuthentication(ctx context.Context) (authenticated, error) {
	if s == nil || ctx == nil || !reflect.ValueOf(ctx).Comparable() || ctx.Err() != nil || s.closed.Load() || s.role != s.roles.Serving {
		return authenticated{}, metadata.ErrPermissionDenied
	}
	a, ok := ctx.Value(authenticatedKey{}).(authenticated)
	if !ok || a.owner != s || a.binding != s.binding || !s.verifier.Owns(a.session) || !s.safeTime(ctx, a.session.Claims()) {
		return authenticated{}, metadata.ErrPermissionDenied
	}
	return a, nil
}

// currentRealTx deliberately accepts only pgx/v5's pinned concrete root dbTx.
// No interface method on an untrusted wrapper is invoked. Nested transactions,
// roots that created nested transactions, and custom COMMIT commands deny.
// Reflection reads scalars only; it neither uses unsafe nor modifies pgx state.
func currentRealTx(tx pgx.Tx) bool {
	v := reflect.ValueOf(tx)
	if !v.IsValid() || v.Kind() != reflect.Pointer || v.IsNil() {
		return false
	}
	t := v.Type().Elem()
	if t.PkgPath() != "github.com/jackc/pgx/v5" || t.Name() != "dbTx" {
		return false
	}
	v = v.Elem()
	closed, nested, commit := v.FieldByName("closed"), v.FieldByName("savepointNum"), v.FieldByName("commitQuery")
	if !closed.IsValid() || closed.Kind() != reflect.Bool || closed.Bool() ||
		!nested.IsValid() || nested.Kind() != reflect.Int64 || nested.Int() != 0 ||
		!commit.IsValid() || commit.Kind() != reflect.String || commit.String() != "" {
		return false
	}
	c := tx.Conn()
	return c != nil && c.PgConn() != nil && c.PgConn().TxStatus() == 'T'
}

type txDeadlineKey struct {
	conn *pgx.Conn
	xid  string
}

type txDeadline struct {
	budgetMS   int64
	deadline   time.Time
	setTxTOMS  int64
	activeRefs int
}

const maxTrackedTxDeadlines = 64

func (s *Store) hasTxDeadline(conn *pgx.Conn, xid string) (txDeadline, bool) {
	if s == nil || conn == nil || xid == "" {
		return txDeadline{}, false
	}
	now := time.Now()
	s.txMu.Lock()
	defer s.txMu.Unlock()
	for k, v := range s.txDeadlines {
		if v.activeRefs == 0 && !now.Before(v.deadline) {
			delete(s.txDeadlines, k)
		}
	}
	v, ok := s.txDeadlines[txDeadlineKey{conn: conn, xid: xid}]
	return v, ok
}

func (s *Store) anchorTxDeadline(conn *pgx.Conn, xid string, budgetMS int64, deadline time.Time, setTxTOMS int64) (int64, time.Time) {
	if s == nil || conn == nil || xid == "" {
		return budgetMS, deadline
	}
	now := time.Now()
	s.txMu.Lock()
	defer s.txMu.Unlock()
	if s.txDeadlines == nil {
		s.txDeadlines = make(map[txDeadlineKey]txDeadline)
	}
	for k, v := range s.txDeadlines {
		if v.activeRefs == 0 && !now.Before(v.deadline) {
			delete(s.txDeadlines, k)
		}
	}
	key := txDeadlineKey{conn: conn, xid: xid}
	if cur, ok := s.txDeadlines[key]; ok {
		if cur.budgetMS < budgetMS {
			budgetMS = cur.budgetMS
		}
		if cur.deadline.Before(deadline) {
			deadline = cur.deadline
		}
		if cur.setTxTOMS > 0 && cur.setTxTOMS < setTxTOMS {
			setTxTOMS = cur.setTxTOMS
		}
		s.txDeadlines[key] = txDeadline{budgetMS: budgetMS, deadline: deadline, setTxTOMS: setTxTOMS, activeRefs: cur.activeRefs + 1}
		return budgetMS, deadline
	}
	if len(s.txDeadlines) >= maxTrackedTxDeadlines {
		var oldestKey txDeadlineKey
		var oldest time.Time
		found := false
		for k, v := range s.txDeadlines {
			if v.activeRefs == 0 && (!found || v.deadline.Before(oldest)) {
				oldestKey, oldest, found = k, v.deadline, true
			}
		}
		if found {
			delete(s.txDeadlines, oldestKey)
		}
	}
	s.txDeadlines[key] = txDeadline{budgetMS: budgetMS, deadline: deadline, setTxTOMS: setTxTOMS, activeRefs: 1}
	return budgetMS, deadline
}

func (s *Store) releaseTxDeadline(conn *pgx.Conn, xid string) {
	if s == nil || conn == nil || xid == "" {
		return
	}
	now := time.Now()
	s.txMu.Lock()
	defer s.txMu.Unlock()
	key := txDeadlineKey{conn: conn, xid: xid}
	if cur, ok := s.txDeadlines[key]; ok {
		if cur.activeRefs > 0 {
			cur.activeRefs--
		}
		if cur.activeRefs == 0 && !now.Before(cur.deadline) {
			delete(s.txDeadlines, key)
		} else {
			s.txDeadlines[key] = cur
		}
	}
}

// CurrentGuard is an opaque, noncopyable, bounded current-policy component. It
// is not PostgresIntentAuthorization, a native-object grant or delivery lease.
// The trusted caller owns SQL commit/rollback and MUST Close on every path.
type CurrentGuard struct {
	self                 *CurrentGuard
	mu                   sync.Mutex
	owner                *Store
	ctx, work            context.Context
	cancel               context.CancelFunc
	tx                   pgx.Tx
	conn                 *pgx.Conn
	scope                metadata.Scope
	intent               metadata.OperationIntent
	actor                authenticated
	xid                  string
	budgetMS             int64
	deadline             time.Time
	anchored             bool
	policyDigest         [32]byte
	legacyRead           bool
	repository           *authz.RepositoryPolicyEngine
	paths                *authz.PathPolicyEngine
	failed               error
	closed               bool
	pathCount, pathBytes int
}

// RecheckCurrent holds shared HEAD -> credential -> session fences in the
// caller's SAME real transaction. No transaction is committed or rolled back.
func (s *Store) RecheckCurrent(ctx context.Context, tx pgx.Tx, scope metadata.Scope, intent metadata.OperationIntent) (*CurrentGuard, error) {
	if intent.Validate() != nil || intent.Repository() != scope.Repository {
		return nil, metadata.ErrPermissionDenied
	}
	minimum := authz.RepositoryMetadataRead
	if intent.Kind() == metadata.IntentPublication {
		minimum = authz.RepositoryWrite
	}
	return s.recheckCurrent(ctx, tx, scope, intent, minimum, false)
}

func (s *Store) recheckLegacyRead(ctx context.Context, tx pgx.Tx, scope metadata.Scope, minimum authz.RepositoryCapability) (*CurrentGuard, error) {
	switch minimum {
	case authz.RepositoryRead, authz.RepositoryMetadataRead, authz.RepositoryHistoryRead:
	default:
		return nil, metadata.ErrPermissionDenied
	}
	return s.recheckCurrent(ctx, tx, scope, metadata.OperationIntent{}, minimum, true)
}

func (s *Store) recheckCurrent(ctx context.Context, tx pgx.Tx, scope metadata.Scope, intent metadata.OperationIntent, minimum authz.RepositoryCapability, legacyRead bool) (*CurrentGuard, error) {
	a, err := s.guardAuthentication(ctx)
	if err != nil || !currentRealTx(tx) {
		return nil, metadata.ErrPermissionDenied
	}
	if legacyRead {
		if intent != (metadata.OperationIntent{}) {
			return nil, metadata.ErrPermissionDenied
		}
	} else if intent.Validate() != nil || intent.Repository() != scope.Repository {
		return nil, metadata.ErrPermissionDenied
	}
	want, err := s.MetadataScope(ctx, scope.PolicyVersion)
	if err != nil || scope != want {
		return nil, metadata.ErrPermissionDenied
	}
	select {
	case s.slots <- struct{}{}:
	default:
		return nil, metadata.ErrResourceExhausted
	}
	work, cancel := context.WithTimeout(ctx, transactionBudget)
	g := &CurrentGuard{owner: s, ctx: ctx, work: work, cancel: cancel, tx: tx, conn: tx.Conn(), scope: scope, intent: intent, actor: a, legacyRead: legacyRead}
	g.self = g
	ok := false
	defer func() {
		if !ok {
			_ = g.Close()
		}
	}()
	// Pin search_path before evaluating any guard casts/operators, inspect any
	// preexisting XID and caller transaction_timeout before tightening GUCs, and
	// anchor the remaining budget in Go Store/CurrentGuard state (never in a
	// caller-writable custom GUC).
	if _, err = tx.Exec(work, `SET LOCAL search_path = pg_catalog, pg_temp`); err != nil {
		return nil, failure(work)
	}
	tBefore := time.Now()
	var hadXID string
	var curTxTOMS int64
	var age float64
	if err = tx.QueryRow(work, `SELECT
 coalesce(pg_catalog.pg_current_xact_id_if_assigned()::pg_catalog.text, ''),
 (CASE WHEN pg_catalog.current_setting('transaction_timeout')::pg_catalog.interval OPERATOR(pg_catalog.=) '0'::pg_catalog.interval THEN 5000::pg_catalog.int8 ELSE pg_catalog.floor(pg_catalog.extract('epoch', pg_catalog.current_setting('transaction_timeout')::pg_catalog.interval) OPERATOR(pg_catalog.*) 1000::pg_catalog.numeric)::pg_catalog.int8 END),
 pg_catalog.extract('epoch', pg_catalog.clock_timestamp() OPERATOR(pg_catalog.-) pg_catalog.transaction_timestamp())::pg_catalog.float8`).Scan(&hadXID, &curTxTOMS, &age); err != nil {
		return nil, failure(work)
	}
	if age < 0 || age >= 5 || curTxTOMS <= 1 {
		return nil, metadata.ErrFailedPrecondition
	}
	budgetMS := curTxTOMS
	if budgetMS > 5000 {
		budgetMS = 5000
	}
	deadline := tBefore.Add(-time.Duration(age * float64(time.Second))).Add(time.Duration(budgetMS) * time.Millisecond)
	if hadXID != "" {
		if prev, anchored := s.hasTxDeadline(tx.Conn(), hadXID); anchored {
			// On repeated admission for an already-anchored transaction, keep the
			// stored total BEGIN budget/deadline rather than treating the already
			// tightened remaining transaction_timeout as a fresh total budget,
			// unless the caller explicitly narrowed transaction_timeout below what
			// the previous admission armed.
			budgetMS = prev.budgetMS
			deadline = prev.deadline
			if prev.setTxTOMS > 0 && curTxTOMS < prev.setTxTOMS {
				tighterDeadline := tBefore.Add(time.Duration(curTxTOMS) * time.Millisecond)
				if tighterDeadline.Before(deadline) {
					deadline = tighterDeadline
				}
				tighterBudget := int64(age*1000) + curTxTOMS
				if tighterBudget < budgetMS {
					budgetMS = tighterBudget
				}
			}
		} else {
			// A parent transaction with an already-assigned unanchored XID could be
			// inside a bare SAVEPOINT while reusing parent row locks. Verify TEMP
			// privilege and probe-table availability BEFORE running DDL so missing
			// privilege or collisions return ErrFailedPrecondition cleanly without
			// aborting (25P02) the caller's transaction, then force subxid detection.
			var hasTemp, probeCollision bool
			if err = tx.QueryRow(work, `SELECT pg_catalog.has_database_privilege(current_user, pg_catalog.current_database(), 'TEMP'), pg_catalog.to_regclass('pg_temp._scion_guard_root_probe') IS NOT NULL`).Scan(&hasTemp, &probeCollision); err != nil {
				return nil, failure(work)
			}
			if !hasTemp || probeCollision {
				return nil, metadata.ErrFailedPrecondition
			}
			var probeBatch pgx.Batch
			probeBatch.Queue(`CREATE TEMP TABLE pg_temp._scion_guard_root_probe(n pg_catalog.int4) ON COMMIT DROP`)
			probeBatch.Queue(`DROP TABLE pg_temp._scion_guard_root_probe`)
			probeBatch.Queue(`WITH x AS MATERIALIZED (SELECT pg_catalog.pg_current_xact_id() AS id) SELECT ` + txRootLockSQL + ` FROM x`)
			pbr := tx.SendBatch(work, &probeBatch)
			_, createErr := pbr.Exec()
			_, dropErr := pbr.Exec()
			var rootOnly bool
			lockErr := pbr.QueryRow().Scan(&rootOnly)
			closeErr := pbr.Close()
			if createErr != nil || dropErr != nil || lockErr != nil || closeErr != nil || !rootOnly {
				return nil, metadata.ErrFailedPrecondition
			}
		}
	}
	if !time.Now().Before(deadline) {
		return nil, metadata.ErrFailedPrecondition
	}
	g.budgetMS = budgetMS
	g.deadline = deadline
	cancel()
	g.work, g.cancel = context.WithDeadline(ctx, deadline)

	var remainingMS int64
	if err = tx.QueryRow(g.work, `WITH pre AS MATERIALIZED (
 SELECT
  greatest(1::pg_catalog.int8, CASE WHEN pg_catalog.current_setting('statement_timeout')::pg_catalog.interval OPERATOR(pg_catalog.=) '0'::pg_catalog.interval THEN 2000::pg_catalog.int8 ELSE least(pg_catalog.floor(pg_catalog.extract('epoch', pg_catalog.current_setting('statement_timeout')::pg_catalog.interval) OPERATOR(pg_catalog.*) 1000::pg_catalog.numeric)::pg_catalog.int8, 2000::pg_catalog.int8) END) AS stmt_ms,
  greatest(1::pg_catalog.int8, CASE WHEN pg_catalog.current_setting('lock_timeout')::pg_catalog.interval OPERATOR(pg_catalog.=) '0'::pg_catalog.interval THEN 1000::pg_catalog.int8 ELSE least(pg_catalog.floor(pg_catalog.extract('epoch', pg_catalog.current_setting('lock_timeout')::pg_catalog.interval) OPERATOR(pg_catalog.*) 1000::pg_catalog.numeric)::pg_catalog.int8, 1000::pg_catalog.int8) END) AS lock_ms,
  greatest(1::pg_catalog.int8, CASE WHEN pg_catalog.current_setting('idle_in_transaction_session_timeout')::pg_catalog.interval OPERATOR(pg_catalog.=) '0'::pg_catalog.interval THEN 5000::pg_catalog.int8 ELSE least(pg_catalog.floor(pg_catalog.extract('epoch', pg_catalog.current_setting('idle_in_transaction_session_timeout')::pg_catalog.interval) OPERATOR(pg_catalog.*) 1000::pg_catalog.numeric)::pg_catalog.int8, 5000::pg_catalog.int8) END) AS cur_idle_ms
),
cleared AS MATERIALIZED (
 SELECT pre.stmt_ms, pre.lock_ms, pre.cur_idle_ms,
  pg_catalog.set_config('transaction_timeout', '0', true)
 FROM pre
 WHERE pg_catalog.floor(($1::pg_catalog.int8)::pg_catalog.numeric OPERATOR(pg_catalog.-) (pg_catalog.extract('epoch', pg_catalog.clock_timestamp() OPERATOR(pg_catalog.-) pg_catalog.transaction_timestamp()) OPERATOR(pg_catalog.*) 1000::pg_catalog.numeric)) OPERATOR(pg_catalog.>) 1::pg_catalog.numeric
),
rearm AS MATERIALIZED (
 SELECT cleared.stmt_ms, cleared.lock_ms, cleared.cur_idle_ms,
  pg_catalog.floor(($1::pg_catalog.int8)::pg_catalog.numeric OPERATOR(pg_catalog.-) (pg_catalog.extract('epoch', pg_catalog.clock_timestamp() OPERATOR(pg_catalog.-) pg_catalog.transaction_timestamp()) OPERATOR(pg_catalog.*) 1000::pg_catalog.numeric))::pg_catalog.int8 AS rem_ms
 FROM cleared
)
SELECT
 rearm.rem_ms,
 pg_catalog.set_config('statement_timeout', rearm.stmt_ms::pg_catalog.text OPERATOR(pg_catalog.||) 'ms', true),
 pg_catalog.set_config('lock_timeout', rearm.lock_ms::pg_catalog.text OPERATOR(pg_catalog.||) 'ms', true),
 pg_catalog.set_config('idle_in_transaction_session_timeout', least(rearm.cur_idle_ms, greatest(1::pg_catalog.int8, rearm.rem_ms OPERATOR(pg_catalog.-) 1::pg_catalog.int8))::pg_catalog.text OPERATOR(pg_catalog.||) 'ms', true),
 pg_catalog.set_config('transaction_timeout', greatest(1::pg_catalog.int8, rearm.rem_ms)::pg_catalog.text OPERATOR(pg_catalog.||) 'ms', true),
 pg_catalog.set_config('synchronous_commit', 'on', true)
FROM rearm`, g.budgetMS).Scan(&remainingMS, new(string), new(string), new(string), new(string), new(string)); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, metadata.ErrFailedPrecondition
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "25P04" {
			return nil, metadata.ErrFailedPrecondition
		}
		return nil, failure(g.work)
	}
	if remainingMS <= 1 {
		return nil, metadata.ErrFailedPrecondition
	}
	if err = g.verifyTransaction(); err != nil {
		return nil, err
	}
	p, digest, err := loadHead(g.work, tx, a.session.Claims())
	if err != nil {
		return nil, err
	}
	if p.Repository.Version != scope.PolicyVersion {
		return nil, metadata.ErrPermissionDenied
	}
	g.policyDigest = digest
	if err = g.enrolled(); err != nil {
		return nil, err
	}
	if err = g.verifyRootLock(); err != nil {
		return nil, err
	}
	c := a.session.Claims()
	g.repository, err = authz.NewRepositoryPolicy(p.Repository, c.Audience, s.now)
	if err != nil {
		return nil, metadata.ErrCorruptData
	}
	g.paths, err = authz.NewPathPolicy(p.Paths, g.repository)
	if err != nil {
		return nil, metadata.ErrCorruptData
	}
	if err = g.requireRepository(minimum); err != nil {
		return nil, err
	}
	if _, err = s.guardAuthentication(ctx); err != nil || !s.safeTime(g.work, c) {
		return nil, metadata.ErrPermissionDenied
	}
	anchoredBudget, anchoredDeadline := s.anchorTxDeadline(g.conn, g.xid, g.budgetMS, g.deadline, remainingMS)
	if anchoredBudget < g.budgetMS || anchoredDeadline.Before(g.deadline) {
		g.budgetMS = anchoredBudget
		g.deadline = anchoredDeadline
		g.cancel()
		g.work, g.cancel = context.WithDeadline(ctx, anchoredDeadline)
	}
	g.anchored = true
	ok = true
	return g, nil
}

const (
	txTimeoutsBoundedSQL = `pg_catalog.current_setting('statement_timeout')::pg_catalog.interval OPERATOR(pg_catalog.>) '0'::pg_catalog.interval AND pg_catalog.current_setting('statement_timeout')::pg_catalog.interval OPERATOR(pg_catalog.<=) '2 seconds'::pg_catalog.interval AND pg_catalog.current_setting('lock_timeout')::pg_catalog.interval OPERATOR(pg_catalog.>) '0'::pg_catalog.interval AND pg_catalog.current_setting('lock_timeout')::pg_catalog.interval OPERATOR(pg_catalog.<=) '1 second'::pg_catalog.interval AND pg_catalog.current_setting('idle_in_transaction_session_timeout')::pg_catalog.interval OPERATOR(pg_catalog.>) '0'::pg_catalog.interval AND pg_catalog.current_setting('idle_in_transaction_session_timeout')::pg_catalog.interval OPERATOR(pg_catalog.<=) '5 seconds'::pg_catalog.interval AND pg_catalog.current_setting('transaction_timeout')::pg_catalog.interval OPERATOR(pg_catalog.>) '0'::pg_catalog.interval AND pg_catalog.current_setting('transaction_timeout')::pg_catalog.interval OPERATOR(pg_catalog.<=) '5 seconds'::pg_catalog.interval AND pg_catalog.current_setting('idle_in_transaction_session_timeout')::pg_catalog.interval OPERATOR(pg_catalog.<) pg_catalog.current_setting('transaction_timeout')::pg_catalog.interval`
	txRootLockSQL        = `(SELECT pg_catalog.count(*) OPERATOR(pg_catalog.=) 1 AND coalesce(pg_catalog.bool_and(granted AND mode OPERATOR(pg_catalog.=) 'ExclusiveLock'::pg_catalog.text AND transactionid OPERATOR(pg_catalog.=) x.id::pg_catalog.xid), false) FROM pg_catalog.pg_locks WHERE pid OPERATOR(pg_catalog.=) pg_catalog.pg_backend_pid() AND locktype OPERATOR(pg_catalog.=) 'transactionid'::pg_catalog.text)`
	txStateQuerySQL      = `WITH x AS MATERIALIZED (SELECT pg_catalog.pg_current_xact_id() AS id)
SELECT pg_catalog.current_setting('transaction_isolation'),pg_catalog.current_setting('transaction_read_only'),current_user,session_user,pg_catalog.current_setting('fsync'),pg_catalog.current_setting('full_page_writes'),pg_catalog.current_setting('synchronous_commit'),x.id::pg_catalog.text,pg_catalog.extract('epoch', pg_catalog.clock_timestamp() OPERATOR(pg_catalog.-) pg_catalog.transaction_timestamp())::pg_catalog.float8,` + txTimeoutsBoundedSQL + `,` + txRootLockSQL + ` FROM x`
)

func (g *CurrentGuard) verifyTransactionState(requireSameXID bool) error {
	if !currentRealTx(g.tx) {
		return metadata.ErrPermissionDenied
	}
	if err := g.work.Err(); err != nil {
		return failure(g.work)
	}
	if !time.Now().Before(g.deadline) {
		return metadata.ErrFailedPrecondition
	}
	var batch pgx.Batch
	batch.Queue(`SET LOCAL search_path = pg_catalog, pg_temp`)
	var isolation, readOnly, user, session, fsync, fullPage, syncCommit, xid string
	var age float64
	var bounded, rootOnly bool
	rearmed := true
	if !requireSameXID {
		batch.Queue(txStateQuerySQL)
	} else {
		// Re-arm transaction_timeout and strictly-shorter idle_in_transaction_session_timeout
		// from Go-anchored g.budgetMS, evaluating remaining time after clearing to '0'.
		batch.Queue(`WITH x AS MATERIALIZED (SELECT pg_catalog.pg_current_xact_id() AS id),
pre AS MATERIALIZED (
 SELECT
  pg_catalog.current_setting('transaction_isolation') AS isolation,
  pg_catalog.current_setting('transaction_read_only') AS read_only,
  current_user AS cur_user,
  session_user AS sess_user,
  pg_catalog.current_setting('fsync') AS fsync,
  pg_catalog.current_setting('full_page_writes') AS full_page,
  pg_catalog.current_setting('synchronous_commit') AS sync_commit,
  x.id::pg_catalog.text AS xid,
  pg_catalog.extract('epoch', pg_catalog.clock_timestamp() OPERATOR(pg_catalog.-) pg_catalog.transaction_timestamp())::pg_catalog.float8 AS age,
  (`+txTimeoutsBoundedSQL+`) AS bounded,
  `+txRootLockSQL+` AS root_only,
  greatest(1::pg_catalog.int8, least(pg_catalog.floor(pg_catalog.extract('epoch', pg_catalog.current_setting('idle_in_transaction_session_timeout')::pg_catalog.interval) OPERATOR(pg_catalog.*) 1000::pg_catalog.numeric)::pg_catalog.int8, 5000::pg_catalog.int8)) AS cur_idle_ms
 FROM x
),
cleared AS MATERIALIZED (
 SELECT pre.cur_idle_ms, pg_catalog.set_config('transaction_timeout', '0', true)
 FROM pre
 WHERE pre.bounded AND pre.root_only AND pre.xid OPERATOR(pg_catalog.=) $1
   AND pre.age OPERATOR(pg_catalog.>=) 0::pg_catalog.float8
   AND pre.age OPERATOR(pg_catalog.<) 5::pg_catalog.float8
   AND pg_catalog.floor(($2::pg_catalog.int8)::pg_catalog.numeric OPERATOR(pg_catalog.-) (pg_catalog.extract('epoch', pg_catalog.clock_timestamp() OPERATOR(pg_catalog.-) pg_catalog.transaction_timestamp()) OPERATOR(pg_catalog.*) 1000::pg_catalog.numeric)) OPERATOR(pg_catalog.>) 1::pg_catalog.numeric
),
rearm AS MATERIALIZED (
 SELECT cleared.cur_idle_ms,
  pg_catalog.floor(($2::pg_catalog.int8)::pg_catalog.numeric OPERATOR(pg_catalog.-) (pg_catalog.extract('epoch', pg_catalog.clock_timestamp() OPERATOR(pg_catalog.-) pg_catalog.transaction_timestamp()) OPERATOR(pg_catalog.*) 1000::pg_catalog.numeric))::pg_catalog.int8 AS rem_ms
 FROM cleared
)
SELECT
 pre.isolation, pre.read_only, pre.cur_user, pre.sess_user,
 pre.fsync, pre.full_page, pre.sync_commit, pre.xid, pre.age,
 pre.bounded, pre.root_only,
 coalesce((
  SELECT
   pg_catalog.set_config('idle_in_transaction_session_timeout', least(rearm.cur_idle_ms, greatest(1::pg_catalog.int8, rearm.rem_ms OPERATOR(pg_catalog.-) 1::pg_catalog.int8))::pg_catalog.text OPERATOR(pg_catalog.||) 'ms', true) IS NOT NULL
   AND pg_catalog.set_config('transaction_timeout', greatest(1::pg_catalog.int8, rearm.rem_ms)::pg_catalog.text OPERATOR(pg_catalog.||) 'ms', true) IS NOT NULL
   AND rearm.rem_ms OPERATOR(pg_catalog.>) 1::pg_catalog.int8
  FROM rearm
 ), false)
FROM pre`, g.xid, g.budgetMS)
	}
	br := g.tx.SendBatch(g.work, &batch)
	_, setErr := br.Exec()
	var queryErr error
	if !requireSameXID {
		queryErr = br.QueryRow().Scan(&isolation, &readOnly, &user, &session, &fsync, &fullPage, &syncCommit, &xid, &age, &bounded, &rootOnly)
	} else {
		queryErr = br.QueryRow().Scan(&isolation, &readOnly, &user, &session, &fsync, &fullPage, &syncCommit, &xid, &age, &bounded, &rootOnly, &rearmed)
	}
	closeErr := br.Close()
	if setErr != nil || queryErr != nil || closeErr != nil {
		return failure(g.work)
	}
	if !bounded || !rootOnly || !rearmed || isolation != "read committed" || readOnly != "off" || user != g.owner.roles.Serving || session != user || fsync != "on" || fullPage != "on" || syncCommit != "on" || age < 0 || age >= 5 {
		return metadata.ErrFailedPrecondition
	}
	if requireSameXID && (g.xid == "" || xid != g.xid) {
		return metadata.ErrFailedPrecondition
	}
	if !requireSameXID {
		if g.xid != "" && g.xid != xid {
			return metadata.ErrFailedPrecondition
		}
		g.xid = xid
	}
	return nil
}

func (g *CurrentGuard) verifyTransaction() error {
	if err := g.verifyTransactionState(false); err != nil {
		return err
	}
	id, err := metadata.VerifyPostgresDatabase(g.work, g.tx)
	if err != nil {
		return err
	}
	b := g.owner.binding
	if id.Database != b.Database || id.OID != b.DatabaseOID || id.MetadataFingerprint != b.MetadataFingerprint {
		return metadata.ErrFailedPrecondition
	}
	if err = verifyPolicyCatalog(g.work, g.tx, b, g.owner.roles, g.owner.role); err != nil {
		return err
	}
	return durableSettings(g.work, g.tx)
}

func (g *CurrentGuard) verifyRootLock() error {
	var xid string
	var rootOnly bool
	err := g.tx.QueryRow(g.work, `WITH x AS MATERIALIZED (SELECT pg_catalog.pg_current_xact_id() AS id) SELECT x.id::pg_catalog.text,`+txRootLockSQL+` FROM x`).Scan(&xid, &rootOnly)
	if err != nil {
		return failure(g.work)
	}
	if !rootOnly || g.xid == "" || xid != g.xid {
		return metadata.ErrFailedPrecondition
	}
	return nil
}

func (g *CurrentGuard) scanCredential(row pgx.Row) error {
	c := g.actor.session.Claims()
	var issuer, subject, class []byte
	var start, end int64
	var revoked bool
	err := row.Scan(&issuer, &subject, &class, &start, &end, &revoked)
	if err != nil || revoked || !bytes.Equal(issuer, []byte(c.Principal.Issuer)) || !bytes.Equal(subject, []byte(c.Principal.Subject)) || !bytes.Equal(class, []byte(c.Principal.Class)) || start != g.actor.credential.NotBeforeUnix || end != g.actor.credential.ExpiresAtUnix || g.actor.credential.Issuer != c.Principal.Issuer || g.actor.credential.Subject != c.Principal.Subject || g.actor.credential.Class != c.Principal.Class || start > c.NotBeforeUnix || end < c.ExpiresAtUnix {
		return metadata.ErrPermissionDenied
	}
	return nil
}

func (g *CurrentGuard) scanSession(row pgx.Row) error {
	c := g.actor.session.Claims()
	var credential, issuer, subject, class, generation, proof []byte
	var start, end int64
	var revoked bool
	err := row.Scan(&credential, &issuer, &subject, &class, &generation, &proof, &start, &end, &revoked)
	hash := g.actor.session.ProofHash()
	if err != nil || revoked || !bytes.Equal(credential, c.CredentialHash[:]) || !bytes.Equal(issuer, []byte(c.Principal.Issuer)) || !bytes.Equal(subject, []byte(c.Principal.Subject)) || !bytes.Equal(class, []byte(c.Principal.Class)) || len(generation) != 8 || binary.BigEndian.Uint64(generation) != c.Generation || !bytes.Equal(proof, hash[:]) || start != c.NotBeforeUnix || end != c.ExpiresAtUnix {
		return metadata.ErrPermissionDenied
	}
	return nil
}

func (g *CurrentGuard) enrolled() error {
	c := g.actor.session.Claims()
	if err := g.scanCredential(g.tx.QueryRow(g.work, `SELECT * FROM scion_policy.lock_credential_shared($1,$2,$3)`, []byte(c.Tenant), c.Repository[:], c.CredentialHash[:])); err != nil {
		return err
	}
	return g.scanSession(g.tx.QueryRow(g.work, `SELECT * FROM scion_policy.lock_session_shared($1,$2,$3)`, []byte(c.Tenant), c.Repository[:], c.Session[:]))
}

// verifyFences checks transaction binding/xid/bounds FIRST (so an unverified
// replacement transaction never acquires locks), then confirms shared
// HEAD -> credential -> session fences in strict lock order, closes that batch,
// and re-verifies full transaction state in a separate query message so any
// pending SIGHUP config reload is observed before admission succeeds.
func (g *CurrentGuard) verifyFences() error {
	if err := g.verifyTransactionState(true); err != nil {
		return err
	}
	c := g.actor.session.Claims()
	var batch pgx.Batch
	batch.Queue(`SELECT version,digest FROM scion_policy.lock_head_shared($1,$2)`, []byte(c.Tenant), c.Repository[:])
	batch.Queue(`SELECT * FROM scion_policy.lock_credential_shared($1,$2,$3)`, []byte(c.Tenant), c.Repository[:], c.CredentialHash[:])
	batch.Queue(`SELECT * FROM scion_policy.lock_session_shared($1,$2,$3)`, []byte(c.Tenant), c.Repository[:], c.Session[:])
	br := g.tx.SendBatch(g.work, &batch)
	var headErr, credErr, sessErr error
	var version, digest []byte
	headErr = br.QueryRow().Scan(&version, &digest)
	credErr = g.scanCredential(br.QueryRow())
	sessErr = g.scanSession(br.QueryRow())
	closeErr := br.Close()
	if g.work.Err() != nil {
		return failure(g.work)
	}
	if headErr != nil || len(version) != 8 || binary.BigEndian.Uint64(version) != g.scope.PolicyVersion || len(digest) != 32 || !bytes.Equal(digest, g.policyDigest[:]) {
		return metadata.ErrPermissionDenied
	}
	if credErr != nil {
		return credErr
	}
	if sessErr != nil {
		return sessErr
	}
	if closeErr != nil {
		return failure(g.work)
	}
	return g.verifyPostFenceState()
}

func (g *CurrentGuard) verifyPostFenceState() error {
	if !currentRealTx(g.tx) {
		return metadata.ErrPermissionDenied
	}
	if err := g.work.Err(); err != nil {
		return failure(g.work)
	}
	if !time.Now().Before(g.deadline) {
		return metadata.ErrFailedPrecondition
	}
	var batch pgx.Batch
	batch.Queue(`SET LOCAL search_path = pg_catalog, pg_temp`)
	batch.Queue(txStateQuerySQL)
	br := g.tx.SendBatch(g.work, &batch)
	_, setErr := br.Exec()
	var isolation, readOnly, user, session, fsync, fullPage, syncCommit, xid string
	var age float64
	var bounded, rootOnly bool
	txErr := br.QueryRow().Scan(&isolation, &readOnly, &user, &session, &fsync, &fullPage, &syncCommit, &xid, &age, &bounded, &rootOnly)
	closeErr := br.Close()
	if setErr != nil || txErr != nil || closeErr != nil {
		return failure(g.work)
	}
	if !bounded || !rootOnly || isolation != "read committed" || readOnly != "off" || user != g.owner.roles.Serving || session != user || fsync != "on" || fullPage != "on" || syncCommit != "on" || age < 0 || age >= 5 || g.xid == "" || xid != g.xid {
		return metadata.ErrFailedPrecondition
	}
	return nil
}

func (g *CurrentGuard) valid(ctx context.Context, tx pgx.Tx, scope metadata.Scope, intent metadata.OperationIntent) error {
	if g.closed || g.failed != nil || ctx == nil || !reflect.ValueOf(ctx).Comparable() || ctx != g.ctx || !currentRealTx(tx) || tx != g.tx || scope != g.scope || intent != g.intent || g.work.Err() != nil {
		return metadata.ErrPermissionDenied
	}
	if g.legacyRead {
		if intent != (metadata.OperationIntent{}) {
			return metadata.ErrPermissionDenied
		}
	} else if g.intent.Validate() != nil {
		return metadata.ErrPermissionDenied
	}
	a, err := g.owner.guardAuthentication(ctx)
	if err != nil || a != g.actor {
		return metadata.ErrPermissionDenied
	}
	return nil
}

func (g *CurrentGuard) identity() authz.Identity {
	c := g.actor.session.Claims()
	return authz.Identity{Principal: c.Principal, Audience: c.Audience, ExpiresAt: time.Unix(c.ExpiresAtUnix, 0)}
}
func (g *CurrentGuard) requireRepository(capability authz.RepositoryCapability) error {
	_, err := g.repository.Evaluate(g.work, g.identity(), policyScope(g.actor.session.Claims()), g.scope.PolicyVersion, capability)
	if err != nil {
		return metadata.ErrPermissionDenied
	}
	return nil
}

// RequireRepository records a sticky denial. All methods require the original
// exact context, transaction, selectors and complete immutable operation intent.
func (g *CurrentGuard) RequireRepository(ctx context.Context, tx pgx.Tx, scope metadata.Scope, intent metadata.OperationIntent, capability authz.RepositoryCapability) error {
	if g == nil || g.self != g {
		return metadata.ErrPermissionDenied
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	err := g.valid(ctx, tx, scope, intent)
	if err == nil {
		err = g.verifyFences()
	}
	if err == nil {
		err = g.requireRepository(capability)
	}
	if err != nil {
		g.failed = err
	}
	return err
}

// RequirePath admits at most 4096 actions and 1 MiB aggregate path bytes. It
// evaluates actual ROOT/ancestor/target rights, without any storage lookup.
func (g *CurrentGuard) RequirePath(ctx context.Context, tx pgx.Tx, scope metadata.Scope, intent metadata.OperationIntent, selection authz.PathSelector, action authz.PathAction) error {
	if g == nil || g.self != g {
		return metadata.ErrPermissionDenied
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	err := g.valid(ctx, tx, scope, intent)
	if err == nil && (g.pathCount >= 4096 || len(selection.Path) > (1<<20)-g.pathBytes) {
		err = metadata.ErrResourceExhausted
	}
	if err == nil {
		err = g.verifyFences()
	}
	if err == nil {
		g.pathCount++
		g.pathBytes += len(selection.Path)
		_, err = g.paths.Evaluate(g.work, g.identity(), policyScope(g.actor.session.Claims()), scope.PolicyVersion, selection, action)
		if err != nil {
			err = metadata.ErrPermissionDenied
		}
	}
	if err != nil {
		g.failed = err
	}
	return err
}

// Finalize checks immediate commit admission; it cannot prove WAL expiry time.
// It does not release fences or admission. Close is still mandatory afterwards.
func (g *CurrentGuard) Finalize(ctx context.Context, tx pgx.Tx, scope metadata.Scope, intent metadata.OperationIntent) error {
	if g == nil || g.self != g {
		return metadata.ErrPermissionDenied
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	err := g.valid(ctx, tx, scope, intent)
	if err == nil {
		err = g.verifyTransaction()
	}
	if err == nil {
		err = g.verifyFences()
	}
	if err == nil && !g.owner.safeTime(g.work, g.actor.session.Claims()) {
		err = metadata.ErrPermissionDenied
	}
	if err != nil {
		g.failed = err
	}
	return err
}

// Close invalidates the guard and releases its Store slot exactly once. SQL
// fences remain held by the caller's transaction until its commit/rollback.
func (g *CurrentGuard) Close() error {
	if g == nil || g.self != g {
		return metadata.ErrPermissionDenied
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.closed {
		g.closed = true
		g.cancel()
		if g.anchored {
			g.owner.releaseTxDeadline(g.conn, g.xid)
		}
		<-g.owner.slots
	}
	return nil
}
