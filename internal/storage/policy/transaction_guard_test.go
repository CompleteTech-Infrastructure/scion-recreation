package policy

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/storage/metadata"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// This fixture uses the independently signed credentials and isolated PG18
// provisioning in runtime_test.go. A skip is not database qualification.
func guardFixture(t *testing.T) (*managementFixture, *Store, context.Context, metadata.Scope, metadata.OperationIntent) {
	t.Helper()
	f := managementSetup(t)
	admin, writer := f.credentials("admin", 1), f.credentials("writer", 2)
	p := f.policy(admin, writer)
	p.Repository.Roles[0].Allow = append(p.Repository.Roles[0].Allow, authz.RepositoryMetadataRead, authz.RepositoryRead)
	p.Paths.Rules = []authz.PathRule{
		{Principal: admin.Session.Claims.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse}},
		{Principal: admin.Session.Claims.Principal, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathRead}},
	}
	b, err := OpenBootstrap(context.Background(), f.config(f.roles.Bootstrap))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	if _, err = b.Bootstrap(context.Background(), BootstrapRequest{Target: admin, Policy: p, RequestID: fixtureRequest(1)}); err != nil {
		t.Fatal(err)
	}
	s, err := Open(context.Background(), f.config(f.roles.Serving))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	ctx, err := s.Authenticate(context.Background(), admin.Identity, admin.Session)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := s.MetadataScope(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := metadata.NewPublicationStatusIntent(ctx, scope, "actual-key")
	if err != nil {
		t.Fatal(err)
	}
	return f, s, ctx, scope, intent
}
func guardTx(t *testing.T, f *managementFixture, opts pgx.TxOptions) pgx.Tx {
	t.Helper()
	c, err := pgx.Connect(context.Background(), f.dsn(f.roles.Serving))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	tx, err := c.BeginTx(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	return tx
}
func TestCurrentGuardSignedBindingAndStickyDenial(t *testing.T) {
	f, s, ctx, scope, intent := guardFixture(t)
	tx := guardTx(t, f, pgx.TxOptions{})
	g, err := s.RecheckCurrent(ctx, tx, scope, intent)
	if err != nil {
		t.Fatal("signed guard", err)
	}
	defer g.Close()
	if err = g.RequireRepository(ctx, tx, scope, intent, authz.RepositoryMetadataRead); err != nil {
		t.Fatal(err)
	}
	if err = g.Finalize(ctx, tx, scope, intent); err != nil {
		t.Fatal(err)
	}
	var copied CurrentGuard
	reflect.ValueOf(&copied).Elem().Set(reflect.ValueOf(g).Elem())
	if copied.Finalize(ctx, tx, scope, intent) == nil {
		t.Fatal("copied guard accepted")
	}
	other, _ := metadata.NewPublicationStatusIntent(ctx, scope, "other")
	if g.RequireRepository(ctx, tx, scope, other, authz.RepositoryMetadataRead) == nil {
		t.Fatal("substituted intent")
	}
	if g.Finalize(ctx, tx, scope, intent) == nil {
		t.Fatal("denial not sticky")
	}
	if err = g.Close(); err != nil {
		t.Fatal(err)
	}
	if g.Finalize(ctx, tx, scope, intent) == nil {
		t.Fatal("closed guard")
	}
}
func TestCurrentGuardRejectsTransactionsAndSelectors(t *testing.T) {
	f, s, ctx, scope, intent := guardFixture(t)
	for _, opts := range []pgx.TxOptions{{AccessMode: pgx.ReadOnly}, {IsoLevel: pgx.RepeatableRead}} {
		tx := guardTx(t, f, opts)
		if g, e := s.RecheckCurrent(ctx, tx, scope, intent); e == nil {
			g.Close()
			t.Fatal("unsafe transaction accepted", opts)
		}
	}
	tx := guardTx(t, f, pgx.TxOptions{})
	wrongVersion := scope
	wrongVersion.PolicyVersion++
	if g, e := s.RecheckCurrent(ctx, tx, wrongVersion, intent); e == nil {
		g.Close()
		t.Fatal("wrong policy version")
	}
	foreign, e := f.db.Begin(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	defer foreign.Rollback(context.Background())
	if g, e := s.RecheckCurrent(ctx, foreign, scope, intent); e == nil {
		g.Close()
		t.Fatal("foreign role")
	}
	closed := guardTx(t, f, pgx.TxOptions{})
	if e := closed.Rollback(context.Background()); e != nil {
		t.Fatal(e)
	}
	if g, e := s.RecheckCurrent(ctx, closed, scope, intent); e == nil {
		g.Close()
		t.Fatal("closed transaction")
	}
	bad := scope
	bad.Principal = "forged"
	if g, e := s.RecheckCurrent(ctx, tx, bad, intent); e == nil {
		g.Close()
		t.Fatal("forged selector")
	}
	if g, e := s.RecheckCurrent(context.Background(), tx, scope, intent); e == nil {
		g.Close()
		t.Fatal("unsigned context")
	}
	nested, err := tx.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer nested.Rollback(context.Background())
	if g, e := s.RecheckCurrent(ctx, nested, scope, intent); e == nil {
		g.Close()
		t.Fatal("nested transaction")
	}
}
func TestCurrentGuardDefaultDenyAndClock(t *testing.T) {
	f, s, ctx, scope, intent := guardFixture(t)
	tx := guardTx(t, f, pgx.TxOptions{})
	g, err := s.RecheckCurrent(ctx, tx, scope, intent)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if err := g.RequirePath(ctx, tx, scope, intent, authz.PathSelector{Path: []byte("public")}, authz.PathRead); err != nil {
		t.Fatal("signed allowed path", err)
	}
	if g.RequirePath(ctx, tx, scope, intent, authz.PathSelector{Path: []byte("private")}, authz.PathRead) == nil {
		t.Fatal("default path allowed")
	}
	if g.Finalize(ctx, tx, scope, intent) == nil {
		t.Fatal("path denial not sticky")
	}
	tx2 := guardTx(t, f, pgx.TxOptions{})
	g2, err := s.RecheckCurrent(ctx, tx2, scope, intent)
	if err != nil {
		t.Fatal(err)
	}
	defer g2.Close()
	f.clockError.Store(true)
	if g2.Finalize(ctx, tx2, scope, intent) == nil {
		t.Fatal("unknown clock accepted")
	}
}

// Two real shared guards must coexist and fence a terminal credential update.
func TestCurrentGuardSharedOverlapAndRevocationFence(t *testing.T) {
	f, s, ctx, scope, intent := guardFixture(t)
	tx1 := guardTx(t, f, pgx.TxOptions{})
	tx2 := guardTx(t, f, pgx.TxOptions{})
	g1, e := s.RecheckCurrent(ctx, tx1, scope, intent)
	if e != nil {
		t.Fatal(e)
	}
	defer g1.Close()
	g2, e := s.RecheckCurrent(ctx, tx2, scope, intent)
	if e != nil {
		t.Fatal("shared guard overlap", e)
	}
	defer g2.Close()
	a := ctx.Value(authenticatedKey{}).(authenticated)
	hash := a.session.Claims().CredentialHash
	started, done := make(chan struct{}), make(chan error, 1)
	go func() {
		close(started)
		_, err := f.db.Exec(context.Background(), "UPDATE scion_policy.credential_state SET revoked=true WHERE credential_hash=$1", hash[:])
		done <- err
	}()
	<-started
	waiting := false
	for until := time.Now().Add(time.Second); time.Now().Before(until); {
		if err := f.admin.QueryRow(context.Background(), "SELECT EXISTS (SELECT FROM pg_catalog.pg_stat_activity WHERE datname=$1 AND wait_event_type='Lock' AND query LIKE 'UPDATE scion_policy.credential_state%')", f.name).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("revocation crossed shared fences: %v", err)
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !waiting {
		t.Fatal("revocation did not reach credential lock")
	}
	if e = tx1.Rollback(context.Background()); e != nil {
		t.Fatal(e)
	}
	select {
	case err := <-done:
		t.Fatalf("revocation crossed second fence: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if e = tx2.Rollback(context.Background()); e != nil {
		t.Fatal(e)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("revocation did not proceed")
	}
	tx3 := guardTx(t, f, pgx.TxOptions{})
	if g, e := s.RecheckCurrent(ctx, tx3, scope, intent); e == nil {
		g.Close()
		t.Fatal("revoked credential admitted")
	}
}

func TestCurrentGuardRejectsRawSavepointBeforeAdmission(t *testing.T) {
	f, s, ctx, scope, intent := guardFixture(t)
	a, err := OpenAdmin(context.Background(), f.config(f.roles.Admin))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	admin := f.credentials("admin", 1)
	writer := f.credentials("writer", 2)
	p := f.policy(admin, writer)
	p.Repository.Roles[0].Allow = append(p.Repository.Roles[0].Allow, authz.RepositoryMetadataRead, authz.RepositoryRead)
	p.Paths.Rules = []authz.PathRule{
		{Principal: admin.Session.Claims.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse}},
		{Principal: admin.Session.Claims.Principal, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathRead}},
	}

	for _, name := range []string{"bare_savepoint", "write_in_savepoint", "nested_savepoints"} {
		t.Run(name, func(t *testing.T) {
			tx := guardTx(t, f, pgx.TxOptions{})
			if _, err := tx.Exec(ctx, "SAVEPOINT outer_sp"); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "write_in_savepoint":
				if _, err := tx.Exec(ctx, "CREATE TEMP TABLE pg_temp.sp_probe(n int) ON COMMIT DROP"); err != nil {
					t.Fatal(err)
				}
			case "nested_savepoints":
				if _, err := tx.Exec(ctx, "SAVEPOINT inner_sp"); err != nil {
					t.Fatal(err)
				}
			}
			if g, err := s.RecheckCurrent(ctx, tx, scope, intent); err == nil {
				g.Close()
				t.Fatal("savepoint transaction admitted")
			}
			if len(s.slots) != 0 {
				t.Fatal("rejected savepoint leaked store slot")
			}
			if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT outer_sp"); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, "RELEASE SAVEPOINT outer_sp"); err != nil {
				t.Fatal(err)
			}
		})
	}

	// A savepoint released before admission leaves no active subtransaction.
	txClean := guardTx(t, f, pgx.TxOptions{})
	if _, err := txClean.Exec(ctx, "SAVEPOINT done_sp"); err != nil {
		t.Fatal(err)
	}
	if _, err := txClean.Exec(ctx, "CREATE TEMP TABLE pg_temp.sp_clean(n int) ON COMMIT DROP"); err != nil {
		t.Fatal(err)
	}
	if _, err := txClean.Exec(ctx, "RELEASE SAVEPOINT done_sp"); err != nil {
		t.Fatal(err)
	}
	g, err := s.RecheckCurrent(ctx, txClean, scope, intent)
	if err != nil {
		t.Fatal("released savepoint rejected:", err)
	}
	if err := g.RequireRepository(ctx, txClean, scope, intent, authz.RepositoryMetadataRead); err != nil {
		g.Close()
		t.Fatal(err)
	}
	if err := g.RequirePath(ctx, txClean, scope, intent, authz.PathSelector{Path: []byte("public")}, authz.PathRead); err != nil {
		g.Close()
		t.Fatal(err)
	}
	if err := g.Finalize(ctx, txClean, scope, intent); err != nil {
		g.Close()
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	if err := txClean.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	// Rolling back a savepoint created after top-level admission must not release fences.
	txAfter := guardTx(t, f, pgx.TxOptions{})
	gAfter, err := s.RecheckCurrent(ctx, txAfter, scope, intent)
	if err != nil {
		t.Fatal(err)
	}
	defer gAfter.Close()
	if _, err := txAfter.Exec(ctx, "SAVEPOINT post_sp"); err != nil {
		t.Fatal(err)
	}
	if _, err := txAfter.Exec(ctx, "ROLLBACK TO SAVEPOINT post_sp"); err != nil {
		t.Fatal(err)
	}
	if _, err := txAfter.Exec(ctx, "RELEASE SAVEPOINT post_sp"); err != nil {
		t.Fatal(err)
	}
	casDone := make(chan error, 1)
	expected, next := fixtureHead(t, f, p), nextFixturePolicy(t, p)
	go func() {
		_, e := a.CompareAndSwapPolicy(context.Background(), admin, expected, next, fixtureRequest(81))
		casDone <- e
	}()
	adversarialWaitForLock(t, f, casDone, "%lock_head%")
	if err := gAfter.Finalize(ctx, txAfter, scope, intent); err != nil {
		t.Fatal("top-level fence lost after post-admission savepoint rollback:", err)
	}
	if err := txAfter.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-casDone; err != nil {
		t.Fatal(err)
	}
}

func TestCurrentGuardDefendsDecisionsAgainstLostFences(t *testing.T) {
	mutations := []string{"session_revocation", "credential_revocation", "policy_cas", "chain_only"}
	decisions := []string{"require_repository", "require_path", "finalize"}

	for _, mut := range mutations {
		for _, dec := range decisions {
			t.Run(mut+"/"+dec, func(t *testing.T) {
				f, s, _, _, _ := guardFixture(t)
				admin := f.credentials("admin", 1)
				writer := f.credentials("writer", 2)
				p := f.policy(admin, writer)
				p.Repository.Roles[0].Allow = append(p.Repository.Roles[0].Allow, authz.RepositoryMetadataRead, authz.RepositoryRead)
				p.Paths.Rules = []authz.PathRule{
					{Principal: admin.Session.Claims.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse}},
					{Principal: admin.Session.Claims.Principal, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathRead}},
				}
				a, err := OpenAdmin(context.Background(), f.config(f.roles.Admin))
				if err != nil {
					t.Fatal(err)
				}
				defer a.Close()

				// Enroll a second active admin when testing credential/session revocation so
				// the actor revoking the target can be a distinct enrolled admin or self.
				target := f.credentials("admin", 3)
				enrollFixture(t, a, admin, target, 41)
				targetCtx, err := s.Authenticate(context.Background(), target.Identity, target.Session)
				if err != nil {
					t.Fatal(err)
				}
				targetScope, err := s.MetadataScope(targetCtx, 0)
				if err != nil {
					t.Fatal(err)
				}
				targetIntent, err := metadata.NewPublicationStatusIntent(targetCtx, targetScope, "lost-fence")
				if err != nil {
					t.Fatal(err)
				}

				tx := guardTx(t, f, pgx.TxOptions{})
				g, err := s.RecheckCurrent(targetCtx, tx, targetScope, targetIntent)
				if err != nil {
					t.Fatal(err)
				}
				defer g.Close()

				// Drop PostgreSQL fences without modifying pgx's dbTx nesting or closed state.
				if _, err := tx.Exec(targetCtx, "ROLLBACK AND CHAIN"); err != nil {
					t.Fatal(err)
				}

				switch mut {
				case "session_revocation":
					if _, err := a.RevokeSession(context.Background(), admin, SessionRevocation{SessionID: target.Session.Claims.Session, RequestID: fixtureRequest(42)}); err != nil {
						t.Fatal(err)
					}
				case "credential_revocation":
					if _, err := a.RevokeCredential(context.Background(), admin, CredentialRevocation{CredentialHash: target.Session.Claims.CredentialHash, RequestID: fixtureRequest(43)}); err != nil {
						t.Fatal(err)
					}
				case "policy_cas":
					expected, next := fixtureHead(t, f, p), nextFixturePolicy(t, p)
					if _, err := a.CompareAndSwapPolicy(context.Background(), admin, expected, next, fixtureRequest(44)); err != nil {
						t.Fatal(err)
					}
				case "chain_only":
				}

				switch dec {
				case "require_repository":
					err = g.RequireRepository(targetCtx, tx, targetScope, targetIntent, authz.RepositoryMetadataRead)
				case "require_path":
					err = g.RequirePath(targetCtx, tx, targetScope, targetIntent, authz.PathSelector{Path: []byte("public")}, authz.PathRead)
				case "finalize":
					err = g.Finalize(targetCtx, tx, targetScope, targetIntent)
				}
				if !errors.Is(err, metadata.ErrFailedPrecondition) {
					t.Fatalf("%s after %s: got %v, want ErrFailedPrecondition", dec, mut, err)
				}
				if g.Finalize(targetCtx, tx, targetScope, targetIntent) == nil {
					t.Fatal("lost-fence denial was not sticky")
				}
				// On chain_only, the replacement transaction was never locked by verifyFences,
				// so subsequent policy CAS and session revocation must commit immediately.
				if mut == "chain_only" {
					expected, next := fixtureHead(t, f, p), nextFixturePolicy(t, p)
					casCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					_, casErr := a.CompareAndSwapPolicy(casCtx, admin, expected, next, fixtureRequest(45))
					cancel()
					if casErr != nil {
						t.Fatalf("unverified replacement transaction blocked policy CAS after denial: %v", casErr)
					}
					revCtx, cancelRev := context.WithTimeout(context.Background(), 2*time.Second)
					_, revErr := a.RevokeSession(revCtx, admin, SessionRevocation{SessionID: target.Session.Claims.Session, RequestID: fixtureRequest(46)})
					cancelRev()
					if revErr != nil {
						t.Fatalf("unverified replacement transaction blocked session revocation after denial: %v", revErr)
					}
				}
			})
		}
	}
}

func TestCurrentGuardVerifiesHeadDigestWithoutXIDChange(t *testing.T) {
	for _, dec := range []string{"require_repository", "require_path", "finalize"} {
		t.Run(dec, func(t *testing.T) {
			f, s, ctx, scope, intent := guardFixture(t)
			tx := guardTx(t, f, pgx.TxOptions{})
			g, err := s.RecheckCurrent(ctx, tx, scope, intent)
			if err != nil {
				t.Fatal(err)
			}
			defer g.Close()
			g.policyDigest[0] ^= 1
			switch dec {
			case "require_repository":
				err = g.RequireRepository(ctx, tx, scope, intent, authz.RepositoryMetadataRead)
			case "require_path":
				err = g.RequirePath(ctx, tx, scope, intent, authz.PathSelector{Path: []byte("public")}, authz.PathRead)
			case "finalize":
				err = g.Finalize(ctx, tx, scope, intent)
			}
			if !errors.Is(err, metadata.ErrPermissionDenied) {
				t.Fatalf("%s with mismatched HEAD digest: got %v, want ErrPermissionDenied", dec, err)
			}
		})
	}
}

func TestCurrentGuardEnforcesTotalTimeoutOnMetadataParams(t *testing.T) {
	f, s, ctx, scope, intent := guardFixture(t)
	newMetadataConn := func(t *testing.T, presetMS string) *pgx.Conn {
		t.Helper()
		cfg, err := pgx.ParseConfig(f.dsn(f.roles.Serving))
		if err != nil {
			t.Fatal(err)
		}
		cfg.RuntimeParams["statement_timeout"] = "5000"
		cfg.RuntimeParams["lock_timeout"] = "1000"
		cfg.RuntimeParams["idle_in_transaction_session_timeout"] = "5000"
		cfg.RuntimeParams["transaction_timeout"] = presetMS
		cfg.RuntimeParams["search_path"] = "pg_catalog"
		conn, err := pgx.ConnectConfig(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		return conn
	}
	assertTransactionTimeoutErr := func(t *testing.T, err error) {
		t.Helper()
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "25P04" {
			return
		}
		t.Fatalf("expected SQLSTATE 25P04 (transaction timeout), got: %v", err)
	}

	t.Run("metadata_10s_aged_and_repeated_admission", func(t *testing.T) {
		conn := newMetadataConn(t, "10000")
		beginAt := time.Now()
		tx, err := conn.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())

		// Age the transaction to ~2.1s before first admission.
		for i := 0; i < 5; i++ {
			var n int
			if err := tx.QueryRow(context.Background(), `SELECT 1 FROM (SELECT pg_catalog.pg_sleep(0.42)) s`).Scan(&n); err != nil {
				t.Fatal(err)
			}
		}
		g1, err := s.RecheckCurrent(ctx, tx, scope, intent)
		if err != nil {
			t.Fatal("aged metadata-param RecheckCurrent:", err)
		}
		defer g1.Close()

		var remInterval string
		var bounded bool
		if err := tx.QueryRow(context.Background(), `SELECT pg_catalog.current_setting('transaction_timeout'), pg_catalog.current_setting('transaction_timeout')::pg_catalog.interval OPERATOR(pg_catalog.<=) '3.5 seconds'::pg_catalog.interval AND pg_catalog.current_setting('idle_in_transaction_session_timeout')::pg_catalog.interval OPERATOR(pg_catalog.<) pg_catalog.current_setting('transaction_timeout')::pg_catalog.interval`).Scan(&remInterval, &bounded); err != nil || !bounded {
			t.Fatalf("transaction_timeout/idle_timeout not tightened properly: %q %t %v", remInterval, bounded, err)
		}

		// Age past 2.55s, then call RecheckCurrent a second time on the same tx.
		// Without BEGIN anchoring, double-subtracting age from ~2.9s remaining
		// would leave ~350ms and expire by ~2.9s instead of surviving past 4.3s.
		var n int
		if err := tx.QueryRow(context.Background(), `SELECT 1 FROM (SELECT pg_catalog.pg_sleep(0.45)) s`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		g2, err := s.RecheckCurrent(ctx, tx, scope, intent)
		if err != nil {
			t.Fatal("second RecheckCurrent after >2.55s:", err)
		}
		defer g2.Close()

		// Must survive past 4.35s from BEGIN (impossible under double-subtraction
		// which would die around ~2.9s).
		for i := 0; i < 3; i++ {
			if err := tx.QueryRow(context.Background(), `SELECT 1 FROM (SELECT pg_catalog.pg_sleep(0.6)) s`).Scan(&n); err != nil {
				t.Fatalf("second admission armed premature timeout at %v: %v", time.Since(beginAt), err)
			}
		}
		if elapsed := time.Since(beginAt); elapsed < 4300*time.Millisecond {
			t.Fatalf("expected survival past 4.3s, elapsed %v", elapsed)
		}

		// Keep active with short sleeps (<2s statement_timeout, <5s idle) until server terminates at <=5.2s.
		waitCtx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		defer cancel()
		var termErr error
		for time.Since(beginAt) < 6000*time.Millisecond {
			if e := tx.QueryRow(waitCtx, `SELECT 1 FROM (SELECT pg_catalog.pg_sleep(0.15)) s`).Scan(&n); e != nil {
				termErr = e
				break
			}
		}
		elapsed := time.Since(beginAt)
		if termErr == nil {
			t.Fatalf("server did not terminate transaction within %v", elapsed)
		}
		if elapsed > 5200*time.Millisecond {
			t.Fatalf("server terminated too late at %v > 5.2s: %v", elapsed, termErr)
		}
		assertTransactionTimeoutErr(t, termErr)
	})

	t.Run("tighter_1s_ignores_guc_budget", func(t *testing.T) {
		conn := newMetadataConn(t, "1000")
		beginAt := time.Now()
		tx, err := conn.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())

		// Caller sets custom GUC before RecheckCurrent; guard must ignore it and keep 1s preset.
		if _, err := tx.Exec(context.Background(), `SET LOCAL scion.guard_tx_budget_ms = '5000'`); err != nil {
			t.Fatal(err)
		}
		g, err := s.RecheckCurrent(ctx, tx, scope, intent)
		if err != nil {
			t.Fatal(err)
		}
		defer g.Close()

		waitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var termErr error
		for time.Since(beginAt) < 2500*time.Millisecond {
			var n int
			if e := tx.QueryRow(waitCtx, `SELECT 1 FROM (SELECT pg_catalog.pg_sleep(0.15)) s`).Scan(&n); e != nil {
				termErr = e
				break
			}
		}
		elapsed := time.Since(beginAt)
		if termErr == nil {
			t.Fatalf("server did not terminate 1s transaction within %v", elapsed)
		}
		if elapsed > 1600*time.Millisecond {
			t.Fatalf("1s transaction terminated too late at %v: %v", elapsed, termErr)
		}
		assertTransactionTimeoutErr(t, termErr)
	})
}

func TestCurrentGuardSavepointErrorKeepsIdleExpiryBound(t *testing.T) {
	f, s, ctx, scope, intent := guardFixture(t)
	tx := guardTx(t, f, pgx.TxOptions{})
	beginAt := time.Now()
	for i := 0; i < 5; i++ {
		var n int
		if err := tx.QueryRow(context.Background(), `SELECT 1 FROM (SELECT pg_catalog.pg_sleep(0.5)) s`).Scan(&n); err != nil {
			t.Fatal(err)
		}
	}
	g, err := s.RecheckCurrent(ctx, tx, scope, intent)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	// Trigger a statement error inside a savepoint and roll back to it, which
	// clears PostgreSQL's transaction_timeout. Idle timeout (< transaction_timeout)
	// must still terminate the backend before 5.2s from BEGIN without further guard calls.
	if _, err := tx.Exec(context.Background(), `SAVEPOINT err_sp`); err != nil {
		t.Fatal(err)
	}
	var bad int
	if err := tx.QueryRow(context.Background(), `SELECT 1/0`).Scan(&bad); err == nil {
		t.Fatal("expected division by zero error")
	}
	if _, err := tx.Exec(context.Background(), `ROLLBACK TO SAVEPOINT err_sp`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(context.Background(), `RELEASE SAVEPOINT err_sp`); err != nil {
		t.Fatal(err)
	}

	waitCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	err = tx.Conn().PgConn().WaitForNotification(waitCtx)
	elapsed := time.Since(beginAt)
	if err == nil {
		t.Fatalf("expected idle-in-transaction termination by %v", elapsed)
	}
	if elapsed > 5200*time.Millisecond {
		t.Fatalf("idle-in-transaction terminated too late at %v > 5.2s: %v", elapsed, err)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "25P03" {
		t.Fatalf("expected SQLSTATE 25P03 (idle-in-transaction timeout), got: %v", err)
	}
}

func TestCurrentGuardPreLockedParentWithSavepoint(t *testing.T) {
	f, s, ctx, scope, intent := guardFixture(t)
	claims := ctx.Value(authenticatedKey{}).(authenticated).session.Claims()
	prelockRows := func(t *testing.T, tx pgx.Tx) {
		t.Helper()
		var ver, dig []byte
		if err := tx.QueryRow(context.Background(), `SELECT version, digest FROM scion_policy.lock_head_shared($1,$2)`, []byte(claims.Tenant), claims.Repository[:]).Scan(&ver, &dig); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(context.Background(), `SELECT count(*) FROM scion_policy.lock_credential_shared($1,$2,$3)`, []byte(claims.Tenant), claims.Repository[:], claims.CredentialHash[:]).Scan(new(int)); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(context.Background(), `SELECT count(*) FROM scion_policy.lock_session_shared($1,$2,$3)`, []byte(claims.Tenant), claims.Repository[:], claims.Session[:]).Scan(new(int)); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("unbounded_prelocked", func(t *testing.T) {
		tx := guardTx(t, f, pgx.TxOptions{})
		prelockRows(t, tx)
		if _, err := tx.Exec(context.Background(), `SAVEPOINT pre_sp`); err != nil {
			t.Fatal(err)
		}
		if g, err := s.RecheckCurrent(ctx, tx, scope, intent); !errors.Is(err, metadata.ErrFailedPrecondition) {
			if g != nil {
				g.Close()
			}
			t.Fatalf("expected ErrFailedPrecondition for pre-locked parent inside savepoint, got %v", err)
		}
		if _, err := tx.Exec(context.Background(), `ROLLBACK TO SAVEPOINT pre_sp`); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("spoofed_savepoint_timeouts", func(t *testing.T) {
		tx := guardTx(t, f, pgx.TxOptions{})
		prelockRows(t, tx)
		if _, err := tx.Exec(context.Background(), `SAVEPOINT pre_sp`); err != nil {
			t.Fatal(err)
		}
		for _, stmt := range []string{
			`SET LOCAL statement_timeout = '2000ms'`,
			`SET LOCAL lock_timeout = '1000ms'`,
			`SET LOCAL idle_in_transaction_session_timeout = '4999ms'`,
			`SET LOCAL transaction_timeout = '5000ms'`,
			`SET LOCAL synchronous_commit = 'on'`,
		} {
			if _, err := tx.Exec(context.Background(), stmt); err != nil {
				t.Fatal(err)
			}
		}
		if g, err := s.RecheckCurrent(ctx, tx, scope, intent); !errors.Is(err, metadata.ErrFailedPrecondition) {
			if g != nil {
				g.Close()
			}
			t.Fatalf("expected ErrFailedPrecondition when savepoint spoofs SET LOCAL timeouts, got %v", err)
		}
		if _, err := tx.Exec(context.Background(), `ROLLBACK TO SAVEPOINT pre_sp`); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("prebounded_prelocked_and_released", func(t *testing.T) {
		cfg, err := pgx.ParseConfig(f.dsn(f.roles.Serving))
		if err != nil {
			t.Fatal(err)
		}
		cfg.RuntimeParams["statement_timeout"] = "2000"
		cfg.RuntimeParams["lock_timeout"] = "1000"
		cfg.RuntimeParams["idle_in_transaction_session_timeout"] = "4999"
		cfg.RuntimeParams["transaction_timeout"] = "5000"
		conn, err := pgx.ConnectConfig(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(context.Background())
		tx, err := conn.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		prelockRows(t, tx)
		if _, err := tx.Exec(context.Background(), `SAVEPOINT pre_sp`); err != nil {
			t.Fatal(err)
		}
		if g, err := s.RecheckCurrent(ctx, tx, scope, intent); !errors.Is(err, metadata.ErrFailedPrecondition) {
			if g != nil {
				g.Close()
			}
			t.Fatalf("expected ErrFailedPrecondition inside active savepoint, got %v", err)
		}
		if _, err := tx.Exec(context.Background(), `ROLLBACK TO SAVEPOINT pre_sp`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(context.Background(), `RELEASE SAVEPOINT pre_sp`); err != nil {
			t.Fatal(err)
		}
		g, err := s.RecheckCurrent(ctx, tx, scope, intent)
		if err != nil {
			t.Fatal("released savepoint on pre-locked parent rejected:", err)
		}
		defer g.Close()
		if err := g.Finalize(ctx, tx, scope, intent); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("rejected_savepoint_does_not_anchor_prelocked_bypass", func(t *testing.T) {
		tx := guardTx(t, f, pgx.TxOptions{})
		if _, err := tx.Exec(context.Background(), `SAVEPOINT s1`); err != nil {
			t.Fatal(err)
		}
		if g, err := s.RecheckCurrent(ctx, tx, scope, intent); err == nil {
			g.Close()
			t.Fatal("savepoint before admission succeeded")
		}
		if _, err := tx.Exec(context.Background(), `ROLLBACK TO SAVEPOINT s1`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(context.Background(), `RELEASE SAVEPOINT s1`); err != nil {
			t.Fatal(err)
		}
		prelockRows(t, tx)
		if _, err := tx.Exec(context.Background(), `SAVEPOINT s2`); err != nil {
			t.Fatal(err)
		}
		if g, err := s.RecheckCurrent(ctx, tx, scope, intent); !errors.Is(err, metadata.ErrFailedPrecondition) {
			if g != nil {
				g.Close()
			}
			t.Fatalf("expected ErrFailedPrecondition after prior rejected savepoint, got %v", err)
		}
	})

	t.Run("probe_table_collision_no_poison", func(t *testing.T) {
		tx := guardTx(t, f, pgx.TxOptions{})
		if _, err := tx.Exec(context.Background(), `CREATE TEMP TABLE pg_temp._scion_guard_root_probe(n int) ON COMMIT DROP`); err != nil {
			t.Fatal(err)
		}
		if g, err := s.RecheckCurrent(ctx, tx, scope, intent); !errors.Is(err, metadata.ErrFailedPrecondition) {
			if g != nil {
				g.Close()
			}
			t.Fatalf("expected ErrFailedPrecondition on probe table collision, got %v", err)
		}
		var n int
		if err := tx.QueryRow(context.Background(), `SELECT 1`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("pre-DDL collision poisoned caller transaction: n=%d err=%v", n, err)
		}
	})
}

func TestCurrentGuardAnchoredDeadlineSurvivesManyShortTxs(t *testing.T) {
	f, s, ctx, scope, intent := guardFixture(t)
	open10sConn := func(t *testing.T) *pgx.Conn {
		t.Helper()
		cfg, err := pgx.ParseConfig(f.dsn(f.roles.Serving))
		if err != nil {
			t.Fatal(err)
		}
		cfg.RuntimeParams["statement_timeout"] = "5000"
		cfg.RuntimeParams["lock_timeout"] = "1000"
		cfg.RuntimeParams["idle_in_transaction_session_timeout"] = "5000"
		cfg.RuntimeParams["transaction_timeout"] = "10000"
		cfg.RuntimeParams["search_path"] = "pg_catalog"
		conn, err := pgx.ConnectConfig(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		return conn
	}

	conn0 := open10sConn(t)
	beginAt := time.Now()
	tx0, err := conn0.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx0.Rollback(context.Background())

	for i := 0; i < 5; i++ {
		var n int
		if err := tx0.QueryRow(context.Background(), `SELECT 1 FROM (SELECT pg_catalog.pg_sleep(0.42)) s`).Scan(&n); err != nil {
			t.Fatal(err)
		}
	}
	g0, err := s.RecheckCurrent(ctx, tx0, scope, intent)
	if err != nil {
		t.Fatal(err)
	}
	defer g0.Close()

	// Complete >64 (70) short guarded transactions while tx0 stays active.
	loopConn := open10sConn(t)
	for i := 0; i < 70; i++ {
		txi, err := loopConn.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		gi, err := s.RecheckCurrent(ctx, txi, scope, intent)
		if err != nil {
			_ = txi.Rollback(context.Background())
			t.Fatalf("short tx %d failed: %v", i, err)
		}
		if err := gi.Close(); err != nil {
			_ = txi.Rollback(context.Background())
			t.Fatal(err)
		}
		if err := txi.Rollback(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	// Open a bare savepoint on tx0 and re-admit: tx0's entry must still be
	// anchored (never evicted by the 70 completed txs), skipping probeBatch and
	// preserving the original BEGIN + 5s budget without double-subtracting age.
	if _, err := tx0.Exec(context.Background(), `SAVEPOINT nested_after_70`); err != nil {
		t.Fatal(err)
	}
	g0b, err := s.RecheckCurrent(ctx, tx0, scope, intent)
	if err != nil {
		t.Fatalf("tx0 lost anchored deadline after 70 short txs: %v", err)
	}
	defer g0b.Close()

	var n int
	for time.Since(beginAt) < 4350*time.Millisecond {
		if err := tx0.QueryRow(context.Background(), `SELECT 1 FROM (SELECT pg_catalog.pg_sleep(0.3)) s`).Scan(&n); err != nil {
			t.Fatalf("tx0 died prematurely at %v: %v", time.Since(beginAt), err)
		}
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var termErr error
	for time.Since(beginAt) < 6000*time.Millisecond {
		if e := tx0.QueryRow(waitCtx, `SELECT 1 FROM (SELECT pg_catalog.pg_sleep(0.15)) s`).Scan(&n); e != nil {
			termErr = e
			break
		}
	}
	elapsed := time.Since(beginAt)
	if termErr == nil || elapsed > 5200*time.Millisecond {
		t.Fatalf("expected termination <= 5.2s, elapsed=%v err=%v", elapsed, termErr)
	}
	var pgErr *pgconn.PgError
	if !errors.As(termErr, &pgErr) || pgErr.Code != "25P04" {
		t.Fatalf("expected SQLSTATE 25P04, got: %v", termErr)
	}
}

func TestCurrentGuardRejectsStaleTxAfterUnchainedCommitOrRollback(t *testing.T) {
	f, s, ctx, scope, intent := guardFixture(t)
	for _, sql := range []string{"COMMIT", "ROLLBACK"} {
		t.Run("before_admission/"+sql, func(t *testing.T) {
			tx := guardTx(t, f, pgx.TxOptions{})
			if _, err := tx.Exec(ctx, sql); err != nil {
				t.Fatal(err)
			}
			if g, err := s.RecheckCurrent(ctx, tx, scope, intent); !errors.Is(err, metadata.ErrPermissionDenied) {
				if g != nil {
					g.Close()
				}
				t.Fatalf("stale handle after raw %s admitted: err=%v", sql, err)
			}
		})
		t.Run("after_admission/"+sql, func(t *testing.T) {
			for _, dec := range []string{"require_repository", "require_path", "finalize"} {
				t.Run(dec, func(t *testing.T) {
					tx := guardTx(t, f, pgx.TxOptions{})
					g, err := s.RecheckCurrent(ctx, tx, scope, intent)
					if err != nil {
						t.Fatal(err)
					}
					defer g.Close()
					if _, err := tx.Exec(ctx, sql); err != nil {
						t.Fatal(err)
					}
					switch dec {
					case "require_repository":
						err = g.RequireRepository(ctx, tx, scope, intent, authz.RepositoryMetadataRead)
					case "require_path":
						err = g.RequirePath(ctx, tx, scope, intent, authz.PathSelector{Path: []byte("public")}, authz.PathRead)
					case "finalize":
						err = g.Finalize(ctx, tx, scope, intent)
					}
					if !errors.Is(err, metadata.ErrPermissionDenied) {
						t.Fatalf("%s after raw %s: got %v, want ErrPermissionDenied", dec, sql, err)
					}
				})
			}
		})
	}
}

func TestCurrentGuardChainedRollbackWithValidTimeouts(t *testing.T) {
	f, s, ctx, scope, intent := guardFixture(t)
	a, err := OpenAdmin(context.Background(), f.config(f.roles.Admin))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	admin := f.credentials("admin", 1)
	writer := f.credentials("writer", 2)
	p := f.policy(admin, writer)
	p.Repository.Roles[0].Allow = append(p.Repository.Roles[0].Allow, authz.RepositoryMetadataRead, authz.RepositoryRead)
	p.Paths.Rules = []authz.PathRule{
		{Principal: admin.Session.Claims.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse}},
		{Principal: admin.Session.Claims.Principal, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathRead}},
	}

	cfg, err := pgx.ParseConfig(f.dsn(f.roles.Serving))
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["statement_timeout"] = "2000"
	cfg.RuntimeParams["lock_timeout"] = "1000"
	cfg.RuntimeParams["idle_in_transaction_session_timeout"] = "4999"
	cfg.RuntimeParams["transaction_timeout"] = "5000"
	cfg.RuntimeParams["search_path"] = "pg_catalog,pg_temp"
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())

	tx, err := conn.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())

	g, err := s.RecheckCurrent(ctx, tx, scope, intent)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if _, err := tx.Exec(ctx, "ROLLBACK AND CHAIN"); err != nil {
		t.Fatal(err)
	}
	// Even with valid connection-level timeout bounds and anchored Go budget,
	// XID mismatch must fail with ErrFailedPrecondition BEFORE acquiring any fences.
	if err := g.RequireRepository(ctx, tx, scope, intent, authz.RepositoryMetadataRead); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("expected ErrFailedPrecondition on XID mismatch, got %v", err)
	}
	expected, next := fixtureHead(t, f, p), nextFixturePolicy(t, p)
	if _, err := a.CompareAndSwapPolicy(context.Background(), admin, expected, next, fixtureRequest(95)); err != nil {
		t.Fatalf("rejected XID mismatch acquired HEAD lock and blocked CAS: %v", err)
	}
	sessID := ctx.Value(authenticatedKey{}).(authenticated).session.Claims().Session
	if _, err := a.RevokeSession(context.Background(), admin, SessionRevocation{SessionID: sessID, RequestID: fixtureRequest(96)}); err != nil {
		t.Fatalf("rejected XID mismatch acquired session lock and blocked revocation: %v", err)
	}
}

func TestCurrentGuardBareSavepoints(t *testing.T) {
	f, s, ctx, scope, intent := guardFixture(t)
	a, err := OpenAdmin(context.Background(), f.config(f.roles.Admin))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	// Bare savepoint before any top-level fence admission must be rejected.
	txBareBefore := guardTx(t, f, pgx.TxOptions{})
	if _, err := txBareBefore.Exec(ctx, "SAVEPOINT bare_before"); err != nil {
		t.Fatal(err)
	}
	if g, err := s.RecheckCurrent(ctx, txBareBefore, scope, intent); err == nil {
		g.Close()
		t.Fatal("bare savepoint before admission succeeded")
	}
	if err := txBareBefore.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	// If the parent already holds the top-level fences, a subsequent bare savepoint
	// reuses those parent locks and rolling it back cannot release them.
	tx := guardTx(t, f, pgx.TxOptions{})
	g1, err := s.RecheckCurrent(ctx, tx, scope, intent)
	if err != nil {
		t.Fatal(err)
	}
	defer g1.Close()
	if _, err := tx.Exec(ctx, "SAVEPOINT bare_after"); err != nil {
		t.Fatal(err)
	}
	g2, err := s.RecheckCurrent(ctx, tx, scope, intent)
	if err != nil {
		t.Fatal("nested admission reusing parent top-level locks:", err)
	}
	defer g2.Close()
	if err := g1.RequireRepository(ctx, tx, scope, intent, authz.RepositoryMetadataRead); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT bare_after"); err != nil {
		t.Fatal(err)
	}
	if err := g1.Finalize(ctx, tx, scope, intent); err != nil {
		t.Fatal(err)
	}
	id := ctx.Value(authenticatedKey{}).(authenticated).session.Claims().Session
	done := make(chan error, 1)
	go func() {
		_, e := a.RevokeSession(context.Background(), f.credentials("admin", 1), SessionRevocation{SessionID: id, RequestID: fixtureRequest(91)})
		done <- e
	}()
	adversarialWaitForLock(t, f, done, "%lock_session%")
	if err := tx.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestCurrentGuardRejectsSubtransactionAndSearchPathDrift(t *testing.T) {
	f, s, ctx, scope, intent := guardFixture(t)
	tx := guardTx(t, f, pgx.TxOptions{})
	g, err := s.RecheckCurrent(ctx, tx, scope, intent)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if _, err := tx.Exec(ctx, "SAVEPOINT sub"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "CREATE TEMP TABLE pg_temp.sub_drift(n int) ON COMMIT DROP"); err != nil {
		t.Fatal(err)
	}
	if g.RequireRepository(ctx, tx, scope, intent, authz.RepositoryMetadataRead) == nil {
		t.Fatal("active subtransaction admitted RequireRepository")
	}
	if g.Finalize(ctx, tx, scope, intent) == nil {
		t.Fatal("subtransaction denial not sticky")
	}

	txPath := guardTx(t, f, pgx.TxOptions{})
	if _, err := txPath.Exec(ctx, `
		CREATE DOMAIN pg_temp.xid AS pg_catalog.text;
		CREATE DOMAIN pg_temp.interval AS pg_catalog.int4;
		CREATE FUNCTION pg_temp.count(pg_catalog.anyelement) RETURNS pg_catalog.int4 LANGUAGE sql AS $$ SELECT 999 $$;
		SET LOCAL search_path = pg_temp, pg_catalog;
	`); err != nil {
		t.Fatal(err)
	}
	gPath, err := s.RecheckCurrent(ctx, txPath, scope, intent)
	if err != nil {
		t.Fatal("valid transaction with shadowed pg_temp search_path rejected:", err)
	}
	defer gPath.Close()
	if _, err := txPath.Exec(ctx, "SET LOCAL search_path = pg_temp, pg_catalog"); err != nil {
		t.Fatal(err)
	}
	if err := gPath.RequireRepository(ctx, txPath, scope, intent, authz.RepositoryMetadataRead); err != nil {
		t.Fatal("qualified RequireRepository failed under shadowed search_path:", err)
	}
	if _, err := txPath.Exec(ctx, "SET LOCAL search_path = pg_temp, pg_catalog"); err != nil {
		t.Fatal(err)
	}
	if err := gPath.RequirePath(ctx, txPath, scope, intent, authz.PathSelector{Path: []byte("public")}, authz.PathRead); err != nil {
		t.Fatal("qualified RequirePath failed under shadowed search_path:", err)
	}
	if _, err := txPath.Exec(ctx, "SET LOCAL search_path = pg_temp, pg_catalog"); err != nil {
		t.Fatal(err)
	}
	if err := gPath.Finalize(ctx, txPath, scope, intent); err != nil {
		t.Fatal("qualified Finalize failed under shadowed search_path:", err)
	}
}
