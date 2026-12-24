package policy

import (
	"context"
	"reflect"
	"testing"
	"time"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/storage/metadata"
	"github.com/jackc/pgx/v5"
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
				if err == nil {
					t.Fatalf("%s succeeded after %s", dec, mut)
				}
				if g.Finalize(targetCtx, tx, targetScope, targetIntent) == nil {
					t.Fatal("lost-fence denial was not sticky")
				}
			})
		}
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
	if _, err := txPath.Exec(ctx, "SET LOCAL search_path = pg_temp, pg_catalog"); err != nil {
		t.Fatal(err)
	}
	gPath, err := s.RecheckCurrent(ctx, txPath, scope, intent)
	if err != nil {
		t.Fatal("valid transaction with changed search_path rejected:", err)
	}
	defer gPath.Close()
	if _, err := txPath.Exec(ctx, "SET LOCAL search_path = pg_temp"); err != nil {
		t.Fatal(err)
	}
	if err := gPath.RequirePath(ctx, txPath, scope, intent, authz.PathSelector{Path: []byte("public")}, authz.PathRead); err != nil {
		t.Fatal("qualified RequirePath failed under custom search_path:", err)
	}
	if err := gPath.Finalize(ctx, txPath, scope, intent); err != nil {
		t.Fatal("qualified Finalize failed under custom search_path:", err)
	}
}
