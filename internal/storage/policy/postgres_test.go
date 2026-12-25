package policy

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
	"github.com/jackc/pgx/v5"
)

type postgresAuthorizerFixture struct {
	mgmt   *managementFixture
	admin  *Admin
	store  *Store
	auth   *PostgresAuthorizer
	writer ActorCredentials
	reader ActorCredentials
	policy authz.PolicySnapshot
}

func setupPostgresAuthorizerFixture(t *testing.T, maxOps int) *postgresAuthorizerFixture {
	t.Helper()
	f := managementSetup(t)
	adminCreds := f.credentials("admin", 1)
	writerCreds := f.credentials("writer", 2)
	readerCreds := f.credentials("reader", 3)

	p := f.policy(adminCreds, writerCreds)
	p.Repository.Roles = []authz.RepositoryRole{
		{Name: "admin", Allow: []authz.RepositoryCapability{authz.RepositoryAdmin, authz.RepositoryMetadataRead, authz.RepositoryRead, authz.RepositoryWrite, authz.RepositoryHistoryRead}},
		{Name: "writer", Allow: []authz.RepositoryCapability{authz.RepositoryMetadataRead, authz.RepositoryRead, authz.RepositoryWrite}},
		{Name: "reader", Allow: []authz.RepositoryCapability{authz.RepositoryMetadataRead, authz.RepositoryRead}},
	}
	p.Repository.Members = []authz.RepositoryMember{
		{Principal: adminCreds.Session.Claims.Principal, Active: true, Roles: []string{"admin"}},
		{Principal: writerCreds.Session.Claims.Principal, Active: true, Roles: []string{"writer"}},
		{Principal: readerCreds.Session.Claims.Principal, Active: true, Roles: []string{"reader"}},
	}
	p.Paths.Rules = []authz.PathRule{
		{Principal: writerCreds.Session.Claims.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse}},
		{Principal: writerCreds.Session.Claims.Principal, Selector: authz.PathSelector{Path: []byte("a")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathRead, authz.PathWrite}},
		{Principal: writerCreds.Session.Claims.Principal, Selector: authz.PathSelector{Path: []byte("a/private")}, Deny: []authz.PathAction{authz.PathRead, authz.PathWrite}},
		{Principal: writerCreds.Session.Claims.Principal, Selector: authz.PathSelector{Path: []byte("a/private/docs")}, Allow: []authz.PathAction{authz.PathRead}},
		{Principal: writerCreds.Session.Claims.Principal, Selector: authz.PathSelector{Path: []byte{0xc3, 0xa9}}, Allow: []authz.PathAction{authz.PathRead}},
		{Principal: writerCreds.Session.Claims.Principal, Selector: authz.PathSelector{Path: []byte(`a\b`)}, Allow: []authz.PathAction{authz.PathRead}},
		{Principal: readerCreds.Session.Claims.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse}},
		{Principal: readerCreds.Session.Claims.Principal, Selector: authz.PathSelector{Path: []byte("a")}, Allow: []authz.PathAction{authz.PathRead}},
	}

	b, err := OpenBootstrap(context.Background(), f.config(f.roles.Bootstrap))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	if _, err = b.Bootstrap(context.Background(), BootstrapRequest{Target: adminCreds, Policy: p, RequestID: fixtureRequest(1)}); err != nil {
		t.Fatal(err)
	}
	adm, err := OpenAdmin(context.Background(), f.config(f.roles.Admin))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adm.Close() })
	enrollFixture(t, adm, adminCreds, writerCreds, 2)
	enrollFixture(t, adm, adminCreds, readerCreds, 3)

	fix := &postgresAuthorizerFixture{
		mgmt:   f,
		admin:  adm,
		writer: writerCreds,
		reader: readerCreds,
		policy: p,
	}
	cfg := f.config(f.roles.Serving)
	cfg.Limits = Limits{MaxConcurrentOps: maxOps}
	store, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	auth, err := NewPostgresAuthorizer(store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = auth.Close() })
	fix.store = store
	fix.auth = auth
	return fix
}

func makePublicationIntent(t *testing.T, scope metadata.Scope, key string, event metadata.EventID, msg []byte) metadata.OperationIntent {
	t.Helper()
	cs, err := model.NewChangeset(model.ChangesetInput{
		RepoID:  scope.Repository,
		Message: msg,
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := model.HashChangeset(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	req := metadata.PublishRequest{
		Mutation:  metadata.Mutation{Key: key},
		ID:        id,
		Changeset: cs,
		Event:     event,
	}
	digest, err := metadata.PublicationRequestDigest(context.Background(), scope, req)
	if err != nil {
		t.Fatal(err)
	}
	req.Mutation.RequestDigest = digest
	intent, err := metadata.NewPublicationIntent(context.Background(), scope, req)
	if err != nil {
		t.Fatal(err)
	}
	return intent
}

func TestPostgresAuthorizerValidationAndLegacyBoundaries(t *testing.T) {
	if _, err := NewPostgresAuthorizer(nil); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("expected ErrFailedPrecondition for nil store, got %v", err)
	}
	fix := setupPostgresAuthorizerFixture(t, 4)

	writerCtx, err := fix.store.Authenticate(context.Background(), fix.writer.Identity, fix.writer.Session)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := fix.store.MetadataScope(writerCtx, 0)
	if err != nil {
		t.Fatal(err)
	}
	statusIntent, err := metadata.NewPublicationStatusIntent(writerCtx, scope, "mut-1")
	if err != nil {
		t.Fatal(err)
	}

	// Untrusted, unauthenticated, unhashable tx, zero-intent, and caller-asserted scope rejections.
	var nilAuth *PostgresAuthorizer
	tx := guardTx(t, fix.mgmt, pgx.TxOptions{})
	unhashableTx := unhashableFakeTx{tag: []byte("unhashable")}
	if err := fix.auth.Recheck(writerCtx, unhashableTx, scope, "read"); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("unhashable tx Recheck: %v", err)
	}
	if err := fix.auth.RecheckIntent(writerCtx, unhashableTx, scope, statusIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("unhashable tx RecheckIntent: %v", err)
	}
	if err := fix.auth.RequirePath(writerCtx, unhashableTx, scope, statusIntent, authz.PathSelector{Path: []byte("a")}, authz.PathRead); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("unhashable tx RequirePath: %v", err)
	}
	if err := fix.auth.FinalizeIntent(writerCtx, unhashableTx, scope, statusIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("unhashable tx FinalizeIntent: %v", err)
	}
	if err := nilAuth.AuthorizeIntent(writerCtx, scope, statusIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("nil authorizer AuthorizeIntent: %v", err)
	}
	if err := fix.auth.AuthorizeIntent(context.Background(), scope, statusIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("unauthenticated AuthorizeIntent: %v", err)
	}
	if err := fix.auth.AuthorizeIntent(writerCtx, scope, metadata.OperationIntent{}); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("zero intent AuthorizeIntent: %v", err)
	}
	badScope := scope
	badScope.PolicyVersion = 99
	if err := fix.auth.AuthorizeIntent(writerCtx, badScope, statusIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("mismatched PolicyVersion AuthorizeIntent: %v", err)
	}
	otherScope := scope
	otherScope.Repository[0] ^= 0xff
	if err := fix.auth.AuthorizeIntent(writerCtx, otherScope, statusIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("mismatched Repository AuthorizeIntent: %v", err)
	}
	if err := fix.auth.FinalizeIntent(writerCtx, tx, scope, statusIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("FinalizeIntent without RecheckIntent succeeded: %v", err)
	}

	// Legacy string-only PostgresAuthorization rejects mutations/unknown strings,
	// allows explicit read-only ops with real PG fences, and never satisfies FinalizeIntent.
	for _, forbidden := range []string{"", "write", "publish", "publication", "admin", "unknown"} {
		if err := fix.auth.Authorize(writerCtx, scope, forbidden); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("legacy Authorize(%q) succeeded: %v", forbidden, err)
		}
		if err := fix.auth.Recheck(writerCtx, tx, scope, forbidden); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("legacy Recheck(%q) succeeded: %v", forbidden, err)
		}
	}
	if err := fix.auth.Authorize(writerCtx, scope, "metadata-read"); err != nil {
		t.Fatalf("legacy Authorize(metadata-read): %v", err)
	}
	if err := fix.auth.Recheck(writerCtx, tx, scope, "metadata-read"); err != nil {
		t.Fatalf("legacy Recheck(metadata-read): %v", err)
	}
	// Writer lacks RepositoryHistoryRead (default-deny), whereas admin has it.
	if err := fix.auth.Authorize(writerCtx, scope, "history-read"); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("legacy Authorize(history-read) bypassed default deny: %v", err)
	}
	if err := fix.auth.Recheck(writerCtx, tx, scope, "history-read"); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("legacy Recheck(history-read) bypassed default deny: %v", err)
	}
	adminCreds := fix.mgmt.credentials("admin", 1)
	adminCtx, err := fix.store.Authenticate(context.Background(), adminCreds.Identity, adminCreds.Session)
	if err != nil {
		t.Fatal(err)
	}
	adminScope, err := fix.store.MetadataScope(adminCtx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := fix.auth.Authorize(adminCtx, adminScope, "history-read"); err != nil {
		t.Fatalf("admin legacy Authorize(history-read): %v", err)
	}
	if err := fix.auth.Recheck(adminCtx, tx, adminScope, "history-read"); err != nil {
		t.Fatalf("admin legacy Recheck(history-read): %v", err)
	}
	if err := fix.auth.Authorize(writerCtx, scope, "read"); err != nil {
		t.Fatalf("legacy Authorize(read): %v", err)
	}
	if err := fix.auth.Recheck(writerCtx, tx, scope, "read"); err != nil {
		t.Fatalf("legacy Recheck(read): %v", err)
	}
	if err := fix.auth.FinalizeIntent(writerCtx, tx, scope, statusIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("legacy Recheck satisfied FinalizeIntent: %v", err)
	}
	if err := tx.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Cancellation/deadline rejection across all 6 authorization entrypoints.
	canceledCtx, cancelFn := context.WithCancel(writerCtx)
	cancelFn()
	txCancel := guardTx(t, fix.mgmt, pgx.TxOptions{})
	defer txCancel.Rollback(context.Background())
	if err := fix.auth.Authorize(canceledCtx, scope, "read"); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("canceled Authorize: %v", err)
	}
	if err := fix.auth.AuthorizeIntent(canceledCtx, scope, statusIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("canceled AuthorizeIntent: %v", err)
	}
	if err := fix.auth.Recheck(canceledCtx, txCancel, scope, "read"); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("canceled Recheck: %v", err)
	}
	if err := fix.auth.RecheckIntent(canceledCtx, txCancel, scope, statusIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("canceled RecheckIntent: %v", err)
	}
	if err := fix.auth.RecheckIntent(writerCtx, txCancel, scope, statusIntent); err != nil {
		t.Fatal(err)
	}
	expiredCtx, expireFn := context.WithDeadline(writerCtx, time.Now().Add(-time.Millisecond))
	defer expireFn()
	if err := fix.auth.RequirePath(expiredCtx, txCancel, scope, statusIntent, authz.PathSelector{Path: []byte("a/file")}, authz.PathRead); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("expired RequirePath: %v", err)
	}
	txCancel2 := guardTx(t, fix.mgmt, pgx.TxOptions{})
	defer txCancel2.Rollback(context.Background())
	subCtx, subCancel := context.WithCancel(writerCtx)
	if err := fix.auth.RecheckIntent(subCtx, txCancel2, scope, statusIntent); err != nil {
		t.Fatal(err)
	}
	subCancel()
	if err := fix.auth.FinalizeIntent(subCtx, txCancel2, scope, statusIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("canceled FinalizeIntent: %v", err)
	}
	txDeadline := guardTx(t, fix.mgmt, pgx.TxOptions{})
	defer txDeadline.Rollback(context.Background())
	shortCtx, shortCancel := context.WithTimeout(writerCtx, 150*time.Millisecond)
	defer shortCancel()
	if err := fix.auth.RecheckIntent(shortCtx, txDeadline, scope, statusIntent); err != nil {
		t.Fatal(err)
	}
	<-shortCtx.Done()
	if err := fix.auth.RequirePath(shortCtx, txDeadline, scope, statusIntent, authz.PathSelector{Path: []byte("a/file")}, authz.PathRead); err == nil {
		t.Fatal("same-ctx expired RequirePath succeeded")
	}
	fix.auth.ReleaseIntent(txDeadline)

	// Closed Store/PostgresAuthorizer fails closed.
	closedAuth, err := NewPostgresAuthorizer(fix.store)
	if err != nil {
		t.Fatal(err)
	}
	if err := closedAuth.Close(); err != nil {
		t.Fatal(err)
	}
	if err := closedAuth.AuthorizeIntent(writerCtx, scope, statusIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("closed authorizer AuthorizeIntent: %v", err)
	}
}

func TestPostgresAuthorizerIntentPathsAndCapabilities(t *testing.T) {
	fix := setupPostgresAuthorizerFixture(t, 4)

	writerCtx, err := fix.store.Authenticate(context.Background(), fix.writer.Identity, fix.writer.Session)
	if err != nil {
		t.Fatal(err)
	}
	writerScope, err := fix.store.MetadataScope(writerCtx, 0)
	if err != nil {
		t.Fatal(err)
	}
	readerCtx, err := fix.store.Authenticate(context.Background(), fix.reader.Identity, fix.reader.Session)
	if err != nil {
		t.Fatal(err)
	}
	readerScope, err := fix.store.MetadataScope(readerCtx, 0)
	if err != nil {
		t.Fatal(err)
	}

	pubIntent := makePublicationIntent(t, writerScope, "pub-1", "evt-1", []byte("pub-payload"))
	readerPubIntent := makePublicationIntent(t, readerScope, "pub-r", "evt-r", []byte("pub-r"))
	lookupIntent, err := metadata.NewPublicationLookupIntent(readerCtx, readerScope, pubIntent.Changeset())
	if err != nil {
		t.Fatal(err)
	}
	statusIntent, err := metadata.NewPublicationStatusIntent(readerCtx, readerScope, "status-1")
	if err != nil {
		t.Fatal(err)
	}

	// Reader cannot authorize/recheck IntentPublication, but can authorize Lookup/Status.
	if err := fix.auth.AuthorizeIntent(readerCtx, readerScope, readerPubIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("reader admitted IntentPublication: %v", err)
	}
	if err := fix.auth.AuthorizeIntent(readerCtx, readerScope, lookupIntent); err != nil {
		t.Fatalf("reader Lookup AuthorizeIntent: %v", err)
	}
	if err := fix.auth.AuthorizeIntent(readerCtx, readerScope, statusIntent); err != nil {
		t.Fatalf("reader Status AuthorizeIntent: %v", err)
	}

	// Writer executes full AuthorizeIntent -> RecheckIntent -> RequirePath -> FinalizeIntent -> Commit.
	if err := fix.auth.AuthorizeIntent(writerCtx, writerScope, pubIntent); err != nil {
		t.Fatalf("writer AuthorizeIntent: %v", err)
	}
	tx := guardTx(t, fix.mgmt, pgx.TxOptions{})
	if err := fix.auth.RecheckIntent(writerCtx, tx, writerScope, pubIntent); err != nil {
		t.Fatalf("writer RecheckIntent: %v", err)
	}
	if err := fix.auth.RequirePath(writerCtx, tx, writerScope, pubIntent, authz.PathSelector{Path: []byte("a/file")}, authz.PathWrite); err != nil {
		t.Fatalf("writer RequirePath allowed write: %v", err)
	}
	if err := fix.auth.RequirePath(writerCtx, tx, writerScope, pubIntent, authz.PathSelector{Path: []byte{0xc3, 0xa9}}, authz.PathRead); err != nil {
		t.Fatalf("writer RequirePath NFC allowed: %v", err)
	}
	if err := fix.auth.RequirePath(writerCtx, tx, writerScope, pubIntent, authz.PathSelector{Path: []byte(`a\b`)}, authz.PathRead); err != nil {
		t.Fatalf("writer RequirePath literal backslash allowed: %v", err)
	}
	// Raw-byte isolation, default-deny, hidden-vs-missing consistency, and self-escalation denial.
	for _, tc := range []struct {
		name string
		path []byte
	}{
		{"a_sibling", []byte("a-sibling")},
		{"nfd_not_nfc", []byte{0x65, 0xcc, 0x81}},
		{"hidden_private", []byte("a/private/secret")},
		{"unregistered_absent", []byte("unregistered/absent")},
	} {
		txIso := guardTx(t, fix.mgmt, pgx.TxOptions{})
		if err := fix.auth.RecheckIntent(writerCtx, txIso, writerScope, pubIntent); err != nil {
			t.Fatal(err)
		}
		if err := fix.auth.RequirePath(writerCtx, txIso, writerScope, pubIntent, authz.PathSelector{Path: tc.path}, authz.PathRead); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("%s: got %v, want ErrPermissionDenied", tc.name, err)
		}
		fix.auth.ReleaseIntent(txIso)
		_ = txIso.Rollback(context.Background())
	}
	// Non-admin writer cannot escalate itself via CompareAndSwapPolicy.
	expected, next := fixtureHead(t, fix.mgmt, fix.policy), nextFixturePolicy(t, fix.policy)
	if _, err := fix.admin.CompareAndSwapPolicy(context.Background(), fix.writer, expected, next, fixtureRequest(9)); err == nil {
		t.Fatal("writer self-escalated policy via CompareAndSwapPolicy")
	}

	// Mismatch on RecheckIntent, RequirePath, or mixing legacy Recheck MUST
	// poison the active guard so subsequent FinalizeIntent fails sticky.
	t.Run("mismatch_poisons_active_guard", func(t *testing.T) {
		txMis1 := guardTx(t, fix.mgmt, pgx.TxOptions{})
		defer txMis1.Rollback(context.Background())
		if err := fix.auth.RecheckIntent(writerCtx, txMis1, writerScope, pubIntent); err != nil {
			t.Fatal(err)
		}
		if err := fix.auth.RecheckIntent(readerCtx, txMis1, writerScope, pubIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("mismatched RecheckIntent: %v", err)
		}
		if err := fix.auth.FinalizeIntent(writerCtx, txMis1, writerScope, pubIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("mismatched RecheckIntent did not poison guard: %v", err)
		}

		txMis2 := guardTx(t, fix.mgmt, pgx.TxOptions{})
		defer txMis2.Rollback(context.Background())
		if err := fix.auth.RecheckIntent(writerCtx, txMis2, writerScope, pubIntent); err != nil {
			t.Fatal(err)
		}
		if err := fix.auth.RequirePath(writerCtx, txMis2, writerScope, statusIntent, authz.PathSelector{Path: []byte("a/file")}, authz.PathRead); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("mismatched RequirePath: %v", err)
		}
		if err := fix.auth.FinalizeIntent(writerCtx, txMis2, writerScope, pubIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("mismatched RequirePath did not poison guard: %v", err)
		}

		txMis3 := guardTx(t, fix.mgmt, pgx.TxOptions{})
		defer txMis3.Rollback(context.Background())
		if err := fix.auth.RecheckIntent(writerCtx, txMis3, writerScope, pubIntent); err != nil {
			t.Fatal(err)
		}
		if err := fix.auth.Recheck(writerCtx, txMis3, writerScope, "read"); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("mixed legacy Recheck: %v", err)
		}
		if err := fix.auth.FinalizeIntent(writerCtx, txMis3, writerScope, pubIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("mixed legacy Recheck did not poison guard: %v", err)
		}

		// Invalid/zero intent or wrong repository on FinalizeIntent must consume/poison the guard.
		txMis4 := guardTx(t, fix.mgmt, pgx.TxOptions{})
		defer txMis4.Rollback(context.Background())
		if err := fix.auth.RecheckIntent(writerCtx, txMis4, writerScope, pubIntent); err != nil {
			t.Fatal(err)
		}
		if err := fix.auth.FinalizeIntent(writerCtx, txMis4, writerScope, metadata.OperationIntent{}); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("zero intent FinalizeIntent: %v", err)
		}
		if err := fix.auth.FinalizeIntent(writerCtx, txMis4, writerScope, pubIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("zero intent FinalizeIntent left active guard reusable: %v", err)
		}

		txMis5 := guardTx(t, fix.mgmt, pgx.TxOptions{})
		defer txMis5.Rollback(context.Background())
		if err := fix.auth.RecheckIntent(writerCtx, txMis5, writerScope, pubIntent); err != nil {
			t.Fatal(err)
		}
		wrongRepoScope := writerScope
		wrongRepoScope.Repository[0] ^= 0xff
		if err := fix.auth.FinalizeIntent(writerCtx, txMis5, wrongRepoScope, pubIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("wrong repo FinalizeIntent: %v", err)
		}
		if err := fix.auth.FinalizeIntent(writerCtx, txMis5, writerScope, pubIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("wrong repo FinalizeIntent left active guard reusable: %v", err)
		}
	})
	// Sticky denial check after explicit deny precedence (a/private denies a/private/docs/x).
	txDeny := guardTx(t, fix.mgmt, pgx.TxOptions{})
	if err := fix.auth.RecheckIntent(writerCtx, txDeny, writerScope, pubIntent); err != nil {
		t.Fatal(err)
	}
	if err := fix.auth.RequirePath(writerCtx, txDeny, writerScope, pubIntent, authz.PathSelector{Path: []byte("a/private/docs/x")}, authz.PathRead); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("explicit deny precedence failed: %v", err)
	}
	if err := fix.auth.FinalizeIntent(writerCtx, txDeny, writerScope, pubIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("sticky denial did not hold into FinalizeIntent: %v", err)
	}
	_ = txDeny.Rollback(context.Background())

	// Wrong scope/intent/context on FinalizeIntent fails closed and frees slot.
	txBadFin := guardTx(t, fix.mgmt, pgx.TxOptions{})
	if err := fix.auth.RecheckIntent(writerCtx, txBadFin, writerScope, pubIntent); err != nil {
		t.Fatal(err)
	}
	if err := fix.auth.FinalizeIntent(readerCtx, txBadFin, writerScope, pubIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("wrong context FinalizeIntent succeeded: %v", err)
	}
	if err := fix.auth.FinalizeIntent(writerCtx, txBadFin, writerScope, pubIntent); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("FinalizeIntent allowed reuse after mismatch: %v", err)
	}
	_ = txBadFin.Rollback(context.Background())

	if err := fix.auth.FinalizeIntent(writerCtx, tx, writerScope, pubIntent); err != nil {
		t.Fatalf("writer FinalizeIntent: %v", err)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresAuthorizerFencesRevocationAndCAS(t *testing.T) {
	t.Run("revocation_between_authorize_and_recheck", func(t *testing.T) {
		fix := setupPostgresAuthorizerFixture(t, 4)
		writerCtx, err := fix.store.Authenticate(context.Background(), fix.writer.Identity, fix.writer.Session)
		if err != nil {
			t.Fatal(err)
		}
		scope, err := fix.store.MetadataScope(writerCtx, 0)
		if err != nil {
			t.Fatal(err)
		}
		intent := makePublicationIntent(t, scope, "rev-1", "evt-rev-1", []byte("rev"))
		if err := fix.auth.AuthorizeIntent(writerCtx, scope, intent); err != nil {
			t.Fatal(err)
		}
		admin := fix.mgmt.credentials("admin", 1)
		if _, err := fix.admin.RevokeSession(context.Background(), admin, SessionRevocation{SessionID: fix.writer.Session.Claims.Session, RequestID: fixtureRequest(11)}); err != nil {
			t.Fatal(err)
		}
		tx := guardTx(t, fix.mgmt, pgx.TxOptions{})
		defer tx.Rollback(context.Background())
		if err := fix.auth.RecheckIntent(writerCtx, tx, scope, intent); err == nil {
			t.Fatal("RecheckIntent admitted revoked session")
		}
	})

	t.Run("cas_between_authorize_and_recheck", func(t *testing.T) {
		fix := setupPostgresAuthorizerFixture(t, 4)
		writerCtx, err := fix.store.Authenticate(context.Background(), fix.writer.Identity, fix.writer.Session)
		if err != nil {
			t.Fatal(err)
		}
		scope, err := fix.store.MetadataScope(writerCtx, 0)
		if err != nil {
			t.Fatal(err)
		}
		intent := makePublicationIntent(t, scope, "cas-1", "evt-cas-1", []byte("cas"))
		if err := fix.auth.AuthorizeIntent(writerCtx, scope, intent); err != nil {
			t.Fatal(err)
		}
		admin := fix.mgmt.credentials("admin", 1)
		expected, next := fixtureHead(t, fix.mgmt, fix.policy), nextFixturePolicy(t, fix.policy)
		if _, err := fix.admin.CompareAndSwapPolicy(context.Background(), admin, expected, next, fixtureRequest(12)); err != nil {
			t.Fatal(err)
		}
		tx := guardTx(t, fix.mgmt, pgx.TxOptions{})
		defer tx.Rollback(context.Background())
		if err := fix.auth.RecheckIntent(writerCtx, tx, scope, intent); err == nil {
			t.Fatal("RecheckIntent admitted stale policy version after CAS")
		}
	})

	t.Run("recheck_blocks_cas_and_revocation_until_commit", func(t *testing.T) {
		fix := setupPostgresAuthorizerFixture(t, 4)
		writerCtx, err := fix.store.Authenticate(context.Background(), fix.writer.Identity, fix.writer.Session)
		if err != nil {
			t.Fatal(err)
		}
		scope, err := fix.store.MetadataScope(writerCtx, 0)
		if err != nil {
			t.Fatal(err)
		}
		intent := makePublicationIntent(t, scope, "fence-1", "evt-fence-1", []byte("fence"))
		tx := guardTx(t, fix.mgmt, pgx.TxOptions{})
		if err := fix.auth.RecheckIntent(writerCtx, tx, scope, intent); err != nil {
			t.Fatal(err)
		}
		admin := fix.mgmt.credentials("admin", 1)
		expected, next := fixtureHead(t, fix.mgmt, fix.policy), nextFixturePolicy(t, fix.policy)
		casDone := make(chan error, 1)
		go func() {
			_, e := fix.admin.CompareAndSwapPolicy(context.Background(), admin, expected, next, fixtureRequest(13))
			casDone <- e
		}()
		adversarialWaitForLock(t, fix.mgmt, casDone, "%lock_head%")

		revDone := make(chan error, 1)
		go func() {
			_, e := fix.admin.RevokeSession(context.Background(), admin, SessionRevocation{SessionID: fix.writer.Session.Claims.Session, RequestID: fixtureRequest(14)})
			revDone <- e
		}()
		adversarialWaitForLock(t, fix.mgmt, revDone, "%lock_session%")

		if err := fix.auth.FinalizeIntent(writerCtx, tx, scope, intent); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := <-casDone; err != nil {
			t.Fatal(err)
		}
		if err := <-revDone; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("clock_expiry_before_finalize", func(t *testing.T) {
		fix := setupPostgresAuthorizerFixture(t, 4)
		writerCtx, err := fix.store.Authenticate(context.Background(), fix.writer.Identity, fix.writer.Session)
		if err != nil {
			t.Fatal(err)
		}
		scope, err := fix.store.MetadataScope(writerCtx, 0)
		if err != nil {
			t.Fatal(err)
		}
		intent := makePublicationIntent(t, scope, "exp-1", "evt-exp-1", []byte("exp"))
		tx := guardTx(t, fix.mgmt, pgx.TxOptions{})
		defer tx.Rollback(context.Background())
		if err := fix.auth.RecheckIntent(writerCtx, tx, scope, intent); err != nil {
			t.Fatal(err)
		}
		fix.mgmt.clock.Store(fix.writer.Session.Claims.ExpiresAtUnix - int64(transactionBudget/time.Second))
		if err := fix.auth.FinalizeIntent(writerCtx, tx, scope, intent); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied on expired session at FinalizeIntent, got %v", err)
		}
	})
}

func TestPostgresAuthorizerConcurrentPublicationsWithoutSerialization(t *testing.T) {
	fix := setupPostgresAuthorizerFixture(t, 4)
	writerCtx, err := fix.store.Authenticate(context.Background(), fix.writer.Identity, fix.writer.Session)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := fix.store.MetadataScope(writerCtx, 0)
	if err != nil {
		t.Fatal(err)
	}
	intent1 := makePublicationIntent(t, scope, "conc-1", "evt-conc-1", []byte("one"))
	intent2 := makePublicationIntent(t, scope, "conc-2", "evt-conc-2", []byte("two"))

	tx1 := guardTx(t, fix.mgmt, pgx.TxOptions{})
	tx2 := guardTx(t, fix.mgmt, pgx.TxOptions{})
	defer tx1.Rollback(context.Background())
	defer tx2.Rollback(context.Background())

	var wg sync.WaitGroup
	wg.Add(2)
	bothFenced := make(chan struct{})
	var arrived sync.WaitGroup
	arrived.Add(2)
	errs := make(chan error, 2)

	go func() {
		defer wg.Done()
		if err := fix.auth.RecheckIntent(writerCtx, tx1, scope, intent1); err != nil {
			errs <- err
			return
		}
		arrived.Done()
		<-bothFenced
		errs <- fix.auth.FinalizeIntent(writerCtx, tx1, scope, intent1)
	}()
	go func() {
		defer wg.Done()
		if err := fix.auth.RecheckIntent(writerCtx, tx2, scope, intent2); err != nil {
			errs <- err
			return
		}
		arrived.Done()
		<-bothFenced
		errs <- fix.auth.FinalizeIntent(writerCtx, tx2, scope, intent2)
	}()

	// Both independent RecheckIntent transactions must enter simultaneously
	// without serializing on a repository lock.
	arrived.Wait()

	admin := fix.mgmt.credentials("admin", 1)
	expected, next := fixtureHead(t, fix.mgmt, fix.policy), nextFixturePolicy(t, fix.policy)
	casDone := make(chan error, 1)
	go func() {
		_, e := fix.admin.CompareAndSwapPolicy(context.Background(), admin, expected, next, fixtureRequest(21))
		casDone <- e
	}()
	adversarialWaitForLock(t, fix.mgmt, casDone, "%lock_head%")

	close(bothFenced)
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal("concurrent FinalizeIntent:", e)
		}
	}
	if err := tx1.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := tx2.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := <-casDone; err != nil {
		t.Fatal(err)
	}
}

func TestPostgresAuthorizerPrunesEndedTxsAndBacksOpenPostgres(t *testing.T) {
	// Constrain MaxConcurrentOps=2 so any leaked slot on Rollback/Commit immediately fails.
	fix := setupPostgresAuthorizerFixture(t, 2)
	readerCtx, err := fix.store.Authenticate(context.Background(), fix.reader.Identity, fix.reader.Session)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := fix.store.MetadataScope(readerCtx, 0)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := metadata.NewPublicationStatusIntent(readerCtx, scope, "prune-key")
	if err != nil {
		t.Fatal(err)
	}

	// 1a) Repeated RecheckIntent + Rollback reusing one connection never leaks slots.
	reuseConn, err := pgx.Connect(context.Background(), fix.mgmt.dsn(fix.mgmt.roles.Serving))
	if err != nil {
		t.Fatal(err)
	}
	defer reuseConn.Close(context.Background())
	for i := 0; i < 12; i++ {
		tx, err := reuseConn.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if err := fix.auth.RecheckIntent(readerCtx, tx, scope, intent); err != nil {
			_ = tx.Rollback(context.Background())
			t.Fatalf("reuseConn iteration %d RecheckIntent: %v", i, err)
		}
		if err := tx.Rollback(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	// 1b) Repeated RecheckIntent + Rollback with per-tx context cancellation never leaks slots.
	for i := 0; i < 12; i++ {
		tx := guardTx(t, fix.mgmt, pgx.TxOptions{})
		txCtx, txCancel := context.WithCancel(readerCtx)
		if err := fix.auth.RecheckIntent(txCtx, tx, scope, intent); err != nil {
			txCancel()
			t.Fatalf("per-tx ctx iteration %d RecheckIntent: %v", i, err)
		}
		txCancel()
		if err := tx.Rollback(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	// 2) Wire PostgresAuthorizer into metadata.OpenPostgres (which connects with
	// statement=5s, lock=1s, idle=5s, transaction_timeout=10s) and run real
	// PostgresAuthorization Authorize/Recheck cycles against PostgreSQL 18.7.
	preflight := &noopAuthorizerPreflight{}
	pgStore, err := metadata.OpenPostgres(context.Background(), fix.mgmt.dsn(fix.mgmt.roles.Serving), fix.auth, preflight)
	if err != nil {
		t.Fatal(err)
	}
	defer pgStore.Close()
	ownerStore, err := metadata.OpenPostgres(context.Background(), fix.mgmt.dsn(fix.mgmt.admin.Config().User), fix.auth, preflight)
	if err != nil {
		t.Fatal(err)
	}
	defer ownerStore.Close()
	if err := ownerStore.InitializeSchema(context.Background()); err != nil {
		t.Fatal(err)
	}

	cfg, err := pgx.ParseConfig(fix.mgmt.dsn(fix.mgmt.roles.Serving))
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
	defer conn.Close(context.Background())

	for i := 0; i < 6; i++ {
		if err := fix.auth.Authorize(readerCtx, scope, "read"); err != nil {
			t.Fatalf("legacy Authorize(read) %d: %v", i, err)
		}
		tx, err := conn.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if err := fix.auth.Recheck(readerCtx, tx, scope, "read"); err != nil {
			_ = tx.Rollback(context.Background())
			t.Fatalf("legacy Recheck(read) %d: %v", i, err)
		}
		var bounded bool
		if err := tx.QueryRow(context.Background(), `SELECT pg_catalog.current_setting('transaction_timeout')::pg_catalog.interval OPERATOR(pg_catalog.<=) '5 seconds'::pg_catalog.interval`).Scan(&bounded); err != nil || !bounded {
			_ = tx.Rollback(context.Background())
			t.Fatalf("legacy Recheck did not tighten transaction_timeout: %t %v", bounded, err)
		}
		if err := tx.Commit(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPostgresAuthorizerReleaseIntentAfterRollbackMaxOps1(t *testing.T) {
	fix := setupPostgresAuthorizerFixture(t, 1)
	readerCtx, err := fix.store.Authenticate(context.Background(), fix.reader.Identity, fix.reader.Session)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := fix.store.MetadataScope(readerCtx, 0)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := metadata.NewPublicationStatusIntent(readerCtx, scope, "release-maxops1")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate caller registering `defer auth.ReleaseIntent(tx)` BEFORE `defer tx.Rollback(ctx)`,
	// so Rollback closes tx before ReleaseIntent executes, across distinct connections.
	for i := 0; i < 4; i++ {
		conn, err := pgx.Connect(context.Background(), fix.mgmt.dsn(fix.mgmt.roles.Serving))
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer conn.Close(context.Background())
			tx, err := conn.Begin(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer fix.auth.ReleaseIntent(tx)
			defer tx.Rollback(context.Background())
			if err := fix.auth.RecheckIntent(readerCtx, tx, scope, intent); err != nil {
				t.Fatalf("rollback iteration %d RecheckIntent (slot leaked?): %v", i, err)
			}
		}()
	}

	// Also verify ReleaseIntent after Commit frees the single slot for a distinct connection.
	conn1, err := pgx.Connect(context.Background(), fix.mgmt.dsn(fix.mgmt.roles.Serving))
	if err != nil {
		t.Fatal(err)
	}
	defer conn1.Close(context.Background())
	tx1, err := conn1.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := fix.auth.RecheckIntent(readerCtx, tx1, scope, intent); err != nil {
		_ = tx1.Rollback(context.Background())
		t.Fatal(err)
	}
	if err := tx1.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	fix.auth.ReleaseIntent(tx1)

	conn2, err := pgx.Connect(context.Background(), fix.mgmt.dsn(fix.mgmt.roles.Serving))
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close(context.Background())
	tx2, err := conn2.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer fix.auth.ReleaseIntent(tx2)
	defer tx2.Rollback(context.Background())
	if err := fix.auth.RecheckIntent(readerCtx, tx2, scope, intent); err != nil {
		t.Fatalf("RecheckIntent on distinct connection after Commit+ReleaseIntent failed: %v", err)
	}
	fix.auth.ReleaseIntent(tx2)
	if err := fix.auth.Authorize(readerCtx, scope, "read"); err != nil {
		t.Fatalf("Authorize after ReleaseIntent failed (slot leaked?): %v", err)
	}

	// ReleaseIntent on nil or unhashable custom pgx.Tx must safely no-op without panic.
	fix.auth.ReleaseIntent(nil)
	fix.auth.ReleaseIntent(unhashableFakeTx{})
}

func TestPostgresAuthorizerConcurrentRaceNoDataRace(t *testing.T) {
	fix := setupPostgresAuthorizerFixture(t, 12)
	writerCtx, err := fix.store.Authenticate(context.Background(), fix.writer.Identity, fix.writer.Session)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := fix.store.MetadataScope(writerCtx, 0)
	if err != nil {
		t.Fatal(err)
	}
	statusIntent, err := metadata.NewPublicationStatusIntent(writerCtx, scope, "race-status")
	if err != nil {
		t.Fatal(err)
	}

	// Hammer legacy Recheck + Commit/Rollback, RecheckIntent + RequirePath +
	// FinalizeIntent + Commit/Rollback, and Authorize/AuthorizeIntent concurrently
	// on the same *PostgresAuthorizer under -race.
	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for g := 0; g < 2; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := pgx.Connect(context.Background(), fix.mgmt.dsn(fix.mgmt.roles.Serving))
			if err != nil {
				errs <- err
				return
			}
			defer c.Close(context.Background())
			for i := 0; i < 6; i++ {
				tx, err := c.Begin(context.Background())
				if err != nil {
					errs <- err
					return
				}
				if err := fix.auth.Recheck(writerCtx, tx, scope, "read"); err != nil {
					_ = tx.Rollback(context.Background())
					errs <- err
					return
				}
				var one int
				if err := tx.QueryRow(context.Background(), `SELECT 1`).Scan(&one); err != nil {
					_ = tx.Rollback(context.Background())
					errs <- err
					return
				}
				if i%2 == 0 {
					if err := tx.Commit(context.Background()); err != nil {
						errs <- err
						return
					}
				} else if err := tx.Rollback(context.Background()); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	for g := 0; g < 2; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := pgx.Connect(context.Background(), fix.mgmt.dsn(fix.mgmt.roles.Serving))
			if err != nil {
				errs <- err
				return
			}
			defer c.Close(context.Background())
			for i := 0; i < 6; i++ {
				tx, err := c.Begin(context.Background())
				if err != nil {
					errs <- err
					return
				}
				if err := fix.auth.RecheckIntent(writerCtx, tx, scope, statusIntent); err != nil {
					_ = tx.Rollback(context.Background())
					errs <- err
					return
				}
				if err := fix.auth.RequirePath(writerCtx, tx, scope, statusIntent, authz.PathSelector{Path: []byte("a/file")}, authz.PathRead); err != nil {
					_ = tx.Rollback(context.Background())
					errs <- err
					return
				}
				if err := fix.auth.FinalizeIntent(writerCtx, tx, scope, statusIntent); err != nil {
					_ = tx.Rollback(context.Background())
					errs <- err
					return
				}
				if err := tx.Commit(context.Background()); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	for g := 0; g < 2; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				if err := fix.auth.Authorize(writerCtx, scope, "metadata-read"); err != nil {
					errs <- err
					return
				}
				if err := fix.auth.AuthorizeIntent(writerCtx, scope, statusIntent); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal("concurrent authorizer race:", e)
		}
	}
}

type noopAuthorizerPreflight struct{}

func (*noopAuthorizerPreflight) Publication(context.Context, metadata.Scope, metadata.PublishRequest) (metadata.PostgresRetention, error) {
	return nil, metadata.ErrFailedPrecondition
}
func (*noopAuthorizerPreflight) Derived(context.Context, metadata.Scope, metadata.DerivedWrite) (metadata.PostgresRetention, error) {
	return nil, metadata.ErrFailedPrecondition
}

type unhashableFakeTx struct {
	pgx.Tx
	tag []byte
}
