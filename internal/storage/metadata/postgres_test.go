package metadata

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"canopy.local/canopy/internal/model"
)

type pgTrust struct {
	deny      bool
	rechecked bool
}

func (a *pgTrust) Authorize(context.Context, Scope, string) error {
	if a.deny {
		return ErrPermissionDenied
	}
	return nil
}
func (a *pgTrust) Recheck(context.Context, pgx.Tx, Scope, string) error {
	a.rechecked = true
	return nil
}
func (*pgTrust) Publication(context.Context, Scope, PublishRequest) (PostgresRetention, error) {
	return nil, ErrFailedPrecondition
}
func (*pgTrust) Derived(context.Context, Scope, DerivedWrite) (PostgresRetention, error) {
	return nil, ErrFailedPrecondition
}
func TestPostgresMissingTrust(t *testing.T) {
	var missing *pgTrust
	good := &pgTrust{}
	for _, deps := range [][2]*pgTrust{{nil, good}, {good, nil}, {missing, missing}} {
		if _, err := OpenPostgres(context.Background(), "password=DO_NOT_LEAK", deps[0], deps[1]); !errors.Is(err, ErrFailedPrecondition) {
			t.Fatal(err)
		}
	}
	if _, err := OpenPostgres(context.Background(), "invalid DO_NOT_LEAK", good, good); err != ErrInvalidArgument {
		t.Fatal(err)
	}
}

// Each invocation creates and drops ONLY its unique disposable database.
// A missing server is a skip, not persistence evidence; qualification must set
// SCION_POSTGRES_TEST_DSN and retain the real server's output/version.
func TestPostgresFoundationReal(t *testing.T) {
	dsn := os.Getenv("SCION_POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("requires isolated real PostgreSQL admin DSN")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("admin connect failed")
	}
	defer closePostgres(admin)
	name := "scion_meta_" + time.Now().UTC().Format("20060102150405.000000000")
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, e := admin.Exec(context.Background(), "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); e != nil {
			t.Error(e)
		}
	}()
	trust := &pgTrust{}
	p, err := OpenPostgres(ctx, dsn, trust, trust)
	if err != nil {
		t.Fatal(err)
	}
	p.config.Database = name // No schema writes occur before this isolated binding.
	defer p.Close()
	t.Log("fixture database", name, "seed: byte keys 00ff and 00fe; schema v1")
	for range 2 {
		if err = p.InitializeSchema(ctx); err != nil {
			t.Fatal(err)
		}
	}
	c, err := p.connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer closePostgres(c)
	for setting, want := range map[string]string{"statement_timeout": "5s", "lock_timeout": "1s", "transaction_timeout": "10s", "idle_in_transaction_session_timeout": "5s"} {
		var actual string
		if e := c.QueryRow(ctx, "SHOW "+setting).Scan(&actual); e != nil || actual != want {
			t.Fatalf("setting %s: %s %v", setting, actual, e)
		}
	}
	var version string
	if err = c.QueryRow(ctx, "SELECT version()").Scan(&version); err != nil {
		t.Fatal(err)
	}
	t.Log(version)
	repo := make([]byte, 16)
	id := make([]byte, 35)
	id[1] = 1
	id[2] = 2
	insert := "INSERT INTO scion_metadata.publications VALUES($1,$2,$3,$4)"
	if _, err = c.Exec(ctx, insert, repo, id, []byte{0, 255}, []byte{0, 254}); err != nil {
		t.Fatal(err)
	}
	var got []byte
	if err = c.QueryRow(ctx, "SELECT publication FROM scion_metadata.publications WHERE repository=$1 AND changeset=$2", repo, id).Scan(&got); err != nil || !bytes.Equal(got, []byte{0, 255}) {
		t.Fatal("byte preservation", err)
	}
	other := bytes.Clone(repo)
	other[0] = 1
	if _, err = c.Exec(ctx, insert, other, id, []byte{0, 255}, []byte{0, 254}); err != nil {
		t.Fatal("repository isolation", err)
	}
	tests := []struct {
		name, sql string
		args      []any
	}{
		{"duplicate", insert, []any{repo, id, []byte{1}, []byte{1}}},
		{"invalid repo", insert, []any{[]byte{1}, id, []byte{1}, []byte{1}}},
		{"oversize key", insert, []any{repo, id, make([]byte, 129), []byte{1}}},
		{"immutable update", "UPDATE scion_metadata.publications SET publication=decode('01','hex')", nil},
		{"permanent binding delete", "DELETE FROM scion_metadata.publications", nil},
		{"permanent binding truncate", "TRUNCATE scion_metadata.publications", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, e := c.Exec(ctx, tt.sql, tt.args...); e == nil {
				t.Fatal("constraint accepted invalid state")
			}
		})
	}
	trust.deny = true
	if err = p.withAuthorizedTx(ctx, Scope{}, "read", func(pgx.Tx) error { t.Fatal("unauthorized callback"); return nil }); err != ErrPermissionDenied {
		t.Fatal(err)
	}
	trust.deny = false
	sentinel := errors.New("rollback fixture")
	err = p.withAuthorizedTx(ctx, Scope{}, "write", func(tx pgx.Tx) error {
		if _, e := tx.Exec(ctx, "INSERT INTO scion_metadata.mutations VALUES($1,$2,1,$3,$4,$5)", repo, []byte{255}, []byte{0}, make([]byte, 32), []byte{1}); e != nil {
			t.Fatal(e)
		}
		return sentinel
	})
	if err != sentinel || !trust.rechecked {
		t.Fatal("policy guard/rollback", err)
	}
	var count int
	if err = c.QueryRow(ctx, "SELECT count(*) FROM scion_metadata.mutations").Scan(&count); err != nil || count != 0 {
		t.Fatal("rollback", err, count)
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if err = p.InitializeSchema(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation", err)
	}
	if _, err = c.Exec(ctx, "UPDATE scion_metadata.schema_version SET version=2"); err != nil {
		t.Fatal(err)
	}
	if err = p.InitializeSchema(ctx); err != ErrFailedPrecondition {
		t.Fatal("incompatible version", err)
	}
	if err = c.QueryRow(ctx, "SELECT count(*) FROM scion_metadata.publications").Scan(&count); err != nil || count != 2 {
		t.Fatal("schema preserved", err)
	}
	if err = p.Close(); err != nil {
		t.Fatal(err)
	}
	if err = p.InitializeSchema(ctx); err != ErrUnavailable {
		t.Fatal("closed foundation", err)
	}
	if err = admin.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE datname=$1", name).Scan(&count); err != nil || count != 1 {
		t.Fatal("leaked connection", err, count)
	}
}

func postgresRepairFixture(t *testing.T) (*Postgres, *pgx.Conn) {
	t.Helper()
	dsn := os.Getenv("SCION_POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("requires real isolated PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("admin connection failed")
	}
	name := fmt.Sprintf("scion_meta_repair_%d", time.Now().UnixNano())
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		closePostgres(admin)
		t.Fatal(err)
	}
	t.Log("isolated database", name, "seed schema-v1; repair regression")
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, e := admin.Exec(cleanup, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); e != nil {
			t.Error(e)
		}
		closePostgres(admin)
	})
	trust := &pgTrust{}
	p, err := OpenPostgres(ctx, dsn, trust, trust)
	if err != nil {
		t.Fatal(err)
	}
	p.config.Database = name
	t.Cleanup(func() { p.Close() })
	c, err := p.connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePostgres(c) })
	if err = p.InitializeSchema(ctx); err != nil {
		t.Fatal(err)
	}
	return p, c
}

func TestPostgresSchemaDriftReal(t *testing.T) {
	for _, change := range []string{
		"DROP TABLE scion_metadata.publications",
		"ALTER TABLE scion_metadata.mutations DROP COLUMN digest",
		"ALTER TABLE scion_metadata.publications DROP CONSTRAINT publications_repository_check",
		"ALTER TABLE scion_metadata.publications DISABLE TRIGGER publication_immutable",
		"CREATE OR REPLACE FUNCTION scion_metadata.immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$",
		"ALTER TABLE scion_metadata.publications ADD COLUMN unexpected integer",
	} {
		t.Run(change, func(t *testing.T) {
			p, c := postgresRepairFixture(t)
			if _, err := c.Exec(context.Background(), change); err != nil {
				t.Fatal(err)
			}
			if err := p.InitializeSchema(context.Background()); err != ErrFailedPrecondition {
				t.Fatalf("drift accepted: %v", err)
			}
		})
	}
}

func TestPostgresSchemaTransientErrorsReal(t *testing.T) {
	p, c := postgresRepairFixture(t)
	tx, err := c.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackPostgres(tx)
	if _, err = tx.Exec(context.Background(), "LOCK TABLE scion_metadata.schema_version IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err = p.InitializeSchema(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline misclassified: %v", err)
	}
	if err = p.InitializeSchema(context.Background()); err != ErrUnavailable {
		t.Fatalf("lock timeout misclassified: %v", err)
	}
}

// Real backend handshake and BEGIN, followed by a transport blackhole during
// rollback. This fault fixture does not simulate persistence or acknowledge data.
func TestPostgresRollbackCleanupBoundReal(t *testing.T) {
	p, c := postgresRepairFixture(t)
	var drop atomic.Bool
	opened := make(chan net.Conn, 1)
	p.config.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		server, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		client, proxy := net.Pipe()
		opened <- client
		go func() { defer server.Close(); defer proxy.Close(); _, _ = io.Copy(server, proxy) }()
		go func() {
			buf := make([]byte, 32768)
			for {
				n, e := server.Read(buf)
				if n > 0 && !drop.Load() {
					if _, e = proxy.Write(buf[:n]); e != nil {
						return
					}
				}
				if e != nil {
					return
				}
			}
		}()
		return client, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	entered := make(chan struct{})
	go func() {
		done <- p.withAuthorizedTx(ctx, Scope{}, "fixture", func(pgx.Tx) error { drop.Store(true); cancel(); close(entered); return ErrConflict })
	}()
	var client net.Conn
	select {
	case client = <-opened:
	case err := <-done:
		t.Fatalf("connection failed before fault injection: %v", err)
	case <-time.After(6 * time.Second):
		t.Fatal("connection setup exceeded bound")
	}
	defer client.Close()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("BEGIN did not finish")
	}
	started := time.Now()
	select {
	case err := <-done:
		if err != ErrConflict {
			t.Fatalf("cleanup replaced original result: %v", err)
		}
	case <-time.After(2500 * time.Millisecond):
		client.Close()
		t.Fatal("rollback cleanup exceeded bound")
	}
	t.Log("blackholed rollback returned in", time.Since(started))
	if len(p.slots) != 0 {
		t.Fatal("admission slot leaked")
	}
	client.Close()
	var sessions int
	for until := time.Now().Add(time.Second); ; {
		if err := c.QueryRow(context.Background(), "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()").Scan(&sessions); err != nil {
			t.Fatal(err)
		}
		if sessions == 1 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("backend connection leaked", sessions)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Rules can silently discard accepted INSERTs; inherited rows can bypass parent
// uniqueness and immutable triggers. Both are incompatible even if their other
// endpoint lives outside the metadata schema and the version marker is intact.
func TestPostgresOperationalSchemaDriftReal(t *testing.T) {
	for _, change := range []string{
		"CREATE RULE discard_publications AS ON INSERT TO scion_metadata.publications DO INSTEAD NOTHING",
		"CREATE RULE discard_mutations AS ON INSERT TO scion_metadata.mutations DO INSTEAD NOTHING",
		"CREATE TABLE public.shadow_publications () INHERITS (scion_metadata.publications)",
		"CREATE TABLE public.shadow_mutations () INHERITS (scion_metadata.mutations)",
		"CREATE TABLE public.external_parent (); ALTER TABLE scion_metadata.publications INHERIT public.external_parent",
	} {
		t.Run(change, func(t *testing.T) {
			p, c := postgresRepairFixture(t)
			if _, err := c.Exec(context.Background(), change); err != nil {
				t.Fatal(err)
			}
			var version int
			var definition string
			if err := c.QueryRow(context.Background(), "SELECT version,definition FROM scion_metadata.schema_version WHERE singleton").Scan(&version, &definition); err != nil {
				t.Fatal(err)
			}
			if version != 1 || definition != postgresDDL {
				t.Fatal("fixture changed marker")
			}
			if err := p.InitializeSchema(context.Background()); err != ErrFailedPrecondition {
				t.Fatalf("operational schema drift accepted: %v", err)
			}
		})
	}
}

type pgIntentTrust struct {
	mu                 sync.Mutex
	allowOps           map[string]bool
	denyKinds          map[IntentKind]bool
	denyAuthz          bool
	denyRecheck        bool
	denyFinalize       bool
	failTransfer       bool
	failDerived        error
	nilDerivedRet      bool
	onFinalize         func()
	lastOp             string
	lastIntent         OperationIntent
	transferred        int
	released           int
	releaseCalls       int
	releaseIntentCalls int
	preflights         int
}

func (a *pgIntentTrust) ReleaseIntent(_ pgx.Tx) {
	a.mu.Lock()
	a.releaseIntentCalls++
	a.mu.Unlock()
}

func (a *pgIntentTrust) Authorize(_ context.Context, _ Scope, op string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.denyAuthz || !a.allowOps[op] {
		return ErrPermissionDenied
	}
	return nil
}
func (a *pgIntentTrust) Recheck(_ context.Context, _ pgx.Tx, _ Scope, op string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.denyRecheck || !a.allowOps[op] {
		return ErrPermissionDenied
	}
	return nil
}
func (a *pgIntentTrust) AuthorizeIntent(ctx context.Context, s Scope, i OperationIntent) error {
	if i.Validate() != nil || i.Repository() != s.Repository {
		return ErrPermissionDenied
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.denyAuthz || a.denyKinds[i.Kind()] {
		return ErrPermissionDenied
	}
	a.lastOp = "authorize"
	a.lastIntent = i
	return nil
}
func (a *pgIntentTrust) RecheckIntent(ctx context.Context, tx pgx.Tx, s Scope, i OperationIntent) error {
	if i.Validate() != nil || i.Repository() != s.Repository {
		return ErrPermissionDenied
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.denyRecheck || a.denyKinds[i.Kind()] {
		return ErrPermissionDenied
	}
	a.lastOp = "recheck"
	a.lastIntent = i
	return nil
}
func (a *pgIntentTrust) FinalizeIntent(ctx context.Context, tx pgx.Tx, s Scope, i OperationIntent) error {
	a.mu.Lock()
	hook := a.onFinalize
	deny := a.denyFinalize
	a.mu.Unlock()
	if hook != nil {
		hook()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if i.Validate() != nil || i.Repository() != s.Repository {
		return ErrPermissionDenied
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if deny || a.denyKinds[i.Kind()] {
		return ErrPermissionDenied
	}
	a.lastOp = "finalize"
	a.lastIntent = i
	return nil
}
func (a *pgIntentTrust) Publication(ctx context.Context, s Scope, r PublishRequest) (PostgresRetention, error) {
	a.mu.Lock()
	a.preflights++
	a.mu.Unlock()
	return &pgTestRetention{owner: a}, nil
}
func (a *pgIntentTrust) Derived(context.Context, Scope, DerivedWrite) (PostgresRetention, error) {
	a.mu.Lock()
	err := a.failDerived
	nilRet := a.nilDerivedRet
	a.preflights++
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if nilRet {
		var typedNil *pgTestRetention
		return typedNil, nil
	}
	return &pgTestRetention{owner: a}, nil
}

type pgTestRetention struct {
	owner       *pgIntentTrust
	transferred bool
	released    bool
}

func (r *pgTestRetention) Transfer(ctx context.Context, tx pgx.Tx) error {
	r.owner.mu.Lock()
	defer r.owner.mu.Unlock()
	if r.owner.failTransfer {
		return ErrUnavailable
	}
	if r.released {
		return ErrFailedPrecondition
	}
	r.transferred = true
	r.owner.transferred++
	return nil
}
func (r *pgTestRetention) Release(ctx context.Context) error {
	r.owner.mu.Lock()
	defer r.owner.mu.Unlock()
	r.owner.releaseCalls++
	if !r.transferred && !r.released {
		r.released = true
		r.owner.released++
	}
	return nil
}

func postgresPublishFixture(t *testing.T) (*Postgres, *pgx.Conn, *pgIntentTrust) {
	t.Helper()
	dsn := os.Getenv("SCION_POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("requires real isolated PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("admin connection failed")
	}
	name := fmt.Sprintf("scion_meta_pub_%d", time.Now().UnixNano())
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		closePostgres(admin)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, e := admin.Exec(cleanup, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); e != nil {
			t.Error(e)
		}
		closePostgres(admin)
	})
	trust := &pgIntentTrust{}
	p, err := OpenPostgres(ctx, dsn, trust, trust)
	if err != nil {
		t.Fatal(err)
	}
	p.config.Database = name
	t.Cleanup(func() { p.Close() })
	c, err := p.connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePostgres(c) })
	if err = p.InitializeSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if err = p.InitializePublicationSupportSchema(ctx); err != nil {
		t.Fatal(err)
	}
	return p, c, trust
}

func buildPublishReq(t *testing.T, s Scope, key string, event EventID, msg []byte, parents ...model.ChangesetID) PublishRequest {
	t.Helper()
	cs, err := model.NewChangeset(model.ChangesetInput{RepoID: s.Repository, Message: msg, Parents: parents})
	if err != nil {
		t.Fatal(err)
	}
	id, err := model.HashChangeset(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	req := PublishRequest{Mutation: Mutation{Key: key}, ID: id, Changeset: cs, Event: event}
	digest, err := PublicationRequestDigest(context.Background(), s, req)
	if err != nil {
		t.Fatal(err)
	}
	req.Mutation.RequestDigest = digest
	return req
}

func TestPostgresPublishReplayContentReuseAndParentsReal(t *testing.T) {
	p, c, trust := postgresPublishFixture(t)
	ctx := context.Background()
	s := Scope{Repository: [16]byte{0x01, 0xff}, Principal: "principal-a", Session: "sess-a"}

	// Require PostgresIntentAuthorization; never fall back to PostgresAuthorization.
	legacyP := &Postgres{config: p.config.Copy(), auth: &pgTrust{}, preflight: trust, slots: make(chan struct{}, 4)}
	rootReq := buildPublishReq(t, s, "k-root", "evt-root", []byte("root"))
	if _, err := legacyP.Publish(ctx, s, rootReq); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("legacy PostgresAuthorization allowed Publish: %v", err)
	}

	// Missing parent must fail ErrFailedPrecondition with zero partial writes and release retention.
	missingParentReq := buildPublishReq(t, s, "k-orphan", "evt-orphan", []byte("orphan"), rootReq.ID)
	if _, err := p.Publish(ctx, s, missingParentReq); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("missing parent Publish: got %v, want ErrFailedPrecondition", err)
	}
	var pubCount, mutCount, outboxCount int
	if err := c.QueryRow(ctx, `SELECT count(*) FROM scion_metadata.publications`).Scan(&pubCount); err != nil || pubCount != 0 {
		t.Fatalf("partial publications after missing parent: %d %v", pubCount, err)
	}
	if err := c.QueryRow(ctx, `SELECT count(*) FROM scion_metadata_support.outbox`).Scan(&outboxCount); err != nil || outboxCount != 0 {
		t.Fatalf("partial outbox after missing parent: %d %v", outboxCount, err)
	}
	if _, err := p.GetPublicationStatus(ctx, s, "k-orphan"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("failed publish fabricated status: %v", err)
	}

	// Publish root cleanly: inserts publications, mutations, outbox, and transfers retention.
	pubRoot, err := p.Publish(ctx, s, rootReq)
	if err != nil {
		t.Fatal("root Publish:", err)
	}
	if pubRoot.Repository != s.Repository || pubRoot.Changeset != rootReq.ID || pubRoot.Event != rootReq.Event || pubRoot.ID == "" {
		t.Fatalf("unexpected Publication: %+v", pubRoot)
	}
	if err := c.QueryRow(ctx, `SELECT count(*) FROM scion_metadata_support.outbox WHERE repository=$1 AND event=$2 AND changeset=$3 AND NOT acked`, s.Repository[:], []byte(pubRoot.Event), mustMarshalID(t, pubRoot.Changeset)).Scan(&outboxCount); err != nil || outboxCount != 1 {
		t.Fatalf("outbox row missing: %d %v", outboxCount, err)
	}

	// Exact replay returns original Publication without transferring a 2nd retention,
	// and releases the newly acquired preflight retention cleanly.
	xferBefore := trust.transferred
	relReplayBefore := trust.released
	replayPub, err := p.Publish(ctx, s, rootReq)
	if err != nil || replayPub != pubRoot {
		t.Fatalf("exact replay mismatch: got %+v err=%v want %+v", replayPub, err, pubRoot)
	}
	if trust.transferred != xferBefore {
		t.Fatalf("replay transferred redundant retention: %d -> %d", xferBefore, trust.transferred)
	}
	if trust.released != relReplayBefore+1 {
		t.Fatalf("replay leaked preflight retention: released %d -> %d", relReplayBefore, trust.released)
	}

	// Same key with DIFFERENT intent conflicts BEFORE content reuse (even if content already exists)
	// and releases the unused preflight retention cleanly.
	diffIntentSameKey := rootReq
	diffIntentSameKey.Event = "evt-different"
	diffIntentSameKey.Mutation.RequestDigest, err = PublicationRequestDigest(ctx, s, diffIntentSameKey)
	if err != nil {
		t.Fatal(err)
	}
	relConflictBefore := trust.released
	if _, err := p.Publish(ctx, s, diffIntentSameKey); !errors.Is(err, ErrConflict) {
		t.Fatalf("same key / different intent: got %v, want ErrConflict", err)
	}
	if trust.released != relConflictBefore+1 {
		t.Fatalf("conflict path leaked preflight retention: released %d -> %d", relConflictBefore, trust.released)
	}

	// Fresh key with SAME content returns original publication/event WITHOUT binding proposed event,
	// and releases the unused preflight retention cleanly.
	freshKeySameContent := rootReq
	freshKeySameContent.Mutation.Key = "k-root-2"
	freshKeySameContent.Event = "evt-unused-later"
	freshKeySameContent.Mutation.RequestDigest, err = PublicationRequestDigest(ctx, s, freshKeySameContent)
	if err != nil {
		t.Fatal(err)
	}
	relReuseBefore := trust.released
	reusedPub, err := p.Publish(ctx, s, freshKeySameContent)
	if err != nil || reusedPub != pubRoot {
		t.Fatalf("content reuse mismatch: got %+v err=%v want %+v", reusedPub, err, pubRoot)
	}
	if trust.released != relReuseBefore+1 {
		t.Fatalf("fresh-key content reuse leaked preflight retention: released %d -> %d", relReuseBefore, trust.released)
	}

	// Child publication with parent=rootReq.ID (and using "evt-unused-later" proving it wasn't bound).
	childReq := buildPublishReq(t, s, "k-child", "evt-unused-later", []byte("child"), rootReq.ID, rootReq.ID)
	pubChild, err := p.Publish(ctx, s, childReq)
	if err != nil || pubChild.Event != "evt-unused-later" {
		t.Fatalf("child Publish with freed event failed: %+v %v", pubChild, err)
	}

	// Event collision with different publication fails ErrConflict with zero partial writes.
	evtCollisionReq := buildPublishReq(t, s, "k-evt-col", "evt-root", []byte("other-content"))
	if _, err := p.Publish(ctx, s, evtCollisionReq); !errors.Is(err, ErrConflict) {
		t.Fatalf("event collision: got %v, want ErrConflict", err)
	}
	if err := c.QueryRow(ctx, `SELECT count(*) FROM scion_metadata.mutations WHERE mutation=$1`, []byte("k-evt-col")).Scan(&mutCount); err != nil || mutCount != 0 {
		t.Fatalf("event collision left mutation row: %d %v", mutCount, err)
	}

	// Same EventID in a DIFFERENT repository is independent and succeeds.
	otherRepoScope := Scope{Repository: [16]byte{0x02}, Principal: "principal-a", Session: "sess-a"}
	otherRepoReq := buildPublishReq(t, otherRepoScope, "k-root", "evt-root", []byte("other-repo-root"))
	if _, err := p.Publish(ctx, otherRepoScope, otherRepoReq); err != nil {
		t.Fatalf("cross-repo same event failed: %v", err)
	}

	// GetPublication & GetPublicationStatus return exact committed tuples, scoped by principal.
	gotPub, err := p.GetPublication(ctx, s, rootReq.ID)
	if err != nil || gotPub != pubRoot {
		t.Fatalf("GetPublication: got %+v err=%v", gotPub, err)
	}
	gotStatus, err := p.GetPublicationStatus(ctx, s, "k-root-2")
	if err != nil || gotStatus.State != WriteCommitted || gotStatus.Result != pubRoot {
		t.Fatalf("GetPublicationStatus: got %+v err=%v", gotStatus, err)
	}
	otherPrincipalScope := Scope{Repository: s.Repository, Principal: "principal-b", Session: "sess-b"}
	if _, err := p.GetPublicationStatus(ctx, otherPrincipalScope, "k-root"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("principal-b saw principal-a mutation key: %v", err)
	}

	// Revocation before FinalizeIntent hides whether GetPublication exists.
	trust.denyFinalize = true
	if _, err := p.GetPublication(ctx, s, rootReq.ID); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("revoked FinalizeIntent on existing pub: %v", err)
	}
	missingID := buildPublishReq(t, s, "k-missing", "evt-missing", []byte("missing")).ID
	if _, err := p.GetPublication(ctx, s, missingID); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("revoked FinalizeIntent on missing pub leaked NotFound: %v", err)
	}
	trust.denyFinalize = false
	if _, err := p.GetPublication(ctx, s, missingID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing GetPublication: %v", err)
	}

	// Uniform validation / cancellation checks across Publish, GetPublication, GetPublicationStatus.
	canceledCtx, cancelNow := context.WithCancel(ctx)
	cancelNow()
	emptyPrincipal := Scope{Repository: s.Repository}
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"Publish/nil-ctx", func() error { _, e := p.Publish(nil, s, rootReq); return e }(), ErrInvalidArgument},
		{"GetPublication/nil-ctx", func() error { _, e := p.GetPublication(nil, s, rootReq.ID); return e }(), ErrInvalidArgument},
		{"GetPublicationStatus/nil-ctx", func() error { _, e := p.GetPublicationStatus(nil, s, "k-root"); return e }(), ErrInvalidArgument},
		{"Publish/canceled", func() error { _, e := p.Publish(canceledCtx, s, rootReq); return e }(), context.Canceled},
		{"GetPublication/canceled", func() error { _, e := p.GetPublication(canceledCtx, s, rootReq.ID); return e }(), context.Canceled},
		{"GetPublicationStatus/canceled", func() error { _, e := p.GetPublicationStatus(canceledCtx, s, "k-root"); return e }(), context.Canceled},
		{"Publish/empty-principal", func() error { _, e := p.Publish(ctx, emptyPrincipal, rootReq); return e }(), ErrPermissionDenied},
		{"GetPublication/empty-principal", func() error { _, e := p.GetPublication(ctx, emptyPrincipal, rootReq.ID); return e }(), ErrPermissionDenied},
		{"GetPublicationStatus/empty-principal", func() error { _, e := p.GetPublicationStatus(ctx, emptyPrincipal, "k-root"); return e }(), ErrPermissionDenied},
	} {
		if !errors.Is(tc.err, tc.want) {
			t.Fatalf("%s: got %v, want %v", tc.name, tc.err, tc.want)
		}
	}
}

func TestPostgresPublishConcurrencyRollbackAndUnknownCommitReal(t *testing.T) {
	p, c, trust := postgresPublishFixture(t)
	ctx := context.Background()
	s := Scope{Repository: [16]byte{0x09}, Principal: "principal-c", Session: "sess-c"}

	// 1) Concurrent duplicate content under distinct keys: both return same winner, 1 pub, 1 outbox, 2 mutations,
	// 1 retention transferred, and 1 loser preflight retention released.
	relConcBefore := trust.released
	xferConcBefore := trust.transferred
	reqA := buildPublishReq(t, s, "conc-k1", "conc-e1", []byte("concurrent-same"))
	reqB := buildPublishReq(t, s, "conc-k2", "conc-e2", []byte("concurrent-same"))
	var wg sync.WaitGroup
	wg.Add(2)
	pubs := make([]Publication, 2)
	errs := make([]error, 2)
	go func() { defer wg.Done(); pubs[0], errs[0] = p.Publish(ctx, s, reqA) }()
	go func() { defer wg.Done(); pubs[1], errs[1] = p.Publish(ctx, s, reqB) }()
	wg.Wait()
	if errs[0] != nil || errs[1] != nil || pubs[0] != pubs[1] || pubs[0].ID == "" {
		t.Fatalf("concurrent duplicate content mismatch: pubs=%+v errs=%v", pubs, errs)
	}
	if trust.transferred != xferConcBefore+1 || trust.released != relConcBefore+1 {
		t.Fatalf("concurrent duplicate content retention accounting wrong: xfer=%d->%d rel=%d->%d", xferConcBefore, trust.transferred, relConcBefore, trust.released)
	}
	var pubCount, mutCount, outboxCount int
	if err := c.QueryRow(ctx, `SELECT count(*) FROM scion_metadata.publications WHERE repository=$1`, s.Repository[:]).Scan(&pubCount); err != nil || pubCount != 1 {
		t.Fatalf("expected 1 publication, got %d %v", pubCount, err)
	}
	if err := c.QueryRow(ctx, `SELECT count(*) FROM scion_metadata_support.outbox WHERE repository=$1`, s.Repository[:]).Scan(&outboxCount); err != nil || outboxCount != 1 {
		t.Fatalf("expected 1 outbox, got %d %v", outboxCount, err)
	}
	if err := c.QueryRow(ctx, `SELECT count(*) FROM scion_metadata.mutations WHERE repository=$1`, s.Repository[:]).Scan(&mutCount); err != nil || mutCount != 2 {
		t.Fatalf("expected 2 mutations, got %d %v", mutCount, err)
	}

	// 2) Concurrent identical (key, digest) under N=4 goroutines: all return identical Publication,
	// 1 row in each table, 1 transfer, N-1 preflight releases.
	sDup := Scope{Repository: [16]byte{0x0a}, Principal: "principal-dup", Session: "sess-dup"}
	dupReq := buildPublishReq(t, sDup, "dup-k", "dup-e", []byte("dup-intent-payload"))
	const nDup = 4
	relDupBefore := trust.released
	xferDupBefore := trust.transferred
	var dupWG sync.WaitGroup
	dupWG.Add(nDup)
	dupPubs := make([]Publication, nDup)
	dupErrs := make([]error, nDup)
	for i := 0; i < nDup; i++ {
		i := i
		go func() { defer dupWG.Done(); dupPubs[i], dupErrs[i] = p.Publish(ctx, sDup, dupReq) }()
	}
	dupWG.Wait()
	for i := 0; i < nDup; i++ {
		if dupErrs[i] != nil || dupPubs[i] != dupPubs[0] || dupPubs[0].ID == "" {
			t.Fatalf("concurrent duplicate intent[%d]: got %+v err=%v want %+v", i, dupPubs[i], dupErrs[i], dupPubs[0])
		}
	}
	if trust.transferred != xferDupBefore+1 || trust.released != relDupBefore+(nDup-1) {
		t.Fatalf("concurrent duplicate intent retention accounting wrong: xfer=%d->%d rel=%d->%d", xferDupBefore, trust.transferred, relDupBefore, trust.released)
	}
	for _, tbl := range []string{"scion_metadata.publications", "scion_metadata.mutations", "scion_metadata_support.outbox"} {
		var cnt int
		if err := c.QueryRow(ctx, "SELECT count(*) FROM "+tbl+" WHERE repository=$1", sDup.Repository[:]).Scan(&cnt); err != nil || cnt != 1 {
			t.Fatalf("concurrent duplicate intent %s rows=%d err=%v", tbl, cnt, err)
		}
	}

	// 3) Concurrent same key with DIFFERENT intents: exactly 1 succeeds, rest fail ErrConflict, zero extra rows.
	sSameKey := Scope{Repository: [16]byte{0x0b}, Principal: "principal-sk", Session: "sess-sk"}
	relSKBefore := trust.released
	xferSKBefore := trust.transferred
	var skWG sync.WaitGroup
	skWG.Add(nDup)
	skErrs := make([]error, nDup)
	for i := 0; i < nDup; i++ {
		i := i
		req := buildPublishReq(t, sSameKey, "shared-key", EventID(fmt.Sprintf("sk-evt-%d", i)), []byte(fmt.Sprintf("sk-payload-%d", i)))
		go func() { defer skWG.Done(); _, skErrs[i] = p.Publish(ctx, sSameKey, req) }()
	}
	skWG.Wait()
	wins, conflicts := 0, 0
	for i, e := range skErrs {
		if e == nil {
			wins++
		} else if errors.Is(e, ErrConflict) {
			conflicts++
		} else {
			t.Fatalf("unexpected concurrent same-key err[%d]: %v", i, e)
		}
	}
	if wins != 1 || conflicts != nDup-1 || trust.transferred != xferSKBefore+1 || trust.released != relSKBefore+(nDup-1) {
		t.Fatalf("concurrent same-key diff-intent: wins=%d conflicts=%d xfer=%d->%d rel=%d->%d", wins, conflicts, xferSKBefore, trust.transferred, relSKBefore, trust.released)
	}
	for _, tbl := range []string{"scion_metadata.publications", "scion_metadata.mutations", "scion_metadata_support.outbox"} {
		var cnt int
		if err := c.QueryRow(ctx, "SELECT count(*) FROM "+tbl+" WHERE repository=$1", sSameKey.Repository[:]).Scan(&cnt); err != nil || cnt != 1 {
			t.Fatalf("concurrent same-key diff-intent %s rows=%d err=%v", tbl, cnt, err)
		}
	}

	// 4) Mid-transaction cancel inside FinalizeIntent returns context.Canceled (NOT ErrOutcomeUnknown),
	// leaves 0 rows, status ErrNotFound, releases preflight retention, and triggers ReleaseIntent.
	sCancel := Scope{Repository: [16]byte{0x0c}, Principal: "principal-cancel", Session: "sess-cancel"}
	midCtx, midCancel := context.WithCancel(ctx)
	relMidBefore := trust.releaseCalls
	relIntentBefore := trust.releaseIntentCalls
	trust.onFinalize = midCancel
	midReq := buildPublishReq(t, sCancel, "mid-cancel", "evt-mid-cancel", []byte("mid-cancel-body"))
	_, midErr := p.Publish(midCtx, sCancel, midReq)
	trust.onFinalize = nil
	if !errors.Is(midErr, context.Canceled) || errors.Is(midErr, ErrOutcomeUnknown) {
		t.Fatalf("mid-tx cancel: got %v, want context.Canceled without ErrOutcomeUnknown", midErr)
	}
	if trust.releaseCalls <= relMidBefore || trust.releaseIntentCalls <= relIntentBefore {
		t.Fatalf("mid-tx cancel did not invoke Release/ReleaseIntent: calls=%d->%d intent=%d->%d", relMidBefore, trust.releaseCalls, relIntentBefore, trust.releaseIntentCalls)
	}
	if _, err := p.GetPublicationStatus(ctx, sCancel, "mid-cancel"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mid-tx cancel leaked status: %v", err)
	}
	for _, tbl := range []string{"scion_metadata.publications", "scion_metadata.mutations", "scion_metadata_support.outbox"} {
		var cnt int
		if err := c.QueryRow(ctx, "SELECT count(*) FROM "+tbl+" WHERE repository=$1", sCancel.Repository[:]).Scan(&cnt); err != nil || cnt != 0 {
			t.Fatalf("mid-tx cancel %s rows=%d err=%v", tbl, cnt, err)
		}
	}

	// 5) Concurrent distinct content colliding on same EventID: exactly 1 succeeds, 1 ErrConflict.
	evA := buildPublishReq(t, s, "evcol-k1", "shared-ev", []byte("content-1"))
	evB := buildPublishReq(t, s, "evcol-k2", "shared-ev", []byte("content-2"))
	wg.Add(2)
	errs = make([]error, 2)
	go func() { defer wg.Done(); _, errs[0] = p.Publish(ctx, s, evA) }()
	go func() { defer wg.Done(); _, errs[1] = p.Publish(ctx, s, evB) }()
	wg.Wait()
	if !((errs[0] == nil && errors.Is(errs[1], ErrConflict)) || (errs[1] == nil && errors.Is(errs[0], ErrConflict))) {
		t.Fatalf("expected 1 success + 1 ErrConflict on concurrent event collision, got %v", errs)
	}

	// 3) Transfer failure rolls back all 3 tables cleanly and releases retention.
	trust.failTransfer = true
	relBefore := trust.released
	failReq := buildPublishReq(t, s, "fail-xfer", "evt-fail-xfer", []byte("rollback-me"))
	if _, err := p.Publish(ctx, s, failReq); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("transfer failure: got %v, want ErrUnavailable", err)
	}
	trust.failTransfer = false
	if trust.released <= relBefore {
		t.Fatalf("failed transfer did not release retention: %d -> %d", relBefore, trust.released)
	}
	if _, err := p.GetPublicationStatus(ctx, s, "fail-xfer"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rolled-back publish leaked status: %v", err)
	}

	// 4) FinalizeIntent failure after Transfer rolls back and invokes Release.
	relCallsBefore := trust.releaseCalls
	trust.denyFinalize = true
	finFailReq := buildPublishReq(t, s, "fail-fin", "evt-fail-fin", []byte("finalize-fail"))
	if _, err := p.Publish(ctx, s, finFailReq); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("finalize failure: got %v, want ErrPermissionDenied", err)
	}
	trust.denyFinalize = false
	if trust.releaseCalls <= relCallsBefore {
		t.Fatalf("finalize failure did not release retention: %d -> %d", relCallsBefore, trust.releaseCalls)
	}
	if _, err := p.GetPublicationStatus(ctx, s, "fail-fin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("finalize-failed publish leaked status: %v", err)
	}

	// 5) Missing support schema fails ErrFailedPrecondition and releases retention; drifted support schema fails closed.
	if _, err := c.Exec(ctx, `DROP SCHEMA scion_metadata_support CASCADE`); err != nil {
		t.Fatal(err)
	}
	relCallsBefore = trust.releaseCalls
	noSuppReq := buildPublishReq(t, s, "no-supp", "evt-no-supp", []byte("no-support"))
	if _, err := p.Publish(ctx, s, noSuppReq); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("Publish without support schema: got %v, want ErrFailedPrecondition", err)
	}
	if trust.releaseCalls <= relCallsBefore {
		t.Fatalf("missing support schema did not release retention: %d -> %d", relCallsBefore, trust.releaseCalls)
	}
	if err := p.InitializePublicationSupportSchema(ctx); err != nil {
		t.Fatal(err)
	}
	// Support schema drift (silent-discard trigger, dropped PK, dropped CHECK, version mismatch) fails ErrFailedPrecondition with zero partial rows.
	for _, tc := range []struct {
		name string
		sql  string
	}{
		{"silent_discard_trigger", `CREATE FUNCTION scion_metadata_support.drop_outbox() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$; CREATE TRIGGER drop_outbox BEFORE INSERT ON scion_metadata_support.outbox FOR EACH ROW EXECUTE FUNCTION scion_metadata_support.drop_outbox()`},
		{"drop_pk", `ALTER TABLE scion_metadata_support.outbox DROP CONSTRAINT outbox_pkey`},
		{"drop_check", `ALTER TABLE scion_metadata_support.outbox DROP CONSTRAINT outbox_event_check`},
		{"version_drift", `UPDATE scion_metadata_support.schema_version SET version=2`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pDrift, cDrift, tDrift := postgresPublishFixture(t)
			if _, err := cDrift.Exec(ctx, tc.sql); err != nil {
				t.Fatal(err)
			}
			if err := pDrift.InitializePublicationSupportSchema(ctx); !errors.Is(err, ErrFailedPrecondition) {
				t.Fatalf("%s InitializePublicationSupportSchema: got %v, want ErrFailedPrecondition", tc.name, err)
			}
			sDrift := Scope{Repository: [16]byte{0x0d}, Principal: "principal-drift", Session: "sess-drift"}
			driftReq := buildPublishReq(t, sDrift, "k-drift", "evt-drift", []byte("drift"))
			relDriftBefore := tDrift.released
			if _, err := pDrift.Publish(ctx, sDrift, driftReq); !errors.Is(err, ErrFailedPrecondition) {
				t.Fatalf("%s Publish: got %v, want ErrFailedPrecondition", tc.name, err)
			}
			if tDrift.released != relDriftBefore+1 {
				t.Fatalf("%s did not release retention: %d -> %d", tc.name, relDriftBefore, tDrift.released)
			}
			for _, tbl := range []string{"scion_metadata.publications", "scion_metadata.mutations", "scion_metadata_support.outbox"} {
				var cnt int
				if err := cDrift.QueryRow(ctx, "SELECT count(*) FROM "+tbl).Scan(&cnt); err != nil || cnt != 0 {
					t.Fatalf("%s left partial row in %s: %d %v", tc.name, tbl, cnt, err)
				}
			}
		})
	}

	// 6) Corrupt mutations result row (out-of-band INSERT passing CHECKs) causes GetPublicationStatus to fail ErrCorruptData.
	var emptyDigest [32]byte
	if _, err := c.Exec(ctx, `INSERT INTO scion_metadata.mutations(repository, principal, operation, mutation, digest, result) VALUES($1,$2,1,$3,$4,$5)`, s.Repository[:], []byte(s.Principal), []byte("corrupt-k"), emptyDigest[:], []byte("corrupt-result")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetPublicationStatus(ctx, s, "corrupt-k"); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("corrupt mutations result: got %v, want ErrCorruptData", err)
	}

	// 7) Ambiguous commit returns ErrOutcomeUnknown and does NOT blindly release transferred retention.
	pBlackhole, err := OpenPostgres(ctx, os.Getenv("SCION_POSTGRES_TEST_DSN"), trust, trust)
	if err != nil {
		t.Fatal(err)
	}
	pBlackhole.config.Database = p.config.Database
	defer pBlackhole.Close()
	_ = attachCommitBlackhole(pBlackhole)
	ambigReq := buildPublishReq(t, s, "ambig-k", "evt-ambig", []byte("ambig-payload"))
	relBefore = trust.released
	relCallsBefore = trust.releaseCalls
	ambigCtx, ambigCancel := context.WithTimeout(ctx, 2*time.Second)
	defer ambigCancel()
	if _, err := pBlackhole.Publish(ambigCtx, s, ambigReq); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("expected ErrOutcomeUnknown on dropped COMMIT, got %v", err)
	}
	if trust.released != relBefore || trust.releaseCalls != relCallsBefore {
		t.Fatalf("ambiguous commit released transferred retention: released=%d->%d calls=%d->%d", relBefore, trust.released, relCallsBefore, trust.releaseCalls)
	}
}

func attachCommitBlackhole(p *Postgres) *atomic.Bool {
	var drop atomic.Bool
	p.config.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		server, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		client, proxy := net.Pipe()
		go func() {
			defer server.Close()
			defer proxy.Close()
			buf := make([]byte, 32768)
			for {
				n, e := proxy.Read(buf)
				if n > 0 {
					if bytes.Contains(bytes.ToLower(buf[:n]), []byte("commit")) {
						drop.Store(true)
					}
					if _, we := server.Write(buf[:n]); we != nil {
						return
					}
					if drop.Load() {
						return
					}
				}
				if e != nil {
					return
				}
			}
		}()
		go func() {
			buf := make([]byte, 32768)
			for {
				n, e := server.Read(buf)
				if n > 0 && !drop.Load() {
					if _, we := proxy.Write(buf[:n]); we != nil {
						return
					}
				}
				if e != nil {
					return
				}
			}
		}()
		return client, nil
	}
	return &drop
}

func TestPostgresRefsAndOutboxReal(t *testing.T) {
	p, c, trust := postgresPublishFixture(t)
	ctx := context.Background()
	s := Scope{Repository: [16]byte{0x11}, Principal: "principal-ref", Session: "sess-ref"}
	otherRepo := Scope{Repository: [16]byte{0x22}, Principal: "principal-ref", Session: "sess-ref"}

	// Require explicit InitializeRefSupportSchema before CASRef/GetRef.
	req1 := buildPublishReq(t, s, "k-pub-1", "evt-01", []byte("target-1"))
	if _, err := p.Publish(ctx, s, req1); err != nil {
		t.Fatal(err)
	}
	casPre := RefCAS{Name: "refs/heads/main", Expected: AbsentRef(), Target: req1.ID, Mutation: Mutation{Key: "k-ref-pre"}}
	if _, err := p.CASRef(ctx, s, casPre); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("CASRef before InitializeRefSupportSchema: got %v, want ErrFailedPrecondition", err)
	}
	if _, err := p.GetRef(ctx, s, "refs/heads/main"); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("GetRef before InitializeRefSupportSchema: got %v, want ErrFailedPrecondition", err)
	}
	if err := p.InitializeRefSupportSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.InitializeRefSupportSchema(ctx); err != nil {
		t.Fatalf("idempotent InitializeRefSupportSchema failed: %v", err)
	}
	// Verify scion_metadata v1 catalog fingerprint remains intact.
	txMeta, err := c.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPostgresDatabase(ctx, txMeta); err != nil {
		_ = txMeta.Rollback(ctx)
		t.Fatalf("VerifyPostgresDatabase failed after InitializeRefSupportSchema: %v", err)
	}
	_ = txMeta.Rollback(ctx)

	// Missing ref fails ErrNotFound; unpublished target (or target in other repo) fails ErrFailedPrecondition.
	if _, err := p.GetRef(ctx, s, "refs/heads/main"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing GetRef: got %v, want ErrNotFound", err)
	}
	otherReq := buildPublishReq(t, otherRepo, "k-other", "evt-other", []byte("other-repo"))
	if _, err := p.Publish(ctx, otherRepo, otherReq); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CASRef(ctx, s, RefCAS{Name: "refs/heads/main", Expected: AbsentRef(), Target: otherReq.ID, Mutation: Mutation{Key: "k-cross"}}); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("cross-repo unpublished target: got %v, want ErrFailedPrecondition", err)
	}

	// AbsentRef -> gen 0; opaque binary ref names preserved without normalization.
	binName := "refs/bin\x00\xff"
	cas0 := RefCAS{Name: binName, Expected: AbsentRef(), Target: req1.ID, Mutation: Mutation{Key: "k-pub-1"}}
	// Same key under operation=2 (CASRef) does NOT collide with operation=1 (Publish).
	v0, err := p.CASRef(ctx, s, cas0)
	if err != nil || v0.Target != req1.ID || v0.Generation != 0 {
		t.Fatalf("AbsentRef CASRef: got %+v err=%v", v0, err)
	}
	gotRef, err := p.GetRef(ctx, s, binName)
	if err != nil || gotRef != v0 {
		t.Fatalf("GetRef mismatch: got %+v err=%v want %+v", gotRef, err, v0)
	}
	// Duplicate AbsentRef fails ErrConflict.
	if _, err := p.CASRef(ctx, s, RefCAS{Name: binName, Expected: AbsentRef(), Target: req1.ID, Mutation: Mutation{Key: "k-dup-abs"}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate AbsentRef: got %v, want ErrConflict", err)
	}

	// Advance 0 -> 1 (req2), then same-target no-op 1 -> 2, then ABA rejection against stale (req1, 0).
	req2 := buildPublishReq(t, s, "k-pub-2", "evt-02", []byte("target-2"), req1.ID)
	if _, err := p.Publish(ctx, s, req2); err != nil {
		t.Fatal(err)
	}
	v1, err := p.CASRef(ctx, s, RefCAS{Name: binName, Expected: ExistingRef(v0), Target: req2.ID, Mutation: Mutation{Key: "k-cas-1"}})
	if err != nil || v1.Target != req2.ID || v1.Generation != 1 {
		t.Fatalf("ExistingRef CASRef 0->1: got %+v err=%v", v1, err)
	}
	v2, err := p.CASRef(ctx, s, RefCAS{Name: binName, Expected: ExistingRef(v1), Target: req2.ID, Mutation: Mutation{Key: "k-cas-noop"}})
	if err != nil || v2.Target != req2.ID || v2.Generation != 2 {
		t.Fatalf("same-target CASRef 1->2: got %+v err=%v", v2, err)
	}
	// Move back to req1.ID at gen 3, then test ABA against stale (req1, 0).
	v3, err := p.CASRef(ctx, s, RefCAS{Name: binName, Expected: ExistingRef(v2), Target: req1.ID, Mutation: Mutation{Key: "k-cas-aba-setup"}})
	if err != nil || v3.Target != req1.ID || v3.Generation != 3 {
		t.Fatalf("CASRef 2->3: got %+v err=%v", v3, err)
	}
	if _, err := p.CASRef(ctx, s, RefCAS{Name: binName, Expected: ExistingRef(v0), Target: req2.ID, Mutation: Mutation{Key: "k-aba"}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("ABA CASRef succeeded: got %v, want ErrConflict", err)
	}

	// Exact replay of k-pub-1 returns original gen=0 despite ref now at gen=3!
	replayed0, err := p.CASRef(ctx, s, cas0)
	if err != nil || replayed0 != v0 {
		t.Fatalf("replay after later ref updates: got %+v err=%v want %+v", replayed0, err, v0)
	}
	// Same mutation key with DIFFERENT Target conflicts BEFORE touching refs.
	if _, err := p.CASRef(ctx, s, RefCAS{Name: binName, Expected: AbsentRef(), Target: req2.ID, Mutation: Mutation{Key: "k-pub-1"}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("same key / different target: got %v, want ErrConflict", err)
	}

	// MaxUint64 overflow protection.
	var maxPreGen [8]byte
	binary.BigEndian.PutUint64(maxPreGen[:], math.MaxUint64-1)
	if _, err := c.Exec(ctx, `INSERT INTO scion_metadata_refs.refs(repository, name, target, generation) VALUES($1,$2,$3,$4)`, s.Repository[:], []byte("refs/max"), mustMarshalID(t, req1.ID), maxPreGen[:]); err != nil {
		t.Fatal(err)
	}
	vMax, err := p.CASRef(ctx, s, RefCAS{Name: "refs/max", Expected: ExistingRef(RefValue{Target: req1.ID, Generation: math.MaxUint64 - 1}), Target: req2.ID, Mutation: Mutation{Key: "k-to-max"}})
	if err != nil || vMax.Generation != math.MaxUint64 {
		t.Fatalf("CASRef to MaxUint64 failed: %+v %v", vMax, err)
	}
	if _, err := p.CASRef(ctx, s, RefCAS{Name: "refs/max", Expected: ExistingRef(vMax), Target: req1.ID, Mutation: Mutation{Key: "k-over-max"}}); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("MaxUint64 overflow: got %v, want ErrResourceExhausted", err)
	}

	// Outbox listing (bounded, repository-scoped, stable lex order with opaque cursor) + idempotent Ack,
	// including binary \x00\xff EventID round-trip cursor pagination and cursor/bound validation.
	req3 := buildPublishReq(t, s, "k-pub-3", "evt-03", []byte("target-3"), req2.ID)
	if _, err := p.Publish(ctx, s, req3); err != nil {
		t.Fatal(err)
	}
	reqBin := buildPublishReq(t, s, "k-pub-bin", EventID("evt-03\x00\xff"), []byte("target-bin"), req3.ID)
	if _, err := p.Publish(ctx, s, reqBin); err != nil {
		t.Fatal(err)
	}
	p1, err := p.ListOutbox(ctx, s, OutboxQuery{Limit: 2})
	if err != nil || len(p1.Items) != 2 || p1.Items[0].ID != "evt-01" || p1.Items[1].ID != "evt-02" || p1.NextCursor == "" {
		t.Fatalf("outbox page 1: %+v %v", p1, err)
	}
	if _, err := p.ListOutbox(ctx, otherRepo, OutboxQuery{Cursor: p1.NextCursor, Limit: 2}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("cross-repo cursor accepted: %v", err)
	}
	if _, err := p.ListOutbox(ctx, s, OutboxQuery{Cursor: "!!!bad-cursor", Limit: 2}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("malformed cursor accepted: %v", err)
	}
	if _, err := p.ListOutbox(ctx, s, OutboxQuery{Cursor: string(bytes.Repeat([]byte{'A'}, 195)), Limit: 2}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("oversized cursor accepted: %v", err)
	}
	// Flip unused trailing base64 bit (non-canonical encoding) or append padding '=' -> ErrInvalidArgument.
	nonCanon := p1.NextCursor + "="
	if _, err := p.ListOutbox(ctx, s, OutboxQuery{Cursor: nonCanon, Limit: 2}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("padded non-canonical cursor accepted: %v", err)
	}
	p2, err := p.ListOutbox(ctx, s, OutboxQuery{Cursor: p1.NextCursor, Limit: 1})
	if err != nil || len(p2.Items) != 1 || p2.Items[0].ID != "evt-03" || p2.NextCursor == "" {
		t.Fatalf("outbox page 2: %+v %v", p2, err)
	}
	p3, err := p.ListOutbox(ctx, s, OutboxQuery{Cursor: p2.NextCursor, Limit: 2})
	if err != nil || len(p3.Items) != 1 || p3.Items[0].ID != EventID("evt-03\x00\xff") || p3.NextCursor != "" {
		t.Fatalf("outbox binary cursor page 3: %+v %v", p3, err)
	}
	// Ack evt-02 twice (idempotent), verify evt-02 disappears from unacked listing but publication/mutation/event remain permanent.
	if err := p.AckOutbox(ctx, s, "evt-02"); err != nil {
		t.Fatal(err)
	}
	if err := p.AckOutbox(ctx, s, "evt-02"); err != nil {
		t.Fatalf("duplicate AckOutbox failed: %v", err)
	}
	if err := p.AckOutbox(ctx, s, EventID("evt-03\x00\xff")); err != nil {
		t.Fatalf("binary AckOutbox failed: %v", err)
	}
	if err := p.AckOutbox(ctx, otherRepo, "evt-02"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-repo AckOutbox succeeded: %v", err)
	}
	if err := p.AckOutbox(ctx, s, "evt-missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing AckOutbox: got %v, want ErrNotFound", err)
	}
	pAfterAck, err := p.ListOutbox(ctx, s, OutboxQuery{Limit: 10})
	if err != nil || len(pAfterAck.Items) != 2 || pAfterAck.Items[0].ID != "evt-01" || pAfterAck.Items[1].ID != "evt-03" {
		t.Fatalf("outbox after ack: %+v %v", pAfterAck, err)
	}
	// Ack did NOT erase publication, mutation status, or permanent (repo, event) binding.
	if gotPub, err := p.GetPublication(ctx, s, req2.ID); err != nil || gotPub.Event != "evt-02" {
		t.Fatalf("GetPublication after AckOutbox failed: %+v %v", gotPub, err)
	}
	if gotSt, err := p.GetPublicationStatus(ctx, s, "k-pub-2"); err != nil || gotSt.Result.Event != "evt-02" {
		t.Fatalf("GetPublicationStatus after AckOutbox failed: %+v %v", gotSt, err)
	}
	if _, err := p.Publish(ctx, s, buildPublishReq(t, s, "k-reuse-ev", "evt-02", []byte("new-content"))); !errors.Is(err, ErrConflict) {
		t.Fatalf("AckOutbox freed permanent event binding: %v", err)
	}

	// Authorization fail-closed checks (including denying CASRef/AckOutbox with metadata-read-only trust).
	trust.denyAuthz = true
	if _, err := p.GetRef(ctx, s, binName); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("denied GetRef: %v", err)
	}
	if _, err := p.ListOutbox(ctx, s, OutboxQuery{Limit: 1}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("denied ListOutbox: %v", err)
	}
	trust.denyAuthz = false
	trust.denyKinds = map[IntentKind]bool{IntentRefCAS: true}
	if _, err := p.CASRef(ctx, s, RefCAS{Name: "refs/deny", Expected: AbsentRef(), Target: req1.ID, Mutation: Mutation{Key: "k-deny"}}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("read-only intent trust allowed CASRef: %v", err)
	}
	if got, err := p.GetRef(ctx, s, binName); err != nil || got != v3 {
		t.Fatalf("GetRef while IntentRefCAS denied: got %+v err=%v", got, err)
	}
	trust.denyKinds = nil

	// Uniform boundary, nil/canceled context, and empty-principal checks across CASRef/GetRef/ListOutbox/AckOutbox.
	canceledCtx, cancelNow := context.WithCancel(ctx)
	cancelNow()
	emptyPrincipal := Scope{Repository: s.Repository}
	tooLong1025 := string(bytes.Repeat([]byte{'a'}, 1025))
	tooLongEvt129 := EventID(bytes.Repeat([]byte{'e'}, 129))
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"CASRef/nil-ctx", func() error { _, e := p.CASRef(nil, s, cas0); return e }(), ErrInvalidArgument},
		{"GetRef/nil-ctx", func() error { _, e := p.GetRef(nil, s, binName); return e }(), ErrInvalidArgument},
		{"ListOutbox/nil-ctx", func() error { _, e := p.ListOutbox(nil, s, OutboxQuery{Limit: 1}); return e }(), ErrInvalidArgument},
		{"AckOutbox/nil-ctx", p.AckOutbox(nil, s, "evt-01"), ErrInvalidArgument},
		{"CASRef/canceled", func() error { _, e := p.CASRef(canceledCtx, s, cas0); return e }(), context.Canceled},
		{"GetRef/canceled", func() error { _, e := p.GetRef(canceledCtx, s, binName); return e }(), context.Canceled},
		{"ListOutbox/canceled", func() error { _, e := p.ListOutbox(canceledCtx, s, OutboxQuery{Limit: 1}); return e }(), context.Canceled},
		{"AckOutbox/canceled", p.AckOutbox(canceledCtx, s, "evt-01"), context.Canceled},
		{"CASRef/empty-principal", func() error { _, e := p.CASRef(ctx, emptyPrincipal, cas0); return e }(), ErrPermissionDenied},
		{"GetRef/empty-principal", func() error { _, e := p.GetRef(ctx, emptyPrincipal, binName); return e }(), ErrPermissionDenied},
		{"ListOutbox/empty-principal", func() error {
			_, e := p.ListOutbox(ctx, emptyPrincipal, OutboxQuery{Limit: 1})
			return e
		}(), ErrPermissionDenied},
		{"AckOutbox/empty-principal", p.AckOutbox(ctx, emptyPrincipal, "evt-01"), ErrPermissionDenied},
		{"CASRef/oversize-name", func() error {
			_, e := p.CASRef(ctx, s, RefCAS{Name: tooLong1025, Expected: AbsentRef(), Target: req1.ID, Mutation: Mutation{Key: "k-len"}})
			return e
		}(), ErrInvalidArgument},
		{"CASRef/oversize-key", func() error {
			_, e := p.CASRef(ctx, s, RefCAS{Name: "refs/len", Expected: AbsentRef(), Target: req1.ID, Mutation: Mutation{Key: tooLong1025}})
			return e
		}(), ErrInvalidArgument},
		{"GetRef/oversize-name", func() error { _, e := p.GetRef(ctx, s, tooLong1025); return e }(), ErrInvalidArgument},
		{"ListOutbox/limit-0", func() error { _, e := p.ListOutbox(ctx, s, OutboxQuery{Limit: 0}); return e }(), ErrInvalidArgument},
		{"ListOutbox/limit-257", func() error { _, e := p.ListOutbox(ctx, s, OutboxQuery{Limit: 257}); return e }(), ErrInvalidArgument},
		{"AckOutbox/empty-evt", p.AckOutbox(ctx, s, ""), ErrInvalidArgument},
		{"AckOutbox/oversize-evt", p.AckOutbox(ctx, s, tooLongEvt129), ErrInvalidArgument},
	} {
		if !errors.Is(tc.err, tc.want) {
			t.Fatalf("%s: got %v, want %v", tc.name, tc.err, tc.want)
		}
	}

	// Ref schema drift (version, dropped PK, silent-discard trigger) fails closed.
	if _, err := c.Exec(ctx, `CREATE FUNCTION scion_metadata_refs.drop_ref() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$; CREATE TRIGGER drop_ref BEFORE INSERT ON scion_metadata_refs.refs FOR EACH ROW EXECUTE FUNCTION scion_metadata_refs.drop_ref()`); err != nil {
		t.Fatal(err)
	}
	if err := p.InitializeRefSupportSchema(ctx); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("trigger drift on refs schema accepted: %v", err)
	}
	if _, err := p.CASRef(ctx, s, RefCAS{Name: "refs/trigger", Expected: AbsentRef(), Target: req1.ID, Mutation: Mutation{Key: "k-trig"}}); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("CASRef on trigger-drifted refs schema: got %v, want ErrFailedPrecondition", err)
	}
	if _, err := p.GetRef(ctx, s, binName); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("GetRef on drifted refs schema: %v", err)
	}
}

func TestPostgresRefsAndOutboxConcurrencyRollbackAndUnknownCommitReal(t *testing.T) {
	p, _, trust := postgresPublishFixture(t)
	ctx := context.Background()
	if err := p.InitializeRefSupportSchema(ctx); err != nil {
		t.Fatal(err)
	}
	s := Scope{Repository: [16]byte{0x33}, Principal: "principal-conc", Session: "sess-conc"}
	r1 := buildPublishReq(t, s, "c-pub-1", "c-evt-1", []byte("c-1"))
	r2 := buildPublishReq(t, s, "c-pub-2", "c-evt-2", []byte("c-2"), r1.ID)
	if _, err := p.Publish(ctx, s, r1); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Publish(ctx, s, r2); err != nil {
		t.Fatal(err)
	}

	// 1) Concurrent AbsentRef race: exactly 1 succeeds, remaining 3 fail ErrConflict.
	const n = 4
	var wg sync.WaitGroup
	wg.Add(n)
	errs := make([]error, n)
	vals := make([]RefValue, n)
	for i := 0; i < n; i++ {
		i := i
		go func() {
			defer wg.Done()
			vals[i], errs[i] = p.CASRef(ctx, s, RefCAS{Name: "refs/race-abs", Expected: AbsentRef(), Target: r1.ID, Mutation: Mutation{Key: fmt.Sprintf("abs-%d", i)}})
		}()
	}
	wg.Wait()
	wins := 0
	var winner RefValue
	for i := 0; i < n; i++ {
		if errs[i] == nil {
			wins++
			winner = vals[i]
		} else if !errors.Is(errs[i], ErrConflict) {
			t.Fatalf("unexpected AbsentRef race err[%d]: %v", i, errs[i])
		}
	}
	if wins != 1 || winner.Generation != 0 {
		t.Fatalf("AbsentRef race expected 1 winner at gen=0, got wins=%d winner=%+v", wins, winner)
	}

	// 2) Concurrent ExistingRef stale-writer race: exactly 1 wins (gen=1), 3 get ErrConflict.
	wg.Add(n)
	for i := 0; i < n; i++ {
		i := i
		go func() {
			defer wg.Done()
			vals[i], errs[i] = p.CASRef(ctx, s, RefCAS{Name: "refs/race-abs", Expected: ExistingRef(winner), Target: r2.ID, Mutation: Mutation{Key: fmt.Sprintf("ext-%d", i)}})
		}()
	}
	wg.Wait()
	wins = 0
	for i := 0; i < n; i++ {
		if errs[i] == nil {
			wins++
			if vals[i].Generation != 1 || vals[i].Target != r2.ID {
				t.Fatalf("winner mismatch: %+v", vals[i])
			}
		} else if !errors.Is(errs[i], ErrConflict) {
			t.Fatalf("unexpected ExistingRef race err[%d]: %v", i, errs[i])
		}
	}
	if wins != 1 {
		t.Fatalf("ExistingRef race expected 1 winner, got %d", wins)
	}

	// 2b) Concurrent identical (key, digest) retries under BOTH AbsentRef and ExistingRef:
	// all N=4 goroutines must succeed and return the identical RefValue!
	identicalAbsReq := RefCAS{Name: "refs/retry-abs", Expected: AbsentRef(), Target: r1.ID, Mutation: Mutation{Key: "retry-abs-k"}}
	wg.Add(n)
	for i := 0; i < n; i++ {
		i := i
		go func() { defer wg.Done(); vals[i], errs[i] = p.CASRef(ctx, s, identicalAbsReq) }()
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil || vals[i] != vals[0] || vals[0].Generation != 0 || vals[0].Target != r1.ID {
			t.Fatalf("concurrent identical AbsentRef retry[%d]: got %+v err=%v want %+v", i, vals[i], errs[i], vals[0])
		}
	}
	identicalExtReq := RefCAS{Name: "refs/retry-abs", Expected: ExistingRef(vals[0]), Target: r2.ID, Mutation: Mutation{Key: "retry-ext-k"}}
	wg.Add(n)
	for i := 0; i < n; i++ {
		i := i
		go func() { defer wg.Done(); vals[i], errs[i] = p.CASRef(ctx, s, identicalExtReq) }()
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil || vals[i] != vals[0] || vals[0].Generation != 1 || vals[0].Target != r2.ID {
			t.Fatalf("concurrent identical ExistingRef retry[%d]: got %+v err=%v want %+v", i, vals[i], errs[i], vals[0])
		}
	}

	// 3) Concurrent AckOutbox on same event succeeds idempotently for all goroutines.
	wg.Add(n)
	for i := 0; i < n; i++ {
		i := i
		go func() {
			defer wg.Done()
			errs[i] = p.AckOutbox(ctx, s, "c-evt-1")
		}()
	}
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("concurrent AckOutbox[%d]: %v", i, e)
		}
	}

	// 4) Rollback via Recheck failure leaves ref and outbox untouched.
	trust.denyRecheck = true
	if _, err := p.CASRef(ctx, s, RefCAS{Name: "refs/race-abs", Expected: ExistingRef(RefValue{Target: r2.ID, Generation: 1}), Target: r1.ID, Mutation: Mutation{Key: "rb-cas"}}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("CASRef Recheck denial: %v", err)
	}
	if err := p.AckOutbox(ctx, s, "c-evt-2"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("AckOutbox Recheck denial: %v", err)
	}
	trust.denyRecheck = false
	if cur, err := p.GetRef(ctx, s, "refs/race-abs"); err != nil || cur.Generation != 1 || cur.Target != r2.ID {
		t.Fatalf("rolled-back CASRef mutated state: %+v %v", cur, err)
	}
	if page, err := p.ListOutbox(ctx, s, OutboxQuery{Limit: 10}); err != nil || len(page.Items) != 1 || page.Items[0].ID != "c-evt-2" {
		t.Fatalf("rolled-back AckOutbox mutated outbox: %+v %v", page, err)
	}

	// 5) Ambiguous commit returns ErrOutcomeUnknown for both CASRef and AckOutbox.
	pBlackhole, err := OpenPostgres(ctx, os.Getenv("SCION_POSTGRES_TEST_DSN"), trust, trust)
	if err != nil {
		t.Fatal(err)
	}
	pBlackhole.config.Database = p.config.Database
	defer pBlackhole.Close()
	_ = attachCommitBlackhole(pBlackhole)
	ambigCtx1, c1 := context.WithTimeout(ctx, 2*time.Second)
	defer c1()
	if _, err := pBlackhole.CASRef(ambigCtx1, s, RefCAS{Name: "refs/ambig", Expected: AbsentRef(), Target: r1.ID, Mutation: Mutation{Key: "ambig-cas"}}); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("expected ErrOutcomeUnknown on CASRef dropped commit, got %v", err)
	}
	pBlackhole2, err := OpenPostgres(ctx, os.Getenv("SCION_POSTGRES_TEST_DSN"), trust, trust)
	if err != nil {
		t.Fatal(err)
	}
	pBlackhole2.config.Database = p.config.Database
	defer pBlackhole2.Close()
	_ = attachCommitBlackhole(pBlackhole2)
	ambigCtx2, c2 := context.WithTimeout(ctx, 2*time.Second)
	defer c2()
	if err := pBlackhole2.AckOutbox(ambigCtx2, s, "c-evt-2"); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("expected ErrOutcomeUnknown on AckOutbox dropped commit, got %v", err)
	}
}

func mustDerivedVal(t *testing.T, hexStr string) DerivedValueID {
	t.Helper()
	b, err := hex.DecodeString(hexStr)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewDerivedValueID(b)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestPostgresDerivedMappingsAndQuarantineReal(t *testing.T) {
	p, c, trust := postgresPublishFixture(t)
	ctx := context.Background()
	s := Scope{Repository: [16]byte{0x41}, Principal: "principal-drv", Session: "sess-drv"}
	otherRepo := Scope{Repository: [16]byte{0x42}, Principal: "principal-drv", Session: "sess-drv"}

	emptyRoot := mustDerivedVal(t, "43545000000101120fd69aec6d6bc30c93019e2849ab05d1245e26985f70fc07ee6daa41ae4028")
	valA := mustDerivedVal(t, "43545000000101aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	valB := mustDerivedVal(t, "43545000000101bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

	r1 := buildPublishReq(t, s, "d-pub-1", "d-evt-1", []byte("derived-src-1"))
	if _, err := p.Publish(ctx, s, r1); err != nil {
		t.Fatal(err)
	}
	r2 := buildPublishReq(t, s, "d-pub-2", "d-evt-2", []byte("derived-src-2"), r1.ID)
	if _, err := p.Publish(ctx, s, r2); err != nil {
		t.Fatal(err)
	}
	rUnpublished := buildPublishReq(t, s, "d-unpub", "d-evt-unpub", []byte("unpublished"))
	rOtherRepo := buildPublishReq(t, otherRepo, "d-other", "d-evt-other", []byte("other-repo"))
	if _, err := p.Publish(ctx, otherRepo, rOtherRepo); err != nil {
		t.Fatal(err)
	}

	kRoot := DerivedIdentity{Repository: s.Repository, Changeset: r1.ID, Kind: "tree-index", Version: 1}
	wRoot := DerivedWrite{Result: DerivedResult{Identity: kRoot, Value: emptyRoot}}

	// Fail closed before InitializeDerivedSupportSchema and release preflight retention.
	relBefore := trust.released
	if _, err := p.PutDerived(ctx, s, wRoot); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("PutDerived before schema init: got %v, want ErrFailedPrecondition", err)
	}
	if trust.released != relBefore+1 {
		t.Fatalf("PutDerived before schema init leaked retention: %d -> %d", relBefore, trust.released)
	}
	if _, err := p.GetDerived(ctx, s, kRoot); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("GetDerived before schema init: got %v, want ErrFailedPrecondition", err)
	}

	if err := p.InitializeDerivedSupportSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.InitializeDerivedSupportSchema(ctx); err != nil {
		t.Fatalf("idempotent InitializeDerivedSupportSchema: %v", err)
	}
	// Verify scion_metadata v1 catalog fingerprint remains unchanged.
	txMeta, err := c.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPostgresDatabase(ctx, txMeta); err != nil {
		_ = txMeta.Rollback(ctx)
		t.Fatalf("VerifyPostgresDatabase failed: %v", err)
	}
	_ = txMeta.Rollback(ctx)

	// Missing key returns ErrNotFound; unpublished/cross-repo source fails ErrFailedPrecondition with retention released.
	if _, err := p.GetDerived(ctx, s, kRoot); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing GetDerived: got %v, want ErrNotFound", err)
	}
	relBefore = trust.released
	if _, err := p.PutDerived(ctx, s, DerivedWrite{Result: DerivedResult{Identity: DerivedIdentity{Repository: s.Repository, Changeset: rUnpublished.ID, Kind: "tree-index", Version: 1}, Value: emptyRoot}}); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("unpublished source PutDerived: got %v, want ErrFailedPrecondition", err)
	}
	if trust.released != relBefore+1 {
		t.Fatalf("unpublished source leaked retention: %d -> %d", relBefore, trust.released)
	}

	// Preflight failure / typed-nil retention fail closed.
	trust.failDerived = ErrUnavailable
	if _, err := p.PutDerived(ctx, s, wRoot); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("preflight failure: got %v, want ErrUnavailable", err)
	}
	trust.failDerived = nil
	trust.nilDerivedRet = true
	if _, err := p.PutDerived(ctx, s, wRoot); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("typed-nil retention allowed PutDerived: %v", err)
	}
	trust.nilDerivedRet = false

	// Persist typed empty-root mapping cleanly and verify GetDerived + idempotent replay (releases extra preflight retention).
	xferBefore := trust.transferred
	resRoot, err := p.PutDerived(ctx, s, wRoot)
	if err != nil || resRoot != wRoot.Result {
		t.Fatalf("PutDerived empty root: got %+v err=%v", resRoot, err)
	}
	if trust.transferred != xferBefore+1 {
		t.Fatalf("PutDerived did not transfer retention: %d -> %d", xferBefore, trust.transferred)
	}
	gotRoot, err := p.GetDerived(ctx, s, kRoot)
	if err != nil || gotRoot != resRoot {
		t.Fatalf("GetDerived mismatch: got %+v err=%v", gotRoot, err)
	}
	relBefore = trust.released
	xferBefore = trust.transferred
	replayRoot, err := p.PutDerived(ctx, s, wRoot)
	if err != nil || replayRoot != resRoot || trust.transferred != xferBefore || trust.released != relBefore+1 {
		t.Fatalf("idempotent PutDerived replay: res=%+v err=%v xfer=%d->%d rel=%d->%d", replayRoot, err, xferBefore, trust.transferred, relBefore, trust.released)
	}

	// Missing parent / parent value mismatch fails ErrFailedPrecondition; valid child with parent succeeds.
	kChild := DerivedIdentity{Repository: s.Repository, Changeset: r2.ID, Kind: "tree-index", Version: 2}
	missingParent := DerivedResult{Identity: DerivedIdentity{Repository: s.Repository, Changeset: r1.ID, Kind: "other-kind", Version: 1}, Value: valA}
	if _, err := p.PutDerived(ctx, s, DerivedWrite{Result: DerivedResult{Identity: kChild, Value: valB}, Parents: []DerivedResult{missingParent}}); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("missing parent PutDerived: got %v, want ErrFailedPrecondition", err)
	}
	mismatchParent := resRoot
	mismatchParent.Value = valA
	if _, err := p.PutDerived(ctx, s, DerivedWrite{Result: DerivedResult{Identity: kChild, Value: valB}, Parents: []DerivedResult{mismatchParent}}); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("parent value mismatch PutDerived: got %v, want ErrFailedPrecondition", err)
	}
	wChild := DerivedWrite{Result: DerivedResult{Identity: kChild, Value: valB}, Parents: []DerivedResult{resRoot}}
	resChild, err := p.PutDerived(ctx, s, wChild)
	if err != nil || resChild != wChild.Result {
		t.Fatalf("child PutDerived failed: %+v %v", resChild, err)
	}

	// Existing-key output disagreement returns ErrCorruptData, quarantines mapping with protected evidence,
	// releases retention, and blocks all future reads and retries (including original value).
	relBefore = trust.released
	wConflict := DerivedWrite{Result: DerivedResult{Identity: kRoot, Value: valA}}
	if _, err := p.PutDerived(ctx, s, wConflict); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("conflicting output PutDerived: got %v, want ErrCorruptData", err)
	}
	if trust.released != relBefore+1 {
		t.Fatalf("quarantined PutDerived did not release retention: %d -> %d", relBefore, trust.released)
	}
	var quarantined bool
	if err := c.QueryRow(ctx, `SELECT quarantined FROM scion_metadata_derived.derived_mappings WHERE repository=$1 AND kind=$2 AND version=1`, s.Repository[:], []byte("tree-index")).Scan(&quarantined); err != nil || !quarantined {
		t.Fatalf("mapping not quarantined in DB: %t %v", quarantined, err)
	}
	var evCount int
	if err := c.QueryRow(ctx, `SELECT count(*) FROM scion_metadata_derived.quarantine_evidence WHERE repository=$1 AND kind=$2 AND version=1`, s.Repository[:], []byte("tree-index")).Scan(&evCount); err != nil || evCount != 1 {
		t.Fatalf("quarantine evidence missing: %d %v", evCount, err)
	}
	if _, err := p.GetDerived(ctx, s, kRoot); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("GetDerived on quarantined key succeeded: %v", err)
	}
	if _, err := p.PutDerived(ctx, s, wRoot); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("PutDerived original retry on quarantined key succeeded: %v", err)
	}
	// Quarantined parent blocks downstream child writes with ErrCorruptData.
	kGrandchild := DerivedIdentity{Repository: s.Repository, Changeset: r2.ID, Kind: "tree-index-v3", Version: 3}
	if _, err := p.PutDerived(ctx, s, DerivedWrite{Result: DerivedResult{Identity: kGrandchild, Value: valB}, Parents: []DerivedResult{resRoot}}); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("child depending on quarantined parent: got %v, want ErrCorruptData", err)
	}

	// Immutable triggers protect quarantine_evidence and prevent overwriting/unquarantining derived_mappings.
	for _, sql := range []string{
		`DELETE FROM scion_metadata_derived.quarantine_evidence`,
		`UPDATE scion_metadata_derived.derived_mappings SET quarantined=false`,
		`DELETE FROM scion_metadata_derived.derived_mappings`,
	} {
		if _, err := c.Exec(ctx, sql); err == nil {
			t.Fatalf("trigger failed to block mutation: %s", sql)
		}
	}

	// Parent ordering disagreement also triggers quarantine on child key.
	p1Key := DerivedIdentity{Repository: s.Repository, Changeset: r1.ID, Kind: "ord-p1", Version: 1}
	p2Key := DerivedIdentity{Repository: s.Repository, Changeset: r1.ID, Kind: "ord-p2", Version: 1}
	pr1, err := p.PutDerived(ctx, s, DerivedWrite{Result: DerivedResult{Identity: p1Key, Value: emptyRoot}})
	if err != nil {
		t.Fatal(err)
	}
	pr2, err := p.PutDerived(ctx, s, DerivedWrite{Result: DerivedResult{Identity: p2Key, Value: valA}})
	if err != nil {
		t.Fatal(err)
	}
	ordKey := DerivedIdentity{Repository: s.Repository, Changeset: r2.ID, Kind: "ord-child", Version: 1}
	if _, err := p.PutDerived(ctx, s, DerivedWrite{Result: DerivedResult{Identity: ordKey, Value: valB}, Parents: []DerivedResult{pr1, pr2}}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.PutDerived(ctx, s, DerivedWrite{Result: DerivedResult{Identity: ordKey, Value: valB}, Parents: []DerivedResult{pr2, pr1}}); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("reordered parents did not quarantine: got %v, want ErrCorruptData", err)
	}

	// Auth denial, cancellation, and boundary rejection checks BEFORE lookup.
	trust.denyAuthz = true
	if _, err := p.GetDerived(ctx, s, kChild); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("denied GetDerived existing: %v", err)
	}
	if _, err := p.GetDerived(ctx, s, DerivedIdentity{Repository: s.Repository, Changeset: rUnpublished.ID, Kind: "missing", Version: 1}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("denied GetDerived missing leaked existence: %v", err)
	}
	if _, err := p.PutDerived(ctx, s, wChild); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("denied PutDerived: %v", err)
	}
	trust.denyAuthz = false
	canceledCtx, cancelNow := context.WithCancel(ctx)
	cancelNow()
	if _, err := p.PutDerived(canceledCtx, s, wChild); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled PutDerived: %v", err)
	}
	if _, err := p.GetDerived(ctx, s, DerivedIdentity{Repository: otherRepo.Repository, Changeset: r1.ID, Kind: "k", Version: 1}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("cross-repo DerivedIdentity GetDerived: %v", err)
	}

	// Support schema drift fails closed.
	if _, err := c.Exec(ctx, `UPDATE scion_metadata_derived.schema_version SET version=2`); err != nil {
		t.Fatal(err)
	}
	if err := p.InitializeDerivedSupportSchema(ctx); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("drifted derived schema accepted: %v", err)
	}
	if _, err := p.GetDerived(ctx, s, kChild); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("GetDerived on drifted derived schema: %v", err)
	}
}

func TestPostgresDerivedConcurrencyRollbackAndUnknownCommitReal(t *testing.T) {
	p, c, trust := postgresPublishFixture(t)
	ctx := context.Background()
	if err := p.InitializeDerivedSupportSchema(ctx); err != nil {
		t.Fatal(err)
	}
	s := Scope{Repository: [16]byte{0x45}, Principal: "principal-dconc", Session: "sess-dconc"}
	r1 := buildPublishReq(t, s, "dc-pub-1", "dc-evt-1", []byte("dc-1"))
	if _, err := p.Publish(ctx, s, r1); err != nil {
		t.Fatal(err)
	}
	valA := mustDerivedVal(t, "43545000000101aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	valB := mustDerivedVal(t, "43545000000101bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

	// 1) Concurrent identical PutDerived writes (N=4): all succeed identically, 1 transfer, N-1 releases.
	const n = 4
	kIdent := DerivedIdentity{Repository: s.Repository, Changeset: r1.ID, Kind: "conc-ident", Version: 1}
	wIdent := DerivedWrite{Result: DerivedResult{Identity: kIdent, Value: valA}}
	xferBefore := trust.transferred
	relBefore := trust.released
	var wg sync.WaitGroup
	wg.Add(n)
	res := make([]DerivedResult, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		i := i
		go func() { defer wg.Done(); res[i], errs[i] = p.PutDerived(ctx, s, wIdent) }()
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil || res[i] != wIdent.Result {
			t.Fatalf("concurrent identical PutDerived[%d]: got %+v err=%v", i, res[i], errs[i])
		}
	}
	if trust.transferred != xferBefore+1 || trust.released != relBefore+(n-1) {
		t.Fatalf("concurrent PutDerived retention accounting: xfer=%d->%d rel=%d->%d", xferBefore, trust.transferred, relBefore, trust.released)
	}

	// 2) Concurrent conflicting PutDerived race: 1 wins, 1 returns ErrCorruptData and quarantines mapping.
	kRace := DerivedIdentity{Repository: s.Repository, Changeset: r1.ID, Kind: "conc-conflict", Version: 1}
	wg.Add(2)
	rErrs := make([]error, 2)
	go func() {
		defer wg.Done()
		_, rErrs[0] = p.PutDerived(ctx, s, DerivedWrite{Result: DerivedResult{Identity: kRace, Value: valA}})
	}()
	go func() {
		defer wg.Done()
		_, rErrs[1] = p.PutDerived(ctx, s, DerivedWrite{Result: DerivedResult{Identity: kRace, Value: valB}})
	}()
	wg.Wait()
	if !((rErrs[0] == nil && errors.Is(rErrs[1], ErrCorruptData)) || (rErrs[1] == nil && errors.Is(rErrs[0], ErrCorruptData))) {
		t.Fatalf("concurrent conflicting PutDerived expected 1 win + 1 ErrCorruptData, got %v", rErrs)
	}
	var quarantined bool
	if err := c.QueryRow(ctx, `SELECT quarantined FROM scion_metadata_derived.derived_mappings WHERE repository=$1 AND kind=$2 AND version=1`, s.Repository[:], []byte("conc-conflict")).Scan(&quarantined); err != nil || !quarantined {
		t.Fatalf("concurrent conflict did not quarantine: %t %v", quarantined, err)
	}

	// 3) Transfer failure and Recheck failure roll back cleanly and release retention.
	kRoll := DerivedIdentity{Repository: s.Repository, Changeset: r1.ID, Kind: "rollback-key", Version: 1}
	wRoll := DerivedWrite{Result: DerivedResult{Identity: kRoll, Value: valA}}
	trust.failTransfer = true
	relBefore = trust.released
	if _, err := p.PutDerived(ctx, s, wRoll); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("PutDerived transfer failure: got %v, want ErrUnavailable", err)
	}
	trust.failTransfer = false
	if trust.released != relBefore+1 {
		t.Fatalf("PutDerived transfer failure leaked retention: %d -> %d", relBefore, trust.released)
	}
	trust.denyRecheck = true
	relBefore = trust.released
	if _, err := p.PutDerived(ctx, s, wRoll); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("PutDerived Recheck denial: %v", err)
	}
	trust.denyRecheck = false
	if trust.released != relBefore+1 {
		t.Fatalf("PutDerived Recheck denial leaked retention: %d -> %d", relBefore, trust.released)
	}
	if _, err := p.GetDerived(ctx, s, kRoll); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rolled-back PutDerived leaked row: %v", err)
	}

	// 4) Ambiguous commit on PutDerived returns ErrOutcomeUnknown and does NOT blindly release transferred retention.
	pBlackhole, err := OpenPostgres(ctx, os.Getenv("SCION_POSTGRES_TEST_DSN"), trust, trust)
	if err != nil {
		t.Fatal(err)
	}
	pBlackhole.config.Database = p.config.Database
	defer pBlackhole.Close()
	_ = attachCommitBlackhole(pBlackhole)
	relBefore = trust.released
	relCallsBefore := trust.releaseCalls
	ambigCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := pBlackhole.PutDerived(ambigCtx, s, DerivedWrite{Result: DerivedResult{Identity: DerivedIdentity{Repository: s.Repository, Changeset: r1.ID, Kind: "ambig-drv", Version: 1}, Value: valA}}); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("expected ErrOutcomeUnknown on PutDerived dropped commit, got %v", err)
	}
	if trust.released != relBefore || trust.releaseCalls != relCallsBefore {
		t.Fatalf("ambiguous PutDerived released retention: released=%d->%d calls=%d->%d", relBefore, trust.released, relCallsBefore, trust.releaseCalls)
	}
}

func mustMarshalID(t *testing.T, id model.ChangesetID) []byte {
	t.Helper()
	b, err := id.TypedID().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestIntentConstructorsAndRequiresWrite(t *testing.T) {
	for _, tc := range []struct {
		kind IntentKind
		want bool
	}{
		{0, false},
		{IntentPublication, true},
		{IntentPublicationLookup, false},
		{IntentPublicationStatus, false},
		{IntentRefCAS, true},
		{IntentRefLookup, false},
		{IntentOutboxList, false},
		{IntentOutboxAck, true},
		{IntentDerivedWrite, true},
		{IntentDerivedRead, false},
	} {
		if got := tc.kind.RequiresWrite(); got != tc.want {
			t.Fatalf("IntentKind(%d).RequiresWrite() = %t, want %t", tc.kind, got, tc.want)
		}
	}

	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	s := Scope{Repository: [16]byte{0x51}, Principal: "p", Session: "s"}
	otherScope := Scope{Repository: [16]byte{0x52}, Principal: "p", Session: "s"}
	cs, err := model.NewChangeset(model.ChangesetInput{RepoID: s.Repository, Message: []byte("intent-cs")})
	if err != nil {
		t.Fatal(err)
	}
	csID, err := model.HashChangeset(ctx, cs)
	if err != nil {
		t.Fatal(err)
	}
	valA := mustDerivedVal(t, "43545000000101aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	valB := mustDerivedVal(t, "43545000000101bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

	casA := RefCAS{Name: "refs/heads/main", Expected: AbsentRef(), Target: csID, Mutation: Mutation{Key: "k-ref-a"}}
	casB := RefCAS{Name: "refs/heads/other", Expected: AbsentRef(), Target: csID, Mutation: Mutation{Key: "k-ref-a"}}
	iCAS, err := NewRefCASIntent(ctx, s, casA)
	if err != nil || iCAS.Kind() != IntentRefCAS || iCAS.Validate() != nil || iCAS == (OperationIntent{}) {
		t.Fatalf("NewRefCASIntent: %+v %v", iCAS, err)
	}
	iCAS2, err := NewRefCASIntent(ctx, s, casB)
	if err != nil || iCAS.Digest() == iCAS2.Digest() || iCAS == iCAS2 {
		t.Fatalf("distinct RefCAS intents collided: %v", err)
	}
	iRefGet, err := NewRefLookupIntent(ctx, s, "refs/heads/main")
	if err != nil || iRefGet.Kind() != IntentRefLookup || iRefGet.Validate() != nil {
		t.Fatalf("NewRefLookupIntent: %+v %v", iRefGet, err)
	}
	iList, err := NewOutboxListIntent(ctx, s, OutboxQuery{Limit: 10})
	if err != nil || iList.Kind() != IntentOutboxList || iList.Validate() != nil {
		t.Fatalf("NewOutboxListIntent: %+v %v", iList, err)
	}
	iAck, err := NewOutboxAckIntent(ctx, s, "evt-1")
	if err != nil || iAck.Kind() != IntentOutboxAck || iAck.Validate() != nil {
		t.Fatalf("NewOutboxAckIntent: %+v %v", iAck, err)
	}
	drvKey := DerivedIdentity{Repository: s.Repository, Changeset: csID, Kind: "tree-index", Version: 1}
	drvParent := DerivedResult{Identity: DerivedIdentity{Repository: s.Repository, Changeset: csID, Kind: "parent-kind", Version: 1}, Value: valB}
	iDrvW1, err := NewDerivedWriteIntent(ctx, s, DerivedWrite{Result: DerivedResult{Identity: drvKey, Value: valA}})
	if err != nil || iDrvW1.Kind() != IntentDerivedWrite || iDrvW1.Validate() != nil {
		t.Fatalf("NewDerivedWriteIntent: %+v %v", iDrvW1, err)
	}
	iDrvW2, err := NewDerivedWriteIntent(ctx, s, DerivedWrite{Result: DerivedResult{Identity: drvKey, Value: valA}, Parents: []DerivedResult{drvParent}})
	if err != nil || iDrvW1.Digest() == iDrvW2.Digest() {
		t.Fatalf("parent difference did not alter DerivedWriteIntent digest: %v", err)
	}
	iDrvR, err := NewDerivedReadIntent(ctx, s, drvKey)
	if err != nil || iDrvR.Kind() != IntentDerivedRead || iDrvR.Validate() != nil {
		t.Fatalf("NewDerivedReadIntent: %+v %v", iDrvR, err)
	}

	if _, err := NewRefCASIntent(canceledCtx, s, casA); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled NewRefCASIntent: %v", err)
	}
	if _, err := NewRefLookupIntent(canceledCtx, s, "refs/heads/main"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled NewRefLookupIntent: %v", err)
	}
	if _, err := NewOutboxListIntent(canceledCtx, s, OutboxQuery{Limit: 1}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled NewOutboxListIntent: %v", err)
	}
	if _, err := NewOutboxAckIntent(canceledCtx, s, "evt-1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled NewOutboxAckIntent: %v", err)
	}
	if _, err := NewDerivedWriteIntent(canceledCtx, s, DerivedWrite{Result: DerivedResult{Identity: drvKey, Value: valA}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled NewDerivedWriteIntent: %v", err)
	}
	if _, err := NewDerivedWriteIntent(ctx, otherScope, DerivedWrite{Result: DerivedResult{Identity: drvKey, Value: valA}}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("cross-repo NewDerivedWriteIntent: %v", err)
	}
	if _, err := NewDerivedReadIntent(ctx, otherScope, drvKey); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("cross-repo NewDerivedReadIntent: %v", err)
	}
}

func TestPostgresOpsIntentWiringAndFinalizeGuardsReal(t *testing.T) {
	p, _, trust := postgresPublishFixture(t)
	ctx := context.Background()
	if err := p.InitializeRefSupportSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.InitializeDerivedSupportSchema(ctx); err != nil {
		t.Fatal(err)
	}
	s := Scope{Repository: [16]byte{0x61}, Principal: "principal-wire", Session: "sess-wire"}
	pubReq := buildPublishReq(t, s, "w-pub-1", "w-evt-1", []byte("wire-pub"))
	if _, err := p.Publish(ctx, s, pubReq); err != nil {
		t.Fatal(err)
	}
	valA := mustDerivedVal(t, "43545000000101aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	drvKey := DerivedIdentity{Repository: s.Repository, Changeset: pubReq.ID, Kind: "wire-kind", Version: 1}
	drvWrite := DerivedWrite{Result: DerivedResult{Identity: drvKey, Value: valA}}
	casReq := RefCAS{Name: "refs/heads/wire", Expected: AbsentRef(), Target: pubReq.ID, Mutation: Mutation{Key: "w-cas-1"}}

	// Legacy PostgresAuthorization-only provider MUST fail closed on all 6 operations,
	// releasing PutDerived preflight retention instead of leaking.
	legacyP := &Postgres{config: p.config.Copy(), auth: &pgTrust{}, preflight: trust, slots: make(chan struct{}, 4)}
	if _, err := legacyP.CASRef(ctx, s, casReq); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("legacy auth allowed CASRef: %v", err)
	}
	if _, err := legacyP.GetRef(ctx, s, "refs/heads/wire"); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("legacy auth allowed GetRef: %v", err)
	}
	if _, err := legacyP.ListOutbox(ctx, s, OutboxQuery{Limit: 1}); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("legacy auth allowed ListOutbox: %v", err)
	}
	if err := legacyP.AckOutbox(ctx, s, "w-evt-1"); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("legacy auth allowed AckOutbox: %v", err)
	}
	preBefore := trust.preflights
	relBefore := trust.released
	if _, err := legacyP.PutDerived(ctx, s, drvWrite); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("legacy auth allowed PutDerived: %v", err)
	}
	if trust.preflights != preBefore || trust.released != relBefore {
		t.Fatalf("legacy auth PutDerived acquired/leaked retention: pre=%d->%d rel=%d->%d", preBefore, trust.preflights, relBefore, trust.released)
	}
	if _, err := legacyP.GetDerived(ctx, s, drvKey); !errors.Is(err, ErrFailedPrecondition) {
		t.Fatalf("legacy auth allowed GetDerived: %v", err)
	}

	// FinalizeIntent denial hides existence on reads and rolls back writes cleanly.
	trust.denyFinalize = true
	if _, err := p.CASRef(ctx, s, casReq); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("CASRef denyFinalize: %v", err)
	}
	if _, err := p.GetRef(ctx, s, "refs/heads/missing"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("GetRef missing denyFinalize leaked existence: %v", err)
	}
	if _, err := p.ListOutbox(ctx, s, OutboxQuery{Limit: 1}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("ListOutbox denyFinalize: %v", err)
	}
	if err := p.AckOutbox(ctx, s, "w-evt-1"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("AckOutbox existing denyFinalize: %v", err)
	}
	if err := p.AckOutbox(ctx, s, "w-evt-missing"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("AckOutbox missing denyFinalize leaked existence: %v", err)
	}
	relCallsBefore := trust.releaseCalls
	relIntentBefore := trust.releaseIntentCalls
	if _, err := p.PutDerived(ctx, s, drvWrite); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("PutDerived denyFinalize: %v", err)
	}
	if trust.releaseCalls != relCallsBefore+1 || trust.releaseIntentCalls != relIntentBefore+1 {
		t.Fatalf("PutDerived denyFinalize retention/intent release mismatch: relCalls=%d->%d relIntent=%d->%d", relCallsBefore, trust.releaseCalls, relIntentBefore, trust.releaseIntentCalls)
	}
	if _, err := p.GetDerived(ctx, s, drvKey); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("GetDerived missing denyFinalize leaked existence: %v", err)
	}
	trust.denyFinalize = false

	// Nothing leaked during denied FinalizeIntent; normal flow still works.
	if _, err := p.GetRef(ctx, s, "refs/heads/wire"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CASRef denyFinalize persisted ref: %v", err)
	}
	if _, err := p.GetDerived(ctx, s, drvKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("PutDerived denyFinalize persisted derived row: %v", err)
	}
	if page, err := p.ListOutbox(ctx, s, OutboxQuery{Limit: 10}); err != nil || len(page.Items) != 1 || page.Items[0].ID != "w-evt-1" {
		t.Fatalf("AckOutbox denyFinalize mutated outbox: %+v %v", page, err)
	}
}

func findPostgresBinDir() string {
	for _, env := range []string{"SCION_METADATA_RESTART_PG_BIN", "PG_BIN"} {
		if dir := os.Getenv(env); dir != "" {
			if _, err := os.Stat(filepath.Join(dir, "pg_ctl")); err == nil {
				if _, err := os.Stat(filepath.Join(dir, "initdb")); err == nil {
					return dir
				}
			}
		}
	}
	if p, err := exec.LookPath("pg_ctl"); err == nil {
		dir := filepath.Dir(p)
		if _, err := os.Stat(filepath.Join(dir, "initdb")); err == nil {
			return dir
		}
	}
	return ""
}

// TestPostgresAdapterRestartAndRollbackDurabilityReal proves WAL crash-recovery
// and clean-restart durability across an owned disposable PostgreSQL cluster
// with fsync=on, synchronous_commit=on, and full_page_writes=on.
func TestPostgresAdapterRestartAndRollbackDurabilityReal(t *testing.T) {
	if os.Getenv("SCION_POSTGRES_TEST_DSN") == "" {
		t.Skip("requires isolated real PostgreSQL DSN; skip is not restart durability evidence")
	}
	bin := findPostgresBinDir()
	if bin == "" {
		t.Skip("requires local PostgreSQL server binaries (`SCION_METADATA_RESTART_PG_BIN` / `PG_BIN`); skip is not restart durability evidence")
	}
	if os.Geteuid() == 0 {
		t.Fatal("disposable PostgreSQL must run as an unprivileged user")
	}

	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	data, err := os.MkdirTemp("", "scion-meta-restart-")
	if err != nil {
		t.Fatal(err)
	}
	socket, err := os.MkdirTemp("/tmp", "smr-")
	if err != nil {
		_ = os.RemoveAll(data)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, e := exec.CommandContext(ctx, filepath.Join(bin, "pg_ctl"), "-D", data, "-m", "immediate", "-w", "-t", "15", "stop").CombinedOutput()
		t.Logf("owned cluster cleanup exit=%v output=%s", e, out)
		if t.Failed() {
			t.Log("preserved failed cluster evidence", data, socket)
			return
		}
		if e = os.RemoveAll(data); e != nil {
			t.Error(e)
		}
		if e = os.RemoveAll(socket); e != nil {
			t.Error(e)
		}
	})

	run := func(name string, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		out, e := exec.CommandContext(ctx, filepath.Join(bin, name), args...).CombinedOutput()
		t.Logf("UTC=%s owned command=%s args=%q exit=%v output=%s", time.Now().UTC().Format(time.RFC3339Nano), name, args, e, out)
		if e != nil {
			t.Fatalf("owned %s failed: %v", name, e)
		}
		return string(out)
	}

	run("initdb", "-D", data, "-L", filepath.Join(filepath.Dir(bin), "share", "postgresql"), "-A", "trust", "--no-locale", "--encoding=UTF8")
	conf := fmt.Sprintf("\nlisten_addresses=''\nunix_socket_directories='%s'\nunix_socket_permissions=0700\nport=%d\nfsync=on\nsynchronous_commit=on\nfull_page_writes=on\n", socket, port)
	file, err := os.OpenFile(filepath.Join(data, "postgresql.conf"), os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.WriteString(conf)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}

	startServer := func() {
		run("pg_ctl", "-D", data, "-l", filepath.Join(data, "server.log"), "-w", "-t", "20", "start")
	}
	stopServer := func(mode string) {
		run("pg_ctl", "-D", data, "-m", mode, "-w", "-t", "20", "stop")
	}

	startServer()
	ownedDSN := fmt.Sprintf("host=%s port=%d dbname=postgres sslmode=disable", socket, port)
	ctx := context.Background()

	probeConn, err := pgx.Connect(ctx, ownedDSN)
	if err != nil {
		t.Fatal(err)
	}
	var version, actualData, fsync, syncCommit, fullPage, listen, socketMode string
	var beforeStart time.Time
	if err := probeConn.QueryRow(ctx, "SELECT current_setting('server_version'),current_setting('data_directory'),current_setting('fsync'),current_setting('synchronous_commit'),current_setting('full_page_writes'),current_setting('listen_addresses'),current_setting('unix_socket_permissions'),pg_postmaster_start_time()").Scan(&version, &actualData, &fsync, &syncCommit, &fullPage, &listen, &socketMode, &beforeStart); err != nil {
		_ = probeConn.Close(ctx)
		t.Fatal(err)
	}
	_ = probeConn.Close(ctx)
	if !strings.HasPrefix(version, "18.") || actualData != data || fsync != "on" || syncCommit != "on" || fullPage != "on" || listen != "" || socketMode != "0700" {
		t.Fatalf("unexpected durability/server settings: version=%q data=%q fsync=%q sync=%q fpw=%q listen=%q mode=%q", version, actualData, fsync, syncCommit, fullPage, listen, socketMode)
	}
	t.Logf("backend PostgreSQL %s data=%s fsync=%s synchronous_commit=%s full_page_writes=%s start=%s", version, actualData, fsync, syncCommit, fullPage, beforeStart.UTC().Format(time.RFC3339Nano))

	trust1 := &pgIntentTrust{}
	p1, err := OpenPostgres(ctx, ownedDSN, trust1, trust1)
	if err != nil {
		t.Fatal(err)
	}
	for _, initFn := range []func(context.Context) error{
		p1.InitializeSchema,
		p1.InitializePublicationSupportSchema,
		p1.InitializeRefSupportSchema,
		p1.InitializeDerivedSupportSchema,
	} {
		if err := initFn(ctx); err != nil {
			_ = p1.Close()
			t.Fatal(err)
		}
	}

	s := Scope{Repository: [16]byte{0x71}, Principal: "principal-restart", Session: "sess-restart"}
	pub1Req := buildPublishReq(t, s, "r-pub-1", "r-evt-1", []byte("restart-pub-1"))
	pub1, err := p1.Publish(ctx, s, pub1Req)
	if err != nil {
		t.Fatal(err)
	}
	pub2Req := buildPublishReq(t, s, "r-pub-2", "r-evt-2", []byte("restart-pub-2"), pub1Req.ID)
	pub2, err := p1.Publish(ctx, s, pub2Req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p1.CASRef(ctx, s, RefCAS{Name: "refs/heads/main", Expected: AbsentRef(), Target: pub1Req.ID, Mutation: Mutation{Key: "r-cas-1"}}); err != nil {
		t.Fatal(err)
	}
	cas2Req := RefCAS{Name: "refs/heads/main", Expected: ExistingRef(RefValue{Target: pub1Req.ID, Generation: 0}), Target: pub2Req.ID, Mutation: Mutation{Key: "r-cas-2"}}
	ref2, err := p1.CASRef(ctx, s, cas2Req)
	if err != nil {
		t.Fatal(err)
	}
	if err := p1.AckOutbox(ctx, s, "r-evt-1"); err != nil {
		t.Fatal(err)
	}
	valA := mustDerivedVal(t, "43545000000101aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	valB := mustDerivedVal(t, "43545000000101bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	drvRoot := DerivedWrite{Result: DerivedResult{Identity: DerivedIdentity{Repository: s.Repository, Changeset: pub1Req.ID, Kind: "restart-drv", Version: 1}, Value: valA}}
	if _, err := p1.PutDerived(ctx, s, drvRoot); err != nil {
		t.Fatal(err)
	}
	drvChild := DerivedWrite{
		Result:  DerivedResult{Identity: DerivedIdentity{Repository: s.Repository, Changeset: pub2Req.ID, Kind: "restart-drv", Version: 2}, Value: valB},
		Parents: []DerivedResult{drvRoot.Result},
	}
	if _, err := p1.PutDerived(ctx, s, drvChild); err != nil {
		t.Fatal(err)
	}

	// Open an explicit uncommitted transaction holding partial writes across all
	// schemas AND block an in-flight Publish right before commit, then crash with
	// `pg_ctl stop -m immediate`.
	uncommittedConn, err := pgx.Connect(ctx, ownedDSN)
	if err != nil {
		t.Fatal(err)
	}
	uncommittedTx, err := uncommittedConn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	uncommittedReq := buildPublishReq(t, s, "r-pub-uncommitted", "r-evt-uncommitted", []byte("uncommitted-pub"))
	if _, err := uncommittedTx.Exec(ctx, `INSERT INTO scion_metadata.publications(repository, changeset, publication, event) VALUES($1,$2,$3,$4)`, s.Repository[:], mustMarshalID(t, uncommittedReq.ID), []byte("uncommitted-pub-id"), []byte(uncommittedReq.Event)); err != nil {
		t.Fatal(err)
	}
	if _, err := uncommittedTx.Exec(ctx, `INSERT INTO scion_metadata_refs.refs(repository, name, target, generation) VALUES($1,$2,$3,$4)`, s.Repository[:], []byte("refs/uncommitted"), mustMarshalID(t, pub1Req.ID), make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	if _, err := uncommittedTx.Exec(ctx, `INSERT INTO scion_metadata_derived.derived_mappings(repository, changeset, kind, version, value, parents, quarantined) VALUES($1,$2,$3,$4,$5,$6,false)`, s.Repository[:], mustMarshalID(t, pub1Req.ID), []byte("uncommitted-drv"), int64(1), valA.Bytes(), []byte{0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}

	inflightEntered := make(chan struct{})
	releaseCrash := make(chan struct{})
	var enteredOnce sync.Once
	trust1.mu.Lock()
	trust1.onFinalize = func() {
		enteredOnce.Do(func() { close(inflightEntered) })
		<-releaseCrash
	}
	trust1.mu.Unlock()
	inflightReq := buildPublishReq(t, s, "r-pub-inflight", "r-evt-inflight", []byte("inflight-pub"))
	inflightDone := make(chan error, 1)
	go func() {
		_, e := p1.Publish(ctx, s, inflightReq)
		inflightDone <- e
	}()
	<-inflightEntered

	// Crash PostgreSQL immediately and restart cleanly to force WAL recovery.
	stopServer("immediate")
	close(releaseCrash)
	if inflightErr := <-inflightDone; inflightErr == nil {
		t.Fatal("in-flight Publish succeeded across immediate server shutdown")
	}
	_ = uncommittedConn.Close(context.Background())
	_ = p1.Close()

	startServer()

	p2, err := OpenPostgres(ctx, ownedDSN, trust1, trust1)
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	trust1.mu.Lock()
	trust1.onFinalize = nil
	trust1.mu.Unlock()

	verifyConn, err := pgx.Connect(ctx, ownedDSN)
	if err != nil {
		t.Fatal(err)
	}
	var afterStart time.Time
	if err := verifyConn.QueryRow(ctx, "SELECT pg_postmaster_start_time()").Scan(&afterStart); err != nil {
		_ = verifyConn.Close(ctx)
		t.Fatal(err)
	}
	_ = verifyConn.Close(ctx)
	if !afterStart.After(beforeStart) {
		t.Fatalf("postmaster did not restart cleanly: before=%s after=%s", beforeStart, afterStart)
	}

	// Verify uncommitted & crashed state left zero partial rows.
	if _, err := p2.GetPublication(ctx, s, uncommittedReq.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("uncommitted publication survived crash: %v", err)
	}
	if _, err := p2.GetPublication(ctx, s, inflightReq.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("crashed in-flight publication survived crash: %v", err)
	}
	if _, err := p2.GetPublicationStatus(ctx, s, inflightReq.Mutation.Key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("crashed in-flight mutation status survived: %v", err)
	}
	if _, err := p2.GetRef(ctx, s, "refs/uncommitted"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("uncommitted ref survived crash: %v", err)
	}
	if _, err := p2.GetDerived(ctx, s, DerivedIdentity{Repository: s.Repository, Changeset: pub1Req.ID, Kind: "uncommitted-drv", Version: 1}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("uncommitted derived mapping survived crash: %v", err)
	}

	// Verify all acknowledged state, mutation replay, permanent event bindings,
	// ref generations (including ABA protection), outbox ack, and derived parents
	// survived WAL crash recovery.
	if got, err := p2.GetPublication(ctx, s, pub1Req.ID); err != nil || got != pub1 {
		t.Fatalf("pub1 lost across crash restart: got %+v err=%v", got, err)
	}
	if got, err := p2.GetPublication(ctx, s, pub2Req.ID); err != nil || got != pub2 {
		t.Fatalf("pub2 lost across crash restart: got %+v err=%v", got, err)
	}
	if st, err := p2.GetPublicationStatus(ctx, s, "r-pub-1"); err != nil || st.State != WriteCommitted || st.Result != pub1 {
		t.Fatalf("pub1 mutation status lost across crash restart: got %+v err=%v", st, err)
	}
	if replayed, err := p2.Publish(ctx, s, pub1Req); err != nil || replayed != pub1 {
		t.Fatalf("pub1 replay after crash restart failed: got %+v err=%v", replayed, err)
	}
	if _, err := p2.Publish(ctx, s, buildPublishReq(t, s, "r-reuse-evt", "r-evt-1", []byte("conflict-evt"))); !errors.Is(err, ErrConflict) {
		t.Fatalf("permanent event binding lost after crash restart: %v", err)
	}
	if gotRef, err := p2.GetRef(ctx, s, "refs/heads/main"); err != nil || gotRef != ref2 {
		t.Fatalf("ref lost across crash restart: got %+v err=%v", gotRef, err)
	}
	if replayedRef, err := p2.CASRef(ctx, s, cas2Req); err != nil || replayedRef != ref2 {
		t.Fatalf("CASRef replay after crash restart failed: got %+v err=%v", replayedRef, err)
	}
	if _, err := p2.CASRef(ctx, s, RefCAS{Name: "refs/heads/main", Expected: ExistingRef(RefValue{Target: pub1Req.ID, Generation: 0}), Target: pub2Req.ID, Mutation: Mutation{Key: "r-aba"}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("ABA ref CAS accepted stale generation after restart: %v", err)
	}
	if page, err := p2.ListOutbox(ctx, s, OutboxQuery{Limit: 10}); err != nil || len(page.Items) != 1 || page.Items[0].ID != "r-evt-2" {
		t.Fatalf("outbox state wrong after crash restart: %+v %v", page, err)
	}
	if gotDrv, err := p2.GetDerived(ctx, s, drvRoot.Result.Identity); err != nil || gotDrv != drvRoot.Result {
		t.Fatalf("drvRoot lost after crash restart: got %+v err=%v", gotDrv, err)
	}
	if gotChild, err := p2.GetDerived(ctx, s, drvChild.Result.Identity); err != nil || gotChild != drvChild.Result {
		t.Fatalf("drvChild lost after crash restart: got %+v err=%v", gotChild, err)
	}

	// Trigger derived quarantine, then survive a clean fast restart (`pg_ctl stop -m fast`).
	conflictDrv := DerivedWrite{Result: DerivedResult{Identity: drvChild.Result.Identity, Value: valA}, Parents: []DerivedResult{drvRoot.Result}}
	if _, err := p2.PutDerived(ctx, s, conflictDrv); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("expected quarantine ErrCorruptData, got %v", err)
	}
	_ = p2.Close()

	stopServer("fast")
	startServer()

	p3, err := OpenPostgres(ctx, ownedDSN, trust1, trust1)
	if err != nil {
		t.Fatal(err)
	}
	defer p3.Close()
	if _, err := p3.GetDerived(ctx, s, drvChild.Result.Identity); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("quarantined derived mapping unquarantined across fast restart: %v", err)
	}

	// Commit-boundary connection loss fails conservatively with ErrOutcomeUnknown,
	// and same-mutation retry/status recovers safely on the restarted server.
	pBlackhole, err := OpenPostgres(ctx, ownedDSN, trust1, trust1)
	if err != nil {
		t.Fatal(err)
	}
	defer pBlackhole.Close()
	_ = attachCommitBlackhole(pBlackhole)
	bhReq := buildPublishReq(t, s, "r-bh-pub", "r-bh-evt", []byte("blackhole-commit-check"))
	bhCtx, bhCancel := context.WithTimeout(ctx, 2*time.Second)
	defer bhCancel()
	if _, err := pBlackhole.Publish(bhCtx, s, bhReq); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("commit-boundary connection loss returned %v, want ErrOutcomeUnknown", err)
	}
	// Retry on healthy p3 converges deterministically to the committed result
	// without duplication.
	committedBH, err := p3.Publish(ctx, s, bhReq)
	if err != nil || committedBH.Changeset != bhReq.ID {
		t.Fatalf("safe retry after ErrOutcomeUnknown failed: %+v %v", committedBH, err)
	}
	stBH, err := p3.GetPublicationStatus(ctx, s, "r-bh-pub")
	if err != nil || stBH.State != WriteCommitted || stBH.Result != committedBH {
		t.Fatalf("status after ErrOutcomeUnknown retry mismatch: %+v %v", stBH, err)
	}
}
