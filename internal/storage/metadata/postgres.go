package metadata

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sync/atomic"
	"time"

	"canopy.local/canopy/internal/model"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// PostgresAuthorization is supplied by the trusted service composition, never
// the request. Authorize verifies authenticated principal/session, repository,
// operation and current policy before lookup. Recheck holds a policy guard in
// the transaction through commit, preventing revocation races. Hidden and absent
// resources must have the same public error. Implementations must bound work.
type PostgresAuthorization interface {
	Authorize(context.Context, Scope, string) error
	Recheck(context.Context, pgx.Tx, Scope, string) error
}

// PostgresPreflight verifies complete canonical intent/digest, durable blobs,
// final tree validity, or complete TREE-v1 graph/ordered inputs as appropriate.
// It returns a crash-safe durable retention reservation, not a caller assertion.
// Services must provide this dependency; the foundation does not implement it.
type PostgresPreflight interface {
	Publication(context.Context, Scope, PublishRequest) (PostgresRetention, error)
	Derived(context.Context, Scope, DerivedWrite) (PostgresRetention, error)
}

// PostgresRetention binds its durable reservation to the exact metadata row in
// the SAME transaction. Transfer must fail if retention cannot survive commit.
// Release only releases untransferred reservations; after ambiguous commit it
// must resolve durable ownership before releasing, never rely on process memory.
type PostgresRetention interface {
	Transfer(context.Context, pgx.Tx) error
	Release(context.Context) error
}

// Postgres is the schema/connection foundation, not yet a Port implementation.
// Each short operation owns an independent connection; no repository mutex or
// global ingestion sequencer is used. Open/Close own no externally supplied DB.
// DSNs and driver errors are never logged or returned (they can contain secrets).
type Postgres struct {
	config    *pgx.ConnConfig
	auth      PostgresAuthorization
	preflight PostgresPreflight
	closed    atomic.Bool
	slots     chan struct{}
}

func nilDependency(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return r.IsNil()
	}
	return false
}
func postgresError(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return ErrUnavailable
}

// OpenPostgres validates dependencies and connectivity without creating schema.
// The returned foundation keeps only a private config. Close
// marks it closed (there are no idle sessions). Active operations finish under
// their own deadlines; callers own their cancellation. Later operations fail.
// PostgreSQL 17+ is required for transaction_timeout. Fixed server-side limits
// bound statements (5s), lock waits (1s), idle transactions (5s), total tx (10s).
func OpenPostgres(ctx context.Context, dsn string, auth PostgresAuthorization, preflight PostgresPreflight) (*Postgres, error) {
	if nilDependency(auth) || nilDependency(preflight) {
		return nil, ErrFailedPrecondition
	}
	c, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, ErrInvalidArgument
	}
	c.Tracer = nil
	c.ConnectTimeout = 5 * time.Second
	c.RuntimeParams["statement_timeout"] = "5000"
	c.RuntimeParams["lock_timeout"] = "1000"
	c.RuntimeParams["idle_in_transaction_session_timeout"] = "5000"
	c.RuntimeParams["transaction_timeout"] = "10000"
	c.RuntimeParams["search_path"] = "pg_catalog"
	p := &Postgres{config: c, auth: auth, preflight: preflight, slots: make(chan struct{}, 16)}
	conn, err := p.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer closePostgres(conn)
	var version int
	if err = conn.QueryRow(ctx, "SELECT current_setting('server_version_num')::integer").Scan(&version); err != nil {
		return nil, postgresError(ctx)
	}
	if version < 170000 {
		return nil, ErrFailedPrecondition
	}
	return p, nil
}
func (p *Postgres) Close() error { p.closed.Store(true); return nil }
func closePostgres(c *pgx.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = c.Close(ctx)
}

// Cleanup never inherits a canceled caller or waits indefinitely for a server.
// pgx closes the connection on rollback failure; the outer bounded Close still
// runs, and the original operation/ambiguous-commit result remains unchanged.
func rollbackPostgres(tx pgx.Tx) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = tx.Rollback(ctx)
}
func postgresSchemaError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var pgerr *pgconn.PgError
	if errors.Is(err, pgx.ErrNoRows) || errors.As(err, &pgerr) && (pgerr.Code == "42P01" || pgerr.Code == "42703" || pgerr.Code == "42883") {
		return ErrFailedPrecondition
	}
	return ErrUnavailable
}
func (p *Postgres) connect(ctx context.Context) (*pgx.Conn, error) {
	if p.closed.Load() {
		return nil, ErrUnavailable
	}
	c, err := pgx.ConnectConfig(ctx, p.config.Copy())
	if err != nil {
		return nil, postgresError(ctx)
	}
	return c, nil
}

// withAuthorizedTx is for bounded future port primitives only. Authorization
// precedes DB access, and policy is rechecked inside the transaction. A commit
// error is ambiguous and never represented as proof of rollback. Returned
// application errors must already be redacted metadata sentinels.
func (p *Postgres) withAuthorizedTx(ctx context.Context, s Scope, op string, fn func(pgx.Tx) error) error {
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		return ErrResourceExhausted
	}
	if err := p.auth.Authorize(ctx, s, op); err != nil {
		return err
	}
	c, err := p.connect(ctx)
	if err != nil {
		return err
	}
	defer closePostgres(c)
	tx, err := c.Begin(ctx)
	if err != nil {
		return postgresError(ctx)
	}
	defer rollbackPostgres(tx)
	if err = p.auth.Recheck(ctx, tx, s, op); err != nil {
		return err
	}
	if err = fn(tx); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return errors.Join(ErrOutcomeUnknown, postgresError(ctx))
	}
	return nil
}

// InitializeSchema is an explicit administrative action for a dedicated DB.
// It is atomic, repeatable and never upgrades/drops an existing schema. The
// dedicated schema must be administered exclusively by trusted operators.
// Version 1 installs immutable publication/event/mutation identities. Other
// port tables and complete persistence semantics belong to subsequent children.
func (p *Postgres) InitializeSchema(ctx context.Context) error {
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		return ErrResourceExhausted
	}
	c, err := p.connect(ctx)
	if err != nil {
		return err
	}
	defer closePostgres(c)
	tx, err := c.Begin(ctx)
	if err != nil {
		return postgresError(ctx)
	}
	defer rollbackPostgres(tx)
	var exists bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM pg_namespace WHERE nspname='scion_metadata')").Scan(&exists); err != nil {
		return postgresError(ctx)
	}
	if exists {
		var version int
		var definition string
		err = tx.QueryRow(ctx, "SELECT version, definition FROM scion_metadata.schema_version WHERE singleton").Scan(&version, &definition)
		if err != nil {
			return postgresSchemaError(ctx, err)
		}
		if version != 1 || definition != postgresDDL {
			return ErrFailedPrecondition
		}
	} else {
		if _, err = tx.Exec(ctx, postgresDDL); err != nil {
			return postgresError(ctx)
		}
		if _, err = tx.Exec(ctx, "INSERT INTO scion_metadata.schema_version VALUES(true,1,$1)", postgresDDL); err != nil {
			return postgresError(ctx)
		}
	}
	// Compare the actual catalog, never just a mutable version marker. The fixed
	// v1 fingerprint covers tables, columns, constraints, indexes, trigger enable
	// state, function body, rewrite rules and incoming/outgoing inheritance.
	// Unknown catalog layouts fail closed, never migrate.
	var catalog string
	if err = tx.QueryRow(ctx, postgresCatalog).Scan(&catalog); err != nil {
		return postgresSchemaError(ctx, err)
	}
	if fmt.Sprintf("%x", sha256.Sum256([]byte(catalog))) != postgresCatalogV1 {
		return ErrFailedPrecondition
	}
	if err = tx.Commit(ctx); err != nil {
		return errors.Join(ErrOutcomeUnknown, postgresError(ctx))
	}
	return nil
}

func checkPostgresContext(ctx context.Context, p *Postgres) error {
	if ctx == nil {
		return ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if p == nil {
		return ErrFailedPrecondition
	}
	if p.closed.Load() {
		return ErrUnavailable
	}
	if nilDependency(p.auth) {
		return ErrFailedPrecondition
	}
	return nil
}

func validatePrincipalScope(ctx context.Context, p *Postgres, s Scope) error {
	if err := checkPostgresContext(ctx, p); err != nil {
		return err
	}
	if len(s.Principal) == 0 || len(s.Principal) > 1024 {
		return ErrPermissionDenied
	}
	return nil
}

func (p *Postgres) runPostgresTx(ctx context.Context, beforeTx func() error, fn func(pgx.Tx) error) error {
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		return ErrResourceExhausted
	}
	if beforeTx != nil {
		if err := beforeTx(); err != nil {
			return err
		}
	}
	c, err := p.connect(ctx)
	if err != nil {
		return err
	}
	defer closePostgres(c)
	tx, err := c.Begin(ctx)
	if err != nil {
		return postgresError(ctx)
	}
	defer rollbackPostgres(tx)
	if err = fn(tx); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return errors.Join(ErrOutcomeUnknown, postgresError(ctx))
	}
	return nil
}

// InitializePublicationSupportSchema installs the additive v1 support schema
// (scion_metadata_support) holding durable outbox delivery state without altering
// the pinned scion_metadata v1 catalog fingerprint.
func (p *Postgres) InitializePublicationSupportSchema(ctx context.Context) error {
	return p.ensureSupportSchema(ctx, "scion_metadata_support", supportDDL, supportCatalogV1)
}

// InitializeRefSupportSchema installs the additive v1 support schema
// (scion_metadata_refs) holding durable repository refs without altering the
// pinned scion_metadata v1 catalog fingerprint.
func (p *Postgres) InitializeRefSupportSchema(ctx context.Context) error {
	return p.ensureSupportSchema(ctx, "scion_metadata_refs", refsDDL, refsCatalogV1)
}

// InitializeDerivedSupportSchema installs the additive v1 support schema
// (scion_metadata_derived) holding immutable derived mappings and protected
// quarantine evidence without altering scion_metadata v1.
func (p *Postgres) InitializeDerivedSupportSchema(ctx context.Context) error {
	return p.ensureSupportSchema(ctx, "scion_metadata_derived", derivedDDL, derivedCatalogV1)
}

func (p *Postgres) ensureSupportSchema(ctx context.Context, schema, ddl, catalogHash string) error {
	if err := checkPostgresContext(ctx, p); err != nil {
		return err
	}
	return p.runPostgresTx(ctx, nil, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM pg_catalog.pg_namespace WHERE nspname=$1)", schema).Scan(&exists); err != nil {
			return postgresError(ctx)
		}
		if !exists {
			if _, err := tx.Exec(ctx, ddl); err != nil {
				return postgresError(ctx)
			}
			if _, err := tx.Exec(ctx, "INSERT INTO "+pgx.Identifier{schema, "schema_version"}.Sanitize()+" VALUES(true,1,$1)", ddl); err != nil {
				return postgresError(ctx)
			}
		}
		return verifyNamedSupportSchema(ctx, tx, schema, ddl, catalogHash)
	})
}

const (
	supportCatalogV1 = "460844e49dd0a253715ae629cb7a7dd336423a4f7c4e5603e2efb2223d748d2e"
	refsCatalogV1    = "1ed1e42bbc81cf8daad04d5e3045df4a396e490e19e43ccb3ca497b0399ce268"
	derivedCatalogV1 = "3f7f99a243edb7b7ed9aa9c3c390467dd6b3c5103fcdbc71b6388eae6f5f745f"
)

const supportCatalogQuery = `SELECT coalesce(pg_catalog.jsonb_agg(v ORDER BY v::pg_catalog.text)::pg_catalog.text,'[]') FROM (
 SELECT pg_catalog.jsonb_build_array('table',c.relname,c.relkind,c.relpersistence,c.relrowsecurity,c.relforcerowsecurity) AS v
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relkind IN ('r','p','v','m','f')
 UNION ALL SELECT pg_catalog.jsonb_build_array('column',c.relname,a.attnum,a.attname,pg_catalog.format_type(a.atttypid,a.atttypmod),a.attnotnull,a.attidentity,a.attgenerated,pg_catalog.pg_get_expr(d.adbin,d.adrelid))
 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
 WHERE n.nspname=$1 AND a.attnum>0 AND NOT a.attisdropped
 UNION ALL SELECT pg_catalog.jsonb_build_array('constraint',c.relname,k.conname,k.convalidated,pg_catalog.pg_get_constraintdef(k.oid))
 FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1
 UNION ALL SELECT pg_catalog.jsonb_build_array('index',c.relname,i.indisvalid,i.indisready,pg_catalog.pg_get_indexdef(i.indexrelid))
 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1
 UNION ALL SELECT pg_catalog.jsonb_build_array('trigger',c.relname,t.tgenabled,pg_catalog.pg_get_triggerdef(t.oid))
 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND NOT t.tgisinternal
 UNION ALL SELECT pg_catalog.jsonb_build_array('rule',c.relname,r.rulename,r.ev_enabled,pg_catalog.pg_get_ruledef(r.oid))
 FROM pg_catalog.pg_rewrite r JOIN pg_catalog.pg_class c ON c.oid=r.ev_class JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1
 UNION ALL SELECT pg_catalog.jsonb_build_array('inheritance',pn.nspname,p.relname,cn.nspname,c.relname,i.inhseqno,i.inhdetachpending)
 FROM pg_catalog.pg_inherits i JOIN pg_catalog.pg_class p ON p.oid=i.inhparent JOIN pg_catalog.pg_namespace pn ON pn.oid=p.relnamespace
 JOIN pg_catalog.pg_class c ON c.oid=i.inhrelid JOIN pg_catalog.pg_namespace cn ON cn.oid=c.relnamespace
 WHERE pn.nspname=$1 OR cn.nspname=$1
 UNION ALL SELECT pg_catalog.jsonb_build_array('function',pg_catalog.pg_get_functiondef(p.oid)) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1
) s`

func verifySupportSchema(ctx context.Context, tx pgx.Tx) error {
	return verifyNamedSupportSchema(ctx, tx, "scion_metadata_support", supportDDL, supportCatalogV1)
}

func verifyRefSupportSchema(ctx context.Context, tx pgx.Tx) error {
	return verifyNamedSupportSchema(ctx, tx, "scion_metadata_refs", refsDDL, refsCatalogV1)
}

func verifyDerivedSupportSchema(ctx context.Context, tx pgx.Tx) error {
	return verifyNamedSupportSchema(ctx, tx, "scion_metadata_derived", derivedDDL, derivedCatalogV1)
}

func verifyNamedSupportSchema(ctx context.Context, tx pgx.Tx, schema, ddl, catalogHash string) error {
	var version int
	var definition string
	if err := tx.QueryRow(ctx, "SELECT version, definition FROM "+pgx.Identifier{schema, "schema_version"}.Sanitize()+" WHERE singleton").Scan(&version, &definition); err != nil {
		return postgresSchemaError(ctx, err)
	}
	if version != 1 || definition != ddl {
		return ErrFailedPrecondition
	}
	var catalog string
	if err := tx.QueryRow(ctx, supportCatalogQuery, schema).Scan(&catalog); err != nil {
		return postgresSchemaError(ctx, err)
	}
	if fmt.Sprintf("%x", sha256.Sum256([]byte(catalog))) != catalogHash {
		return ErrFailedPrecondition
	}
	return nil
}

func (p *Postgres) withAuthorizedIntentTx(ctx context.Context, s Scope, intent OperationIntent, requireSupport bool, beforeTx func() error, fn func(pgx.Tx) error) error {
	if err := checkPostgresContext(ctx, p); err != nil {
		return err
	}
	intentAuth, ok := p.auth.(PostgresIntentAuthorization)
	if !ok || nilDependency(intentAuth) {
		return ErrFailedPrecondition
	}
	return p.runPostgresTx(ctx, func() error {
		if err := intentAuth.AuthorizeIntent(ctx, s, intent); err != nil {
			return err
		}
		if beforeTx != nil {
			return beforeTx()
		}
		return nil
	}, func(tx pgx.Tx) error {
		if err := intentAuth.RecheckIntent(ctx, tx, s, intent); err != nil {
			return err
		}
		if releaser, ok := p.auth.(interface{ ReleaseIntent(pgx.Tx) }); ok {
			defer releaser.ReleaseIntent(tx)
		}
		if _, err := VerifyPostgresDatabase(ctx, tx); err != nil {
			return err
		}
		if requireSupport {
			if err := verifySupportSchema(ctx, tx); err != nil {
				return err
			}
		}
		if err := fn(tx); err != nil {
			return err
		}
		return intentAuth.FinalizeIntent(ctx, tx, s, intent)
	})
}

func newPublicationID() (PublicationID, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", ErrUnavailable
	}
	return PublicationID("pub-" + hex.EncodeToString(raw[:])), nil
}

func encodePublicationResult(pub Publication) ([]byte, error) {
	rawID, err := pub.Changeset.TypedID().MarshalBinary()
	if err != nil || len(rawID) != 35 || len(pub.ID) == 0 || len(pub.ID) > 128 || len(pub.Event) == 0 || len(pub.Event) > 128 {
		return nil, ErrInvalidArgument
	}
	b := make([]byte, 0, 1+16+35+2+len(pub.ID)+2+len(pub.Event))
	b = append(b, 1)
	b = append(b, pub.Repository[:]...)
	b = append(b, rawID...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(pub.ID)))
	b = append(b, pub.ID...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(pub.Event)))
	b = append(b, pub.Event...)
	return b, nil
}

func decodePublicationResult(repo [16]byte, raw []byte) (Publication, error) {
	if len(raw) < 1+16+35+2+1+2+1 || raw[0] != 1 {
		return Publication{}, ErrCorruptData
	}
	var gotRepo [16]byte
	copy(gotRepo[:], raw[1:17])
	if gotRepo != repo {
		return Publication{}, ErrCorruptData
	}
	csID, err := model.ParseChangesetID(raw[17:52])
	if err != nil {
		return Publication{}, ErrCorruptData
	}
	off := 52
	pubLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if pubLen < 1 || pubLen > 128 || len(raw) < off+pubLen+2 {
		return Publication{}, ErrCorruptData
	}
	pubID := PublicationID(string(raw[off : off+pubLen]))
	off += pubLen
	evtLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if evtLen < 1 || evtLen > 128 || len(raw) != off+evtLen {
		return Publication{}, ErrCorruptData
	}
	return Publication{
		Repository: gotRepo,
		Changeset:  csID,
		ID:         pubID,
		Event:      EventID(string(raw[off : off+evtLen])),
	}, nil
}

func publicationFromRow(repo [16]byte, id model.ChangesetID, pubBytes, evtBytes []byte) (Publication, error) {
	if len(pubBytes) < 1 || len(pubBytes) > 128 || len(evtBytes) < 1 || len(evtBytes) > 128 || id.Validate() != nil {
		return Publication{}, ErrCorruptData
	}
	return Publication{
		Repository: repo,
		Changeset:  id,
		ID:         PublicationID(string(pubBytes)),
		Event:      EventID(string(evtBytes)),
	}, nil
}

func verifyPublishedParents(ctx context.Context, tx pgx.Tx, repo [16]byte, parents []model.ChangesetID) error {
	if len(parents) == 0 {
		return nil
	}
	seen := make(map[model.ChangesetID]struct{}, len(parents))
	rawParents := make([][]byte, 0, len(parents))
	for _, parent := range parents {
		if _, dup := seen[parent]; dup {
			continue
		}
		seen[parent] = struct{}{}
		raw, err := parent.TypedID().MarshalBinary()
		if err != nil {
			return ErrInvalidArgument
		}
		rawParents = append(rawParents, raw)
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM scion_metadata.publications WHERE repository=$1 AND changeset = ANY($2::bytea[])`, repo[:], rawParents).Scan(&count); err != nil {
		return postgresSchemaError(ctx, err)
	}
	if count != len(rawParents) {
		return ErrFailedPrecondition
	}
	return nil
}

func lookupMutationPublication(ctx context.Context, tx pgx.Tx, s Scope, operation int16, key string, expectedDigest [32]byte) (Publication, bool, error) {
	var digest, result []byte
	err := tx.QueryRow(ctx, `SELECT digest, result FROM scion_metadata.mutations WHERE repository=$1 AND principal=$2 AND operation=$3 AND mutation=$4`, s.Repository[:], []byte(s.Principal), operation, []byte(key)).Scan(&digest, &result)
	if errors.Is(err, pgx.ErrNoRows) {
		return Publication{}, false, nil
	}
	if err != nil {
		return Publication{}, false, postgresSchemaError(ctx, err)
	}
	if len(digest) != 32 {
		return Publication{}, false, ErrCorruptData
	}
	pub, err := decodePublicationResult(s.Repository, result)
	if err != nil {
		return Publication{}, false, err
	}
	if !bytes.Equal(digest, expectedDigest[:]) {
		return Publication{}, false, ErrConflict
	}
	return pub, true, nil
}

func recordMutationPublication(ctx context.Context, tx pgx.Tx, s Scope, key string, intentDigest [32]byte, pub Publication) (Publication, error) {
	encoded, err := encodePublicationResult(pub)
	if err != nil {
		return Publication{}, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO scion_metadata.mutations(repository, principal, operation, mutation, digest, result) VALUES($1,$2,1,$3,$4,$5) ON CONFLICT DO NOTHING`, s.Repository[:], []byte(s.Principal), []byte(key), intentDigest[:], encoded)
	if err != nil {
		return Publication{}, postgresSchemaError(ctx, err)
	}
	if tag.RowsAffected() == 1 {
		return pub, nil
	}
	existing, found, err := lookupMutationPublication(ctx, tx, s, 1, key, intentDigest)
	if err != nil {
		return Publication{}, err
	}
	if !found {
		return Publication{}, ErrUnavailable
	}
	return existing, nil
}

func scanPublicationByChangeset(ctx context.Context, tx pgx.Tx, repo [16]byte, id model.ChangesetID, rawID []byte) (Publication, bool, error) {
	var pubBytes, evtBytes []byte
	err := tx.QueryRow(ctx, `SELECT publication, event FROM scion_metadata.publications WHERE repository=$1 AND changeset=$2`, repo[:], rawID).Scan(&pubBytes, &evtBytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return Publication{}, false, nil
	}
	if err != nil {
		return Publication{}, false, postgresSchemaError(ctx, err)
	}
	pub, err := publicationFromRow(repo, id, pubBytes, evtBytes)
	if err != nil {
		return Publication{}, false, err
	}
	return pub, true, nil
}

func adoptExistingPublication(ctx context.Context, tx pgx.Tx, s Scope, r PublishRequest, rawID []byte, digest [32]byte) (Publication, bool, error) {
	existingPub, found, err := scanPublicationByChangeset(ctx, tx, s.Repository, r.ID, rawID)
	if err != nil || !found {
		return Publication{}, false, err
	}
	recorded, err := recordMutationPublication(ctx, tx, s, r.Mutation.Key, digest, existingPub)
	if err != nil {
		return Publication{}, false, err
	}
	return recorded, true, nil
}

// Publish verifies canonical intent, authorization, durable preflight and
// same-repository parents, then atomically commits publication, scoped mutation
// and outbox state under transferred retention.
func (p *Postgres) Publish(ctx context.Context, s Scope, r PublishRequest) (Publication, error) {
	if err := validatePrincipalScope(ctx, p, s); err != nil {
		return Publication{}, err
	}
	intent, err := NewPublicationIntent(ctx, s, r)
	if err != nil {
		return Publication{}, err
	}
	var ret PostgresRetention
	var committed, transferred, ambiguous bool
	defer func() {
		if !nilDependency(ret) && !(committed && transferred) && !ambiguous {
			relCtx, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			_ = ret.Release(relCtx)
		}
	}()
	var out Publication
	err = p.withAuthorizedIntentTx(ctx, s, intent, true, func() error {
		var e error
		ret, e = p.preflight.Publication(ctx, s, r)
		if e != nil {
			return e
		}
		if nilDependency(ret) {
			return ErrFailedPrecondition
		}
		return nil
	}, func(tx pgx.Tx) error {
		digest := intent.Digest()
		if existing, found, e := lookupMutationPublication(ctx, tx, s, 1, r.Mutation.Key, digest); e != nil {
			return e
		} else if found {
			out = existing
			return nil
		}
		rawID, e := r.ID.TypedID().MarshalBinary()
		if e != nil {
			return ErrInvalidArgument
		}
		if existing, found, e := adoptExistingPublication(ctx, tx, s, r, rawID, digest); e != nil || found {
			out = existing
			return e
		}
		if e = verifyPublishedParents(ctx, tx, s.Repository, r.Changeset.Snapshot().Parents); e != nil {
			return e
		}
		pubID, e := newPublicationID()
		if e != nil {
			return e
		}
		tag, e := tx.Exec(ctx, `INSERT INTO scion_metadata.publications(repository, changeset, publication, event) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, s.Repository[:], rawID, []byte(pubID), []byte(r.Event))
		if e != nil {
			return postgresSchemaError(ctx, e)
		}
		if tag.RowsAffected() == 0 {
			if existing, found, e := adoptExistingPublication(ctx, tx, s, r, rawID, digest); e != nil {
				return e
			} else if found {
				out = existing
				return nil
			}
			return ErrConflict
		}
		candidate := Publication{Repository: s.Repository, Changeset: r.ID, ID: pubID, Event: r.Event}
		recorded, e := recordMutationPublication(ctx, tx, s, r.Mutation.Key, digest, candidate)
		if e != nil {
			return e
		}
		outboxTag, e := tx.Exec(ctx, `INSERT INTO scion_metadata_support.outbox(repository, event, changeset, publication, acked) VALUES($1,$2,$3,$4,false)`, s.Repository[:], []byte(r.Event), rawID, []byte(pubID))
		if e != nil {
			return postgresSchemaError(ctx, e)
		}
		if outboxTag.RowsAffected() != 1 {
			return ErrFailedPrecondition
		}
		if e = ret.Transfer(ctx, tx); e != nil {
			return e
		}
		transferred = true
		out = recorded
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrOutcomeUnknown) {
			ambiguous = true
		}
		return Publication{}, err
	}
	committed = true
	return out, nil
}

// GetPublication returns the immutable Publication tuple for id after checking
// typed lookup authorization and rechecking fences before returning.
func (p *Postgres) GetPublication(ctx context.Context, s Scope, id model.ChangesetID) (Publication, error) {
	if err := validatePrincipalScope(ctx, p, s); err != nil {
		return Publication{}, err
	}
	intent, err := NewPublicationLookupIntent(ctx, s, id)
	if err != nil {
		return Publication{}, err
	}
	rawID, err := id.TypedID().MarshalBinary()
	if err != nil {
		return Publication{}, ErrInvalidArgument
	}
	var out Publication
	var notFound bool
	err = p.withAuthorizedIntentTx(ctx, s, intent, false, nil, func(tx pgx.Tx) error {
		pub, found, e := scanPublicationByChangeset(ctx, tx, s.Repository, id, rawID)
		if e != nil {
			return e
		}
		if !found {
			notFound = true
			return nil
		}
		out = pub
		return nil
	})
	if err != nil {
		return Publication{}, err
	}
	if notFound {
		return Publication{}, ErrNotFound
	}
	return out, nil
}

// GetPublicationStatus returns the committed status for the authenticated
// principal's mutation key, never fabricating success or rollback.
func (p *Postgres) GetPublicationStatus(ctx context.Context, s Scope, key string) (PublicationStatus, error) {
	if err := validatePrincipalScope(ctx, p, s); err != nil {
		return PublicationStatus{}, err
	}
	intent, err := NewPublicationStatusIntent(ctx, s, key)
	if err != nil {
		return PublicationStatus{}, err
	}
	var out PublicationStatus
	var notFound bool
	err = p.withAuthorizedIntentTx(ctx, s, intent, false, nil, func(tx pgx.Tx) error {
		var digest, result []byte
		e := tx.QueryRow(ctx, `SELECT digest, result FROM scion_metadata.mutations WHERE repository=$1 AND principal=$2 AND operation=1 AND mutation=$3`, s.Repository[:], []byte(s.Principal), []byte(key)).Scan(&digest, &result)
		if errors.Is(e, pgx.ErrNoRows) {
			notFound = true
			return nil
		}
		if e != nil {
			return postgresSchemaError(ctx, e)
		}
		if len(digest) != 32 {
			return ErrCorruptData
		}
		pub, e := decodePublicationResult(s.Repository, result)
		if e != nil {
			return e
		}
		rawID, e := pub.Changeset.TypedID().MarshalBinary()
		if e != nil {
			return ErrCorruptData
		}
		storedPub, found, e := scanPublicationByChangeset(ctx, tx, s.Repository, pub.Changeset, rawID)
		if e != nil {
			return e
		}
		if !found || storedPub != pub {
			return ErrCorruptData
		}
		out = PublicationStatus{State: WriteCommitted, Result: pub}
		return nil
	})
	if err != nil {
		return PublicationStatus{}, err
	}
	if notFound {
		return PublicationStatus{}, ErrNotFound
	}
	return out, nil
}

func casRefIntentDigest(s Scope, r RefCAS) ([32]byte, error) {
	rawTarget, err := r.Target.TypedID().MarshalBinary()
	if err != nil {
		return [32]byte{}, ErrInvalidArgument
	}
	b := []byte("CANOPY\x00POSTGRES-CAS-REF\x00V1\x00")
	b = append(b, s.Repository[:]...)
	b = append(b, r.Mutation.RequestDigest[:]...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(r.Name)))
	b = append(b, r.Name...)
	if r.Expected.exists {
		rawExp, e := r.Expected.value.Target.TypedID().MarshalBinary()
		if e != nil {
			return [32]byte{}, ErrInvalidArgument
		}
		b = append(b, 1, 1)
		b = append(b, rawExp...)
		b = binary.BigEndian.AppendUint64(b, r.Expected.value.Generation)
	} else {
		b = append(b, 1, 0)
	}
	b = append(b, rawTarget...)
	return sha256.Sum256(b), nil
}

func encodeRefResult(v RefValue) ([]byte, error) {
	rawTarget, err := v.Target.TypedID().MarshalBinary()
	if err != nil || len(rawTarget) != 35 {
		return nil, ErrInvalidArgument
	}
	b := make([]byte, 0, 44)
	b = append(b, 1)
	b = append(b, rawTarget...)
	return binary.BigEndian.AppendUint64(b, v.Generation), nil
}

func decodeRefResult(raw []byte) (RefValue, error) {
	if len(raw) != 44 || raw[0] != 1 {
		return RefValue{}, ErrCorruptData
	}
	target, err := model.ParseChangesetID(raw[1:36])
	if err != nil {
		return RefValue{}, ErrCorruptData
	}
	return RefValue{Target: target, Generation: binary.BigEndian.Uint64(raw[36:44])}, nil
}

func lookupMutationRef(ctx context.Context, tx pgx.Tx, s Scope, key string, expectedDigest [32]byte) (RefValue, bool, error) {
	var digest, result []byte
	err := tx.QueryRow(ctx, `SELECT digest, result FROM scion_metadata.mutations WHERE repository=$1 AND principal=$2 AND operation=2 AND mutation=$3`, s.Repository[:], []byte(s.Principal), []byte(key)).Scan(&digest, &result)
	if errors.Is(err, pgx.ErrNoRows) {
		return RefValue{}, false, nil
	}
	if err != nil {
		return RefValue{}, false, postgresSchemaError(ctx, err)
	}
	if len(digest) != 32 {
		return RefValue{}, false, ErrCorruptData
	}
	val, err := decodeRefResult(result)
	if err != nil {
		return RefValue{}, false, err
	}
	if !bytes.Equal(digest, expectedDigest[:]) {
		return RefValue{}, false, ErrConflict
	}
	return val, true, nil
}

func recordMutationRef(ctx context.Context, tx pgx.Tx, s Scope, key string, digest [32]byte, val RefValue) (RefValue, error) {
	encoded, err := encodeRefResult(val)
	if err != nil {
		return RefValue{}, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO scion_metadata.mutations(repository, principal, operation, mutation, digest, result) VALUES($1,$2,2,$3,$4,$5) ON CONFLICT DO NOTHING`, s.Repository[:], []byte(s.Principal), []byte(key), digest[:], encoded)
	if err != nil {
		return RefValue{}, postgresSchemaError(ctx, err)
	}
	if tag.RowsAffected() == 1 {
		return val, nil
	}
	existing, found, err := lookupMutationRef(ctx, tx, s, key, digest)
	if err != nil {
		return RefValue{}, err
	}
	if !found {
		return RefValue{}, ErrUnavailable
	}
	return existing, nil
}

func scanRefValue(ctx context.Context, tx pgx.Tx, repo [16]byte, name string, forUpdate bool) (*RefValue, error) {
	q := `SELECT target, generation FROM scion_metadata_refs.refs WHERE repository=$1 AND name=$2`
	if forUpdate {
		q += ` FOR UPDATE`
	}
	var targetRaw, genRaw []byte
	err := tx.QueryRow(ctx, q, repo[:], []byte(name)).Scan(&targetRaw, &genRaw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, postgresSchemaError(ctx, err)
	}
	target, err := model.ParseChangesetID(targetRaw)
	if err != nil || len(genRaw) != 8 {
		return nil, ErrCorruptData
	}
	return &RefValue{Target: target, Generation: binary.BigEndian.Uint64(genRaw)}, nil
}

func (p *Postgres) withCheckedTx(ctx context.Context, s Scope, op string, checkRefs, checkSupport bool, fn func(pgx.Tx) error) error {
	return p.withAuthorizedTx(ctx, s, op, func(tx pgx.Tx) error {
		if _, err := VerifyPostgresDatabase(ctx, tx); err != nil {
			return err
		}
		if checkRefs {
			if err := verifyRefSupportSchema(ctx, tx); err != nil {
				return err
			}
		}
		if checkSupport {
			if err := verifySupportSchema(ctx, tx); err != nil {
				return err
			}
		}
		return fn(tx)
	})
}

// CASRef atomically checks the scoped mutation replay, verifies that Target is
// durably published in s.Repository, compares (repository,name,target,generation),
// advances generation via NextRef, and persists the updated ref + mutation result.
func (p *Postgres) CASRef(ctx context.Context, s Scope, r RefCAS) (RefValue, error) {
	if err := validatePrincipalScope(ctx, p, s); err != nil {
		return RefValue{}, err
	}
	if err := r.Validate(); err != nil || len(r.Name) > SpannerMaxRefBytes || len(r.Mutation.Key) > MaxMutationKeyBytes {
		return RefValue{}, ErrInvalidArgument
	}
	digest, err := casRefIntentDigest(s, r)
	if err != nil {
		return RefValue{}, err
	}
	rawTarget, err := r.Target.TypedID().MarshalBinary()
	if err != nil {
		return RefValue{}, ErrInvalidArgument
	}
	var out RefValue
	err = p.withCheckedTx(ctx, s, "cas-ref", true, false, func(tx pgx.Tx) error {
		if existing, found, e := lookupMutationRef(ctx, tx, s, r.Mutation.Key, digest); e != nil {
			return e
		} else if found {
			out = existing
			return nil
		}
		var published bool
		if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scion_metadata.publications WHERE repository=$1 AND changeset=$2)`, s.Repository[:], rawTarget).Scan(&published); e != nil {
			return postgresSchemaError(ctx, e)
		}
		if !published {
			return ErrFailedPrecondition
		}
		replayOrErr := func(origErr error) error {
			if existing, found, le := lookupMutationRef(ctx, tx, s, r.Mutation.Key, digest); le != nil {
				return le
			} else if found {
				out = existing
				return nil
			}
			return origErr
		}
		actual, e := scanRefValue(ctx, tx, s.Repository, r.Name, true)
		if e != nil {
			return e
		}
		next, e := NextRef(r.Expected, actual, r.Target)
		if e != nil {
			return replayOrErr(e)
		}
		var genRaw [8]byte
		binary.BigEndian.PutUint64(genRaw[:], next.Generation)
		if actual == nil {
			tag, ie := tx.Exec(ctx, `INSERT INTO scion_metadata_refs.refs(repository, name, target, generation) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, s.Repository[:], []byte(r.Name), rawTarget, genRaw[:])
			if ie != nil {
				return postgresSchemaError(ctx, ie)
			}
			if tag.RowsAffected() == 0 {
				return replayOrErr(ErrConflict)
			}
		} else {
			updTag, ue := tx.Exec(ctx, `UPDATE scion_metadata_refs.refs SET target=$3, generation=$4 WHERE repository=$1 AND name=$2`, s.Repository[:], []byte(r.Name), rawTarget, genRaw[:])
			if ue != nil {
				return postgresSchemaError(ctx, ue)
			}
			if updTag.RowsAffected() != 1 {
				return ErrFailedPrecondition
			}
		}
		recorded, e := recordMutationRef(ctx, tx, s, r.Mutation.Key, digest, next)
		if e != nil {
			return e
		}
		out = recorded
		return nil
	})
	if err != nil {
		return RefValue{}, err
	}
	return out, nil
}

// GetRef returns the current RefValue for name in s.Repository after checking
// scope authorization, catalog integrity, and ref schema integrity.
func (p *Postgres) GetRef(ctx context.Context, s Scope, name string) (RefValue, error) {
	if err := validatePrincipalScope(ctx, p, s); err != nil {
		return RefValue{}, err
	}
	if len(name) == 0 || len(name) > SpannerMaxRefBytes {
		return RefValue{}, ErrInvalidArgument
	}
	var out RefValue
	var notFound bool
	err := p.withCheckedTx(ctx, s, "metadata-read", true, false, func(tx pgx.Tx) error {
		val, e := scanRefValue(ctx, tx, s.Repository, name, false)
		if e != nil {
			return e
		}
		if val == nil {
			notFound = true
			return nil
		}
		out = *val
		return nil
	})
	if err != nil {
		return RefValue{}, err
	}
	if notFound {
		return RefValue{}, ErrNotFound
	}
	return out, nil
}

func encodeOutboxCursor(repo [16]byte, id EventID) string {
	b := make([]byte, 0, 1+16+len(id))
	b = append(b, 1)
	b = append(b, repo[:]...)
	b = append(b, id...)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeOutboxCursor(repo [16]byte, cursor string) ([]byte, error) {
	if cursor == "" {
		return nil, nil
	}
	if len(cursor) > base64.RawURLEncoding.EncodedLen(1+16+MaxPublicationEventBytes) {
		return nil, ErrInvalidArgument
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(raw) < 1+16+1 || len(raw) > 1+16+MaxPublicationEventBytes || raw[0] != 1 || !bytes.Equal(raw[1:17], repo[:]) || base64.RawURLEncoding.EncodeToString(raw) != cursor {
		return nil, ErrInvalidArgument
	}
	return raw[17:], nil
}

// ListOutbox returns a bounded repository-scoped page of unacknowledged outbox
// items ordered stably by event bytes using an opaque cursor.
func (p *Postgres) ListOutbox(ctx context.Context, s Scope, q OutboxQuery) (OutboxPage, error) {
	if err := validatePrincipalScope(ctx, p, s); err != nil {
		return OutboxPage{}, err
	}
	if err := q.Validate(); err != nil {
		return OutboxPage{}, err
	}
	afterEvent, err := decodeOutboxCursor(s.Repository, q.Cursor)
	if err != nil {
		return OutboxPage{}, err
	}
	var page OutboxPage
	err = p.withCheckedTx(ctx, s, "metadata-read", false, true, func(tx pgx.Tx) error {
		limit := int(q.Limit) + 1
		var rows pgx.Rows
		var e error
		if afterEvent == nil {
			rows, e = tx.Query(ctx, `SELECT event, changeset, publication FROM scion_metadata_support.outbox WHERE repository=$1 AND NOT acked ORDER BY event ASC LIMIT $2`, s.Repository[:], limit)
		} else {
			rows, e = tx.Query(ctx, `SELECT event, changeset, publication FROM scion_metadata_support.outbox WHERE repository=$1 AND NOT acked AND event > $2 ORDER BY event ASC LIMIT $3`, s.Repository[:], afterEvent, limit)
		}
		if e != nil {
			return postgresSchemaError(ctx, e)
		}
		defer rows.Close()
		items := make([]OutboxItem, 0, min(int(q.Limit), 64))
		var next string
		for rows.Next() {
			var evtBytes, csBytes, pubBytes []byte
			if se := rows.Scan(&evtBytes, &csBytes, &pubBytes); se != nil {
				return postgresSchemaError(ctx, se)
			}
			csID, pe := model.ParseChangesetID(csBytes)
			if pe != nil {
				return ErrCorruptData
			}
			pub, pe := publicationFromRow(s.Repository, csID, pubBytes, evtBytes)
			if pe != nil {
				return pe
			}
			if len(items) == int(q.Limit) {
				next = encodeOutboxCursor(s.Repository, items[len(items)-1].ID)
				break
			}
			items = append(items, OutboxItem{ID: pub.Event, Publication: pub})
		}
		if re := rows.Err(); re != nil {
			return postgresSchemaError(ctx, re)
		}
		page = OutboxPage{Items: items, NextCursor: next}
		return nil
	})
	if err != nil {
		return OutboxPage{}, err
	}
	return page, nil
}

// AckOutbox atomically and idempotently marks the existing repository outbox
// item as acknowledged without deleting publication, mutation, or event state.
func (p *Postgres) AckOutbox(ctx context.Context, s Scope, id EventID) error {
	if err := validatePrincipalScope(ctx, p, s); err != nil {
		return err
	}
	if len(id) == 0 || len(id) > MaxPublicationEventBytes {
		return ErrInvalidArgument
	}
	var notFound bool
	err := p.withCheckedTx(ctx, s, "ack-outbox", false, true, func(tx pgx.Tx) error {
		var acked bool
		e := tx.QueryRow(ctx, `SELECT acked FROM scion_metadata_support.outbox WHERE repository=$1 AND event=$2 FOR UPDATE`, s.Repository[:], []byte(id)).Scan(&acked)
		if errors.Is(e, pgx.ErrNoRows) {
			notFound = true
			return nil
		}
		if e != nil {
			return postgresSchemaError(ctx, e)
		}
		if acked {
			return nil
		}
		ackTag, e := tx.Exec(ctx, `UPDATE scion_metadata_support.outbox SET acked=true WHERE repository=$1 AND event=$2`, s.Repository[:], []byte(id))
		if e != nil {
			return postgresSchemaError(ctx, e)
		}
		if ackTag.RowsAffected() != 1 {
			return ErrFailedPrecondition
		}
		return nil
	})
	if err != nil {
		return err
	}
	if notFound {
		return ErrNotFound
	}
	return nil
}

func validateDerivedIdentity(s Scope, k DerivedIdentity) ([]byte, error) {
	if err := k.Validate(); err != nil || k.Repository != s.Repository || len(k.Kind) > SpannerMaxOpaqueBytes {
		return nil, ErrInvalidArgument
	}
	rawCS, err := k.Changeset.TypedID().MarshalBinary()
	if err != nil {
		return nil, ErrInvalidArgument
	}
	return rawCS, nil
}

func encodeDerivedParents(parents []DerivedResult) ([]byte, error) {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(parents)))
	for _, parent := range parents {
		if err := parent.Identity.Validate(); err != nil || len(parent.Identity.Kind) > SpannerMaxOpaqueBytes || parent.Value.Validate() != nil {
			return nil, ErrInvalidArgument
		}
		rawCS, err := parent.Identity.Changeset.TypedID().MarshalBinary()
		if err != nil {
			return nil, ErrInvalidArgument
		}
		b = append(b, parent.Identity.Repository[:]...)
		b = append(b, rawCS...)
		b = binary.BigEndian.AppendUint32(b, uint32(len(parent.Identity.Kind)))
		b = append(b, parent.Identity.Kind...)
		b = binary.BigEndian.AppendUint32(b, parent.Identity.Version)
		b = append(b, parent.Value.Bytes()...)
	}
	return b, nil
}

func decodeDerivedParents(repo [16]byte, raw []byte) ([]DerivedResult, error) {
	if len(raw) < 4 {
		return nil, ErrCorruptData
	}
	count := binary.BigEndian.Uint32(raw[:4])
	if uint64(count) > model.MaxParents {
		return nil, ErrCorruptData
	}
	off := 4
	out := make([]DerivedResult, 0, count)
	for i := uint32(0); i < count; i++ {
		if len(raw)-off < 16+35+4 {
			return nil, ErrCorruptData
		}
		var pRepo [16]byte
		copy(pRepo[:], raw[off:off+16])
		off += 16
		csID, err := model.ParseChangesetID(raw[off : off+35])
		if err != nil {
			return nil, ErrCorruptData
		}
		off += 35
		kLen := int(binary.BigEndian.Uint32(raw[off : off+4]))
		off += 4
		if kLen < 1 || kLen > SpannerMaxOpaqueBytes || len(raw)-off < kLen+4+39 {
			return nil, ErrCorruptData
		}
		kind := string(raw[off : off+kLen])
		off += kLen
		ver := binary.BigEndian.Uint32(raw[off : off+4])
		off += 4
		val, err := NewDerivedValueID(raw[off : off+39])
		if err != nil {
			return nil, ErrCorruptData
		}
		off += 39
		id := DerivedIdentity{Repository: pRepo, Changeset: csID, Kind: kind, Version: ver}
		if id.Validate() != nil || pRepo != repo {
			return nil, ErrCorruptData
		}
		out = append(out, DerivedResult{Identity: id, Value: val})
	}
	if off != len(raw) {
		return nil, ErrCorruptData
	}
	return out, nil
}

func quarantineDerivedMapping(ctx context.Context, tx pgx.Tx, s Scope, rawCS []byte, k DerivedIdentity, storedVal, storedParents, incomingVal, incomingParents []byte) error {
	tag, err := tx.Exec(ctx, `UPDATE scion_metadata_derived.derived_mappings SET quarantined=true WHERE repository=$1 AND changeset=$2 AND kind=$3 AND version=$4 AND NOT quarantined`, s.Repository[:], rawCS, []byte(k.Kind), int64(k.Version))
	if err != nil {
		return postgresSchemaError(ctx, err)
	}
	if tag.RowsAffected() > 1 {
		return ErrFailedPrecondition
	}
	h := sha256.New()
	_, _ = h.Write(storedVal)
	_, _ = h.Write(storedParents)
	_, _ = h.Write(incomingVal)
	_, _ = h.Write(incomingParents)
	if _, err = tx.Exec(ctx, `INSERT INTO scion_metadata_derived.quarantine_evidence(repository, changeset, kind, version, evidence_hash, stored_value, stored_parents, incoming_value, incoming_parents) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING`, s.Repository[:], rawCS, []byte(k.Kind), int64(k.Version), h.Sum(nil), storedVal, storedParents, incomingVal, incomingParents); err != nil {
		return postgresSchemaError(ctx, err)
	}
	return nil
}

func verifyDerivedParents(ctx context.Context, tx pgx.Tx, repo [16]byte, parents []DerivedResult) error {
	for _, parent := range parents {
		pRawCS, err := parent.Identity.Changeset.TypedID().MarshalBinary()
		if err != nil {
			return ErrInvalidArgument
		}
		var valRaw []byte
		var quarantined bool
		err = tx.QueryRow(ctx, `SELECT value, quarantined FROM scion_metadata_derived.derived_mappings WHERE repository=$1 AND changeset=$2 AND kind=$3 AND version=$4`, repo[:], pRawCS, []byte(parent.Identity.Kind), int64(parent.Identity.Version)).Scan(&valRaw, &quarantined)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrFailedPrecondition
		}
		if err != nil {
			return postgresSchemaError(ctx, err)
		}
		if quarantined {
			return ErrCorruptData
		}
		if _, err := NewDerivedValueID(valRaw); err != nil {
			return ErrCorruptData
		}
		if !bytes.Equal(valRaw, parent.Value.Bytes()) {
			return ErrFailedPrecondition
		}
	}
	return nil
}

// PutDerived verifies authorization, durable preflight retention, published source
// changeset, and durable causal parents, persisting complete outputs or
// quarantining conflicting disagreements with protected evidence.
func (p *Postgres) PutDerived(ctx context.Context, s Scope, w DerivedWrite) (DerivedResult, error) {
	if err := validatePrincipalScope(ctx, p, s); err != nil {
		return DerivedResult{}, err
	}
	if err := w.Validate(); err != nil {
		return DerivedResult{}, err
	}
	k := w.Result.Identity
	rawCS, err := validateDerivedIdentity(s, k)
	if err != nil {
		return DerivedResult{}, err
	}
	encodedParents, err := encodeDerivedParents(w.Parents)
	if err != nil {
		return DerivedResult{}, err
	}
	incomingVal := w.Result.Value.Bytes()

	var ret PostgresRetention
	var committed, transferred, ambiguous bool
	var quarantineErr error
	defer func() {
		if !nilDependency(ret) && !(committed && transferred) && !ambiguous {
			relCtx, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			_ = ret.Release(relCtx)
		}
	}()
	var out DerivedResult
	err = p.runPostgresTx(ctx, func() error {
		if e := p.auth.Authorize(ctx, s, "put-derived"); e != nil {
			return e
		}
		var e error
		ret, e = p.preflight.Derived(ctx, s, w)
		if e != nil {
			return e
		}
		if nilDependency(ret) {
			return ErrFailedPrecondition
		}
		return nil
	}, func(tx pgx.Tx) error {
		if e := p.auth.Recheck(ctx, tx, s, "put-derived"); e != nil {
			return e
		}
		if _, e := VerifyPostgresDatabase(ctx, tx); e != nil {
			return e
		}
		if e := verifyDerivedSupportSchema(ctx, tx); e != nil {
			return e
		}
		var published bool
		if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scion_metadata.publications WHERE repository=$1 AND changeset=$2)`, s.Repository[:], rawCS).Scan(&published); e != nil {
			return postgresSchemaError(ctx, e)
		}
		if !published {
			return ErrFailedPrecondition
		}
		if e := verifyDerivedParents(ctx, tx, s.Repository, w.Parents); e != nil {
			return e
		}
		selectExisting := func() ([]byte, []byte, bool, bool, error) {
			var sv, sp []byte
			var q bool
			se := tx.QueryRow(ctx, `SELECT value, parents, quarantined FROM scion_metadata_derived.derived_mappings WHERE repository=$1 AND changeset=$2 AND kind=$3 AND version=$4 FOR UPDATE`, s.Repository[:], rawCS, []byte(k.Kind), int64(k.Version)).Scan(&sv, &sp, &q)
			if errors.Is(se, pgx.ErrNoRows) {
				return nil, nil, false, false, nil
			}
			if se != nil {
				return nil, nil, false, false, postgresSchemaError(ctx, se)
			}
			return sv, sp, q, true, nil
		}
		sv, sp, quarantined, found, e := selectExisting()
		if e != nil {
			return e
		}
		if !found {
			tag, ie := tx.Exec(ctx, `INSERT INTO scion_metadata_derived.derived_mappings(repository, changeset, kind, version, value, parents, quarantined) VALUES($1,$2,$3,$4,$5,$6,false) ON CONFLICT DO NOTHING`, s.Repository[:], rawCS, []byte(k.Kind), int64(k.Version), incomingVal, encodedParents)
			if ie != nil {
				return postgresSchemaError(ctx, ie)
			}
			if tag.RowsAffected() == 1 {
				if e = ret.Transfer(ctx, tx); e != nil {
					return e
				}
				transferred = true
				valCopy, _ := NewDerivedValueID(incomingVal)
				out = DerivedResult{Identity: k, Value: valCopy}
				return nil
			}
			sv, sp, quarantined, found, e = selectExisting()
			if e != nil {
				return e
			}
			if !found {
				return ErrFailedPrecondition
			}
		}
		if quarantined {
			quarantineErr = ErrCorruptData
			return nil
		}
		storedVal, ve := NewDerivedValueID(sv)
		storedParents, pe := decodeDerivedParents(s.Repository, sp)
		if ve != nil || pe != nil {
			if qe := quarantineDerivedMapping(ctx, tx, s, rawCS, k, sv, sp, incomingVal, encodedParents); qe != nil {
				return qe
			}
			quarantineErr = ErrCorruptData
			return nil
		}
		storedWrite := DerivedWrite{Result: DerivedResult{Identity: k, Value: storedVal}, Parents: storedParents}
		if ce := CompareDerivedWrite(storedWrite, w); ce != nil {
			if errors.Is(ce, ErrCorruptData) {
				if qe := quarantineDerivedMapping(ctx, tx, s, rawCS, k, sv, sp, incomingVal, encodedParents); qe != nil {
					return qe
				}
				quarantineErr = ErrCorruptData
				return nil
			}
			return ce
		}
		out = storedWrite.Result
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrOutcomeUnknown) {
			ambiguous = true
		}
		if quarantineErr != nil {
			return DerivedResult{}, errors.Join(quarantineErr, err)
		}
		return DerivedResult{}, err
	}
	committed = true
	if quarantineErr != nil {
		return DerivedResult{}, quarantineErr
	}
	return out, nil
}

// GetDerived returns the persisted DerivedResult for k in s.Repository after
// authorization and schema checks, failing closed on missing or quarantined state.
func (p *Postgres) GetDerived(ctx context.Context, s Scope, k DerivedIdentity) (DerivedResult, error) {
	if err := validatePrincipalScope(ctx, p, s); err != nil {
		return DerivedResult{}, err
	}
	rawCS, err := validateDerivedIdentity(s, k)
	if err != nil {
		return DerivedResult{}, err
	}
	var out DerivedResult
	var notFound bool
	err = p.withAuthorizedTx(ctx, s, "metadata-read", func(tx pgx.Tx) error {
		if _, e := VerifyPostgresDatabase(ctx, tx); e != nil {
			return e
		}
		if e := verifyDerivedSupportSchema(ctx, tx); e != nil {
			return e
		}
		var sv, sp []byte
		var quarantined bool
		e := tx.QueryRow(ctx, `SELECT value, parents, quarantined FROM scion_metadata_derived.derived_mappings WHERE repository=$1 AND changeset=$2 AND kind=$3 AND version=$4`, s.Repository[:], rawCS, []byte(k.Kind), int64(k.Version)).Scan(&sv, &sp, &quarantined)
		if errors.Is(e, pgx.ErrNoRows) {
			notFound = true
			return nil
		}
		if e != nil {
			return postgresSchemaError(ctx, e)
		}
		if quarantined {
			return ErrCorruptData
		}
		val, ve := NewDerivedValueID(sv)
		if _, pe := decodeDerivedParents(s.Repository, sp); ve != nil || pe != nil {
			return ErrCorruptData
		}
		out = DerivedResult{Identity: k, Value: val}
		return nil
	})
	if err != nil {
		return DerivedResult{}, err
	}
	if notFound {
		return DerivedResult{}, ErrNotFound
	}
	return out, nil
}

const derivedDDL = `CREATE SCHEMA scion_metadata_derived;
CREATE TABLE scion_metadata_derived.schema_version (
 singleton boolean PRIMARY KEY CHECK(singleton), version integer NOT NULL, definition text NOT NULL);
CREATE FUNCTION scion_metadata_derived.guard_mapping() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP = 'UPDATE' AND OLD.quarantined = false AND NEW.quarantined = true
    AND OLD.repository = NEW.repository AND OLD.changeset = NEW.changeset
    AND OLD.kind = NEW.kind AND OLD.version = NEW.version
    AND OLD.value = NEW.value AND OLD.parents = NEW.parents THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'immutable derived mapping' USING ERRCODE='23514';
END $$;
CREATE FUNCTION scion_metadata_derived.immutable() RETURNS trigger LANGUAGE plpgsql AS
$$ BEGIN RAISE EXCEPTION 'immutable quarantine evidence' USING ERRCODE='23514'; END $$;
CREATE TABLE scion_metadata_derived.derived_mappings (
 repository bytea NOT NULL CHECK(octet_length(repository)=16),
 changeset bytea NOT NULL CHECK(octet_length(changeset)=35 AND substring(changeset from 1 for 3)=decode('000102','hex')),
 kind bytea NOT NULL CHECK(octet_length(kind) BETWEEN 1 AND 128),
 version bigint NOT NULL CHECK(version BETWEEN 1 AND 4294967295),
 value bytea NOT NULL CHECK(octet_length(value)=39 AND substring(value from 1 for 7)=decode('43545000000101','hex')),
 parents bytea NOT NULL CHECK(octet_length(parents)>=4),
 quarantined boolean NOT NULL DEFAULT false,
 PRIMARY KEY(repository, changeset, kind, version));
CREATE TRIGGER derived_mapping_guard BEFORE UPDATE OR DELETE ON scion_metadata_derived.derived_mappings
 FOR EACH ROW EXECUTE FUNCTION scion_metadata_derived.guard_mapping();
CREATE TRIGGER derived_mapping_stmt BEFORE TRUNCATE ON scion_metadata_derived.derived_mappings
 FOR EACH STATEMENT EXECUTE FUNCTION scion_metadata_derived.immutable();
CREATE TABLE scion_metadata_derived.quarantine_evidence (
 repository bytea NOT NULL CHECK(octet_length(repository)=16),
 changeset bytea NOT NULL CHECK(octet_length(changeset)=35 AND substring(changeset from 1 for 3)=decode('000102','hex')),
 kind bytea NOT NULL CHECK(octet_length(kind) BETWEEN 1 AND 128),
 version bigint NOT NULL CHECK(version BETWEEN 1 AND 4294967295),
 evidence_hash bytea NOT NULL CHECK(octet_length(evidence_hash)=32),
 stored_value bytea NOT NULL,
 stored_parents bytea NOT NULL,
 incoming_value bytea NOT NULL,
 incoming_parents bytea NOT NULL,
 PRIMARY KEY(repository, changeset, kind, version, evidence_hash));
CREATE TRIGGER quarantine_evidence_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON scion_metadata_derived.quarantine_evidence
 FOR EACH STATEMENT EXECUTE FUNCTION scion_metadata_derived.immutable();`

const refsDDL = `CREATE SCHEMA scion_metadata_refs;
CREATE TABLE scion_metadata_refs.schema_version (
 singleton boolean PRIMARY KEY CHECK(singleton), version integer NOT NULL, definition text NOT NULL);
CREATE TABLE scion_metadata_refs.refs (
 repository bytea NOT NULL CHECK(octet_length(repository)=16),
 name bytea NOT NULL CHECK(octet_length(name) BETWEEN 1 AND 1024),
 target bytea NOT NULL CHECK(octet_length(target)=35 AND substring(target from 1 for 3)=decode('000102','hex')),
 generation bytea NOT NULL CHECK(octet_length(generation)=8),
 PRIMARY KEY(repository, name));`

const supportDDL = `CREATE SCHEMA scion_metadata_support;
CREATE TABLE scion_metadata_support.schema_version (
 singleton boolean PRIMARY KEY CHECK(singleton), version integer NOT NULL, definition text NOT NULL);
CREATE TABLE scion_metadata_support.outbox (
 repository bytea NOT NULL CHECK(octet_length(repository)=16),
 event bytea NOT NULL CHECK(octet_length(event) BETWEEN 1 AND 128),
 changeset bytea NOT NULL CHECK(octet_length(changeset)=35 AND substring(changeset from 1 for 3)=decode('000102','hex')),
 publication bytea NOT NULL CHECK(octet_length(publication) BETWEEN 1 AND 128),
 acked boolean NOT NULL DEFAULT false,
 PRIMARY KEY(repository, event));
CREATE INDEX outbox_pending_idx ON scion_metadata_support.outbox (repository, acked, event);`

// bytea preserves arbitrary non-UTF8/NUL bytes and avoids collation folding.
// Canonical changeset IDs remain 35 bytes; no TREE page is a canonical kind.
// Immutable bindings cannot be recycled by UPDATE/DELETE/TRUNCATE. This does
// not defend against a privileged schema owner, who can also drop the schema.
const postgresDDL = `CREATE SCHEMA scion_metadata;
CREATE TABLE scion_metadata.schema_version (
 singleton boolean PRIMARY KEY CHECK(singleton), version integer NOT NULL, definition text NOT NULL);
CREATE FUNCTION scion_metadata.immutable() RETURNS trigger LANGUAGE plpgsql AS
$$ BEGIN RAISE EXCEPTION 'immutable metadata' USING ERRCODE='23514'; END $$;
CREATE TABLE scion_metadata.publications (
 repository bytea NOT NULL CHECK(octet_length(repository)=16), changeset bytea NOT NULL CHECK(octet_length(changeset)=35 AND substring(changeset from 1 for 3)=decode('000102','hex')), publication bytea NOT NULL CHECK(octet_length(publication) BETWEEN 1 AND 128), event bytea NOT NULL CHECK(octet_length(event) BETWEEN 1 AND 128), PRIMARY KEY(repository,changeset), UNIQUE(repository,publication), UNIQUE(repository,event), UNIQUE(repository,changeset,publication,event));
CREATE TABLE scion_metadata.mutations (
 repository bytea NOT NULL CHECK(octet_length(repository)=16), principal bytea NOT NULL CHECK(octet_length(principal) BETWEEN 1 AND 1024), operation smallint NOT NULL CHECK(operation IN (1,2)), mutation bytea NOT NULL CHECK(octet_length(mutation) BETWEEN 1 AND 1024), digest bytea NOT NULL CHECK(octet_length(digest)=32), result bytea NOT NULL CHECK(octet_length(result) BETWEEN 1 AND 512), PRIMARY KEY(repository,principal,operation,mutation));
CREATE TRIGGER publication_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON scion_metadata.publications
 FOR EACH STATEMENT EXECUTE FUNCTION scion_metadata.immutable();
CREATE TRIGGER mutation_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON scion_metadata.mutations
 FOR EACH STATEMENT EXECUTE FUNCTION scion_metadata.immutable();`

const postgresCatalogV1 = "c755924db471580f665c6c5ff7779c7544fec03b2bd2d68d94f6443118cad896"
const postgresCatalog = `SELECT coalesce(jsonb_agg(v ORDER BY v::text)::text,'[]') FROM (
 SELECT jsonb_build_array('table',c.relname,c.relkind,c.relpersistence,c.relrowsecurity,c.relforcerowsecurity) AS v
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='scion_metadata' AND c.relkind IN ('r','p','v','m','f')
 UNION ALL SELECT jsonb_build_array('column',c.relname,a.attnum,a.attname,format_type(a.atttypid,a.atttypmod),a.attnotnull,a.attidentity,a.attgenerated,pg_get_expr(d.adbin,d.adrelid))
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
 WHERE n.nspname='scion_metadata' AND a.attnum>0 AND NOT a.attisdropped
 UNION ALL SELECT jsonb_build_array('constraint',c.relname,k.conname,k.convalidated,pg_get_constraintdef(k.oid))
 FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='scion_metadata'
 UNION ALL SELECT jsonb_build_array('index',c.relname,i.indisvalid,i.indisready,pg_get_indexdef(i.indexrelid))
 FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='scion_metadata'
 UNION ALL SELECT jsonb_build_array('trigger',c.relname,t.tgenabled,pg_get_triggerdef(t.oid))
 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='scion_metadata' AND NOT t.tgisinternal
 UNION ALL SELECT jsonb_build_array('rule',c.relname,r.rulename,r.ev_enabled,pg_get_ruledef(r.oid))
 FROM pg_rewrite r JOIN pg_class c ON c.oid=r.ev_class JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='scion_metadata'
 UNION ALL SELECT jsonb_build_array('inheritance',pn.nspname,p.relname,cn.nspname,c.relname,i.inhseqno,i.inhdetachpending)
 FROM pg_inherits i JOIN pg_class p ON p.oid=i.inhparent JOIN pg_namespace pn ON pn.oid=p.relnamespace
 JOIN pg_class c ON c.oid=i.inhrelid JOIN pg_namespace cn ON cn.oid=c.relnamespace
 WHERE pn.nspname='scion_metadata' OR cn.nspname='scion_metadata'
 UNION ALL SELECT jsonb_build_array('function',pg_get_functiondef(p.oid)) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='scion_metadata'
) s`
