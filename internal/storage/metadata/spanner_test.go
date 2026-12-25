package metadata_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

// --- Test Trust, Retention, and Quarantine Helpers ---

type spannerTestTrust struct {
	mu            sync.Mutex
	denyAuth      bool
	denyRecheck   bool
	denyFinalize  bool
	failPreflight error
	failTransfer  error
	preflights    atomic.Int64
	transfers     atomic.Int64
	releases      atomic.Int64
	quarantined   []metadata.SpannerQuarantineEvidence
	onRecheck     func(op string)
}

func (t *spannerTestTrust) Authorize(_ context.Context, _ metadata.Scope, _ string) error {
	t.mu.Lock()
	deny := t.denyAuth
	t.mu.Unlock()
	if deny {
		return metadata.ErrPermissionDenied
	}
	return nil
}

func (t *spannerTestTrust) Recheck(_ context.Context, _ metadata.Scope, op string) error {
	t.mu.Lock()
	deny := t.denyRecheck
	cb := t.onRecheck
	t.mu.Unlock()
	if cb != nil {
		cb(op)
	}
	if deny {
		return metadata.ErrPermissionDenied
	}
	return nil
}

func (t *spannerTestTrust) AuthorizeIntent(_ context.Context, _ metadata.Scope, intent metadata.OperationIntent) error {
	return intent.Validate()
}

func (t *spannerTestTrust) RecheckIntent(_ context.Context, _ metadata.Scope, intent metadata.OperationIntent) error {
	return intent.Validate()
}

func (t *spannerTestTrust) FinalizeIntent(ctx context.Context, _ metadata.Scope, intent metadata.OperationIntent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t.mu.Lock()
	deny := t.denyFinalize
	t.mu.Unlock()
	if deny {
		return metadata.ErrPermissionDenied
	}
	return intent.Validate()
}

func (t *spannerTestTrust) Publication(ctx context.Context, _ metadata.Scope, _ metadata.PublishRequest) (metadata.SpannerRetention, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t.preflights.Add(1)
	t.mu.Lock()
	err := t.failPreflight
	t.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return &spannerTestRetention{trust: t}, nil
}

func (t *spannerTestTrust) Derived(ctx context.Context, _ metadata.Scope, _ metadata.DerivedWrite) (metadata.SpannerRetention, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t.preflights.Add(1)
	t.mu.Lock()
	err := t.failPreflight
	t.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return &spannerTestRetention{trust: t}, nil
}

func (t *spannerTestTrust) QuarantineDerived(ev metadata.SpannerQuarantineEvidence) {
	t.mu.Lock()
	t.quarantined = append(t.quarantined, ev)
	t.mu.Unlock()
}

type spannerTestRetention struct {
	trust       *spannerTestTrust
	transferred atomic.Bool
	released    atomic.Bool
}

func (r *spannerTestRetention) Transfer(_ context.Context) error {
	r.trust.mu.Lock()
	err := r.trust.failTransfer
	r.trust.mu.Unlock()
	if err != nil {
		return err
	}
	r.transferred.Store(true)
	r.trust.transfers.Add(1)
	return nil
}

func (r *spannerTestRetention) Release(_ context.Context) error {
	if r.released.CompareAndSwap(false, true) {
		r.trust.releases.Add(1)
	}
	return nil
}

// --- In-Process Cloud Spanner v1 Wire Server ---

type mockSpannerTx struct {
	session   string
	readWrite bool
	version   uint64
	readKeys  map[string]struct{}
	closed    bool
	aborted   bool
}

type mockSpannerRow struct {
	cols map[string]any
}

type mockSpannerFault struct {
	op          string // "CreateSession", "BeginTransaction", "Read", "Commit"
	httpStatus  int
	rpcStatus   string
	message     string
	retryDelay  string
	dropConn    bool
	commitFirst bool // commits on server before returning fault (ambiguous commit)
}

type mockSpannerServer struct {
	mu            sync.Mutex
	database      string
	requireAuth   string
	schema        map[string]metadata.SpannerTable
	tables        map[string]map[string]mockSpannerRow // table -> encodedPK -> row
	sessions      map[string]bool
	deletedSess   []string
	txs           map[string]*mockSpannerTx
	version       uint64
	nextID        uint64
	faults        []mockSpannerFault
	commitCalls   atomic.Int64
	readCalls     atomic.Int64
	rollbackCalls atomic.Int64
}

func newMockSpannerServer(database string) *mockSpannerServer {
	s := &mockSpannerServer{
		database: database,
		schema:   make(map[string]metadata.SpannerTable),
		tables:   make(map[string]map[string]mockSpannerRow),
		sessions: make(map[string]bool),
		txs:      make(map[string]*mockSpannerTx),
	}
	for _, t := range metadata.SpannerSchema().Tables {
		s.schema[t.Name] = t
		s.tables[t.Name] = make(map[string]mockSpannerRow)
	}
	return s
}

func (m *mockSpannerServer) pushFault(f ...mockSpannerFault) {
	m.mu.Lock()
	m.faults = append(m.faults, f...)
	m.mu.Unlock()
}

func (m *mockSpannerServer) popFault(op string) (mockSpannerFault, bool) {
	for i, f := range m.faults {
		if f.op == op {
			m.faults = append(m.faults[:i], m.faults[i+1:]...)
			return f, true
		}
	}
	return mockSpannerFault{}, false
}

func (m *mockSpannerServer) rowCount(table string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.tables[table])
}

func (m *mockSpannerServer) writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (m *mockSpannerServer) writeRPCError(w http.ResponseWriter, httpCode int, status, msg string, details ...any) {
	env := map[string]any{
		"error": map[string]any{
			"code":    httpCode,
			"message": msg,
			"status":  status,
			"details": details,
		},
	}
	m.writeJSON(w, httpCode, env)
}

func (m *mockSpannerServer) encodeKeyTuple(cols []string, row map[string]any) (string, error) {
	parts := make([]string, len(cols))
	for i, col := range cols {
		v, ok := row[col]
		if !ok {
			return "", fmt.Errorf("missing key column %s", col)
		}
		parts[i] = encodeComparableVal(v)
	}
	return strings.Join(parts, "|"), nil
}

func encodeComparableVal(v any) string {
	switch x := v.(type) {
	case string:
		// Could be base64 bytes or int64 string; keep raw canonical string with length prefix.
		return fmt.Sprintf("s:%d:%s", len(x), x)
	case bool:
		if x {
			return "b:1"
		}
		return "b:0"
	default:
		return fmt.Sprintf("v:%v", x)
	}
}

func (m *mockSpannerServer) compareColumnVal(col metadata.SpannerColumn, a, b any) int {
	switch col.Type {
	case metadata.SpannerInt64:
		ai, _ := strconv.ParseInt(a.(string), 10, 64)
		bi, _ := strconv.ParseInt(b.(string), 10, 64)
		if ai < bi {
			return -1
		}
		if ai > bi {
			return 1
		}
		return 0
	case metadata.SpannerBool:
		ab := a.(bool)
		bb := b.(bool)
		if ab == bb {
			return 0
		}
		if !ab && bb {
			return -1
		}
		return 1
	case metadata.SpannerBytes:
		ab, _ := base64.StdEncoding.DecodeString(a.(string))
		bb, _ := base64.StdEncoding.DecodeString(b.(string))
		return bytes.Compare(ab, bb)
	}
	return 0
}

func (m *mockSpannerServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if m.requireAuth != "" {
		if r.Header.Get("Authorization") != "Bearer "+m.requireAuth {
			m.writeRPCError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "missing or invalid bearer token")
			return
		}
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		m.writeRPCError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "bad body")
		return
	}
	path := r.URL.Path

	// CreateSession: POST /v1/{database}/sessions
	if r.Method == http.MethodPost && path == "/v1/"+m.database+"/sessions" {
		m.mu.Lock()
		if f, ok := m.popFault("CreateSession"); ok {
			m.mu.Unlock()
			m.sendFault(w, r, f)
			return
		}
		m.nextID++
		sessName := fmt.Sprintf("%s/sessions/s-%d", m.database, m.nextID)
		m.sessions[sessName] = true
		m.mu.Unlock()
		m.writeJSON(w, http.StatusOK, map[string]any{"name": sessName})
		return
	}

	// DeleteSession: DELETE /v1/{session}
	if r.Method == http.MethodDelete && strings.HasPrefix(path, "/v1/"+m.database+"/sessions/") {
		sessName := strings.TrimPrefix(path, "/v1/")
		m.mu.Lock()
		existed := m.sessions[sessName]
		delete(m.sessions, sessName)
		m.deletedSess = append(m.deletedSess, sessName)
		m.mu.Unlock()
		if !existed {
			m.writeRPCError(w, http.StatusNotFound, "NOT_FOUND", "Session not found")
			return
		}
		m.writeJSON(w, http.StatusOK, map[string]any{})
		return
	}

	// Session RPCs
	const prefix = "/v1/"
	if !strings.HasPrefix(path, prefix) {
		m.writeRPCError(w, http.StatusNotFound, "NOT_FOUND", "unknown path")
		return
	}
	rest := strings.TrimPrefix(path, prefix)
	colon := strings.LastIndex(rest, ":")
	if colon < 0 {
		m.writeRPCError(w, http.StatusNotFound, "NOT_FOUND", "unknown rpc")
		return
	}
	sessName := rest[:colon]
	method := rest[colon+1:]

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.sessions[sessName] {
		m.writeRPCError(w, http.StatusNotFound, "NOT_FOUND", "Session not found", map[string]any{
			"@type":        "type.googleapis.com/google.rpc.ResourceInfo",
			"resourceType": "type.googleapis.com/google.spanner.v1.Session",
			"resourceName": sessName,
		})
		return
	}

	switch method {
	case "beginTransaction":
		if f, ok := m.popFault("BeginTransaction"); ok {
			m.sendFaultLocked(w, r, f)
			return
		}
		var req struct {
			Options struct {
				ReadWrite *struct{} `json:"readWrite"`
				ReadOnly  *struct{} `json:"readOnly"`
			} `json:"options"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			m.writeRPCError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "bad beginTransaction")
			return
		}
		m.nextID++
		txID := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("tx-%d", m.nextID)))
		m.txs[txID] = &mockSpannerTx{
			session:   sessName,
			readWrite: req.Options.ReadWrite != nil,
			version:   m.version,
			readKeys:  make(map[string]struct{}),
		}
		m.writeJSON(w, http.StatusOK, map[string]any{"id": txID})

	case "read":
		m.readCalls.Add(1)
		if f, ok := m.popFault("Read"); ok {
			m.sendFaultLocked(w, r, f)
			return
		}
		var req struct {
			Transaction struct {
				ID string `json:"id"`
			} `json:"transaction"`
			Table   string   `json:"table"`
			Index   string   `json:"index"`
			Columns []string `json:"columns"`
			KeySet  struct {
				Keys   [][]any `json:"keys"`
				Ranges []struct {
					StartClosed []any `json:"startClosed"`
					StartOpen   []any `json:"startOpen"`
					EndClosed   []any `json:"endClosed"`
				} `json:"ranges"`
			} `json:"keySet"`
			Limit string `json:"limit"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			m.writeRPCError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "bad read")
			return
		}
		tx, ok := m.txs[req.Transaction.ID]
		if !ok || tx.session != sessName || tx.closed {
			m.writeRPCError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid transaction")
			return
		}
		tableSchema, ok := m.schema[req.Table]
		if !ok {
			m.writeRPCError(w, http.StatusNotFound, "NOT_FOUND", "Table not found")
			return
		}
		tbl := m.tables[req.Table]

		var matched []mockSpannerRow
		if len(req.KeySet.Keys) > 0 && req.Index == "" {
			for _, k := range req.KeySet.Keys {
				parts := make([]string, len(k))
				for i, v := range k {
					parts[i] = encodeComparableVal(v)
				}
				pk := strings.Join(parts, "|")
				tx.readKeys[req.Table+":"+pk] = struct{}{}
				if row, exists := tbl[pk]; exists {
					matched = append(matched, row)
				}
			}
		} else if req.Index != "" {
			var idx *metadata.SpannerIndex
			for i := range tableSchema.Indexes {
				if tableSchema.Indexes[i].Name == req.Index {
					idx = &tableSchema.Indexes[i]
					break
				}
			}
			if idx == nil {
				m.writeRPCError(w, http.StatusNotFound, "NOT_FOUND", "Index not found")
				return
			}
			colByName := make(map[string]metadata.SpannerColumn)
			for _, c := range tableSchema.Columns {
				colByName[c.Name] = c
			}
			var all []mockSpannerRow
			for _, row := range tbl {
				for _, rng := range req.KeySet.Ranges {
					if m.rowInIndexRange(row.cols, idx.Key, colByName, rng.StartClosed, rng.StartOpen, rng.EndClosed) {
						all = append(all, row)
						break
					}
				}
			}
			sort.Slice(all, func(i, j int) bool {
				for _, colName := range idx.Key {
					if cmp := m.compareColumnVal(colByName[colName], all[i].cols[colName], all[j].cols[colName]); cmp != 0 {
						return cmp < 0
					}
				}
				return false
			})
			matched = all
		}

		if req.Limit != "" {
			lim, err := strconv.Atoi(req.Limit)
			if err == nil && lim >= 0 && len(matched) > lim {
				matched = matched[:lim]
			}
		}
		rows := make([][]any, len(matched))
		for i, row := range matched {
			vals := make([]any, len(req.Columns))
			for j, col := range req.Columns {
				vals[j] = row.cols[col]
			}
			rows[i] = vals
		}
		m.writeJSON(w, http.StatusOK, map[string]any{"rows": rows})

	case "commit":
		m.commitCalls.Add(1)
		var req struct {
			TransactionID string `json:"transactionId"`
			Mutations     []struct {
				Insert *struct {
					Table   string   `json:"table"`
					Columns []string `json:"columns"`
					Values  [][]any  `json:"values"`
				} `json:"insert"`
				Update *struct {
					Table   string   `json:"table"`
					Columns []string `json:"columns"`
					Values  [][]any  `json:"values"`
				} `json:"update"`
			} `json:"mutations"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			m.writeRPCError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "bad commit")
			return
		}
		tx, ok := m.txs[req.TransactionID]
		if !ok || tx.session != sessName || tx.closed || !tx.readWrite {
			m.writeRPCError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid commit tx")
			return
		}
		f, hasFault := m.popFault("Commit")
		if hasFault && !f.commitFirst {
			tx.closed = true
			m.sendFaultLocked(w, r, f)
			return
		}
		if tx.version != m.version {
			// Optimistic concurrency conflict -> ABORTED with RetryInfo.
			tx.closed = true
			m.writeRPCError(w, http.StatusConflict, "ABORTED", "concurrent write conflict", map[string]any{
				"@type":      "type.googleapis.com/google.rpc.RetryInfo",
				"retryDelay": "0.005s",
			})
			return
		}

		// Stage mutations and validate PK / unique constraints before applying.
		staged := make(map[string]map[string]mockSpannerRow)
		for tName, rows := range m.tables {
			cp := make(map[string]mockSpannerRow, len(rows))
			for k, v := range rows {
				colsCp := make(map[string]any, len(v.cols))
				for ck, cv := range v.cols {
					colsCp[ck] = cv
				}
				cp[k] = mockSpannerRow{cols: colsCp}
			}
			staged[tName] = cp
		}
		for _, mut := range req.Mutations {
			if mut.Insert != nil {
				ts, ok := m.schema[mut.Insert.Table]
				if !ok {
					m.writeRPCError(w, http.StatusNotFound, "NOT_FOUND", "Table not found")
					return
				}
				for _, vals := range mut.Insert.Values {
					rowCols := make(map[string]any, len(mut.Insert.Columns))
					for i, c := range mut.Insert.Columns {
						rowCols[c] = vals[i]
					}
					if len(rowCols) != len(ts.Columns) {
						m.writeRPCError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "missing non-null columns")
						return
					}
					pk, err := m.encodeKeyTuple(ts.PrimaryKey, rowCols)
					if err != nil {
						m.writeRPCError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
						return
					}
					if _, exists := staged[mut.Insert.Table][pk]; exists {
						m.writeRPCError(w, http.StatusConflict, "ALREADY_EXISTS", "duplicate primary key")
						return
					}
					for _, idx := range ts.Indexes {
						if !idx.Unique {
							continue
						}
						ik, err := m.encodeKeyTuple(idx.Key, rowCols)
						if err != nil {
							m.writeRPCError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
							return
						}
						for _, existing := range staged[mut.Insert.Table] {
							eik, _ := m.encodeKeyTuple(idx.Key, existing.cols)
							if eik == ik {
								m.writeRPCError(w, http.StatusConflict, "ALREADY_EXISTS", "unique index collision")
								return
							}
						}
					}
					staged[mut.Insert.Table][pk] = mockSpannerRow{cols: rowCols}
				}
			}
			if mut.Update != nil {
				ts, ok := m.schema[mut.Update.Table]
				if !ok {
					m.writeRPCError(w, http.StatusNotFound, "NOT_FOUND", "Table not found")
					return
				}
				for _, vals := range mut.Update.Values {
					rowCols := make(map[string]any, len(mut.Update.Columns))
					for i, c := range mut.Update.Columns {
						rowCols[c] = vals[i]
					}
					pk, err := m.encodeKeyTuple(ts.PrimaryKey, rowCols)
					if err != nil {
						m.writeRPCError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
						return
					}
					existing, exists := staged[mut.Update.Table][pk]
					if !exists {
						m.writeRPCError(w, http.StatusNotFound, "NOT_FOUND", "row not found for update")
						return
					}
					for k, v := range rowCols {
						existing.cols[k] = v
					}
					staged[mut.Update.Table][pk] = existing
				}
			}
		}

		m.tables = staged
		m.version++
		tx.closed = true
		if hasFault && f.commitFirst {
			m.sendFaultLocked(w, r, f)
			return
		}
		m.writeJSON(w, http.StatusOK, map[string]any{"commitTimestamp": time.Now().UTC().Format(time.RFC3339Nano)})

	case "rollback":
		m.rollbackCalls.Add(1)
		var req struct {
			TransactionID string `json:"transactionId"`
		}
		_ = json.Unmarshal(body, &req)
		if tx, ok := m.txs[req.TransactionID]; ok {
			tx.closed = true
		}
		m.writeJSON(w, http.StatusOK, map[string]any{})

	default:
		m.writeRPCError(w, http.StatusNotFound, "NOT_FOUND", "unknown method")
	}
}

func (m *mockSpannerServer) sendFault(w http.ResponseWriter, r *http.Request, f mockSpannerFault) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sendFaultLocked(w, r, f)
}

func (m *mockSpannerServer) sendFaultLocked(w http.ResponseWriter, _ *http.Request, f mockSpannerFault) {
	if f.dropConn {
		if hj, ok := w.(http.Hijacker); ok {
			conn, _, err := hj.Hijack()
			if err == nil {
				_ = conn.Close()
				return
			}
		}
	}
	var details []any
	if f.retryDelay != "" {
		details = append(details, map[string]any{
			"@type":      "type.googleapis.com/google.rpc.RetryInfo",
			"retryDelay": f.retryDelay,
		})
	}
	m.writeRPCError(w, f.httpStatus, f.rpcStatus, f.message, details...)
}

func (m *mockSpannerServer) rowInIndexRange(row map[string]any, key []string, cols map[string]metadata.SpannerColumn, startClosed, startOpen, endClosed []any) bool {
	if len(startClosed) > 0 {
		for i, v := range startClosed {
			cmp := m.compareColumnVal(cols[key[i]], row[key[i]], v)
			if cmp < 0 {
				return false
			}
			if cmp > 0 {
				break
			}
		}
	}
	if len(startOpen) > 0 {
		equalPrefix := true
		for i, v := range startOpen {
			cmp := m.compareColumnVal(cols[key[i]], row[key[i]], v)
			if cmp < 0 {
				return false
			}
			if cmp > 0 {
				equalPrefix = false
				break
			}
		}
		if equalPrefix {
			return false
		}
	}
	if len(endClosed) > 0 {
		for i, v := range endClosed {
			cmp := m.compareColumnVal(cols[key[i]], row[key[i]], v)
			if cmp > 0 {
				return false
			}
			if cmp < 0 {
				break
			}
		}
	}
	return true
}

func buildSpannerPublishReq(t *testing.T, s metadata.Scope, key string, event metadata.EventID, msg []byte, parents ...model.ChangesetID) metadata.PublishRequest {
	t.Helper()
	cs, err := model.NewChangeset(model.ChangesetInput{
		RepoID:  s.Repository,
		Parents: parents,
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
	digest, err := metadata.PublicationRequestDigest(context.Background(), s, req)
	if err != nil {
		t.Fatal(err)
	}
	req.Mutation.RequestDigest = digest
	return req
}

func newTestSpanner(t *testing.T) (*metadata.Spanner, *mockSpannerServer, *spannerTestTrust) {
	t.Helper()
	const db = "projects/p1/instances/i1/databases/d1"
	srv := newMockSpannerServer(db)
	httpSrv := httptest.NewServer(srv)
	t.Cleanup(httpSrv.Close)

	trust := &spannerTestTrust{}
	sp, err := metadata.OpenSpanner(context.Background(), metadata.SpannerConfig{
		Database:       db,
		Endpoint:       httpSrv.URL,
		Auth:           trust,
		Preflight:      trust,
		Quarantine:     trust,
		MaxRetries:     5,
		InitialBackoff: 2 * time.Millisecond,
		MaxBackoff:     30 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sp.Close() })
	return sp, srv, trust
}

// --- Tests ---

func TestSpannerConfigOpenCloseAndEmulatorEnv(t *testing.T) {
	const db = "projects/p1/instances/i1/databases/d1"
	trust := &spannerTestTrust{}

	if _, err := metadata.OpenSpanner(nil, metadata.SpannerConfig{}); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("nil ctx: %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := metadata.OpenSpanner(canceled, metadata.SpannerConfig{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx: %v", err)
	}
	if _, err := metadata.OpenSpanner(context.Background(), metadata.SpannerConfig{Database: db, Auth: nil, Preflight: trust}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("nil auth: %v", err)
	}
	if _, err := metadata.OpenSpanner(context.Background(), metadata.SpannerConfig{Database: db, Auth: trust, Preflight: nil}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("nil preflight: %v", err)
	}
	for _, badDB := range []string{"", "bad", "projects/p1/instances/i1/databases/../d1", "projects/p1/instances/i1/databases/d1?x=1"} {
		if _, err := metadata.OpenSpanner(context.Background(), metadata.SpannerConfig{Database: badDB, Endpoint: "http://127.0.0.1:1", Auth: trust, Preflight: trust}); !errors.Is(err, metadata.ErrInvalidArgument) {
			t.Fatalf("bad db %q: %v", badDB, err)
		}
	}
	// HTTPS endpoint without TokenProvider must fail closed.
	if _, err := metadata.OpenSpanner(context.Background(), metadata.SpannerConfig{Database: db, Endpoint: "https://spanner.googleapis.com", Auth: trust, Preflight: trust}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("https without token provider: %v", err)
	}

	// SPANNER_EMULATOR_HOST without scheme works without TokenProvider.
	srv := newMockSpannerServer(db)
	httpSrv := httptest.NewServer(srv)
	defer httpSrv.Close()
	t.Setenv("SPANNER_EMULATOR_HOST", strings.TrimPrefix(httpSrv.URL, "http://"))
	sp, err := metadata.OpenSpanner(context.Background(), metadata.SpannerConfig{
		Database:  db,
		Auth:      trust,
		Preflight: trust,
	})
	if err != nil {
		t.Fatalf("SPANNER_EMULATOR_HOST OpenSpanner failed: %v", err)
	}
	if err := sp.Close(); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	deleted := len(srv.deletedSess)
	srv.mu.Unlock()
	if deleted != 1 {
		t.Fatalf("Close did not delete pooled session: deleted=%d", deleted)
	}
	if _, err := sp.GetPublication(context.Background(), metadata.Scope{Principal: "p"}, changesetA(t)); !errors.Is(err, metadata.ErrUnavailable) {
		t.Fatalf("closed Spanner did not fail ErrUnavailable: %v", err)
	}
}

func TestSpannerOAuth2BearerTokenProviderTLS(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	const issuedToken = "oauth2-spanner-bearer-token-v1"
	var tokenRequests atomic.Int64
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenRequests.Add(1)
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || strings.Count(r.Form.Get("assertion"), ".") != 2 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": issuedToken,
			"expires_in":   3600,
			"token_type":   "Bearer",
		})
	}))
	defer oauthSrv.Close()

	provider, err := metadata.NewServiceAccountTokenProvider(metadata.ServiceAccountTokenConfig{
		ClientEmail:   "canopy@test.iam.gserviceaccount.com",
		PrivateKeyPEM: pemBytes,
		TokenURI:      oauthSrv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	const db = "projects/p1/instances/i1/databases/d1"
	srv := newMockSpannerServer(db)
	srv.requireAuth = issuedToken
	tlsSrv := httptest.NewTLSServer(srv)
	defer tlsSrv.Close()

	trust := &spannerTestTrust{}
	sp, err := metadata.OpenSpanner(context.Background(), metadata.SpannerConfig{
		Database:      db,
		Endpoint:      tlsSrv.URL,
		TokenProvider: provider,
		HTTPClient:    tlsSrv.Client(),
		Auth:          trust,
		Preflight:     trust,
	})
	if err != nil {
		t.Fatalf("TLS OpenSpanner with OAuth2 failed: %v", err)
	}
	defer sp.Close()

	scope := metadata.Scope{Repository: repoA(), Principal: "principal-tls", Session: "s1"}
	req := buildSpannerPublishReq(t, scope, "k-tls", "e-tls", []byte("tls-payload"))
	pub, err := sp.Publish(context.Background(), scope, req)
	if err != nil || pub.Event != "e-tls" {
		t.Fatalf("TLS Publish failed: %+v err=%v", pub, err)
	}
	if tokenRequests.Load() != 1 {
		t.Fatalf("token provider did not cache token across requests: count=%d", tokenRequests.Load())
	}

	// Reject malformed / header-injection tokens.
	if _, err := metadata.NewStaticSpannerTokenProvider("bad\r\ntoken"); !errors.Is(err, metadata.ErrUnauthenticated) {
		t.Fatalf("accepted CR/LF token: %v", err)
	}
}

func TestSpannerPublishReplayContentReuseAndParents(t *testing.T) {
	sp, srv, trust := newTestSpanner(t)
	ctx := context.Background()
	s := metadata.Scope{Repository: [16]byte{0x01, 0xff}, Principal: "principal-a", Session: "sess-a"}

	// Missing parent fails ErrFailedPrecondition with zero partial rows and releases retention.
	rootReq := buildSpannerPublishReq(t, s, "k-root", "evt-root", []byte("root"))
	orphanReq := buildSpannerPublishReq(t, s, "k-orphan", "evt-orphan", []byte("orphan"), rootReq.ID)
	if _, err := sp.Publish(ctx, s, orphanReq); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("missing parent Publish: got %v, want ErrFailedPrecondition", err)
	}
	for _, tbl := range []string{"Publications", "EventBindings", "MutationResults", "Outbox"} {
		if n := srv.rowCount(tbl); n != 0 {
			t.Fatalf("missing parent left %d rows in %s", n, tbl)
		}
	}
	if trust.releases.Load() != 1 || trust.transfers.Load() != 0 {
		t.Fatalf("missing parent retention accounting wrong: rel=%d xfer=%d", trust.releases.Load(), trust.transfers.Load())
	}

	// Publish root cleanly.
	pubRoot, err := sp.Publish(ctx, s, rootReq)
	if err != nil {
		t.Fatal(err)
	}
	if pubRoot.Repository != s.Repository || pubRoot.Changeset != rootReq.ID || pubRoot.Event != rootReq.Event || pubRoot.ID == "" {
		t.Fatalf("unexpected Publication: %+v", pubRoot)
	}
	if trust.transfers.Load() != 1 {
		t.Fatalf("expected 1 transfer, got %d", trust.transfers.Load())
	}

	// Exact replay returns identical tuple, transfers nothing, releases unused preflight retention.
	relBefore := trust.releases.Load()
	xferBefore := trust.transfers.Load()
	replayPub, err := sp.Publish(ctx, s, rootReq)
	if err != nil || replayPub != pubRoot {
		t.Fatalf("exact replay: got %+v err=%v want %+v", replayPub, err, pubRoot)
	}
	if trust.transfers.Load() != xferBefore || trust.releases.Load() != relBefore+1 {
		t.Fatalf("replay retention wrong: xfer=%d->%d rel=%d->%d", xferBefore, trust.transfers.Load(), relBefore, trust.releases.Load())
	}

	// Same key / different intent conflicts BEFORE content reuse.
	diffIntent := rootReq
	diffIntent.Event = "evt-other"
	diffIntent.Mutation.RequestDigest, err = metadata.PublicationRequestDigest(ctx, s, diffIntent)
	if err != nil {
		t.Fatal(err)
	}
	relBefore = trust.releases.Load()
	if _, err := sp.Publish(ctx, s, diffIntent); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("same key / diff intent: got %v, want ErrConflict", err)
	}
	if trust.releases.Load() != relBefore+1 {
		t.Fatalf("conflict leaked retention: %d -> %d", relBefore, trust.releases.Load())
	}

	// Fresh key / same content returns original tuple WITHOUT binding proposed event.
	freshSameContent := rootReq
	freshSameContent.Mutation.Key = "k-root-2"
	freshSameContent.Event = "evt-free"
	freshSameContent.Mutation.RequestDigest, err = metadata.PublicationRequestDigest(ctx, s, freshSameContent)
	if err != nil {
		t.Fatal(err)
	}
	relBefore = trust.releases.Load()
	reusedPub, err := sp.Publish(ctx, s, freshSameContent)
	if err != nil || reusedPub != pubRoot {
		t.Fatalf("content reuse: got %+v err=%v want %+v", reusedPub, err, pubRoot)
	}
	if trust.transfers.Load() != xferBefore || trust.releases.Load() != relBefore+1 {
		t.Fatalf("content reuse retention wrong: xfer=%d->%d rel=%d->%d", xferBefore, trust.transfers.Load(), relBefore, trust.releases.Load())
	}

	// Child publication with duplicated parent and previously-unconsumed "evt-free" succeeds.
	childReq := buildSpannerPublishReq(t, s, "k-child", "evt-free", []byte("child"), rootReq.ID, rootReq.ID)
	pubChild, err := sp.Publish(ctx, s, childReq)
	if err != nil || pubChild.Event != "evt-free" {
		t.Fatalf("child Publish failed: %+v %v", pubChild, err)
	}

	// Event collision fails ErrConflict with zero partial MutationResults/Publications/Outbox writes.
	mutBefore := srv.rowCount("MutationResults")
	colReq := buildSpannerPublishReq(t, s, "k-evt-col", "evt-root", []byte("distinct-content"))
	if _, err := sp.Publish(ctx, s, colReq); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("event collision: got %v, want ErrConflict", err)
	}
	if srv.rowCount("MutationResults") != mutBefore {
		t.Fatalf("event collision left partial MutationResults")
	}

	// Cross-repository same EventID succeeds independently.
	otherRepoScope := metadata.Scope{Repository: [16]byte{0x02}, Principal: "principal-a", Session: "sess-a"}
	otherRepoReq := buildSpannerPublishReq(t, otherRepoScope, "k-root", "evt-root", []byte("other-repo"))
	if _, err := sp.Publish(ctx, otherRepoScope, otherRepoReq); err != nil {
		t.Fatalf("cross-repo same EventID failed: %v", err)
	}

	// GetPublication & GetPublicationStatus + revocation hides existence.
	gotPub, err := sp.GetPublication(ctx, s, rootReq.ID)
	if err != nil || gotPub != pubRoot {
		t.Fatalf("GetPublication: %+v %v", gotPub, err)
	}
	checkObservedStatuses(t, sp, s, []struct {
		key     string
		want    metadata.PublicationStatus
		wantErr error
	}{
		{"k-root", metadata.PublicationStatus{State: metadata.WriteCommitted, Result: pubRoot}, nil},
		{"k-root-2", metadata.PublicationStatus{State: metadata.WriteCommitted, Result: pubRoot}, nil},
		{"missing-key", metadata.PublicationStatus{}, metadata.ErrNotFound},
	})
	otherPrincipal := metadata.Scope{Repository: s.Repository, Principal: "principal-b", Session: "sess-b"}
	if _, err := sp.GetPublicationStatus(ctx, otherPrincipal, "k-root"); !errors.Is(err, metadata.ErrNotFound) {
		t.Fatalf("principal-b saw principal-a status: %v", err)
	}

	trust.mu.Lock()
	trust.denyFinalize = true
	trust.mu.Unlock()
	if _, err := sp.GetPublication(ctx, s, rootReq.ID); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("revoked GetPublication existing: %v", err)
	}
	missingID := buildSpannerPublishReq(t, s, "k-missing", "evt-missing", []byte("missing")).ID
	if _, err := sp.GetPublication(ctx, s, missingID); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("revoked GetPublication missing leaked NotFound: %v", err)
	}
	trust.mu.Lock()
	trust.denyFinalize = false
	trust.mu.Unlock()
	if _, err := sp.GetPublication(ctx, s, missingID); !errors.Is(err, metadata.ErrNotFound) {
		t.Fatalf("missing GetPublication: %v", err)
	}
}

func TestSpannerAbortedRetryInfoAndZeroExternalSideEffects(t *testing.T) {
	sp, srv, trust := newTestSpanner(t)
	ctx := context.Background()
	s := metadata.Scope{Repository: repoA(), Principal: "principal-retry", Session: "sess-retry"}
	req := buildSpannerPublishReq(t, s, "k-retry", "evt-retry", []byte("retry-payload"))

	// Inject 1 Read ABORTED + 2 Commit ABORTED faults with RetryInfo + 1 missing session.
	srv.pushFault(
		mockSpannerFault{op: "Read", httpStatus: http.StatusConflict, rpcStatus: "ABORTED", message: "read aborted", retryDelay: "0.005s"},
		mockSpannerFault{op: "Commit", httpStatus: http.StatusConflict, rpcStatus: "ABORTED", message: "commit aborted 1", retryDelay: "0.010s"},
		mockSpannerFault{op: "Commit", httpStatus: http.StatusConflict, rpcStatus: "ABORTED", message: "commit aborted 2", retryDelay: "0.010s"},
		mockSpannerFault{op: "BeginTransaction", httpStatus: http.StatusNotFound, rpcStatus: "NOT_FOUND", message: "Session not found"},
	)

	start := time.Now()
	pub, err := sp.Publish(ctx, s, req)
	elapsed := time.Since(start)
	if err != nil || pub.Event != "evt-retry" {
		t.Fatalf("Publish across ABORTED retries failed: %+v err=%v", pub, err)
	}
	if elapsed < 20*time.Millisecond {
		t.Fatalf("RetryInfo delays were not respected: elapsed=%v", elapsed)
	}
	// C2: preflight ran once, Transfer ran once (only after final commit), Release ran 0 times.
	if trust.preflights.Load() != 1 {
		t.Fatalf("preflight re-executed on ABORTED retry: count=%d", trust.preflights.Load())
	}
	if trust.transfers.Load() != 1 {
		t.Fatalf("retention transfer executed during retries or missed: count=%d", trust.transfers.Load())
	}
	if trust.releases.Load() != 0 {
		t.Fatalf("retention released on successful retry: count=%d", trust.releases.Load())
	}

	// Exhausting MaxRetries returns ErrUnavailable and releases retention cleanly.
	exhaustReq := buildSpannerPublishReq(t, s, "k-exhaust", "evt-exhaust", []byte("exhaust-payload"))
	for i := 0; i < 6; i++ {
		srv.pushFault(mockSpannerFault{op: "Commit", httpStatus: http.StatusConflict, rpcStatus: "ABORTED", message: "contended", retryDelay: "0.001s"})
	}
	relBefore := trust.releases.Load()
	xferBefore := trust.transfers.Load()
	if _, err := sp.Publish(ctx, s, exhaustReq); !errors.Is(err, metadata.ErrUnavailable) {
		t.Fatalf("exhausted ABORTED retries: got %v, want ErrUnavailable", err)
	}
	if trust.releases.Load() != relBefore+1 || trust.transfers.Load() != xferBefore {
		t.Fatalf("exhausted retry retention wrong: rel=%d->%d xfer=%d->%d", relBefore, trust.releases.Load(), xferBefore, trust.transfers.Load())
	}

	// Context cancellation during RetryInfo backoff returns ctx.Err() without ErrOutcomeUnknown.
	cancelReq := buildSpannerPublishReq(t, s, "k-cancel-backoff", "evt-cancel-backoff", []byte("cancel-backoff"))
	srv.pushFault(mockSpannerFault{op: "Commit", httpStatus: http.StatusConflict, rpcStatus: "ABORTED", message: "abort", retryDelay: "0.050s"})
	cctx, cancel := context.WithTimeout(ctx, 15*time.Millisecond)
	defer cancel()
	_, err = sp.Publish(cctx, s, cancelReq)
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, metadata.ErrOutcomeUnknown) {
		t.Fatalf("cancel during backoff: got %v, want context.DeadlineExceeded without ErrOutcomeUnknown", err)
	}
}

func TestSpannerAmbiguousCommitAndIdempotentRecovery(t *testing.T) {
	sp, srv, trust := newTestSpanner(t)
	ctx := context.Background()
	s := metadata.Scope{Repository: repoA(), Principal: "principal-ambig", Session: "sess-ambig"}

	// Case 1: Commit actually persisted on server, then connection dropped -> ErrOutcomeUnknown,
	// retention NOT released, retry recovers exact committed Publication.
	req1 := buildSpannerPublishReq(t, s, "k-ambig-1", "evt-ambig-1", []byte("ambig-1"))
	srv.pushFault(mockSpannerFault{op: "Commit", dropConn: true, commitFirst: true})
	relBefore := trust.releases.Load()
	xferBefore := trust.transfers.Load()
	if _, err := sp.Publish(ctx, s, req1); !errors.Is(err, metadata.ErrOutcomeUnknown) {
		t.Fatalf("dropped commit: got %v, want ErrOutcomeUnknown", err)
	}
	if trust.releases.Load() != relBefore || trust.transfers.Load() != xferBefore {
		t.Fatalf("ambiguous commit touched retention: rel=%d->%d xfer=%d->%d", relBefore, trust.releases.Load(), xferBefore, trust.transfers.Load())
	}
	recovered1, err := sp.Publish(ctx, s, req1)
	if err != nil || recovered1.Event != "evt-ambig-1" {
		t.Fatalf("ambiguous commit recovery failed: %+v err=%v", recovered1, err)
	}
	status1, err := sp.GetPublicationStatus(ctx, s, "k-ambig-1")
	if err != nil || status1.State != metadata.WriteCommitted || status1.Result != recovered1 {
		t.Fatalf("status after ambiguous commit recovery: %+v err=%v", status1, err)
	}

	// Case 2: Commit timed out (504 DEADLINE_EXCEEDED) BEFORE persisting -> ErrOutcomeUnknown + ErrDeadlineExceeded,
	// retention NOT released, retry commits cleanly.
	req2 := buildSpannerPublishReq(t, s, "k-ambig-2", "evt-ambig-2", []byte("ambig-2"))
	srv.pushFault(mockSpannerFault{op: "Commit", httpStatus: http.StatusGatewayTimeout, rpcStatus: "DEADLINE_EXCEEDED", message: "deadline"})
	relBefore = trust.releases.Load()
	_, err = sp.Publish(ctx, s, req2)
	if !errors.Is(err, metadata.ErrOutcomeUnknown) || !errors.Is(err, metadata.ErrDeadlineExceeded) {
		t.Fatalf("504 commit: got %v, want ErrOutcomeUnknown+ErrDeadlineExceeded", err)
	}
	if trust.releases.Load() != relBefore {
		t.Fatalf("504 commit released retention: %d->%d", relBefore, trust.releases.Load())
	}
	recovered2, err := sp.Publish(ctx, s, req2)
	if err != nil || recovered2.Event != "evt-ambig-2" {
		t.Fatalf("504 retry recovery failed: %+v err=%v", recovered2, err)
	}
}

func TestSpannerCASRefAndGetRef(t *testing.T) {
	sp, srv, _ := newTestSpanner(t)
	ctx := context.Background()
	s := metadata.Scope{Repository: repoA(), Principal: "principal-ref", Session: "sess-ref"}

	pubReqA := buildSpannerPublishReq(t, s, "pub-a", "evt-a", []byte("a"))
	pubReqB := buildSpannerPublishReq(t, s, "pub-b", "evt-b", []byte("b"))
	if _, err := sp.Publish(ctx, s, pubReqA); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.Publish(ctx, s, pubReqB); err != nil {
		t.Fatal(err)
	}

	// Unpublished target fails ErrFailedPrecondition.
	unpublished := changesetB(t)
	if unpublished == pubReqA.ID || unpublished == pubReqB.ID {
		unpublished = changesetA(t)
	}
	if _, err := sp.CASRef(ctx, s, metadata.RefCAS{
		Name: "refs/main", Expected: metadata.AbsentRef(), Target: unpublished, Mutation: metadata.Mutation{Key: "cas-unpub"},
	}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("unpublished ref target: got %v, want ErrFailedPrecondition", err)
	}

	// Missing ref returns ErrNotFound.
	if _, err := sp.GetRef(ctx, s, "refs/main"); !errors.Is(err, metadata.ErrNotFound) {
		t.Fatalf("missing GetRef: got %v, want ErrNotFound", err)
	}

	// Create absent ref -> generation 0.
	cas0 := metadata.RefCAS{
		Name:     "refs/main",
		Expected: metadata.AbsentRef(),
		Target:   pubReqA.ID,
		Mutation: metadata.Mutation{Key: "cas-0"},
	}
	v0, err := sp.CASRef(ctx, s, cas0)
	if err != nil || v0.Target != pubReqA.ID || v0.Generation != 0 {
		t.Fatalf("create ref: %+v err=%v", v0, err)
	}

	// Advance ref -> generation 1 (with ABORTED retry).
	srv.pushFault(mockSpannerFault{op: "Commit", httpStatus: http.StatusConflict, rpcStatus: "ABORTED", retryDelay: "0.002s"})
	cas1 := metadata.RefCAS{
		Name:     "refs/main",
		Expected: metadata.ExistingRef(v0),
		Target:   pubReqB.ID,
		Mutation: metadata.Mutation{Key: "cas-1"},
	}
	v1, err := sp.CASRef(ctx, s, cas1)
	if err != nil || v1.Target != pubReqB.ID || v1.Generation != 1 {
		t.Fatalf("update ref: %+v err=%v", v1, err)
	}

	// No-op target update still advances generation -> 2.
	v2, err := sp.CASRef(ctx, s, metadata.RefCAS{
		Name:     "refs/main",
		Expected: metadata.ExistingRef(v1),
		Target:   pubReqB.ID,
		Mutation: metadata.Mutation{Key: "cas-2"},
	})
	if err != nil || v2.Target != pubReqB.ID || v2.Generation != 2 {
		t.Fatalf("noop ref update: %+v err=%v", v2, err)
	}

	// Replay original cas0 AFTER later updates returns original v0!
	replayed0, err := sp.CASRef(ctx, s, cas0)
	if err != nil || replayed0 != v0 {
		t.Fatalf("replay cas0 after updates: got %+v err=%v want %+v", replayed0, err, v0)
	}

	// Same key with changed target or expected fails ErrConflict.
	badCas0 := cas0
	badCas0.Target = pubReqB.ID
	if _, err := sp.CASRef(ctx, s, badCas0); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("same key diff target: got %v, want ErrConflict", err)
	}

	// Stale expectation fails ErrConflict.
	if _, err := sp.CASRef(ctx, s, metadata.RefCAS{
		Name: "refs/main", Expected: metadata.ExistingRef(v0), Target: pubReqA.ID, Mutation: metadata.Mutation{Key: "cas-stale"},
	}); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("stale CAS: got %v, want ErrConflict", err)
	}

	gotRef, err := sp.GetRef(ctx, s, "refs/main")
	if err != nil || gotRef != v2 {
		t.Fatalf("GetRef: %+v err=%v", gotRef, err)
	}

	// MaxUint64 generation boundary via stored U64BE row -> ErrResourceExhausted.
	refKey, _ := metadata.SpannerRefKey(s.Repository, "refs/max")
	cols, _ := refKey.Columns()
	rawB, _ := pubReqB.ID.TypedID().MarshalBinary()
	var maxGen [8]byte
	binary.BigEndian.PutUint64(maxGen[:], math.MaxUint64)
	srv.mu.Lock()
	pk, _ := srv.encodeKeyTuple(srv.schema["Refs"].PrimaryKey, map[string]any{
		"Route":      base64.StdEncoding.EncodeToString(cols[0].Bytes),
		"Repository": base64.StdEncoding.EncodeToString(cols[1].Bytes),
		"Name":       base64.StdEncoding.EncodeToString(cols[2].Bytes),
	})
	srv.tables["Refs"][pk] = mockSpannerRow{cols: map[string]any{
		"Route":      base64.StdEncoding.EncodeToString(cols[0].Bytes),
		"Repository": base64.StdEncoding.EncodeToString(cols[1].Bytes),
		"Name":       base64.StdEncoding.EncodeToString(cols[2].Bytes),
		"Target":     base64.StdEncoding.EncodeToString(rawB),
		"Generation": base64.StdEncoding.EncodeToString(maxGen[:]),
	}}
	srv.mu.Unlock()
	if _, err := sp.CASRef(ctx, s, metadata.RefCAS{
		Name:     "refs/max",
		Expected: metadata.ExistingRef(metadata.RefValue{Target: pubReqB.ID, Generation: math.MaxUint64}),
		Target:   pubReqA.ID,
		Mutation: metadata.Mutation{Key: "cas-max"},
	}); !errors.Is(err, metadata.ErrResourceExhausted) {
		t.Fatalf("MaxUint64 ref overflow: got %v, want ErrResourceExhausted", err)
	}
}

func TestSpannerPutDerivedQuarantineAndGetDerived(t *testing.T) {
	sp, srv, trust := newTestSpanner(t)
	ctx := context.Background()
	s := metadata.Scope{Repository: repoA(), Principal: "principal-drv", Session: "sess-drv"}

	reqRoot := buildSpannerPublishReq(t, s, "drv-pub-root", "drv-evt-root", []byte("drv-root"))
	reqChild := buildSpannerPublishReq(t, s, "drv-pub-child", "drv-evt-child", []byte("drv-child"), reqRoot.ID)
	if _, err := sp.Publish(ctx, s, reqRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.Publish(ctx, s, reqChild); err != nil {
		t.Fatal(err)
	}

	valA := treeValue(t, "43545000000101120fd69aec6d6bc30c93019e2849ab05d1245e26985f70fc07ee6daa41ae4028")
	valB := treeValue(t, "435450000001011111111111111111111111111111111111111111111111111111111111111111")

	// Unpublished source changeset fails ErrFailedPrecondition.
	unpubID := changesetA(t)
	if unpubID == reqRoot.ID || unpubID == reqChild.ID {
		unpubID = changesetB(t)
	}
	if _, err := sp.PutDerived(ctx, s, metadata.DerivedWrite{
		Result: metadata.DerivedResult{
			Identity: metadata.DerivedIdentity{Repository: s.Repository, Changeset: unpubID, Kind: "tree-index", Version: 1},
			Value:    valA,
		},
	}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("unpublished source derived write: got %v", err)
	}

	// Missing parent derived result fails ErrFailedPrecondition.
	rootDerived := metadata.DerivedWrite{
		Result: metadata.DerivedResult{
			Identity: metadata.DerivedIdentity{Repository: s.Repository, Changeset: reqRoot.ID, Kind: "tree-index", Version: 1},
			Value:    valA,
		},
	}
	childDerived := metadata.DerivedWrite{
		Result: metadata.DerivedResult{
			Identity: metadata.DerivedIdentity{Repository: s.Repository, Changeset: reqChild.ID, Kind: "tree-index", Version: 1},
			Value:    valB,
		},
		Parents: []metadata.DerivedResult{rootDerived.Result},
	}
	if _, err := sp.PutDerived(ctx, s, childDerived); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("missing derived parent: got %v", err)
	}

	// Put root derived with ABORTED retry -> succeeds and transfers retention once.
	xferBefore := trust.transfers.Load()
	srv.pushFault(mockSpannerFault{op: "Commit", httpStatus: http.StatusConflict, rpcStatus: "ABORTED", retryDelay: "0.002s"})
	if got, err := sp.PutDerived(ctx, s, rootDerived); err != nil || got != rootDerived.Result {
		t.Fatalf("root PutDerived: %+v err=%v", got, err)
	}
	if trust.transfers.Load() != xferBefore+1 {
		t.Fatalf("PutDerived transfer count wrong: %d -> %d", xferBefore, trust.transfers.Load())
	}

	// Put child derived succeeds.
	if got, err := sp.PutDerived(ctx, s, childDerived); err != nil || got != childDerived.Result {
		t.Fatalf("child PutDerived: %+v err=%v", got, err)
	}

	// Exact replay of child derived is idempotent and releases unused retention.
	relBefore := trust.releases.Load()
	if got, err := sp.PutDerived(ctx, s, childDerived); err != nil || got != childDerived.Result {
		t.Fatalf("replay PutDerived: %+v err=%v", got, err)
	}
	if trust.releases.Load() != relBefore+1 {
		t.Fatalf("replay PutDerived leaked retention: %d -> %d", relBefore, trust.releases.Load())
	}

	// Output disagreement on same key quarantines mapping, preserves evidence, returns ErrCorruptData,
	// and prevents GetDerived from serving it!
	disagree := childDerived
	disagree.Result.Value = valA
	if _, err := sp.PutDerived(ctx, s, disagree); !errors.Is(err, metadata.ErrCorruptData) {
		t.Fatalf("disagreeing PutDerived: got %v, want ErrCorruptData", err)
	}
	trust.mu.Lock()
	qLen := len(trust.quarantined)
	trust.mu.Unlock()
	if qLen != 1 {
		t.Fatalf("expected 1 quarantine evidence record, got %d", qLen)
	}
	if _, err := sp.GetDerived(ctx, s, childDerived.Result.Identity); !errors.Is(err, metadata.ErrCorruptData) {
		t.Fatalf("quarantined GetDerived served data: %v", err)
	}
	if got, err := sp.GetDerived(ctx, s, rootDerived.Result.Identity); err != nil || got != rootDerived.Result {
		t.Fatalf("non-quarantined GetDerived failed: %+v err=%v", got, err)
	}
}

func TestSpannerOutboxListPaginationAndAck(t *testing.T) {
	sp, _, _ := newTestSpanner(t)
	ctx := context.Background()
	s := metadata.Scope{Repository: repoA(), Principal: "principal-outbox", Session: "sess-outbox"}
	otherScope := metadata.Scope{Repository: [16]byte{0x99}, Principal: "principal-outbox", Session: "sess-outbox"}

	// Publish 10 events in repoA and 2 in otherRepo.
	published := make(map[metadata.EventID]metadata.Publication)
	for i := 0; i < 10; i++ {
		req := buildSpannerPublishReq(t, s, fmt.Sprintf("k-%d", i), metadata.EventID(fmt.Sprintf("evt-%02d", i)), []byte(fmt.Sprintf("msg-%d", i)))
		pub, err := sp.Publish(ctx, s, req)
		if err != nil {
			t.Fatal(err)
		}
		published[pub.Event] = pub
	}
	for i := 0; i < 2; i++ {
		req := buildSpannerPublishReq(t, otherScope, fmt.Sprintf("ok-%d", i), metadata.EventID(fmt.Sprintf("other-evt-%02d", i)), []byte(fmt.Sprintf("omsg-%d", i)))
		if _, err := sp.Publish(ctx, otherScope, req); err != nil {
			t.Fatal(err)
		}
	}

	// Paginate with Limit=3 across the 256 shards.
	var seen []metadata.EventID
	cursor := ""
	pages := 0
	for {
		page, err := sp.ListOutbox(ctx, s, metadata.OutboxQuery{Cursor: cursor, Limit: 3})
		if err != nil {
			t.Fatalf("ListOutbox page %d failed: %v", pages, err)
		}
		pages++
		for _, item := range page.Items {
			if item.ID != item.Publication.Event || item.Publication != published[item.ID] {
				t.Fatalf("unexpected outbox item: %+v", item)
			}
			seen = append(seen, item.ID)
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
		if pages > 10 {
			t.Fatal("pagination did not terminate")
		}
	}
	if len(seen) != 10 {
		t.Fatalf("paginated count = %d, want 10 (seen=%v)", len(seen), seen)
	}
	slices.Sort(seen)
	for i := 0; i < 10; i++ {
		if seen[i] != metadata.EventID(fmt.Sprintf("evt-%02d", i)) {
			t.Fatalf("missing or duplicate outbox item at %d: %v", i, seen)
		}
	}

	// Cross-repo or malformed cursor rejected.
	page1, err := sp.ListOutbox(ctx, s, metadata.OutboxQuery{Limit: 3})
	if err != nil || page1.NextCursor == "" {
		t.Fatalf("page1: %+v %v", page1, err)
	}
	if _, err := sp.ListOutbox(ctx, otherScope, metadata.OutboxQuery{Cursor: page1.NextCursor, Limit: 3}); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("cross-repo cursor accepted: %v", err)
	}
	if _, err := sp.ListOutbox(ctx, s, metadata.OutboxQuery{Cursor: "!!!bad!!!", Limit: 3}); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("malformed cursor accepted: %v", err)
	}

	// Ack evt-00 twice (idempotent), verify omitted from ListOutbox, and verify
	// EventBinding + Publication + MutationResults remain permanently intact!
	if err := sp.AckOutbox(ctx, s, "evt-00"); err != nil {
		t.Fatal(err)
	}
	if err := sp.AckOutbox(ctx, s, "evt-00"); err != nil {
		t.Fatalf("idempotent AckOutbox failed: %v", err)
	}
	afterAck, err := sp.ListOutbox(ctx, s, metadata.OutboxQuery{Limit: 20})
	if err != nil || len(afterAck.Items) != 9 {
		t.Fatalf("after ack count = %d err=%v", len(afterAck.Items), err)
	}
	for _, it := range afterAck.Items {
		if it.ID == "evt-00" {
			t.Fatal("acked event still returned by ListOutbox")
		}
	}
	if _, err := sp.GetPublication(ctx, s, published["evt-00"].Changeset); err != nil {
		t.Fatalf("AckOutbox erased publication: %v", err)
	}
	if _, err := sp.GetPublicationStatus(ctx, s, "k-0"); err != nil {
		t.Fatalf("AckOutbox erased mutation result: %v", err)
	}
	reuseAckedEvt := buildSpannerPublishReq(t, s, "k-reuse-acked", "evt-00", []byte("new-content"))
	if _, err := sp.Publish(ctx, s, reuseAckedEvt); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("AckOutbox released permanent EventBinding: got %v, want ErrConflict", err)
	}
	if err := sp.AckOutbox(ctx, s, "missing-evt"); !errors.Is(err, metadata.ErrNotFound) {
		t.Fatalf("missing AckOutbox: got %v, want ErrNotFound", err)
	}
}

func TestSpannerConcurrencyAndAdmissionBounds(t *testing.T) {
	sp, srv, trust := newTestSpanner(t)
	ctx := context.Background()
	s := metadata.Scope{Repository: [16]byte{0x09}, Principal: "principal-conc", Session: "sess-conc"}

	// Concurrent duplicate content under distinct keys.
	reqA := buildSpannerPublishReq(t, s, "conc-1", "ce-1", []byte("concurrent-same"))
	reqB := buildSpannerPublishReq(t, s, "conc-2", "ce-2", []byte("concurrent-same"))
	var wg sync.WaitGroup
	wg.Add(2)
	pubs := make([]metadata.Publication, 2)
	errs := make([]error, 2)
	go func() { defer wg.Done(); pubs[0], errs[0] = sp.Publish(ctx, s, reqA) }()
	go func() { defer wg.Done(); pubs[1], errs[1] = sp.Publish(ctx, s, reqB) }()
	wg.Wait()
	if errs[0] != nil || errs[1] != nil || pubs[0] != pubs[1] || pubs[0].ID == "" {
		t.Fatalf("concurrent duplicate content: pubs=%+v errs=%v", pubs, errs)
	}
	if srv.rowCount("Publications") != 1 || srv.rowCount("Outbox") != 1 || srv.rowCount("MutationResults") != 2 {
		t.Fatalf("unexpected row counts: pubs=%d outbox=%d mut=%d", srv.rowCount("Publications"), srv.rowCount("Outbox"), srv.rowCount("MutationResults"))
	}
	if trust.transfers.Load() != 1 || trust.releases.Load() != 1 {
		t.Fatalf("concurrent duplicate content retention wrong: xfer=%d rel=%d", trust.transfers.Load(), trust.releases.Load())
	}

	// Admission bounds: oversized keys, invalid query limits, empty principal, nil ctx.
	if _, err := sp.ListOutbox(ctx, s, metadata.OutboxQuery{Limit: 0}); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("Limit 0: %v", err)
	}
	if _, err := sp.ListOutbox(ctx, s, metadata.OutboxQuery{Limit: 257}); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("Limit 257: %v", err)
	}
	if _, err := sp.GetRef(ctx, s, strings.Repeat("r", metadata.SpannerMaxRefBytes+1)); !errors.Is(err, metadata.ErrResourceExhausted) {
		t.Fatalf("oversized ref name: %v", err)
	}
	if _, err := sp.GetPublication(nil, s, reqA.ID); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("nil ctx: %v", err)
	}
	if _, err := sp.GetPublication(ctx, metadata.Scope{Repository: s.Repository}, reqA.ID); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("empty principal: %v", err)
	}
}

func TestSpannerAmbiguousCommitCASDerivedAndAck(t *testing.T) {
	sp, srv, trust := newTestSpanner(t)
	ctx := context.Background()
	s := metadata.Scope{Repository: repoA(), Principal: "principal-ambig2", Session: "sess-ambig2"}

	req := buildSpannerPublishReq(t, s, "ambig-pub", "ambig-evt", []byte("ambig-data"))
	pub, err := sp.Publish(ctx, s, req)
	if err != nil {
		t.Fatal(err)
	}

	// CASRef ambiguous commit (committed on server before HTTP 503): returns ErrOutcomeUnknown,
	// retry recovers exact committed RefValue even if a second CAS advances it later.
	cas := metadata.RefCAS{
		Name:     "refs/ambig",
		Expected: metadata.AbsentRef(),
		Target:   pub.Changeset,
		Mutation: metadata.Mutation{Key: "cas-ambig-k"},
	}
	srv.pushFault(mockSpannerFault{op: "Commit", httpStatus: http.StatusServiceUnavailable, rpcStatus: "UNAVAILABLE", commitFirst: true})
	if _, err := sp.CASRef(ctx, s, cas); !errors.Is(err, metadata.ErrOutcomeUnknown) {
		t.Fatalf("ambiguous CASRef: got %v, want ErrOutcomeUnknown", err)
	}
	recoveredRef, err := sp.CASRef(ctx, s, cas)
	if err != nil || recoveredRef.Target != pub.Changeset || recoveredRef.Generation != 0 {
		t.Fatalf("CASRef recovery failed: %+v err=%v", recoveredRef, err)
	}

	// PutDerived ambiguous commit (committed on server before EOF): returns ErrOutcomeUnknown,
	// retention NOT released, retry returns DerivedResult cleanly.
	val := treeValue(t, "43545000000101120fd69aec6d6bc30c93019e2849ab05d1245e26985f70fc07ee6daa41ae4028")
	dw := metadata.DerivedWrite{
		Result: metadata.DerivedResult{
			Identity: metadata.DerivedIdentity{Repository: s.Repository, Changeset: pub.Changeset, Kind: "tree-index", Version: 1},
			Value:    val,
		},
	}
	srv.pushFault(mockSpannerFault{op: "Commit", dropConn: true, commitFirst: true})
	relBefore := trust.releases.Load()
	xferBefore := trust.transfers.Load()
	if _, err := sp.PutDerived(ctx, s, dw); !errors.Is(err, metadata.ErrOutcomeUnknown) {
		t.Fatalf("ambiguous PutDerived: got %v, want ErrOutcomeUnknown", err)
	}
	if trust.releases.Load() != relBefore || trust.transfers.Load() != xferBefore {
		t.Fatalf("ambiguous PutDerived modified retention: rel=%d->%d xfer=%d->%d", relBefore, trust.releases.Load(), xferBefore, trust.transfers.Load())
	}
	recoveredDrv, err := sp.PutDerived(ctx, s, dw)
	if err != nil || recoveredDrv != dw.Result {
		t.Fatalf("PutDerived recovery failed: %+v err=%v", recoveredDrv, err)
	}

	// AckOutbox ambiguous commit (504 before commit): returns ErrOutcomeUnknown+ErrDeadlineExceeded,
	// retry acknowledges cleanly.
	srv.pushFault(mockSpannerFault{op: "Commit", httpStatus: http.StatusGatewayTimeout, rpcStatus: "DEADLINE_EXCEEDED"})
	if err := sp.AckOutbox(ctx, s, pub.Event); !errors.Is(err, metadata.ErrOutcomeUnknown) || !errors.Is(err, metadata.ErrDeadlineExceeded) {
		t.Fatalf("ambiguous AckOutbox: got %v", err)
	}
	if err := sp.AckOutbox(ctx, s, pub.Event); err != nil {
		t.Fatalf("AckOutbox recovery failed: %v", err)
	}
}

func TestSpannerDerivedParentOrderQuarantineAndRevocation(t *testing.T) {
	sp, _, trust := newTestSpanner(t)
	ctx := context.Background()
	s := metadata.Scope{Repository: repoA(), Principal: "principal-ord", Session: "sess-ord"}

	req1 := buildSpannerPublishReq(t, s, "ord-p1", "ord-e1", []byte("ord-1"))
	req2 := buildSpannerPublishReq(t, s, "ord-p2", "ord-e2", []byte("ord-2"), req1.ID)
	if _, err := sp.Publish(ctx, s, req1); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.Publish(ctx, s, req2); err != nil {
		t.Fatal(err)
	}

	valA := treeValue(t, "43545000000101120fd69aec6d6bc30c93019e2849ab05d1245e26985f70fc07ee6daa41ae4028")
	valB := treeValue(t, "435450000001011111111111111111111111111111111111111111111111111111111111111111")

	pA := metadata.DerivedResult{
		Identity: metadata.DerivedIdentity{Repository: s.Repository, Changeset: req1.ID, Kind: "idx-a", Version: 1},
		Value:    valA,
	}
	pB := metadata.DerivedResult{
		Identity: metadata.DerivedIdentity{Repository: s.Repository, Changeset: req1.ID, Kind: "idx-b", Version: 2},
		Value:    valB,
	}
	if _, err := sp.PutDerived(ctx, s, metadata.DerivedWrite{Result: pA}); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.PutDerived(ctx, s, metadata.DerivedWrite{Result: pB}); err != nil {
		t.Fatal(err)
	}

	// Duplicate parent identity with conflicting values rejected before transaction.
	if _, err := sp.PutDerived(ctx, s, metadata.DerivedWrite{
		Result:  metadata.DerivedResult{Identity: metadata.DerivedIdentity{Repository: s.Repository, Changeset: req2.ID, Kind: "bad-dup", Version: 1}, Value: valA},
		Parents: []metadata.DerivedResult{pA, {Identity: pA.Identity, Value: valB}},
	}); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("conflicting duplicate parents accepted: %v", err)
	}

	childID := metadata.DerivedIdentity{Repository: s.Repository, Changeset: req2.ID, Kind: "ordered-idx", Version: 1}
	ordered := metadata.DerivedWrite{
		Result:  metadata.DerivedResult{Identity: childID, Value: valA},
		Parents: []metadata.DerivedResult{pA, pB},
	}
	if _, err := sp.PutDerived(ctx, s, ordered); err != nil {
		t.Fatal(err)
	}

	// Same output Value, reordered Parents -> ErrCorruptData + quarantined!
	reordered := ordered
	reordered.Parents = []metadata.DerivedResult{pB, pA}
	if _, err := sp.PutDerived(ctx, s, reordered); !errors.Is(err, metadata.ErrCorruptData) {
		t.Fatalf("reordered parents: got %v, want ErrCorruptData", err)
	}
	if _, err := sp.GetDerived(ctx, s, childID); !errors.Is(err, metadata.ErrCorruptData) {
		t.Fatalf("quarantined GetDerived served data: %v", err)
	}

	// Recheck revocation hides existence across GetRef, GetDerived, AckOutbox, ListOutbox.
	trust.mu.Lock()
	trust.denyRecheck = true
	trust.mu.Unlock()
	if _, err := sp.GetRef(ctx, s, "missing-ref"); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("revoked GetRef leaked NotFound: %v", err)
	}
	if _, err := sp.GetDerived(ctx, s, pA.Identity); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("revoked GetDerived: %v", err)
	}
	if _, err := sp.ListOutbox(ctx, s, metadata.OutboxQuery{Limit: 10}); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("revoked ListOutbox: %v", err)
	}
	if err := sp.AckOutbox(ctx, s, "missing-evt"); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("revoked AckOutbox leaked NotFound: %v", err)
	}
}

func TestSpannerTransferFailureCorruptDataAndSlotExhaustion(t *testing.T) {
	const db = "projects/p1/instances/i1/databases/d1"
	srv := newMockSpannerServer(db)
	blockCh := make(chan struct{})
	enteredCh := make(chan struct{})
	var enteredOnce sync.Once
	var blocking atomic.Bool
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if blocking.Load() && strings.HasSuffix(r.URL.Path, ":read") {
			enteredOnce.Do(func() { close(enteredCh) })
			<-blockCh
		}
		srv.ServeHTTP(w, r)
	})
	httpSrv := httptest.NewServer(wrapped)
	defer httpSrv.Close()

	trust := &spannerTestTrust{}
	sp, err := metadata.OpenSpanner(context.Background(), metadata.SpannerConfig{
		Database:         db,
		Endpoint:         httpSrv.URL,
		Auth:             trust,
		Preflight:        trust,
		MaxConcurrentOps: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()

	ctx := context.Background()
	s := metadata.Scope{Repository: repoA(), Principal: "p-slot", Session: "s-slot"}

	// Transfer failure after Commit does not release retention and returns ErrUnavailable.
	trust.mu.Lock()
	trust.failTransfer = metadata.ErrUnavailable
	trust.mu.Unlock()
	req := buildSpannerPublishReq(t, s, "k-xfer-fail", "e-xfer-fail", []byte("xfer"))
	relBefore := trust.releases.Load()
	if _, err := sp.Publish(ctx, s, req); !errors.Is(err, metadata.ErrUnavailable) {
		t.Fatalf("transfer failure: got %v, want ErrUnavailable", err)
	}
	if trust.releases.Load() != relBefore {
		t.Fatalf("post-commit transfer failure released retention")
	}
	trust.mu.Lock()
	trust.failTransfer = nil
	trust.mu.Unlock()
	// Idempotent retry succeeds cleanly.
	if _, err := sp.Publish(ctx, s, req); err != nil {
		t.Fatalf("retry after transfer failure failed: %v", err)
	}

	// Corrupt MutationResults row causes GetPublicationStatus to fail ErrCorruptData.
	mutKey, _ := metadata.SpannerMutationKey(s.Repository, s.Principal, metadata.SpannerPublish, "corrupt-mut")
	mCols, _ := mutKey.Columns()
	srv.mu.Lock()
	mpk, _ := srv.encodeKeyTuple(srv.schema["MutationResults"].PrimaryKey, map[string]any{
		"Route":      base64.StdEncoding.EncodeToString(mCols[0].Bytes),
		"Repository": base64.StdEncoding.EncodeToString(mCols[1].Bytes),
		"Principal":  base64.StdEncoding.EncodeToString(mCols[2].Bytes),
		"Operation":  base64.StdEncoding.EncodeToString(mCols[3].Bytes),
		"Mutation":   base64.StdEncoding.EncodeToString(mCols[4].Bytes),
	})
	srv.tables["MutationResults"][mpk] = mockSpannerRow{cols: map[string]any{
		"Route":         base64.StdEncoding.EncodeToString(mCols[0].Bytes),
		"Repository":    base64.StdEncoding.EncodeToString(mCols[1].Bytes),
		"Principal":     base64.StdEncoding.EncodeToString(mCols[2].Bytes),
		"Operation":     base64.StdEncoding.EncodeToString(mCols[3].Bytes),
		"Mutation":      base64.StdEncoding.EncodeToString(mCols[4].Bytes),
		"RequestDigest": base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"Result":        base64.StdEncoding.EncodeToString([]byte("corrupt")),
		"ExpiresAt":     "0",
	}}
	srv.mu.Unlock()
	if _, err := sp.GetPublicationStatus(ctx, s, "corrupt-mut"); !errors.Is(err, metadata.ErrCorruptData) {
		t.Fatalf("corrupt MutationResults: got %v, want ErrCorruptData", err)
	}

	// Concurrency slot exhaustion: 1 in-flight op causes 2nd op to fail ErrResourceExhausted.
	blocking.Store(true)
	done := make(chan error, 1)
	go func() {
		_, e := sp.GetRef(ctx, s, "refs/blocked")
		done <- e
	}()
	select {
	case <-enteredCh:
	case <-time.After(2 * time.Second):
		close(blockCh)
		t.Fatal("blocked op did not reach :read")
	}
	if _, err := sp.GetRef(ctx, s, "refs/second"); !errors.Is(err, metadata.ErrResourceExhausted) {
		close(blockCh)
		t.Fatalf("slot exhaustion: got %v, want ErrResourceExhausted", err)
	}
	close(blockCh)
	blocking.Store(false)
	if e := <-done; !errors.Is(e, metadata.ErrNotFound) {
		t.Fatalf("first blocked op: got %v, want ErrNotFound", e)
	}
}
