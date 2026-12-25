package metadata

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"canopy.local/canopy/internal/model"
)

const (
	spannerDefaultEndpoint              = "https://spanner.googleapis.com"
	spannerDefaultMaxRetries            = 8
	spannerMaxAllowedRetries            = 32
	spannerDefaultInitialBackoff        = 25 * time.Millisecond
	spannerDefaultMaxBackoff            = 2 * time.Second
	spannerDefaultMaxConcurrentOps      = 32
	spannerMaxConcurrentOps             = 256
	spannerDefaultSessionPoolSize       = 8
	spannerMaxSessionPoolSize           = 64
	spannerDefaultRetryWindow           = 7 * 24 * time.Hour
	spannerMaxResponseBytes             = 4 << 20
	spannerMaxDatabaseBytes             = 512
	spannerMaxQuarantineEntries         = 4096
	spannerRefResultVersion        byte = 1
	spannerOutboxCursorVer         byte = 1
	spannerMaxCursorBytes               = 256
)

// SpannerAuthorization enforces authenticated principal, session, repository,
// and current policy checks before lookup/mutation and immediately before
// commit or result disclosure.
type SpannerAuthorization interface {
	Authorize(ctx context.Context, scope Scope, op string) error
	Recheck(ctx context.Context, scope Scope, op string) error
}

// SpannerIntentAuthorization is an optional extension of SpannerAuthorization
// for services that also bind canonical OperationIntents on Spanner operations.
type SpannerIntentAuthorization interface {
	SpannerAuthorization
	AuthorizeIntent(ctx context.Context, scope Scope, intent OperationIntent) error
	RecheckIntent(ctx context.Context, scope Scope, intent OperationIntent) error
	FinalizeIntent(ctx context.Context, scope Scope, intent OperationIntent) error
}

// SpannerPreflight verifies canonical bytes/digests, durable blobs/trees, and
// derived output graphs outside the Spanner transaction, returning a durable
// retention reservation protecting objects through commit.
type SpannerPreflight interface {
	Publication(ctx context.Context, scope Scope, req PublishRequest) (SpannerRetention, error)
	Derived(ctx context.Context, scope Scope, write DerivedWrite) (SpannerRetention, error)
}

// SpannerRetention manages durable object retention across preflight, commit,
// and rollback. Transfer is invoked only once after Spanner Commit succeeds, so
// ABORTED retries never perform unsafe external side effects. Release is never
// called after an ambiguous commit (ErrOutcomeUnknown).
type SpannerRetention interface {
	Transfer(ctx context.Context) error
	Release(ctx context.Context) error
}

// SpannerTokenProvider supplies OAuth2 bearer access tokens for Cloud Spanner.
type SpannerTokenProvider interface {
	Token(ctx context.Context) (string, error)
}

// SpannerQuarantineEvidence preserves conflicting candidates observed on a
// DerivedMappings key so neither is overwritten or served.
type SpannerQuarantineEvidence struct {
	Identity   DerivedIdentity
	Stored     DerivedWrite
	Incoming   DerivedWrite
	ObservedAt time.Time
}

// SpannerQuarantineSink receives protected evidence when PutDerived detects a
// same-key output or parent disagreement.
type SpannerQuarantineSink interface {
	QuarantineDerived(evidence SpannerQuarantineEvidence)
}

// StaticSpannerTokenProvider supplies a fixed bearer token (primarily for tests
// or externally managed short-lived tokens).
type StaticSpannerTokenProvider struct {
	token string
}

// NewStaticSpannerTokenProvider validates and wraps a static bearer token.
func NewStaticSpannerTokenProvider(token string) (*StaticSpannerTokenProvider, error) {
	if err := validateBearerToken(token); err != nil {
		return nil, err
	}
	return &StaticSpannerTokenProvider{token: token}, nil
}

func (p *StaticSpannerTokenProvider) Token(ctx context.Context) (string, error) {
	if ctx == nil {
		return "", ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := validateBearerToken(p.token); err != nil {
		return "", err
	}
	return p.token, nil
}

// ServiceAccountTokenConfig configures a pure-stdlib RS256 OAuth2 JWT-bearer
// token provider for Google Cloud Spanner service account credentials.
type ServiceAccountTokenConfig struct {
	ClientEmail   string
	PrivateKeyPEM []byte
	TokenURI      string
	Scopes        []string
	HTTPClient    *http.Client
}

// ServiceAccountTokenProvider exchanges RS256-signed JWT assertions for OAuth2
// bearer tokens and caches them safely until shortly before expiry.
type ServiceAccountTokenProvider struct {
	email      string
	key        *rsa.PrivateKey
	tokenURI   string
	scopes     string
	httpClient *http.Client

	mu        sync.Mutex
	cached    string
	expiresAt time.Time
}

// NewServiceAccountTokenProvider validates service account credentials without
// retaining raw PEM secrets beyond the parsed RSA private key.
func NewServiceAccountTokenProvider(cfg ServiceAccountTokenConfig) (*ServiceAccountTokenProvider, error) {
	if strings.TrimSpace(cfg.ClientEmail) == "" || len(cfg.PrivateKeyPEM) == 0 {
		return nil, ErrInvalidArgument
	}
	tokenURI := strings.TrimSpace(cfg.TokenURI)
	if tokenURI == "" {
		tokenURI = "https://oauth2.googleapis.com/token"
	}
	parsedURI, err := url.Parse(tokenURI)
	if err != nil || (parsedURI.Scheme != "https" && parsedURI.Scheme != "http") || parsedURI.Host == "" {
		return nil, ErrInvalidArgument
	}
	block, _ := pem.Decode(cfg.PrivateKeyPEM)
	if block == nil {
		return nil, ErrInvalidArgument
	}
	var rsaKey *rsa.PrivateKey
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, ErrInvalidArgument
		}
		rsaKey = rk
	} else if rk, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		rsaKey = rk
	} else {
		return nil, ErrInvalidArgument
	}
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{"https://www.googleapis.com/auth/spanner.data"}
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &ServiceAccountTokenProvider{
		email:      cfg.ClientEmail,
		key:        rsaKey,
		tokenURI:   tokenURI,
		scopes:     strings.Join(scopes, " "),
		httpClient: client,
	}, nil
}

func (p *ServiceAccountTokenProvider) Token(ctx context.Context) (string, error) {
	if ctx == nil {
		return "", ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.cached != "" && now.Add(60*time.Second).Before(p.expiresAt) {
		return p.cached, nil
	}
	assertion, err := p.signJWT(now)
	if err != nil {
		return "", ErrUnauthenticated
	}
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	form.Set("assertion", assertion)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", ErrUnauthenticated
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", ErrUnavailable
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", ErrUnavailable
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode >= 500 {
			return "", ErrUnavailable
		}
		return "", ErrUnauthenticated
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", ErrUnauthenticated
	}
	if err := validateBearerToken(parsed.AccessToken); err != nil {
		return "", ErrUnauthenticated
	}
	ttl := time.Duration(parsed.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = time.Hour
	}
	p.cached = parsed.AccessToken
	p.expiresAt = now.Add(ttl)
	return p.cached, nil
}

func (p *ServiceAccountTokenProvider) signJWT(now time.Time) (string, error) {
	headerBytes, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}{Alg: "RS256", Typ: "JWT"})
	if err != nil {
		return "", err
	}
	claimsBytes, err := json.Marshal(struct {
		Iss   string `json:"iss"`
		Scope string `json:"scope"`
		Aud   string `json:"aud"`
		Iat   int64  `json:"iat"`
		Exp   int64  `json:"exp"`
	}{
		Iss:   p.email,
		Scope: p.scopes,
		Aud:   p.tokenURI,
		Iat:   now.Unix(),
		Exp:   now.Add(time.Hour).Unix(),
	})
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." + base64.RawURLEncoding.EncodeToString(claimsBytes)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func validateBearerToken(tok string) error {
	if tok == "" || len(tok) > 16384 {
		return ErrUnauthenticated
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] <= 0x20 || tok[i] == 0x7f {
			return ErrUnauthenticated
		}
	}
	return nil
}

// SpannerConfig configures the Cloud Spanner v1 metadata Port adapter.
type SpannerConfig struct {
	Database         string
	Endpoint         string
	TokenProvider    SpannerTokenProvider
	HTTPClient       *http.Client
	Auth             SpannerAuthorization
	Preflight        SpannerPreflight
	Quarantine       SpannerQuarantineSink
	MaxRetries       int
	InitialBackoff   time.Duration
	MaxBackoff       time.Duration
	MaxConcurrentOps int
	SessionPoolSize  int
	RetryWindow      time.Duration
}

// Spanner implements metadata.Port over SpannerSchema() using the Cloud Spanner
// v1 REST/JSON wire protocol.
type Spanner struct {
	database       string
	endpoint       string
	requireToken   bool
	tokenProvider  SpannerTokenProvider
	httpClient     *http.Client
	auth           SpannerAuthorization
	preflight      SpannerPreflight
	quarantineSink SpannerQuarantineSink
	maxRetries     int
	initialBackoff time.Duration
	maxBackoff     time.Duration
	retryWindow    time.Duration
	slots          chan struct{}
	closed         atomic.Bool

	sessionMu   sync.Mutex
	sessionPool []string
	maxPool     int

	quarantineMu sync.RWMutex
	quarantined  map[DerivedIdentity]SpannerQuarantineEvidence
}

var _ Port = (*Spanner)(nil)

func validateSpannerDatabasePath(db string) error {
	if db == "" || len(db) > spannerMaxDatabaseBytes || strings.ContainsAny(db, "?#\r\n\t ") {
		return ErrInvalidArgument
	}
	parts := strings.Split(db, "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "instances" || parts[4] != "databases" {
		return ErrInvalidArgument
	}
	for _, idx := range []int{1, 3, 5} {
		if parts[idx] == "" || parts[idx] == "." || parts[idx] == ".." {
			return ErrInvalidArgument
		}
	}
	return nil
}

func resolveSpannerEndpoint(explicit string) (endpoint string, requireToken bool, err error) {
	raw := strings.TrimSpace(explicit)
	fromEmulatorEnv := false
	if raw == "" {
		if emu := strings.TrimSpace(os.Getenv("SPANNER_EMULATOR_HOST")); emu != "" {
			raw = emu
			fromEmulatorEnv = true
		} else {
			raw = spannerDefaultEndpoint
		}
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", false, ErrInvalidArgument
	}
	u.Path = strings.TrimRight(u.Path, "/")
	requireToken = u.Scheme == "https" && !fromEmulatorEnv
	return u.String(), requireToken, nil
}

// OpenSpanner validates configuration and dependencies, verifies Cloud Spanner
// v1 session connectivity, and returns a bounded Port implementation.
func OpenSpanner(ctx context.Context, cfg SpannerConfig) (*Spanner, error) {
	if ctx == nil {
		return nil, ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if nilDependency(cfg.Auth) || nilDependency(cfg.Preflight) {
		return nil, ErrFailedPrecondition
	}
	if err := validateSpannerDatabasePath(cfg.Database); err != nil {
		return nil, err
	}
	endpoint, requireToken, err := resolveSpannerEndpoint(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	if requireToken && nilDependency(cfg.TokenProvider) {
		return nil, ErrFailedPrecondition
	}
	maxRetries := cfg.MaxRetries
	if maxRetries <= 0 {
		maxRetries = spannerDefaultMaxRetries
	} else if maxRetries > spannerMaxAllowedRetries {
		maxRetries = spannerMaxAllowedRetries
	}
	initialBackoff := cfg.InitialBackoff
	if initialBackoff <= 0 {
		initialBackoff = spannerDefaultInitialBackoff
	}
	maxBackoff := cfg.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = spannerDefaultMaxBackoff
	}
	if maxBackoff < initialBackoff {
		maxBackoff = initialBackoff
	}
	maxOps := cfg.MaxConcurrentOps
	if maxOps <= 0 {
		maxOps = spannerDefaultMaxConcurrentOps
	} else if maxOps > spannerMaxConcurrentOps {
		maxOps = spannerMaxConcurrentOps
	}
	poolSize := cfg.SessionPoolSize
	if poolSize <= 0 {
		poolSize = spannerDefaultSessionPoolSize
	} else if poolSize > spannerMaxSessionPoolSize {
		poolSize = spannerMaxSessionPoolSize
	}
	retryWindow := cfg.RetryWindow
	if retryWindow <= 0 {
		retryWindow = spannerDefaultRetryWindow
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	s := &Spanner{
		database:       cfg.Database,
		endpoint:       endpoint,
		requireToken:   requireToken,
		tokenProvider:  cfg.TokenProvider,
		httpClient:     client,
		auth:           cfg.Auth,
		preflight:      cfg.Preflight,
		quarantineSink: cfg.Quarantine,
		maxRetries:     maxRetries,
		initialBackoff: initialBackoff,
		maxBackoff:     maxBackoff,
		retryWindow:    retryWindow,
		slots:          make(chan struct{}, maxOps),
		maxPool:        poolSize,
		quarantined:    make(map[DerivedIdentity]SpannerQuarantineEvidence),
	}
	sess, err := s.createSession(ctx)
	if err != nil {
		return nil, err
	}
	s.releaseSession(sess)
	return s, nil
}

// Close marks the adapter closed and deletes pooled Spanner sessions with a
// bounded cleanup deadline.
func (s *Spanner) Close() error {
	if s == nil {
		return nil
	}
	s.closed.Store(true)
	s.sessionMu.Lock()
	sessions := s.sessionPool
	s.sessionPool = nil
	s.sessionMu.Unlock()
	for _, sess := range sessions {
		delCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.deleteSession(delCtx, sess)
		cancel()
	}
	return nil
}

func (s *Spanner) checkContextAndScope(ctx context.Context, scope Scope) error {
	if ctx == nil {
		return ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil {
		return ErrFailedPrecondition
	}
	if s.closed.Load() {
		return ErrUnavailable
	}
	if len(scope.Principal) == 0 || len(scope.Principal) > SpannerMaxPrincipalBytes {
		return ErrPermissionDenied
	}
	return nil
}

func (s *Spanner) enterSlot() (func(), error) {
	select {
	case s.slots <- struct{}{}:
		return func() { <-s.slots }, nil
	default:
		return nil, ErrResourceExhausted
	}
}

func (s *Spanner) authorize(ctx context.Context, scope Scope, op string, intent *OperationIntent) error {
	if err := s.auth.Authorize(ctx, scope, op); err != nil {
		return err
	}
	if intent != nil {
		if ia, ok := s.auth.(SpannerIntentAuthorization); ok && !nilDependency(ia) {
			if err := ia.AuthorizeIntent(ctx, scope, *intent); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Spanner) recheck(ctx context.Context, scope Scope, op string, intent *OperationIntent, finalize bool) error {
	if err := s.auth.Recheck(ctx, scope, op); err != nil {
		return err
	}
	if intent != nil {
		if ia, ok := s.auth.(SpannerIntentAuthorization); ok && !nilDependency(ia) {
			if err := ia.RecheckIntent(ctx, scope, *intent); err != nil {
				return err
			}
			if finalize {
				if err := ia.FinalizeIntent(ctx, scope, *intent); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// --- Cloud Spanner v1 wire client ---

type spannerSessionResponse struct {
	Name string `json:"name"`
}

type spannerBeginTxRequest struct {
	Options spannerTxOptions `json:"options"`
}

type spannerTxOptions struct {
	ReadWrite *struct{}           `json:"readWrite,omitempty"`
	ReadOnly  *spannerReadOnlyOpt `json:"readOnly,omitempty"`
}

type spannerReadOnlyOpt struct {
	Strong              bool `json:"strong,omitempty"`
	ReturnReadTimestamp bool `json:"returnReadTimestamp,omitempty"`
}

type spannerTxResponse struct {
	ID            string `json:"id"`
	ReadTimestamp string `json:"readTimestamp,omitempty"`
}

type spannerTxSelector struct {
	ID        string            `json:"id,omitempty"`
	SingleUse *spannerTxOptions `json:"singleUse,omitempty"`
}

type spannerKeyRange struct {
	StartClosed []any `json:"startClosed,omitempty"`
	StartOpen   []any `json:"startOpen,omitempty"`
	EndClosed   []any `json:"endClosed,omitempty"`
	EndOpen     []any `json:"endOpen,omitempty"`
}

type spannerKeySet struct {
	Keys   [][]any           `json:"keys,omitempty"`
	Ranges []spannerKeyRange `json:"ranges,omitempty"`
}

type spannerReadRequest struct {
	Transaction spannerTxSelector `json:"transaction"`
	Table       string            `json:"table"`
	Index       string            `json:"index,omitempty"`
	Columns     []string          `json:"columns"`
	KeySet      spannerKeySet     `json:"keySet"`
	Limit       string            `json:"limit,omitempty"`
}

type spannerResultSet struct {
	Metadata struct {
		RowType struct {
			Fields []struct {
				Name string `json:"name"`
				Type struct {
					Code string `json:"code"`
				} `json:"type"`
			} `json:"fields"`
		} `json:"rowType"`
	} `json:"metadata"`
	Rows [][]any `json:"rows"`
}

type spannerWriteMutation struct {
	Table   string   `json:"table"`
	Columns []string `json:"columns"`
	Values  [][]any  `json:"values"`
}

type spannerMutation struct {
	Insert *spannerWriteMutation `json:"insert,omitempty"`
	Update *spannerWriteMutation `json:"update,omitempty"`
}

type spannerCommitRequest struct {
	TransactionID string            `json:"transactionId"`
	Mutations     []spannerMutation `json:"mutations"`
}

type spannerCommitResponse struct {
	CommitTimestamp string `json:"commitTimestamp"`
}

type spannerRollbackRequest struct {
	TransactionID string `json:"transactionId"`
}

type spannerRPCErrorEnvelope struct {
	Error struct {
		Code    int               `json:"code"`
		Message string            `json:"message"`
		Status  string            `json:"status"`
		Details []json.RawMessage `json:"details"`
	} `json:"error"`
}

type spannerRetryInfo struct {
	Type       string `json:"@type"`
	RetryDelay string `json:"retryDelay"`
}

type spannerResourceInfo struct {
	Type         string `json:"@type"`
	ResourceType string `json:"resourceType"`
	ResourceName string `json:"resourceName"`
}

type spannerWireErr struct {
	httpStatus     int
	rpcStatus      string
	retryDelay     time.Duration
	hasRetryDelay  bool
	sessionMissing bool
	schemaMissing  bool
}

func (e *spannerWireErr) Error() string {
	return fmt.Sprintf("spanner wire error (http=%d status=%s)", e.httpStatus, e.rpcStatus)
}

func (s *Spanner) acquireSession(ctx context.Context) (string, error) {
	if s.closed.Load() {
		return "", ErrUnavailable
	}
	s.sessionMu.Lock()
	if n := len(s.sessionPool); n > 0 {
		sess := s.sessionPool[n-1]
		s.sessionPool = s.sessionPool[:n-1]
		s.sessionMu.Unlock()
		return sess, nil
	}
	s.sessionMu.Unlock()
	return s.createSession(ctx)
}

func (s *Spanner) releaseSession(sess string) {
	if sess == "" {
		return
	}
	if s.closed.Load() {
		delCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.deleteSession(delCtx, sess)
		cancel()
		return
	}
	s.sessionMu.Lock()
	if len(s.sessionPool) < s.maxPool {
		s.sessionPool = append(s.sessionPool, sess)
		s.sessionMu.Unlock()
		return
	}
	s.sessionMu.Unlock()
	delCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = s.deleteSession(delCtx, sess)
	cancel()
}

func (s *Spanner) createSession(ctx context.Context) (string, error) {
	var resp spannerSessionResponse
	if err := s.doJSON(ctx, http.MethodPost, "/v1/"+s.database+"/sessions", struct{}{}, &resp, false); err != nil {
		return "", err
	}
	if resp.Name == "" || !strings.HasPrefix(resp.Name, s.database+"/sessions/") {
		return "", ErrUnavailable
	}
	return resp.Name, nil
}

func (s *Spanner) deleteSession(ctx context.Context, sess string) error {
	if sess == "" {
		return nil
	}
	return s.doJSON(ctx, http.MethodDelete, "/v1/"+sess, nil, nil, false)
}

func (s *Spanner) beginTransaction(ctx context.Context, sess string, readWrite bool) (string, error) {
	req := spannerBeginTxRequest{}
	if readWrite {
		req.Options.ReadWrite = &struct{}{}
	} else {
		req.Options.ReadOnly = &spannerReadOnlyOpt{Strong: true, ReturnReadTimestamp: true}
	}
	var resp spannerTxResponse
	if err := s.doJSON(ctx, http.MethodPost, "/v1/"+sess+":beginTransaction", req, &resp, false); err != nil {
		return "", err
	}
	if resp.ID == "" {
		return "", ErrUnavailable
	}
	return resp.ID, nil
}

func (s *Spanner) readRows(ctx context.Context, sess string, req spannerReadRequest) (spannerResultSet, error) {
	var resp spannerResultSet
	if err := s.doJSON(ctx, http.MethodPost, "/v1/"+sess+":read", req, &resp, false); err != nil {
		return spannerResultSet{}, err
	}
	return resp, nil
}

func (s *Spanner) commitTx(ctx context.Context, sess, txID string, mutations []spannerMutation) error {
	req := spannerCommitRequest{TransactionID: txID, Mutations: mutations}
	var resp spannerCommitResponse
	if err := s.doJSON(ctx, http.MethodPost, "/v1/"+sess+":commit", req, &resp, true); err != nil {
		return err
	}
	return nil
}

func (s *Spanner) rollbackTx(sess, txID string) {
	if sess == "" || txID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = s.doJSON(ctx, http.MethodPost, "/v1/"+sess+":rollback", spannerRollbackRequest{TransactionID: txID}, nil, false)
}

func (s *Spanner) doJSON(ctx context.Context, method, path string, reqBody, respBody any, isCommit bool) error {
	if ctx == nil {
		return ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		if isCommit {
			return errors.Join(ErrOutcomeUnknown, err)
		}
		return err
	}
	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return ErrInvalidArgument
		}
		bodyReader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.endpoint+path, bodyReader)
	if err != nil {
		return ErrInvalidArgument
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if !nilDependency(s.tokenProvider) {
		tok, err := s.tokenProvider.Token(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, ErrUnavailable) {
				return ErrUnavailable
			}
			return ErrUnauthenticated
		}
		if err := validateBearerToken(tok); err != nil {
			return ErrUnauthenticated
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	} else if s.requireToken {
		return ErrFailedPrecondition
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			if isCommit {
				return errors.Join(ErrOutcomeUnknown, ctxErr)
			}
			return ctxErr
		}
		if isCommit {
			return errors.Join(ErrOutcomeUnknown, ErrUnavailable)
		}
		return ErrUnavailable
	}
	defer resp.Body.Close()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, spannerMaxResponseBytes+1))
	if err != nil || len(rawResp) > spannerMaxResponseBytes {
		if isCommit {
			return errors.Join(ErrOutcomeUnknown, ErrUnavailable)
		}
		return ErrUnavailable
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseSpannerHTTPError(resp.StatusCode, rawResp, isCommit, ctx)
	}
	if respBody != nil && len(rawResp) > 0 {
		if err := json.Unmarshal(rawResp, respBody); err != nil {
			if isCommit {
				return errors.Join(ErrOutcomeUnknown, ErrUnavailable)
			}
			return ErrUnavailable
		}
	}
	return nil
}

func parseSpannerHTTPError(statusCode int, body []byte, isCommit bool, ctx context.Context) error {
	var env spannerRPCErrorEnvelope
	_ = json.Unmarshal(body, &env)
	status := strings.ToUpper(strings.TrimSpace(env.Error.Status))
	if status == "" {
		switch statusCode {
		case http.StatusBadRequest:
			status = "INVALID_ARGUMENT"
		case http.StatusUnauthorized:
			status = "UNAUTHENTICATED"
		case http.StatusForbidden:
			status = "PERMISSION_DENIED"
		case http.StatusNotFound:
			status = "NOT_FOUND"
		case http.StatusConflict:
			status = "ABORTED"
		case http.StatusPreconditionFailed:
			status = "FAILED_PRECONDITION"
		case http.StatusTooManyRequests:
			status = "RESOURCE_EXHAUSTED"
		case http.StatusGatewayTimeout:
			status = "DEADLINE_EXCEEDED"
		case http.StatusServiceUnavailable:
			status = "UNAVAILABLE"
		case 499:
			status = "CANCELLED"
		default:
			if statusCode >= 500 {
				status = "INTERNAL"
			}
		}
	}

	wire := &spannerWireErr{httpStatus: statusCode, rpcStatus: status}
	for _, rawDetail := range env.Error.Details {
		var meta struct {
			Type string `json:"@type"`
		}
		if json.Unmarshal(rawDetail, &meta) != nil {
			continue
		}
		switch meta.Type {
		case "type.googleapis.com/google.rpc.RetryInfo":
			var ri spannerRetryInfo
			if json.Unmarshal(rawDetail, &ri) == nil && ri.RetryDelay != "" {
				if d, err := time.ParseDuration(ri.RetryDelay); err == nil && d >= 0 {
					wire.retryDelay = d
					wire.hasRetryDelay = true
				}
			}
		case "type.googleapis.com/google.rpc.ResourceInfo":
			var res spannerResourceInfo
			if json.Unmarshal(rawDetail, &res) == nil {
				if strings.Contains(res.ResourceType, "Session") {
					wire.sessionMissing = true
				} else if strings.Contains(res.ResourceType, "Table") || strings.Contains(res.ResourceType, "Database") || strings.Contains(res.ResourceType, "Column") || strings.Contains(res.ResourceType, "Index") {
					wire.schemaMissing = true
				}
			}
		}
	}
	msgLower := strings.ToLower(env.Error.Message)
	if status == "NOT_FOUND" && !wire.sessionMissing && !wire.schemaMissing {
		if strings.Contains(msgLower, "session") {
			wire.sessionMissing = true
		} else if strings.Contains(msgLower, "table") || strings.Contains(msgLower, "database") || strings.Contains(msgLower, "column") || strings.Contains(msgLower, "index") {
			wire.schemaMissing = true
		}
	}

	if status == "ABORTED" || wire.sessionMissing {
		return wire
	}
	switch status {
	case "INVALID_ARGUMENT":
		return ErrInvalidArgument
	case "UNAUTHENTICATED":
		return ErrUnauthenticated
	case "PERMISSION_DENIED":
		return ErrPermissionDenied
	case "NOT_FOUND":
		if wire.schemaMissing {
			return ErrFailedPrecondition
		}
		return ErrNotFound
	case "ALREADY_EXISTS":
		return ErrConflict
	case "FAILED_PRECONDITION":
		return ErrFailedPrecondition
	case "RESOURCE_EXHAUSTED":
		return ErrResourceExhausted
	case "CANCELLED":
		cause := ctx.Err()
		if cause == nil {
			cause = context.Canceled
		}
		if isCommit {
			return errors.Join(ErrOutcomeUnknown, cause)
		}
		return cause
	case "DEADLINE_EXCEEDED":
		if isCommit {
			return errors.Join(ErrOutcomeUnknown, ErrDeadlineExceeded)
		}
		return ErrDeadlineExceeded
	case "DATA_LOSS":
		if isCommit {
			return errors.Join(ErrOutcomeUnknown, ErrUnavailable)
		}
		return ErrCorruptData
	case "UNAVAILABLE", "INTERNAL", "UNKNOWN":
		if isCommit {
			return errors.Join(ErrOutcomeUnknown, ErrUnavailable)
		}
		return ErrUnavailable
	default:
		if isCommit {
			return errors.Join(ErrOutcomeUnknown, ErrUnavailable)
		}
		return ErrUnavailable
	}
}

func (s *Spanner) sleepBackoff(ctx context.Context, attempt int, wire *spannerWireErr) error {
	var delay time.Duration
	if wire != nil && wire.hasRetryDelay {
		delay = wire.retryDelay
		if delay > s.maxBackoff {
			delay = s.maxBackoff
		}
	} else {
		delay = s.initialBackoff << min(attempt, 20)
		if delay > s.maxBackoff || delay <= 0 {
			delay = s.maxBackoff
		}
		half := delay / 2
		if half > 0 {
			var rnd [4]byte
			if _, err := rand.Read(rnd[:]); err == nil {
				jitter := time.Duration(binary.BigEndian.Uint32(rnd[:])) % half
				delay = half + jitter
			}
		}
	}
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// runReadWriteTx executes fn inside a Spanner read-write transaction with
// bounded ABORTED (RetryInfo / exponential backoff) and stale-session retries.
// fn returns the mutations to commit (empty slice for read-only/idempotent
// fast-paths, which rolls back the transaction cleanly). fn MUST NOT perform
// external side effects because ABORTED retries re-execute fn from scratch.
func (s *Spanner) runReadWriteTx(ctx context.Context, fn func(sess, txID string) ([]spannerMutation, error)) error {
	for attempt := 0; attempt <= s.maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		sess, err := s.acquireSession(ctx)
		if err != nil {
			var wire *spannerWireErr
			if errors.As(err, &wire) && wire.rpcStatus == "ABORTED" && attempt < s.maxRetries {
				if sleepErr := s.sleepBackoff(ctx, attempt, wire); sleepErr != nil {
					return sleepErr
				}
				continue
			}
			return err
		}
		txID, err := s.beginTransaction(ctx, sess, true)
		if err != nil {
			var wire *spannerWireErr
			if errors.As(err, &wire) {
				if wire.sessionMissing {
					if attempt < s.maxRetries {
						continue
					}
					return ErrUnavailable
				}
				s.releaseSession(sess)
				if wire.rpcStatus == "ABORTED" && attempt < s.maxRetries {
					if sleepErr := s.sleepBackoff(ctx, attempt, wire); sleepErr != nil {
						return sleepErr
					}
					continue
				}
				return ErrUnavailable
			}
			s.releaseSession(sess)
			return err
		}

		mutations, err := fn(sess, txID)
		if err != nil {
			var wire *spannerWireErr
			if errors.As(err, &wire) {
				if wire.sessionMissing {
					if attempt < s.maxRetries {
						continue
					}
					return ErrUnavailable
				}
				s.releaseSession(sess)
				if wire.rpcStatus == "ABORTED" && attempt < s.maxRetries {
					if sleepErr := s.sleepBackoff(ctx, attempt, wire); sleepErr != nil {
						return sleepErr
					}
					continue
				}
				return ErrUnavailable
			}
			s.rollbackTx(sess, txID)
			s.releaseSession(sess)
			return err
		}

		if len(mutations) == 0 {
			s.rollbackTx(sess, txID)
			s.releaseSession(sess)
			return nil
		}

		err = s.commitTx(ctx, sess, txID, mutations)
		if err == nil {
			s.releaseSession(sess)
			return nil
		}
		var wire *spannerWireErr
		if errors.As(err, &wire) {
			if wire.sessionMissing {
				if attempt < s.maxRetries {
					continue
				}
				return ErrUnavailable
			}
			s.releaseSession(sess)
			if wire.rpcStatus == "ABORTED" && attempt < s.maxRetries {
				if sleepErr := s.sleepBackoff(ctx, attempt, wire); sleepErr != nil {
					return sleepErr
				}
				continue
			}
			return ErrUnavailable
		}
		s.releaseSession(sess)
		return err
	}
	return ErrUnavailable
}

// runReadOnlyTx executes fn inside a strong read-only Spanner transaction with
// stale-session and ABORTED retry handling.
func (s *Spanner) runReadOnlyTx(ctx context.Context, fn func(sess, txID string) error) error {
	for attempt := 0; attempt <= s.maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		sess, err := s.acquireSession(ctx)
		if err != nil {
			return err
		}
		txID, err := s.beginTransaction(ctx, sess, false)
		if err != nil {
			var wire *spannerWireErr
			if errors.As(err, &wire) {
				if wire.sessionMissing {
					if attempt < s.maxRetries {
						continue
					}
					return ErrUnavailable
				}
				s.releaseSession(sess)
				if wire.rpcStatus == "ABORTED" && attempt < s.maxRetries {
					if sleepErr := s.sleepBackoff(ctx, attempt, wire); sleepErr != nil {
						return sleepErr
					}
					continue
				}
				return ErrUnavailable
			}
			s.releaseSession(sess)
			return err
		}
		err = fn(sess, txID)
		if err == nil {
			s.releaseSession(sess)
			return nil
		}
		var wire *spannerWireErr
		if errors.As(err, &wire) {
			if wire.sessionMissing {
				if attempt < s.maxRetries {
					continue
				}
				return ErrUnavailable
			}
			s.releaseSession(sess)
			if wire.rpcStatus == "ABORTED" && attempt < s.maxRetries {
				if sleepErr := s.sleepBackoff(ctx, attempt, wire); sleepErr != nil {
					return sleepErr
				}
				continue
			}
			return ErrUnavailable
		}
		s.releaseSession(sess)
		return err
	}
	return ErrUnavailable
}

// --- Value & Key Encoding Helpers ---

func spannerBytesVal(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func spannerInt64Val(v int64) string {
	return strconv.FormatInt(v, 10)
}

func decodeSpannerBytes(v any, minLen, maxLen int) ([]byte, error) {
	str, ok := v.(string)
	if !ok {
		return nil, ErrCorruptData
	}
	b, err := base64.StdEncoding.DecodeString(str)
	if err != nil || len(b) < minLen || len(b) > maxLen {
		return nil, ErrCorruptData
	}
	return b, nil
}

func decodeSpannerInt64(v any) (int64, error) {
	str, ok := v.(string)
	if !ok {
		return 0, ErrCorruptData
	}
	n, err := strconv.ParseInt(str, 10, 64)
	if err != nil {
		return 0, ErrCorruptData
	}
	return n, nil
}

func decodeSpannerBool(v any) (bool, error) {
	b, ok := v.(bool)
	if !ok {
		return false, ErrCorruptData
	}
	return b, nil
}

func spannerKeyTuple(k SpannerKey) ([]any, error) {
	cols, err := k.Columns()
	if err != nil {
		return nil, err
	}
	tuple := make([]any, len(cols))
	for i, c := range cols {
		switch c.Type {
		case SpannerBytes:
			tuple[i] = spannerBytesVal(c.Bytes)
		case SpannerInt64:
			tuple[i] = spannerInt64Val(c.Integer)
		default:
			return nil, ErrInvalidArgument
		}
	}
	return tuple, nil
}

func encodeSpannerPublicationParents(parents []model.ChangesetID) ([]byte, error) {
	if uint64(len(parents)) > model.MaxParents {
		return nil, ErrResourceExhausted
	}
	out := make([]byte, 4, 4+len(parents)*model.TypedIDSize)
	binary.BigEndian.PutUint32(out, uint32(len(parents)))
	for _, p := range parents {
		raw, err := p.TypedID().MarshalBinary()
		if err != nil {
			return nil, ErrInvalidArgument
		}
		out = append(out, raw...)
	}
	return out, nil
}

func decodeSpannerDerivedParents(repo [16]byte, raw []byte) ([]DerivedResult, error) {
	maxBytes := 4 + int(model.MaxParents)*(16+model.TypedIDSize+4+SpannerMaxOpaqueBytes+4+39)
	if len(raw) < 4 || len(raw) > maxBytes {
		return nil, ErrCorruptData
	}
	count := binary.BigEndian.Uint32(raw[:4])
	if uint64(count) > model.MaxParents {
		return nil, ErrCorruptData
	}
	const minEntryBytes = 16 + model.TypedIDSize + 4 + 1 + 4 + 39
	if uint64(len(raw)-4) < uint64(count)*minEntryBytes {
		return nil, ErrCorruptData
	}
	parents := make([]DerivedResult, 0, count)
	off := 4
	for i := uint32(0); i < count; i++ {
		if len(raw)-off < 16+model.TypedIDSize+4 {
			return nil, ErrCorruptData
		}
		var pRepo [16]byte
		copy(pRepo[:], raw[off:off+16])
		off += 16
		if pRepo != repo {
			return nil, ErrCorruptData
		}
		csID, err := model.ParseChangesetID(raw[off : off+model.TypedIDSize])
		if err != nil {
			return nil, ErrCorruptData
		}
		off += model.TypedIDSize
		kindLen := int(binary.BigEndian.Uint32(raw[off : off+4]))
		off += 4
		if kindLen < 1 || kindLen > SpannerMaxOpaqueBytes || len(raw)-off < kindLen+4+39 {
			return nil, ErrCorruptData
		}
		kind := string(raw[off : off+kindLen])
		off += kindLen
		ver := binary.BigEndian.Uint32(raw[off : off+4])
		off += 4
		if ver == 0 {
			return nil, ErrCorruptData
		}
		val, err := NewDerivedValueID(raw[off : off+39])
		if err != nil {
			return nil, ErrCorruptData
		}
		off += 39
		parents = append(parents, DerivedResult{
			Identity: DerivedIdentity{Repository: pRepo, Changeset: csID, Kind: kind, Version: ver},
			Value:    val,
		})
	}
	if off != len(raw) {
		return nil, ErrCorruptData
	}
	return parents, nil
}

func encodeSpannerRefResult(v RefValue) ([]byte, error) {
	rawID, err := v.Target.TypedID().MarshalBinary()
	if err != nil {
		return nil, ErrInvalidArgument
	}
	out := make([]byte, 1+model.TypedIDSize+8)
	out[0] = spannerRefResultVersion
	copy(out[1:1+model.TypedIDSize], rawID)
	binary.BigEndian.PutUint64(out[1+model.TypedIDSize:], v.Generation)
	return out, nil
}

func decodeSpannerRefResult(raw []byte) (RefValue, error) {
	if len(raw) != 1+model.TypedIDSize+8 || raw[0] != spannerRefResultVersion {
		return RefValue{}, ErrCorruptData
	}
	target, err := model.ParseChangesetID(raw[1 : 1+model.TypedIDSize])
	if err != nil {
		return RefValue{}, ErrCorruptData
	}
	gen := binary.BigEndian.Uint64(raw[1+model.TypedIDSize:])
	return RefValue{Target: target, Generation: gen}, nil
}

func refCASIntentDigest(repo [16]byte, cas RefCAS) ([32]byte, error) {
	if err := cas.Validate(); err != nil {
		return [32]byte{}, ErrInvalidArgument
	}
	rawTarget, err := cas.Target.TypedID().MarshalBinary()
	if err != nil {
		return [32]byte{}, ErrInvalidArgument
	}
	b := intentPrefix(IntentKind(SpannerCASRef), repo)
	b = intentString(b, cas.Mutation.Key)
	b = intentString(b, cas.Name)
	b = append(b, rawTarget...)
	b = append(b, cas.Mutation.RequestDigest[:]...)
	if cas.Expected.exists {
		rawExpected, err := cas.Expected.value.Target.TypedID().MarshalBinary()
		if err != nil {
			return [32]byte{}, ErrInvalidArgument
		}
		b = append(b, 1)
		b = append(b, rawExpected...)
		b = binary.BigEndian.AppendUint64(b, cas.Expected.value.Generation)
	} else {
		b = append(b, 0)
	}
	return sha256.Sum256(b), nil
}

// --- Port Methods ---

// Publish preflights canonical objects/retention outside the transaction,
// checks mutation replay, content reuse, EventBinding uniqueness, and published
// same-repository parents inside a Spanner read-write transaction, and
// atomically commits Publications, EventBindings, MutationResults, and Outbox.
func (s *Spanner) Publish(ctx context.Context, scope Scope, req PublishRequest) (Publication, error) {
	if err := s.checkContextAndScope(ctx, scope); err != nil {
		return Publication{}, err
	}
	releaseSlot, err := s.enterSlot()
	if err != nil {
		return Publication{}, err
	}
	defer releaseSlot()

	intent, err := NewPublicationIntent(ctx, scope, req)
	if err != nil {
		return Publication{}, err
	}
	mutKey, err := SpannerMutationKey(scope.Repository, scope.Principal, SpannerPublish, req.Mutation.Key)
	if err != nil {
		return Publication{}, err
	}
	pubKey, err := SpannerPublicationKey(scope.Repository, req.ID)
	if err != nil {
		return Publication{}, err
	}
	evtKey, err := SpannerEventKey(scope.Repository, req.Event)
	if err != nil {
		return Publication{}, err
	}
	outboxKey, err := SpannerOutboxKey(scope.Repository, req.Event)
	if err != nil {
		return Publication{}, err
	}
	planProbe := Publication{Repository: scope.Repository, Changeset: req.ID, ID: "plan-check", Event: req.Event}
	plan, err := PlanSpannerPublishRequest(scope, req, planProbe)
	if err != nil {
		return Publication{}, err
	}
	if plan.Budget.Rows != SpannerMaxPublicationRows || plan.Budget.Cells > SpannerMaxTransactionCells ||
		plan.Budget.Bytes > SpannerMaxTransactionBytes || plan.Budget.ReadBytes > SpannerMaxPublicationReadBytes {
		return Publication{}, ErrResourceExhausted
	}
	if err := s.authorize(ctx, scope, "publish", &intent); err != nil {
		return Publication{}, err
	}

	ret, err := s.preflight.Publication(ctx, scope, req)
	if err != nil {
		return Publication{}, err
	}
	if nilDependency(ret) {
		return Publication{}, ErrFailedPrecondition
	}
	var committed, newInsert, ambiguous bool
	defer func() {
		if !nilDependency(ret) && !(committed && newInsert) && !ambiguous {
			relCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = ret.Release(relCtx)
		}
	}()

	mutTuple, err := spannerKeyTuple(mutKey)
	if err != nil {
		return Publication{}, err
	}
	pubTuple, err := spannerKeyTuple(pubKey)
	if err != nil {
		return Publication{}, err
	}
	evtTuple, err := spannerKeyTuple(evtKey)
	if err != nil {
		return Publication{}, err
	}
	outboxTuple, err := spannerKeyTuple(outboxKey)
	if err != nil {
		return Publication{}, err
	}
	rawChangeset, err := req.ID.TypedID().MarshalBinary()
	if err != nil {
		return Publication{}, ErrInvalidArgument
	}
	parentsSlice := req.Changeset.Snapshot().Parents
	parentsBytes, err := encodeSpannerPublicationParents(parentsSlice)
	if err != nil {
		return Publication{}, err
	}
	uniqueParentKeys, err := deduplicateParentPublicationKeys(scope.Repository, parentsSlice)
	if err != nil {
		return Publication{}, err
	}

	var out Publication
	err = s.runReadWriteTx(ctx, func(sess, txID string) ([]spannerMutation, error) {
		newInsert = false
		out = Publication{}

		// 1. Resolve mutation key first: same key/intent replays; same key/different intent conflicts.
		mutRS, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "MutationResults",
			Columns:     []string{"RequestDigest", "Result"},
			KeySet:      spannerKeySet{Keys: [][]any{mutTuple}},
			Limit:       "1",
		})
		if e != nil {
			return nil, e
		}
		if len(mutRS.Rows) > 1 {
			return nil, ErrCorruptData
		}
		if len(mutRS.Rows) == 1 {
			if len(mutRS.Rows[0]) != 2 {
				return nil, ErrCorruptData
			}
			storedDigest, de := decodeSpannerBytes(mutRS.Rows[0][0], 32, 32)
			if de != nil {
				return nil, de
			}
			storedResult, de := decodeSpannerBytes(mutRS.Rows[0][1], 1, 512)
			if de != nil {
				return nil, de
			}
			pub, de := decodePublicationResult(scope.Repository, storedResult)
			if de != nil {
				return nil, de
			}
			intentDigest := intent.Digest()
			if !bytes.Equal(storedDigest, intentDigest[:]) {
				return nil, ErrConflict
			}
			if e := s.recheck(ctx, scope, "publish", &intent, true); e != nil {
				return nil, e
			}
			out = pub
			return nil, nil
		}

		// 2. Content reuse check (fresh key, existing publication): return original
		// publication/event WITHOUT reading or binding the proposed Event.
		pubRS, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "Publications",
			Columns:     []string{"Publication", "Event"},
			KeySet:      spannerKeySet{Keys: [][]any{pubTuple}},
			Limit:       "1",
		})
		if e != nil {
			return nil, e
		}
		if len(pubRS.Rows) > 1 {
			return nil, ErrCorruptData
		}
		if len(pubRS.Rows) == 1 {
			if len(pubRS.Rows[0]) != 2 {
				return nil, ErrCorruptData
			}
			pubBytes, de := decodeSpannerBytes(pubRS.Rows[0][0], 1, SpannerMaxOpaqueBytes)
			if de != nil {
				return nil, de
			}
			evtBytes, de := decodeSpannerBytes(pubRS.Rows[0][1], 1, SpannerMaxOpaqueBytes)
			if de != nil {
				return nil, de
			}
			existingPub, de := publicationFromRow(scope.Repository, req.ID, pubBytes, evtBytes)
			if de != nil {
				return nil, de
			}
			encoded, de := encodePublicationResult(existingPub)
			if de != nil {
				return nil, de
			}
			if e := s.recheck(ctx, scope, "publish", &intent, true); e != nil {
				return nil, e
			}
			intentDigest := intent.Digest()
			expiresAt := time.Now().Add(s.retryWindow).Unix()
			out = existingPub
			return []spannerMutation{{
				Insert: &spannerWriteMutation{
					Table:   "MutationResults",
					Columns: []string{"Route", "Repository", "Principal", "Operation", "Mutation", "RequestDigest", "Result", "ExpiresAt"},
					Values: [][]any{{
						mutTuple[0], mutTuple[1], mutTuple[2], mutTuple[3], mutTuple[4],
						spannerBytesVal(intentDigest[:]), spannerBytesVal(encoded), spannerInt64Val(expiresAt),
					}},
				},
			}}, nil
		}

		// 3. New publication: verify EventBinding is unbound, then verify published parents.
		evtRS, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "EventBindings",
			Columns:     []string{"Changeset", "Publication"},
			KeySet:      spannerKeySet{Keys: [][]any{evtTuple}},
			Limit:       "1",
		})
		if e != nil {
			return nil, e
		}
		if len(evtRS.Rows) > 1 {
			return nil, ErrCorruptData
		}
		if len(evtRS.Rows) == 1 {
			if len(evtRS.Rows[0]) != 2 {
				return nil, ErrCorruptData
			}
			csBytes, de := decodeSpannerBytes(evtRS.Rows[0][0], model.TypedIDSize, model.TypedIDSize)
			if de != nil {
				return nil, de
			}
			if _, de := model.ParseChangesetID(csBytes); de != nil {
				return nil, ErrCorruptData
			}
			if _, de := decodeSpannerBytes(evtRS.Rows[0][1], 1, SpannerMaxOpaqueBytes); de != nil {
				return nil, de
			}
			return nil, ErrConflict
		}

		if len(uniqueParentKeys) > 0 {
			parentRS, pe := s.readRows(ctx, sess, spannerReadRequest{
				Transaction: spannerTxSelector{ID: txID},
				Table:       "Publications",
				Columns:     []string{"Changeset", "Publication"},
				KeySet:      spannerKeySet{Keys: uniqueParentKeys},
			})
			if pe != nil {
				return nil, pe
			}
			if len(parentRS.Rows) != len(uniqueParentKeys) {
				return nil, ErrFailedPrecondition
			}
			seenParents := make(map[model.ChangesetID]struct{}, len(uniqueParentKeys))
			for _, row := range parentRS.Rows {
				if len(row) != 2 {
					return nil, ErrCorruptData
				}
				pBytes, de := decodeSpannerBytes(row[0], model.TypedIDSize, model.TypedIDSize)
				if de != nil {
					return nil, de
				}
				pid, de := model.ParseChangesetID(pBytes)
				if de != nil {
					return nil, ErrCorruptData
				}
				if _, de := decodeSpannerBytes(row[1], 1, SpannerMaxOpaqueBytes); de != nil {
					return nil, de
				}
				seenParents[pid] = struct{}{}
			}
			for _, p := range parentsSlice {
				if _, ok := seenParents[p]; !ok {
					return nil, ErrFailedPrecondition
				}
			}
		}

		pubID, e := newPublicationID()
		if e != nil {
			return nil, e
		}
		pubIDKey, e := SpannerPublicationIDKey(scope.Repository, pubID)
		if e != nil {
			return nil, e
		}
		candidate := Publication{
			Repository: scope.Repository,
			Changeset:  req.ID,
			ID:         pubID,
			Event:      req.Event,
		}
		encoded, e := encodePublicationResult(candidate)
		if e != nil {
			return nil, e
		}
		if e := s.recheck(ctx, scope, "publish", &intent, true); e != nil {
			return nil, e
		}

		intentDigest := intent.Digest()
		expiresAt := time.Now().Add(s.retryWindow).Unix()
		shard := SpannerOutboxShard(outboxKey)
		newInsert = true
		out = candidate
		return []spannerMutation{
			{
				Insert: &spannerWriteMutation{
					Table:   "Publications",
					Columns: []string{"Route", "Repository", "Changeset", "Publication", "Event", "PublicationRoute", "Parents", "PayloadBytes"},
					Values: [][]any{{
						pubTuple[0], pubTuple[1], spannerBytesVal(rawChangeset),
						spannerBytesVal([]byte(candidate.ID)), spannerBytesVal([]byte(candidate.Event)),
						spannerBytesVal(pubIDKey.Route[:]), spannerBytesVal(parentsBytes),
						spannerInt64Val(int64(req.Changeset.PayloadSize())),
					}},
				},
			},
			{
				Insert: &spannerWriteMutation{
					Table:   "EventBindings",
					Columns: []string{"Route", "Repository", "Event", "Changeset", "Publication"},
					Values: [][]any{{
						evtTuple[0], evtTuple[1], spannerBytesVal([]byte(candidate.Event)),
						spannerBytesVal(rawChangeset), spannerBytesVal([]byte(candidate.ID)),
					}},
				},
			},
			{
				Insert: &spannerWriteMutation{
					Table:   "MutationResults",
					Columns: []string{"Route", "Repository", "Principal", "Operation", "Mutation", "RequestDigest", "Result", "ExpiresAt"},
					Values: [][]any{{
						mutTuple[0], mutTuple[1], mutTuple[2], mutTuple[3], mutTuple[4],
						spannerBytesVal(intentDigest[:]), spannerBytesVal(encoded), spannerInt64Val(expiresAt),
					}},
				},
			},
			{
				Insert: &spannerWriteMutation{
					Table:   "Outbox",
					Columns: []string{"Route", "Repository", "Event", "Changeset", "Publication", "Shard", "Acknowledged"},
					Values: [][]any{{
						outboxTuple[0], outboxTuple[1], spannerBytesVal([]byte(candidate.Event)),
						spannerBytesVal(rawChangeset), spannerBytesVal([]byte(candidate.ID)),
						spannerInt64Val(shard), false,
					}},
				},
			},
		}, nil
	})
	if err != nil {
		if errors.Is(err, ErrOutcomeUnknown) {
			ambiguous = true
		}
		return Publication{}, err
	}
	committed = true
	if newInsert {
		if err := ret.Transfer(ctx); err != nil {
			return Publication{}, errors.Join(ErrUnavailable, err)
		}
	}
	return out, nil
}

func deduplicateParentPublicationKeys(repo [16]byte, parents []model.ChangesetID) ([][]any, error) {
	if len(parents) == 0 {
		return nil, nil
	}
	seen := make(map[model.ChangesetID]struct{}, len(parents))
	keys := make([][]any, 0, len(parents))
	for _, p := range parents {
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		k, err := SpannerPublicationKey(repo, p)
		if err != nil {
			return nil, err
		}
		tuple, err := spannerKeyTuple(k)
		if err != nil {
			return nil, err
		}
		keys = append(keys, tuple)
	}
	return keys, nil
}

// GetPublication returns the immutable Publication tuple for id after checking
// lookup authorization and rechecking policy before returning or disclosing absence.
func (s *Spanner) GetPublication(ctx context.Context, scope Scope, id model.ChangesetID) (Publication, error) {
	if err := s.checkContextAndScope(ctx, scope); err != nil {
		return Publication{}, err
	}
	releaseSlot, err := s.enterSlot()
	if err != nil {
		return Publication{}, err
	}
	defer releaseSlot()

	intent, err := NewPublicationLookupIntent(ctx, scope, id)
	if err != nil {
		return Publication{}, err
	}
	pubKey, err := SpannerPublicationKey(scope.Repository, id)
	if err != nil {
		return Publication{}, err
	}
	pubTuple, err := spannerKeyTuple(pubKey)
	if err != nil {
		return Publication{}, err
	}
	if err := s.authorize(ctx, scope, "get_publication", &intent); err != nil {
		return Publication{}, err
	}

	var out Publication
	var notFound bool
	err = s.runReadOnlyTx(ctx, func(sess, txID string) error {
		out = Publication{}
		notFound = false
		rs, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "Publications",
			Columns:     []string{"Publication", "Event"},
			KeySet:      spannerKeySet{Keys: [][]any{pubTuple}},
			Limit:       "1",
		})
		if e != nil {
			return e
		}
		if len(rs.Rows) > 1 {
			return ErrCorruptData
		}
		if len(rs.Rows) == 0 {
			notFound = true
			return s.recheck(ctx, scope, "get_publication", &intent, true)
		}
		if len(rs.Rows[0]) != 2 {
			return ErrCorruptData
		}
		pubBytes, de := decodeSpannerBytes(rs.Rows[0][0], 1, SpannerMaxOpaqueBytes)
		if de != nil {
			return de
		}
		evtBytes, de := decodeSpannerBytes(rs.Rows[0][1], 1, SpannerMaxOpaqueBytes)
		if de != nil {
			return de
		}
		pub, de := publicationFromRow(scope.Repository, id, pubBytes, evtBytes)
		if de != nil {
			return de
		}
		if e := s.recheck(ctx, scope, "get_publication", &intent, true); e != nil {
			return e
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
// principal's mutation key, cross-checking Publications and never fabricating
// success or rollback.
func (s *Spanner) GetPublicationStatus(ctx context.Context, scope Scope, key string) (PublicationStatus, error) {
	if err := s.checkContextAndScope(ctx, scope); err != nil {
		return PublicationStatus{}, err
	}
	releaseSlot, err := s.enterSlot()
	if err != nil {
		return PublicationStatus{}, err
	}
	defer releaseSlot()

	intent, err := NewPublicationStatusIntent(ctx, scope, key)
	if err != nil {
		return PublicationStatus{}, err
	}
	mutKey, err := SpannerMutationKey(scope.Repository, scope.Principal, SpannerPublish, key)
	if err != nil {
		return PublicationStatus{}, err
	}
	mutTuple, err := spannerKeyTuple(mutKey)
	if err != nil {
		return PublicationStatus{}, err
	}
	if err := s.authorize(ctx, scope, "get_publication_status", &intent); err != nil {
		return PublicationStatus{}, err
	}

	var out PublicationStatus
	var notFound bool
	err = s.runReadOnlyTx(ctx, func(sess, txID string) error {
		out = PublicationStatus{}
		notFound = false
		mutRS, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "MutationResults",
			Columns:     []string{"RequestDigest", "Result"},
			KeySet:      spannerKeySet{Keys: [][]any{mutTuple}},
			Limit:       "1",
		})
		if e != nil {
			return e
		}
		if len(mutRS.Rows) > 1 {
			return ErrCorruptData
		}
		if len(mutRS.Rows) == 0 {
			notFound = true
			return s.recheck(ctx, scope, "get_publication_status", &intent, true)
		}
		if len(mutRS.Rows[0]) != 2 {
			return ErrCorruptData
		}
		if _, de := decodeSpannerBytes(mutRS.Rows[0][0], 32, 32); de != nil {
			return de
		}
		storedResult, de := decodeSpannerBytes(mutRS.Rows[0][1], 1, 512)
		if de != nil {
			return de
		}
		pub, de := decodePublicationResult(scope.Repository, storedResult)
		if de != nil {
			return de
		}
		pubKey, de := SpannerPublicationKey(scope.Repository, pub.Changeset)
		if de != nil {
			return ErrCorruptData
		}
		pubTuple, de := spannerKeyTuple(pubKey)
		if de != nil {
			return ErrCorruptData
		}
		pubRS, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "Publications",
			Columns:     []string{"Publication", "Event"},
			KeySet:      spannerKeySet{Keys: [][]any{pubTuple}},
			Limit:       "1",
		})
		if e != nil {
			return e
		}
		if len(pubRS.Rows) != 1 || len(pubRS.Rows[0]) != 2 {
			return ErrCorruptData
		}
		pubBytes, de := decodeSpannerBytes(pubRS.Rows[0][0], 1, SpannerMaxOpaqueBytes)
		if de != nil {
			return de
		}
		evtBytes, de := decodeSpannerBytes(pubRS.Rows[0][1], 1, SpannerMaxOpaqueBytes)
		if de != nil {
			return de
		}
		storedPub, de := publicationFromRow(scope.Repository, pub.Changeset, pubBytes, evtBytes)
		if de != nil || storedPub != pub {
			return ErrCorruptData
		}
		if e := s.recheck(ctx, scope, "get_publication_status", &intent, true); e != nil {
			return e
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

// CASRef separately compares (repo, name, target, generation), verifies the
// target changeset is durably published in scope.Repository, and atomically
// updates Refs and MutationResults.
func (s *Spanner) CASRef(ctx context.Context, scope Scope, cas RefCAS) (RefValue, error) {
	if err := s.checkContextAndScope(ctx, scope); err != nil {
		return RefValue{}, err
	}
	releaseSlot, err := s.enterSlot()
	if err != nil {
		return RefValue{}, err
	}
	defer releaseSlot()

	digest, err := refCASIntentDigest(scope.Repository, cas)
	if err != nil {
		return RefValue{}, err
	}
	refKey, err := SpannerRefKey(scope.Repository, cas.Name)
	if err != nil {
		return RefValue{}, err
	}
	mutKey, err := SpannerMutationKey(scope.Repository, scope.Principal, SpannerCASRef, cas.Mutation.Key)
	if err != nil {
		return RefValue{}, err
	}
	pubKey, err := SpannerPublicationKey(scope.Repository, cas.Target)
	if err != nil {
		return RefValue{}, err
	}
	refTuple, err := spannerKeyTuple(refKey)
	if err != nil {
		return RefValue{}, err
	}
	mutTuple, err := spannerKeyTuple(mutKey)
	if err != nil {
		return RefValue{}, err
	}
	pubTuple, err := spannerKeyTuple(pubKey)
	if err != nil {
		return RefValue{}, err
	}
	rawTarget, err := cas.Target.TypedID().MarshalBinary()
	if err != nil {
		return RefValue{}, ErrInvalidArgument
	}
	if err := s.authorize(ctx, scope, "cas_ref", nil); err != nil {
		return RefValue{}, err
	}

	var out RefValue
	err = s.runReadWriteTx(ctx, func(sess, txID string) ([]spannerMutation, error) {
		out = RefValue{}
		mutRS, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "MutationResults",
			Columns:     []string{"RequestDigest", "Result"},
			KeySet:      spannerKeySet{Keys: [][]any{mutTuple}},
			Limit:       "1",
		})
		if e != nil {
			return nil, e
		}
		if len(mutRS.Rows) > 1 {
			return nil, ErrCorruptData
		}
		if len(mutRS.Rows) == 1 {
			if len(mutRS.Rows[0]) != 2 {
				return nil, ErrCorruptData
			}
			storedDigest, de := decodeSpannerBytes(mutRS.Rows[0][0], 32, 32)
			if de != nil {
				return nil, de
			}
			storedResult, de := decodeSpannerBytes(mutRS.Rows[0][1], 1, 512)
			if de != nil {
				return nil, de
			}
			val, de := decodeSpannerRefResult(storedResult)
			if de != nil {
				return nil, de
			}
			if !bytes.Equal(storedDigest, digest[:]) {
				return nil, ErrConflict
			}
			if e := s.recheck(ctx, scope, "cas_ref", nil, true); e != nil {
				return nil, e
			}
			out = val
			return nil, nil
		}

		pubRS, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "Publications",
			Columns:     []string{"Publication"},
			KeySet:      spannerKeySet{Keys: [][]any{pubTuple}},
			Limit:       "1",
		})
		if e != nil {
			return nil, e
		}
		if len(pubRS.Rows) == 0 {
			return nil, ErrFailedPrecondition
		}
		if len(pubRS.Rows) > 1 || len(pubRS.Rows[0]) != 1 {
			return nil, ErrCorruptData
		}
		if _, de := decodeSpannerBytes(pubRS.Rows[0][0], 1, SpannerMaxOpaqueBytes); de != nil {
			return nil, de
		}

		refRS, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "Refs",
			Columns:     []string{"Target", "Generation"},
			KeySet:      spannerKeySet{Keys: [][]any{refTuple}},
			Limit:       "1",
		})
		if e != nil {
			return nil, e
		}
		if len(refRS.Rows) > 1 {
			return nil, ErrCorruptData
		}
		var actual *RefValue
		if len(refRS.Rows) == 1 {
			if len(refRS.Rows[0]) != 2 {
				return nil, ErrCorruptData
			}
			tBytes, de := decodeSpannerBytes(refRS.Rows[0][0], model.TypedIDSize, model.TypedIDSize)
			if de != nil {
				return nil, de
			}
			gBytes, de := decodeSpannerBytes(refRS.Rows[0][1], 8, 8)
			if de != nil {
				return nil, de
			}
			targetID, de := model.ParseChangesetID(tBytes)
			if de != nil {
				return nil, ErrCorruptData
			}
			actual = &RefValue{
				Target:     targetID,
				Generation: binary.BigEndian.Uint64(gBytes),
			}
		}

		nextVal, e := NextRef(cas.Expected, actual, cas.Target)
		if e != nil {
			return nil, e
		}
		encodedRef, e := encodeSpannerRefResult(nextVal)
		if e != nil {
			return nil, e
		}
		if e := s.recheck(ctx, scope, "cas_ref", nil, true); e != nil {
			return nil, e
		}

		var genBytes [8]byte
		binary.BigEndian.PutUint64(genBytes[:], nextVal.Generation)
		refWrite := &spannerWriteMutation{
			Table:   "Refs",
			Columns: []string{"Route", "Repository", "Name", "Target", "Generation"},
			Values: [][]any{{
				refTuple[0], refTuple[1], refTuple[2],
				spannerBytesVal(rawTarget), spannerBytesVal(genBytes[:]),
			}},
		}
		var refMut spannerMutation
		if actual == nil {
			refMut.Insert = refWrite
		} else {
			refMut.Update = refWrite
		}
		expiresAt := time.Now().Add(s.retryWindow).Unix()
		out = nextVal
		return []spannerMutation{
			refMut,
			{
				Insert: &spannerWriteMutation{
					Table:   "MutationResults",
					Columns: []string{"Route", "Repository", "Principal", "Operation", "Mutation", "RequestDigest", "Result", "ExpiresAt"},
					Values: [][]any{{
						mutTuple[0], mutTuple[1], mutTuple[2], mutTuple[3], mutTuple[4],
						spannerBytesVal(digest[:]), spannerBytesVal(encodedRef), spannerInt64Val(expiresAt),
					}},
				},
			},
		}, nil
	})
	if err != nil {
		return RefValue{}, err
	}
	return out, nil
}

// GetRef returns the current RefValue for name in scope.Repository.
func (s *Spanner) GetRef(ctx context.Context, scope Scope, name string) (RefValue, error) {
	if err := s.checkContextAndScope(ctx, scope); err != nil {
		return RefValue{}, err
	}
	releaseSlot, err := s.enterSlot()
	if err != nil {
		return RefValue{}, err
	}
	defer releaseSlot()

	refKey, err := SpannerRefKey(scope.Repository, name)
	if err != nil {
		return RefValue{}, err
	}
	refTuple, err := spannerKeyTuple(refKey)
	if err != nil {
		return RefValue{}, err
	}
	if err := s.authorize(ctx, scope, "get_ref", nil); err != nil {
		return RefValue{}, err
	}

	var out RefValue
	var notFound bool
	err = s.runReadOnlyTx(ctx, func(sess, txID string) error {
		out = RefValue{}
		notFound = false
		rs, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "Refs",
			Columns:     []string{"Target", "Generation"},
			KeySet:      spannerKeySet{Keys: [][]any{refTuple}},
			Limit:       "1",
		})
		if e != nil {
			return e
		}
		if len(rs.Rows) > 1 {
			return ErrCorruptData
		}
		if len(rs.Rows) == 0 {
			notFound = true
			return s.recheck(ctx, scope, "get_ref", nil, true)
		}
		if len(rs.Rows[0]) != 2 {
			return ErrCorruptData
		}
		tBytes, de := decodeSpannerBytes(rs.Rows[0][0], model.TypedIDSize, model.TypedIDSize)
		if de != nil {
			return de
		}
		gBytes, de := decodeSpannerBytes(rs.Rows[0][1], 8, 8)
		if de != nil {
			return de
		}
		targetID, de := model.ParseChangesetID(tBytes)
		if de != nil {
			return ErrCorruptData
		}
		if e := s.recheck(ctx, scope, "get_ref", nil, true); e != nil {
			return e
		}
		out = RefValue{
			Target:     targetID,
			Generation: binary.BigEndian.Uint64(gBytes),
		}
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

func (s *Spanner) isQuarantined(id DerivedIdentity) bool {
	s.quarantineMu.RLock()
	_, ok := s.quarantined[id]
	s.quarantineMu.RUnlock()
	return ok
}

func (s *Spanner) recordQuarantine(id DerivedIdentity, stored, incoming DerivedWrite) {
	ev := SpannerQuarantineEvidence{
		Identity:   id,
		Stored:     cloneDerivedWrite(stored),
		Incoming:   cloneDerivedWrite(incoming),
		ObservedAt: time.Now().UTC(),
	}
	s.quarantineMu.Lock()
	if _, exists := s.quarantined[id]; !exists && len(s.quarantined) < spannerMaxQuarantineEntries {
		s.quarantined[id] = ev
	}
	s.quarantineMu.Unlock()
	if !nilDependency(s.quarantineSink) {
		s.quarantineSink.QuarantineDerived(ev)
	}
}

func cloneDerivedWrite(w DerivedWrite) DerivedWrite {
	cp := DerivedWrite{Result: w.Result}
	if len(w.Parents) > 0 {
		cp.Parents = append([]DerivedResult(nil), w.Parents...)
	}
	return cp
}

// PutDerived preflights derived output durability/retention, verifies source
// publication and ordered parent prerequisites inside a Spanner read-write
// transaction, and quarantines any conflicting existing mapping as ErrCorruptData.
func (s *Spanner) PutDerived(ctx context.Context, scope Scope, write DerivedWrite) (DerivedResult, error) {
	if err := s.checkContextAndScope(ctx, scope); err != nil {
		return DerivedResult{}, err
	}
	releaseSlot, err := s.enterSlot()
	if err != nil {
		return DerivedResult{}, err
	}
	defer releaseSlot()

	if err := write.Validate(); err != nil {
		return DerivedResult{}, err
	}
	if write.Result.Identity.Repository != scope.Repository {
		return DerivedResult{}, ErrInvalidArgument
	}
	derivedKey, err := SpannerDerivedKey(write.Result.Identity)
	if err != nil {
		return DerivedResult{}, err
	}
	derivedTuple, err := spannerKeyTuple(derivedKey)
	if err != nil {
		return DerivedResult{}, err
	}
	encodedParents, err := EncodeSpannerDerivedParents(write)
	if err != nil {
		return DerivedResult{}, err
	}
	pubKey, err := SpannerPublicationKey(scope.Repository, write.Result.Identity.Changeset)
	if err != nil {
		return DerivedResult{}, err
	}
	pubTuple, err := spannerKeyTuple(pubKey)
	if err != nil {
		return DerivedResult{}, err
	}
	parentMap, parentKeys, err := deduplicateDerivedParentKeys(write.Parents)
	if err != nil {
		return DerivedResult{}, err
	}
	if err := s.authorize(ctx, scope, "put_derived", nil); err != nil {
		return DerivedResult{}, err
	}

	ret, err := s.preflight.Derived(ctx, scope, write)
	if err != nil {
		return DerivedResult{}, err
	}
	if nilDependency(ret) {
		return DerivedResult{}, ErrFailedPrecondition
	}
	var committed, newInsert, ambiguous bool
	defer func() {
		if !nilDependency(ret) && !(committed && newInsert) && !ambiguous {
			relCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = ret.Release(relCtx)
		}
	}()

	var out DerivedResult
	err = s.runReadWriteTx(ctx, func(sess, txID string) ([]spannerMutation, error) {
		newInsert = false
		out = DerivedResult{}
		if s.isQuarantined(write.Result.Identity) {
			return nil, ErrCorruptData
		}

		existingRS, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "DerivedMappings",
			Columns:     []string{"Value", "Parents"},
			KeySet:      spannerKeySet{Keys: [][]any{derivedTuple}},
			Limit:       "1",
		})
		if e != nil {
			return nil, e
		}
		if len(existingRS.Rows) > 1 {
			return nil, ErrCorruptData
		}
		if len(existingRS.Rows) == 1 {
			if len(existingRS.Rows[0]) != 2 {
				return nil, ErrCorruptData
			}
			valBytes, de := decodeSpannerBytes(existingRS.Rows[0][0], 39, 39)
			if de != nil {
				return nil, de
			}
			storedVal, de := NewDerivedValueID(valBytes)
			if de != nil {
				return nil, ErrCorruptData
			}
			maxParentsBytes := 4 + int(model.MaxParents)*(16+model.TypedIDSize+4+SpannerMaxOpaqueBytes+4+39)
			pBytes, de := decodeSpannerBytes(existingRS.Rows[0][1], 4, maxParentsBytes)
			if de != nil {
				return nil, de
			}
			storedParents, de := decodeSpannerDerivedParents(scope.Repository, pBytes)
			if de != nil {
				return nil, de
			}
			stored := DerivedWrite{
				Result:  DerivedResult{Identity: write.Result.Identity, Value: storedVal},
				Parents: storedParents,
			}
			if cmpErr := CompareDerivedWrite(stored, write); cmpErr != nil {
				if errors.Is(cmpErr, ErrCorruptData) {
					s.recordQuarantine(write.Result.Identity, stored, write)
				}
				return nil, cmpErr
			}
			if e := s.recheck(ctx, scope, "put_derived", nil, true); e != nil {
				return nil, e
			}
			out = stored.Result
			return nil, nil
		}

		// Source changeset must be durably published in scope.Repository.
		pubRS, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "Publications",
			Columns:     []string{"Publication"},
			KeySet:      spannerKeySet{Keys: [][]any{pubTuple}},
			Limit:       "1",
		})
		if e != nil {
			return nil, e
		}
		if len(pubRS.Rows) == 0 {
			return nil, ErrFailedPrecondition
		}
		if len(pubRS.Rows) > 1 || len(pubRS.Rows[0]) != 1 {
			return nil, ErrCorruptData
		}
		if _, de := decodeSpannerBytes(pubRS.Rows[0][0], 1, SpannerMaxOpaqueBytes); de != nil {
			return nil, de
		}

		// Verify all required ordered parents exist with matching values.
		if len(parentKeys) > 0 {
			pRS, pe := s.readRows(ctx, sess, spannerReadRequest{
				Transaction: spannerTxSelector{ID: txID},
				Table:       "DerivedMappings",
				Columns:     []string{"Changeset", "Kind", "Version", "Value"},
				KeySet:      spannerKeySet{Keys: parentKeys},
			})
			if pe != nil {
				return nil, pe
			}
			if len(pRS.Rows) != len(parentKeys) {
				return nil, ErrFailedPrecondition
			}
			matchedParents := make(map[DerivedIdentity]struct{}, len(parentKeys))
			for _, row := range pRS.Rows {
				if len(row) != 4 {
					return nil, ErrCorruptData
				}
				csBytes, de := decodeSpannerBytes(row[0], model.TypedIDSize, model.TypedIDSize)
				if de != nil {
					return nil, de
				}
				csID, de := model.ParseChangesetID(csBytes)
				if de != nil {
					return nil, ErrCorruptData
				}
				kBytes, de := decodeSpannerBytes(row[1], 1, SpannerMaxOpaqueBytes)
				if de != nil {
					return nil, de
				}
				ver, de := decodeSpannerInt64(row[2])
				if de != nil || ver <= 0 || ver > 0xffffffff {
					return nil, ErrCorruptData
				}
				vBytes, de := decodeSpannerBytes(row[3], 39, 39)
				if de != nil {
					return nil, de
				}
				val, de := NewDerivedValueID(vBytes)
				if de != nil {
					return nil, ErrCorruptData
				}
				pid := DerivedIdentity{
					Repository: scope.Repository,
					Changeset:  csID,
					Kind:       string(kBytes),
					Version:    uint32(ver),
				}
				wantVal, ok := parentMap[pid]
				if !ok {
					return nil, ErrCorruptData
				}
				if val != wantVal {
					return nil, ErrCorruptData
				}
				if _, dup := matchedParents[pid]; dup {
					return nil, ErrCorruptData
				}
				matchedParents[pid] = struct{}{}
			}
			if len(matchedParents) != len(parentMap) {
				return nil, ErrFailedPrecondition
			}
		}

		if e := s.recheck(ctx, scope, "put_derived", nil, true); e != nil {
			return nil, e
		}
		newInsert = true
		out = write.Result
		return []spannerMutation{{
			Insert: &spannerWriteMutation{
				Table:   "DerivedMappings",
				Columns: []string{"Route", "Repository", "Changeset", "Kind", "Version", "Value", "Parents"},
				Values: [][]any{{
					derivedTuple[0], derivedTuple[1], derivedTuple[2], derivedTuple[3], derivedTuple[4],
					spannerBytesVal(write.Result.Value.Bytes()), spannerBytesVal(encodedParents),
				}},
			},
		}}, nil
	})
	if err != nil {
		if errors.Is(err, ErrOutcomeUnknown) {
			ambiguous = true
		}
		return DerivedResult{}, err
	}
	committed = true
	if newInsert {
		if err := ret.Transfer(ctx); err != nil {
			return DerivedResult{}, errors.Join(ErrUnavailable, err)
		}
	}
	return out, nil
}

func deduplicateDerivedParentKeys(parents []DerivedResult) (map[DerivedIdentity]DerivedValueID, [][]any, error) {
	if len(parents) == 0 {
		return nil, nil, nil
	}
	parentMap := make(map[DerivedIdentity]DerivedValueID, len(parents))
	keys := make([][]any, 0, len(parents))
	for _, p := range parents {
		if prev, dup := parentMap[p.Identity]; dup {
			if prev != p.Value {
				return nil, nil, ErrInvalidArgument
			}
			continue
		}
		parentMap[p.Identity] = p.Value
		k, err := SpannerDerivedKey(p.Identity)
		if err != nil {
			return nil, nil, err
		}
		tuple, err := spannerKeyTuple(k)
		if err != nil {
			return nil, nil, err
		}
		keys = append(keys, tuple)
	}
	return parentMap, keys, nil
}

// GetDerived returns the persisted DerivedResult for id, failing ErrCorruptData
// if the mapping is quarantined or stored bytes are invalid.
func (s *Spanner) GetDerived(ctx context.Context, scope Scope, id DerivedIdentity) (DerivedResult, error) {
	if err := s.checkContextAndScope(ctx, scope); err != nil {
		return DerivedResult{}, err
	}
	releaseSlot, err := s.enterSlot()
	if err != nil {
		return DerivedResult{}, err
	}
	defer releaseSlot()

	if err := id.Validate(); err != nil {
		return DerivedResult{}, err
	}
	if id.Repository != scope.Repository {
		return DerivedResult{}, ErrInvalidArgument
	}
	derivedKey, err := SpannerDerivedKey(id)
	if err != nil {
		return DerivedResult{}, err
	}
	derivedTuple, err := spannerKeyTuple(derivedKey)
	if err != nil {
		return DerivedResult{}, err
	}
	if err := s.authorize(ctx, scope, "get_derived", nil); err != nil {
		return DerivedResult{}, err
	}

	var out DerivedResult
	var notFound bool
	err = s.runReadOnlyTx(ctx, func(sess, txID string) error {
		out = DerivedResult{}
		notFound = false
		rs, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "DerivedMappings",
			Columns:     []string{"Value", "Parents"},
			KeySet:      spannerKeySet{Keys: [][]any{derivedTuple}},
			Limit:       "1",
		})
		if e != nil {
			return e
		}
		if e := s.recheck(ctx, scope, "get_derived", nil, true); e != nil {
			return e
		}
		if s.isQuarantined(id) {
			return ErrCorruptData
		}
		if len(rs.Rows) > 1 {
			return ErrCorruptData
		}
		if len(rs.Rows) == 0 {
			notFound = true
			return nil
		}
		if len(rs.Rows[0]) != 2 {
			return ErrCorruptData
		}
		valBytes, de := decodeSpannerBytes(rs.Rows[0][0], 39, 39)
		if de != nil {
			return de
		}
		val, de := NewDerivedValueID(valBytes)
		if de != nil {
			return ErrCorruptData
		}
		maxParentsBytes := 4 + int(model.MaxParents)*(16+model.TypedIDSize+4+SpannerMaxOpaqueBytes+4+39)
		pBytes, de := decodeSpannerBytes(rs.Rows[0][1], 4, maxParentsBytes)
		if de != nil {
			return de
		}
		if _, de := decodeSpannerDerivedParents(scope.Repository, pBytes); de != nil {
			return de
		}
		out = DerivedResult{Identity: id, Value: val}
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

// --- Outbox Listing & Ack ---

type spannerOutboxCursor struct {
	shard uint8
	route [32]byte
	event EventID
}

func encodeSpannerOutboxCursor(repo [16]byte, c spannerOutboxCursor) string {
	repoDigest := sha256.Sum256(repo[:])
	raw := make([]byte, 0, 1+8+1+32+1+len(c.event))
	raw = append(raw, spannerOutboxCursorVer)
	raw = append(raw, repoDigest[:8]...)
	raw = append(raw, c.shard)
	raw = append(raw, c.route[:]...)
	raw = append(raw, byte(len(c.event)))
	raw = append(raw, c.event...)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeSpannerOutboxCursor(repo [16]byte, cursor string) (spannerOutboxCursor, bool, error) {
	if cursor == "" {
		return spannerOutboxCursor{}, false, nil
	}
	if len(cursor) > spannerMaxCursorBytes {
		return spannerOutboxCursor{}, false, ErrInvalidArgument
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(raw) < 1+8+1+32+1+1 {
		return spannerOutboxCursor{}, false, ErrInvalidArgument
	}
	if raw[0] != spannerOutboxCursorVer {
		return spannerOutboxCursor{}, false, ErrInvalidArgument
	}
	repoDigest := sha256.Sum256(repo[:])
	if !bytes.Equal(raw[1:9], repoDigest[:8]) {
		return spannerOutboxCursor{}, false, ErrInvalidArgument
	}
	evtLen := int(raw[42])
	if evtLen < 1 || evtLen > SpannerMaxOpaqueBytes || len(raw) != 43+evtLen {
		return spannerOutboxCursor{}, false, ErrInvalidArgument
	}
	var out spannerOutboxCursor
	out.shard = raw[9]
	copy(out.route[:], raw[10:42])
	out.event = EventID(string(raw[43:]))
	expectedKey, err := SpannerOutboxKey(repo, out.event)
	if err != nil || expectedKey.Route != out.route || uint8(SpannerOutboxShard(expectedKey)) != out.shard {
		return spannerOutboxCursor{}, false, ErrInvalidArgument
	}
	return out, true, nil
}

// ListOutbox performs a bounded, repository-scoped, snapshot-consistent scan
// across the 256 OutboxPending index shards with opaque cursor pagination.
func (s *Spanner) ListOutbox(ctx context.Context, scope Scope, query OutboxQuery) (OutboxPage, error) {
	if err := s.checkContextAndScope(ctx, scope); err != nil {
		return OutboxPage{}, err
	}
	releaseSlot, err := s.enterSlot()
	if err != nil {
		return OutboxPage{}, err
	}
	defer releaseSlot()

	if err := query.Validate(); err != nil {
		return OutboxPage{}, err
	}
	cur, hasCursor, err := decodeSpannerOutboxCursor(scope.Repository, query.Cursor)
	if err != nil {
		return OutboxPage{}, err
	}
	if err := s.authorize(ctx, scope, "list_outbox", nil); err != nil {
		return OutboxPage{}, err
	}

	startShard := 0
	if hasCursor {
		startShard = int(cur.shard)
	}
	repoVal := spannerBytesVal(scope.Repository[:])
	ranges := make([]spannerKeyRange, 0, SpannerOutboxShards-startShard)
	for shard := startShard; shard < SpannerOutboxShards; shard++ {
		shardVal := spannerInt64Val(int64(shard))
		endBound := []any{shardVal, repoVal, false}
		if hasCursor && shard == startShard {
			ranges = append(ranges, spannerKeyRange{
				StartOpen: []any{shardVal, repoVal, false, spannerBytesVal(cur.route[:]), spannerBytesVal([]byte(cur.event))},
				EndClosed: endBound,
			})
		} else {
			ranges = append(ranges, spannerKeyRange{
				StartClosed: endBound,
				EndClosed:   endBound,
			})
		}
	}

	var out OutboxPage
	err = s.runReadOnlyTx(ctx, func(sess, txID string) error {
		out = OutboxPage{}
		idxRS, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "Outbox",
			Index:       "OutboxPending",
			Columns:     []string{"Shard", "Repository", "Acknowledged", "Route", "Event"},
			KeySet:      spannerKeySet{Ranges: ranges},
			Limit:       strconv.Itoa(int(query.Limit) + 1),
		})
		if e != nil {
			return e
		}

		type pendingRow struct {
			shard uint8
			route [32]byte
			event EventID
		}
		if len(idxRS.Rows) > int(query.Limit)+1 {
			return ErrCorruptData
		}
		pending := make([]pendingRow, 0, len(idxRS.Rows))
		for _, row := range idxRS.Rows {
			if len(row) != 5 {
				return ErrCorruptData
			}
			shardVal, de := decodeSpannerInt64(row[0])
			if de != nil || shardVal < 0 || shardVal >= SpannerOutboxShards {
				return ErrCorruptData
			}
			repoBytes, de := decodeSpannerBytes(row[1], 16, 16)
			if de != nil || !bytes.Equal(repoBytes, scope.Repository[:]) {
				return ErrCorruptData
			}
			acked, de := decodeSpannerBool(row[2])
			if de != nil || acked {
				return ErrCorruptData
			}
			routeBytes, de := decodeSpannerBytes(row[3], 32, 32)
			if de != nil {
				return de
			}
			evtBytes, de := decodeSpannerBytes(row[4], 1, SpannerMaxOpaqueBytes)
			if de != nil {
				return de
			}
			evt := EventID(string(evtBytes))
			expectedKey, de := SpannerOutboxKey(scope.Repository, evt)
			if de != nil || !bytes.Equal(routeBytes, expectedKey.Route[:]) || shardVal != SpannerOutboxShard(expectedKey) {
				return ErrCorruptData
			}
			var r pendingRow
			r.shard = uint8(shardVal)
			copy(r.route[:], routeBytes)
			r.event = evt
			pending = append(pending, r)
		}

		hasMore := len(pending) > int(query.Limit)
		if hasMore {
			pending = pending[:int(query.Limit)]
		}
		if len(pending) == 0 {
			return s.recheck(ctx, scope, "list_outbox", nil, true)
		}

		keys := make([][]any, len(pending))
		for i, p := range pending {
			keys[i] = []any{spannerBytesVal(p.route[:]), repoVal, spannerBytesVal([]byte(p.event))}
		}
		baseRS, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "Outbox",
			Columns:     []string{"Event", "Changeset", "Publication"},
			KeySet:      spannerKeySet{Keys: keys},
		})
		if e != nil {
			return e
		}
		if len(baseRS.Rows) != len(pending) {
			return ErrCorruptData
		}
		byEvent := make(map[EventID]Publication, len(baseRS.Rows))
		for _, row := range baseRS.Rows {
			if len(row) != 3 {
				return ErrCorruptData
			}
			evtBytes, de := decodeSpannerBytes(row[0], 1, SpannerMaxOpaqueBytes)
			if de != nil {
				return de
			}
			csBytes, de := decodeSpannerBytes(row[1], model.TypedIDSize, model.TypedIDSize)
			if de != nil {
				return de
			}
			csID, de := model.ParseChangesetID(csBytes)
			if de != nil {
				return ErrCorruptData
			}
			pubBytes, de := decodeSpannerBytes(row[2], 1, SpannerMaxOpaqueBytes)
			if de != nil {
				return de
			}
			evt := EventID(string(evtBytes))
			pub, de := publicationFromRow(scope.Repository, csID, pubBytes, evtBytes)
			if de != nil {
				return de
			}
			byEvent[evt] = pub
		}

		items := make([]OutboxItem, len(pending))
		for i, p := range pending {
			pub, ok := byEvent[p.event]
			if !ok {
				return ErrCorruptData
			}
			items[i] = OutboxItem{ID: p.event, Publication: pub}
		}
		if e := s.recheck(ctx, scope, "list_outbox", nil, true); e != nil {
			return e
		}
		out.Items = items
		if hasMore {
			last := pending[len(pending)-1]
			out.NextCursor = encodeSpannerOutboxCursor(scope.Repository, spannerOutboxCursor{
				shard: last.shard,
				route: last.route,
				event: last.event,
			})
		}
		return nil
	})
	if err != nil {
		return OutboxPage{}, err
	}
	return out, nil
}

// AckOutbox atomically and idempotently marks an outbox event acknowledged
// within scope.Repository without modifying EventBindings, Publications, or
// MutationResults.
func (s *Spanner) AckOutbox(ctx context.Context, scope Scope, event EventID) error {
	if err := s.checkContextAndScope(ctx, scope); err != nil {
		return err
	}
	releaseSlot, err := s.enterSlot()
	if err != nil {
		return err
	}
	defer releaseSlot()

	outboxKey, err := SpannerOutboxKey(scope.Repository, event)
	if err != nil {
		return err
	}
	outboxTuple, err := spannerKeyTuple(outboxKey)
	if err != nil {
		return err
	}
	if err := s.authorize(ctx, scope, "ack_outbox", nil); err != nil {
		return err
	}

	return s.runReadWriteTx(ctx, func(sess, txID string) ([]spannerMutation, error) {
		rs, e := s.readRows(ctx, sess, spannerReadRequest{
			Transaction: spannerTxSelector{ID: txID},
			Table:       "Outbox",
			Columns:     []string{"Changeset", "Publication", "Shard", "Acknowledged"},
			KeySet:      spannerKeySet{Keys: [][]any{outboxTuple}},
			Limit:       "1",
		})
		if e != nil {
			return nil, e
		}
		if len(rs.Rows) > 1 {
			return nil, ErrCorruptData
		}
		if len(rs.Rows) == 0 {
			if e := s.recheck(ctx, scope, "ack_outbox", nil, true); e != nil {
				return nil, e
			}
			return nil, ErrNotFound
		}
		if len(rs.Rows[0]) != 4 {
			return nil, ErrCorruptData
		}
		csBytes, de := decodeSpannerBytes(rs.Rows[0][0], model.TypedIDSize, model.TypedIDSize)
		if de != nil {
			return nil, de
		}
		if _, de := model.ParseChangesetID(csBytes); de != nil {
			return nil, ErrCorruptData
		}
		if _, de := decodeSpannerBytes(rs.Rows[0][1], 1, SpannerMaxOpaqueBytes); de != nil {
			return nil, de
		}
		shard, de := decodeSpannerInt64(rs.Rows[0][2])
		if de != nil || shard != SpannerOutboxShard(outboxKey) {
			return nil, ErrCorruptData
		}
		acked, de := decodeSpannerBool(rs.Rows[0][3])
		if de != nil {
			return nil, de
		}
		if e := s.recheck(ctx, scope, "ack_outbox", nil, true); e != nil {
			return nil, e
		}
		if acked {
			return nil, nil
		}
		return []spannerMutation{{
			Update: &spannerWriteMutation{
				Table:   "Outbox",
				Columns: []string{"Route", "Repository", "Event", "Acknowledged"},
				Values:  [][]any{{outboxTuple[0], outboxTuple[1], outboxTuple[2], true}},
			},
		}}, nil
	})
}
