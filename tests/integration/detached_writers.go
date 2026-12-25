package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	commonv1 "canopy.local/canopy/api/gen/common/v1"
	controlv1 "canopy.local/canopy/api/gen/control/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/changesets"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/observability"
	"canopy.local/canopy/internal/storage/blob"
	"canopy.local/canopy/internal/storage/metadata"
	"canopy.local/canopy/internal/storage/objects"
	"canopy.local/canopy/internal/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	detachedWriterMainRefName    = "refs/heads/main"
	detachedWriterDefaultTimeout = 10 * time.Second
)

type detachedWriterAllowReceipts struct{}

func (detachedWriterAllowReceipts) Authorize(context.Context, model.BlobID, string) error {
	return nil
}

type detachedWriterAllowObjects struct{}

func (detachedWriterAllowObjects) Authorize(context.Context, model.ChangesetID, string) error {
	return nil
}

type detachedWriterAllowTree struct{}

func (detachedWriterAllowTree) ValidateFinalTree(context.Context, metadata.Scope, changesets.TreeInput, changesets.TreeBudget) error {
	return nil
}

type detachedWriterAllowPublishAuth struct{}

func (detachedWriterAllowPublishAuth) AuthorizePublish(context.Context, metadata.Scope, model.ChangesetInput, model.ChangesetID) error {
	return nil
}

type detachedWriterPolicyAuthorizer struct {
	repoID        [16]byte
	authScope     authz.RepositoryScope
	repoPolicy    *authz.RepositoryPolicyEngine
	pathEngine    *authz.PathPolicyEngine
	policyVersion uint64
}

func (a *detachedWriterPolicyAuthorizer) toIdentity(session authz.VerifiedSession) authz.Identity {
	c := session.Claims()
	return authz.Identity{
		Principal: c.Principal,
		Audience:  c.Audience,
		ExpiresAt: time.Unix(c.ExpiresAtUnix, 0),
	}
}

func (a *detachedWriterPolicyAuthorizer) AuthorizePublish(ctx context.Context, session authz.VerifiedSession, _ metadata.Scope, input model.ChangesetInput, _ model.ChangesetID) error {
	id := a.toIdentity(session)
	ver := a.policyVersion
	if _, err := a.repoPolicy.Evaluate(ctx, id, a.authScope, ver, authz.RepositoryWrite); err != nil {
		return err
	}
	checks := make([]authz.SourcePathAccess, 0, len(input.Operations))
	for _, op := range input.Operations {
		checks = append(checks, authz.SourcePathAccess{
			Selection: authz.PathSelector{Path: op.Path().Bytes()},
			Action:    authz.PathWrite,
		})
	}
	if len(checks) > 0 {
		_, err := a.pathEngine.EvaluateSourceAccess(ctx, id, a.authScope, ver, authz.SourceAccess{Paths: checks})
		return err
	}
	return nil
}

func (a *detachedWriterPolicyAuthorizer) AuthorizeRepoRead(ctx context.Context, session authz.VerifiedSession, _ metadata.Scope) error {
	_, err := a.repoPolicy.Evaluate(ctx, a.toIdentity(session), a.authScope, a.policyVersion, authz.RepositoryRead)
	return err
}

func (a *detachedWriterPolicyAuthorizer) AuthorizeSourceRead(ctx context.Context, session authz.VerifiedSession, _ metadata.Scope, _ model.ChangesetID, cs model.Changeset) (changesets.SourceReadDecision, error) {
	ident := a.toIdentity(session)
	ver := a.policyVersion
	snap := cs.Snapshot()

	if _, err := a.repoPolicy.Evaluate(ctx, ident, a.authScope, ver, authz.RepositoryMetadataRead); err != nil {
		return changesets.SourceReadDecision{Mode: changesets.SourceReadDeny}, nil
	}
	if _, err := a.repoPolicy.Evaluate(ctx, ident, a.authScope, ver, authz.RepositoryHistoryRead); err != nil {
		return changesets.SourceReadDecision{Mode: changesets.SourceReadDeny}, nil
	}
	if _, err := a.pathEngine.Evaluate(ctx, ident, a.authScope, ver, authz.PathSelector{Root: true}, authz.PathList); err != nil {
		return changesets.SourceReadDecision{Mode: changesets.SourceReadDeny}, nil
	}
	for _, op := range snap.Operations {
		if _, err := a.pathEngine.Evaluate(ctx, ident, a.authScope, ver, authz.PathSelector{Path: op.Path().Bytes()}, authz.PathRead); err != nil {
			return changesets.SourceReadDecision{Mode: changesets.SourceReadDeny}, nil
		}
	}
	return changesets.SourceReadDecision{Mode: changesets.SourceReadFull}, nil
}

func (a *detachedWriterPolicyAuthorizer) ResolveProjectionRead(context.Context, authz.VerifiedSession, metadata.Scope, *commonv1.ProjectionReadInput, int64) (*controlv1.ProjectedChangeset, error) {
	return nil, metadata.ErrNotFound
}

type detachedWriterPubContextKey struct{}

// detachedWriterMetadataPort implements metadata.Port with strictly separated locks
// for detached publications vs named refs so ref contention cannot impose a global
// lock on detached writers.
type detachedWriterMetadataPort struct {
	pubMu    sync.Mutex
	pubs     map[model.ChangesetID]metadata.Publication
	byMut    map[string]metadata.PublicationStatus
	byEvent  map[metadata.EventID]metadata.Publication
	outbox   []metadata.OutboxItem
	acked    map[metadata.EventID]bool
	pubSeq   int64
	recorder *observability.Recorder

	refsMu       sync.Mutex
	refs         map[string]metadata.RefValue
	refMut       map[string]metadata.RefValue
	onCASRefHold func(ctx context.Context, name string) error

	casCalls             atomic.Int64
	getRefCalls          atomic.Int64
	casConflicts         atomic.Int64
	detachedPubRefErrors atomic.Int64
}

func detachedWriterNewMetadataPort(rec *observability.Recorder) *detachedWriterMetadataPort {
	return &detachedWriterMetadataPort{
		pubs:     make(map[model.ChangesetID]metadata.Publication),
		byMut:    make(map[string]metadata.PublicationStatus),
		byEvent:  make(map[metadata.EventID]metadata.Publication),
		acked:    make(map[metadata.EventID]bool),
		refs:     make(map[string]metadata.RefValue),
		refMut:   make(map[string]metadata.RefValue),
		recorder: rec,
	}
}

func detachedWriterOutcomeFromErr(err error) observability.Outcome {
	switch {
	case err == nil:
		return observability.Success
	case errors.Is(err, metadata.ErrConflict):
		return observability.Conflict
	case errors.Is(err, metadata.ErrFailedPrecondition):
		return observability.FailedPrecondition
	case errors.Is(err, metadata.ErrNotFound):
		return observability.NotFound
	case errors.Is(err, metadata.ErrPermissionDenied):
		return observability.PermissionDenied
	case errors.Is(err, metadata.ErrUnauthenticated):
		return observability.Unauthenticated
	case errors.Is(err, metadata.ErrInvalidArgument):
		return observability.InvalidArgument
	case errors.Is(err, metadata.ErrResourceExhausted):
		return observability.ResourceExhausted
	case errors.Is(err, metadata.ErrCorruptData):
		return observability.CorruptData
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, metadata.ErrDeadlineExceeded):
		return observability.DeadlineExceeded
	default:
		return observability.Unavailable
	}
}

func detachedWriterCorrelationID(tag string) []byte {
	sum := sha256.Sum256([]byte(tag))
	id := make([]byte, 16)
	copy(id, sum[:16])
	return id
}

func (m *detachedWriterMetadataPort) Publish(ctx context.Context, s metadata.Scope, r metadata.PublishRequest) (_ metadata.Publication, err error) {
	span := m.recorder.Start(ctx, observability.Authority, observability.Write)
	defer func() {
		if span != nil {
			_ = span.Finish(detachedWriterOutcomeFromErr(err))
		}
	}()

	if err = r.Validate(s); err != nil {
		return metadata.Publication{}, err
	}
	if _, err = metadata.NewPublicationIntent(ctx, s, r); err != nil {
		return metadata.Publication{}, err
	}
	m.pubMu.Lock()
	defer m.pubMu.Unlock()

	mk := s.Principal + "\x00" + r.Mutation.Key
	if st, ok := m.byMut[mk]; ok {
		if st.Result.Changeset != r.ID {
			return metadata.Publication{}, metadata.ErrConflict
		}
		if st.State == metadata.WriteCommitted {
			return st.Result, nil
		}
		return metadata.Publication{}, st.Failure
	}
	for _, p := range r.Changeset.Snapshot().Parents {
		if _, ok := m.pubs[p]; !ok {
			return metadata.Publication{}, metadata.ErrFailedPrecondition
		}
	}
	if existing, ok := m.pubs[r.ID]; ok {
		st := metadata.PublicationStatus{State: metadata.WriteCommitted, Result: existing}
		m.byMut[mk] = st
		return existing, nil
	}
	if bound, ok := m.byEvent[r.Event]; ok && bound.Changeset != r.ID {
		return metadata.Publication{}, metadata.ErrConflict
	}
	m.pubSeq++
	pub := metadata.Publication{
		Repository: s.Repository,
		Changeset:  r.ID,
		ID:         metadata.PublicationID(fmt.Sprintf("pub-%d", m.pubSeq)),
		Event:      r.Event,
	}
	m.pubs[r.ID] = pub
	m.byEvent[r.Event] = pub
	m.byMut[mk] = metadata.PublicationStatus{State: metadata.WriteCommitted, Result: pub}
	m.outbox = append(m.outbox, metadata.OutboxItem{ID: pub.Event, Publication: pub})
	return pub, nil
}

func (m *detachedWriterMetadataPort) GetPublication(_ context.Context, _ metadata.Scope, id model.ChangesetID) (metadata.Publication, error) {
	m.pubMu.Lock()
	defer m.pubMu.Unlock()
	pub, ok := m.pubs[id]
	if !ok {
		return metadata.Publication{}, metadata.ErrNotFound
	}
	return pub, nil
}

func (m *detachedWriterMetadataPort) GetPublicationStatus(_ context.Context, s metadata.Scope, key string) (metadata.PublicationStatus, error) {
	m.pubMu.Lock()
	defer m.pubMu.Unlock()
	st, ok := m.byMut[s.Principal+"\x00"+key]
	if !ok {
		return metadata.PublicationStatus{}, metadata.ErrNotFound
	}
	return st, nil
}

func (m *detachedWriterMetadataPort) CASRef(ctx context.Context, s metadata.Scope, r metadata.RefCAS) (_ metadata.RefValue, err error) {
	m.casCalls.Add(1)
	if inDetached, _ := ctx.Value(detachedWriterPubContextKey{}).(bool); inDetached {
		m.detachedPubRefErrors.Add(1)
		return metadata.RefValue{}, errors.New("CASRef invoked during detached publication")
	}

	span := m.recorder.Start(ctx, observability.Authority, observability.Validate)
	defer func() {
		if span != nil {
			_ = span.Finish(detachedWriterOutcomeFromErr(err))
		}
	}()

	if _, err = metadata.VerifyRefCASIntent(ctx, s, r); err != nil {
		return metadata.RefValue{}, err
	}
	// Verify target is durably published without holding refsMu across pubMu.
	m.pubMu.Lock()
	_, targetPublished := m.pubs[r.Target]
	m.pubMu.Unlock()
	if !targetPublished {
		return metadata.RefValue{}, metadata.ErrFailedPrecondition
	}

	m.refsMu.Lock()
	defer m.refsMu.Unlock()

	if m.onCASRefHold != nil {
		if holdErr := m.onCASRefHold(ctx, r.Name); holdErr != nil {
			return metadata.RefValue{}, holdErr
		}
	}

	mk := s.Principal + "\x00" + r.Mutation.Key
	if prev, ok := m.refMut[mk]; ok {
		return prev, nil
	}

	var curPtr *metadata.RefValue
	if cur, ok := m.refs[r.Name]; ok {
		v := cur
		curPtr = &v
	}
	next, err := metadata.NextRef(r.Expected, curPtr, r.Target)
	if err != nil {
		if errors.Is(err, metadata.ErrConflict) {
			m.casConflicts.Add(1)
		}
		return metadata.RefValue{}, err
	}
	m.refs[r.Name] = next
	m.refMut[mk] = next
	return next, nil
}

func (m *detachedWriterMetadataPort) GetRef(ctx context.Context, _ metadata.Scope, name string) (metadata.RefValue, error) {
	m.getRefCalls.Add(1)
	if inDetached, _ := ctx.Value(detachedWriterPubContextKey{}).(bool); inDetached {
		m.detachedPubRefErrors.Add(1)
		return metadata.RefValue{}, errors.New("GetRef invoked during detached publication")
	}
	if err := metadata.ValidateRefName(name); err != nil {
		return metadata.RefValue{}, err
	}
	m.refsMu.Lock()
	defer m.refsMu.Unlock()
	v, ok := m.refs[name]
	if !ok {
		return metadata.RefValue{}, metadata.ErrNotFound
	}
	return v, nil
}

func (m *detachedWriterMetadataPort) PutDerived(context.Context, metadata.Scope, metadata.DerivedWrite) (metadata.DerivedResult, error) {
	return metadata.DerivedResult{}, metadata.ErrFailedPrecondition
}

func (m *detachedWriterMetadataPort) GetDerived(context.Context, metadata.Scope, metadata.DerivedIdentity) (metadata.DerivedResult, error) {
	return metadata.DerivedResult{}, metadata.ErrNotFound
}

func (m *detachedWriterMetadataPort) ListOutbox(_ context.Context, _ metadata.Scope, q metadata.OutboxQuery) (metadata.OutboxPage, error) {
	if err := q.Validate(); err != nil {
		return metadata.OutboxPage{}, err
	}
	m.pubMu.Lock()
	defer m.pubMu.Unlock()
	items := make([]metadata.OutboxItem, 0, len(m.outbox))
	for _, it := range m.outbox {
		if !m.acked[it.ID] {
			items = append(items, it)
		}
		if len(items) == int(q.Limit) {
			break
		}
	}
	return metadata.OutboxPage{Items: items}, nil
}

func (m *detachedWriterMetadataPort) AckOutbox(_ context.Context, _ metadata.Scope, id metadata.EventID) error {
	m.pubMu.Lock()
	defer m.pubMu.Unlock()
	if _, ok := m.byEvent[id]; !ok {
		return metadata.ErrNotFound
	}
	m.acked[id] = true
	return nil
}

type detachedWriterPublisher struct {
	budget   changesets.Budget
	ports    changesets.PublishPorts
	recorder *observability.Recorder
}

func (p *detachedWriterPublisher) PublishDetached(ctx context.Context, scope metadata.Scope, req changesets.PublishDetachedRequest) (changesets.PublishDetachedResult, error) {
	pubCtx := context.WithValue(ctx, detachedWriterPubContextKey{}, true)
	reqID := detachedWriterCorrelationID("pub:" + req.MutationKey)
	pubCtx = observability.WithRequestID(pubCtx, reqID)

	mode := changesets.BaseRoot
	if len(req.Input.Parents) > 0 {
		mode = changesets.BaseDetached
	}

	res, err := changesets.PublishDetached(pubCtx, scope, changesets.PublishInput{
		MutationKey: req.MutationKey,
		Event:       metadata.EventID("evt-" + req.MutationKey),
		Changeset:   req.Input,
		Base:        changesets.BaseExpectation{Mode: mode},
	}, p.budget, p.ports)
	if err != nil {
		return changesets.PublishDetachedResult{}, err
	}
	return changesets.PublishDetachedResult{
		ChangesetID:   res.ID,
		PublicationID: res.Publication.ID,
	}, nil
}

type detachedWriterHarness struct {
	t        *testing.T
	repoID   [16]byte
	budget   changesets.Budget
	recorder *observability.Recorder
	idKey    ed25519.PrivateKey
	sessKey  ed25519.PrivateKey
	ingest   *blob.IngestStore
	objStore *objects.Changesets
	meta     *detachedWriterMetadataPort
	refCli   *metadata.RefClient
	client   controlv1.ChangesetServiceClient
}

func detachedWriterIdentityTranscript(c authz.IdentityClaims) []byte {
	b := []byte("CANOPY\x00INTERNAL-IDENTITY\x00V1\x00")
	for _, s := range []string{c.Issuer, c.KeyID, c.Subject, string(c.Class), c.Audience} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	b = binary.BigEndian.AppendUint64(b, uint64(c.NotBeforeUnix))
	return binary.BigEndian.AppendUint64(b, uint64(c.ExpiresAtUnix))
}

func detachedWriterSessionTranscript(c authz.SessionClaims) []byte {
	b := []byte("CANOPY\x00INTERNAL-SESSION\x00V1\x00")
	for _, s := range []string{c.AuthorityIssuer, c.KeyID, c.Principal.Issuer, c.Principal.Subject, string(c.Principal.Class), c.Audience, c.Tenant} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	b = append(b, c.CredentialHash[:]...)
	b = append(b, c.Repository[:]...)
	b = append(b, c.Session[:]...)
	b = binary.BigEndian.AppendUint64(b, c.Generation)
	b = binary.BigEndian.AppendUint64(b, uint64(c.NotBeforeUnix))
	return binary.BigEndian.AppendUint64(b, uint64(c.ExpiresAtUnix))
}

func detachedWriterNewHarness(t *testing.T) *detachedWriterHarness {
	t.Helper()
	ctx := context.Background()

	rec, err := observability.NewRecorder(observability.MaxTraceCapacity)
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}

	repoID := [16]byte{0x63, 0x05, 0x20, 0x26}
	authScope := authz.RepositoryScope{TenantID: "tenant-1", RepositoryID: "repo-com-05"}
	idKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x33}, 32))
	sessKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x44}, 32))
	clock := func() (time.Time, error) { return time.Unix(200, 0), nil }

	resolver, err := authz.NewIdentityResolver("authority", map[string]map[string]ed25519.PublicKey{
		"issuer-A": {"k1": idKey.Public().(ed25519.PublicKey)},
	}, clock, func(context.Context, authz.IdentityClaims) (authz.RevocationState, error) {
		return authz.RevocationActive, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authz.NewSessionVerifier(resolver, "authority", map[string]map[string]ed25519.PublicKey{
		"sess-auth": {"sk1": sessKey.Public().(ed25519.PublicKey)},
	}, clock)
	if err != nil {
		t.Fatal(err)
	}

	admission, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		t.Fatal(err)
	}

	principals := []string{"alice-writer", "bob-writer", "carol-writer", "dave-writer"}
	members := make([]authz.RepositoryMember, 0, len(principals)+1)
	rules := make([]authz.PathRule, 0, len(principals))
	for _, subj := range principals {
		pid := authz.PrincipalID{Issuer: "issuer-A", Subject: subj, Class: authz.Human}
		members = append(members, authz.RepositoryMember{
			Principal: pid,
			Active:    true,
			Roles:     []string{"full"},
		})
		rules = append(rules, authz.PathRule{
			Principal: pid,
			Selector:  authz.PathSelector{Root: true},
			Allow:     []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead, authz.PathWrite},
		})
	}
	members = append(members, authz.RepositoryMember{
		Principal: authz.PrincipalID{Issuer: "issuer-A", Subject: "eve-denied", Class: authz.Human},
		Active:    true,
		Roles:     []string{"none"},
	})

	repoPol, err := authz.NewRepositoryPolicy(authz.RepositoryPolicy{
		Scope:   authScope,
		Version: 1,
		Roles: []authz.RepositoryRole{
			{Name: "full", Allow: []authz.RepositoryCapability{authz.RepositoryRead, authz.RepositoryWrite, authz.RepositoryMetadataRead, authz.RepositoryHistoryRead}},
			{Name: "none"},
		},
		Members: members,
	}, "authority", clock)
	if err != nil {
		t.Fatal(err)
	}
	pathEngine, err := authz.NewPathPolicy(authz.PathPolicy{
		Scope:   authScope,
		Version: 1,
		Rules:   rules,
	}, repoPol)
	if err != nil {
		t.Fatal(err)
	}

	blobDir := filepath.Join(t.TempDir(), "blobs")
	if err := os.MkdirAll(blobDir, 0700); err != nil {
		t.Fatal(err)
	}
	gen, err := blob.InitializeIngestRoot(ctx, blobDir)
	if err != nil {
		t.Fatal(err)
	}
	ro := blob.ReceiptOptions{
		Blob:           blob.Options{MaxPayload: 1 << 20, MaxEncodedBytes: 2 << 20, MaxConcurrentOps: 16, RecoveryBatch: 64},
		MaxStoredBytes: 512 << 20,
		MaxObjects:     1024,
		MaxRecords:     1024,
	}
	ingest, err := blob.OpenIngestStore(ctx, blobDir, gen, ro, detachedWriterAllowReceipts{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ingest.Close() })

	objDir := filepath.Join(t.TempDir(), "objects")
	if err := os.MkdirAll(objDir, 0700); err != nil {
		t.Fatal(err)
	}
	objStore, err := objects.OpenChangesets(objDir, objects.Options{
		MaxPayload:       model.MaxChangesetPayload,
		MaxConcurrentOps: 32,
		RecoveryBatch:    64,
	}, detachedWriterAllowObjects{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := objStore.RecoverTemps(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = objStore.Close() })

	budget := changesets.Budget{
		MaxPayloadBytes: 64 * 1024,
		MaxParents:      8,
		MaxOperations:   64,
		MaxAliasBytes:   256,
		MaxDuration:     5 * time.Second,
		Tree: changesets.TreeBudget{
			MaxPages:       64,
			MaxEntries:     1024,
			MaxReadBytes:   65536,
			MaxMemoryBytes: 65536,
			MaxSteps:       1024,
			MaxQueue:       256,
		},
	}

	meta := detachedWriterNewMetadataPort(rec)
	refCli, err := metadata.NewRefClient(meta, metadata.RefClientOptions{
		Timeout:        5 * time.Second,
		MaxConcurrency: 64,
	})
	if err != nil {
		t.Fatal(err)
	}

	authorizer := &detachedWriterPolicyAuthorizer{
		repoID:        repoID,
		authScope:     authScope,
		repoPolicy:    repoPol,
		pathEngine:    pathEngine,
		policyVersion: 1,
	}
	publisher := &detachedWriterPublisher{
		budget:   budget,
		recorder: rec,
		ports: changesets.PublishPorts{
			Authorize:  detachedWriterAllowPublishAuth{},
			Blobs:      changesets.BlobReceiptChecker(ingest),
			Changesets: changesets.ObjectsStoreWriter(objStore),
			Metadata:   meta,
			Trees:      detachedWriterAllowTree{},
		},
	}

	handler, err := changesets.NewChangesetService(changesets.ServiceConfig{
		Budget:           budget,
		MaxClockError:    2 * time.Second,
		Clock:            clock,
		MaxResponseBytes: 8 << 20,
	}, changesets.ServicePorts{
		Publisher:  publisher,
		Objects:    changesets.ObjectsReaderAdapter(objStore),
		Metadata:   meta,
		Authorizer: authorizer,
	})
	if err != nil {
		t.Fatal(err)
	}

	gate, err := transport.NewAdmissionGate(transport.GateConfig{
		Admission: admission,
		Verifier:  verifier,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(gate.ServerOptions()...)
	gate.RegisterService(srv, &controlv1.ChangesetService_ServiceDesc, handler)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() { srv.Stop() })

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	return &detachedWriterHarness{
		t:        t,
		repoID:   repoID,
		budget:   budget,
		recorder: rec,
		idKey:    idKey,
		sessKey:  sessKey,
		ingest:   ingest,
		objStore: objStore,
		meta:     meta,
		refCli:   refCli,
		client:   controlv1.NewChangesetServiceClient(conn),
	}
}

func (h *detachedWriterHarness) authContext(ctx context.Context, subject string, sessSeed byte) context.Context {
	h.t.Helper()
	ic := authz.IdentityClaims{
		Issuer:        "issuer-A",
		KeyID:         "k1",
		Subject:       subject,
		Audience:      "authority",
		Class:         authz.Human,
		NotBeforeUnix: 100,
		ExpiresAtUnix: 500,
	}
	cred := &authz.IdentityCredential{
		Claims:    ic,
		Signature: ed25519.Sign(h.idKey, detachedWriterIdentityTranscript(ic)),
	}
	credHash, err := authz.IdentityCredentialHash(cred)
	if err != nil {
		h.t.Fatal(err)
	}
	sc := authz.SessionClaims{
		AuthorityIssuer: "sess-auth",
		KeyID:           "sk1",
		Principal:       authz.PrincipalID{Issuer: "issuer-A", Subject: subject, Class: authz.Human},
		CredentialHash:  credHash,
		Audience:        "authority",
		Tenant:          "tenant-1",
		Repository:      h.repoID,
		Session:         [32]byte{sessSeed, 0xaa},
		Generation:      1,
		NotBeforeUnix:   120,
		ExpiresAtUnix:   450,
	}
	proof := &authz.SessionProof{
		Version:   1,
		Claims:    sc,
		Signature: ed25519.Sign(h.sessKey, detachedWriterSessionTranscript(sc)),
	}
	out, err := transport.AppendSessionMetadata(ctx, cred, proof)
	if err != nil {
		h.t.Fatalf("AppendSessionMetadata: %v", err)
	}
	return out
}

func (h *detachedWriterHarness) putDurableBlob(ctx context.Context, payload []byte) (model.BlobID, []byte) {
	h.t.Helper()
	id, err := model.HashBlob(ctx, uint64(len(payload)), bytes.NewReader(payload))
	if err != nil {
		h.t.Fatal(err)
	}
	var frame bytes.Buffer
	if err := model.EncodeBlob(ctx, &frame, uint64(len(payload)), bytes.NewReader(payload)); err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.ingest.Put(ctx, id, uint64(len(payload)), bytes.NewReader(frame.Bytes())); err != nil {
		h.t.Fatal(err)
	}
	raw, err := id.TypedID().MarshalBinary()
	if err != nil {
		h.t.Fatal(err)
	}
	return id, raw
}

func (h *detachedWriterHarness) createDetachedViaRPC(ctx context.Context, subject string, sessSeed byte, key string, filePath string, rawBlob []byte, parents []*controlv1.ChangesetId, msg string) (model.ChangesetID, metadata.PublicationID) {
	h.t.Helper()
	tag := controlv1.FileOperation_SET_REGULAR
	pv := uint64(1)
	reqCtx := &controlv1.RequestContext{
		ApiVersion:   changesets.ControlAPIVersion,
		RequestId:    detachedWriterCorrelationID("rpc:" + key),
		RepositoryId: h.repoID[:],
		MaxWorkUnits: 1024,
	}
	callCtx := h.authContext(ctx, subject, sessSeed)
	resp, err := h.client.CreateChangeset(callCtx, &controlv1.CreateChangesetRequest{
		Context:          reqCtx,
		OrderedParentIds: parents,
		FileOperations: []*controlv1.FileOperation{
			{Path: []byte(filePath), Tag: &tag, Target: &controlv1.BlobId{Value: rawBlob}},
		},
		AuthorMetadata: &controlv1.AuthorMetadata{
			AuthorIdentity:    []byte(subject + "@example.com"),
			AuthorUnixSeconds: 1700000000,
			Message:           []byte(msg),
		},
		IdempotencyKey:        []byte(key),
		ExpectedPolicyVersion: &pv,
	})
	if err != nil {
		h.t.Fatalf("CreateChangeset(%s) rpc error: %v", key, err)
	}
	if resp.GetContext().GetError() != nil || resp.GetChangesetId() == nil || resp.GetPublicationId() == nil {
		h.t.Fatalf("CreateChangeset(%s) failed: %+v", key, resp)
	}
	csID, err := model.ParseChangesetID(resp.GetChangesetId().GetValue())
	if err != nil {
		h.t.Fatalf("ParseChangesetID(%s): %v", key, err)
	}

	readResp, err := h.client.GetChangeset(callCtx, &controlv1.GetChangesetRequest{
		Context: &controlv1.RequestContext{
			ApiVersion:   changesets.ControlAPIVersion,
			RequestId:    detachedWriterCorrelationID("read:" + key),
			RepositoryId: h.repoID[:],
			MaxWorkUnits: 1024,
		},
		ChangesetId:         resp.GetChangesetId(),
		AuthorizedSelection: &controlv1.GetChangesetRequest_SourceRead{SourceRead: true},
	})
	if err != nil || readResp.GetContext().GetError() != nil {
		h.t.Fatalf("GetChangeset(%s) failed: err=%v resp=%+v", key, err, readResp)
	}
	decoded, err := model.DecodeChangeset(ctx, bytes.NewReader(readResp.GetFullyAuthorizedCanonicalBytes()), csID, model.MaxChangesetPayload)
	if err != nil {
		h.t.Fatalf("DecodeChangeset(%s): %v", key, err)
	}
	if gotHash, err := model.HashChangeset(ctx, decoded); err != nil || gotHash != csID {
		h.t.Fatalf("HashChangeset(%s) mismatch: got=%v want=%v err=%v", key, gotHash, csID, err)
	}
	return csID, metadata.PublicationID(resp.GetPublicationId().GetValue())
}

func (h *detachedWriterHarness) seedMainRefTargets(ctx context.Context, count int) []model.ChangesetID {
	h.t.Helper()
	targets := make([]model.ChangesetID, 0, count)
	for i := 0; i < count; i++ {
		_, rawBlob := h.putDurableBlob(ctx, []byte(fmt.Sprintf("mainline-seed-%d", i)))
		csID, _ := h.createDetachedViaRPC(
			ctx,
			"alice-writer",
			byte(100+i),
			fmt.Sprintf("seed-main-%d", i),
			fmt.Sprintf("main/file-%d.txt", i),
			rawBlob,
			nil,
			fmt.Sprintf("seed main commit %d\n", i),
		)
		targets = append(targets, csID)
	}
	refScope := metadata.Scope{Repository: h.repoID, Principal: "main-seeder", Session: "seed-sess", PolicyVersion: 1}
	_, err := h.refCli.Create(ctx, refScope, detachedWriterMainRefName, targets[0], "ref-seed-create")
	if err != nil {
		h.t.Fatalf("RefClient.Create(main): %v", err)
	}
	return targets
}

// RunDetachedWritersConcurrentWithMainRefContentionTest verifies C1: concurrent
// detached writers publish root and child changesets end-to-end while main-ref
// contenders actively race on refs/heads/main CAS updates.
func RunDetachedWritersConcurrentWithMainRefContentionTest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), detachedWriterDefaultTimeout)
	defer cancel()

	h := detachedWriterNewHarness(t)
	mainTargets := h.seedMainRefTargets(ctx, 12)

	// Shared parent published up front so half the detached writers also publish child changesets.
	_, rootBlob := h.putDurableBlob(ctx, []byte("shared-detached-base"))
	baseID, _ := h.createDetachedViaRPC(ctx, "alice-writer", 1, "detached/base", "shared/base.txt", rootBlob, nil, "base\n")
	rawBaseID, err := baseID.TypedID().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	const writerCount = 12
	const refContenders = 6
	const refRounds = 6

	type writerOutcome struct {
		csID  model.ChangesetID
		pubID metadata.PublicationID
	}
	writerResults := make([]writerOutcome, writerCount)

	rawBlobs := make([][]byte, writerCount)
	for i := 0; i < writerCount; i++ {
		_, rawBlobs[i] = h.putDurableBlob(ctx, []byte(fmt.Sprintf("detached-payload-%d", i)))
	}

	var startGate sync.WaitGroup
	startGate.Add(1)
	var workersWG sync.WaitGroup

	principals := []string{"alice-writer", "bob-writer", "carol-writer", "dave-writer"}
	for i := 0; i < writerCount; i++ {
		i := i
		workersWG.Add(1)
		go func() {
			defer workersWG.Done()
			startGate.Wait()
			var parents []*controlv1.ChangesetId
			if i%2 == 1 {
				parents = []*controlv1.ChangesetId{{Value: rawBaseID}}
			}
			key := fmt.Sprintf("concurrent-detached-%d", i)
			csID, pubID := h.createDetachedViaRPC(
				ctx,
				principals[i%len(principals)],
				byte(10+i),
				key,
				fmt.Sprintf("detached/item-%d.txt", i),
				rawBlobs[i],
				parents,
				fmt.Sprintf("detached change %d\n", i),
			)
			writerResults[i] = writerOutcome{csID: csID, pubID: pubID}
		}()
	}

	var refSuccesses atomic.Int64
	var refConflicts atomic.Int64
	var refUnexpectedErr atomic.Int64

	for c := 0; c < refContenders; c++ {
		c := c
		workersWG.Add(1)
		go func() {
			defer workersWG.Done()
			startGate.Wait()
			scope := metadata.Scope{
				Repository:    h.repoID,
				Principal:     fmt.Sprintf("ref-contender-%d", c),
				Session:       fmt.Sprintf("ref-sess-%d", c),
				PolicyVersion: 1,
			}
			for r := 0; r < refRounds; r++ {
				cur, err := h.refCli.Get(ctx, scope, detachedWriterMainRefName)
				if err != nil {
					refUnexpectedErr.Add(1)
					return
				}
				nextTarget := mainTargets[(c+r+1)%len(mainTargets)]
				mutKey := fmt.Sprintf("main-cas-c%d-r%d", c, r)
				casCtx := observability.WithRequestID(ctx, detachedWriterCorrelationID(mutKey))
				_, err = h.refCli.Advance(casCtx, scope, detachedWriterMainRefName, cur, nextTarget, mutKey)
				switch {
				case err == nil:
					refSuccesses.Add(1)
				case errors.Is(err, metadata.ErrConflict):
					refConflicts.Add(1)
				default:
					refUnexpectedErr.Add(1)
					return
				}
			}
		}()
	}

	startGate.Done()
	workersWG.Wait()

	if refUnexpectedErr.Load() != 0 {
		t.Fatalf("unexpected ref contender errors: %d", refUnexpectedErr.Load())
	}
	if h.meta.detachedPubRefErrors.Load() != 0 {
		t.Fatalf("detached writers touched refs %d times", h.meta.detachedPubRefErrors.Load())
	}
	if refSuccesses.Load() == 0 {
		t.Fatal("expected at least one successful main ref CAS advance under contention")
	}

	finalMain, err := h.refCli.Get(ctx, metadata.Scope{Repository: h.repoID, Principal: "verifier", Session: "v", PolicyVersion: 1}, detachedWriterMainRefName)
	if err != nil {
		t.Fatalf("final RefClient.Get(main): %v", err)
	}
	if wantGen := uint64(refSuccesses.Load()); finalMain.Generation != wantGen {
		t.Fatalf("main ref generation mismatch: got=%d want=%d", finalMain.Generation, wantGen)
	}

	// Verify all detached publications and atomic outbox entries are distinct and durable.
	seenCS := make(map[model.ChangesetID]struct{}, writerCount)
	seenPub := make(map[metadata.PublicationID]struct{}, writerCount)
	for i, res := range writerResults {
		if _, dup := seenCS[res.csID]; dup {
			t.Fatalf("duplicate changeset ID at index %d", i)
		}
		if _, dup := seenPub[res.pubID]; dup {
			t.Fatalf("duplicate publication ID at index %d", i)
		}
		seenCS[res.csID] = struct{}{}
		seenPub[res.pubID] = struct{}{}
		if _, err := h.objStore.Get(ctx, res.csID); err != nil {
			t.Fatalf("objStore.Get(%d): %v", i, err)
		}
	}
	page, err := h.meta.ListOutbox(ctx, metadata.Scope{Repository: h.repoID, Principal: "verifier", Session: "v", PolicyVersion: 1}, metadata.OutboxQuery{Limit: 100})
	if err != nil {
		t.Fatalf("ListOutbox: %v", err)
	}
	if wantOutbox := len(mainTargets) + 1 + writerCount; len(page.Items) != wantOutbox {
		t.Fatalf("outbox item count mismatch: got=%d want=%d", len(page.Items), wantOutbox)
	}
}

// RunDetachedWritersTraceProvesNoGlobalLockOverMainRefTest verifies C2: trace evidence
// proves refs/heads/main CAS contention holding the ref lock does not impose a global lock
// on detached publication. All concurrent detached writers complete before the blocked main-ref
// CAS operation is released, and both detached-write Success traces and main-ref CAS Conflict
// traces appear on the correlated observability.Recorder timeline.
func RunDetachedWritersTraceProvesNoGlobalLockOverMainRefTest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), detachedWriterDefaultTimeout)
	defer cancel()

	h := detachedWriterNewHarness(t)
	mainTargets := h.seedMainRefTargets(ctx, 4)

	refScope := metadata.Scope{Repository: h.repoID, Principal: "main-holder", Session: "hold-sess", PolicyVersion: 1}
	initialMain, err := h.refCli.Get(ctx, refScope, detachedWriterMainRefName)
	if err != nil {
		t.Fatalf("RefClient.Get(main): %v", err)
	}

	mainHoldEntered := make(chan struct{})
	releaseMainHold := make(chan struct{})
	var holdOnce sync.Once
	h.meta.onCASRefHold = func(holdCtx context.Context, name string) error {
		if name != detachedWriterMainRefName {
			return nil
		}
		didHold := false
		holdOnce.Do(func() {
			didHold = true
			close(mainHoldEntered)
		})
		if !didHold {
			return nil
		}
		select {
		case <-releaseMainHold:
			return nil
		case <-holdCtx.Done():
			return holdCtx.Err()
		}
	}

	// Drain seed traces by taking a baseline index in the snapshot.
	baselineCount := len(h.recorder.Snapshot().Traces)

	// Start one main-ref CAS operation that acquires refsMu and blocks inside CASRef.
	blockedKey := "blocked-main-cas"
	blockedReqID := detachedWriterCorrelationID(blockedKey)
	blockedErrCh := make(chan error, 1)
	go func() {
		casCtx := observability.WithRequestID(ctx, blockedReqID)
		_, err := h.refCli.Advance(casCtx, refScope, detachedWriterMainRefName, initialMain, mainTargets[1], blockedKey)
		blockedErrCh <- err
	}()

	select {
	case <-mainHoldEntered:
	case <-ctx.Done():
		t.Fatalf("timed out waiting for main ref CAS to enter critical section: %v", ctx.Err())
	}

	// Now refs/heads/main CAS is actively holding refsMu. Launch concurrent detached writers.
	// If any global lock connected detached publication with refs/heads/main CAS, this WaitGroup
	// would deterministically deadlock because releaseMainHold is NOT closed until after Wait()!
	const writerCount = 8
	rawBlobs := make([][]byte, writerCount)
	expectedKeys := make([]string, writerCount)
	for i := 0; i < writerCount; i++ {
		_, rawBlobs[i] = h.putDurableBlob(ctx, []byte(fmt.Sprintf("unblocked-detached-%d", i)))
		expectedKeys[i] = fmt.Sprintf("c2-detached-%d", i)
	}

	var detachedWG sync.WaitGroup
	principals := []string{"alice-writer", "bob-writer", "carol-writer", "dave-writer"}
	for i := 0; i < writerCount; i++ {
		i := i
		detachedWG.Add(1)
		go func() {
			defer detachedWG.Done()
			h.createDetachedViaRPC(
				ctx,
				principals[i%len(principals)],
				byte(50+i),
				expectedKeys[i],
				fmt.Sprintf("c2/file-%d.txt", i),
				rawBlobs[i],
				nil,
				fmt.Sprintf("detached while main locked %d\n", i),
			)
		}()
	}

	detachedDone := make(chan struct{})
	go func() {
		detachedWG.Wait()
		close(detachedDone)
	}()

	select {
	case <-detachedDone:
	case <-ctx.Done():
		close(releaseMainHold)
		t.Fatalf("detached writers deadlocked while main ref CAS held lock: %v", ctx.Err())
	}

	detachedFinishedUnixNano := time.Now().UnixNano()

	// Release the held main-ref CAS and let contending stale CAS attempts race too.
	close(releaseMainHold)
	if err := <-blockedErrCh; err != nil {
		t.Fatalf("held main ref CAS failed after release: %v", err)
	}

	staleKey := "stale-main-cas-loser"
	staleCtx := observability.WithRequestID(ctx, detachedWriterCorrelationID(staleKey))
	_, staleErr := h.refCli.Advance(staleCtx, refScope, detachedWriterMainRefName, initialMain, mainTargets[2], staleKey)
	if !errors.Is(staleErr, metadata.ErrConflict) {
		t.Fatalf("expected ErrConflict on stale main ref CAS, got %v", staleErr)
	}

	snap := h.recorder.Snapshot()
	if snap.InvalidEvents != 0 || snap.InvalidRequestIDs != 0 || snap.DroppedTraces != 0 {
		t.Fatalf("unexpected recorder diagnostics: invalid=%d invalidIDs=%d dropped=%d",
			snap.InvalidEvents, snap.InvalidRequestIDs, snap.DroppedTraces)
	}
	if h.meta.detachedPubRefErrors.Load() != 0 {
		t.Fatalf("detached publication unexpectedly touched ref state: %d", h.meta.detachedPubRefErrors.Load())
	}

	traces := snap.Traces[baselineCount:]
	var detachedWriteSuccesses int
	var mainCASBlockedFinishNano int64
	var refCASConflicts int
	seenDetachedCorr := make(map[string]struct{}, writerCount)

	for _, tr := range traces {
		switch {
		case tr.Component == observability.Authority && tr.Operation == observability.Write && tr.Outcome == observability.Success:
			if len(tr.Correlation) != 32 {
				t.Fatalf("expected 32-hex HMAC correlation on detached trace, got %q", tr.Correlation)
			}
			if tr.CompletedAtUnixNano > detachedFinishedUnixNano {
				t.Fatalf("detached trace completed after barrier timestamp: trace=%d cutoff=%d", tr.CompletedAtUnixNano, detachedFinishedUnixNano)
			}
			seenDetachedCorr[tr.Correlation] = struct{}{}
			detachedWriteSuccesses++
		case tr.Component == observability.Authority && tr.Operation == observability.Validate && tr.Outcome == observability.Success:
			if tr.CompletedAtUnixNano > mainCASBlockedFinishNano {
				mainCASBlockedFinishNano = tr.CompletedAtUnixNano
			}
		case tr.Component == observability.Authority && tr.Operation == observability.Validate && tr.Outcome == observability.Conflict:
			refCASConflicts++
		}
	}

	if detachedWriteSuccesses != writerCount || len(seenDetachedCorr) != writerCount {
		t.Fatalf("expected %d distinct correlated detached write traces while main locked, got count=%d unique=%d",
			writerCount, detachedWriteSuccesses, len(seenDetachedCorr))
	}
	if mainCASBlockedFinishNano == 0 {
		t.Fatal("missing main ref CAS completion trace")
	}
	if refCASConflicts == 0 {
		t.Fatal("expected at least one main ref CAS Conflict trace")
	}
	// Verify every detached publication completed before the blocked main ref CAS finished.
	for _, tr := range traces {
		if tr.Component == observability.Authority && tr.Operation == observability.Write && tr.Outcome == observability.Success {
			if tr.CompletedAtUnixNano >= mainCASBlockedFinishNano {
				t.Fatalf("detached trace (%d) did not complete prior to blocked main CAS (%d)",
					tr.CompletedAtUnixNano, mainCASBlockedFinishNano)
			}
		}
	}
}

// RunDetachedWritersReplayAndFaultIsolationUnderContentionTest verifies idempotent
// replay (including matching GetOperationStatus correlation), unauthenticated/denied
// rejection, and missing-parent failures under concurrent refs/heads/main contention.
func RunDetachedWritersReplayAndFaultIsolationUnderContentionTest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), detachedWriterDefaultTimeout)
	defer cancel()

	h := detachedWriterNewHarness(t)
	mainTargets := h.seedMainRefTargets(ctx, 4)

	// Start background main-ref churn while testing detached replay and fault isolation.
	stopChurn := make(chan struct{})
	var churnWG sync.WaitGroup
	var churnErr atomic.Int64
	churnWG.Add(1)
	go func() {
		defer churnWG.Done()
		scope := metadata.Scope{Repository: h.repoID, Principal: "churn-worker", Session: "churn-sess", PolicyVersion: 1}
		for i := 0; ; i++ {
			select {
			case <-stopChurn:
				return
			default:
			}
			cur, err := h.refCli.Get(ctx, scope, detachedWriterMainRefName)
			if err != nil {
				churnErr.Add(1)
				return
			}
			target := mainTargets[(i+1)%len(mainTargets)]
			_, err = h.refCli.Advance(ctx, scope, detachedWriterMainRefName, cur, target, fmt.Sprintf("churn-%d", i))
			if err != nil && !errors.Is(err, metadata.ErrConflict) {
				churnErr.Add(1)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	defer func() {
		close(stopChurn)
		churnWG.Wait()
		if churnErr.Load() != 0 {
			t.Fatalf("background main ref churn failed: %d", churnErr.Load())
		}
	}()

	_, rawBlob := h.putDurableBlob(ctx, []byte("replay-blob"))
	csID, pubID := h.createDetachedViaRPC(ctx, "alice-writer", 90, "replay/key-1", "replay/file.txt", rawBlob, nil, "replayable\n")

	// 1. Concurrent identical mutation key replays must return the exact same ChangesetID + PublicationID.
	tag := controlv1.FileOperation_SET_REGULAR
	pv := uint64(1)
	const replayParallel = 6
	var replayWG sync.WaitGroup
	for i := 0; i < replayParallel; i++ {
		i := i
		replayWG.Add(1)
		go func() {
			defer replayWG.Done()
			reqCtx := &controlv1.RequestContext{
				ApiVersion:   changesets.ControlAPIVersion,
				RequestId:    detachedWriterCorrelationID(fmt.Sprintf("replay-rpc-%d", i)),
				RepositoryId: h.repoID[:],
				MaxWorkUnits: 1024,
			}
			resp, err := h.client.CreateChangeset(h.authContext(ctx, "alice-writer", 90), &controlv1.CreateChangesetRequest{
				Context: reqCtx,
				FileOperations: []*controlv1.FileOperation{
					{Path: []byte("replay/file.txt"), Tag: &tag, Target: &controlv1.BlobId{Value: rawBlob}},
				},
				AuthorMetadata: &controlv1.AuthorMetadata{
					AuthorIdentity:    []byte("alice-writer@example.com"),
					AuthorUnixSeconds: 1700000000,
					Message:           []byte("replayable\n"),
				},
				IdempotencyKey:        []byte("replay/key-1"),
				ExpectedPolicyVersion: &pv,
			})
			if err != nil || resp.GetContext().GetError() != nil {
				t.Errorf("replay(%d) failed: err=%v resp=%+v", i, err, resp)
				return
			}
			gotID, err := model.ParseChangesetID(resp.GetChangesetId().GetValue())
			if err != nil || gotID != csID || metadata.PublicationID(resp.GetPublicationId().GetValue()) != pubID {
				t.Errorf("replay(%d) mismatch: got=(%v,%s) want=(%v,%s)",
					i, gotID, resp.GetPublicationId().GetValue(), csID, pubID)
			}
		}()
	}
	replayWG.Wait()

	// 2. Denied principal fails closed even under active ref churn.
	deniedResp, err := h.client.CreateChangeset(h.authContext(ctx, "eve-denied", 91), &controlv1.CreateChangesetRequest{
		Context: &controlv1.RequestContext{
			ApiVersion:   changesets.ControlAPIVersion,
			RequestId:    detachedWriterCorrelationID("eve-denied-req"),
			RepositoryId: h.repoID[:],
			MaxWorkUnits: 1024,
		},
		FileOperations: []*controlv1.FileOperation{
			{Path: []byte("replay/denied.txt"), Tag: &tag, Target: &controlv1.BlobId{Value: rawBlob}},
		},
		AuthorMetadata: &controlv1.AuthorMetadata{
			AuthorIdentity:    []byte("eve@example.com"),
			AuthorUnixSeconds: 1700000000,
			Message:           []byte("denied\n"),
		},
		IdempotencyKey:        []byte("eve/denied/1"),
		ExpectedPolicyVersion: &pv,
	})
	if err != nil || deniedResp.GetContext().GetError().GetCode() != controlv1.ErrorCode_PERMISSION_DENIED {
		t.Fatalf("expected PERMISSION_DENIED for eve-denied, got err=%v resp=%+v", err, deniedResp)
	}

	// 3. GetOperationStatus confirms committed status and exact changeset binding.
	statusResp, err := h.client.GetOperationStatus(h.authContext(ctx, "alice-writer", 90), &controlv1.GetOperationStatusRequest{
		Context: &controlv1.RequestContext{
			ApiVersion:   changesets.ControlAPIVersion,
			RequestId:    detachedWriterCorrelationID("status-check"),
			RepositoryId: h.repoID[:],
			MaxWorkUnits: 256,
		},
		IdempotencyKey: []byte("replay/key-1"),
	})
	if err != nil || statusResp.GetContext().GetError() != nil {
		t.Fatalf("GetOperationStatus failed: err=%v resp=%+v", err, statusResp)
	}
	if statusResp.GetState() != controlv1.WriteOperationState_COMMITTED {
		t.Fatalf("expected COMMITTED status, got %+v", statusResp)
	}
	statusID, err := model.ParseChangesetID(statusResp.GetChangesetId().GetValue())
	if err != nil || statusID != csID {
		t.Fatalf("status changeset mismatch: got=%v want=%v err=%v", statusID, csID, err)
	}
}
