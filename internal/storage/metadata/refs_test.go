package metadata_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

func changesetC(t *testing.T) model.ChangesetID {
	t.Helper()
	id, err := model.ParseChangesetIDText("canopy:1:02:7da5e70435d6596a98808bafb53908a594f2cdc921426b99dd31b69831770060")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

type refKey struct {
	repo [16]byte
	name string
}

type casMutationKey struct {
	repo      [16]byte
	principal string
	key       string
}

type storedCASMutation struct {
	mutation metadata.Mutation
	result   metadata.RefValue
}

// memoryRefPort is a thread-safe in-memory metadata.Port test double used to
// exercise RefClient against metadata.Port under -race. It does NOT establish
// real PostgreSQL or Spanner durability, crash recovery, or lock-freedom.
type memoryRefPort struct {
	mu        sync.Mutex
	published map[[16]byte]map[model.ChangesetID]metadata.Publication
	refs      map[refKey]metadata.RefValue
	mutations map[casMutationKey]storedCASMutation

	authorize func(context.Context, metadata.Scope, string) error
	casHook   func(context.Context, metadata.Scope, metadata.RefCAS, func() (metadata.RefValue, error)) (metadata.RefValue, error)
	getHook   func(context.Context, metadata.Scope, string, metadata.RefValue, error) (metadata.RefValue, error)
	casCalls  atomic.Int64
	getCalls  atomic.Int64
}

func newMemoryRefPort() *memoryRefPort {
	return &memoryRefPort{
		published: make(map[[16]byte]map[model.ChangesetID]metadata.Publication),
		refs:      make(map[refKey]metadata.RefValue),
		mutations: make(map[casMutationKey]storedCASMutation),
	}
}

func (p *memoryRefPort) seedPublication(repo [16]byte, id model.ChangesetID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.published[repo] == nil {
		p.published[repo] = make(map[model.ChangesetID]metadata.Publication)
	}
	p.published[repo][id] = metadata.Publication{
		Repository: repo,
		Changeset:  id,
		ID:         metadata.PublicationID(fmt.Sprintf("pub-%x", id.TypedID().Digest())),
		Event:      metadata.EventID(fmt.Sprintf("evt-%x", id.TypedID().Digest())),
	}
}

func (p *memoryRefPort) seedRef(repo [16]byte, name string, val metadata.RefValue) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refs[refKey{repo: repo, name: name}] = val
}

func (p *memoryRefPort) Publish(context.Context, metadata.Scope, metadata.PublishRequest) (metadata.Publication, error) {
	return metadata.Publication{}, metadata.ErrUnavailable
}

func (p *memoryRefPort) GetPublication(_ context.Context, s metadata.Scope, id model.ChangesetID) (metadata.Publication, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if pub, ok := p.published[s.Repository][id]; ok {
		return pub, nil
	}
	return metadata.Publication{}, metadata.ErrNotFound
}

func (p *memoryRefPort) GetPublicationStatus(context.Context, metadata.Scope, string) (metadata.PublicationStatus, error) {
	return metadata.PublicationStatus{}, metadata.ErrNotFound
}

func (p *memoryRefPort) CASRef(ctx context.Context, s metadata.Scope, r metadata.RefCAS) (metadata.RefValue, error) {
	p.casCalls.Add(1)
	if err := ctx.Err(); err != nil {
		return metadata.RefValue{}, err
	}
	if p.authorize != nil {
		if err := p.authorize(ctx, s, "CASRef"); err != nil {
			return metadata.RefValue{}, err
		}
	}
	commit := func() (metadata.RefValue, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if _, err := metadata.VerifyRefCASIntent(ctx, s, r); err != nil {
			return metadata.RefValue{}, err
		}
		mKey := casMutationKey{repo: s.Repository, principal: s.Principal, key: r.Mutation.Key}
		if stored, ok := p.mutations[mKey]; ok {
			if err := metadata.CheckReplay(stored.mutation, r.Mutation); err != nil {
				return metadata.RefValue{}, err
			}
			return stored.result, nil
		}
		if _, ok := p.published[s.Repository][r.Target]; !ok {
			return metadata.RefValue{}, metadata.ErrFailedPrecondition
		}
		rk := refKey{repo: s.Repository, name: r.Name}
		var actual *metadata.RefValue
		if cur, ok := p.refs[rk]; ok {
			v := cur
			actual = &v
		}
		next, err := metadata.NextRef(r.Expected, actual, r.Target)
		if err != nil {
			return metadata.RefValue{}, err
		}
		p.refs[rk] = next
		p.mutations[mKey] = storedCASMutation{mutation: r.Mutation, result: next}
		return next, nil
	}
	if p.casHook != nil {
		return p.casHook(ctx, s, r, commit)
	}
	return commit()
}

func (p *memoryRefPort) GetRef(ctx context.Context, s metadata.Scope, name string) (metadata.RefValue, error) {
	p.getCalls.Add(1)
	if err := ctx.Err(); err != nil {
		return metadata.RefValue{}, err
	}
	if p.authorize != nil {
		if err := p.authorize(ctx, s, "GetRef"); err != nil {
			return metadata.RefValue{}, err
		}
	}
	p.mu.Lock()
	val, ok := p.refs[refKey{repo: s.Repository, name: name}]
	p.mu.Unlock()
	var err error
	if !ok {
		err = metadata.ErrNotFound
	}
	if p.getHook != nil {
		return p.getHook(ctx, s, name, val, err)
	}
	if err != nil {
		return metadata.RefValue{}, err
	}
	return val, nil
}

func (p *memoryRefPort) PutDerived(context.Context, metadata.Scope, metadata.DerivedWrite) (metadata.DerivedResult, error) {
	return metadata.DerivedResult{}, metadata.ErrUnavailable
}

func (p *memoryRefPort) GetDerived(context.Context, metadata.Scope, metadata.DerivedIdentity) (metadata.DerivedResult, error) {
	return metadata.DerivedResult{}, metadata.ErrUnavailable
}

func (p *memoryRefPort) ListOutbox(context.Context, metadata.Scope, metadata.OutboxQuery) (metadata.OutboxPage, error) {
	return metadata.OutboxPage{}, metadata.ErrUnavailable
}

func (p *memoryRefPort) AckOutbox(context.Context, metadata.Scope, metadata.EventID) error {
	return metadata.ErrUnavailable
}

func TestRefExpectationAndValidation(t *testing.T) {
	a := changesetA(t)
	var zero metadata.RefExpectation
	if zero.IsSpecified() || zero.IsAbsent() {
		t.Fatal("zero RefExpectation must not report specified or absent")
	}
	if v, ok := zero.ExpectedValue(); ok || v != (metadata.RefValue{}) {
		t.Fatalf("zero ExpectedValue = (%+v, %v), want zero false", v, ok)
	}

	abs := metadata.AbsentRef()
	if !abs.IsSpecified() || !abs.IsAbsent() {
		t.Fatal("AbsentRef must report specified and absent")
	}
	if v, ok := abs.ExpectedValue(); ok || v != (metadata.RefValue{}) {
		t.Fatalf("AbsentRef ExpectedValue = (%+v, %v), want zero false", v, ok)
	}

	wantVal := metadata.RefValue{Target: a, Generation: 42}
	ex := metadata.ExistingRef(wantVal)
	if !ex.IsSpecified() || ex.IsAbsent() {
		t.Fatal("ExistingRef must report specified and not absent")
	}
	if v, ok := ex.ExpectedValue(); !ok || v != wantVal {
		t.Fatalf("ExistingRef ExpectedValue = (%+v, %v), want (%+v, true)", v, ok, wantVal)
	}

	if err := metadata.ValidateRefName("refs/heads/main"); err != nil {
		t.Fatalf("valid ref name rejected: %v", err)
	}
	if err := metadata.ValidateRefName(strings.Repeat("r", metadata.MaxRefNameBytes)); err != nil {
		t.Fatalf("max-length ref name rejected: %v", err)
	}
	for _, bad := range []string{"", strings.Repeat("r", metadata.MaxRefNameBytes+1)} {
		expectError(t, metadata.ValidateRefName(bad), metadata.ErrInvalidArgument)
	}
	// Exact opaque bytes (NUL, non-UTF8, NFC/NFD, uppercase) must be accepted verbatim.
	if err := metadata.ValidateRefName("refs/\x00\xff/e\u0301"); err != nil {
		t.Fatalf("opaque ref bytes rejected: %v", err)
	}

	validCAS := metadata.RefCAS{
		Name:     "refs/heads/main",
		Expected: abs,
		Target:   a,
		Mutation: metadata.Mutation{Key: "cas-1"},
	}
	if err := metadata.ValidateRefCAS(validCAS); err != nil {
		t.Fatalf("valid RefCAS rejected: %v", err)
	}
	overName := validCAS
	overName.Name = strings.Repeat("x", metadata.MaxRefNameBytes+1)
	expectError(t, metadata.ValidateRefCAS(overName), metadata.ErrInvalidArgument)
	overKey := validCAS
	overKey.Mutation.Key = strings.Repeat("k", metadata.MaxMutationKeyBytes+1)
	expectError(t, metadata.ValidateRefCAS(overKey), metadata.ErrInvalidArgument)
	unspec := validCAS
	unspec.Expected = metadata.RefExpectation{}
	expectError(t, metadata.ValidateRefCAS(unspec), metadata.ErrInvalidArgument)

	next0, err := metadata.ExpectedNextRef(abs, a)
	if err != nil || next0 != (metadata.RefValue{Target: a, Generation: 0}) {
		t.Fatalf("ExpectedNextRef absent = (%+v, %v)", next0, err)
	}
	next1, err := metadata.ExpectedNextRef(metadata.ExistingRef(next0), changesetB(t))
	if err != nil || next1 != (metadata.RefValue{Target: changesetB(t), Generation: 1}) {
		t.Fatalf("ExpectedNextRef existing = (%+v, %v)", next1, err)
	}
	_, err = metadata.ExpectedNextRef(metadata.ExistingRef(metadata.RefValue{Target: a, Generation: math.MaxUint64}), changesetB(t))
	expectError(t, err, metadata.ErrResourceExhausted)
}

func TestRefCASIntentDigestOracleBoundsAndOwnership(t *testing.T) {
	ctx := context.Background()
	a, b := changesetA(t), changesetB(t)
	s := metadata.Scope{Repository: repoA(), Principal: "alice", Session: "sess-1", PolicyVersion: 3}
	req := metadata.RefCAS{
		Name:     "refs/heads/\x00\xffmain",
		Expected: metadata.ExistingRef(metadata.RefValue{Target: a, Generation: 7}),
		Target:   b,
		Mutation: metadata.Mutation{Key: "mut\x00key", RequestDigest: [32]byte{99}},
	}

	// Independent transcript oracle.
	var transcript bytes.Buffer
	transcript.WriteString("CANOPY\x00INTERNAL-METADATA-REF-CAS\x00V1\x00")
	binary.Write(&transcript, binary.BigEndian, uint16(1))
	transcript.Write(s.Repository[:])
	binary.Write(&transcript, binary.BigEndian, uint32(len(req.Mutation.Key)))
	transcript.WriteString(req.Mutation.Key)
	binary.Write(&transcript, binary.BigEndian, uint32(len(req.Name)))
	transcript.WriteString(req.Name)
	transcript.WriteByte(1)
	expRaw, _ := a.TypedID().MarshalBinary()
	transcript.Write(expRaw)
	binary.Write(&transcript, binary.BigEndian, uint64(7))
	tgtRaw, _ := b.TypedID().MarshalBinary()
	transcript.Write(tgtRaw)
	want := sha256.Sum256(transcript.Bytes())

	gotDigest, err := metadata.RefCASRequestDigest(ctx, s, req)
	if err != nil || gotDigest != want {
		t.Fatalf("digest = %x, want %x, err = %v", gotDigest, want, err)
	}
	if gotHex := fmt.Sprintf("%x", gotDigest); gotHex != "f72c3bb1b98ff6fd907e9a531faeb2b05df239e0b91d11a01a79136818df9852" {
		t.Fatalf("existing digest literal = %s", gotHex)
	}
	absReq := req
	absReq.Expected = metadata.AbsentRef()
	absDigest, err := metadata.RefCASRequestDigest(ctx, s, absReq)
	if err != nil {
		t.Fatal(err)
	}
	if gotHex := fmt.Sprintf("%x", absDigest); gotHex != "3ddf9054988b94588c1a36338abacbf81d384fdf773bebd5dc21ea26a44b6c16" {
		t.Fatalf("absent digest literal = %s", gotHex)
	}

	// Authentication/session/policy changes must not alter retry digest.
	s2 := s
	s2.Principal, s2.Session, s2.PolicyVersion = "bob", "sess-2", ^uint64(0)
	if d2, err := metadata.RefCASRequestDigest(ctx, s2, req); err != nil || d2 != want {
		t.Fatalf("auth fields leaked into ref CAS digest: %x vs %x, err=%v", d2, want, err)
	}

	// Changing any bound field or boundary framing must alter the digest.
	variants := []struct {
		name  string
		scope metadata.Scope
		req   metadata.RefCAS
	}{
		{"repository", metadata.Scope{Repository: [16]byte{2}}, req},
		{"mutation key", s, metadata.RefCAS{Name: req.Name, Expected: req.Expected, Target: req.Target, Mutation: metadata.Mutation{Key: req.Mutation.Key + "x"}}},
		{"ref name", s, metadata.RefCAS{Name: req.Name + "x", Expected: req.Expected, Target: req.Target, Mutation: req.Mutation}},
		{"absent vs existing", s, metadata.RefCAS{Name: req.Name, Expected: metadata.AbsentRef(), Target: req.Target, Mutation: req.Mutation}},
		{"expected target", s, metadata.RefCAS{Name: req.Name, Expected: metadata.ExistingRef(metadata.RefValue{Target: b, Generation: 7}), Target: req.Target, Mutation: req.Mutation}},
		{"expected generation", s, metadata.RefCAS{Name: req.Name, Expected: metadata.ExistingRef(metadata.RefValue{Target: a, Generation: 8}), Target: req.Target, Mutation: req.Mutation}},
		{"new target", s, metadata.RefCAS{Name: req.Name, Expected: req.Expected, Target: a, Mutation: req.Mutation}},
		{"key/name boundary", s, metadata.RefCAS{Name: "\x00" + req.Name, Expected: req.Expected, Target: req.Target, Mutation: metadata.Mutation{Key: "mut"}}},
	}
	for _, tc := range variants {
		d, err := metadata.RefCASRequestDigest(ctx, tc.scope, tc.req)
		if err != nil || d == want {
			t.Fatalf("%s did not change digest (err=%v)", tc.name, err)
		}
	}

	// Mismatched asserted digest must fail closed in VerifyRefCASIntent and PrepareRefCAS.
	if intent, err := metadata.VerifyRefCASIntent(ctx, s, req); err != metadata.ErrInvalidArgument || intent != (metadata.RefCASIntent{}) {
		t.Fatalf("VerifyRefCASIntent accepted forged digest: %+v, %v", intent, err)
	}
	if prepared, err := metadata.PrepareRefCAS(ctx, s, req); err != metadata.ErrInvalidArgument || prepared != (metadata.RefCAS{}) {
		t.Fatalf("PrepareRefCAS accepted forged digest: %+v, %v", prepared, err)
	}

	// Zero RequestDigest is populated by PrepareRefCAS; exact match succeeds in VerifyRefCASIntent.
	req.Mutation.RequestDigest = [32]byte{}
	prepared, err := metadata.PrepareRefCAS(ctx, s, req)
	if err != nil || prepared.Mutation.RequestDigest != want {
		t.Fatalf("PrepareRefCAS = (%+v, %v)", prepared, err)
	}
	intent, err := metadata.VerifyRefCASIntent(ctx, s, prepared)
	if err != nil || intent.Validate() != nil || intent.Digest() != want ||
		intent.Repository() != s.Repository || intent.Name() != req.Name ||
		intent.MutationKey() != req.Mutation.Key || intent.Target() != req.Target {
		t.Fatalf("VerifyRefCASIntent = (%+v, %v)", intent, err)
	}
	if (metadata.RefCASIntent{}).Validate() == nil {
		t.Fatal("zero RefCASIntent accepted")
	}

	// Backing string ownership check.
	backing := strings.Repeat("z", 1<<20)
	largeKey := backing[17 : 17+metadata.MaxMutationKeyBytes]
	largeName := backing[4096 : 4096+metadata.MaxRefNameBytes]
	ownedReq, err := metadata.PrepareRefCAS(ctx, s, metadata.RefCAS{
		Name:     largeName,
		Expected: metadata.AbsentRef(),
		Target:   a,
		Mutation: metadata.Mutation{Key: largeKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	if unsafe.StringData(ownedReq.Name) == unsafe.StringData(largeName) {
		t.Error("PrepareRefCAS ref name retains caller backing")
	}
	if unsafe.StringData(ownedReq.Mutation.Key) == unsafe.StringData(largeKey) {
		t.Error("PrepareRefCAS mutation key retains caller backing")
	}
	ownedIntent, err := metadata.VerifyRefCASIntent(ctx, s, ownedReq)
	if err != nil {
		t.Fatal(err)
	}
	if unsafe.StringData(ownedIntent.Name()) == unsafe.StringData(largeName) {
		t.Error("RefCASIntent name retains caller backing")
	}
	if unsafe.StringData(ownedIntent.MutationKey()) == unsafe.StringData(largeKey) {
		t.Error("RefCASIntent key retains caller backing")
	}

	// Context cancellation & nil checks.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, badCtx := range []context.Context{nil, canceled} {
		if d, err := metadata.RefCASRequestDigest(badCtx, s, req); err == nil || d != ([32]byte{}) {
			t.Fatalf("expected error on bad context, got (%x, %v)", d, err)
		}
		if p, err := metadata.PrepareRefCAS(badCtx, s, req); err == nil || p != (metadata.RefCAS{}) {
			t.Fatalf("expected error on bad context, got (%+v, %v)", p, err)
		}
	}
}

func TestRefClientSingleTransactionCASAndABASequences(t *testing.T) {
	ctx := context.Background()
	a, b, c := changesetA(t), changesetB(t), changesetC(t)
	scope := metadata.Scope{Repository: repoA(), Principal: "writer-1", Session: "s-1", PolicyVersion: 1}
	port := newMemoryRefPort()
	port.seedPublication(repoA(), a)
	port.seedPublication(repoA(), b)

	client, err := metadata.NewRefClient(port, metadata.DefaultRefClientOptions())
	if err != nil {
		t.Fatal(err)
	}

	// C1: Absent creation starts at generation 0 in one bounded CAS call.
	v0, err := client.Create(ctx, scope, "refs/heads/main", a, "mut-create")
	if err != nil || v0 != (metadata.RefValue{Target: a, Generation: 0}) {
		t.Fatalf("Create = (%+v, %v)", v0, err)
	}
	if got := port.casCalls.Load(); got != 1 {
		t.Fatalf("Create must issue exactly 1 CASRef call, got %d", got)
	}
	if cur, err := client.Get(ctx, scope, "refs/heads/main"); err != nil || cur != v0 {
		t.Fatalf("Get = (%+v, %v), want %+v", cur, err, v0)
	}

	// Duplicate AbsentRef creation conflicts even with a new mutation key.
	if got, err := client.Create(ctx, scope, "refs/heads/main", b, "mut-create-dup"); !errors.Is(err, metadata.ErrConflict) || got != (metadata.RefValue{}) {
		t.Fatalf("duplicate create = (%+v, %v), want ErrConflict", got, err)
	}

	// Advance A(0) -> B(1) -> A(2) (ABA sequence).
	v1, err := client.Advance(ctx, scope, "refs/heads/main", v0, b, "mut-ab")
	if err != nil || v1 != (metadata.RefValue{Target: b, Generation: 1}) {
		t.Fatalf("Advance A->B = (%+v, %v)", v1, err)
	}
	v2, err := client.Advance(ctx, scope, "refs/heads/main", v1, a, "mut-ba")
	if err != nil || v2 != (metadata.RefValue{Target: a, Generation: 2}) {
		t.Fatalf("Advance B->A = (%+v, %v)", v2, err)
	}

	// C2: Stale writer holding A at generation 0 MUST fail ABA sequence!
	if got, err := client.Advance(ctx, scope, "refs/heads/main", v0, b, "mut-aba-stale"); !errors.Is(err, metadata.ErrConflict) || got != (metadata.RefValue{}) {
		t.Fatalf("stale ABA writer = (%+v, %v), want ErrConflict", got, err)
	}
	if cur, err := client.Get(ctx, scope, "refs/heads/main"); err != nil || cur != v2 {
		t.Fatalf("stale ABA altered ref: (%+v, %v)", cur, err)
	}

	// No-op target update (A -> A) still advances generation (2 -> 3).
	v3, err := client.Advance(ctx, scope, "refs/heads/main", v2, a, "mut-noop")
	if err != nil || v3 != (metadata.RefValue{Target: a, Generation: 3}) {
		t.Fatalf("no-op Advance A->A = (%+v, %v)", v3, err)
	}
	if got, err := client.Advance(ctx, scope, "refs/heads/main", v2, b, "mut-post-noop-stale"); !errors.Is(err, metadata.ErrConflict) || got != (metadata.RefValue{}) {
		t.Fatalf("stale writer after no-op update = (%+v, %v), want ErrConflict", got, err)
	}

	// Unpublished target c cannot be installed and leaves ref untouched.
	if got, err := client.Advance(ctx, scope, "refs/heads/main", v3, c, "mut-unpublished"); !errors.Is(err, metadata.ErrFailedPrecondition) || got != (metadata.RefValue{}) {
		t.Fatalf("unpublished target CAS = (%+v, %v), want ErrFailedPrecondition", got, err)
	}
	if cur, err := client.Get(ctx, scope, "refs/heads/main"); err != nil || cur != v3 {
		t.Fatalf("unpublished CAS mutated ref: (%+v, %v)", cur, err)
	}

	// Idempotent replay of mut-ab returns original v1 (B, 1) even though live ref is at v3 (A, 3).
	replayed, err := client.Advance(ctx, scope, "refs/heads/main", v0, b, "mut-ab")
	if err != nil || replayed != v1 {
		t.Fatalf("replay of mut-ab = (%+v, %v), want %+v", replayed, err, v1)
	}
	// Same mutation key with altered intent (target or expected or ref name) conflicts.
	if got, err := client.Advance(ctx, scope, "refs/heads/main", v0, a, "mut-ab"); !errors.Is(err, metadata.ErrConflict) || got != (metadata.RefValue{}) {
		t.Fatalf("reused key different target = (%+v, %v), want ErrConflict", got, err)
	}
	if got, err := client.Advance(ctx, scope, "refs/heads/other", v0, b, "mut-ab"); !errors.Is(err, metadata.ErrConflict) || got != (metadata.RefValue{}) {
		t.Fatalf("reused key different ref = (%+v, %v), want ErrConflict", got, err)
	}
	if cur, err := client.Get(ctx, scope, "refs/heads/main"); err != nil || cur != v3 {
		t.Fatalf("replay altered live ref: (%+v, %v)", cur, err)
	}

	// Opaque ref names never normalize and repositories remain isolated.
	for _, distinctName := range []string{"REFS/HEADS/MAIN", "refs/heads/main\x00", "refs/heads/e\u0301", "refs/heads/\u00e9"} {
		created, err := client.Create(ctx, scope, distinctName, a, "mut-"+distinctName)
		if err != nil || created != (metadata.RefValue{Target: a, Generation: 0}) {
			t.Fatalf("opaque ref %q create = (%+v, %v)", distinctName, created, err)
		}
	}
	otherRepoScope := metadata.Scope{Repository: [16]byte{2}, Principal: "writer-1", Session: "s-1"}
	port.seedPublication(otherRepoScope.Repository, b)
	otherCreated, err := client.Create(ctx, otherRepoScope, "refs/heads/main", b, "mut-create")
	if err != nil || otherCreated != (metadata.RefValue{Target: b, Generation: 0}) {
		t.Fatalf("cross-repo create = (%+v, %v)", otherCreated, err)
	}

	// Generation overflow fails ErrResourceExhausted without wrapping.
	port.seedRef(repoA(), "refs/heads/max", metadata.RefValue{Target: a, Generation: math.MaxUint64})
	if got, err := client.Advance(ctx, scope, "refs/heads/max", metadata.RefValue{Target: a, Generation: math.MaxUint64}, b, "mut-max"); !errors.Is(err, metadata.ErrResourceExhausted) || got != (metadata.RefValue{}) {
		t.Fatalf("max generation CAS = (%+v, %v), want ErrResourceExhausted", got, err)
	}
}

func TestRefClientConcurrentWritersRace(t *testing.T) {
	ctx := context.Background()
	a, b := changesetA(t), changesetB(t)
	scope := metadata.Scope{Repository: repoA(), Principal: "racer", Session: "s-race"}
	port := newMemoryRefPort()
	port.seedPublication(repoA(), a)
	port.seedPublication(repoA(), b)

	client, err := metadata.NewRefClient(port, metadata.RefClientOptions{
		Timeout:        5 * time.Second,
		MaxConcurrency: 32,
	})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 16
	const rounds = 10

	// Round 0: concurrent Create on an absent ref -> exactly 1 winner at generation 0.
	raceCreate := func() metadata.RefValue {
		start := make(chan struct{})
		var wg sync.WaitGroup
		var wins atomic.Int32
		var conflicts atomic.Int32
		var winner metadata.RefValue
		var winMu sync.Mutex
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				target := a
				if idx%2 == 1 {
					target = b
				}
				got, err := client.Create(ctx, scope, "refs/heads/race", target, fmt.Sprintf("create-%d", idx))
				if err == nil {
					wins.Add(1)
					winMu.Lock()
					winner = got
					winMu.Unlock()
					return
				}
				if errors.Is(err, metadata.ErrConflict) {
					conflicts.Add(1)
					return
				}
				t.Errorf("unexpected create error for worker %d: %v", idx, err)
			}(i)
		}
		close(start)
		wg.Wait()
		if wins.Load() != 1 || conflicts.Load() != workers-1 || winner.Generation != 0 {
			t.Fatalf("create race wins=%d conflicts=%d winner=%+v", wins.Load(), conflicts.Load(), winner)
		}
		return winner
	}

	cur := raceCreate()
	for round := range rounds {
		start := make(chan struct{})
		var wg sync.WaitGroup
		var wins atomic.Int32
		var conflicts atomic.Int32
		var nextWinner metadata.RefValue
		var winMu sync.Mutex
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				target := a
				if (idx+round)%2 == 0 {
					target = b
				}
				got, err := client.Advance(ctx, scope, "refs/heads/race", cur, target, fmt.Sprintf("round-%d-w-%d", round, idx))
				if err == nil {
					wins.Add(1)
					winMu.Lock()
					nextWinner = got
					winMu.Unlock()
					return
				}
				if errors.Is(err, metadata.ErrConflict) {
					conflicts.Add(1)
					return
				}
				t.Errorf("unexpected round %d worker %d error: %v", round, idx, err)
			}(i)
		}
		close(start)
		wg.Wait()
		if wins.Load() != 1 || conflicts.Load() != workers-1 || nextWinner.Generation != cur.Generation+1 {
			t.Fatalf("round %d race wins=%d conflicts=%d next=%+v prev=%+v", round, wins.Load(), conflicts.Load(), nextWinner, cur)
		}
		observed, err := client.Get(ctx, scope, "refs/heads/race")
		if err != nil || observed != nextWinner {
			t.Fatalf("round %d observed = (%+v, %v), want %+v", round, observed, err, nextWinner)
		}
		cur = nextWinner
	}
}

func TestRefClientAmbiguousCommitCorruptionAndGuards(t *testing.T) {
	ctx := context.Background()
	a, b := changesetA(t), changesetB(t)
	scope := metadata.Scope{Repository: repoA(), Principal: "p", Session: "s"}

	// Typed-nil Port and invalid options must fail closed.
	var typedNil *memoryRefPort
	if _, err := metadata.NewRefClient(nil, metadata.DefaultRefClientOptions()); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("nil Port accepted: %v", err)
	}
	if _, err := metadata.NewRefClient(typedNil, metadata.DefaultRefClientOptions()); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("typed-nil Port accepted: %v", err)
	}
	port := newMemoryRefPort()
	port.seedPublication(repoA(), a)
	port.seedPublication(repoA(), b)
	for _, badOpts := range []metadata.RefClientOptions{
		{Timeout: 0, MaxConcurrency: 1},
		{Timeout: metadata.MaxRefClientTimeout + time.Nanosecond, MaxConcurrency: 1},
		{Timeout: time.Second, MaxConcurrency: 0},
		{Timeout: time.Second, MaxConcurrency: metadata.MaxRefClientConcurrency + 1},
	} {
		if _, err := metadata.NewRefClient(port, badOpts); !errors.Is(err, metadata.ErrInvalidArgument) {
			t.Fatalf("invalid options %+v accepted: %v", badOpts, err)
		}
	}
	if maxClient, err := metadata.NewRefClient(port, metadata.RefClientOptions{
		Timeout:        metadata.MaxRefClientTimeout,
		MaxConcurrency: metadata.MaxRefClientConcurrency,
	}); err != nil || maxClient == nil {
		t.Fatalf("inclusive max options rejected: %v", err)
	}

	// Zero-value RefClient fails closed without panicking.
	if _, err := (&metadata.RefClient{}).Get(ctx, scope, "refs/heads/main"); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("zero RefClient Get = %v", err)
	}

	// ErrOutcomeUnknown after durable commit must be surfaced, then safely retried with identical mutation.
	var injectUnknown atomic.Bool
	injectUnknown.Store(true)
	port.casHook = func(ctx context.Context, s metadata.Scope, r metadata.RefCAS, commit func() (metadata.RefValue, error)) (metadata.RefValue, error) {
		val, err := commit()
		if err == nil && injectUnknown.Swap(false) {
			return metadata.RefValue{}, errors.Join(metadata.ErrOutcomeUnknown, metadata.ErrUnavailable)
		}
		return val, err
	}
	client, err := metadata.NewRefClient(port, metadata.DefaultRefClientOptions())
	if err != nil {
		t.Fatal(err)
	}
	req := metadata.RefCAS{
		Name:     "refs/heads/ambiguous",
		Expected: metadata.AbsentRef(),
		Target:   a,
		Mutation: metadata.Mutation{Key: "mut-ambiguous"},
	}
	if got, err := client.CompareAndSwap(ctx, scope, req); !errors.Is(err, metadata.ErrOutcomeUnknown) || got != (metadata.RefValue{}) {
		t.Fatalf("ambiguous commit = (%+v, %v), want ErrOutcomeUnknown", got, err)
	}
	recovered, err := client.CompareAndSwap(ctx, scope, req)
	if err != nil || recovered != (metadata.RefValue{Target: a, Generation: 0}) {
		t.Fatalf("retry after ErrOutcomeUnknown = (%+v, %v)", recovered, err)
	}

	// Corrupt Port responses (wrong generation, wrong target, MaxUint64 wrap-around, partial result on error) must fail closed.
	port.casHook = func(context.Context, metadata.Scope, metadata.RefCAS, func() (metadata.RefValue, error)) (metadata.RefValue, error) {
		return metadata.RefValue{Target: b, Generation: 99}, nil
	}
	if got, err := client.Advance(ctx, scope, "refs/heads/ambiguous", recovered, b, "mut-corrupt-gen"); !errors.Is(err, metadata.ErrCorruptData) || got != (metadata.RefValue{}) {
		t.Fatalf("corrupt generation accepted: (%+v, %v)", got, err)
	}
	port.casHook = func(context.Context, metadata.Scope, metadata.RefCAS, func() (metadata.RefValue, error)) (metadata.RefValue, error) {
		return metadata.RefValue{Target: a, Generation: 1}, nil
	}
	if got, err := client.Advance(ctx, scope, "refs/heads/ambiguous", recovered, b, "mut-corrupt-target"); !errors.Is(err, metadata.ErrCorruptData) || got != (metadata.RefValue{}) {
		t.Fatalf("corrupt wrong-target accepted: (%+v, %v)", got, err)
	}
	port.casHook = func(context.Context, metadata.Scope, metadata.RefCAS, func() (metadata.RefValue, error)) (metadata.RefValue, error) {
		return metadata.RefValue{Target: b, Generation: 0}, nil
	}
	if got, err := client.Advance(ctx, scope, "refs/heads/maxwrap", metadata.RefValue{Target: a, Generation: math.MaxUint64}, b, "mut-corrupt-wrap"); !errors.Is(err, metadata.ErrCorruptData) || got != (metadata.RefValue{}) {
		t.Fatalf("MaxUint64->0 wrap-around accepted: (%+v, %v)", got, err)
	}
	port.casHook = func(context.Context, metadata.Scope, metadata.RefCAS, func() (metadata.RefValue, error)) (metadata.RefValue, error) {
		return metadata.RefValue{Target: b, Generation: 1}, metadata.ErrConflict
	}
	if got, err := client.Advance(ctx, scope, "refs/heads/ambiguous", recovered, b, "mut-partial-err"); !errors.Is(err, metadata.ErrConflict) || got != (metadata.RefValue{}) {
		t.Fatalf("partial result leaked on error: (%+v, %v)", got, err)
	}
	port.casHook = nil
	port.getHook = func(context.Context, metadata.Scope, string, metadata.RefValue, error) (metadata.RefValue, error) {
		return metadata.RefValue{Generation: 1}, nil
	}
	if got, err := client.Get(ctx, scope, "refs/heads/ambiguous"); !errors.Is(err, metadata.ErrCorruptData) || got != (metadata.RefValue{}) {
		t.Fatalf("corrupt GetRef target accepted: (%+v, %v)", got, err)
	}
	port.getHook = nil

	// nil / pre-canceled contexts and invalid Get ref names fail without calling Port.
	preCanceled, cancelNow := context.WithCancel(ctx)
	cancelNow()
	for _, badCtx := range []context.Context{nil, preCanceled} {
		beforeGet, beforeCAS := port.getCalls.Load(), port.casCalls.Load()
		if got, err := client.Get(badCtx, scope, "refs/heads/ambiguous"); err == nil || got != (metadata.RefValue{}) {
			t.Fatalf("Get accepted bad ctx: (%+v, %v)", got, err)
		}
		if got, err := client.Create(badCtx, scope, "refs/heads/new", a, "mut-bad-ctx"); err == nil || got != (metadata.RefValue{}) {
			t.Fatalf("Create accepted bad ctx: (%+v, %v)", got, err)
		}
		if port.getCalls.Load() != beforeGet || port.casCalls.Load() != beforeCAS {
			t.Fatal("bad context reached Port")
		}
	}
	for _, badName := range []string{"", strings.Repeat("x", metadata.MaxRefNameBytes+1)} {
		beforeGet := port.getCalls.Load()
		if got, err := client.Get(ctx, scope, badName); !errors.Is(err, metadata.ErrInvalidArgument) || got != (metadata.RefValue{}) {
			t.Fatalf("invalid Get ref name = (%+v, %v)", got, err)
		}
		if port.getCalls.Load() != beforeGet {
			t.Fatal("invalid Get ref name reached Port.GetRef")
		}
	}

	// Get fails closed if txCtx cancels right as Port.GetRef returns (val, nil).
	cancelCtx, cancelInGet := context.WithCancel(ctx)
	port.getHook = func(context.Context, metadata.Scope, string, metadata.RefValue, error) (metadata.RefValue, error) {
		cancelInGet()
		return recovered, nil
	}
	if got, err := client.Get(cancelCtx, scope, "refs/heads/ambiguous"); !errors.Is(err, context.Canceled) || got != (metadata.RefValue{}) {
		t.Fatalf("post-GetRef cancellation returned (%+v, %v), want context.Canceled", got, err)
	}
	port.getHook = nil

	// Missing ref returns ErrNotFound.
	if got, err := client.Get(ctx, scope, "refs/heads/missing"); !errors.Is(err, metadata.ErrNotFound) || got != (metadata.RefValue{}) {
		t.Fatalf("missing Get = (%+v, %v), want ErrNotFound", got, err)
	}

	// Pre-computed matching RequestDigest succeeds; mismatched non-zero RequestDigest fails closed.
	precomputed := metadata.RefCAS{
		Name:     "refs/heads/precomputed",
		Expected: metadata.AbsentRef(),
		Target:   a,
		Mutation: metadata.Mutation{Key: "mut-precomputed"},
	}
	d, err := metadata.RefCASRequestDigest(ctx, scope, precomputed)
	if err != nil {
		t.Fatal(err)
	}
	precomputed.Mutation.RequestDigest = d
	if got, err := client.CompareAndSwap(ctx, scope, precomputed); err != nil || got != (metadata.RefValue{Target: a, Generation: 0}) {
		t.Fatalf("precomputed CompareAndSwap = (%+v, %v)", got, err)
	}
	badDigestReq := precomputed
	badDigestReq.Mutation.Key = "mut-bad-digest"
	badDigestReq.Mutation.RequestDigest[0] ^= 1
	if got, err := client.CompareAndSwap(ctx, scope, badDigestReq); !errors.Is(err, metadata.ErrInvalidArgument) || got != (metadata.RefValue{}) {
		t.Fatalf("mismatched RequestDigest accepted: (%+v, %v)", got, err)
	}

	// Authorization denials from Port propagate cleanly on both Get and CompareAndSwap.
	port.authorize = func(context.Context, metadata.Scope, string) error { return metadata.ErrPermissionDenied }
	if got, err := client.Get(ctx, scope, "refs/heads/ambiguous"); !errors.Is(err, metadata.ErrPermissionDenied) || got != (metadata.RefValue{}) {
		t.Fatalf("unauthorized Get = (%+v, %v), want ErrPermissionDenied", got, err)
	}
	if got, err := client.Advance(ctx, scope, "refs/heads/ambiguous", recovered, b, "mut-unauth"); !errors.Is(err, metadata.ErrPermissionDenied) || got != (metadata.RefValue{}) {
		t.Fatalf("unauthorized Advance = (%+v, %v), want ErrPermissionDenied", got, err)
	}
	port.authorize = nil

	// Concurrency saturation returns ErrResourceExhausted and releases slot after completion.
	entered := make(chan struct{})
	releaseGate := make(chan struct{})
	port.getHook = func(context.Context, metadata.Scope, string, metadata.RefValue, error) (metadata.RefValue, error) {
		close(entered)
		<-releaseGate
		return recovered, nil
	}
	boundedClient, err := metadata.NewRefClient(port, metadata.RefClientOptions{Timeout: 5 * time.Second, MaxConcurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, e := boundedClient.Get(ctx, scope, "refs/heads/ambiguous")
		done <- e
	}()
	<-entered
	if _, err := boundedClient.Get(ctx, scope, "refs/heads/ambiguous"); !errors.Is(err, metadata.ErrResourceExhausted) {
		t.Fatalf("saturated client returned %v, want ErrResourceExhausted", err)
	}
	close(releaseGate)
	if err := <-done; err != nil {
		t.Fatalf("in-flight Get failed: %v", err)
	}
	port.getHook = nil
	if got, err := boundedClient.Get(ctx, scope, "refs/heads/ambiguous"); err != nil || got != recovered {
		t.Fatalf("slot not released after completion: (%+v, %v)", got, err)
	}

	// Per-operation Timeout sets txCtx.Deadline(), aborts stalled Get/CASRef with DeadlineExceeded, and releases slot.
	timedClient, err := metadata.NewRefClient(port, metadata.RefClientOptions{Timeout: 40 * time.Millisecond, MaxConcurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	port.getHook = func(txCtx context.Context, _ metadata.Scope, _ string, _ metadata.RefValue, _ error) (metadata.RefValue, error) {
		if _, ok := txCtx.Deadline(); !ok {
			return metadata.RefValue{}, errors.New("missing txCtx deadline")
		}
		<-txCtx.Done()
		return metadata.RefValue{}, txCtx.Err()
	}
	if got, err := timedClient.Get(ctx, scope, "refs/heads/ambiguous"); !errors.Is(err, context.DeadlineExceeded) || got != (metadata.RefValue{}) {
		t.Fatalf("stalled Get = (%+v, %v), want DeadlineExceeded", got, err)
	}
	port.getHook = nil
	port.casHook = func(txCtx context.Context, _ metadata.Scope, _ metadata.RefCAS, _ func() (metadata.RefValue, error)) (metadata.RefValue, error) {
		if _, ok := txCtx.Deadline(); !ok {
			return metadata.RefValue{}, errors.New("missing txCtx deadline")
		}
		<-txCtx.Done()
		return metadata.RefValue{}, txCtx.Err()
	}
	if got, err := timedClient.Advance(ctx, scope, "refs/heads/ambiguous", recovered, b, "mut-stalled-cas"); !errors.Is(err, context.DeadlineExceeded) || got != (metadata.RefValue{}) {
		t.Fatalf("stalled CASRef = (%+v, %v), want DeadlineExceeded", got, err)
	}
	port.casHook = nil
	if got, err := timedClient.Get(ctx, scope, "refs/heads/ambiguous"); err != nil || got != recovered {
		t.Fatalf("slot leaked after Timeout: (%+v, %v)", got, err)
	}

	// Distinct refs in the same repository progress concurrently without blocking each other.
	refAEntered := make(chan struct{})
	refARelease := make(chan struct{})
	port.casHook = func(txCtx context.Context, s metadata.Scope, r metadata.RefCAS, commit func() (metadata.RefValue, error)) (metadata.RefValue, error) {
		if r.Name == "refs/heads/a" {
			close(refAEntered)
			<-refARelease
		}
		return commit()
	}
	defer func() { port.casHook = nil }()
	refADone := make(chan error, 1)
	go func() {
		_, e := client.Create(ctx, scope, "refs/heads/a", a, "mut-conc-a")
		refADone <- e
	}()
	<-refAEntered
	if gotB, err := client.Create(ctx, scope, "refs/heads/b", b, "mut-conc-b"); err != nil || gotB != (metadata.RefValue{Target: b, Generation: 0}) {
		close(refARelease)
		t.Fatalf("distinct ref b blocked while ref a in flight: (%+v, %v)", gotB, err)
	}
	close(refARelease)
	if err := <-refADone; err != nil {
		t.Fatalf("ref a Create failed: %v", err)
	}
}
