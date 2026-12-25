package authz_test

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"canopy.local/canopy/internal/authz"
)

func sourcePath(path string, action authz.PathAction) authz.SourcePathAccess {
	return authz.SourcePathAccess{Selection: pathSelection(path), Action: action}
}

func sourceCheck(t *testing.T, e *authz.PathPolicyEngine, access authz.SourceAccess, want bool) {
	t.Helper()
	sourceCheckContext(t, e, context.Background(), pathIdentity(), repositoryTestScope(), 0, access, want)
}

func sourceCheckContext(t *testing.T, e *authz.PathPolicyEngine, ctx context.Context,
	id authz.Identity, scope authz.RepositoryScope, version uint64, access authz.SourceAccess, want bool) {
	t.Helper()
	d, err := e.EvaluateSourceAccess(ctx, id, scope, version, access)
	if want {
		if err != nil || d != (authz.PathDecision{Allowed: true, PolicyVersion: version}) {
			t.Fatalf("allow: got %#v, %v", d, err)
		}
	} else if err != authz.ErrPathDenied || d != (authz.PathDecision{}) || err.Error() != "resource unavailable" {
		t.Fatalf("uniform denial: got %#v, %v", d, err)
	}
}

func TestSourceAccessMixedInputsOutputs(t *testing.T) {
	e := pathEngine(t,
		pathRule(authz.PathSelector{Root: true}, pathActions, nil),
		pathRule(pathSelection("secret"), nil, []authz.PathAction{authz.PathRead, authz.PathWrite}))
	for _, denied := range []bool{false, true} {
		path := "public/new"
		if denied {
			path = "secret/new"
		}
		for _, reverse := range []bool{false, true} {
			checks := []authz.SourcePathAccess{sourcePath("public/old", authz.PathRead), sourcePath(path, authz.PathWrite)}
			if reverse {
				checks[0], checks[1] = checks[1], checks[0]
			}
			sourceCheck(t, e, authz.SourceAccess{Paths: checks}, !denied)
		}
	}
	// A denied output cannot be waived because every input was readable.
	sourceCheck(t, e, authz.SourceAccess{Paths: []authz.SourcePathAccess{
		sourcePath("public/in", authz.PathRead), sourcePath("secret/conflict", authz.PathRead)}}, false)
	// Byte paths retain their exact meaning: percent encoding is not decoded.
	sourceCheck(t, e, authz.SourceAccess{Paths: []authz.SourcePathAccess{
		sourcePath("%73ecret/a", authz.PathRead), sourcePath("\xff/a", authz.PathWrite)}}, true)
}

func TestSourceAccessIndependentCapabilities(t *testing.T) {
	for _, metadata := range []bool{false, true} {
		for _, history := range []bool{false, true} {
			p := repositoryTestPolicy()
			if metadata {
				p.Roles[0].Allow = append(p.Roles[0].Allow, authz.RepositoryMetadataRead)
			}
			if history {
				p.Roles[0].Allow = append(p.Roles[0].Allow, authz.RepositoryHistoryRead)
			}
			r := repositoryTestEngine(t, p, repositoryTestClock)
			e, err := authz.NewPathPolicy(authz.PathPolicy{Scope: repositoryTestScope(), Rules: []authz.PathRule{
				pathRule(authz.PathSelector{Root: true}, pathActions, nil)}}, r)
			if err != nil {
				t.Fatal(err)
			}
			access := authz.SourceAccess{Paths: []authz.SourcePathAccess{sourcePath("public/a", authz.PathRead)}}
			access.ReadMetadata = true
			sourceCheck(t, e, access, metadata)
			access.ReadMetadata, access.ReadHistory = false, true
			sourceCheck(t, e, access, history)
			access.ReadMetadata = true
			sourceCheck(t, e, access, metadata && history)
		}
	}
}

func TestSourceAccessBoundsAndInvalidSelections(t *testing.T) {
	e := pathEngine(t, pathRule(authz.PathSelector{Root: true}, pathActions, nil))
	valid := sourcePath("a", authz.PathRead)
	for _, checks := range [][]authz.SourcePathAccess{
		nil, {}, {sourcePath("", authz.PathRead)}, {sourcePath("../a", authz.PathRead)},
		{sourcePath("a", "unknown")},
		{{Selection: authz.PathSelector{Root: true}, Action: authz.PathWrite}},
		{{Selection: authz.PathSelector{Root: true, Path: []byte("a")}, Action: authz.PathList}},
		make([]authz.SourcePathAccess, authz.MaxSourceAccessPaths+1),
	} {
		sourceCheck(t, e, authz.SourceAccess{Paths: checks}, false)
	}
	checks := make([]authz.SourcePathAccess, authz.MaxSourceAccessPaths)
	for i := range checks {
		checks[i] = valid
	}
	sourceCheck(t, e, authz.SourceAccess{Paths: checks}, true)
	for i := range checks {
		checks[i] = sourcePath(strings.Repeat("a", 255)+"/b", authz.PathRead)
	}
	sourceCheck(t, e, authz.SourceAccess{Paths: checks}, false)
	sourceCheck(t, e, authz.SourceAccess{Paths: []authz.SourcePathAccess{
		{Selection: authz.PathSelector{Root: true}, Action: authz.PathList}}}, true)
}

func TestSourceAccessCurrentPolicyAndIdentity(t *testing.T) {
	p := repositoryTestPolicy()
	r := repositoryTestEngine(t, p, repositoryTestClock)
	e, err := authz.NewPathPolicy(authz.PathPolicy{Scope: p.Scope, Rules: []authz.PathRule{
		pathRule(authz.PathSelector{Root: true}, pathActions, nil)}}, r)
	if err != nil {
		t.Fatal(err)
	}
	a := authz.SourceAccess{Paths: []authz.SourcePathAccess{sourcePath("old/revision/path", authz.PathRead)}}
	sourceCheck(t, e, a, true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []context.Context{nil, ctx} {
		sourceCheckContext(t, e, c, pathIdentity(), p.Scope, 0, a, false)
	}
	id := pathIdentity()
	id.ExpiresAt = time.Unix(149, 0)
	sourceCheckContext(t, e, context.Background(), id, p.Scope, 0, a, false)
	id = pathIdentity()
	id.Audience = "other"
	sourceCheckContext(t, e, context.Background(), id, p.Scope, 0, a, false)
	sourceCheckContext(t, nil, context.Background(), pathIdentity(), p.Scope, 0, a, false)
	sourceCheckContext(t, e, context.Background(), pathIdentity(), authz.RepositoryScope{"other", "repo-a"}, 0, a, false)
	p.Version = 1
	admin := repositoryTestIdentity("fixture-issuer", "administrator", authz.Human, repositoryTestAudience)
	if err := r.Update(context.Background(), admin, p.Scope, 0, p); err != nil {
		t.Fatal(err)
	}
	// The path spelling is only a label. This tests stale policy rejection,
	// not historical-revision resolution or alternate-alias integration.
	sourceCheck(t, e, a, false)
	sourceCheckContext(t, e, context.Background(), pathIdentity(), p.Scope, 1, a, false)
}

func TestSourceAccessCannotBorrowWriteOrTraversal(t *testing.T) {
	p := repositoryTestPolicy()
	r := repositoryTestEngine(t, p, repositoryTestClock)
	reviewer := repositoryTestIdentity("fixture-issuer", "reviewer", authz.Human, repositoryTestAudience)
	e, err := authz.NewPathPolicy(authz.PathPolicy{Scope: p.Scope, Rules: []authz.PathRule{
		{Principal: reviewer.Principal, Selector: authz.PathSelector{Root: true}, Allow: pathActions},
		pathRule(authz.PathSelector{Root: true}, pathActions, nil),
		pathRule(pathSelection("hidden"), nil, []authz.PathAction{authz.PathTraverse}),
		pathRule(pathSelection("hidden/deep"), pathActions, nil),
	}}, r)
	if err != nil {
		t.Fatal(err)
	}
	a := authz.SourceAccess{Paths: []authz.SourcePathAccess{
		sourcePath("public/a", authz.PathRead), sourcePath("public/b", authz.PathWrite)}}
	sourceCheckContext(t, e, context.Background(), reviewer, p.Scope, 0, a, false)
	a.Paths[1] = sourcePath("hidden/deep/file", authz.PathRead)
	sourceCheck(t, e, a, false)
}

func TestSourceAccessRechecksIdentityBeforeAllow(t *testing.T) {
	calls := 0
	clock := func() (time.Time, error) {
		calls++
		if calls == 1 {
			return time.Unix(150, 0), nil
		}
		return time.Unix(201, 0), nil
	}
	r := repositoryTestEngine(t, repositoryTestPolicy(), clock)
	e, err := authz.NewPathPolicy(authz.PathPolicy{Scope: repositoryTestScope(), Rules: []authz.PathRule{
		pathRule(authz.PathSelector{Root: true}, pathActions, nil)}}, r)
	if err != nil {
		t.Fatal(err)
	}
	sourceCheck(t, e, authz.SourceAccess{Paths: []authz.SourcePathAccess{sourcePath("a", authz.PathRead)}}, false)
	if calls != 2 {
		t.Fatalf("expected identity checks before and after batch; got %d", calls)
	}
}

func TestSourceAccessExactByteBudget(t *testing.T) {
	e := pathEngine(t, pathRule(authz.PathSelector{Root: true}, pathActions, nil))
	checks := make([]authz.SourcePathAccess, authz.MaxSourceAccessPaths)
	for i := range checks {
		checks[i] = sourcePath("a/"+strings.Repeat("b", 254), authz.PathRead)
	}
	// 4096 * 256 bytes exactly consumes the 1 MiB aggregate budget.
	sourceCheck(t, e, authz.SourceAccess{Paths: checks}, true)
	checks[0] = sourcePath("a/"+strings.Repeat("b", 255), authz.PathRead)
	sourceCheck(t, e, authz.SourceAccess{Paths: checks}, false)
}

func TestSourceAccessPrincipalSubstitutionAndExplicitCapabilityDenies(t *testing.T) {
	p := repositoryTestPolicy()
	p.Roles[0].Allow = append(p.Roles[0].Allow, authz.RepositoryMetadataRead, authz.RepositoryHistoryRead)
	p.Roles[0].Deny = []authz.RepositoryCapability{authz.RepositoryMetadataRead, authz.RepositoryHistoryRead}
	r := repositoryTestEngine(t, p, repositoryTestClock)
	e, err := authz.NewPathPolicy(authz.PathPolicy{Scope: p.Scope, Rules: []authz.PathRule{
		pathRule(authz.PathSelector{Root: true}, pathActions, nil)}}, r)
	if err != nil {
		t.Fatal(err)
	}
	a := authz.SourceAccess{Paths: []authz.SourcePathAccess{sourcePath("a", authz.PathRead)}}
	sourceCheck(t, e, a, true)
	for _, field := range []string{"issuer", "subject", "class"} {
		id := pathIdentity()
		switch field {
		case "issuer":
			id.Principal.Issuer = "different-issuer"
		case "subject":
			id.Principal.Subject = "different-subject"
		case "class":
			id.Principal.Class = authz.ServiceAccount
		}
		sourceCheckContext(t, e, context.Background(), id, p.Scope, 0, a, false)
	}
	a.ReadMetadata = true
	sourceCheck(t, e, a, false)
	a.ReadMetadata, a.ReadHistory = false, true
	sourceCheck(t, e, a, false)
}

// sourceCancelContext deterministically cancels on an Err check during the
// mixed-path loop, after initial validation and both entry identity checks.
// It wraps a real cancellation context; no goroutine timing is required.
type sourceCancelContext struct {
	context.Context
	cancel context.CancelFunc
	calls  int
}

func (c *sourceCancelContext) Err() error {
	c.calls++
	if c.calls == 8 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestSourceAccessMidBatchCancellation(t *testing.T) {
	e := pathEngine(t, pathRule(authz.PathSelector{Root: true}, pathActions, nil))
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := &sourceCancelContext{Context: base, cancel: cancel}
	a := authz.SourceAccess{Paths: []authz.SourcePathAccess{
		sourcePath("a", authz.PathRead), sourcePath("b", authz.PathWrite), sourcePath("c", authz.PathRead)}}
	sourceCheckContext(t, e, ctx, pathIdentity(), repositoryTestScope(), 0, a, false)
	if ctx.calls != 8 || base.Err() != context.Canceled {
		t.Fatalf("expected cancellation during the second path check; calls=%d", ctx.calls)
	}
}

func TestSourceAccessConcurrentPolicyUpdate(t *testing.T) {
	entered, updateChecked, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	clock := func() (time.Time, error) {
		switch calls.Add(1) {
		case 1:
			close(entered)
			<-release // evaluator holds the current repository head's read lock
		case 2:
			close(updateChecked) // Update authorized against that same old head
		}
		return repositoryTestClock()
	}
	p := repositoryTestPolicy()
	r := repositoryTestEngine(t, p, clock)
	e, err := authz.NewPathPolicy(authz.PathPolicy{Scope: p.Scope, Rules: []authz.PathRule{
		pathRule(authz.PathSelector{Root: true}, pathActions, nil)}}, r)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		decision authz.PathDecision
		err      error
	}
	evaluated := make(chan result, 1)
	go func() {
		d, err := e.EvaluateSourceAccess(context.Background(), pathIdentity(), p.Scope, 0,
			authz.SourceAccess{Paths: []authz.SourcePathAccess{sourcePath("a", authz.PathRead), sourcePath("b", authz.PathWrite)}})
		evaluated <- result{d, err}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("evaluation never entered identity check")
	}
	updated := make(chan error, 1)
	p.Version = 1
	admin := repositoryTestIdentity("fixture-issuer", "administrator", authz.Human, repositoryTestAudience)
	go func() { updated <- r.Update(context.Background(), admin, p.Scope, 0, p) }()
	select {
	case <-updateChecked:
	case <-time.After(5 * time.Second):
		t.Fatal("update never checked old head")
	}
	select {
	case err := <-updated:
		t.Fatalf("update completed while evaluation held the policy snapshot: %v", err)
	default:
	}
	unblock()
	select {
	case got := <-evaluated:
		if got.err != nil || got.decision != (authz.PathDecision{Allowed: true}) {
			t.Fatalf("old-head batch result: %#v, %v", got.decision, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("evaluation did not finish")
	}
	select {
	case err := <-updated:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("policy update did not finish")
	}
	// The completed batch is not a lease: the old engine cannot authorize again.
	sourceCheck(t, e, authz.SourceAccess{Paths: []authz.SourcePathAccess{sourcePath("a", authz.PathRead)}}, false)
}

func assertUniformDenied(t *testing.T, err error) {
	t.Helper()
	if err != authz.ErrPathDenied || err.Error() != "resource unavailable" {
		t.Fatalf("expected uniform ErrPathDenied, got %v", err)
	}
}

func fullAccessEngine(t *testing.T, extraCaps ...authz.RepositoryCapability) (*authz.RepositoryPolicyEngine, *authz.PathPolicyEngine) {
	t.Helper()
	p := repositoryTestPolicy()
	p.Roles[0].Allow = append(p.Roles[0].Allow, extraCaps...)
	reviewer := repositoryTestIdentity("fixture-issuer", "reviewer", authz.Human, repositoryTestAudience)
	r := repositoryTestEngine(t, p, repositoryTestClock)
	e, err := authz.NewPathPolicy(authz.PathPolicy{Scope: p.Scope, Rules: []authz.PathRule{
		{Principal: reviewer.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
		pathRule(authz.PathSelector{Root: true}, pathActions, nil),
		pathRule(pathSelection("secret"), nil, []authz.PathAction{authz.PathRead, authz.PathWrite}),
		pathRule(pathSelection("readonly"), []authz.PathAction{authz.PathRead}, []authz.PathAction{authz.PathWrite}),
		pathRule(pathSelection("writeonly"), []authz.PathAction{authz.PathWrite}, []authz.PathAction{authz.PathRead}),
		pathRule(pathSelection("nolist"), []authz.PathAction{authz.PathTraverse, authz.PathRead}, []authz.PathAction{authz.PathList}),
	}}, r)
	if err != nil {
		t.Fatal(err)
	}
	return r, e
}

func TestDiffAuthorizationAndOutputFiltering(t *testing.T) {
	r, e := fullAccessEngine(t, authz.RepositoryMetadataRead, authz.RepositoryHistoryRead)
	id, scope := pathIdentity(), repositoryTestScope()

	if d, err := e.AuthorizeDiff(context.Background(), id, scope, 0, authz.DiffAccess{}); err != nil || !d.Allowed {
		t.Fatalf("repo diff: %+v %v", d, err)
	}
	// Unscoped diff fails when Root denies PathList even if Root allows PathTraverse.
	p := repositoryTestPolicy()
	rNoList := repositoryTestEngine(t, p, repositoryTestClock)
	eNoList, err := authz.NewPathPolicy(authz.PathPolicy{Scope: scope, Rules: []authz.PathRule{
		pathRule(authz.PathSelector{Root: true}, []authz.PathAction{authz.PathTraverse, authz.PathRead}, nil),
	}}, rNoList)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eNoList.AuthorizeDiff(context.Background(), id, scope, 0, authz.DiffAccess{}); err == nil {
		t.Fatal("expected unscoped diff without Root PathList to fail")
	} else {
		assertUniformDenied(t, err)
	}
	if _, err := e.AuthorizeDiff(context.Background(), id, scope, 0, authz.DiffAccess{
		Paths: []authz.PathSelector{pathSelection("public/a"), pathSelection("secret/b")},
	}); err == nil {
		t.Fatal("expected denied path in diff input to fail")
	} else {
		assertUniformDenied(t, err)
	}
	if _, err := e.AuthorizeDiff(context.Background(), id, scope, 0, authz.DiffAccess{
		Paths: []authz.PathSelector{pathSelection("../secret/b")},
	}); err == nil {
		t.Fatal("expected invalid path to fail")
	} else {
		assertUniformDenied(t, err)
	}

	entries := []authz.DiffOutputEntry{
		{Path: []byte("public/ok")},
		{Path: []byte("secret/hidden")},
		{Path: []byte("nolist/file")},
		{Path: []byte("public/from-secret"), HasOldPath: true, OldPath: []byte("secret/src")},
		{Path: []byte("public/from-nolist"), HasOldPath: true, OldPath: []byte("nolist/src")},
		{Path: []byte("secret/to-secret"), HasOldPath: true, OldPath: []byte("public/src")},
		{Path: []byte("public/renamed"), HasOldPath: true, OldPath: []byte("public/old")},
	}
	visible, visConsumed, dec, err := e.FilterDiffEntries(context.Background(), id, scope, 0, true, true, nil, nil, entries)
	if err == nil && visConsumed != len(entries) {
		t.Fatalf("unexpected diff consumed: %d != %d", visConsumed, len(entries))
	}
	if err != nil || !dec.Allowed || len(visible) != 2 ||
		!bytes.Equal(visible[0].Path, []byte("public/ok")) ||
		!bytes.Equal(visible[1].Path, []byte("public/renamed")) ||
		!bytes.Equal(visible[1].OldPath, []byte("public/old")) {
		t.Fatalf("filtered diff mismatch: visible=%+v dec=%+v err=%v", visible, dec, err)
	}
	// Caller-named nolist/file is admitted, while unnamed nolist/src OldPath remains filtered.
	namedVis, namedConsumed, decNamed, err := e.FilterDiffEntries(context.Background(), id, scope, 0, true, true, [][]byte{[]byte("nolist/file")}, nil, entries)
	if err == nil && namedConsumed != len(entries) {
		t.Fatalf("unexpected named diff consumed: %d != %d", namedConsumed, len(entries))
	}
	// Exact-named descendant dir/file must NOT exempt parent dir when Root lacks PathList.
	eNoRootList, err := authz.NewPathPolicy(authz.PathPolicy{Scope: scope, Rules: []authz.PathRule{
		pathRule(authz.PathSelector{Root: true}, []authz.PathAction{authz.PathTraverse, authz.PathRead}, nil),
	}}, rNoList)
	if err != nil {
		t.Fatal(err)
	}
	dirVis, dirConsumed, dirDec, err := eNoRootList.FilterDiffEntries(context.Background(), id, scope, 0, false, false,
		[][]byte{[]byte("dir/file")}, nil,
		[]authz.DiffOutputEntry{
			{Path: []byte("dir")},
			{Path: []byte("dir/file")},
		})
	if err != nil || !dirDec.Allowed || dirConsumed != 2 || len(dirVis) != 1 || !bytes.Equal(dirVis[0].Path, []byte("dir/file")) {
		t.Fatalf("named descendant exempted unlisted parent dir: vis=%+v consumed=%d dec=%+v err=%v", dirVis, dirConsumed, dirDec, err)
	}
	if err != nil || !decNamed.Allowed || len(namedVis) != 3 || !bytes.Equal(namedVis[1].Path, []byte("nolist/file")) {
		t.Fatalf("named diff mismatch: visible=%+v dec=%+v err=%v", namedVis, decNamed, err)
	}
	// Mutating input slices must not affect returned cloned entries.
	entries[0].Path[0] = 'X'
	if !bytes.Equal(visible[0].Path, []byte("public/ok")) {
		t.Fatal("FilterDiffEntries aliased caller path bytes")
	}
	// Volume of hidden rows (> MaxSourceDiscoveryEntries and > MaxSourceDiscoveryBytes)
	// succeeds across bounded discovery batches without affecting visible outcomes.
	manyHidden := make([]authz.DiffOutputEntry, 0, authz.MaxSourceDiscoveryEntries+402)
	for i := 0; i < authz.MaxSourceDiscoveryEntries+400; i++ {
		manyHidden = append(manyHidden, authz.DiffOutputEntry{Path: []byte("secret/hidden")})
	}
	manyHidden = append(manyHidden, authz.DiffOutputEntry{Path: []byte("public/v1")}, authz.DiffOutputEntry{Path: []byte("public/v2")})
	var visMany []authz.DiffOutputEntry
	batchState := &authz.SourceOutputState{}
	for rem := manyHidden; len(rem) > 0; {
		batchVis, consumed, decMany, err := e.FilterDiffEntries(context.Background(), id, scope, 0, false, false, nil, batchState, rem)
		if err != nil || !decMany.Allowed || consumed <= 0 || consumed > authz.MaxSourceDiscoveryEntries {
			t.Fatalf("batched diff hidden filter failed: consumed=%d dec=%+v err=%v", consumed, decMany, err)
		}
		visMany = append(visMany, batchVis...)
		rem = rem[consumed:]
	}
	if len(visMany) != 2 || !bytes.Equal(visMany[0].Path, []byte("public/v1")) || !bytes.Equal(visMany[1].Path, []byte("public/v2")) {
		t.Fatalf("hidden volume affected visible diff: len=%d vis=%+v", len(visMany), visMany)
	}

	// Byte-limit batching: > MaxSourceDiscoveryBytes of valid hidden entries + visible tails.
	longHidden := []byte("secret/" + string(bytes.Repeat([]byte("a"), 2000)))
	longOld := []byte("secret/" + string(bytes.Repeat([]byte("b"), 2000)))
	byteHidden := make([]authz.DiffOutputEntry, 0, 402)
	for i := 0; i < 400; i++ {
		byteHidden = append(byteHidden, authz.DiffOutputEntry{Path: longHidden, HasOldPath: true, OldPath: longOld})
	}
	byteHidden = append(byteHidden, authz.DiffOutputEntry{Path: []byte("public/b1")}, authz.DiffOutputEntry{Path: []byte("public/b2")})
	var byteVis []authz.DiffOutputEntry
	byteState := &authz.SourceOutputState{}
	batches := 0
	for rem := byteHidden; len(rem) > 0; {
		batchVis, consumed, decByte, err := e.FilterDiffEntries(context.Background(), id, scope, 0, false, false, nil, byteState, rem)
		if err != nil || !decByte.Allowed || consumed <= 0 || consumed >= len(byteHidden) {
			t.Fatalf("byte-batched diff hidden filter failed: consumed=%d dec=%+v err=%v", consumed, decByte, err)
		}
		batches++
		byteVis = append(byteVis, batchVis...)
		rem = rem[consumed:]
	}
	if batches < 2 || len(byteVis) != 2 || !bytes.Equal(byteVis[0].Path, []byte("public/b1")) || !bytes.Equal(byteVis[1].Path, []byte("public/b2")) {
		t.Fatalf("byte-batched diff visible mismatch: batches=%d vis=%+v", batches, byteVis)
	}

	// Visible rows exceeding MaxSourceAccessPaths across batches must still fail closed.
	manyVisible := make([]authz.DiffOutputEntry, authz.MaxSourceAccessPaths+1)
	for i := range manyVisible {
		manyVisible[i] = authz.DiffOutputEntry{Path: []byte("public/ok")}
	}
	visCapState := &authz.SourceOutputState{}
	var visCapErr error
	for rem := manyVisible; len(rem) > 0; {
		_, consumed, decCap, err := e.FilterDiffEntries(context.Background(), id, scope, 0, false, false, nil, visCapState, rem)
		if err != nil {
			if decCap.Allowed {
				t.Fatalf("expected denied decision on visible overflow")
			}
			visCapErr = err
			break
		}
		if consumed <= 0 {
			t.Fatalf("non-positive consumed %d", consumed)
		}
		rem = rem[consumed:]
	}
	if visCapErr == nil {
		t.Fatalf("expected visible cap overflow error")
	}
	assertUniformDenied(t, visCapErr)

	// Nested unnamed ancestor without PathList (deep/sub allows PathList, but Root and deep lack PathList)
	// must NOT disclose deep/sub/old via OldPath even when public/cur and public/ok are named.
	eNested, err := authz.NewPathPolicy(authz.PathPolicy{Scope: scope, Rules: []authz.PathRule{
		pathRule(authz.PathSelector{Root: true}, []authz.PathAction{authz.PathTraverse, authz.PathRead}, nil),
		pathRule(pathSelection("deep"), []authz.PathAction{authz.PathTraverse, authz.PathRead}, nil),
		pathRule(pathSelection("deep/sub"), []authz.PathAction{authz.PathList}, nil),
	}}, rNoList)
	if err != nil {
		t.Fatal(err)
	}
	nestedVis, nestedConsumed, nestedDec, err := eNested.FilterDiffEntries(context.Background(), id, scope, 0, false, false,
		[][]byte{[]byte("public/cur"), []byte("public/ok")}, nil,
		[]authz.DiffOutputEntry{
			{Path: []byte("public/cur"), HasOldPath: true, OldPath: []byte("deep/sub/old")},
			{Path: []byte("public/ok")},
		})
	if err != nil || !nestedDec.Allowed || nestedConsumed != 2 || len(nestedVis) != 1 || !bytes.Equal(nestedVis[0].Path, []byte("public/ok")) {
		t.Fatalf("nested unlisted ancestor leaked: %+v consumed=%d %+v %v", nestedVis, nestedConsumed, nestedDec, err)
	}
	// Single entry larger than MaxPathBytes / MaxSourceDiscoveryBytes fails closed before cloning.
	oversizedEntry := []authz.DiffOutputEntry{{Path: append([]byte("public/"), bytes.Repeat([]byte("z"), authz.MaxSourceDiscoveryBytes+1)...)}}
	if out, c, d, err := e.FilterDiffEntries(context.Background(), id, scope, 0, false, false, nil, nil, oversizedEntry); out != nil || c != 0 || d.Allowed {
		t.Fatalf("oversized single entry not rejected: out=%v c=%d d=%+v err=%v", out, c, d, err)
	} else {
		assertUniformDenied(t, err)
	}

	// Valid <= 65,535-byte paths totaling > MaxSourceDiscoveryBytes split into bounded batches cleanly.
	maxHiddenRow := append([]byte("secret/"), bytes.Repeat([]byte("m"), 59993)...)
	maxHiddenBatch := make([]authz.DiffOutputEntry, 0, 21)
	for i := 0; i < 20; i++ {
		maxHiddenBatch = append(maxHiddenBatch, authz.DiffOutputEntry{Path: maxHiddenRow})
	}
	maxHiddenBatch = append(maxHiddenBatch, authz.DiffOutputEntry{Path: []byte("public/big-tail")})
	var maxVis []authz.DiffOutputEntry
	maxState := &authz.SourceOutputState{}
	maxBatches := 0
	for rem := maxHiddenBatch; len(rem) > 0; {
		bVis, consumed, d, err := e.FilterDiffEntries(context.Background(), id, scope, 0, false, false, nil, maxState, rem)
		if err != nil || !d.Allowed || consumed <= 0 || consumed >= len(maxHiddenBatch) {
			t.Fatalf("valid max-path byte batch failed: consumed=%d d=%+v err=%v", consumed, d, err)
		}
		maxBatches++
		maxVis = append(maxVis, bVis...)
		rem = rem[consumed:]
	}
	if maxBatches != 2 || len(maxVis) != 1 || !bytes.Equal(maxVis[0].Path, []byte("public/big-tail")) {
		t.Fatalf("valid max-path batch mismatch: batches=%d vis=%+v", maxBatches, maxVis)
	}

	// Known ancestor dir from namedPaths ("dir/new") with ROOT lacking PathList and dir allowing PathList
	// allows sibling dir/old, rejects standalone "dir", and rejects unrelated "other/old" (including "dir-a/new" prefix neighbor).
	eKnownDir, err := authz.NewPathPolicy(authz.PathPolicy{Scope: scope, Rules: []authz.PathRule{
		pathRule(authz.PathSelector{Root: true}, []authz.PathAction{authz.PathTraverse}, nil),
		pathRule(pathSelection("dir"), []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}, nil),
		pathRule(pathSelection("other"), []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}, nil),
	}}, rNoList)
	if err != nil {
		t.Fatal(err)
	}
	knownVis, knownConsumed, knownDec, err := eKnownDir.FilterDiffEntries(context.Background(), id, scope, 0, false, false,
		[][]byte{[]byte("dir-a/new"), []byte("dir/new")}, nil,
		[]authz.DiffOutputEntry{
			{Path: []byte("dir/new"), HasOldPath: true, OldPath: []byte("dir/old")},
			{Path: []byte("dir")},
			{Path: []byte("dir/new"), HasOldPath: true, OldPath: []byte("other/old")},
		})
	if err != nil || !knownDec.Allowed || knownConsumed != 3 || len(knownVis) != 1 || !bytes.Equal(knownVis[0].OldPath, []byte("dir/old")) {
		t.Fatalf("known parent dir sibling diff mismatch: vis=%+v consumed=%d dec=%+v err=%v", knownVis, knownConsumed, knownDec, err)
	}
	// Prefix neighbor "dir-a/new" alone must NOT unlock "dir/old".
	neighVis, _, neighDec, err := eKnownDir.FilterDiffEntries(context.Background(), id, scope, 0, false, false,
		[][]byte{[]byte("dir-a/new")}, nil,
		[]authz.DiffOutputEntry{{Path: []byte("dir/old")}})
	if err != nil || !neighDec.Allowed || len(neighVis) != 0 {
		t.Fatalf("prefix neighbor leaked dir/old: vis=%+v dec=%+v err=%v", neighVis, neighDec, err)
	}

	// Deep max-component max-length valid path (1024 components) evaluates linearly both with
	// ROOT PathList and WITHOUT ROOT PathList (walking the component namedTrie).
	deepSeg := append(bytes.Repeat([]byte("a"), 59), '/')
	deepPath := append(bytes.Repeat(deepSeg, 1022), 'z')
	deepFull := append([]byte("public/"), deepPath...)
	deepVis, deepConsumed, deepDec, err := e.FilterDiffEntries(context.Background(), id, scope, 0, false, false,
		[][]byte{deepFull}, nil,
		[]authz.DiffOutputEntry{{Path: deepFull}})
	if err != nil || !deepDec.Allowed || deepConsumed != 1 || len(deepVis) != 1 {
		t.Fatalf("deep path filter failed: vis=%d consumed=%d dec=%+v err=%v", len(deepVis), deepConsumed, deepDec, err)
	}
	deepAncestor := deepFull[:len(deepFull)-2]
	deepNoListVis, deepNoListConsumed, deepNoListDec, err := eNoRootList.FilterDiffEntries(context.Background(), id, scope, 0, false, false,
		[][]byte{deepFull}, nil,
		[]authz.DiffOutputEntry{{Path: deepAncestor}, {Path: deepFull}})
	if err != nil || !deepNoListDec.Allowed || deepNoListConsumed != 2 || len(deepNoListVis) != 1 || !bytes.Equal(deepNoListVis[0].Path, deepFull) {
		t.Fatalf("deep path without ROOT PathList failed: vis=%d consumed=%d dec=%+v err=%v", len(deepNoListVis), deepNoListConsumed, deepNoListDec, err)
	}

	// All-hidden diff must be indistinguishable from an empty diff.
	onlyHidden, onlyConsumed, decEmpty, err := e.FilterDiffEntries(context.Background(), id, scope, 0, false, false, nil, nil, []authz.DiffOutputEntry{
		{Path: []byte("secret/only")},
	})
	if err == nil && onlyConsumed != 1 {
		t.Fatalf("unexpected onlyHidden consumed: %d", onlyConsumed)
	}
	if err != nil || !decEmpty.Allowed || len(onlyHidden) != 0 {
		t.Fatalf("expected empty slice for all-hidden diff, got %+v %v", onlyHidden, err)
	}
	// Stale policy version rejected after policy update.
	p.Version = 1
	admin := repositoryTestIdentity("fixture-issuer", "administrator", authz.Human, repositoryTestAudience)
	if err := r.Update(context.Background(), admin, scope, 0, p); err != nil {
		t.Fatal(err)
	}
	if out, _, d, err := e.FilterDiffEntries(context.Background(), id, scope, 0, false, false, nil, nil, entries); out != nil || d.Allowed {
		t.Fatalf("stale diff engine allowed: %+v %+v %v", out, d, err)
	} else {
		assertUniformDenied(t, err)
	}
}

func TestHistoryAuthorizationAndHistoricalRevisionFiltering(t *testing.T) {
	_, eNoHist := fullAccessEngine(t)
	rHist, e := fullAccessEngine(t, authz.RepositoryHistoryRead)
	id, scope := pathIdentity(), repositoryTestScope()

	if _, err := eNoHist.AuthorizeHistory(context.Background(), id, scope, 0, authz.HistoryAccess{
		Path: pathSelection("public/file"),
	}); err == nil {
		t.Fatal("expected missing history capability to deny")
	} else {
		assertUniformDenied(t, err)
	}
	if d, err := e.AuthorizeHistory(context.Background(), id, scope, 0, authz.HistoryAccess{
		Path: pathSelection("public/file"),
	}); err != nil || !d.Allowed {
		t.Fatalf("history allow failed: %+v %v", d, err)
	}
	for _, acc := range []authz.HistoryAccess{
		{Path: pathSelection("secret/file")},
		{Path: authz.PathSelector{Root: true}},
		{Path: pathSelection("public/file"), IncludeMetadata: true},
	} {
		if _, err := e.AuthorizeHistory(context.Background(), id, scope, 0, acc); err == nil {
			t.Fatalf("expected denial for %+v", acc)
		} else {
			assertUniformDenied(t, err)
		}
	}

	hist := []authz.HistoryOutputEntry{
		{Path: []byte("public/cur")},
		{Path: []byte("secret/old-name")},
		{Path: []byte("nolist/old-name")},
		{Path: []byte("public/cur"), HasSourcePath: true, SourcePath: []byte("secret/copied-from")},
		{Path: []byte("public/cur"), HasSourcePath: true, SourcePath: []byte("nolist/copied-from")},
		{Path: []byte("public/cur"), HasSourcePath: true, SourcePath: []byte("public/copied-from")},
	}
	visible, histConsumed, dec, err := e.FilterHistoryEntries(context.Background(), id, scope, 0, false, nil, nil, hist)
	if err == nil && histConsumed != len(hist) {
		t.Fatalf("unexpected history consumed: %d != %d", histConsumed, len(hist))
	}
	if err != nil || !dec.Allowed || len(visible) != 2 ||
		!bytes.Equal(visible[0].Path, []byte("public/cur")) ||
		!bytes.Equal(visible[1].SourcePath, []byte("public/copied-from")) {
		t.Fatalf("filtered history mismatch: %+v %+v %v", visible, dec, err)
	}
	if out, _, d, err := e.FilterHistoryEntries(context.Background(), id, scope, 0, false, nil, nil, []authz.HistoryOutputEntry{
		{Path: []byte("public/cur"), HasSourcePath: false, SourcePath: []byte("secret/x")},
	}); out != nil || d.Allowed {
		t.Fatalf("expected ambiguous SourcePath to fail closed: out=%+v d=%+v err=%v", out, d, err)
	} else {
		assertUniformDenied(t, err)
	}

	// Batched history filtering over > MaxSourceDiscoveryEntries hidden rows + nested unlisted SourcePath.
	histHidden := make([]authz.HistoryOutputEntry, 0, authz.MaxSourceDiscoveryEntries+202)
	for i := 0; i < authz.MaxSourceDiscoveryEntries+200; i++ {
		histHidden = append(histHidden, authz.HistoryOutputEntry{Path: []byte("secret/h")})
	}
	histHidden = append(histHidden, authz.HistoryOutputEntry{Path: []byte("public/h1")})
	var histVis []authz.HistoryOutputEntry
	histState := &authz.SourceOutputState{}
	for rem := histHidden; len(rem) > 0; {
		bVis, c, d, err := e.FilterHistoryEntries(context.Background(), id, scope, 0, false, nil, histState, rem)
		if err != nil || !d.Allowed || c <= 0 || c > authz.MaxSourceDiscoveryEntries {
			t.Fatalf("batched history hidden filter failed: c=%d d=%+v err=%v", c, d, err)
		}
		histVis = append(histVis, bVis...)
		rem = rem[c:]
	}
	if len(histVis) != 1 || !bytes.Equal(histVis[0].Path, []byte("public/h1")) {
		t.Fatalf("batched history visible mismatch: %+v", histVis)
	}
	eHistNested, err := authz.NewPathPolicy(authz.PathPolicy{Scope: scope, Rules: []authz.PathRule{
		pathRule(authz.PathSelector{Root: true}, []authz.PathAction{authz.PathTraverse, authz.PathRead}, nil),
		pathRule(pathSelection("deep"), []authz.PathAction{authz.PathTraverse, authz.PathRead}, nil),
		pathRule(pathSelection("deep/sub"), []authz.PathAction{authz.PathList}, nil),
	}}, rHist)
	if err != nil {
		t.Fatal(err)
	}
	nestedHistVis, nestedHistConsumed, nestedHistDec, err := eHistNested.FilterHistoryEntries(context.Background(), id, scope, 0, false,
		[][]byte{[]byte("public/cur"), []byte("public/ok")}, nil,
		[]authz.HistoryOutputEntry{
			{Path: []byte("public/cur"), HasSourcePath: true, SourcePath: []byte("deep/sub/src")},
			{Path: []byte("public/ok")},
		})
	if err != nil || !nestedHistDec.Allowed || nestedHistConsumed != 2 || len(nestedHistVis) != 1 || !bytes.Equal(nestedHistVis[0].Path, []byte("public/ok")) {
		t.Fatalf("nested unlisted history SourcePath leaked: vis=%+v consumed=%d dec=%+v err=%v", nestedHistVis, nestedHistConsumed, nestedHistDec, err)
	}
	eHistKnownDir, err := authz.NewPathPolicy(authz.PathPolicy{Scope: scope, Rules: []authz.PathRule{
		pathRule(authz.PathSelector{Root: true}, []authz.PathAction{authz.PathTraverse}, nil),
		pathRule(pathSelection("dir"), []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}, nil),
		pathRule(pathSelection("other"), []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}, nil),
	}}, rHist)
	if err != nil {
		t.Fatal(err)
	}
	histKnownVis, histKnownConsumed, histKnownDec, err := eHistKnownDir.FilterHistoryEntries(context.Background(), id, scope, 0, false,
		[][]byte{[]byte("dir/new")}, nil,
		[]authz.HistoryOutputEntry{
			{Path: []byte("dir/new"), HasSourcePath: true, SourcePath: []byte("dir/old")},
			{Path: []byte("dir")},
			{Path: []byte("dir/new"), HasSourcePath: true, SourcePath: []byte("other/old")},
		})
	if err != nil || !histKnownDec.Allowed || histKnownConsumed != 3 || len(histKnownVis) != 1 || !bytes.Equal(histKnownVis[0].SourcePath, []byte("dir/old")) {
		t.Fatalf("known parent dir sibling history mismatch: vis=%+v consumed=%d dec=%+v err=%v", histKnownVis, histKnownConsumed, histKnownDec, err)
	}
}

func TestMergeAuthorizationAndConflictNonDisclosure(t *testing.T) {
	_, e := fullAccessEngine(t)
	id, scope := pathIdentity(), repositoryTestScope()
	reviewer := repositoryTestIdentity("fixture-issuer", "reviewer", authz.Human, repositoryTestAudience)

	if d, err := e.AuthorizeMerge(context.Background(), id, scope, 0, authz.MergeAccess{
		ReadPaths:     [][]byte{[]byte("readonly/base.txt")},
		WritePaths:    [][]byte{[]byte("public/out.txt")},
		ConflictPaths: [][]byte{[]byte("public/conflict.txt")},
	}); err != nil || !d.Allowed {
		t.Fatalf("merge allow failed: %+v %v", d, err)
	}

	// Read-only merge cannot pass without RepositoryWrite.
	if d, err := e.AuthorizeMerge(context.Background(), reviewer, scope, 0, authz.MergeAccess{
		ReadPaths: [][]byte{[]byte("public/base.txt")},
	}); d.Allowed {
		t.Fatalf("reviewer without RepositoryWrite unexpectedly allowed merge")
	} else {
		assertUniformDenied(t, err)
	}

	deniedCases := []authz.MergeAccess{
		{},
		{ReadPaths: [][]byte{[]byte("secret/in.txt")}, WritePaths: [][]byte{[]byte("public/out.txt")}},
		{ReadPaths: [][]byte{[]byte("public/in.txt")}, WritePaths: [][]byte{[]byte("readonly/out.txt")}},
		{ReadPaths: [][]byte{[]byte("public/in.txt")}, ConflictPaths: [][]byte{[]byte("readonly/conflict.txt")}},
		{ReadPaths: [][]byte{[]byte("public/in.txt")}, ConflictPaths: [][]byte{[]byte("writeonly/conflict.txt")}},
		{ReadPaths: [][]byte{[]byte("public/in.txt")}, ConflictPaths: [][]byte{[]byte("secret/conflict.txt")}},
		{WritePaths: [][]byte{[]byte("public/../secret/out.txt")}},
	}
	for i, tc := range deniedCases {
		if d, err := e.AuthorizeMerge(context.Background(), id, scope, 0, tc); d.Allowed {
			t.Fatalf("case %d unexpectedly allowed: %+v", i, d)
		} else {
			assertUniformDenied(t, err)
		}
	}
}

func TestRefAuthorizationAndAliasNonDisclosure(t *testing.T) {
	_, e := fullAccessEngine(t, authz.RepositoryHistoryRead)
	id, scope := pathIdentity(), repositoryTestScope()
	reviewer := repositoryTestIdentity("fixture-issuer", "reviewer", authz.Human, repositoryTestAudience)

	if d, err := e.AuthorizeRef(context.Background(), id, scope, 0, authz.RefAccess{
		Name: []byte("refs/heads/main"), IncludeHistory: true,
	}); err != nil || !d.Allowed {
		t.Fatalf("ref read failed: %+v %v", d, err)
	}
	if d, err := e.AuthorizeRef(context.Background(), id, scope, 0, authz.RefAccess{
		Name:          []byte("refs/heads/main"),
		Write:         true,
		AffectedPaths: [][]byte{[]byte("public/file")},
	}); err != nil || !d.Allowed {
		t.Fatalf("ref write failed: %+v %v", d, err)
	}
	if d, err := e.AuthorizeRef(context.Background(), id, scope, 0, authz.RefAccess{
		Name: []byte("refs/heads/main"), Write: true, NoPathChanges: true,
	}); err != nil || !d.Allowed {
		t.Fatalf("ref write with NoPathChanges failed: %+v %v", d, err)
	}

	for i, tc := range []struct {
		who authz.Identity
		acc authz.RefAccess
	}{
		{id, authz.RefAccess{Name: nil}},
		{id, authz.RefAccess{Name: []byte("refs/heads/\x00bad")}},
		{id, authz.RefAccess{Name: bytes.Repeat([]byte("r"), 65536)}},
		{id, authz.RefAccess{Name: []byte("refs/heads/main"), NoPathChanges: true}},
		{id, authz.RefAccess{Name: []byte("refs/heads/main"), IncludeMetadata: true}},
		{id, authz.RefAccess{Name: []byte("refs/heads/main"), Write: true}},
		{id, authz.RefAccess{Name: []byte("refs/heads/main"), Write: true, NoPathChanges: true, AffectedPaths: [][]byte{[]byte("public/file")}}},
		{id, authz.RefAccess{Name: []byte("refs/heads/alt"), Write: true, AffectedPaths: [][]byte{[]byte("readonly/x")}}},
		{id, authz.RefAccess{Name: []byte("refs/heads/alt"), Write: true, AffectedPaths: [][]byte{[]byte("secret/x")}}},
		{reviewer, authz.RefAccess{Name: []byte("refs/heads/main"), Write: true, NoPathChanges: true}},
	} {
		if d, err := e.AuthorizeRef(context.Background(), tc.who, scope, 0, tc.acc); d.Allowed {
			t.Fatalf("ref case %d unexpectedly allowed", i)
		} else {
			assertUniformDenied(t, err)
		}
	}
}
