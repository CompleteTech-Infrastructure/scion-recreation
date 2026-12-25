package search

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/observability"
	"canopy.local/canopy/internal/storage/metadata"
)

type pathCancelContext struct {
	context.Context
	calls, stop int
}

func (c *pathCancelContext) Err() error {
	c.calls++
	if c.stop > 0 && c.calls >= c.stop {
		return context.Canceled
	}
	return nil
}

func TestCanonicalPathSnapshotRevisionAndPrivatePrefix(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{8}
	blob, err := model.HashBlob(ctx, 0, bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	var encoded bytes.Buffer
	if err := model.EncodeBlob(ctx, &encoded, 0, bytes.NewReader(nil)); err != nil {
		t.Fatal(err)
	}
	blobs := map[model.BlobID][]byte{blob: encoded.Bytes()}
	row := func(raw string, tag model.OperationTag) model.Operation {
		p, err := model.NewPath([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		var target *model.BlobID
		if tag != model.Delete {
			target = &blob
		}
		op, err := model.NewOperation(p, tag, target)
		if err != nil {
			t.Fatal(err)
		}
		return op
	}
	source := func(change model.ChangesetInput) derived.TreeSourceFrame {
		v, err := model.NewChangeset(change)
		if err != nil {
			t.Fatal(err)
		}
		id, err := model.HashChangeset(ctx, v)
		if err != nil {
			t.Fatal(err)
		}
		var frame bytes.Buffer
		if err := model.EncodeChangeset(ctx, &frame, v); err != nil {
			t.Fatal(err)
		}
		return derived.TreeSourceFrame{ID: id, Frame: frame.Bytes()}
	}
	literal := row("*.go", model.SetRegular)
	a := row("a/b", model.SetExecutable)
	az := row("ab", model.SetRegular)
	z := row("z/\xff", model.SetSymlink)
	root := source(model.ChangesetInput{RepoID: repo, Operations: []model.Operation{literal, a, az}})
	left := source(model.ChangesetInput{RepoID: repo, Parents: []model.ChangesetID{root.ID}, Operations: []model.Operation{row("a/b", model.Delete), z}})
	right := source(model.ChangesetInput{RepoID: repo, Parents: []model.ChangesetID{root.ID}})
	merge := source(model.ChangesetInput{RepoID: repo, Parents: []model.ChangesetID{left.ID, right.ID}})
	sources := []derived.TreeSourceFrame{root, left, right, merge}
	var sourceBytes uint64
	for _, s := range sources {
		sourceBytes += uint64(len(s.Frame))
	}
	graph := derived.TreeGraphBudget{Visits: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, ContextBytes: 64 << 20}
	objects := derived.TreeObjectGraphBudget{Graph: graph, BlobBytes: 1 << 20}
	step := derived.TreeCheckedWriteBudget{Parent: objects, Candidate: objects, Rewrite: derived.TreeChangesetBudget{Rewrite: derived.TreeRewriteBudget{Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes, WriteBytes: 4096 * derived.MaxTreePageBytes}, Operations: 4096, InputBytes: model.MaxChangesetPayload}}
	budget := PathSnapshotBudget{Replay: derived.TreeReplayBudget{Sources: 4, SourceBytes: sourceBytes, Pages: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, Step: step}, Snapshot: derived.TreeEntriesBudget{Graph: graph, Entries: 3, PathBytes: 18}}
	snapshot, used, err := BuildCanonicalPathSnapshot(ctx, repo, merge.ID, sources, blobs, budget)
	if err != nil || snapshot == nil || used.Replay.Sources != 4 {
		t.Fatalf("snapshot: %+v %v", used, err)
	}
	query := PathPrefixBudget{Paths: 3, Bytes: 9, Matches: 3}
	want := []model.Operation{literal, az, z}
	out, usage, err := snapshot.Prefix(ctx, repo, merge.ID, nil, query)
	if err != nil || !reflect.DeepEqual(out, want) || usage != (PathPrefixUsage{3, 9}) {
		t.Fatalf("deleted path resurrected: %+v %+v %v", out, usage, err)
	}
	out[0] = z
	for _, tc := range []struct {
		prefix string
		want   []model.Operation
	}{
		{"*", []model.Operation{literal}}, {"a", []model.Operation{az}}, {"a/", nil}, {"A", nil}, {"z/\xff", []model.Operation{z}}, {"?", nil},
	} {
		q := query
		q.Bytes += uint64(3 * len(tc.prefix))
		out, _, err := snapshot.Prefix(ctx, repo, merge.ID, []byte(tc.prefix), q)
		if err != nil || !reflect.DeepEqual(out, tc.want) {
			t.Fatalf("literal prefix %q: %+v %v", tc.prefix, out, err)
		}
	}
	// Building an older revision separately cannot mutate the newer snapshot.
	old, _, err := BuildCanonicalPathSnapshot(ctx, repo, root.ID, sources, blobs, budget)
	if err != nil {
		t.Fatal(err)
	}
	oldRows, _, err := old.Prefix(ctx, repo, root.ID, []byte("a"), PathPrefixBudget{3, 12, 3})
	if err != nil || !reflect.DeepEqual(oldRows, []model.Operation{a, az}) {
		t.Fatal("older snapshot changed")
	}
	if out, _, err := snapshot.Prefix(ctx, repo, root.ID, nil, query); err != metadata.ErrInvalidArgument || out != nil {
		t.Fatal("stale source accepted")
	}
	for _, which := range []string{"paths", "bytes", "matches"} {
		q := query
		switch which {
		case "paths":
			q.Paths--
		case "bytes":
			q.Bytes--
		case "matches":
			q.Matches--
		}
		if out, _, err := snapshot.Prefix(ctx, repo, merge.ID, nil, q); err != metadata.ErrResourceExhausted || out != nil {
			t.Fatalf("%s partial result", which)
		}
	}
	cancel := &pathCancelContext{Context: ctx, stop: 3}
	if out, _, err := snapshot.Prefix(cancel, repo, merge.ID, nil, query); err != context.Canceled || out != nil {
		t.Fatal("partial scan cancellation")
	}
	for _, which := range []string{"source", "entries", "path bytes"} {
		short := budget
		switch which {
		case "source":
			short.Replay.SourceBytes--
		case "entries":
			short.Snapshot.Entries--
		case "path bytes":
			short.Snapshot.PathBytes--
		}
		if out, _, err := BuildCanonicalPathSnapshot(ctx, repo, merge.ID, sources, blobs, short); err == nil || out != nil {
			t.Fatalf("%s build exhaustion", which)
		}
	}
	bad := append([]derived.TreeSourceFrame(nil), sources...)
	bad[2].Frame = append([]byte(nil), bad[2].Frame...)
	bad[2].Frame[len(bad[2].Frame)-1] ^= 1
	if out, _, err := BuildCanonicalPathSnapshot(ctx, repo, left.ID, bad, blobs, budget); err == nil || out != nil {
		t.Fatal("off-target corruption ignored")
	}
	if out, _, err := BuildCanonicalPathSnapshot(ctx, [16]byte{9}, merge.ID, sources, blobs, budget); err == nil || out != nil {
		t.Fatal("foreign repository accepted")
	}
	if out, _, err := BuildCanonicalPathSnapshot(ctx, repo, merge.ID, sources, nil, budget); err == nil || out != nil {
		t.Fatal("missing blob accepted")
	}
	unknown := source(model.ChangesetInput{RepoID: repo, Message: []byte("unknown")})
	if out, used, err := BuildCanonicalPathSnapshot(ctx, repo, unknown.ID, sources, blobs, budget); err != metadata.ErrInvalidArgument || out != nil || used != (PathSnapshotUsage{}) {
		t.Fatal("unknown selection reached replay")
	}
	probe := &pathCancelContext{Context: ctx}
	if out, _, err := BuildCanonicalPathSnapshot(probe, repo, merge.ID, sources, blobs, budget); err != nil || out == nil {
		t.Fatal("probe build failed")
	}
	late := &pathCancelContext{Context: ctx, stop: probe.calls}
	if out, _, err := BuildCanonicalPathSnapshot(late, repo, merge.ID, sources, blobs, budget); err != context.Canceled || out != nil {
		t.Fatal("late build cancellation exposed snapshot")
	}
	for _, invalid := range []PathPrefixBudget{{0, 9, 3}, {3, 0, 3}, {3, 9, 0}, {4097, 9, 3}, {3, 64<<20 + 1, 3}, {3, 9, 4097}} {
		if out, _, err := snapshot.Prefix(ctx, repo, merge.ID, nil, invalid); err != metadata.ErrInvalidArgument || out != nil {
			t.Fatal("invalid query budget accepted")
		}
	}
	if out, _, err := snapshot.Prefix(ctx, repo, merge.ID, make([]byte, 65536), query); err != metadata.ErrInvalidArgument || out != nil {
		t.Fatal("excessive prefix accepted")
	}
	zero := &PathSnapshot{}
	if out, _, err := zero.Prefix(ctx, repo, merge.ID, nil, query); err != metadata.ErrInvalidArgument || out != nil {
		t.Fatal("zero snapshot accepted")
	}
	if out, _, err := snapshot.Prefix(nil, repo, merge.ID, nil, query); err != metadata.ErrInvalidArgument || out != nil {
		t.Fatal("nil context accepted")
	}
	out, _, err = snapshot.Prefix(ctx, repo, merge.ID, nil, query)
	if err != nil || !reflect.DeepEqual(out, want) {
		t.Fatal("result alias mutated snapshot")
	}
}

type testSearchAuthorizer struct {
	mu            sync.RWMutex
	repo          [16]byte
	policyVersion uint64
	denyOps       map[PathIndexOperation]error
	allowPrefixes map[string][]string
}

func (a *testSearchAuthorizer) AuthorizeSearchIndex(_ context.Context, scope metadata.Scope, op PathIndexOperation) error {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if scope.Repository != a.repo || scope.Principal == "" || scope.Session == "" {
		return metadata.ErrPermissionDenied
	}
	if a.policyVersion > 0 && scope.PolicyVersion != a.policyVersion {
		return metadata.ErrPermissionDenied
	}
	if err := a.denyOps[op]; err != nil {
		return err
	}
	return nil
}

func (a *testSearchAuthorizer) AuthorizeSearchPath(_ context.Context, scope metadata.Scope, p model.Path) (bool, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if scope.Repository != a.repo || (a.policyVersion > 0 && scope.PolicyVersion != a.policyVersion) {
		return false, metadata.ErrPermissionDenied
	}
	prefixes, restricted := a.allowPrefixes[scope.Principal]
	if !restricted {
		return true, nil
	}
	raw := string(p.Bytes())
	for _, pref := range prefixes {
		if strings.HasPrefix(raw, pref) {
			return true, nil
		}
	}
	return false, nil
}

type testSearchOutboxAuth struct{}

func (testSearchOutboxAuth) Authorize(_ context.Context, scope metadata.Scope, _ string) error {
	if scope.Principal == "" || scope.Session == "" {
		return metadata.ErrPermissionDenied
	}
	return nil
}

type testSearchTreeStore struct {
	mu    sync.RWMutex
	pages map[derived.TreePageID][]byte
}

func newTestSearchTreeStore() *testSearchTreeStore {
	return &testSearchTreeStore{pages: make(map[derived.TreePageID][]byte)}
}

func (s *testSearchTreeStore) GetCandidate(ctx context.Context, id derived.TreePageID) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	frame, ok := s.pages[id]
	if !ok {
		return nil, derived.ErrTreePageMissing
	}
	return bytes.Clone(frame), nil
}

func (s *testSearchTreeStore) PutCandidate(ctx context.Context, id derived.TreePageID, frame []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.pages[id]; ok {
		if !bytes.Equal(existing, frame) {
			return metadata.ErrCorruptData
		}
		return nil
	}
	s.pages[id] = bytes.Clone(frame)
	return nil
}

type testSearchOutboxPort struct {
	mu     sync.Mutex
	items  []metadata.OutboxItem
	acked  map[metadata.EventID]bool
	nextID int
}

func newTestSearchOutboxPort() *testSearchOutboxPort {
	return &testSearchOutboxPort{acked: make(map[metadata.EventID]bool)}
}

func (p *testSearchOutboxPort) enqueue(pub metadata.Publication) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.items = append(p.items, metadata.OutboxItem{ID: pub.Event, Publication: pub})
}

func (p *testSearchOutboxPort) Publish(context.Context, metadata.Scope, metadata.PublishRequest) (metadata.Publication, error) {
	return metadata.Publication{}, metadata.ErrUnavailable
}
func (p *testSearchOutboxPort) GetPublication(context.Context, metadata.Scope, model.ChangesetID) (metadata.Publication, error) {
	return metadata.Publication{}, metadata.ErrNotFound
}
func (p *testSearchOutboxPort) GetPublicationStatus(context.Context, metadata.Scope, string) (metadata.PublicationStatus, error) {
	return metadata.PublicationStatus{}, metadata.ErrNotFound
}
func (p *testSearchOutboxPort) CASRef(context.Context, metadata.Scope, metadata.RefCAS) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrUnavailable
}
func (p *testSearchOutboxPort) GetRef(context.Context, metadata.Scope, string) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrNotFound
}
func (p *testSearchOutboxPort) PutDerived(context.Context, metadata.Scope, metadata.DerivedWrite) (metadata.DerivedResult, error) {
	return metadata.DerivedResult{}, metadata.ErrUnavailable
}
func (p *testSearchOutboxPort) GetDerived(context.Context, metadata.Scope, metadata.DerivedIdentity) (metadata.DerivedResult, error) {
	return metadata.DerivedResult{}, metadata.ErrNotFound
}
func (p *testSearchOutboxPort) ListOutbox(ctx context.Context, scope metadata.Scope, query metadata.OutboxQuery) (metadata.OutboxPage, error) {
	if err := ctx.Err(); err != nil {
		return metadata.OutboxPage{}, err
	}
	if err := query.Validate(); err != nil {
		return metadata.OutboxPage{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []metadata.OutboxItem
	for _, item := range p.items {
		if item.Publication.Repository != scope.Repository || p.acked[item.ID] {
			continue
		}
		out = append(out, item)
		if len(out) >= int(query.Limit) {
			break
		}
	}
	return metadata.OutboxPage{Items: out}, nil
}
func (p *testSearchOutboxPort) AckOutbox(_ context.Context, _ metadata.Scope, id metadata.EventID) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.acked[id] = true
	return nil
}

type mapOutboxEventResolver map[metadata.EventID]PathIndexEvent

func (m mapOutboxEventResolver) ResolveOutboxEvent(_ context.Context, _ metadata.Scope, item metadata.OutboxItem) (PathIndexEvent, error) {
	ev, ok := m[item.ID]
	if !ok {
		return PathIndexEvent{}, metadata.ErrNotFound
	}
	return ev, nil
}

func makeSearchTestBlob(t *testing.T, ctx context.Context, payload []byte) model.BlobID {
	t.Helper()
	id, err := model.HashBlob(ctx, uint64(len(payload)), bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func makeSearchTestOp(t *testing.T, raw string, tag model.OperationTag, blob *model.BlobID) model.Operation {
	t.Helper()
	p, err := model.NewPath([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	op, err := model.NewOperation(p, tag, blob)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func makeSearchTestChangeset(t *testing.T, ctx context.Context, repo [16]byte, parents []model.ChangesetID, msg string, ops ...model.Operation) (model.Changeset, model.ChangesetID) {
	t.Helper()
	sortedOps := append([]model.Operation(nil), ops...)
	slices.SortFunc(sortedOps, func(a, b model.Operation) int {
		return a.Path().Compare(b.Path())
	})
	cs, err := model.NewChangeset(model.ChangesetInput{
		RepoID:     repo,
		Parents:    parents,
		Message:    []byte(msg),
		Operations: sortedOps,
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := model.HashChangeset(ctx, cs)
	if err != nil {
		t.Fatal(err)
	}
	return cs, id
}

func makeSearchTestEvent(repo [16]byte, rev uint64, cs model.Changeset, csID model.ChangesetID, pubID string, evtID string, unixNs int64) PathIndexEvent {
	eid := metadata.EventID(evtID)
	return PathIndexEvent{
		ID: eid,
		Publication: metadata.Publication{
			Repository: repo,
			Changeset:  csID,
			ID:         metadata.PublicationID(pubID),
			Event:      eid,
		},
		Revision:        rev,
		SourceUnixNanos: unixNs,
		Changeset:       cs,
	}
}

func TestIncrementalPathIndexNormalizedMetadataAndDeletes(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x85, 0x01}
	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "sess-1", PolicyVersion: 1}
	auth := &testSearchAuthorizer{repo: repo, policyVersion: 1}
	rec, err := observability.NewRecorder(64)
	if err != nil {
		t.Fatal(err)
	}

	idx, err := NewIncrementalPathIndex(PathIndexConfig{
		Repository: repo,
		Auth:       auth,
		PathAuth:   auth,
		Recorder:   rec,
		Limits:     DefaultPathIndexLimits(),
		Clock:      func() int64 { return 1000 },
	})
	if err != nil {
		t.Fatal(err)
	}

	b1 := makeSearchTestBlob(t, ctx, []byte("package core"))
	b2 := makeSearchTestBlob(t, ctx, []byte("docs"))
	b3 := makeSearchTestBlob(t, ctx, []byte("copy of core"))

	// Revision 1: mixed-case, Unicode, raw non-UTF8, dotfile, and case-colliding siblings.
	cs1, id1 := makeSearchTestChangeset(t, ctx, repo, nil, "rev-1",
		makeSearchTestOp(t, "Src/Core/Server.GO", model.SetRegular, &b1),
		makeSearchTestOp(t, "Docs/Café.MD", model.SetRegular, &b2),
		makeSearchTestOp(t, "README.md", model.SetRegular, &b2),
		makeSearchTestOp(t, "readme.md", model.SetExecutable, &b2),
		makeSearchTestOp(t, ".gitignore", model.SetRegular, &b2),
		makeSearchTestOp(t, "z/\xff", model.SetSymlink, &b1),
	)
	res1, err := idx.ConsumeEvent(ctx, scope, makeSearchTestEvent(repo, 1, cs1, id1, "pub-1", "evt-1", 100))
	if err != nil || res1.Outcome != OutcomeApplied || !res1.Watermark.Fresh || res1.Watermark.AppliedRevision != 1 {
		t.Fatalf("rev 1 consume failed: res=%+v err=%v", res1, err)
	}

	// Normalized prefix + pagination preserves case-colliding siblings cleanly without drops or duplicates.
	page1, err := idx.SearchPaths(ctx, scope, PathQuery{Prefix: "/SRC/", Limit: 1})
	if err != nil || len(page1.Entries) != 1 || page1.HasMore {
		t.Fatalf("prefix /SRC/ mismatch: page=%+v err=%v", page1, err)
	}
	e0 := page1.Entries[0]
	if string(e0.Path.Bytes()) != "Src/Core/Server.GO" ||
		e0.NormalizedPath != "src/core/server.go" ||
		e0.Directory != "src/core" ||
		e0.Basename != "server.go" ||
		e0.Extension != ".go" ||
		e0.Mode != model.SetRegular ||
		e0.Blob != b1 ||
		e0.Revision != 1 {
		t.Fatalf("unexpected metadata entry: %+v", e0)
	}

	readmePage1, err := idx.SearchPaths(ctx, scope, PathQuery{Prefix: "readme", Limit: 1})
	if err != nil || !readmePage1.HasMore || len(readmePage1.Entries) != 1 || string(readmePage1.Entries[0].Path.Bytes()) != "README.md" {
		t.Fatalf("case-colliding page 1 mismatch: %+v err=%v", readmePage1, err)
	}
	readmePage2, err := idx.SearchPaths(ctx, scope, PathQuery{Prefix: "readme", AfterPath: readmePage1.NextAfterPath, Limit: 2})
	if err != nil || readmePage2.HasMore || len(readmePage2.Entries) != 1 || string(readmePage2.Entries[0].Path.Bytes()) != "readme.md" {
		t.Fatalf("case-colliding page 2 mismatch: %+v err=%v", readmePage2, err)
	}

	// Non-UTF8 path preserved intact and dotfile has empty extension.
	rawPath, _ := model.NewPath([]byte("z/\xff"))
	rawEntry, _, ok, err := idx.LookupPath(ctx, scope, rawPath)
	if err != nil || !ok || rawEntry.NormalizedPath != "z/\xff" || rawEntry.Extension != "" {
		t.Fatalf("raw path lookup mismatch: entry=%+v ok=%t err=%v", rawEntry, ok, err)
	}
	dotPath, _ := model.NewPath([]byte(".gitignore"))
	dotEntry, _, ok, err := idx.LookupPath(ctx, scope, dotPath)
	if err != nil || !ok || dotEntry.Extension != "" || dotEntry.Basename != ".gitignore" {
		t.Fatalf("dotfile lookup mismatch: entry=%+v ok=%t err=%v", dotEntry, ok, err)
	}

	// Revision 2: delete README.md, add a copy sharing blob b1, verify Extension + Blob filters.
	cs2, id2 := makeSearchTestChangeset(t, ctx, repo, []model.ChangesetID{id1}, "rev-2",
		makeSearchTestOp(t, "README.md", model.Delete, nil),
		makeSearchTestOp(t, "Src/Core/Copy.GO", model.SetRegular, &b1),
		makeSearchTestOp(t, "Src/New.txt", model.SetExecutable, &b3),
	)
	res2, err := idx.ConsumeEvent(ctx, scope, makeSearchTestEvent(repo, 2, cs2, id2, "pub-2", "evt-2", 200))
	if err != nil || res2.Outcome != OutcomeApplied || res2.Watermark.AppliedRevision != 2 {
		t.Fatalf("rev 2 failed: res=%+v err=%v", res2, err)
	}
	if _, _, ok, err := idx.LookupPath(ctx, scope, func() model.Path { p, _ := model.NewPath([]byte("README.md")); return p }()); err != nil || ok {
		t.Fatalf("deleted README.md still live: ok=%t err=%v", ok, err)
	}
	blobMatches, err := idx.SearchPaths(ctx, scope, PathQuery{Blob: &b1, Mode: model.SetRegular, Limit: 10})
	if err != nil || len(blobMatches.Entries) != 2 {
		t.Fatalf("blob copy filter mismatch: %+v err=%v", blobMatches, err)
	}
	extMatches, err := idx.SearchPaths(ctx, scope, PathQuery{Extension: "go", Contains: "COPY", Limit: 10})
	if err != nil || len(extMatches.Entries) != 1 || string(extMatches.Entries[0].Path.Bytes()) != "Src/Core/Copy.GO" {
		t.Fatalf("ext+contains filter mismatch: %+v err=%v", extMatches, err)
	}

	// Cross-check against #69 stored TREE v1 root built from the exact same changesets.
	treeStore := newTestSearchTreeStore()
	budget := derived.StoredTreeChangesetBudget{
		Limits: derived.TreeMutationLimits{
			Actions:   4096,
			Terminals: 4096,
			PageBytes: 4096 * derived.MaxTreePageBytes,
			MaxDepth:  65536,
		},
		Quantum:    derived.TreeMutationQuantum{Actions: 4096, Terminals: 4096, PageBytes: 4096 * derived.MaxTreePageBytes},
		Operations: 4096,
		InputBytes: model.MaxChangesetPayload,
	}
	root1, _, err := derived.ApplyStoredTreeChangeset(ctx, scope, derived.EmptyTreePageID(), treeStore, nil, cs1.Snapshot(), budget)
	if err != nil {
		t.Fatal(err)
	}
	root2, _, err := derived.ApplyStoredTreeChangeset(ctx, scope, root1, treeStore, nil, cs2.Snapshot(), budget)
	if err != nil {
		t.Fatal(err)
	}
	entryBudget := derived.TreeEntriesBudget{
		Graph: derived.TreeGraphBudget{
			Visits:       4096,
			PageBytes:    4096 * derived.MaxTreePageBytes,
			ContextBytes: 1 << 20,
		},
		Entries:   4096,
		PathBytes: 1 << 20,
	}
	if err := idx.VerifyAgainstStoredTree(ctx, scope, root2, treeStore, entryBudget); err != nil {
		t.Fatalf("incremental index diverged from #69 stored TREE v1: %v", err)
	}
}

func TestIncrementalPathIndexOutOfOrderAndReplaySafety(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x85, 0x02}
	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "sess-ooo", PolicyVersion: 1}
	auth := &testSearchAuthorizer{repo: repo, policyVersion: 1}
	idx, err := NewIncrementalPathIndex(PathIndexConfig{
		Repository: repo,
		Auth:       auth,
		PathAuth:   auth,
		Limits:     DefaultPathIndexLimits(),
	})
	if err != nil {
		t.Fatal(err)
	}

	b1 := makeSearchTestBlob(t, ctx, []byte("v1"))
	b2 := makeSearchTestBlob(t, ctx, []byte("v2"))
	cs1, id1 := makeSearchTestChangeset(t, ctx, repo, nil, "c1", makeSearchTestOp(t, "dir/target.txt", model.SetRegular, &b1))
	cs2, id2 := makeSearchTestChangeset(t, ctx, repo, []model.ChangesetID{id1}, "c2", makeSearchTestOp(t, "dir/target.txt", model.Delete, nil))
	cs3, id3 := makeSearchTestChangeset(t, ctx, repo, []model.ChangesetID{id2}, "c3", makeSearchTestOp(t, "dir/survive.txt", model.SetRegular, &b2))

	ev1 := makeSearchTestEvent(repo, 1, cs1, id1, "pub-1", "evt-1", 10)
	ev2 := makeSearchTestEvent(repo, 2, cs2, id2, "pub-2", "evt-2", 20)
	ev3 := makeSearchTestEvent(repo, 3, cs3, id3, "pub-3", "evt-3", 30)

	// Out-of-order arrivals: rev=3 then rev=2 arrive BEFORE rev=1.
	r3, err := idx.ConsumeEvent(ctx, scope, ev3)
	if err != nil || r3.Outcome != OutcomeBufferedOutOfOrder || r3.Watermark.AppliedRevision != 0 || r3.Watermark.Fresh || r3.Watermark.PendingOutOfOrder != 1 || r3.Watermark.LagRevisions != 3 {
		t.Fatalf("unexpected rev=3 buffered state: %+v err=%v", r3, err)
	}
	r2, err := idx.ConsumeEvent(ctx, scope, ev2)
	if err != nil || r2.Outcome != OutcomeBufferedOutOfOrder || r2.Watermark.AppliedRevision != 0 || r2.Watermark.Fresh || r2.Watermark.PendingOutOfOrder != 2 || r2.Watermark.LagRevisions != 3 {
		t.Fatalf("unexpected rev=2 buffered state: %+v err=%v", r2, err)
	}
	// Queries requiring freshness >= 1 MUST fail closed while buffered gap exists.
	if _, err := idx.SearchPaths(ctx, scope, PathQuery{Limit: 10, MinRevision: 1}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("stale index satisfied MinRevision=1: %v", err)
	}

	// Conflicting event for already-buffered revision 2 fails closed.
	badRev2 := ev2
	badRev2.ID = "evt-2-other"
	badRev2.Publication.Event = "evt-2-other"
	if _, err := idx.ConsumeEvent(ctx, scope, badRev2); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("conflicting buffered revision accepted: %v", err)
	}

	// Rev=1 arrives -> drains rev=2 and rev=3 in exact causal order.
	r1, err := idx.ConsumeEvent(ctx, scope, ev1)
	if err != nil || r1.Outcome != OutcomeApplied || r1.DrainedCount != 2 || r1.Watermark.AppliedRevision != 3 || !r1.Watermark.Fresh || r1.Watermark.PendingOutOfOrder != 0 {
		t.Fatalf("drain failed on rev=1: %+v err=%v", r1, err)
	}

	targetPath, _ := model.NewPath([]byte("dir/target.txt"))
	if _, _, ok, err := idx.LookupPath(ctx, scope, targetPath); err != nil || ok {
		t.Fatalf("deleted dir/target.txt resurrected during drain: ok=%t err=%v", ok, err)
	}

	// Replay rev=1 (which added target.txt) AFTER rev=2 deleted it -> deduplicated, NOT resurrected, watermark stays 3.
	replay1, err := idx.ConsumeEvent(ctx, scope, ev1)
	if err != nil || replay1.Outcome != OutcomeDeduplicated || replay1.Watermark.AppliedRevision != 3 || !replay1.Watermark.Fresh {
		t.Fatalf("replay1 misbehaved: %+v err=%v", replay1, err)
	}
	if _, _, ok, err := idx.LookupPath(ctx, scope, targetPath); err != nil || ok {
		t.Fatalf("replay1 resurrected deleted dir/target.txt: ok=%t err=%v", ok, err)
	}

	// Conflicting replay of evt-1 with different changeset MUST fail closed ErrConflict.
	conflictEvt := ev1
	conflictEvt.Changeset = cs3
	conflictEvt.Publication.Changeset = id3
	if _, err := idx.ConsumeEvent(ctx, scope, conflictEvt); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("conflicting evt-1 replay accepted: %v", err)
	}

	// Tampered publication digest MUST fail ErrCorruptData.
	corruptEvt := makeSearchTestEvent(repo, 4, cs3, id1, "pub-4", "evt-4", 40)
	if _, err := idx.ConsumeEvent(ctx, scope, corruptEvt); !errors.Is(err, metadata.ErrCorruptData) {
		t.Fatalf("corrupt digest accepted: %v", err)
	}

	// KnownHead updates lag honestly; stale head notification cannot downgrade KnownHead or restore Fresh=true.
	wmLag, err := idx.ReportKnownHead(ctx, scope, 7, 70)
	if err != nil || wmLag.Fresh || wmLag.LagRevisions != 4 || wmLag.KnownHeadRevision != 7 {
		t.Fatalf("ReportKnownHead lag mismatch: %+v err=%v", wmLag, err)
	}
	wmStaleHead, err := idx.ReportKnownHead(ctx, scope, 2, 15)
	if err != nil || wmStaleHead.Fresh || wmStaleHead.KnownHeadRevision != 7 || wmStaleHead.LagRevisions != 4 {
		t.Fatalf("stale head gossip regressed freshness: %+v err=%v", wmStaleHead, err)
	}

	// Finding 1 regression: duplicate EventID across buffered pendingByRev MUST fail ErrConflict.
	tightLimits := DefaultPathIndexLimits()
	tightLimits.MaxPendingEvents = 1
	idxProbe, err := NewIncrementalPathIndex(PathIndexConfig{
		Repository: repo,
		Auth:       auth,
		PathAuth:   auth,
		Limits:     tightLimits,
	})
	if err != nil {
		t.Fatal(err)
	}
	bufDup := makeSearchTestEvent(repo, 2, cs2, id2, "pub-dup-2", "evt-dup", 20)
	if res, err := idxProbe.ConsumeEvent(ctx, scope, bufDup); err != nil || res.Outcome != OutcomeBufferedOutOfOrder {
		t.Fatalf("buffer rev=2 failed: res=%+v err=%v", res, err)
	}
	conflictDup1 := makeSearchTestEvent(repo, 1, cs1, id1, "pub-dup-1", "evt-dup", 10)
	if _, err := idxProbe.ConsumeEvent(ctx, scope, conflictDup1); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("conflicting EventID across pendingByRev accepted: %v", err)
	}
	// Exact replay of buffered evt-dup succeeds idempotently without duplicating.
	if res, err := idxProbe.ConsumeEvent(ctx, scope, bufDup); err != nil || res.Outcome != OutcomeDeduplicated {
		t.Fatalf("exact buffered EventID replay failed: res=%+v err=%v", res, err)
	}

	// Finding 2 regression: rejected MaxPendingEvents overflow MUST NOT poison HighestObservedRevision.
	overflowEvt := makeSearchTestEvent(repo, 9999, cs3, id3, "pub-9999", "evt-9999", 99)
	if _, err := idxProbe.ConsumeEvent(ctx, scope, overflowEvt); !errors.Is(err, metadata.ErrResourceExhausted) {
		t.Fatalf("expected ErrResourceExhausted on overflow pending event, got %v", err)
	}
	if wmProbe, err := idxProbe.Watermark(ctx, scope); err != nil || wmProbe.HighestObservedRevision != 2 {
		t.Fatalf("rejected overflow poisoned HighestObservedRevision: %+v err=%v", wmProbe, err)
	}

	// Finding 3 regression: invalid or mismatched ExpectedPrevChangeset at appliedRevision == 0 fails closed
	// and never poisons HighestObservedRevision.
	idxEmpty, err := NewIncrementalPathIndex(PathIndexConfig{
		Repository: repo,
		Auth:       auth,
		PathAuth:   auth,
		Limits:     DefaultPathIndexLimits(),
	})
	if err != nil {
		t.Fatal(err)
	}
	var zeroCS model.ChangesetID
	evZeroPrev := ev1
	evZeroPrev.ExpectedPrevChangeset = &zeroCS
	if _, err := idxEmpty.ConsumeEvent(ctx, scope, evZeroPrev); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("invalid zero ExpectedPrevChangeset accepted: %v", err)
	}
	evMissingPrev := ev1
	evMissingPrev.ExpectedPrevChangeset = &id3
	if _, err := idxEmpty.ConsumeEvent(ctx, scope, evMissingPrev); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("ExpectedPrevChangeset ignored at appliedRevision==0: %v", err)
	}
	if wmEmpty, err := idxEmpty.Watermark(ctx, scope); err != nil || wmEmpty.HighestObservedRevision != 0 || wmEmpty.AppliedRevision != 0 {
		t.Fatalf("rejected event poisoned empty index watermark: %+v err=%v", wmEmpty, err)
	}

	// Rejected conflict after rev=1 MUST NOT poison HighestObservedRevision or Fresh.
	if _, err := idxEmpty.ConsumeEvent(ctx, scope, ev1); err != nil {
		t.Fatal(err)
	}
	evBadChain := ev2
	evBadChain.ExpectedPrevChangeset = &id3
	if _, err := idxEmpty.ConsumeEvent(ctx, scope, evBadChain); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("bad ExpectedPrevChangeset after rev=1 accepted: %v", err)
	}
	if wmClean, err := idxEmpty.Watermark(ctx, scope); err != nil || !wmClean.Fresh || wmClean.HighestObservedRevision != 1 || wmClean.LagRevisions != 0 {
		t.Fatalf("rejected conflict poisoned Fresh/HighestObserved: %+v err=%v", wmClean, err)
	}

	// Buffered conflicting event purged during drain MUST recompute HighestObservedRevision cleanly.
	idxPurge, err := NewIncrementalPathIndex(PathIndexConfig{
		Repository: repo,
		Auth:       auth,
		PathAuth:   auth,
		Limits:     DefaultPathIndexLimits(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ev2BadChain := ev2
	ev2BadChain.ExpectedPrevChangeset = &id3
	if _, err := idxPurge.ConsumeEvent(ctx, scope, ev2BadChain); err != nil {
		t.Fatal(err)
	}
	if _, err := idxPurge.ConsumeEvent(ctx, scope, ev1); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("expected drain conflict on buffered rev=2, got %v", err)
	}
	if wmPurged, err := idxPurge.Watermark(ctx, scope); err != nil || !wmPurged.Fresh || wmPurged.AppliedRevision != 1 || wmPurged.HighestObservedRevision != 1 || wmPurged.PendingOutOfOrder != 0 {
		t.Fatalf("purged drain left poisoned watermark: %+v err=%v", wmPurged, err)
	}
}

func TestIncrementalPathIndexOutboxAndStoredTreeIntegration(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x85, 0x03}
	scope := metadata.Scope{Repository: repo, Principal: "indexer", Session: "sess-outbox", PolicyVersion: 1}
	auth := &testSearchAuthorizer{repo: repo, policyVersion: 1}
	rec, err := observability.NewRecorder(64)
	if err != nil {
		t.Fatal(err)
	}

	// Part 1: Seed from #69 persistent TREE v1 at revision=2, ignore stale revision=1 cleanly.
	bKeep := makeSearchTestBlob(t, ctx, []byte("keep"))
	bDel := makeSearchTestBlob(t, ctx, []byte("deleted-in-2"))
	cs1, id1 := makeSearchTestChangeset(t, ctx, repo, nil, "seed-c1",
		makeSearchTestOp(t, "stale/gone.txt", model.SetRegular, &bDel),
		makeSearchTestOp(t, "live/keep.txt", model.SetRegular, &bKeep),
	)
	cs2, id2 := makeSearchTestChangeset(t, ctx, repo, []model.ChangesetID{id1}, "seed-c2",
		makeSearchTestOp(t, "stale/gone.txt", model.Delete, nil),
	)

	treeStore := newTestSearchTreeStore()
	budget := derived.StoredTreeChangesetBudget{
		Limits: derived.TreeMutationLimits{
			Actions:   4096,
			Terminals: 4096,
			PageBytes: 4096 * derived.MaxTreePageBytes,
			MaxDepth:  65536,
		},
		Quantum:    derived.TreeMutationQuantum{Actions: 4096, Terminals: 4096, PageBytes: 4096 * derived.MaxTreePageBytes},
		Operations: 4096,
		InputBytes: model.MaxChangesetPayload,
	}
	root1, _, err := derived.ApplyStoredTreeChangeset(ctx, scope, derived.EmptyTreePageID(), treeStore, nil, cs1.Snapshot(), budget)
	if err != nil {
		t.Fatal(err)
	}
	root2, _, err := derived.ApplyStoredTreeChangeset(ctx, scope, root1, treeStore, nil, cs2.Snapshot(), budget)
	if err != nil {
		t.Fatal(err)
	}

	idx, err := NewIncrementalPathIndex(PathIndexConfig{
		Repository: repo,
		Auth:       auth,
		PathAuth:   auth,
		Recorder:   rec,
		Limits:     DefaultPathIndexLimits(),
		Clock:      func() int64 { return 5000 },
	})
	if err != nil {
		t.Fatal(err)
	}

	entryBudget := derived.TreeEntriesBudget{
		Graph:     derived.TreeGraphBudget{Visits: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, ContextBytes: 1 << 20},
		Entries:   4096,
		PathBytes: 1 << 20,
	}
	pubInvalid := metadata.Publication{Repository: repo, Changeset: id2, ID: "pub-2", Event: ""}
	if _, err := idx.SeedFromStoredTree(ctx, scope, SeedTreeRequest{
		Revision:    2,
		Publication: pubInvalid,
		Root:        root2,
		Reader:      treeStore,
		Budget:      entryBudget,
	}); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("SeedFromStoredTree accepted invalid publication event: %v", err)
	}

	pub2 := metadata.Publication{Repository: repo, Changeset: id2, ID: "pub-2", Event: "evt-2"}
	wmSeed, err := idx.SeedFromStoredTree(ctx, scope, SeedTreeRequest{
		Revision:        2,
		Publication:     pub2,
		Root:            root2,
		Reader:          treeStore,
		Budget:          entryBudget,
		SourceUnixNanos: 200,
	})
	if err != nil || wmSeed.AppliedRevision != 2 || !wmSeed.Fresh || wmSeed.BaselineTreeRoot == nil || *wmSeed.BaselineTreeRoot != root2 {
		t.Fatalf("SeedFromStoredTree mismatch: wm=%+v err=%v", wmSeed, err)
	}

	// Late/historical rev=1 event MUST be ignored without resurrecting stale/gone.txt.
	staleRes, err := idx.ConsumeEvent(ctx, scope, makeSearchTestEvent(repo, 1, cs1, id1, "pub-1", "evt-1", 100))
	if err != nil || staleRes.Outcome != OutcomeStaleIgnored || staleRes.Watermark.AppliedRevision != 2 {
		t.Fatalf("stale rev=1 mismatch: %+v err=%v", staleRes, err)
	}
	gonePath, _ := model.NewPath([]byte("stale/gone.txt"))
	if _, _, ok, err := idx.LookupPath(ctx, scope, gonePath); err != nil || ok {
		t.Fatalf("stale event resurrected deleted path after seed: ok=%t err=%v", ok, err)
	}

	// Part 2: Cross-page & crash recovery with real #39 DurableOutbox:
	// Out-of-order ev4 in page 1 MUST NOT be acked or checkpointed before ev3 arrives.
	outboxDir := filepath.Join(t.TempDir(), "outbox")
	if err := os.MkdirAll(outboxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outboxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outboxOpts := metadata.OutboxOptions{
		MaxEventsPerPartition:    128,
		MaxConsumersPerPartition: 16,
		MaxMetadataBytes:         1024,
		MaxPartitionBytes:        1 << 20,
		MaxConcurrentOps:         32,
		RecoveryBatch:            32,
	}
	outboxStore, err := metadata.OpenDurableOutbox(outboxDir, outboxOpts, testSearchOutboxAuth{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := outboxStore.RecoverTemps(ctx); err != nil {
		t.Fatal(err)
	}
	port := newTestSearchOutboxPort()

	cs3, id3 := makeSearchTestChangeset(t, ctx, repo, []model.ChangesetID{id2}, "rev-3", makeSearchTestOp(t, "live/a.txt", model.SetRegular, &bKeep))
	cs4, id4 := makeSearchTestChangeset(t, ctx, repo, []model.ChangesetID{id3}, "rev-4", makeSearchTestOp(t, "live/keep.txt", model.Delete, nil))
	ev3 := makeSearchTestEvent(repo, 3, cs3, id3, "pub-3", "evt-3", 300)
	ev4 := makeSearchTestEvent(repo, 4, cs4, id4, "pub-4", "evt-4", 400)

	// Intentionally enqueue rev=4 BEFORE rev=3; page 1 (Limit: 1) delivers ONLY rev=4.
	port.enqueue(ev4.Publication)
	port.enqueue(ev3.Publication)
	resolver := mapOutboxEventResolver{
		ev3.ID: ev3,
		ev4.ID: ev4,
	}
	const consumerID = "srch-01-consumer"
	p1, err := idx.ConsumeOutboxPage(ctx, scope, port, outboxStore, consumerID, metadata.OutboxQuery{Limit: 1}, resolver)
	if err != nil || p1.BufferedOutOfOrder != 1 || p1.AppliedNow != 0 || p1.Outbox.Processed != 0 || p1.Outbox.Acked != 0 || p1.Watermark.AppliedRevision != 2 || p1.Watermark.Fresh {
		t.Fatalf("out-of-order page 1 prematurely acked or applied buffered event: %+v err=%v", p1, err)
	}
	// Redelivery of buffered ev4 MUST also refuse to ack while AppliedRevision < 4.
	p1Redeliver, err := idx.ConsumeOutboxPage(ctx, scope, port, outboxStore, consumerID, metadata.OutboxQuery{Limit: 1}, resolver)
	if err != nil || p1Redeliver.Outbox.Acked != 0 || p1Redeliver.Outbox.Processed != 0 || p1Redeliver.Watermark.AppliedRevision != 2 {
		t.Fatalf("redelivery of buffered event prematurely acked: %+v err=%v", p1Redeliver, err)
	}
	shard4, _ := metadata.OutboxPartition(repo, ev4.ID)
	if _, cpErr := outboxStore.GetCheckpoint(ctx, scope, consumerID, shard4); !errors.Is(cpErr, metadata.ErrNotFound) {
		t.Fatalf("buffered ev4 was durably checkpointed prematurely: err=%v", cpErr)
	}
	_ = outboxStore.Close()

	// Simulate crash + restart: reopen DurableOutbox & create fresh re-seeded index; ev4 is STILL unacked on port!
	outboxRecovered, err := metadata.OpenDurableOutbox(outboxDir, outboxOpts, testSearchOutboxAuth{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = outboxRecovered.Close() })
	if _, err := outboxRecovered.RecoverTemps(ctx); err != nil {
		t.Fatal(err)
	}
	idxRecovered, err := NewIncrementalPathIndex(PathIndexConfig{
		Repository: repo,
		Auth:       auth,
		PathAuth:   auth,
		Recorder:   rec,
		Limits:     DefaultPathIndexLimits(),
		Clock:      func() int64 { return 6000 },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := idxRecovered.SeedFromStoredTree(ctx, scope, SeedTreeRequest{
		Revision:        2,
		Publication:     pub2,
		Root:            root2,
		Reader:          treeStore,
		Budget:          entryBudget,
		SourceUnixNanos: 200,
	}); err != nil {
		t.Fatal(err)
	}

	summary, err := idxRecovered.ConsumeOutboxPage(ctx, scope, port, outboxRecovered, consumerID, metadata.OutboxQuery{Limit: 10}, resolver)
	if err != nil || summary.Outbox.Processed != 2 || summary.Outbox.Acked != 2 ||
		summary.BufferedOutOfOrder != 1 || summary.AppliedNow != 2 || summary.DrainedBuffered != 1 ||
		summary.Watermark.AppliedRevision != 4 || !summary.Watermark.Fresh {
		t.Fatalf("recovered OutboxConsumer integration mismatch: %+v err=%v", summary, err)
	}

	root3, _, err := derived.ApplyStoredTreeChangeset(ctx, scope, root2, treeStore, nil, cs3.Snapshot(), budget)
	if err != nil {
		t.Fatal(err)
	}
	root4, _, err := derived.ApplyStoredTreeChangeset(ctx, scope, root3, treeStore, nil, cs4.Snapshot(), budget)
	if err != nil {
		t.Fatal(err)
	}
	if err := idxRecovered.VerifyAgainstStoredTree(ctx, scope, root4, treeStore, entryBudget); err != nil {
		t.Fatalf("outbox-fed recovered index diverged from #69 tree root4: %v", err)
	}

	// Verify Search component telemetry recorded Healthy state.
	snap := rec.Snapshot()
	foundSearch := false
	for _, h := range snap.Health {
		if h.Component == observability.Search && h.State == observability.Healthy {
			foundSearch = true
			break
		}
	}
	if !foundSearch {
		t.Fatalf("expected observability.Search Healthy in snapshot: %+v", snap.Health)
	}
}

func TestIncrementalPathIndexPermissionAwareAndConcurrency(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x85, 0x04}
	adminScope := metadata.Scope{Repository: repo, Principal: "admin", Session: "s-admin", PolicyVersion: 1}
	bobScope := metadata.Scope{Repository: repo, Principal: "bob", Session: "s-bob", PolicyVersion: 1}

	auth := &testSearchAuthorizer{
		repo:          repo,
		policyVersion: 1,
		denyOps:       map[PathIndexOperation]error{},
		allowPrefixes: map[string][]string{
			"bob": {"public/"},
		},
	}
	// Fail-closed constructor checks (including typed-nil interfaces).
	var nilAuth *testSearchAuthorizer
	if _, err := NewIncrementalPathIndex(PathIndexConfig{Repository: repo, Auth: nilAuth, PathAuth: auth, Limits: DefaultPathIndexLimits()}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("typed nil Auth accepted: %v", err)
	}
	if _, err := NewIncrementalPathIndex(PathIndexConfig{Repository: repo, Auth: auth, PathAuth: nilAuth, Limits: DefaultPathIndexLimits()}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("typed nil PathAuth accepted: %v", err)
	}

	idx, err := NewIncrementalPathIndex(PathIndexConfig{
		Repository: repo,
		Auth:       auth,
		PathAuth:   auth,
		Limits:     DefaultPathIndexLimits(),
	})
	if err != nil {
		t.Fatal(err)
	}

	b1 := makeSearchTestBlob(t, ctx, []byte("data"))
	cs1, id1 := makeSearchTestChangeset(t, ctx, repo, nil, "acl-1",
		makeSearchTestOp(t, "public/a.txt", model.SetRegular, &b1),
		makeSearchTestOp(t, "secret/hidden.txt", model.SetRegular, &b1),
		makeSearchTestOp(t, "secret/keys.pem", model.SetRegular, &b1),
	)
	if _, err := idx.ConsumeEvent(ctx, adminScope, makeSearchTestEvent(repo, 1, cs1, id1, "pub-1", "evt-1", 10)); err != nil {
		t.Fatal(err)
	}

	// Bob searches with Limit=1: only public/a.txt is visible, so HasMore MUST be false (no hidden secret/* existence leak!).
	bobRes, err := idx.SearchPaths(ctx, bobScope, PathQuery{Limit: 1})
	if err != nil || len(bobRes.Entries) != 1 || bobRes.HasMore || bobRes.NextAfterPath != nil || string(bobRes.Entries[0].Path.Bytes()) != "public/a.txt" {
		t.Fatalf("restricted SearchPaths leaked hidden count or wrong entries: %+v err=%v", bobRes, err)
	}

	// Bob LookupPath on BOTH existing hidden path and absent hidden path MUST return identical ErrPermissionDenied.
	hiddenLive, _ := model.NewPath([]byte("secret/hidden.txt"))
	hiddenAbsent, _ := model.NewPath([]byte("secret/does-not-exist.txt"))
	if _, _, ok, err := idx.LookupPath(ctx, bobScope, hiddenLive); !errors.Is(err, metadata.ErrPermissionDenied) || ok {
		t.Fatalf("hiddenLive LookupPath mismatch: ok=%t err=%v", ok, err)
	}
	if _, _, ok, err := idx.LookupPath(ctx, bobScope, hiddenAbsent); !errors.Is(err, metadata.ErrPermissionDenied) || ok {
		t.Fatalf("hiddenAbsent LookupPath mismatch: ok=%t err=%v", ok, err)
	}

	// Stale policy version & denied op fail closed.
	stalePolicy := bobScope
	stalePolicy.PolicyVersion = 0
	if _, err := idx.SearchPaths(ctx, stalePolicy, PathQuery{Limit: 1}); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("stale policy accepted: %v", err)
	}
	auth.mu.Lock()
	auth.denyOps[PathIndexOpWatermark] = metadata.ErrPermissionDenied
	auth.mu.Unlock()
	if _, err := idx.Stats(ctx, adminScope); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("denied Stats accepted: %v", err)
	}
	auth.mu.Lock()
	delete(auth.denyOps, PathIndexOpWatermark)
	auth.mu.Unlock()

	// Concurrent reads and writes stay race-free under -race.
	var wg sync.WaitGroup
	prevID := id1
	wg.Add(2)
	go func() {
		defer wg.Done()
		for rev := uint64(2); rev <= 20; rev++ {
			name := "public/file-" + string(rune('a'+(rev%20))) + ".txt"
			cs, cid := makeSearchTestChangeset(t, ctx, repo, []model.ChangesetID{prevID}, name, makeSearchTestOp(t, name, model.SetRegular, &b1))
			prevID = cid
			if _, err := idx.ConsumeEvent(ctx, adminScope, makeSearchTestEvent(repo, rev, cs, cid, name, name, int64(rev*10))); err != nil {
				t.Errorf("concurrent ConsumeEvent rev %d failed: %v", rev, err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			if _, err := idx.SearchPaths(ctx, bobScope, PathQuery{Prefix: "public/", Limit: 50}); err != nil {
				t.Errorf("concurrent SearchPaths failed: %v", err)
				return
			}
			if _, err := idx.Stats(ctx, adminScope); err != nil {
				t.Errorf("concurrent Stats failed: %v", err)
				return
			}
		}
	}()
	wg.Wait()

	stats, err := idx.Stats(ctx, adminScope)
	if err != nil || stats.Watermark.AppliedRevision != 20 || !stats.Watermark.Fresh || stats.ConflictsRejected != 0 {
		t.Fatalf("post-concurrency stats mismatch: %+v err=%v", stats, err)
	}
}
