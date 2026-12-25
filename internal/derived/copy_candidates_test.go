package derived

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

func copyFixture(t *testing.T) (model.ChangesetID, []model.Operation, []model.BlobID) {
	t.Helper()
	sourceTID, err := model.NewTypedID(model.ChangesetKind, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	source, err := model.NewChangesetID(sourceTID)
	if err != nil {
		t.Fatal(err)
	}
	var ids []model.BlobID
	for i := byte(1); i <= 3; i++ {
		tid, err := model.NewTypedID(model.BlobKind, [32]byte{i})
		if err != nil {
			t.Fatal(err)
		}
		blob, err := model.NewBlobID(tid)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, blob)
	}
	var rows []model.Operation
	for i, path := range []string{"A", "a", "z", "\xff"} {
		p, err := model.NewPath([]byte(path))
		if err != nil {
			t.Fatal(err)
		}
		tag := model.SetRegular
		if i == 1 {
			tag = model.SetExecutable
		}
		if i == 3 {
			tag = model.SetSymlink
		}
		id := ids[0]
		if i == 2 {
			id = ids[1]
		}
		op, err := model.NewOperation(p, tag, &id)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, op)
	}
	return source, rows, ids
}

func TestExactCopyIndexIdentityOrderAndOwnership(t *testing.T) {
	source, rows, ids := copyFixture(t)
	index, err := NewExactCopyIndex(context.Background(), source, rows, ExactCopyBudget{4, 4})
	if err != nil {
		t.Fatal(err)
	}
	rows[0] = model.Operation{}
	for i, want := range [][]string{{"A", "a", "\xff"}, {"z"}, nil} {
		got, err := index.Lookup(context.Background(), ids[i], 3)
		if err != nil || got.Source != source || len(got.Paths) != len(want) {
			t.Fatal(got, err)
		}
		for j, path := range want {
			if string(got.Paths[j].Bytes()) != path {
				t.Fatal(got.Paths, want)
			}
		}
	}
	got, _ := index.Lookup(context.Background(), ids[0], 3)
	got.Paths[0] = model.Path{}
	again, err := index.Lookup(context.Background(), ids[0], 3)
	if err != nil || string(again.Paths[0].Bytes()) != "A" {
		t.Fatal(again, err)
	}
	if got, err := index.Lookup(context.Background(), ids[0], 2); err != metadata.ErrResourceExhausted || got.Source != (model.ChangesetID{}) || got.Paths != nil {
		t.Fatal(got, err)
	}
}

func TestExactCopyIndexAdmissionAndInvalidRows(t *testing.T) {
	source, rows, ids := copyFixture(t)
	for _, budget := range []ExactCopyBudget{{3, 4}, {4, 3}} {
		if index, err := NewExactCopyIndex(context.Background(), source, rows, budget); err != metadata.ErrResourceExhausted || index != nil {
			t.Fatal(index, err)
		}
	}
	deleted, err := model.NewOperation(rows[0].Path(), model.Delete, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]model.Operation{{rows[0], rows[0]}, {rows[1], rows[0]}, {{}}, {deleted}} {
		if index, err := NewExactCopyIndex(context.Background(), source, bad, ExactCopyBudget{4, 4}); err != metadata.ErrInvalidArgument || index != nil {
			t.Fatal(index, err)
		}
	}
	for _, budget := range []ExactCopyBudget{{}, {4097, 4}, {4, 65 << 20}} {
		if index, err := NewExactCopyIndex(context.Background(), source, nil, budget); err != metadata.ErrInvalidArgument || index != nil {
			t.Fatal(index, err)
		}
	}
	if index, err := NewExactCopyIndex(context.Background(), model.ChangesetID{}, rows, ExactCopyBudget{4, 4}); err != metadata.ErrInvalidArgument || index != nil {
		t.Fatal(index, err)
	}
	index, err := NewExactCopyIndex(context.Background(), source, nil, ExactCopyBudget{1, 1})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := index.Lookup(context.Background(), ids[0], 1); err != nil || got.Source != source || got.Paths != nil {
		t.Fatal(got, err)
	}
	for _, limit := range []uint64{0, 4097} {
		if got, err := index.Lookup(context.Background(), ids[0], limit); err != metadata.ErrInvalidArgument || got.Paths != nil {
			t.Fatal(got, err)
		}
	}
	var zero *ExactCopyIndex
	if got, err := zero.Lookup(context.Background(), ids[0], 1); err != metadata.ErrInvalidArgument || got.Paths != nil {
		t.Fatal(got, err)
	}
	if got, err := index.Lookup(nil, ids[0], 1); err != metadata.ErrInvalidArgument || got.Paths != nil {
		t.Fatal(got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := NewExactCopyIndex(ctx, source, rows, ExactCopyBudget{4, 4}); err != context.Canceled || got != nil {
		t.Fatal(got, err)
	}
	if got, err := index.Lookup(ctx, ids[0], 1); err != context.Canceled || got.Paths != nil {
		t.Fatal(got, err)
	}
}

func TestTreeExactCopyIndexBindingAndEnumeration(t *testing.T) {
	source, rows, ids := copyFixture(t)
	empty, root, err := EncodeTreePageAt(UnlinkedTreePage{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	frames := map[TreePageID][]byte{root: empty}
	for _, row := range rows {
		id, _ := row.Target()
		next, added, err := SetTreeLeaf(context.Background(), root, frames, row.Path(), byte(row.Tag()), id, TreeRewriteBudget{4096, 4096 * MaxTreePageBytes, 4096 * MaxTreePageBytes})
		if err != nil {
			t.Fatal(err)
		}
		for id, frame := range added {
			frames[id] = frame
		}
		root = next
	}
	raw, err := root.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	value, err := metadata.NewDerivedValueID(raw)
	if err != nil {
		t.Fatal(err)
	}
	identity := metadata.DerivedIdentity{Repository: [16]byte{1}, Changeset: source, Kind: "TREE", Version: 1}
	record := metadata.DerivedResult{Identity: identity, Value: value}
	budget := TreeEntriesBudget{Graph: TreeGraphBudget{4096, 4096 * MaxTreePageBytes, 64 << 20}, Entries: 4, PathBytes: 8}
	index, usage, err := NewTreeExactCopyIndex(context.Background(), identity, record, frames, budget)
	if err != nil || usage.Terminals != 4 {
		t.Fatal(index, usage, err)
	}
	got, err := index.Lookup(context.Background(), ids[0], 3)
	if err != nil || got.Source != source || len(got.Paths) != 3 || string(got.Paths[0].Bytes()) != "A" || string(got.Paths[1].Bytes()) != "a" || string(got.Paths[2].Bytes()) != "\xff" {
		t.Fatal(got, err)
	}
	// Successful index has no mutable frame dependency.
	frames[root][0] ^= 1
	if again, err := index.Lookup(context.Background(), ids[0], 3); err != nil || len(again.Paths) != 3 {
		t.Fatal(again, err)
	}
	if index, _, err := NewTreeExactCopyIndex(context.Background(), identity, record, frames, budget); err != ErrTreePage || index != nil {
		t.Fatal(index, err)
	}
	frames[root][0] ^= 1
	for _, which := range []string{"repo", "source", "kind", "version", "value"} {
		bad := record
		switch which {
		case "repo":
			bad.Identity.Repository[0] ^= 1
		case "source":
			bad.Identity.Changeset = model.ChangesetID{}
		case "kind":
			bad.Identity.Kind = "COPY"
		case "version":
			bad.Identity.Version = 2
		case "value":
			bad.Value = metadata.DerivedValueID{}
		}
		if index, usage, err := NewTreeExactCopyIndex(context.Background(), identity, bad, frames, budget); err != metadata.ErrInvalidArgument || index != nil || usage != (TreeGraphUsage{}) {
			t.Fatal(which, index, usage, err)
		}
	}
	for _, which := range []string{"entries", "paths", "reads", "visits"} {
		b := budget
		switch which {
		case "entries":
			b.Entries = 3
		case "paths":
			b.PathBytes = 7
		case "reads":
			b.Graph.PageBytes = 1
		case "visits":
			b.Graph.Visits = 1
		}
		if index, _, err := NewTreeExactCopyIndex(context.Background(), identity, record, frames, b); err != metadata.ErrResourceExhausted || index != nil {
			t.Fatal(which, index, err)
		}
	}
	if index, _, err := NewTreeExactCopyIndex(context.Background(), identity, record, nil, budget); err != ErrTreePageMissing || index != nil {
		t.Fatal(index, err)
	}
	if index, _, err := NewTreeExactCopyIndex(nil, identity, record, frames, budget); err != metadata.ErrInvalidArgument || index != nil {
		t.Fatal(index, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if index, _, err := NewTreeExactCopyIndex(ctx, identity, record, frames, budget); err != context.Canceled || index != nil {
		t.Fatal(index, err)
	}
}

func TestExactCopiesOfPathExcludesSourceBeforeBudget(t *testing.T) {
	source, rows, _ := copyFixture(t)
	index, err := NewExactCopyIndex(context.Background(), source, rows, ExactCopyBudget{4, 4})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		row  int
		want []string
	}{{0, []string{"a", "\xff"}}, {1, []string{"A", "\xff"}}, {2, nil}, {3, []string{"A", "a"}}} {
		got, err := index.CopiesOfPath(context.Background(), rows[tc.row].Path(), 2)
		if err != nil || got.Source != source || len(got.Paths) != len(tc.want) {
			t.Fatal(got, err)
		}
		for i, want := range tc.want {
			if string(got.Paths[i].Bytes()) != want {
				t.Fatal(got, tc.want)
			}
		}
	}
	if got, err := index.CopiesOfPath(context.Background(), rows[0].Path(), 1); err != metadata.ErrResourceExhausted || got.Source != (model.ChangesetID{}) || got.Paths != nil {
		t.Fatal(got, err)
	}
	path := rows[0].Path()
	rows[0] = model.Operation{}
	got, err := index.CopiesOfPath(context.Background(), path, 2)
	if err != nil {
		t.Fatal(err)
	}
	got.Paths[0] = model.Path{}
	if again, err := index.CopiesOfPath(context.Background(), path, 2); err != nil || string(again.Paths[0].Bytes()) != "a" {
		t.Fatal(again, err)
	}
	missing, _ := model.NewPath([]byte("missing"))
	if got, err := index.CopiesOfPath(context.Background(), missing, 2); err != metadata.ErrNotFound || got.Source != (model.ChangesetID{}) || got.Paths != nil {
		t.Fatal(got, err)
	}
	if got, err := index.CopiesOfPath(context.Background(), model.Path{}, 2); err != metadata.ErrInvalidArgument || got.Paths != nil {
		t.Fatal(got, err)
	}
	for _, limit := range []uint64{0, 4097} {
		if got, err := index.CopiesOfPath(context.Background(), path, limit); err != metadata.ErrInvalidArgument || got.Paths != nil {
			t.Fatal(got, err)
		}
	}
	for _, invalid := range []*ExactCopyIndex{nil, {}} {
		if got, err := invalid.CopiesOfPath(context.Background(), path, 2); err != metadata.ErrInvalidArgument || got.Paths != nil {
			t.Fatal(got, err)
		}
	}
	if got, err := index.CopiesOfPath(nil, path, 2); err != metadata.ErrInvalidArgument || got.Paths != nil {
		t.Fatal(got, err)
	}
}

type copyCancelContext struct {
	context.Context
	calls, cancelAt int
}

func (c *copyCancelContext) Err() error {
	c.calls++
	if c.calls >= c.cancelAt {
		return context.Canceled
	}
	return nil
}

func TestExactCopiesOfPathCancellationDiscardsMatches(t *testing.T) {
	source, rows, _ := copyFixture(t)
	index, err := NewExactCopyIndex(context.Background(), source, rows, ExactCopyBudget{4, 4})
	if err != nil {
		t.Fatal(err)
	}
	// Entry check, three bucket paths (including excluded source), final check.
	// At four and five, at least one match was already appended privately.
	for _, at := range []int{1, 3, 4, 5} {
		ctx := &copyCancelContext{Context: context.Background(), cancelAt: at}
		got, err := index.CopiesOfPath(ctx, rows[0].Path(), 2)
		if err != context.Canceled || got.Source != (model.ChangesetID{}) || got.Paths != nil {
			t.Fatal(at, got, err)
		}
	}
}

func TestCanonicalExactCopyIndexBindsSelectedSource(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{7}
	blob, frame := treeCanonicalBlob(t, []byte("x\x00"))
	blobs := map[model.BlobID][]byte{blob: frame}
	a, _ := model.NewPath([]byte("a"))
	b, _ := model.NewPath([]byte("\xff"))
	regular, _ := model.NewOperation(a, model.SetRegular, &blob)
	symlink, _ := model.NewOperation(b, model.SetSymlink, &blob)
	remove, _ := model.NewOperation(b, model.Delete, nil)
	root := treeReplaySource(t, model.ChangesetInput{RepoID: repo, Operations: []model.Operation{regular, symlink}})
	other := treeReplaySource(t, model.ChangesetInput{RepoID: repo})
	merge := treeReplaySource(t, model.ChangesetInput{RepoID: repo, Parents: []model.ChangesetID{root.ID, other.ID}})
	last := treeReplaySource(t, model.ChangesetInput{RepoID: repo, Parents: []model.ChangesetID{merge.ID}, Operations: []model.Operation{remove}})
	sources := []TreeSourceFrame{root, other, merge, last}
	graph := TreeObjectGraphBudget{graphTestBudget(), 1 << 20}
	step := TreeCheckedWriteBudget{graph, graph, TreeChangesetBudget{TreeRewriteBudget{4096, 4096 * MaxTreePageBytes, 4096 * MaxTreePageBytes}, 4096, model.MaxChangesetPayload}}
	replay := TreeReplayBudget{4, 1 << 20, 4096, 4096 * MaxTreePageBytes, step}
	entries := TreeEntriesBudget{graphTestBudget(), 2, 4}
	for _, target := range []model.ChangesetID{root.ID, merge.ID} {
		index, used, err := NewCanonicalExactCopyIndex(ctx, repo, target, sources, blobs, replay, entries)
		if err != nil || index == nil || used.Replay.Sources != 4 || used.Enumeration.Visits == 0 {
			t.Fatal(index, used, err)
		}
		matches, err := index.CopiesOfPath(ctx, a, 1)
		if err != nil || matches.Source != target || len(matches.Paths) != 1 || matches.Paths[0] != b {
			t.Fatal(matches, err)
		}
	}
	index, _, err := NewCanonicalExactCopyIndex(ctx, repo, last.ID, sources, blobs, replay, entries)
	if err != nil {
		t.Fatal(err)
	}
	matches, err := index.CopiesOfPath(ctx, a, 1)
	if err != nil || len(matches.Paths) != 0 || matches.Source != last.ID {
		t.Fatal(matches, err)
	}
	// Later source corruption rejects an already computable earlier target.
	bad := append([]TreeSourceFrame(nil), sources...)
	bad[3].Frame = append([]byte(nil), last.Frame...)
	bad[3].Frame[len(last.Frame)-1] ^= 1
	if index, _, err := NewCanonicalExactCopyIndex(ctx, repo, root.ID, bad, blobs, replay, entries); err == nil || index != nil {
		t.Fatal(index, err)
	}
	if index, _, err := NewCanonicalExactCopyIndex(ctx, repo, root.ID, sources, nil, replay, entries); err == nil || index != nil {
		t.Fatal(index, err)
	}
	if index, _, err := NewCanonicalExactCopyIndex(ctx, repo, merge.ID, []TreeSourceFrame{root, merge}, blobs, replay, entries); err != metadata.ErrFailedPrecondition || index != nil {
		t.Fatal(index, err)
	}
	missing := treeReplaySource(t, model.ChangesetInput{RepoID: [16]byte{9}})
	if index, used, err := NewCanonicalExactCopyIndex(ctx, repo, missing.ID, sources, blobs, replay, entries); err != metadata.ErrNotFound || index != nil || used.Replay.Sources != 4 {
		t.Fatal(index, used, err)
	}
	short := entries
	short.Entries = 1
	if index, used, err := NewCanonicalExactCopyIndex(ctx, repo, root.ID, sources, blobs, replay, short); err != metadata.ErrResourceExhausted || index != nil || used.Replay.Sources != 4 {
		t.Fatal(index, used, err)
	}
	shortReplay := replay
	shortReplay.Sources = 3
	if index, _, err := NewCanonicalExactCopyIndex(ctx, repo, root.ID, sources, blobs, shortReplay, entries); err != metadata.ErrResourceExhausted || index != nil {
		t.Fatal(index, err)
	}
	if index, _, err := NewCanonicalExactCopyIndex(nil, repo, root.ID, sources, blobs, replay, entries); err != metadata.ErrInvalidArgument || index != nil {
		t.Fatal(index, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if index, _, err := NewCanonicalExactCopyIndex(cancelled, repo, root.ID, sources, blobs, replay, entries); err != context.Canceled || index != nil {
		t.Fatal(index, err)
	}
	// Index must not retain mutable supplied blob/source frames.
	frame[0] ^= 1
	sources[0].Frame[0] ^= 1
	matches, err = index.CopiesOfPath(ctx, a, 1)
	if err != nil || matches.Source != last.ID || len(matches.Paths) != 0 {
		t.Fatal(matches, err)
	}
}

type copyCandTreeStore struct {
	mu    sync.Mutex
	pages map[TreePageID][]byte
}

func newCopyCandTreeStore() *copyCandTreeStore {
	return &copyCandTreeStore{pages: make(map[TreePageID][]byte)}
}

func (s *copyCandTreeStore) GetCandidate(_ context.Context, id TreePageID) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.pages[id]
	if !ok {
		return nil, ErrTreePageMissing
	}
	return append([]byte(nil), b...), nil
}

func (s *copyCandTreeStore) PutCandidate(_ context.Context, id TreePageID, frame []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pages[id] = append([]byte(nil), frame...)
	return nil
}

type copyCandBlobMap struct {
	mu    sync.Mutex
	blobs map[model.BlobID][]byte
}

func (m *copyCandBlobMap) ReadBlob(_ context.Context, id model.BlobID) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.blobs[id]
	if !ok {
		return nil, metadata.ErrNotFound
	}
	return append([]byte(nil), b...), nil
}

func copyCandMakeBlob(t *testing.T, content []byte) (model.BlobID, []byte) {
	t.Helper()
	bid, err := model.HashBlob(context.Background(), uint64(len(content)), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	return bid, append([]byte(nil), content...)
}

func copyCandBuildStoredTree(t *testing.T, repo [16]byte, rows []model.Operation) (*copyCandTreeStore, metadata.DerivedIdentity, metadata.DerivedResult) {
	t.Helper()
	ctx := context.Background()
	store := newCopyCandTreeStore()
	emptyFrame, root := EmptyTreePageFrame()
	if err := store.PutCandidate(ctx, root, emptyFrame); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		id, _ := row.Target()
		curFrames := make(map[TreePageID][]byte)
		store.mu.Lock()
		for k, v := range store.pages {
			curFrames[k] = append([]byte(nil), v...)
		}
		store.mu.Unlock()
		next, added, err := SetTreeLeaf(ctx, root, curFrames, row.Path(), byte(row.Tag()), id, TreeRewriteBudget{4096, 4096 * MaxTreePageBytes, 4096 * MaxTreePageBytes})
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range added {
			if err := store.PutCandidate(ctx, k, v); err != nil {
				t.Fatal(err)
			}
		}
		root = next
	}
	cs, err := model.NewChangeset(model.ChangesetInput{RepoID: repo, Message: []byte("copy-test")})
	if err != nil {
		t.Fatal(err)
	}
	csID, err := model.HashChangeset(ctx, cs)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := root.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	val, err := metadata.NewDerivedValueID(raw)
	if err != nil {
		t.Fatal(err)
	}
	ident := metadata.DerivedIdentity{Repository: repo, Changeset: csID, Kind: "TREE", Version: 1}
	res := metadata.DerivedResult{Identity: ident, Value: val}
	return store, ident, res
}

func copyCandPath(t *testing.T, s string) model.Path {
	t.Helper()
	p, err := model.NewPath([]byte(s))
	if err != nil {
		t.Fatalf("NewPath(%q): %v", s, err)
	}
	return p
}

func copyCandOp(t *testing.T, path string, blob model.BlobID) model.Operation {
	t.Helper()
	op, err := model.NewOperation(copyCandPath(t, path), model.SetRegular, &blob)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func copyCandScope() metadata.Scope {
	return metadata.Scope{Repository: [16]byte{0x77}, Principal: "alice", Session: "sess-1"}
}

func copyCandEntriesBudget() TreeEntriesBudget {
	return TreeEntriesBudget{
		Graph:     TreeGraphBudget{4096, 4096 * MaxTreePageBytes, 64 << 20},
		Entries:   4096,
		PathBytes: 64 << 20,
	}
}

func copyCandDefaultBudget() CopyCandidateBudget {
	return CopyCandidateBudget{
		Entries:         4096,
		PathBytes:       64 << 20,
		Blobs:           4096,
		BlobBytes:       16 << 20,
		MaxBlobSize:     1 << 20,
		ShinglesPerBlob: 64,
		MaxBucketFanout: 64,
	}
}

func TestStoredTreeExactCopyIndexUsesPersistentReader(t *testing.T) {
	ctx := context.Background()
	_, rows, ids := copyFixture(t)
	store, ident, res := copyCandBuildStoredTree(t, [16]byte{0x12}, rows)

	idx, usage, err := NewStoredTreeExactCopyIndex(ctx, ident, res, store, copyCandEntriesBudget())
	if err != nil || usage.Terminals != 4 {
		t.Fatalf("NewStoredTreeExactCopyIndex = (%v, %+v, %v)", idx, usage, err)
	}
	got, err := idx.Lookup(ctx, ids[0], 4)
	if err != nil || len(got.Paths) != 3 {
		t.Fatalf("Lookup = (%+v, %v), want 3 paths", got, err)
	}

	var nilReader *copyCandTreeStore
	if _, _, err := NewStoredTreeExactCopyIndex(ctx, ident, res, nilReader, copyCandEntriesBudget()); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("typed nil reader err = %v, want ErrInvalidArgument", err)
	}
}

func TestCopyCandidateIndexExactSimilarityAndDeterministicRanking(t *testing.T) {
	ctx := context.Background()
	scope := copyCandScope()

	// Exact target content & variations for similarity ranking tests.
	baseText := []byte("package alpha\nfunc ComputeMetric(input int) int {\n\treturn input*3 + 17\n}\n")
	nearText := []byte("package alpha\nfunc ComputeMetric(input int) int {\n\treturn input*3 + 19\n}\n")
	farText := []byte("package alpha\nfunc OtherFunction() string { return \"diff\" }\n")
	unrelatedText := []byte("totally unrelated binary xyzzy 999999")

	bExact, dExact := copyCandMakeBlob(t, baseText)
	bNear, dNear := copyCandMakeBlob(t, nearText)
	bFar, dFar := copyCandMakeBlob(t, farText)
	bUnrel, dUnrel := copyCandMakeBlob(t, unrelatedText)

	blobReader := &copyCandBlobMap{
		blobs: map[model.BlobID][]byte{
			bExact: dExact,
			bNear:  dNear,
			bFar:   dFar,
			bUnrel: dUnrel,
		},
	}

	rows := []model.Operation{
		copyCandOp(t, "other/dir/othername.go", bExact),
		copyCandOp(t, "pkg/far/helper.go", bExact),
		copyCandOp(t, "pkg/sub/a_near.go", bNear),
		copyCandOp(t, "pkg/sub/helper.go", bExact),
		copyCandOp(t, "pkg/sub/other_same_dir.go", bExact),
		copyCandOp(t, "pkg/sub/unrel.txt", bUnrel),
		copyCandOp(t, "z/far_match.go", bFar),
		copyCandOp(t, "z/sub/helper.go", bNear),
	}
	store, ident, treeRes := copyCandBuildStoredTree(t, scope.Repository, rows)

	idx, buildUsage, err := NewStoredTreeCopyCandidateIndex(ctx, ident, treeRes, store, blobReader, copyCandEntriesBudget(), copyCandDefaultBudget())
	if err != nil {
		t.Fatalf("NewStoredTreeCopyCandidateIndex: %v", err)
	}
	if buildUsage.Entries != 8 || buildUsage.BlobsRead != 4 {
		t.Fatalf("unexpected buildUsage = %+v (expected blob deduplication to 4 reads)", buildUsage)
	}

	allowAll := CopyPathAuthorizerFunc(func(context.Context, metadata.Scope, model.Path) (bool, error) {
		return true, nil
	})

	// Query from pkg/sub/target/helper.go (or simulated moved/edited TargetBlob not yet in base tree).
	newMovedText := []byte("package alpha\nfunc ComputeMetric(input int) int {\n\treturn input*3 + 17\n}\n// moved\n")
	bNewMoved, dNewMoved := copyCandMakeBlob(t, newMovedText)

	res, err := idx.QueryCandidates(ctx, scope, allowAll, CopyCandidateQuery{
		TargetPath:     copyCandPath(t, "pkg/sub/helper.go"),
		IncludeExact:   true,
		IncludeSimilar: true,
		MinScore:       5000,
		MaxCandidates:  10,
		MaxFanout:      64,
	})
	if err != nil {
		t.Fatalf("QueryCandidates existing: %v", err)
	}
	// Deterministic ranking order for pkg/sub/helper.go:
	// 1. Exact matches (Score 10000):
	//    a) pkg/far/helper.go (basename "helper.go" + shared dir "pkg" = 1)
	//    b) other/dir/othername.go vs pkg/sub/other_same_dir.go (different basename; pkg/sub/other_same_dir.go shares 2 dirs > 0)
	//    c) other/dir/othername.go (score 10000)
	// 2. Similar match >= 5000 (bNear): z/sub/helper.go (same basename) before pkg/sub/a_near.go
	wantOrder := []struct {
		path string
		kind CopyMatchKind
	}{
		{"pkg/far/helper.go", CopyMatchExact},
		{"pkg/sub/other_same_dir.go", CopyMatchExact},
		{"other/dir/othername.go", CopyMatchExact},
		{"z/sub/helper.go", CopyMatchSimilar},
		{"pkg/sub/a_near.go", CopyMatchSimilar},
	}
	if len(res.Candidates) != len(wantOrder) {
		t.Fatalf("got %d candidates %+v, want %d", len(res.Candidates), res.Candidates, len(wantOrder))
	}
	for i, w := range wantOrder {
		got := res.Candidates[i]
		if string(got.Path.Bytes()) != w.path || got.Kind != w.kind {
			t.Fatalf("candidate[%d] = (%q, kind=%d, score=%d), want (%q, kind=%d)", i, got.Path.Bytes(), got.Kind, got.Score, w.path, w.kind)
		}
		if i > 0 && res.Candidates[i-1].Score < got.Score {
			t.Fatalf("scores not non-increasing at %d: %d < %d", i, res.Candidates[i-1].Score, got.Score)
		}
	}

	// Query for a brand-new TargetBlob not present in the snapshot using TargetContent.
	simRes, err := idx.QueryCandidates(ctx, scope, allowAll, CopyCandidateQuery{
		TargetPath:     copyCandPath(t, "pkg/new_dir/helper.go"),
		TargetBlob:     bNewMoved,
		TargetContent:  dNewMoved,
		IncludeExact:   true,
		IncludeSimilar: true,
		MinScore:       5000,
		MaxCandidates:  10,
		MaxFanout:      64,
	})
	if err != nil {
		t.Fatalf("QueryCandidates new content: %v", err)
	}
	if len(simRes.Candidates) == 0 || simRes.Candidates[0].Kind != CopyMatchSimilar || string(simRes.Candidates[0].Path.Bytes()) != "pkg/far/helper.go" {
		t.Fatalf("new content top candidate = %+v, want pkg/far/helper.go (similar)", simRes.Candidates)
	}

	// Regression (#611 Finding 1): early low/sub-MinScore blobs in buckets must not
	// prematurely drop higher-scoring >=MinScore matches under tight MaxFanout.
	prefixLowText := []byte("package alpha\n// unrelated boilerplate block 00001111222233334444\n")
	prefixLow2Text := []byte("package alpha\n// another low score stub aaaaabbbbbcccccddddd\n")
	bPrefixLow, dPrefixLow := copyCandMakeBlob(t, prefixLowText)
	bPrefixLow2, dPrefixLow2 := copyCandMakeBlob(t, prefixLow2Text)
	bucketBlobs := &copyCandBlobMap{
		blobs: map[model.BlobID][]byte{
			bPrefixLow:  dPrefixLow,
			bPrefixLow2: dPrefixLow2,
			bNear:       dNear,
		},
	}
	bucketRows := []model.Operation{
		copyCandOp(t, "a_low1.go", bPrefixLow),
		copyCandOp(t, "b_low2.go", bPrefixLow2),
		copyCandOp(t, "z_high.go", bNear),
	}
	bucketIdx, _, err := NewCopyCandidateIndex(ctx, copyCandBuildCS(t), bucketRows, bucketBlobs, copyCandDefaultBudget())
	if err != nil {
		t.Fatalf("NewCopyCandidateIndex bucket order: %v", err)
	}
	tightSim, err := bucketIdx.QueryCandidates(ctx, scope, allowAll, CopyCandidateQuery{
		TargetPath:     copyCandPath(t, "target/moved.go"),
		TargetBlob:     bExact,
		TargetContent:  dExact,
		IncludeExact:   true,
		IncludeSimilar: true,
		MinScore:       5000,
		MaxCandidates:  5,
		MaxFanout:      1,
	})
	if err != nil {
		t.Fatalf("QueryCandidates tight MaxFanout: %v", err)
	}
	if len(tightSim.Candidates) != 1 || string(tightSim.Candidates[0].Path.Bytes()) != "z_high.go" || tightSim.FanoutCapped {
		t.Fatalf("tight MaxFanout similarity = %+v, want [z_high.go] without premature FanoutCapped", tightSim)
	}
}

func TestCopyCandidateIndexDeniedPathsHiddenAndFanoutBounded(t *testing.T) {
	ctx := context.Background()
	scope := copyCandScope()

	sharedPayload := []byte("shared identical sensitive & public payload 1234567890")
	bShared, dShared := copyCandMakeBlob(t, sharedPayload)
	nearPayload := []byte("shared identical sensitive & public payload 1234567899")
	bNear, dNear := copyCandMakeBlob(t, nearPayload)

	blobReader := &copyCandBlobMap{
		blobs: map[model.BlobID][]byte{bShared: dShared, bNear: dNear},
	}

	var rows []model.Operation
	rows = append(rows, copyCandOp(t, "private/secret_1.txt", bShared))
	rows = append(rows, copyCandOp(t, "private/secret_2.txt", bShared))
	rows = append(rows, copyCandOp(t, "private/secret_near.txt", bNear))
	rows = append(rows, copyCandOp(t, "public/anchor.txt", bShared))
	for i := 0; i < 6; i++ {
		rows = append(rows, copyCandOp(t, fmt.Sprintf("public/visible_%02d.txt", i), bShared))
	}
	rows = append(rows, copyCandOp(t, "restricted/hidden.txt", bShared))

	// Sort strictly in raw-byte path order as required by NewCopyCandidateIndex.
	for i := 0; i < len(rows); i++ {
		for j := i + 1; j < len(rows); j++ {
			if rows[j].Path().Compare(rows[i].Path()) < 0 {
				rows[i], rows[j] = rows[j], rows[i]
			}
		}
	}

	// Build with tight MaxBucketFanout = 1 so ubiquitous shared shingles are capped at build time.
	budget := copyCandDefaultBudget()
	budget.MaxBucketFanout = 1
	idx, buildUsage, err := NewCopyCandidateIndex(ctx, copyCandBuildCS(t), rows, blobReader, budget)
	if err != nil {
		t.Fatalf("NewCopyCandidateIndex: %v", err)
	}
	if buildUsage.BucketsCapped == 0 {
		t.Fatalf("expected BucketsCapped > 0 under MaxBucketFanout=1, got %+v", buildUsage)
	}

	var authCalls atomic.Int64
	acl := CopyPathAuthorizerFunc(func(_ context.Context, _ metadata.Scope, p model.Path) (bool, error) {
		authCalls.Add(1)
		s := string(p.Bytes())
		if strings.HasPrefix(s, "private/") || strings.HasPrefix(s, "restricted/") {
			return false, nil
		}
		return true, nil
	})

	// 1. Denied TargetPath fails with ErrPermissionDenied identically whether existing or missing.
	for _, target := range []string{"private/secret_1.txt", "private/does_not_exist.txt"} {
		if _, err := idx.QueryCandidates(ctx, scope, acl, CopyCandidateQuery{
			TargetPath:     copyCandPath(t, target),
			IncludeExact:   true,
			IncludeSimilar: true,
			MinScore:       5000,
			MaxCandidates:  10,
			MaxFanout:      20,
		}); !errors.Is(err, metadata.ErrPermissionDenied) {
			t.Fatalf("denied TargetPath %q err = %v, want ErrPermissionDenied", target, err)
		}
	}

	// 2. Authorized TargetPath NEVER exposes identical content in private/ or restricted/ paths.
	authCalls.Store(0)
	res, err := idx.QueryCandidates(ctx, scope, acl, CopyCandidateQuery{
		TargetPath:     copyCandPath(t, "public/anchor.txt"),
		IncludeExact:   true,
		IncludeSimilar: true,
		MinScore:       5000,
		MaxCandidates:  10,
		MaxFanout:      64,
	})
	if err != nil {
		t.Fatalf("QueryCandidates authorized: %v", err)
	}
	for _, cand := range res.Candidates {
		s := string(cand.Path.Bytes())
		if strings.HasPrefix(s, "private/") || strings.HasPrefix(s, "restricted/") {
			t.Fatalf("denied path leaked in candidates: %q", s)
		}
	}
	// Only the 6 public visible files (exact) should appear; denied exact/near copies were suppressed.
	if len(res.Candidates) != 6 {
		t.Fatalf("got %d public candidates, want 6: %+v", len(res.Candidates), res.Candidates)
	}

	// 3. Query MaxFanout caps candidate inspections (authCalls <= 1 + MaxFanout).
	authCalls.Store(0)
	cappedRes, err := idx.QueryCandidates(ctx, scope, acl, CopyCandidateQuery{
		TargetPath:     copyCandPath(t, "public/anchor.txt"),
		IncludeExact:   true,
		IncludeSimilar: true,
		MinScore:       5000,
		MaxCandidates:  10,
		MaxFanout:      4,
	})
	if err != nil {
		t.Fatalf("QueryCandidates capped fanout: %v", err)
	}
	if authCalls.Load() > 5 { // 1 for TargetPath + <=4 for candidates
		t.Fatalf("authCalls = %d exceeded 1 + MaxFanout(4)", authCalls.Load())
	}
	if !cappedRes.FanoutCapped || !cappedRes.Truncated {
		t.Fatalf("expected FanoutCapped & Truncated under MaxFanout=4, got %+v", cappedRes)
	}

	// 4. Query MaxCandidates caps returned results deterministically while flagging Truncated.
	top2, err := idx.QueryCandidates(ctx, scope, acl, CopyCandidateQuery{
		TargetPath:    copyCandPath(t, "public/anchor.txt"),
		IncludeExact:  true,
		MinScore:      CopyExactScore,
		MaxCandidates: 2,
		MaxFanout:     64,
	})
	if err != nil || len(top2.Candidates) != 2 || !top2.Truncated || top2.FanoutCapped {
		t.Fatalf("top2 = (%+v, %v), want 2 candidates with Truncated=true, FanoutCapped=false", top2, err)
	}

	// 5. Build budget admission caps reject exceeded Entries/Blobs/BlobBytes/MaxBlobSize.
	overBlobs := budget
	overBlobs.Blobs = 1
	if _, _, err := NewCopyCandidateIndex(ctx, copyCandBuildCS(t), rows, blobReader, overBlobs); !errors.Is(err, metadata.ErrResourceExhausted) {
		t.Fatalf("overBlobs err = %v, want ErrResourceExhausted", err)
	}
	overBlobSize := budget
	overBlobSize.MaxBlobSize = 10
	if _, _, err := NewCopyCandidateIndex(ctx, copyCandBuildCS(t), rows, blobReader, overBlobSize); !errors.Is(err, metadata.ErrResourceExhausted) {
		t.Fatalf("overBlobSize err = %v, want ErrResourceExhausted", err)
	}

	// 6. Authorizer error fails closed.
	errAuth := CopyPathAuthorizerFunc(func(context.Context, metadata.Scope, model.Path) (bool, error) {
		return false, metadata.ErrUnavailable
	})
	if _, err := idx.QueryCandidates(ctx, scope, errAuth, CopyCandidateQuery{
		TargetPath:    copyCandPath(t, "public/anchor.txt"),
		IncludeExact:  true,
		MinScore:      CopyExactScore,
		MaxCandidates: 2,
		MaxFanout:     4,
	}); !errors.Is(err, metadata.ErrUnavailable) {
		t.Fatalf("errAuth err = %v, want ErrUnavailable", err)
	}

	// 7. Regression (#611 Finding 2): bare TargetBlob must not probe private sketches,
	// mismatched TargetContent is rejected, and denied-only matches under tight MaxFanout
	// do not leak existence via FanoutCapped/Truncated.
	onlyPrivPayload := []byte("top secret content only in denied paths alpha beta gamma")
	onlyPrivNear := []byte("top secret content only in denied paths alpha beta delta")
	bPrivOnly, dPrivOnly := copyCandMakeBlob(t, onlyPrivPayload)
	bPrivNear, dPrivNear := copyCandMakeBlob(t, onlyPrivNear)
	privRows := []model.Operation{
		copyCandOp(t, "private/only_1.txt", bPrivOnly),
		copyCandOp(t, "private/only_2.txt", bPrivOnly),
		copyCandOp(t, "private/only_near.txt", bPrivNear),
		copyCandOp(t, "public/near_public.txt", bPrivNear),
	}
	privBlobs := &copyCandBlobMap{blobs: map[model.BlobID][]byte{bPrivOnly: dPrivOnly, bPrivNear: dPrivNear}}
	privIdx, _, err := NewCopyCandidateIndex(ctx, copyCandBuildCS(t), privRows, privBlobs, copyCandDefaultBudget())
	if err != nil {
		t.Fatalf("NewCopyCandidateIndex privIdx: %v", err)
	}

	// (a) Bare TargetBlob on untracked TargetPath without TargetContent/BlobReader must not use index.sketches[bPrivOnly].
	bareRes, err := privIdx.QueryCandidates(ctx, scope, acl, CopyCandidateQuery{
		TargetPath:     copyCandPath(t, "public/probe.txt"),
		TargetBlob:     bPrivOnly,
		IncludeExact:   true,
		IncludeSimilar: true,
		MinScore:       5000,
		MaxCandidates:  10,
		MaxFanout:      10,
	})
	if err != nil || len(bareRes.Candidates) != 0 || bareRes.FanoutCapped || bareRes.Truncated {
		t.Fatalf("bare TargetBlob probe = (%+v, %v), want empty without exposing sketch", bareRes, err)
	}
	// Mismatched TargetContent vs TargetBlob rejected.
	if _, err := privIdx.QueryCandidates(ctx, scope, acl, CopyCandidateQuery{
		TargetPath:     copyCandPath(t, "public/probe.txt"),
		TargetBlob:     bPrivOnly,
		TargetContent:  []byte("forged mismatching content"),
		IncludeExact:   true,
		IncludeSimilar: true,
		MinScore:       5000,
		MaxCandidates:  10,
		MaxFanout:      10,
	}); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("mismatched TargetContent err = %v, want ErrInvalidArgument", err)
	}

	// (b) Denied-only matches under MaxFanout=1 keep auth probes bounded without leaking via FanoutCapped/Truncated.
	authCalls.Store(0)
	deniedOnlyRes, err := privIdx.QueryCandidates(ctx, scope, acl, CopyCandidateQuery{
		TargetPath:     copyCandPath(t, "public/probe.txt"),
		TargetBlob:     bPrivOnly,
		TargetContent:  dPrivOnly,
		IncludeExact:   true,
		IncludeSimilar: false,
		MinScore:       CopyExactScore,
		MaxCandidates:  10,
		MaxFanout:      1,
	})
	if err != nil || len(deniedOnlyRes.Candidates) != 0 || deniedOnlyRes.FanoutCapped || deniedOnlyRes.Truncated {
		t.Fatalf("deniedOnlyRes = (%+v, %v), want empty with FanoutCapped=false, Truncated=false", deniedOnlyRes, err)
	}
	if authCalls.Load() > 2 {
		t.Fatalf("authCalls = %d exceeded 1 + MaxFanout(1)", authCalls.Load())
	}
}

func TestCopyCandidateIndexConcurrentQueriesAndValidation(t *testing.T) {
	ctx := context.Background()
	scope := copyCandScope()
	b1, d1 := copyCandMakeBlob(t, []byte("concurrent test file payload AAAA"))
	rows := []model.Operation{
		copyCandOp(t, "a.txt", b1),
		copyCandOp(t, "b.txt", b1),
	}
	blobs := &copyCandBlobMap{blobs: map[model.BlobID][]byte{b1: d1}}
	idx, _, err := NewCopyCandidateIndex(ctx, copyCandBuildCS(t), rows, blobs, copyCandDefaultBudget())
	if err != nil {
		t.Fatalf("NewCopyCandidateIndex: %v", err)
	}
	allowAll := CopyPathAuthorizerFunc(func(context.Context, metadata.Scope, model.Path) (bool, error) {
		return true, nil
	})

	// Concurrent queries safe under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := idx.QueryCandidates(ctx, scope, allowAll, CopyCandidateQuery{
				TargetPath:     copyCandPath(t, "a.txt"),
				IncludeExact:   true,
				IncludeSimilar: true,
				MinScore:       5000,
				MaxCandidates:  4,
				MaxFanout:      8,
			})
			if err != nil || len(res.Candidates) != 1 || string(res.Candidates[0].Path.Bytes()) != "b.txt" {
				t.Errorf("concurrent QueryCandidates = (%+v, %v)", res, err)
			}
		}()
	}
	wg.Wait()

	// Validation & exact-only budget checks.
	if exactIdx, _, err := NewCopyCandidateIndex(ctx, copyCandBuildCS(t), rows, nil, CopyCandidateBudget{Entries: 8, PathBytes: 1024}); err != nil || exactIdx == nil {
		t.Fatalf("exact-only NewCopyCandidateIndex = (%v, %v)", exactIdx, err)
	}
	var typedNilBlobs *copyCandBlobMap
	if exactIdx, _, err := NewCopyCandidateIndex(ctx, copyCandBuildCS(t), rows, typedNilBlobs, CopyCandidateBudget{Entries: 8, PathBytes: 1024}); err != nil || exactIdx == nil {
		t.Fatalf("typed-nil blobs exact-only NewCopyCandidateIndex = (%v, %v)", exactIdx, err)
	}
	if _, err := idx.QueryCandidates(ctx, scope, allowAll, CopyCandidateQuery{
		TargetPath:    copyCandPath(t, "missing.txt"),
		IncludeExact:  true,
		MinScore:      CopyExactScore,
		MaxCandidates: 4,
		MaxFanout:     4,
	}); !errors.Is(err, metadata.ErrNotFound) {
		t.Fatalf("missing authorized TargetPath err = %v, want ErrNotFound", err)
	}
	var typedNilAuth CopyPathAuthorizerFunc
	if _, err := idx.QueryCandidates(ctx, scope, typedNilAuth, CopyCandidateQuery{
		TargetPath:    copyCandPath(t, "a.txt"),
		IncludeExact:  true,
		MinScore:      CopyExactScore,
		MaxCandidates: 4,
		MaxFanout:     4,
	}); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("typed-nil auth err = %v, want ErrInvalidArgument", err)
	}
}

func copyCandBuildCS(t *testing.T) model.ChangesetID {
	t.Helper()
	cs, err := model.NewChangeset(model.ChangesetInput{RepoID: [16]byte{0x77}, Message: []byte("cs")})
	if err != nil {
		t.Fatal(err)
	}
	id, err := model.HashChangeset(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
