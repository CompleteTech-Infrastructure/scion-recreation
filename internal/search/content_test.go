package search

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/observability"
	"canopy.local/canopy/internal/storage/blob"
	"canopy.local/canopy/internal/storage/metadata"
)

func TestCanonicalContentAdmissionAndLiteralSearch(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{4}
	blobs := make(map[model.BlobID][]byte)
	var rows []model.Operation
	var frameBytes uint64
	for i, payload := range [][]byte{nil, []byte("go\n"), []byte("go\n"), {0, 'x'}, {0xff}, []byte("large"), []byte("go\n")} {
		id, err := model.HashBlob(ctx, uint64(len(payload)), bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		var frame bytes.Buffer
		if err := model.EncodeBlob(ctx, &frame, uint64(len(payload)), bytes.NewReader(payload)); err != nil {
			t.Fatal(err)
		}
		blobs[id] = append([]byte(nil), frame.Bytes()...)
		frameBytes += uint64(frame.Len())
		path, err := model.NewPath([]byte{byte('a' + i)})
		if err != nil {
			t.Fatal(err)
		}
		tag := model.SetRegular
		if i == 2 {
			tag = model.SetExecutable
		}
		if i == 6 {
			tag = model.SetSymlink
		}
		op, err := model.NewOperation(path, tag, &id)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, op)
	}
	change, err := model.NewChangeset(model.ChangesetInput{RepoID: repo, Operations: rows})
	if err != nil {
		t.Fatal(err)
	}
	id, err := model.HashChangeset(ctx, change)
	if err != nil {
		t.Fatal(err)
	}
	var source bytes.Buffer
	if err := model.EncodeChangeset(ctx, &source, change); err != nil {
		t.Fatal(err)
	}
	graph := derived.TreeGraphBudget{Visits: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, ContextBytes: 64 << 20}
	objects := derived.TreeObjectGraphBudget{Graph: graph, BlobBytes: 1 << 20}
	step := derived.TreeCheckedWriteBudget{Parent: objects, Candidate: objects, Rewrite: derived.TreeChangesetBudget{Rewrite: derived.TreeRewriteBudget{Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes, WriteBytes: 4096 * derived.MaxTreePageBytes}, Operations: 4096, InputBytes: model.MaxChangesetPayload}}
	paths, _, err := BuildCanonicalPathSnapshot(ctx, repo, id, []derived.TreeSourceFrame{{ID: id, Frame: source.Bytes()}}, blobs, PathSnapshotBudget{Replay: derived.TreeReplayBudget{Sources: 1, SourceBytes: uint64(source.Len()), Pages: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, Step: step}, Snapshot: derived.TreeEntriesBudget{Graph: graph, Entries: 7, PathBytes: 14}})
	if err != nil {
		t.Fatal(err)
	}
	budget := ContentBudget{Files: 7, FrameBytes: frameBytes, FileBytes: 3, TextBytes: 6}
	snapshot, used, err := BuildContentSnapshot(ctx, paths, blobs, budget)
	if err != nil || used != (ContentUsage{7, frameBytes, 6}) {
		t.Fatalf("admission: %+v %v", used, err)
	}
	entries := snapshot.Entries()
	classes := []ContentClass{ContentText, ContentText, ContentText, ContentBinary, ContentInvalidUTF8, ContentTooLarge, ContentSymlink}
	if len(entries) != len(classes) {
		t.Fatal("missing classifications")
	}
	for i, entry := range entries {
		if entry.Operation != rows[i] || entry.Class != classes[i] {
			t.Fatalf("entry %d: %+v", i, entry)
		}
		want := ""
		if i == 1 || i == 2 {
			want = "go\n"
		}
		if entry.Text != want {
			t.Fatal("excluded/truncated text exposed")
		}
	}
	query := ContentQueryBudget{Work: 12, Matches: 2}
	out, work, err := snapshot.Contains(ctx, repo, id, "go", query)
	if err != nil || work != 12 || !reflect.DeepEqual(out, rows[1:3]) {
		t.Fatalf("literal query: %+v %d %v", out, work, err)
	}
	for _, q := range []ContentQueryBudget{{11, 2}, {12, 1}} {
		if out, _, err := snapshot.Contains(ctx, repo, id, "go", q); err != metadata.ErrResourceExhausted || out != nil {
			t.Fatal("query partial result")
		}
	}
	for _, needle := range []string{"GO", "g.*", "g o"} {
		if out, _, err := snapshot.Contains(ctx, repo, id, needle, ContentQueryBudget{64 << 20, 7}); err != nil || len(out) != 0 {
			t.Fatal("nonliteral match")
		}
	}
	for _, needle := range []string{"", "\x00", "\xff"} {
		if out, _, err := snapshot.Contains(ctx, repo, id, needle, query); err != metadata.ErrInvalidArgument || out != nil {
			t.Fatal("invalid query")
		}
	}
	for _, which := range []string{"files", "frames", "text"} {
		short := budget
		switch which {
		case "files":
			short.Files--
		case "frames":
			short.FrameBytes--
		case "text":
			short.TextBytes--
		}
		if out, _, err := BuildContentSnapshot(ctx, paths, blobs, short); err != metadata.ErrResourceExhausted || out != nil {
			t.Fatalf("%s exhaustion exposed index", which)
		}
	}
	zero := budget
	zero.FileBytes = 0
	zero.TextBytes = 0
	if s, used, err := BuildContentSnapshot(ctx, paths, blobs, zero); err != nil || used.TextBytes != 0 || s.Entries()[0].Class != ContentText || s.Entries()[1].Class != ContentTooLarge {
		t.Fatal("zero payload policy")
	}
	bad := make(map[model.BlobID][]byte)
	for k, v := range blobs {
		bad[k] = append([]byte(nil), v...)
	}
	largeID, _ := rows[5].Target()
	bad[largeID][len(bad[largeID])-1] ^= 1
	if out, _, err := BuildContentSnapshot(ctx, paths, bad, budget); err == nil || out != nil {
		t.Fatal("oversized corrupt blob classified instead of rejected")
	}
	delete(bad, largeID)
	if out, _, err := BuildContentSnapshot(ctx, paths, bad, budget); err != metadata.ErrFailedPrecondition || out != nil {
		t.Fatal("missing blob classified")
	}
	probe := &pathCancelContext{Context: ctx}
	if out, _, err := BuildContentSnapshot(probe, paths, blobs, budget); err != nil || out == nil {
		t.Fatal("probe")
	}
	if out, _, err := BuildContentSnapshot(&pathCancelContext{Context: ctx, stop: probe.calls}, paths, blobs, budget); err != context.Canceled || out != nil {
		t.Fatal("late admission cancellation")
	}
	if out, _, err := snapshot.Contains(&pathCancelContext{Context: ctx, stop: 4}, repo, id, "go", query); err != context.Canceled || out != nil {
		t.Fatal("query cancellation")
	}
	if out, _, err := snapshot.Contains(ctx, [16]byte{9}, id, "go", query); err != metadata.ErrInvalidArgument || out != nil {
		t.Fatal("foreign query")
	}
	if out, _, err := snapshot.Contains(ctx, repo, model.ChangesetID{}, "go", query); err != metadata.ErrInvalidArgument || out != nil {
		t.Fatal("wrong revision query")
	}
	// A new canonical revision drops b, retains c, changes g from symlink
	// to regular and adds h sharing verified text plus i as a new symlink kind.
	op := func(path string, tag model.OperationTag, blob model.BlobID) model.Operation {
		p, err := model.NewPath([]byte(path))
		if err != nil {
			t.Fatal(err)
		}
		var target *model.BlobID
		if tag != model.Delete {
			target = &blob
		}
		v, err := model.NewOperation(p, tag, target)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	textID, _ := rows[1].Target()
	g := op("g", model.SetRegular, textID)
	h := op("h", model.SetRegular, textID)
	i := op("i", model.SetSymlink, largeID)
	child, err := model.NewChangeset(model.ChangesetInput{RepoID: repo, Parents: []model.ChangesetID{id}, Operations: []model.Operation{op("b", model.Delete, model.BlobID{}), g, h, i}})
	if err != nil {
		t.Fatal(err)
	}
	childID, err := model.HashChangeset(ctx, child)
	if err != nil {
		t.Fatal(err)
	}
	var childFrame bytes.Buffer
	if err := model.EncodeChangeset(ctx, &childFrame, child); err != nil {
		t.Fatal(err)
	}
	nextPaths, _, err := BuildCanonicalPathSnapshot(ctx, repo, childID, []derived.TreeSourceFrame{{ID: id, Frame: source.Bytes()}, {ID: childID, Frame: childFrame.Bytes()}}, blobs, PathSnapshotBudget{Replay: derived.TreeReplayBudget{Sources: 2, SourceBytes: uint64(source.Len() + childFrame.Len()), Pages: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, Step: step}, Snapshot: derived.TreeEntriesBudget{Graph: graph, Entries: 8, PathBytes: 16}})
	if err != nil {
		t.Fatal(err)
	}
	reuseBudget := ContentBudget{Files: 8, FrameBytes: uint64(len(blobs[largeID])), FileBytes: 3, TextBytes: 9}
	needed := map[model.BlobID][]byte{largeID: blobs[largeID]}
	next, reused, err := BuildContentSnapshotReusing(ctx, nextPaths, snapshot, needed, reuseBudget)
	if err != nil || reused.Reused != 7 || reused.Admission != (ContentUsage{8, reuseBudget.FrameBytes, 9}) {
		t.Fatalf("reuse: %+v %v", reused, err)
	}
	got, _, err := next.Contains(ctx, repo, childID, "go", ContentQueryBudget{18, 3})
	if err != nil || !reflect.DeepEqual(got, []model.Operation{rows[2], g, h}) {
		t.Fatal("reuse resurrected deletion or wrong mode/path")
	}
	if next.Entries()[7].Class != ContentSymlink {
		t.Fatal("file classification reused as symlink")
	}
	freshBudget := reuseBudget
	freshBudget.FrameBytes = 1 << 20
	fresh, _, err := BuildContentSnapshot(ctx, nextPaths, blobs, freshBudget)
	if err != nil || !reflect.DeepEqual(next.Entries(), fresh.Entries()) {
		t.Fatal("incremental differs from fresh")
	}
	if failed, _, err := BuildContentSnapshotReusing(ctx, nextPaths, snapshot, nil, reuseBudget); err != metadata.ErrFailedPrecondition || failed != nil {
		t.Fatal("missing mode-specific content accepted")
	}
	for _, which := range []string{"files", "frames", "text"} {
		short := reuseBudget
		switch which {
		case "files":
			short.Files--
		case "frames":
			short.FrameBytes--
		case "text":
			short.TextBytes--
		}
		if failed, _, err := BuildContentSnapshotReusing(ctx, nextPaths, snapshot, needed, short); err != metadata.ErrResourceExhausted || failed != nil {
			t.Fatalf("%s reuse partial", which)
		}
	}
	policy := reuseBudget
	policy.FileBytes++
	if failed, _, err := BuildContentSnapshotReusing(ctx, nextPaths, snapshot, blobs, policy); err != metadata.ErrInvalidArgument || failed != nil {
		t.Fatal("size policy mismatch reused classifications")
	}
	foreign := *snapshot
	foreign.repository = [16]byte{9}
	if failed, _, err := BuildContentSnapshotReusing(ctx, nextPaths, &foreign, blobs, reuseBudget); err != metadata.ErrInvalidArgument || failed != nil {
		t.Fatal("cross-repository reuse")
	}
	repeat, repeated, err := BuildContentSnapshotReusing(ctx, nextPaths, next, nil, ContentBudget{8, 1, 3, 9})
	if err != nil || repeated.Reused != 8 || repeated.Admission.FrameBytes != 0 || !reflect.DeepEqual(repeat.Entries(), next.Entries()) {
		t.Fatal("repeat rebuild not idempotent")
	}
	// A changed blob at an unchanged path must not reuse the prior text.
	newID, err := model.HashBlob(ctx, 3, bytes.NewReader([]byte("new")))
	if err != nil {
		t.Fatal(err)
	}
	var newFrame bytes.Buffer
	if err := model.EncodeBlob(ctx, &newFrame, 3, bytes.NewReader([]byte("new"))); err != nil {
		t.Fatal(err)
	}
	blobs[newID] = newFrame.Bytes()
	replacement := op("c", model.SetExecutable, newID)
	third, err := model.NewChangeset(model.ChangesetInput{RepoID: repo, Parents: []model.ChangesetID{childID}, Operations: []model.Operation{replacement}})
	if err != nil {
		t.Fatal(err)
	}
	thirdID, err := model.HashChangeset(ctx, third)
	if err != nil {
		t.Fatal(err)
	}
	var thirdFrame bytes.Buffer
	if err := model.EncodeChangeset(ctx, &thirdFrame, third); err != nil {
		t.Fatal(err)
	}
	thirdPaths, _, err := BuildCanonicalPathSnapshot(ctx, repo, thirdID, []derived.TreeSourceFrame{{ID: id, Frame: source.Bytes()}, {ID: childID, Frame: childFrame.Bytes()}, {ID: thirdID, Frame: thirdFrame.Bytes()}}, blobs, PathSnapshotBudget{Replay: derived.TreeReplayBudget{Sources: 3, SourceBytes: uint64(source.Len() + childFrame.Len() + thirdFrame.Len()), Pages: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, Step: step}, Snapshot: derived.TreeEntriesBudget{Graph: graph, Entries: 8, PathBytes: 16}})
	if err != nil {
		t.Fatal(err)
	}
	thirdBudget := ContentBudget{8, uint64(newFrame.Len()), 3, 9}
	if v, _, err := BuildContentSnapshotReusing(ctx, thirdPaths, next, nil, thirdBudget); err != metadata.ErrFailedPrecondition || v != nil {
		t.Fatal("same-path changed blob reused stale text")
	}
	updated, updateUsage, err := BuildContentSnapshotReusing(ctx, thirdPaths, next, map[model.BlobID][]byte{newID: newFrame.Bytes()}, thirdBudget)
	if err != nil || updateUsage.Reused != 7 || updateUsage.Admission.FrameBytes != uint64(newFrame.Len()) {
		t.Fatalf("changed blob admission: %+v %v", updateUsage, err)
	}
	if got, _, err := updated.Contains(ctx, repo, thirdID, "new", ContentQueryBudget{27, 1}); err != nil || !reflect.DeepEqual(got, []model.Operation{replacement}) {
		t.Fatal("new text not indexed")
	}
	owned := updated.Entries()
	owned[1].Text = "broken"
	owned[1].Operation = rows[0]
	previousOwned := next.Entries()
	previousOwned[1].Text = "broken"
	for j := range newFrame.Bytes() {
		newFrame.Bytes()[j] = 0
	}
	if got, _, err := updated.Contains(ctx, repo, thirdID, "new", ContentQueryBudget{27, 1}); err != nil || !reflect.DeepEqual(got, []model.Operation{replacement}) {
		t.Fatal("new text aliases returned entries or frame bytes")
	}
	if got, _, err := updated.Contains(ctx, repo, thirdID, "go", ContentQueryBudget{18, 2}); err != nil || !reflect.DeepEqual(got, []model.Operation{g, h}) {
		t.Fatal("reused snapshot ownership failed")
	}
	if got, _, err := next.Contains(ctx, repo, childID, "go", ContentQueryBudget{18, 3}); err != nil || !reflect.DeepEqual(got, []model.Operation{rows[2], g, h}) {
		t.Fatal("prior snapshot mutated by reuse")
	}
	probeReuse := &pathCancelContext{Context: ctx}
	if v, _, err := BuildContentSnapshotReusing(probeReuse, nextPaths, snapshot, needed, reuseBudget); err != nil || v == nil {
		t.Fatal("reuse probe")
	}
	if v, _, err := BuildContentSnapshotReusing(&pathCancelContext{Context: ctx, stop: probeReuse.calls}, nextPaths, snapshot, needed, reuseBudget); err != context.Canceled || v != nil {
		t.Fatal("late reuse cancellation")
	}
	if v, _, err := BuildContentSnapshotReusing(ctx, nextPaths, nil, blobs, freshBudget); err != nil || !reflect.DeepEqual(v.Entries(), fresh.Entries()) {
		t.Fatal("nil previous changed fresh semantics")
	}
	entries[1].Text = "mutated"
	entries[1].Operation = rows[5]
	out[0] = rows[5]
	for _, frame := range blobs {
		for i := range frame {
			frame[i] = 0
		}
	}
	again, _, err := snapshot.Contains(ctx, repo, id, "go", query)
	if err != nil || !reflect.DeepEqual(again, rows[1:3]) || snapshot.Entries()[1].Text != "go\n" {
		t.Fatal("snapshot aliases input/output")
	}
}

type testContentBlobStore struct {
	mu      sync.Mutex
	streams map[model.BlobID]ContentBlobStream
	frames  map[model.BlobID][]byte
	opens   map[model.BlobID]int
	openSeq atomic.Int64
}

func newTestContentBlobStore() *testContentBlobStore {
	return &testContentBlobStore{
		streams: make(map[model.BlobID]ContentBlobStream),
		frames:  make(map[model.BlobID][]byte),
		opens:   make(map[model.BlobID]int),
	}
}

func (s *testContentBlobStore) putCanonical(t *testing.T, ctx context.Context, payload []byte) model.BlobID {
	t.Helper()
	id, err := model.HashBlob(ctx, uint64(len(payload)), bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	var frame bytes.Buffer
	if err := model.EncodeBlob(ctx, &frame, uint64(len(payload)), bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.frames[id] = bytes.Clone(frame.Bytes())
	s.streams[id] = ContentBlobStream{PayloadBytes: uint64(len(payload)), EncodedBytes: uint64(frame.Len())}
	s.mu.Unlock()
	return id
}

func (s *testContentBlobStore) putEnvelopeGZIP(t *testing.T, ctx context.Context, payload []byte) model.BlobID {
	t.Helper()
	id, err := model.HashBlob(ctx, uint64(len(payload)), bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	var frame bytes.Buffer
	if err := model.EncodeBlob(ctx, &frame, uint64(len(payload)), bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(frame.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.frames[id] = bytes.Clone(gzBuf.Bytes())
	s.streams[id] = ContentBlobStream{
		Compression:  authz.AdmissionGZIP,
		PayloadBytes: uint64(len(payload)),
		EncodedBytes: uint64(gzBuf.Len()),
		UseEnvelope:  true,
	}
	s.mu.Unlock()
	return id
}

func (s *testContentBlobStore) OpenBlobStream(ctx context.Context, _ metadata.Scope, id model.BlobID) (ContentBlobStream, error) {
	if err := ctx.Err(); err != nil {
		return ContentBlobStream{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	frame, ok := s.frames[id]
	if !ok {
		return ContentBlobStream{}, metadata.ErrNotFound
	}
	meta := s.streams[id]
	s.opens[id]++
	s.openSeq.Add(1)
	meta.Reader = io.NopCloser(bytes.NewReader(frame))
	return meta, nil
}

func (s *testContentBlobStore) openCount(id model.BlobID) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opens[id]
}

type testContentAdmitter struct {
	ctrl *authz.Admission
}

func (a *testContentAdmitter) AdmitBlobStream(ctx context.Context, scope metadata.Scope, _ model.BlobID, stream ContentBlobStream) (*authz.AdmissionPermit, authz.AdmissionObject, error) {
	spec := authz.AdmissionObject{
		Kind:         model.BlobKind,
		Whole:        true,
		Compression:  stream.Compression,
		InputBytes:   stream.EncodedBytes,
		PayloadBytes: stream.PayloadBytes,
	}
	permit, err := a.ctrl.Acquire(ctx, authz.PrincipalID{
		Issuer:  "test",
		Subject: scope.Principal,
		Class:   authz.ServiceAccount,
	})
	if err != nil {
		return nil, authz.AdmissionObject{}, err
	}
	return permit, spec, nil
}

func TestIncrementalContentIndexStreamingSyncAndClassification(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x94, 0x01}
	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "sess-c1", PolicyVersion: 1}
	auth := &testSearchAuthorizer{repo: repo, policyVersion: 1}
	rec, err := observability.NewRecorder(64)
	if err != nil {
		t.Fatal(err)
	}

	pathIdx, err := NewIncrementalPathIndex(PathIndexConfig{
		Repository: repo,
		Auth:       auth,
		PathAuth:   auth,
		Limits:     DefaultPathIndexLimits(),
	})
	if err != nil {
		t.Fatal(err)
	}
	store := newTestContentBlobStore()

	limits := DefaultContentIndexLimits()
	limits.MaxFileBytes = 64
	contentIdx, err := NewIncrementalContentIndex(ContentIndexConfig{
		Repository: repo,
		Auth:       auth,
		PathAuth:   auth,
		BlobSource: store,
		Recorder:   rec,
		Limits:     limits,
		Clock:      func() int64 { return 2000 },
	})
	if err != nil {
		t.Fatal(err)
	}

	bText1 := store.putCanonical(t, ctx, []byte("first line\nHello Canopy Search\nthird line"))
	bText2 := store.putCanonical(t, ctx, []byte("package util\n// HELLO fallback\n"))
	bEmpty := store.putCanonical(t, ctx, nil)
	bBinary := store.putCanonical(t, ctx, []byte{0x41, 0x00, 0x42, 0x43})
	bBadUTF8 := store.putCanonical(t, ctx, []byte{0xe2, 0x82}) // truncated UTF-8 sequence
	bLarge := store.putCanonical(t, ctx, bytes.Repeat([]byte("a"), 128))
	bDeleted := store.putCanonical(t, ctx, []byte("HELLO deleted soon"))

	cs1, id1 := makeSearchTestChangeset(t, ctx, repo, nil, "rev-1",
		makeSearchTestOp(t, "Src/Main.GO", model.SetRegular, &bText1),
		makeSearchTestOp(t, "bin/tool.sh", model.SetExecutable, &bText2),
		makeSearchTestOp(t, "empty.txt", model.SetRegular, &bEmpty),
		makeSearchTestOp(t, "assets/img.bin", model.SetRegular, &bBinary),
		makeSearchTestOp(t, "docs/bad.txt", model.SetRegular, &bBadUTF8),
		makeSearchTestOp(t, "data/big.log", model.SetRegular, &bLarge),
		makeSearchTestOp(t, "links/main.lnk", model.SetSymlink, &bText1),
		makeSearchTestOp(t, "old/temp.txt", model.SetRegular, &bDeleted),
	)
	if _, err := pathIdx.ConsumeEvent(ctx, scope, makeSearchTestEvent(repo, 1, cs1, id1, "pub-1", "evt-1", 100)); err != nil {
		t.Fatal(err)
	}

	sync1, err := contentIdx.SyncFromPathIndex(ctx, scope, pathIdx)
	if err != nil {
		t.Fatal(err)
	}
	if sync1.LiveFiles != 8 || sync1.DecodedBlobs != 8 || sync1.ReusedBlobs != 0 ||
		sync1.TextFiles != 4 || sync1.BinaryFiles != 1 || sync1.InvalidUTF8 != 1 ||
		sync1.TooLarge != 1 || sync1.Symlinks != 1 || !sync1.Watermark.Fresh {
		t.Fatalf("unexpected sync1 result: %+v", sync1)
	}
	if gotOpens := store.openCount(bText1); gotOpens != 2 {
		t.Fatalf("expected separate mode decodes for regular vs symlink bText1 (2 opens), got %d", gotOpens)
	}

	// Idempotent second sync performs zero extra blob opens.
	syncIdem, err := contentIdx.SyncFromPathIndex(ctx, scope, pathIdx)
	if err != nil || syncIdem.DecodedBlobs != 0 || syncIdem.LiveFiles != 8 {
		t.Fatalf("idempotent sync mismatch: %+v err=%v", syncIdem, err)
	}

	// Case-sensitive and case-insensitive search with metadata, line numbers, snippets, and pagination.
	exactRes, err := contentIdx.SearchContent(ctx, scope, ContentSearchQuery{Needle: "Canopy", Limit: 10})
	if err != nil || len(exactRes.Hits) != 1 || exactRes.Hits[0].Line != 2 || exactRes.Hits[0].Column != 7 ||
		exactRes.Hits[0].Snippet != "Hello Canopy Search" ||
		exactRes.Hits[0].Entry.Changeset != id1 || exactRes.Hits[0].Entry.PublicationID != "pub-1" {
		t.Fatalf("exact search mismatch: %+v err=%v", exactRes, err)
	}

	ciPage1, err := contentIdx.SearchContent(ctx, scope, ContentSearchQuery{Needle: "hello", CaseInsensitive: true, Limit: 1})
	if err != nil || !ciPage1.HasMore || len(ciPage1.Hits) != 1 || string(ciPage1.Hits[0].Entry.Path.Bytes()) != "bin/tool.sh" {
		t.Fatalf("case-insensitive page 1 mismatch: %+v err=%v", ciPage1, err)
	}
	ciPage2, err := contentIdx.SearchContent(ctx, scope, ContentSearchQuery{Needle: "hello", CaseInsensitive: true, AfterPath: ciPage1.NextAfterPath, Limit: 1})
	if err != nil || !ciPage2.HasMore || len(ciPage2.Hits) != 1 || string(ciPage2.Hits[0].Entry.Path.Bytes()) != "old/temp.txt" {
		t.Fatalf("case-insensitive page 2 mismatch: %+v err=%v", ciPage2, err)
	}
	ciPage3, err := contentIdx.SearchContent(ctx, scope, ContentSearchQuery{Needle: "hello", CaseInsensitive: true, AfterPath: ciPage2.NextAfterPath, Limit: 2})
	if err != nil || ciPage3.HasMore || len(ciPage3.Hits) != 1 || string(ciPage3.Hits[0].Entry.Path.Bytes()) != "Src/Main.GO" {
		t.Fatalf("case-insensitive page 3 mismatch: %+v err=%v", ciPage3, err)
	}
	multiLineRes, err := contentIdx.SearchContent(ctx, scope, ContentSearchQuery{Needle: "CANOPY SEARCH\nTHIRD LINE", CaseInsensitive: true, Limit: 10})
	if err != nil || len(multiLineRes.Hits) != 1 || multiLineRes.Hits[0].Line != 2 || multiLineRes.Hits[0].Column != 7 || multiLineRes.Hits[0].Snippet != "Hello Canopy Search" {
		t.Fatalf("case-insensitive multi-line search mismatch: %+v err=%v", multiLineRes, err)
	}

	// Non-text classifications expose exact size/source metadata with empty Text.
	bigPath, _ := model.NewPath([]byte("data/big.log"))
	bigMeta, _, ok, err := contentIdx.InspectPath(ctx, scope, bigPath)
	if err != nil || !ok || bigMeta.Class != ContentTooLarge || bigMeta.PayloadBytes != 128 || bigMeta.Text != "" {
		t.Fatalf("oversized inspect mismatch: meta=%+v ok=%t err=%v", bigMeta, ok, err)
	}
	binPath, _ := model.NewPath([]byte("assets/img.bin"))
	binMeta, _, ok, err := contentIdx.InspectPath(ctx, scope, binPath)
	if err != nil || !ok || binMeta.Class != ContentBinary || binMeta.Text != "" {
		t.Fatalf("binary inspect mismatch: meta=%+v ok=%t err=%v", binMeta, ok, err)
	}
	symPath, _ := model.NewPath([]byte("links/main.lnk"))
	symMeta, _, ok, err := contentIdx.InspectPath(ctx, scope, symPath)
	if err != nil || !ok || symMeta.Class != ContentSymlink || symMeta.Text != "" {
		t.Fatalf("symlink inspect mismatch: meta=%+v ok=%t err=%v", symMeta, ok, err)
	}

	// Rev 2 deletes old/temp.txt and copies bText1 -> Src/Copy.GO: bText1 is reused with 0 new opens.
	opensBefore := store.openCount(bText1)
	cs2, id2 := makeSearchTestChangeset(t, ctx, repo, []model.ChangesetID{id1}, "rev-2",
		makeSearchTestOp(t, "old/temp.txt", model.Delete, nil),
		makeSearchTestOp(t, "Src/Copy.GO", model.SetRegular, &bText1),
	)
	if _, err := pathIdx.ConsumeEvent(ctx, scope, makeSearchTestEvent(repo, 2, cs2, id2, "pub-2", "evt-2", 200)); err != nil {
		t.Fatal(err)
	}
	sync2, err := contentIdx.SyncFromPathIndex(ctx, scope, pathIdx)
	if err != nil || sync2.LiveFiles != 8 || sync2.RemovedPaths != 1 || sync2.DecodedBlobs != 0 || sync2.ReusedBlobs != 8 {
		t.Fatalf("sync2 reuse mismatch: %+v err=%v", sync2, err)
	}
	if store.openCount(bText1) != opensBefore {
		t.Fatalf("copy reused blob opened store unnecessarily")
	}
	delSearch, err := contentIdx.SearchContent(ctx, scope, ContentSearchQuery{Needle: "deleted soon", Limit: 10})
	if err != nil || len(delSearch.Hits) != 0 {
		t.Fatalf("deleted content still searchable: %+v err=%v", delSearch, err)
	}
}

func TestIncrementalContentIndexStreamingLimitsEnvelopesAndFailures(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x94, 0x02}
	scope := metadata.Scope{Repository: repo, Principal: "indexer", Session: "sess-env", PolicyVersion: 1}
	auth := &testSearchAuthorizer{repo: repo, policyVersion: 1}

	pathIdx, err := NewIncrementalPathIndex(PathIndexConfig{
		Repository: repo,
		Auth:       auth,
		PathAuth:   auth,
		Limits:     DefaultPathIndexLimits(),
	})
	if err != nil {
		t.Fatal(err)
	}
	store := newTestContentBlobStore()

	admCtrl, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		t.Fatal(err)
	}

	limits := DefaultContentIndexLimits()
	limits.MaxFileBytes = 512
	limits.MaxVerifyBlobBytes = 2 << 20
	limits.MaxTotalTextBytes = 2048

	contentIdx, err := NewIncrementalContentIndex(ContentIndexConfig{
		Repository: repo,
		Auth:       auth,
		PathAuth:   auth,
		BlobSource: store,
		Admission:  &testContentAdmitter{ctrl: admCtrl},
		Limits:     limits,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Rev 1: GZIP DecodeBlobEnvelope (#53) + 1.2 MiB streaming file (> MaxFileBytes 512, <= MaxVerifyBlobBytes 2 MiB).
	bGzipText := store.putEnvelopeGZIP(t, ctx, []byte("compressed valid utf8 hello"))
	bigPayload := bytes.Repeat([]byte("chunk-"), 200*1024) // 1.2 MiB
	bBigStream := store.putCanonical(t, ctx, bigPayload)
	cs1, id1 := makeSearchTestChangeset(t, ctx, repo, nil, "env-1",
		makeSearchTestOp(t, "gz/doc.txt", model.SetRegular, &bGzipText),
		makeSearchTestOp(t, "stream/big.dat", model.SetRegular, &bBigStream),
	)
	if _, err := pathIdx.ConsumeEvent(ctx, scope, makeSearchTestEvent(repo, 1, cs1, id1, "pub-1", "evt-1", 10)); err != nil {
		t.Fatal(err)
	}
	res1, err := contentIdx.SyncFromPathIndex(ctx, scope, pathIdx)
	if err != nil || res1.TextFiles != 1 || res1.TooLarge != 1 || res1.Watermark.AppliedRevision != 1 {
		t.Fatalf("envelope + large streaming sync failed: %+v err=%v", res1, err)
	}
	bigPath, _ := model.NewPath([]byte("stream/big.dat"))
	bigMeta, _, ok, err := contentIdx.InspectPath(ctx, scope, bigPath)
	if err != nil || !ok || bigMeta.Class != ContentTooLarge || bigMeta.PayloadBytes != uint64(len(bigPayload)) || bigMeta.Text != "" {
		t.Fatalf("large streamed file inspect mismatch: meta=%+v ok=%t err=%v", bigMeta, ok, err)
	}

	// Excessive GZIP bomb > 64:1 expansion ratio MUST fail closed cleanly without altering committed state.
	bombPayload := bytes.Repeat([]byte("Z"), 64*1024)
	bBomb := store.putEnvelopeGZIP(t, ctx, bombPayload)
	cs2, id2 := makeSearchTestChangeset(t, ctx, repo, []model.ChangesetID{id1}, "bomb-2",
		makeSearchTestOp(t, "gz/bomb.txt", model.SetRegular, &bBomb),
	)
	if _, err := pathIdx.ConsumeEvent(ctx, scope, makeSearchTestEvent(repo, 2, cs2, id2, "pub-2", "evt-2", 20)); err != nil {
		t.Fatal(err)
	}
	if _, err := contentIdx.SyncFromPathIndex(ctx, scope, pathIdx); !errors.Is(err, metadata.ErrResourceExhausted) {
		t.Fatalf("gzip bomb >64:1 accepted: got %v, want ErrResourceExhausted", err)
	}
	// Committed content watermark MUST remain at revision 1 after sync failure.
	if stats, err := contentIdx.Stats(ctx, scope); err != nil || stats.Watermark.AppliedRevision != 1 || stats.LiveFiles != 2 {
		t.Fatalf("failed sync mutated committed content state: %+v err=%v", stats, err)
	}

	// Corrupt oversized canonical frame MUST fail closed with ErrCorruptData rather than classifying ContentTooLarge.
	pathIdxCorrupt, err := NewIncrementalPathIndex(PathIndexConfig{
		Repository: repo, Auth: auth, PathAuth: auth, Limits: DefaultPathIndexLimits(),
	})
	if err != nil {
		t.Fatal(err)
	}
	contentCorrupt, err := NewIncrementalContentIndex(ContentIndexConfig{
		Repository: repo, Auth: auth, PathAuth: auth, BlobSource: store, Limits: limits,
	})
	if err != nil {
		t.Fatal(err)
	}
	corruptPayload := bytes.Repeat([]byte("C"), 1024)
	bCorrupt := store.putCanonical(t, ctx, corruptPayload)
	store.mu.Lock()
	corruptFrame := bytes.Clone(store.frames[bCorrupt])
	corruptFrame[len(corruptFrame)-1] ^= 0xff
	store.frames[bCorrupt] = corruptFrame
	store.mu.Unlock()
	csC, idC := makeSearchTestChangeset(t, ctx, repo, nil, "corrupt",
		makeSearchTestOp(t, "corrupt.txt", model.SetRegular, &bCorrupt),
	)
	if _, err := pathIdxCorrupt.ConsumeEvent(ctx, scope, makeSearchTestEvent(repo, 1, csC, idC, "pub-c", "evt-c", 30)); err != nil {
		t.Fatal(err)
	}
	if _, err := contentCorrupt.SyncFromPathIndex(ctx, scope, pathIdxCorrupt); !errors.Is(err, metadata.ErrCorruptData) {
		t.Fatalf("corrupt oversized frame was classified instead of rejected: got %v", err)
	}

	// Blob exceeding MaxVerifyBlobBytes MUST reject at header/stream cap with ErrResourceExhausted.
	pathIdxHuge, _ := NewIncrementalPathIndex(PathIndexConfig{Repository: repo, Auth: auth, PathAuth: auth, Limits: DefaultPathIndexLimits()})
	hugeLimits := limits
	hugeLimits.MaxVerifyBlobBytes = 512
	contentHuge, _ := NewIncrementalContentIndex(ContentIndexConfig{Repository: repo, Auth: auth, PathAuth: auth, BlobSource: store, Limits: hugeLimits})
	bHuge := store.putCanonical(t, ctx, bytes.Repeat([]byte("H"), 1024))
	csH, idH := makeSearchTestChangeset(t, ctx, repo, nil, "huge", makeSearchTestOp(t, "huge.txt", model.SetRegular, &bHuge))
	_, _ = pathIdxHuge.ConsumeEvent(ctx, scope, makeSearchTestEvent(repo, 1, csH, idH, "pub-h", "evt-h", 40))
	if _, err := contentHuge.SyncFromPathIndex(ctx, scope, pathIdxHuge); !errors.Is(err, metadata.ErrResourceExhausted) {
		t.Fatalf("blob exceeding MaxVerifyBlobBytes accepted: %v", err)
	}

	// Cumulative MaxTotalTextBytes exhaustion MUST fail cleanly without partial state.
	pathIdxTextCap, _ := NewIncrementalPathIndex(PathIndexConfig{Repository: repo, Auth: auth, PathAuth: auth, Limits: DefaultPathIndexLimits()})
	capLimits := limits
	capLimits.MaxTotalTextBytes = 500
	contentCap, _ := NewIncrementalContentIndex(ContentIndexConfig{Repository: repo, Auth: auth, PathAuth: auth, BlobSource: store, Limits: capLimits})
	b300a := store.putCanonical(t, ctx, bytes.Repeat([]byte("A"), 300))
	b300b := store.putCanonical(t, ctx, bytes.Repeat([]byte("B"), 300))
	csCap, idCap := makeSearchTestChangeset(t, ctx, repo, nil, "textcap",
		makeSearchTestOp(t, "cap/1.txt", model.SetRegular, &b300a),
		makeSearchTestOp(t, "cap/2.txt", model.SetRegular, &b300b),
	)
	_, _ = pathIdxTextCap.ConsumeEvent(ctx, scope, makeSearchTestEvent(repo, 1, csCap, idCap, "pub-cap", "evt-cap", 50))
	if _, err := contentCap.SyncFromPathIndex(ctx, scope, pathIdxTextCap); !errors.Is(err, metadata.ErrResourceExhausted) {
		t.Fatalf("MaxTotalTextBytes cap exceeded without ErrResourceExhausted: %v", err)
	}
	if st, err := contentCap.Stats(ctx, scope); err != nil || st.LiveFiles != 0 || st.TotalTextBytes != 0 {
		t.Fatalf("MaxTotalTextBytes failure left partial state: %+v err=%v", st, err)
	}

	// Finding 1 regression: classifyBlobDecodeErr preserves blob.ErrResourceExhausted & blob.ErrInvalidArgument.
	if err := classifyBlobDecodeErr(blob.ErrResourceExhausted); !errors.Is(err, metadata.ErrResourceExhausted) {
		t.Fatalf("blob.ErrResourceExhausted mapped to %v, want ErrResourceExhausted", err)
	}
	if err := classifyBlobDecodeErr(blob.ErrInvalidArgument); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("blob.ErrInvalidArgument mapped to %v, want ErrInvalidArgument", err)
	}
	// Real DecodeBlobEnvelope invalid permit / invalid stream errors map to ErrInvalidArgument (not ErrCorruptData).
	pathIdxBadEnv, _ := NewIncrementalPathIndex(PathIndexConfig{Repository: repo, Auth: auth, PathAuth: auth, Limits: DefaultPathIndexLimits()})
	nilPermitAdm := &nilPermitAdmitter{}
	contentBadEnv, _ := NewIncrementalContentIndex(ContentIndexConfig{Repository: repo, Auth: auth, PathAuth: auth, BlobSource: store, Admission: nilPermitAdm, Limits: limits})
	bBadEnv := store.putEnvelopeGZIP(t, ctx, []byte("envelope arg check"))
	csEnv, idEnv := makeSearchTestChangeset(t, ctx, repo, nil, "bad-env", makeSearchTestOp(t, "env/arg.txt", model.SetRegular, &bBadEnv))
	_, _ = pathIdxBadEnv.ConsumeEvent(ctx, scope, makeSearchTestEvent(repo, 1, csEnv, idEnv, "pub-env", "evt-env", 55))
	if _, err := contentBadEnv.SyncFromPathIndex(ctx, scope, pathIdxBadEnv); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatalf("nil permit DecodeBlobEnvelope returned %v, want ErrInvalidArgument", err)
	}

	// Finding 3 regression: syncing a divergent AppliedChangeset at the SAME AppliedRevision fails ErrConflict.
	pathIdxDiverged, _ := NewIncrementalPathIndex(PathIndexConfig{Repository: repo, Auth: auth, PathAuth: auth, Limits: DefaultPathIndexLimits()})
	bDiv := store.putCanonical(t, ctx, []byte("diverged branch"))
	csDiv, idDiv := makeSearchTestChangeset(t, ctx, repo, nil, "diverged-1", makeSearchTestOp(t, "div/alt.txt", model.SetRegular, &bDiv))
	_, _ = pathIdxDiverged.ConsumeEvent(ctx, scope, makeSearchTestEvent(repo, 1, csDiv, idDiv, "pub-div", "evt-div", 60))
	if _, err := contentIdx.SyncFromPathIndex(ctx, scope, pathIdxDiverged); !errors.Is(err, metadata.ErrConflict) {
		t.Fatalf("same-revision divergent AppliedChangeset synced without ErrConflict: got %v", err)
	}
}

type nilPermitAdmitter struct{}

func (*nilPermitAdmitter) AdmitBlobStream(_ context.Context, _ metadata.Scope, _ model.BlobID, _ ContentBlobStream) (*authz.AdmissionPermit, authz.AdmissionObject, error) {
	return nil, authz.AdmissionObject{Kind: model.BlobKind, Whole: true}, nil
}

func TestIncrementalContentIndexPermissionAwareFreshnessAndConcurrency(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x94, 0x03}
	adminScope := metadata.Scope{Repository: repo, Principal: "admin", Session: "s-admin", PolicyVersion: 1}
	bobScope := metadata.Scope{Repository: repo, Principal: "bob", Session: "s-bob", PolicyVersion: 1}
	auth := &testSearchAuthorizer{
		repo:          repo,
		policyVersion: 1,
		allowPrefixes: map[string][]string{"bob": {"public/"}},
	}
	store := newTestContentBlobStore()

	var nilAuth *testSearchAuthorizer
	var nilSrc *testContentBlobStore
	if _, err := NewIncrementalContentIndex(ContentIndexConfig{Repository: repo, Auth: nilAuth, PathAuth: auth, BlobSource: store, Limits: DefaultContentIndexLimits()}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("typed nil Auth accepted: %v", err)
	}
	if _, err := NewIncrementalContentIndex(ContentIndexConfig{Repository: repo, Auth: auth, PathAuth: auth, BlobSource: nilSrc, Limits: DefaultContentIndexLimits()}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("typed nil BlobSource accepted: %v", err)
	}

	pathIdx, err := NewIncrementalPathIndex(PathIndexConfig{
		Repository: repo, Auth: auth, PathAuth: auth, Limits: DefaultPathIndexLimits(),
	})
	if err != nil {
		t.Fatal(err)
	}
	contentIdx, err := NewIncrementalContentIndex(ContentIndexConfig{
		Repository: repo, Auth: auth, PathAuth: auth, BlobSource: store, Limits: DefaultContentIndexLimits(),
	})
	if err != nil {
		t.Fatal(err)
	}

	bPub := store.putCanonical(t, ctx, []byte("public token match"))
	bSec := store.putCanonical(t, ctx, []byte(strings.Repeat("x", 100)+"secret token match"))
	cs1, id1 := makeSearchTestChangeset(t, ctx, repo, nil, "r1",
		makeSearchTestOp(t, "public/ok.txt", model.SetRegular, &bPub),
		makeSearchTestOp(t, "secret/hidden.txt", model.SetRegular, &bSec),
	)
	if _, err := pathIdx.ConsumeEvent(ctx, adminScope, makeSearchTestEvent(repo, 1, cs1, id1, "pub-1", "evt-1", 10)); err != nil {
		t.Fatal(err)
	}
	if _, err := contentIdx.SyncFromPathIndex(ctx, adminScope, pathIdx); err != nil {
		t.Fatal(err)
	}

	// WorkBudget exact for public/ok.txt only MUST succeed without failing on larger hidden secret/hidden.txt,
	// and HasMore MUST be false despite secret/hidden.txt matching the same needle!
	exactWork := uint64(len("public token match")) * uint64(len("token"))
	bobRes, err := contentIdx.SearchContent(ctx, bobScope, ContentSearchQuery{
		Needle:     "token",
		Limit:      1,
		WorkBudget: exactWork,
	})
	if err != nil || len(bobRes.Hits) != 1 || bobRes.HasMore || bobRes.NextAfterPath != nil ||
		string(bobRes.Hits[0].Entry.Path.Bytes()) != "public/ok.txt" {
		t.Fatalf("restricted SearchContent leaked hidden existence or budget: %+v err=%v", bobRes, err)
	}

	// InspectPath on both live and absent secret paths returns uniform ErrPermissionDenied.
	secLive, _ := model.NewPath([]byte("secret/hidden.txt"))
	secAbsent, _ := model.NewPath([]byte("secret/none.txt"))
	if _, _, ok, err := contentIdx.InspectPath(ctx, bobScope, secLive); !errors.Is(err, metadata.ErrPermissionDenied) || ok {
		t.Fatalf("hidden InspectPath mismatch: ok=%t err=%v", ok, err)
	}
	if _, _, ok, err := contentIdx.InspectPath(ctx, bobScope, secAbsent); !errors.Is(err, metadata.ErrPermissionDenied) || ok {
		t.Fatalf("absent hidden InspectPath mismatch: ok=%t err=%v", ok, err)
	}

	// Lagged freshness propagates accurately from IncrementalPathIndex and gates MinRevision.
	if _, err := pathIdx.ReportKnownHead(ctx, adminScope, 5, 50); err != nil {
		t.Fatal(err)
	}
	lagRes, err := contentIdx.SyncFromPathIndex(ctx, adminScope, pathIdx)
	if err != nil || lagRes.Watermark.Fresh || lagRes.Watermark.LagRevisions != 4 {
		t.Fatalf("lag freshness mismatch: %+v err=%v", lagRes, err)
	}
	if _, err := contentIdx.SearchContent(ctx, bobScope, ContentSearchQuery{Needle: "token", Limit: 5, MinRevision: 2}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("MinRevision=2 satisfied at revision=1: %v", err)
	}

	// Concurrent SyncFromPathIndex + SearchContent + InspectPath + Stats remain race-free under -race.
	var wg sync.WaitGroup
	prevID := id1
	wg.Add(2)
	go func() {
		defer wg.Done()
		for rev := uint64(2); rev <= 15; rev++ {
			name := "public/gen-" + string(rune('a'+(rev%15))) + ".txt"
			b := store.putCanonical(t, ctx, []byte("public token rev"))
			cs, cid := makeSearchTestChangeset(t, ctx, repo, []model.ChangesetID{prevID}, name, makeSearchTestOp(t, name, model.SetRegular, &b))
			prevID = cid
			if _, err := pathIdx.ConsumeEvent(ctx, adminScope, makeSearchTestEvent(repo, rev, cs, cid, name, name, int64(rev*10))); err != nil {
				t.Errorf("concurrent ConsumeEvent failed: %v", err)
				return
			}
			if _, err := contentIdx.SyncFromPathIndex(ctx, adminScope, pathIdx); err != nil {
				t.Errorf("concurrent SyncFromPathIndex failed: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		pubOK, _ := model.NewPath([]byte("public/ok.txt"))
		for i := 0; i < 30; i++ {
			if _, err := contentIdx.SearchContent(ctx, bobScope, ContentSearchQuery{Needle: "token", Limit: 20}); err != nil {
				t.Errorf("concurrent SearchContent failed: %v", err)
				return
			}
			if _, _, _, err := contentIdx.InspectPath(ctx, bobScope, pubOK); err != nil {
				t.Errorf("concurrent InspectPath failed: %v", err)
				return
			}
			if _, err := contentIdx.Stats(ctx, adminScope); err != nil {
				t.Errorf("concurrent Stats failed: %v", err)
				return
			}
		}
	}()
	wg.Wait()
}
