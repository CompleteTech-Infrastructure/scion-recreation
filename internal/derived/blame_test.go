package derived

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

func blameID(t *testing.T, b byte) model.ChangesetID {
	t.Helper()
	tid, err := model.NewTypedID(model.ChangesetKind, [32]byte{b})
	if err != nil {
		t.Fatal(err)
	}
	id, err := model.NewChangesetID(tid)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
func blameBudget() LineOriginBudget { return LineOriginBudget{1 << 20, 4096, 1 << 20, 64 << 20, 4096} }

func TestFirstParentLineOriginsExactByteSemantics(t *testing.T) {
	a, b, current := blameID(t, 1), blameID(t, 2), blameID(t, 3)
	for _, tc := range []struct {
		name, old, next string
		prior           []model.ChangesetID
		want            []LineOriginSpan
	}{
		{"empty", "", "", nil, nil},
		{"root", "", "a\nb\n", nil, []LineOriginSpan{{0, 2, current}}},
		{"delete all", "a\nb", "", []model.ChangesetID{a, b}, nil},
		{"identity", "a\nb\n", "a\nb\n", []model.ChangesetID{a, b}, []LineOriginSpan{{0, 1, a}, {1, 2, b}}},
		{"coalesce", "a\nb", "a\nb", []model.ChangesetID{a, a}, []LineOriginSpan{{0, 2, a}}},
		{"insert", "a\nb\n", "a\nx\nb\n", []model.ChangesetID{a, b}, []LineOriginSpan{{0, 1, a}, {1, 2, current}, {2, 3, b}}},
		{"delete first", "a\nb\n", "b\n", []model.ChangesetID{a, b}, []LineOriginSpan{{0, 1, b}}},
		{"replace", "a\nb\n", "a\nc\n", []model.ChangesetID{a, b}, []LineOriginSpan{{0, 1, a}, {1, 2, current}}},
		{"newline added", "a", "a\n", []model.ChangesetID{a}, []LineOriginSpan{{0, 1, current}}},
		{"newline removed", "a\n", "a", []model.ChangesetID{a}, []LineOriginSpan{{0, 1, current}}},
		{"empty lines", "\n\n", "\n\n", []model.ChangesetID{a, b}, []LineOriginSpan{{0, 1, a}, {1, 2, b}}},
		{"literal CR", "a\r\n", "a\n", []model.ChangesetID{a}, []LineOriginSpan{{0, 1, current}}},
		{"literal bytes", "\xff\n", "\xff\n", []model.ChangesetID{a}, []LineOriginSpan{{0, 1, a}}},
		{"tie skips old", "a\nb\n", "b\na\n", []model.ChangesetID{a, b}, []LineOriginSpan{{0, 1, b}, {1, 2, current}}},
		{"duplicate prefers equal", "a\na\n", "a\n", []model.ChangesetID{a, b}, []LineOriginSpan{{0, 1, a}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _, err := DeriveFirstParentLineOrigins(context.Background(), current, []byte(tc.old), []byte(tc.next), tc.prior, blameBudget())
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("origins: %+v want %+v: %v", got, tc.want, err)
			}
		})
	}
}

func TestFirstParentLineOriginsBoundsAndFailures(t *testing.T) {
	a, current := blameID(t, 1), blameID(t, 2)
	old, next := []byte("a\nb\n"), []byte("a\nc\n")
	prior := []model.ChangesetID{a, a}
	budget := LineOriginBudget{8, 4, 9, 16, 2}
	got, used, err := DeriveFirstParentLineOrigins(context.Background(), current, old, next, prior, budget)
	if err != nil || len(got) != 2 || used != (LineOriginUsage{8, 4, 9, 16}) {
		t.Fatalf("exact bounds: %+v %v", used, err)
	}
	for _, field := range []string{"input", "lines", "cells", "compare", "spans"} {
		short := budget
		switch field {
		case "input":
			short.InputBytes--
		case "lines":
			short.Lines--
		case "cells":
			short.Cells--
		case "compare":
			short.CompareBytes--
		case "spans":
			short.Spans--
		}
		if out, _, err := DeriveFirstParentLineOrigins(context.Background(), current, old, next, prior, short); err != ErrLineOriginBudget || out != nil {
			t.Fatalf("%s overflow exposed intervals: %v", field, err)
		}
	}
	for _, invalid := range []LineOriginBudget{{}, {1<<20 + 1, 4, 9, 16, 2}, {8, 4097, 9, 16, 2}, {8, 4, 1<<20 + 1, 16, 2}, {8, 4, 9, 64<<20 + 1, 2}, {8, 4, 9, 16, 5}} {
		if out, _, err := DeriveFirstParentLineOrigins(context.Background(), current, old, next, prior, invalid); err != ErrLineOriginBudget || out != nil {
			t.Fatal("invalid admission accepted")
		}
	}
	for _, invalid := range [][]model.ChangesetID{nil, {a}, {a, a, a}, {a, {}}} {
		if out, _, err := DeriveFirstParentLineOrigins(context.Background(), current, old, next, invalid, blameBudget()); err != ErrLineOriginInput || out != nil {
			t.Fatal("invalid first-parent origin coverage accepted")
		}
	}
	for _, pair := range [][2][]byte{{[]byte("a\x00"), next}, {old, []byte("\x00")}} {
		if out, _, err := DeriveFirstParentLineOrigins(context.Background(), current, pair[0], pair[1], prior, blameBudget()); err != ErrLineOriginBinary || out != nil {
			t.Fatal("binary side yielded origins")
		}
	}
	if out, _, err := DeriveFirstParentLineOrigins(nil, current, old, next, prior, budget); err != ErrLineOriginInput || out != nil {
		t.Fatal("nil context accepted")
	}
	if out, _, err := DeriveFirstParentLineOrigins(context.Background(), model.ChangesetID{}, old, next, prior, budget); err != ErrLineOriginInput || out != nil {
		t.Fatal("invalid current ID accepted")
	}
	got[0].Origin = current
	if prior[0] != a || string(old) != "a\nb\n" || string(next) != "a\nc\n" {
		t.Fatal("output aliased caller state")
	}
}

type blameCancelContext struct {
	context.Context
	calls, at int
}

func (c *blameCancelContext) Err() error {
	c.calls++
	if c.at != 0 && c.calls >= c.at {
		return context.Canceled
	}
	return nil
}

func TestFirstParentLineOriginsCancellationDiscardsPartialIntervals(t *testing.T) {
	a, b, current := blameID(t, 1), blameID(t, 2), blameID(t, 3)
	before, after := []byte("a\nb\n"), []byte("a\nx\nb\n")
	probe := &blameCancelContext{Context: context.Background()}
	if out, _, err := DeriveFirstParentLineOrigins(probe, current, before, after, []model.ChangesetID{a, b}, blameBudget()); err != nil || len(out) != 3 {
		t.Fatal(err)
	}
	// The final call is the completion check; the preceding checkpoint is
	// before the third interval, after earlier intervals were collected.
	cancel := &blameCancelContext{Context: context.Background(), at: probe.calls - 1}
	if out, _, err := DeriveFirstParentLineOrigins(cancel, current, before, after, []model.ChangesetID{a, b}, blameBudget()); err != context.Canceled || out != nil {
		t.Fatal("late cancellation exposed partial origins")
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if out, _, err := DeriveFirstParentLineOrigins(ctx, current, before, after, []model.ChangesetID{a, b}, blameBudget()); err != context.Canceled || out != nil {
		t.Fatal("precancellation ignored")
	}
}

func TestCanonicalDAGLineOriginsResetLifetimeAndBindSource(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{10}
	path, _ := model.NewPath([]byte("a"))
	missing, _ := model.NewPath([]byte("missing"))
	binary, binaryFrame := treeCanonicalBlob(t, []byte{0})
	base, baseFrame := treeCanonicalBlob(t, []byte("a\nb\n"))
	inserted, insertedFrame := treeCanonicalBlob(t, []byte("a\nx\nb\n"))
	final, finalFrame := treeCanonicalBlob(t, []byte("a\nx\nb"))
	blobs := map[model.BlobID][]byte{binary: binaryFrame, base: baseFrame, inserted: insertedFrame, final: finalFrame}
	original := make(map[model.BlobID][]byte)
	for id, frame := range blobs {
		original[id] = append([]byte(nil), frame...)
	}
	var sources []TreeSourceFrame
	for _, state := range []struct {
		tag  model.OperationTag
		blob model.BlobID
	}{{model.SetRegular, binary}, {model.Delete, model.BlobID{}}, {model.SetRegular, base}, {model.SetRegular, inserted}, {model.SetExecutable, inserted}, {model.SetExecutable, final}, {model.SetSymlink, final}} {
		var target *model.BlobID
		if state.tag != model.Delete {
			target = &state.blob
		}
		op, err := model.NewOperation(path, state.tag, target)
		if err != nil {
			t.Fatal(err)
		}
		change := model.ChangesetInput{RepoID: repo, Operations: []model.Operation{op}}
		if len(sources) != 0 {
			change.Parents = []model.ChangesetID{sources[len(sources)-1].ID}
		}
		sources = append(sources, treeReplaySource(t, change))
	}
	graph := TreeObjectGraphBudget{graphTestBudget(), 1 << 20}
	step := TreeCheckedWriteBudget{graph, graph, TreeChangesetBudget{TreeRewriteBudget{4096, 4096 * MaxTreePageBytes, 4096 * MaxTreePageBytes}, 4096, model.MaxChangesetPayload}}
	history := CanonicalPathHistoryBudget{TreeReplayBudget{7, 1 << 20, 4096, 4096 * MaxTreePageBytes, step}, PathHistoryChainBudget{7, 1 << 20, 7, TreeLookupBudget{4096, 4096 * MaxTreePageBytes}}}
	budget := CanonicalBlameBudget{history, blameBudget(), uint64(len(baseFrame) + len(insertedFrame) + len(finalFrame))}
	got, used, err := ReadCanonicalDAGLineOrigins(ctx, repo, sources[5].ID, path, sources, blobs, budget)
	want := []LineOriginSpan{{0, 1, sources[2].ID}, {1, 2, sources[3].ID}, {2, 3, sources[5].ID}}
	if err != nil || got.Source != sources[5].ID || got.Path != path || got.Mode != model.SetExecutable || got.Blob != final || !reflect.DeepEqual(got.Spans, want) || used.Updates != 3 || used.BlobBytes != budget.BlobBytes || used.Lines != (LineOriginUsage{25, 13, 31, 48}) {
		t.Fatalf("canonical blame: %+v %+v %v", got, used, err)
	}
	// Executable-only changes preserve every origin and do not re-decode
	// the unchanged blob after its current-lifetime predecessor was verified.
	modeOnly, modeUsage, err := ReadCanonicalDAGLineOrigins(ctx, repo, sources[4].ID, path, sources, blobs, budget)
	wantMode := []LineOriginSpan{{0, 1, sources[2].ID}, {1, 2, sources[3].ID}, {2, 3, sources[2].ID}}
	if err != nil || modeOnly.Mode != model.SetExecutable || !reflect.DeepEqual(modeOnly.Spans, wantMode) || modeUsage.Updates != 2 || modeUsage.BlobBytes != uint64(len(baseFrame)+len(insertedFrame)) {
		t.Fatal("mode-only change took line ownership")
	}
	for _, tc := range []struct {
		source model.ChangesetID
		path   model.Path
		want   error
	}{{sources[0].ID, path, ErrLineOriginBinary}, {sources[1].ID, path, ErrLineOriginAbsent}, {sources[6].ID, path, ErrLineOriginInput}, {sources[5].ID, missing, ErrLineOriginAbsent}} {
		out, _, err := ReadCanonicalDAGLineOrigins(ctx, repo, tc.source, tc.path, sources, blobs, budget)
		if err != tc.want || !reflect.DeepEqual(out, CanonicalLineOrigins{}) {
			t.Fatalf("explicit absent/binary/type policy: %v", err)
		}
	}
	for _, dimension := range []string{"blob", "cells", "compare", "spans"} {
		short := budget
		switch dimension {
		case "blob":
			short.BlobBytes--
		case "cells":
			short.Derive.Cells = 15
		case "compare":
			short.Derive.CompareBytes = 23
		case "spans":
			short.Derive.Spans = 2
		}
		if out, _, err := ReadCanonicalDAGLineOrigins(ctx, repo, sources[5].ID, path, sources, blobs, short); err != ErrLineOriginBudget || !reflect.DeepEqual(out, CanonicalLineOrigins{}) {
			t.Fatalf("%s exhaustion exposed partial origins: %v", dimension, err)
		}
	}
	if out, _, err := ReadCanonicalDAGLineOrigins(ctx, repo, sources[5].ID, path, sources, nil, budget); err == nil || !reflect.DeepEqual(out, CanonicalLineOrigins{}) {
		t.Fatal("missing retained blob accepted")
	}
	if out, _, err := ReadCanonicalDAGLineOrigins(ctx, [16]byte{11}, sources[5].ID, path, sources, blobs, budget); err == nil || !reflect.DeepEqual(out, CanonicalLineOrigins{}) {
		t.Fatal("foreign repository accepted")
	}
	bad := append([]TreeSourceFrame(nil), sources...)
	bad[6].Frame = append([]byte(nil), bad[6].Frame...)
	bad[6].Frame[len(bad[6].Frame)-1] ^= 1
	if out, _, err := ReadCanonicalDAGLineOrigins(ctx, repo, sources[5].ID, path, bad, blobs, budget); err == nil || !reflect.DeepEqual(out, CanonicalLineOrigins{}) {
		t.Fatal("off-lineage source corruption ignored")
	}
	// The final completion checkpoint occurs after private spans exist.
	probe := &blameCancelContext{Context: ctx}
	if _, _, err := ReadCanonicalDAGLineOrigins(probe, repo, sources[5].ID, path, sources, blobs, budget); err != nil {
		t.Fatal(err)
	}
	cancel := &blameCancelContext{Context: ctx, at: probe.calls}
	if out, _, err := ReadCanonicalDAGLineOrigins(cancel, repo, sources[5].ID, path, sources, blobs, budget); err != context.Canceled || !reflect.DeepEqual(out, CanonicalLineOrigins{}) {
		t.Fatal("final cancellation exposed origins")
	}
	for id, frame := range blobs {
		if !bytes.Equal(frame, original[id]) {
			t.Fatal("canonical blame mutated blob input")
		}
	}
}

type blameTestBlobStore struct {
	mu     sync.Mutex
	frames map[model.BlobID][]byte
	reads  int
}

func (s *blameTestBlobStore) add(t *testing.T, payload []byte) model.BlobID {
	t.Helper()
	id, frame := treeCanonicalBlob(t, payload)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.frames == nil {
		s.frames = make(map[model.BlobID][]byte)
	}
	s.frames[id] = frame
	return id
}

func (s *blameTestBlobStore) ReadBlobFrame(ctx context.Context, _ metadata.Scope, id model.BlobID, maxBytes uint64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	f, ok := s.frames[id]
	if !ok {
		return nil, ErrTreeBlobMissing
	}
	if uint64(len(f)) > maxBytes {
		return nil, ErrLineOriginBudget
	}
	return append([]byte(nil), f...), nil
}

type blameTestAuth struct {
	mu      sync.Mutex
	allowed map[string]bool
}

func (a *blameTestAuth) AuthorizePathHistory(ctx context.Context, scope metadata.Scope, _ model.ChangesetID, _ *model.Path, _ PathHistoryAction) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.allowed[scope.Principal] {
		return metadata.ErrPermissionDenied
	}
	return nil
}

func (a *blameTestAuth) AuthorizeBlame(ctx context.Context, scope metadata.Scope, _ model.ChangesetID, _ model.Path, _ BlameAction) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.allowed[scope.Principal] {
		return metadata.ErrPermissionDenied
	}
	return nil
}

func blameTestIndexLimits() BlameIndexLimits {
	return BlameIndexLimits{
		MaxBlobFrameBytes:  22 + (1 << 20),
		MaxLifetimeUpdates: 4096,
		MaxHistoryEntries:  4096,
		LineOrigin:         blameBudget(),
	}
}

func TestBlameIndexFirstParentIncrementalReuseAndRanges(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x61}
	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "sess-bl-1", PolicyVersion: 5}

	treeStore := newPathHistoryTestStore()
	blobStore := &blameTestBlobStore{}
	auth := &blameTestAuth{allowed: map[string]bool{"alice": true}}

	histDir := filepath.Join(t.TempDir(), "hist")
	blameDir := filepath.Join(t.TempDir(), "blame")
	histIdx, err := OpenPathHistoryIndex(ctx, histDir, treeStore, auth, pathHistoryTestLimits())
	if err != nil {
		t.Fatal(err)
	}
	blIdx, err := OpenBlameIndex(ctx, blameDir, histIdx, blobStore, auth, blameTestIndexLimits())
	if err != nil {
		t.Fatal(err)
	}

	b1 := blobStore.add(t, []byte("a\nb\nc\n"))
	b2 := blobStore.add(t, []byte("a\nx\nb\nc\n"))
	b3 := blobStore.add(t, []byte("a\nx\nb\nc")) // missing final newline!
	bOther := blobStore.add(t, []byte("other\n"))
	bSide := blobStore.add(t, []byte("side-rewrite\n"))

	pFile := pathHistoryTestPath(t, []byte("src/main.txt"))
	pOther := pathHistoryTestPath(t, []byte("src/other.txt"))

	c0ID, _, root0, res0, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, EmptyTreePageID(), nil, model.ChangesetInput{
		RepoID:  repo,
		Message: []byte("c0 empty"),
	})
	c1ID, _, root1, res1, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, root0, &res0, model.ChangesetInput{
		RepoID:     repo,
		Parents:    []model.ChangesetID{c0ID},
		Message:    []byte("c1 create"),
		Operations: []model.Operation{pathHistoryTestOp(t, pFile.Bytes(), model.SetRegular, &b1)},
	})
	c2ID, _, root2, res2, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, root1, &res1, model.ChangesetInput{
		RepoID:     repo,
		Parents:    []model.ChangesetID{c1ID},
		Message:    []byte("c2 insert x + chmod +x"),
		Operations: []model.Operation{pathHistoryTestOp(t, pFile.Bytes(), model.SetExecutable, &b2)},
	})
	c3ID, _, root3, res3, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, root2, &res2, model.ChangesetInput{
		RepoID:     repo,
		Parents:    []model.ChangesetID{c2ID},
		Message:    []byte("c3 mode-only reg"),
		Operations: []model.Operation{pathHistoryTestOp(t, pFile.Bytes(), model.SetRegular, &b2)},
	})
	c4ID, _, root4, res4, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, root3, &res3, model.ChangesetInput{
		RepoID:     repo,
		Parents:    []model.ChangesetID{c3ID},
		Message:    []byte("c4 touch other"),
		Operations: []model.Operation{pathHistoryTestOp(t, pOther.Bytes(), model.SetRegular, &bOther)},
	})
	sideID, _, _, _, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, root1, &res1, model.ChangesetInput{
		RepoID:     repo,
		Parents:    []model.ChangesetID{c1ID},
		Message:    []byte("side"),
		Operations: []model.Operation{pathHistoryTestOp(t, pFile.Bytes(), model.SetRegular, &bSide)},
	})
	c5ID, _, _, _, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, root4, &res4, model.ChangesetInput{
		RepoID:     repo,
		Parents:    []model.ChangesetID{c4ID, sideID},
		Message:    []byte("c5 strip final newline"),
		Operations: []model.Operation{pathHistoryTestOp(t, pFile.Bytes(), model.SetRegular, &b3)},
	})

	// Index c1 first, then c2 incrementally (proves only 1 update at c2, not 2!).
	r1, u1, err := blIdx.IndexBlame(ctx, scope, c1ID, pFile)
	if err != nil || u1.Updates != 1 || r1.LineCount != 3 || !r1.HasFinalNewline || r1.Empty {
		t.Fatalf("c1 blame failed: r=%+v u=%+v err=%v", r1, u1, err)
	}
	r2, u2, err := blIdx.IndexBlame(ctx, scope, c2ID, pFile)
	if err != nil || u2.Updates != 1 || !reflect.DeepEqual(r2.Spans, []LineOriginSpan{{0, 1, c1ID}, {1, 2, c2ID}, {2, 4, c1ID}}) {
		t.Fatalf("c2 incremental blame mismatch: r=%+v u=%+v err=%v", r2, u2, err)
	}

	// Mode-only c3 reuses c2 with 0 LCS updates and 0 blob reads.
	readsBefore := blobStore.reads
	r3, u3, err := blIdx.IndexBlame(ctx, scope, c3ID, pFile)
	if err != nil || u3.Updates != 0 || u3.BlobBytes != 0 || blobStore.reads != readsBefore || r3.Mode != model.SetRegular || !reflect.DeepEqual(r3.Spans, r2.Spans) {
		t.Fatalf("c3 mode-only blame should reuse spans with zero reads: r=%+v u=%+v reads=%d->%d err=%v", r3, u3, readsBefore, blobStore.reads, err)
	}

	// Untouched-file c4 reuses c3 with 0 LCS updates and 0 blob reads.
	r4, u4, err := blIdx.IndexBlame(ctx, scope, c4ID, pFile)
	if err != nil || u4.Updates != 0 || u4.BlobBytes != 0 || !reflect.DeepEqual(r4.Spans, r2.Spans) {
		t.Fatalf("c4 untouched blame mismatch: r=%+v u=%+v err=%v", r4, u4, err)
	}

	// Merge c5 strips final newline: only last line [3,4) changes to c5; side branch ignored.
	r5, u5, err := blIdx.QueryBlame(ctx, scope, BlameQuery{
		Source: c5ID, Path: pFile, MaxSpans: 16, ExpectedPolicyVersion: scope.PolicyVersion,
	})
	want5 := []LineOriginSpan{{0, 1, c1ID}, {1, 2, c2ID}, {2, 3, c1ID}, {3, 4, c5ID}}
	if err != nil || u5.Updates != 1 || r5.LineCount != 4 || r5.HasFinalNewline || r5.Empty || !reflect.DeepEqual(r5.Spans, want5) {
		t.Fatalf("c5 final-newline blame mismatch: r=%+v u=%+v err=%v", r5, u5, err)
	}

	// Reopen from disk -> CacheHit=true and range slicing works cleanly.
	if err := blIdx.Close(); err != nil {
		t.Fatal(err)
	}
	if err := histIdx.Close(); err != nil {
		t.Fatal(err)
	}
	reHist, err := OpenPathHistoryIndex(ctx, histDir, treeStore, auth, pathHistoryTestLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer reHist.Close()
	reBlame, err := OpenBlameIndex(ctx, blameDir, reHist, blobStore, auth, blameTestIndexLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer reBlame.Close()

	readsBefore = blobStore.reads
	sliced, uHit, err := reBlame.QueryBlame(ctx, scope, BlameQuery{
		Source: c5ID, Path: pFile, Range: &BlameLineRange{Start: 1, End: 3}, MaxSpans: 4, ExpectedPolicyVersion: scope.PolicyVersion,
	})
	if err != nil || !uHit.CacheHit || uHit.Updates != 0 || blobStore.reads != readsBefore ||
		!reflect.DeepEqual(sliced.Spans, []LineOriginSpan{{1, 2, c2ID}, {2, 3, c1ID}}) {
		t.Fatalf("reopened range slice mismatch: sliced=%+v u=%+v err=%v", sliced, uHit, err)
	}
	// Clipped viewport past EOF and past-EOF empty slice.
	clipped, _, err := reBlame.QueryBlame(ctx, scope, BlameQuery{
		Source: c5ID, Path: pFile, Range: &BlameLineRange{Start: 2, End: 99}, MaxSpans: 4, ExpectedPolicyVersion: scope.PolicyVersion,
	})
	if err != nil || !reflect.DeepEqual(clipped.Spans, []LineOriginSpan{{2, 3, c1ID}, {3, 4, c5ID}}) {
		t.Fatalf("clipped slice mismatch: %+v err=%v", clipped, err)
	}
	pastEOF, _, err := reBlame.QueryBlame(ctx, scope, BlameQuery{
		Source: c5ID, Path: pFile, Range: &BlameLineRange{Start: 10, End: 20}, MaxSpans: 4, ExpectedPolicyVersion: scope.PolicyVersion,
	})
	if err != nil || len(pastEOF.Spans) != 0 {
		t.Fatalf("past-EOF slice expected empty spans, got %+v err=%v", pastEOF, err)
	}
	if _, _, err := reBlame.QueryBlame(ctx, scope, BlameQuery{
		Source: c5ID, Path: pFile, Range: &BlameLineRange{Start: 3, End: 3}, MaxSpans: 4, ExpectedPolicyVersion: scope.PolicyVersion,
	}); !errors.Is(err, ErrLineOriginInput) {
		t.Fatalf("empty range [3,3) expected ErrLineOriginInput, got %v", err)
	}
	if _, _, err := reBlame.QueryBlame(ctx, scope, BlameQuery{
		Source: c5ID, Path: pFile, MaxSpans: 2, ExpectedPolicyVersion: scope.PolicyVersion,
	}); !errors.Is(err, ErrLineOriginBudget) {
		t.Fatalf("tight MaxSpans expected ErrLineOriginBudget, got %v", err)
	}
}

func TestBlameIndexEmptyBinarySymlinkDeleteReaddAuthzAndCorruption(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x62}
	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "sess-bl-2", PolicyVersion: 9}

	treeStore := newPathHistoryTestStore()
	blobStore := &blameTestBlobStore{}
	auth := &blameTestAuth{allowed: map[string]bool{"alice": true}}

	histIdx, err := OpenPathHistoryIndex(ctx, filepath.Join(t.TempDir(), "h"), treeStore, auth, pathHistoryTestLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer histIdx.Close()
	blameDir := filepath.Join(t.TempDir(), "b")
	blIdx, err := OpenBlameIndex(ctx, blameDir, histIdx, blobStore, auth, blameTestIndexLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer blIdx.Close()

	bEmpty := blobStore.add(t, []byte{})
	bBin := blobStore.add(t, []byte("abc\x00def"))
	bText := blobStore.add(t, []byte("reborn\n"))
	pEmpty := pathHistoryTestPath(t, []byte("empty.txt"))
	pLife := pathHistoryTestPath(t, []byte("life.dat"))
	pSym := pathHistoryTestPath(t, []byte("link"))
	pMissing := pathHistoryTestPath(t, []byte("missing.txt"))

	// Unindexed root c0 tests absent ancestor fail-closed BEFORE indexing c0.
	c0CS := mustChangeset(t, model.ChangesetInput{RepoID: repo, Message: []byte("unindexed root")})
	c0ID, _ := model.HashChangeset(ctx, c0CS)
	root0, _, err := ApplyStoredTreeChangeset(ctx, scope, EmptyTreePageID(), treeStore, nil, c0CS.Snapshot(), pathHistoryTreeBudget())
	if err != nil {
		t.Fatal(err)
	}
	res0 := pathHistoryDerivedRes(t, repo, c0ID, root0)

	c1ID, _, root1, res1, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, root0, &res0, model.ChangesetInput{
		RepoID:  repo,
		Parents: []model.ChangesetID{c0ID},
		Message: []byte("c1 empty + binary + symlink"),
		Operations: []model.Operation{
			pathHistoryTestOp(t, pEmpty.Bytes(), model.SetRegular, &bEmpty),
			pathHistoryTestOp(t, pLife.Bytes(), model.SetRegular, &bBin),
			pathHistoryTestOp(t, pSym.Bytes(), model.SetSymlink, &bText),
		},
	})
	if _, _, err := blIdx.QueryBlame(ctx, scope, BlameQuery{
		Source: c1ID, Path: pEmpty, MaxSpans: 8, ExpectedPolicyVersion: scope.PolicyVersion,
	}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("absent ancestor c0 expected ErrFailedPrecondition, got %v", err)
	}
	if _, err := histIdx.IndexChangeset(ctx, scope, c0CS, res0, nil); err != nil {
		t.Fatal(err)
	}

	// Empty file succeeds explicitly with Empty=true, LineCount=0, HasFinalNewline=false.
	rEmpty, _, err := blIdx.QueryBlame(ctx, scope, BlameQuery{
		Source: c1ID, Path: pEmpty, Range: &BlameLineRange{Start: 0, End: 5}, MaxSpans: 8, ExpectedPolicyVersion: scope.PolicyVersion,
	})
	if err != nil || !rEmpty.Empty || rEmpty.LineCount != 0 || rEmpty.HasFinalNewline || len(rEmpty.Spans) != 0 {
		t.Fatalf("empty file blame mismatch: %+v err=%v", rEmpty, err)
	}

	// Binary file rejects with ErrLineOriginBinary; symlink rejects with ErrLineOriginInput; missing returns ErrLineOriginAbsent.
	if _, _, err := blIdx.QueryBlame(ctx, scope, BlameQuery{
		Source: c1ID, Path: pLife, MaxSpans: 8, ExpectedPolicyVersion: scope.PolicyVersion,
	}); !errors.Is(err, ErrLineOriginBinary) {
		t.Fatalf("binary file expected ErrLineOriginBinary, got %v", err)
	}
	if _, _, err := blIdx.QueryBlame(ctx, scope, BlameQuery{
		Source: c1ID, Path: pSym, MaxSpans: 8, ExpectedPolicyVersion: scope.PolicyVersion,
	}); !errors.Is(err, ErrLineOriginInput) {
		t.Fatalf("symlink expected ErrLineOriginInput, got %v", err)
	}
	if _, _, err := blIdx.QueryBlame(ctx, scope, BlameQuery{
		Source: c1ID, Path: pMissing, MaxSpans: 8, ExpectedPolicyVersion: scope.PolicyVersion,
	}); !errors.Is(err, ErrLineOriginAbsent) {
		t.Fatalf("absent path expected ErrLineOriginAbsent, got %v", err)
	}

	// Delete binary pLife and empty pEmpty -> ErrLineOriginAbsent; re-add pLife as text resets lifetime!
	c2ID, _, root2, res2, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, root1, &res1, model.ChangesetInput{
		RepoID:  repo,
		Parents: []model.ChangesetID{c1ID},
		Message: []byte("c2 delete binary and empty"),
		Operations: []model.Operation{
			pathHistoryTestOp(t, pEmpty.Bytes(), model.Delete, nil),
			pathHistoryTestOp(t, pLife.Bytes(), model.Delete, nil),
		},
	})
	if _, _, err := blIdx.QueryBlame(ctx, scope, BlameQuery{
		Source: c2ID, Path: pLife, MaxSpans: 8, ExpectedPolicyVersion: scope.PolicyVersion,
	}); !errors.Is(err, ErrLineOriginAbsent) {
		t.Fatalf("deleted file expected ErrLineOriginAbsent, got %v", err)
	}

	c3ID, _, _, _, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, root2, &res2, model.ChangesetInput{
		RepoID:     repo,
		Parents:    []model.ChangesetID{c2ID},
		Message:    []byte("c3 re-add text"),
		Operations: []model.Operation{pathHistoryTestOp(t, pLife.Bytes(), model.SetExecutable, &bText)},
	})
	reborn, _, err := blIdx.QueryBlame(ctx, scope, BlameQuery{
		Source: c3ID, Path: pLife, MaxSpans: 8, ExpectedPolicyVersion: scope.PolicyVersion,
	})
	if err != nil || !reflect.DeepEqual(reborn.Spans, []LineOriginSpan{{0, 1, c3ID}}) {
		t.Fatalf("reborn text after binary delete failed: %+v err=%v", reborn, err)
	}

	// Authz & stale policy checks apply even on cached entries.
	bobScope := metadata.Scope{Repository: repo, Principal: "bob", Session: "sess-bob", PolicyVersion: scope.PolicyVersion}
	if _, _, err := blIdx.QueryBlame(ctx, bobScope, BlameQuery{
		Source: c3ID, Path: pLife, MaxSpans: 8, ExpectedPolicyVersion: scope.PolicyVersion,
	}); !errors.Is(err, metadata.ErrPermissionDenied) {
		t.Fatalf("unauthorized cached query expected ErrPermissionDenied, got %v", err)
	}
	if _, _, err := blIdx.QueryBlame(ctx, scope, BlameQuery{
		Source: c3ID, Path: pLife, MaxSpans: 8, ExpectedPolicyVersion: scope.PolicyVersion + 1,
	}); !errors.Is(err, metadata.ErrFailedPrecondition) {
		t.Fatalf("stale policy expected ErrFailedPrecondition, got %v", err)
	}

	// Corrupt disk entry triggers ErrCorruptData.
	rel := blameRecordRel(repo, c3ID, pLife)
	diskPath := filepath.Join(blameDir, rel)
	raw, err := os.ReadFile(diskPath)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(diskPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := blIdx.QueryBlame(ctx, scope, BlameQuery{
		Source: c3ID, Path: pLife, MaxSpans: 8, ExpectedPolicyVersion: scope.PolicyVersion,
	}); !errors.Is(err, metadata.ErrCorruptData) {
		t.Fatalf("corrupted blame record expected ErrCorruptData, got %v", err)
	}

	// 8 concurrent queries/indexing on c1ID pEmpty remain -race clean.
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			if k%2 == 0 {
				_, _, errs[k] = blIdx.IndexBlame(ctx, scope, c1ID, pEmpty)
			} else {
				_, _, errs[k] = blIdx.QueryBlame(ctx, scope, BlameQuery{
					Source: c1ID, Path: pEmpty, MaxSpans: 8, ExpectedPolicyVersion: scope.PolicyVersion,
				})
			}
		}(i)
	}
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("concurrent blame worker %d failed: %v", i, e)
		}
	}
}

func TestBlameIndexDeleteReaddTightHistoryBudgetStepChainingAndImmutability(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x63}
	scope := metadata.Scope{Repository: repo, Principal: "alice", Session: "sess-bl-3", PolicyVersion: 1}

	treeStore := newPathHistoryTestStore()
	blobStore := &blameTestBlobStore{}
	auth := &blameTestAuth{allowed: map[string]bool{"alice": true}}

	histIdx, err := OpenPathHistoryIndex(ctx, filepath.Join(t.TempDir(), "h"), treeStore, auth, pathHistoryTestLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer histIdx.Close()

	// Tight MaxHistoryEntries=2: only 2 steps in current lifetime even if deleted prior lifetime had 4 steps.
	limits := blameTestIndexLimits()
	limits.MaxHistoryEntries = 2
	blameDir := filepath.Join(t.TempDir(), "b")
	blIdx, err := OpenBlameIndex(ctx, blameDir, histIdx, blobStore, auth, limits)
	if err != nil {
		t.Fatal(err)
	}
	defer blIdx.Close()

	p := pathHistoryTestPath(t, []byte("longlife.txt"))
	bOld1 := blobStore.add(t, []byte("old1\n"))
	bOld2 := blobStore.add(t, []byte("old2\n"))
	bOld3 := blobStore.add(t, []byte("old3\n"))
	bNew1 := blobStore.add(t, []byte("new1\n"))
	bNew2 := blobStore.add(t, []byte("new1\nnew2\n"))

	c0ID, _, r0, res0, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, EmptyTreePageID(), nil, model.ChangesetInput{
		RepoID: repo, Message: []byte("root"),
	})
	c1ID, _, r1, res1, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, r0, &res0, model.ChangesetInput{
		RepoID: repo, Parents: []model.ChangesetID{c0ID}, Message: []byte("old1"),
		Operations: []model.Operation{pathHistoryTestOp(t, p.Bytes(), model.SetRegular, &bOld1)},
	})
	c2ID, _, r2, res2, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, r1, &res1, model.ChangesetInput{
		RepoID: repo, Parents: []model.ChangesetID{c1ID}, Message: []byte("old2"),
		Operations: []model.Operation{pathHistoryTestOp(t, p.Bytes(), model.SetRegular, &bOld2)},
	})
	c3ID, _, r3, res3, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, r2, &res2, model.ChangesetInput{
		RepoID: repo, Parents: []model.ChangesetID{c2ID}, Message: []byte("old3"),
		Operations: []model.Operation{pathHistoryTestOp(t, p.Bytes(), model.SetRegular, &bOld3)},
	})
	c4ID, _, r4, res4, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, r3, &res3, model.ChangesetInput{
		RepoID: repo, Parents: []model.ChangesetID{c3ID}, Message: []byte("del"),
		Operations: []model.Operation{pathHistoryTestOp(t, p.Bytes(), model.Delete, nil)},
	})
	c5ID, _, r5, res5, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, r4, &res4, model.ChangesetInput{
		RepoID: repo, Parents: []model.ChangesetID{c4ID}, Message: []byte("readd"),
		Operations: []model.Operation{pathHistoryTestOp(t, p.Bytes(), model.SetRegular, &bNew1)},
	})
	c6ID, _, _, _, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx, r5, &res5, model.ChangesetInput{
		RepoID: repo, Parents: []model.ChangesetID{c5ID}, Message: []byte("mod"),
		Operations: []model.Operation{pathHistoryTestOp(t, p.Bytes(), model.SetRegular, &bNew2)},
	})

	// Current lifetime is [c6, c5] (2 steps <= MaxHistoryEntries=2); deleted [c4..c1] must not cause ErrLineOriginBudget.
	got, u, err := blIdx.IndexBlame(ctx, scope, c6ID, p)
	want := []LineOriginSpan{{0, 1, c5ID}, {1, 2, c6ID}}
	if err != nil || u.HistorySteps != 2 || !reflect.DeepEqual(got.Spans, want) {
		t.Fatalf("delete/readd tight history budget failed: got=%+v u=%+v err=%v", got, u, err)
	}

	// Verify full 32-byte path hash filename in entries/ and cloned Spans immutability.
	rel := blameRecordRel(repo, c6ID, p)
	if !strings.HasSuffix(rel, "_"+func() string {
		sum := sha256.Sum256(p.Bytes())
		return strings.ToLower(strings.TrimSpace(string(func() []byte {
			const hx = "0123456789abcdef"
			out := make([]byte, 64)
			for i, b := range sum {
				out[i*2], out[i*2+1] = hx[b>>4], hx[b&0x0f]
			}
			return out
		}())))
	}()) {
		t.Fatalf("expected full 32-byte (64 hex) path hash in filename, got %q", rel)
	}
	got.Spans[0].Origin = c0ID
	again, _, err := blIdx.IndexBlame(ctx, scope, c6ID, p)
	if err != nil || !reflect.DeepEqual(again.Spans, want) {
		t.Fatalf("IndexBlame returned aliased Spans slice: %+v", again.Spans)
	}

	// Step-chaining continuity check: mismatched Before != prev.After fails closed with ErrLineOriginInput.
	histDir2 := filepath.Join(t.TempDir(), "h2")
	histIdx2, err := OpenPathHistoryIndex(ctx, histDir2, treeStore, auth, pathHistoryTestLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer histIdx2.Close()
	blIdx2, err := OpenBlameIndex(ctx, filepath.Join(t.TempDir(), "b2"), histIdx2, blobStore, auth, blameTestIndexLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer blIdx2.Close()
	if _, err := histIdx2.IndexChangeset(ctx, scope, mustChangeset(t, model.ChangesetInput{RepoID: repo, Message: []byte("root")}), res0, nil); err != nil {
		t.Fatal(err)
	}
	_, cs1, _, _, _ := pathHistoryApplyAndCommit(t, ctx, scope, treeStore, histIdx2, r0, &res0, model.ChangesetInput{
		RepoID: repo, Parents: []model.ChangesetID{c0ID}, Message: []byte("old1"),
		Operations: []model.Operation{pathHistoryTestOp(t, p.Bytes(), model.SetRegular, &bOld1)},
	})
	_ = cs1
	// Persist a discontinuous cBad record directly via pathHistoryEncodeRecord where Before != c1.After.
	cBadCS := mustChangeset(t, model.ChangesetInput{
		RepoID: repo, Parents: []model.ChangesetID{c1ID}, Message: []byte("gap"),
		Operations: []model.Operation{pathHistoryTestOp(t, p.Bytes(), model.SetRegular, &bOld3)},
	})
	cBadID, _ := model.HashChangeset(ctx, cBadCS)
	if _, err := histIdx2.writeRecordCompareIfAbsent(pathHistoryCommitRecord{
		repo:        repo,
		changeset:   cBadID,
		hasParent:   true,
		firstParent: c1ID,
		treeID:      r2,
		steps: []PathHistoryStep{{
			Repository:    repo,
			Changeset:     cBadID,
			FirstParent:   c1ID,
			Path:          p,
			Before:        pathHistoryTestOp(t, p.Bytes(), model.SetRegular, &bOld2), // disagrees with c1 After (bOld1)!
			After:         pathHistoryTestOp(t, p.Bytes(), model.SetRegular, &bOld3),
			BeforePresent: true,
			AfterPresent:  true,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := blIdx2.QueryBlame(ctx, scope, BlameQuery{
		Source: cBadID, Path: p, MaxSpans: 8, ExpectedPolicyVersion: scope.PolicyVersion,
	}); !errors.Is(err, ErrLineOriginInput) {
		t.Fatalf("discontinuous lifetime step expected ErrLineOriginInput, got %v", err)
	}
}
