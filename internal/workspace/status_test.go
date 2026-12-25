package workspace

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/query"
	storage "canopy.local/canopy/internal/storage/metadata"
)

func statusFile(t *testing.T, path string, tag model.OperationTag, data []byte) ObservedFile {
	t.Helper()
	return ObservedFile{testPath(t, []byte(path)), tag, append([]byte(nil), data...)}
}
func statusBase(t *testing.T, files []ObservedFile) []model.Operation {
	t.Helper()
	var out []model.Operation
	for _, file := range files {
		id, err := model.HashBlob(context.Background(), uint64(len(file.Payload)), bytes.NewReader(file.Payload))
		if err != nil {
			t.Fatal(err)
		}
		op, err := model.NewOperation(file.Path, file.Tag, &id)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, op)
	}
	return out
}
func statusBudget() StatusBudget { return StatusBudget{8192, 64 << 20, 64 << 20, 8192} }

func TestStatusSnapshotExactBytesModesDeletion(t *testing.T) {
	source := testChangeset(t, "status")
	binding := Manifest{Base: source, SparseVersion: 1, SparseAll: true, State: Clean}
	old := []ObservedFile{
		statusFile(t, "a", model.SetRegular, []byte{'x', 0, 0xff}),
		statusFile(t, "b", model.SetRegular, []byte("same")),
		statusFile(t, "c", model.SetRegular, []byte("deleted")),
		statusFile(t, "d", model.SetSymlink, []byte("../outside")),
		statusFile(t, "e", model.SetRegular, nil),
	}
	next := []ObservedFile{old[0], old[1], old[3], old[4], statusFile(t, "f", model.SetRegular, nil)}
	next[1].Tag = model.SetExecutable
	next[2] = statusFile(t, "d", model.SetSymlink, []byte("../other"))
	base := statusBase(t, old)
	for _, state := range []DirtyState{Clean, Dirty, Uncertain} {
		binding.State = state
		binding.DirtyPaths = []model.Path{testPath(t, []byte("unrelated-hint"))}
		got, err := CompareStatusSnapshot(context.Background(), binding, source, base, next, statusBudget())
		if err != nil || len(got) != 4 {
			t.Fatalf("state %v: %v %v", state, got, err)
		}
		if string(got[0].Path.Bytes()) != "b" || !got[0].ModeChanged || got[0].ContentChanged || got[0].Before != base[1] {
			t.Fatal("mode-only change")
		}
		if string(got[1].Path.Bytes()) != "c" || !got[1].BeforePresent || got[1].AfterPresent {
			t.Fatal("deletion")
		}
		if string(got[2].Path.Bytes()) != "d" || !got[2].ContentChanged || got[2].ModeChanged {
			t.Fatal("opaque symlink content")
		}
		if string(got[3].Path.Bytes()) != "f" || got[3].BeforePresent || !got[3].AfterPresent {
			t.Fatal("empty addition")
		}
		got[0].Before = model.Operation{}
		if base[1].Path() != old[1].Path {
			t.Fatal("result aliases base")
		}
	}
}

func TestStatusSnapshotSparseAndExactBudgets(t *testing.T) {
	source := testChangeset(t, "sparse-status")
	binding := Manifest{Base: source, SparseVersion: 1, Sparse: []model.Path{testPath(t, []byte("a"))}}
	base := statusBase(t, []ObservedFile{statusFile(t, "a/x", model.SetRegular, []byte("old")), statusFile(t, "ab", model.SetRegular, nil)})
	next := []ObservedFile{statusFile(t, "a/x", model.SetRegular, []byte("new")), statusFile(t, "ab", model.SetRegular, bytes.Repeat([]byte{'z'}, 100))}
	budget := StatusBudget{4, 10, 3, 1}
	got, err := CompareStatusSnapshot(context.Background(), binding, source, base, next, budget)
	if err != nil || len(got) != 1 || string(got[0].Path.Bytes()) != "a/x" {
		t.Fatal(got, err)
	}
	for _, short := range []StatusBudget{{3, 10, 3, 1}, {4, 9, 3, 1}, {4, 10, 2, 1}} {
		if out, err := CompareStatusSnapshot(context.Background(), binding, source, base, next, short); err != ErrStatusLimit || out != nil {
			t.Fatal("insufficient budget", out, err)
		}
	}
	binding.Sparse = nil // Select nothing; not the implicit root.
	if out, err := CompareStatusSnapshot(context.Background(), binding, source, base, next, StatusBudget{4, 10, 1, 1}); err != nil || len(out) != 0 {
		t.Fatal(out, err)
	}
}

type statusCancelContext struct {
	context.Context
	calls, stop int
}

func (c *statusCancelContext) Err() error {
	c.calls++
	if c.calls >= c.stop {
		return context.Canceled
	}
	return nil
}

func TestStatusSnapshotRejectsFileAncestorsBeforeSelection(t *testing.T) {
	source := testChangeset(t, "status-shape")
	// The lexically intervening sibling catches adjacent-only prefix checks.
	invalid := []ObservedFile{statusFile(t, "a", model.SetRegular, nil), statusFile(t, "a-", model.SetRegular, nil), statusFile(t, "a/b", model.SetRegular, nil)}
	for _, all := range []bool{true, false} {
		binding := Manifest{Base: source, SparseVersion: 1, SparseAll: all}
		if !all {
			binding.Sparse = []model.Path{testPath(t, []byte("unrelated"))}
		}
		for _, fromBase := range []bool{true, false} {
			var base []model.Operation
			var observed []ObservedFile
			if fromBase {
				base = statusBase(t, invalid)
			} else {
				observed = invalid
			}
			out, err := CompareStatusSnapshot(context.Background(), binding, source, base, observed, statusBudget())
			if err != ErrStatusInput || out != nil {
				t.Fatalf("all=%v base=%v: %v %v", all, fromBase, out, err)
			}
		}
	}
	// Component boundaries matter; a sibling with a byte prefix is legal,
	// and equal paths on opposite sides do not conflict with each other.
	valid := invalid[:2]
	binding := Manifest{Base: source, SparseVersion: 1, SparseAll: true}
	if out, err := CompareStatusSnapshot(context.Background(), binding, source, statusBase(t, valid), valid, statusBudget()); err != nil || len(out) != 0 {
		t.Fatal(out, err)
	}
}

func TestStatusSnapshotRejectsAndCancelsWithoutPartialOutput(t *testing.T) {
	source := testChangeset(t, "status-errors")
	binding := Manifest{Base: source, SparseVersion: 1, SparseAll: true}
	files := []ObservedFile{statusFile(t, "a", model.SetRegular, []byte("one")), statusFile(t, "b", model.SetRegular, []byte("two"))}
	saved := []ObservedFile{statusFile(t, "a", model.SetRegular, []byte("one")), statusFile(t, "b", model.SetRegular, []byte("two"))}
	for _, invalid := range [][]ObservedFile{{files[1], files[0]}, {files[0], files[0]}, {{Path: files[0].Path, Tag: model.Delete}}, {{Tag: model.SetRegular}}} {
		if out, err := CompareStatusSnapshot(context.Background(), binding, source, nil, invalid, statusBudget()); err != ErrStatusInput || out != nil {
			t.Fatal(out, err)
		}
	}
	if out, err := CompareStatusSnapshot(context.Background(), binding, testChangeset(t, "other"), nil, files, statusBudget()); err != ErrStatusInput || out != nil {
		t.Fatal(out, err)
	}
	if out, err := CompareStatusSnapshot(nil, binding, source, nil, files, statusBudget()); err != ErrStatusInput || out != nil {
		t.Fatal(out, err)
	}
	short := statusBudget()
	short.Changes = 1
	if out, err := CompareStatusSnapshot(context.Background(), binding, source, nil, files, short); err != query.ErrFileDiffLimit || out != nil {
		t.Fatal("partial changes escaped", out, err)
	}
	// Exercise cancellation at every check through hashing and comparison,
	// including after earlier rows/deltas have been privately accumulated.
	probe := &statusCancelContext{Context: context.Background(), stop: 1000000}
	if out, err := CompareStatusSnapshot(probe, binding, source, nil, files, statusBudget()); err != nil || len(out) != 2 {
		t.Fatal(out, err)
	}
	for stop := 1; stop <= probe.calls; stop++ {
		ctx := &statusCancelContext{Context: context.Background(), stop: stop}
		if out, err := CompareStatusSnapshot(ctx, binding, source, nil, files, statusBudget()); err != context.Canceled || out != nil {
			t.Fatalf("stop %d: %v %v", stop, out, err)
		}
	}
	if !reflect.DeepEqual(files, saved) {
		t.Fatal("input bytes mutated")
	}
}

func TestCanonicalStatusBindsBaseAndVerifiesCompleteDAG(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{9}
	files := []ObservedFile{statusFile(t, "a", model.SetRegular, []byte("payload")), statusFile(t, "b", model.SetRegular, []byte("payload"))}
	rows := statusBase(t, files)
	blob, _ := rows[0].Target()
	var raw bytes.Buffer
	if err := model.EncodeBlob(ctx, &raw, 7, bytes.NewReader([]byte("payload"))); err != nil {
		t.Fatal(err)
	}
	blobs := map[model.BlobID][]byte{blob: raw.Bytes()}
	source := func(input model.ChangesetInput) derived.TreeSourceFrame {
		v, err := model.NewChangeset(input)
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
	root := source(model.ChangesetInput{RepoID: repo, Operations: rows[:1]})
	left := source(model.ChangesetInput{RepoID: repo, Parents: []model.ChangesetID{root.ID}, Operations: rows[1:]})
	del, err := model.NewOperation(files[0].Path, model.Delete, nil)
	if err != nil {
		t.Fatal(err)
	}
	right := source(model.ChangesetInput{RepoID: repo, Parents: []model.ChangesetID{root.ID}, Operations: []model.Operation{del}})
	merge := source(model.ChangesetInput{RepoID: repo, Parents: []model.ChangesetID{left.ID, right.ID}})
	sources := []derived.TreeSourceFrame{root, left, right, merge}
	graph := derived.TreeGraphBudget{Visits: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, ContextBytes: 64 << 20}
	objects := derived.TreeObjectGraphBudget{Graph: graph, BlobBytes: 1 << 20}
	step := derived.TreeCheckedWriteBudget{Parent: objects, Candidate: objects, Rewrite: derived.TreeChangesetBudget{Rewrite: derived.TreeRewriteBudget{Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes, WriteBytes: 4096 * derived.MaxTreePageBytes}, Operations: 4096, InputBytes: model.MaxChangesetPayload}}
	budget := CanonicalStatusBudget{Replay: derived.TreeReplayBudget{Sources: 4, SourceBytes: model.MaxChangesetPayload + 88, Pages: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, Step: step}, Snapshot: derived.TreeEntriesBudget{Graph: graph, Entries: 2, PathBytes: 4}, Compare: statusBudget()}
	binding := Manifest{Base: merge.ID, SparseVersion: 1, SparseAll: true, State: Uncertain}
	observed := []ObservedFile{files[0], files[1], statusFile(t, "c", model.SetRegular, nil)}
	observed[1].Tag = model.SetExecutable
	got, used, err := CompareCanonicalStatus(ctx, repo, binding, sources, blobs, observed, budget)
	want, err2 := CompareStatusSnapshot(ctx, binding, merge.ID, rows, observed, budget.Compare)
	if err != nil || err2 != nil || !reflect.DeepEqual(got, want) || len(got) != 2 || used.Replay.Sources != 4 || used.Snapshot.Visits == 0 {
		t.Fatal(got, used, err, err2)
	}
	// Select a non-final source: right deleted a; parent one must not be
	// unioned into merge's first-parent tree or ignored during verification.
	binding.Base = right.ID
	if out, _, err := CompareCanonicalStatus(ctx, repo, binding, sources, blobs, files[:1], budget); err != nil || len(out) != 1 || out[0].BeforePresent {
		t.Fatal(out, err)
	}
	binding.Base = left.ID
	bad := append([]derived.TreeSourceFrame(nil), sources...)
	bad[3].Frame = append([]byte(nil), merge.Frame...)
	bad[3].Frame[len(bad[3].Frame)-1] ^= 1
	if out, _, err := CompareCanonicalStatus(ctx, repo, binding, bad, blobs, files, budget); err == nil || out != nil {
		t.Fatal("later corruption ignored")
	}
	binding.Base = merge.ID
	if out, _, err := CompareCanonicalStatus(ctx, repo, binding, []derived.TreeSourceFrame{root, left, merge}, blobs, files, budget); err == nil || out != nil {
		t.Fatal("missing second parent ignored")
	}
	if out, _, err := CompareCanonicalStatus(ctx, [16]byte{10}, binding, sources, blobs, files, budget); err == nil || out != nil {
		t.Fatal("wrong repository")
	}
	if out, _, err := CompareCanonicalStatus(ctx, repo, binding, sources, nil, files, budget); err == nil || out != nil {
		t.Fatal("missing canonical blob")
	}
	binding.Base = testChangeset(t, "missing-status-base")
	if out, usage, err := CompareCanonicalStatus(ctx, repo, binding, sources, blobs, files, budget); err != storage.ErrNotFound || out != nil || usage.Replay.Sources != 4 {
		t.Fatal(out, usage, err)
	}
	binding.Base = merge.ID
	short := budget
	short.Snapshot.PathBytes = 3
	if out, _, err := CompareCanonicalStatus(ctx, repo, binding, sources, blobs, files, short); err == nil || out != nil {
		t.Fatal("enumeration budget ignored")
	}
	short = budget
	short.Compare.Entries = 3
	short.Compare.Changes = 3
	if out, usage, err := CompareCanonicalStatus(ctx, repo, binding, sources, blobs, files, short); err != ErrStatusLimit || out != nil || usage.Replay != used.Replay || usage.Snapshot != used.Snapshot {
		t.Fatal("combined row exhaustion must follow replay/enumeration", out, usage, err)
	}
	probe := &statusCancelContext{Context: ctx, stop: 1000000}
	if out, _, err := CompareCanonicalStatus(probe, repo, binding, sources, blobs, observed, budget); err != nil || len(out) != 2 {
		t.Fatal(out, err)
	}
	late := &statusCancelContext{Context: ctx, stop: probe.calls}
	if out, _, err := CompareCanonicalStatus(late, repo, binding, sources, blobs, observed, budget); err != context.Canceled || out != nil {
		t.Fatal("late cancellation", out, err)
	}
}

// A move is still represented as separate path deltas: snapshot comparison
// must not conflate an equal-content addition with a deleted path or suppress
// a binary edit when watcher hints do not mention it.
func TestStatusSnapshotEqualContentMoveAndBinaryEdit(t *testing.T) {
	ctx := context.Background()
	source := testChangeset(t, "fictional-move")
	binding := Manifest{Base: source, SparseVersion: 1, Sparse: []model.Path{testPath(t, []byte("project"))}, State: Uncertain}
	binding.DirtyPaths = []model.Path{testPath(t, []byte("outside/hint"))}
	old := []ObservedFile{
		statusFile(t, "outside/ignored", model.SetRegular, []byte("old")),
		statusFile(t, "project/binary", model.SetRegular, []byte{'a', 0, 0xff}),
		statusFile(t, "project/from", model.SetExecutable, []byte("same")),
	}
	next := []ObservedFile{
		statusFile(t, "outside/ignored", model.SetRegular, []byte("new")),
		statusFile(t, "project/binary", model.SetRegular, []byte{'b', 0, 0xff}),
		statusFile(t, "project/to", model.SetExecutable, []byte("same")),
	}
	got, err := CompareStatusSnapshot(ctx, binding, source, statusBase(t, old), next, statusBudget())
	if err != nil || len(got) != 3 {
		t.Fatalf("status: %v, %v", got, err)
	}
	if string(got[0].Path.Bytes()) != "project/binary" || !got[0].ContentChanged || got[0].ModeChanged {
		t.Fatalf("binary edit: %+v", got[0])
	}
	if string(got[1].Path.Bytes()) != "project/from" || !got[1].BeforePresent || got[1].AfterPresent {
		t.Fatalf("deleted source: %+v", got[1])
	}
	if string(got[2].Path.Bytes()) != "project/to" || got[2].BeforePresent || !got[2].AfterPresent {
		t.Fatalf("added destination: %+v", got[2])
	}
}

func localDiffBudget() LocalDiffBudget {
	return LocalDiffBudget{
		Status: statusBudget(),
		Text:   query.TextDiffBudget{InputBytes: 64 << 10, OutputBytes: 64 << 10, Lines: 4096, Context: 3},
	}
}

func statusPayloads(t *testing.T, files []ObservedFile) map[model.BlobID][]byte {
	t.Helper()
	ctx := context.Background()
	out := make(map[model.BlobID][]byte, len(files))
	for _, f := range files {
		if f.Tag == model.SetSymlink {
			continue
		}
		id, err := model.HashBlob(ctx, uint64(len(f.Payload)), bytes.NewReader(f.Payload))
		if err != nil {
			t.Fatalf("hash %q: %v", f.Path.Bytes(), err)
		}
		out[id] = append([]byte(nil), f.Payload...)
	}
	return out
}

func TestLocalDiffAndRenameCandidates(t *testing.T) {
	ctx := context.Background()
	source := testChangeset(t, "local-diff-base")
	binding := Manifest{
		Base:          source,
		SparseVersion: 1,
		Sparse:        []model.Path{testPath(t, []byte("project"))},
		State:         Uncertain,
		DirtyPaths:    []model.Path{testPath(t, []byte("outside/ignored"))},
	}

	baseFiles := []ObservedFile{
		statusFile(t, "outside/ignored", model.SetRegular, []byte("base outside\n")),
		statusFile(t, "project/bin.dat", model.SetRegular, []byte{0x00, 0x01, 0x02}),
		statusFile(t, "project/del.txt", model.SetRegular, []byte("gone line\n")),
		statusFile(t, "project/dup-a.txt", model.SetRegular, []byte("shared body\n")),
		statusFile(t, "project/dup-b.txt", model.SetRegular, []byte("shared body\n")),
		statusFile(t, "project/edit.txt", model.SetRegular, []byte("line1\nline2\n")),
		statusFile(t, "project/mode.sh", model.SetRegular, []byte("#!/bin/sh\necho hi\n")),
		statusFile(t, "project/move-src.txt", model.SetRegular, []byte("moved payload\n")),
		statusFile(t, "project/sym", model.SetSymlink, []byte("edit.txt")),
	}
	observed := []ObservedFile{
		statusFile(t, "outside/ignored", model.SetRegular, []byte("edited outside\n")),
		statusFile(t, "project/add.txt", model.SetRegular, []byte("brand new\n")),
		statusFile(t, "project/bin.dat", model.SetRegular, []byte{0x00, 0x09, 0x0a}),
		statusFile(t, "project/dup-1.txt", model.SetRegular, []byte("shared body\n")),
		statusFile(t, "project/dup-2.txt", model.SetRegular, []byte("shared body\n")),
		statusFile(t, "project/edit.txt", model.SetRegular, []byte("line1\nline2-edited\n")),
		statusFile(t, "project/mode.sh", model.SetExecutable, []byte("#!/bin/sh\necho hi\n")),
		statusFile(t, "project/move-dst.txt", model.SetExecutable, []byte("moved payload\n")),
		statusFile(t, "project/sym", model.SetSymlink, []byte("mode.sh")),
	}

	report, err := CompareStatusAndDiff(ctx, binding, source, statusBase(t, baseFiles), statusPayloads(t, baseFiles), observed, localDiffBudget())
	if err != nil {
		t.Fatalf("CompareStatusAndDiff: %v", err)
	}

	if len(report.Renames) != 3 {
		t.Fatalf("renames len=%d, want 3: %+v", len(report.Renames), report.Renames)
	}
	wantRenames := [][2]string{
		{"project/dup-a.txt", "project/dup-1.txt"},
		{"project/dup-b.txt", "project/dup-2.txt"},
		{"project/move-src.txt", "project/move-dst.txt"},
	}
	for i, want := range wantRenames {
		got := report.Renames[i]
		if string(got.From.Bytes()) != want[0] || string(got.To.Bytes()) != want[1] {
			t.Fatalf("rename[%d]=%q->%q, want %q->%q", i, got.From.Bytes(), got.To.Bytes(), want[0], want[1])
		}
		if (i == 2) != got.ModeChanged {
			t.Fatalf("rename[%d].ModeChanged=%v", i, got.ModeChanged)
		}
	}

	byPath := make(map[string]LocalFileDiff, len(report.LocalDiffs))
	for _, ld := range report.LocalDiffs {
		byPath[string(ld.Delta.Path.Bytes())] = ld
	}
	if _, leaked := byPath["outside/ignored"]; leaked {
		t.Fatalf("outside/ignored leaked into LocalDiffs")
	}
	for _, deletedSource := range []string{"project/move-src.txt", "project/dup-a.txt", "project/dup-b.txt"} {
		if _, exists := byPath[deletedSource]; exists {
			t.Fatalf("paired rename source %q should not emit duplicate delete LocalFileDiff", deletedSource)
		}
	}

	if d, ok := byPath["project/add.txt"]; !ok || d.Binary || !d.ContentChanged || d.Text == nil || len(d.Text.Hunk) == 0 {
		t.Fatalf("add.txt diff=%+v", d)
	}
	if d, ok := byPath["project/bin.dat"]; !ok || !d.Binary || !d.ContentChanged || d.ModeChanged || d.Text != nil {
		t.Fatalf("bin.dat diff=%+v", d)
	}
	if d, ok := byPath["project/del.txt"]; !ok || d.Binary || !d.ContentChanged || d.Text == nil || len(d.Text.Hunk) == 0 {
		t.Fatalf("del.txt diff=%+v", d)
	}
	if d, ok := byPath["project/edit.txt"]; !ok || d.Binary || !d.ContentChanged || d.ModeChanged || d.Text == nil || !bytes.Contains(d.Text.Hunk, []byte("+line2-edited")) {
		t.Fatalf("edit.txt diff=%+v", d)
	}
	if d, ok := byPath["project/mode.sh"]; !ok || d.Binary || d.ContentChanged || !d.ModeChanged || d.Text != nil {
		t.Fatalf("mode.sh diff=%+v", d)
	}
	if d, ok := byPath["project/move-dst.txt"]; !ok || d.RenameFrom == nil || string(d.RenameFrom.Bytes()) != "project/move-src.txt" || !d.ModeChanged || d.ContentChanged || d.Text != nil {
		t.Fatalf("move-dst.txt diff=%+v", d)
	}
	if d, ok := byPath["project/sym"]; !ok || !d.Binary || !d.ContentChanged || d.Text != nil {
		t.Fatalf("sym diff=%+v", d)
	}
}

func TestLocalDiffErrorAndBudgetPaths(t *testing.T) {
	ctx := context.Background()
	source := testChangeset(t, "local-diff-errors")
	binding := Manifest{Base: source, SparseVersion: 1, SparseAll: true, State: Uncertain}
	baseFiles := []ObservedFile{
		statusFile(t, "a.txt", model.SetRegular, []byte("alpha\nbeta\n")),
		statusFile(t, "b.txt", model.SetRegular, []byte("gamma\ndelta\n")),
	}
	observed := []ObservedFile{
		statusFile(t, "a.txt", model.SetRegular, []byte("alpha\nbeta2\n")),
		statusFile(t, "b.txt", model.SetRegular, []byte("gamma\ndelta2\n")),
	}
	base := statusBase(t, baseFiles)
	payloads := statusPayloads(t, baseFiles)

	if _, err := CompareStatusAndDiff(nil, binding, source, base, payloads, observed, localDiffBudget()); !errors.Is(err, ErrStatusInput) {
		t.Fatalf("nil ctx err=%v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := CompareStatusAndDiff(cancelled, binding, source, base, payloads, observed, localDiffBudget()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled err=%v", err)
	}

	if _, err := CompareStatusAndDiff(ctx, binding, source, base, nil, observed, localDiffBudget()); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("missing payload err=%v", err)
	}

	tampered := make(map[model.BlobID][]byte, len(payloads))
	for k := range payloads {
		tampered[k] = []byte("corrupted")
	}
	if _, err := CompareStatusAndDiff(ctx, binding, source, base, tampered, observed, localDiffBudget()); !errors.Is(err, ErrStatusInput) {
		t.Fatalf("tampered payload err=%v", err)
	}

	tight := localDiffBudget()
	tight.Text.InputBytes = uint64(len(baseFiles[0].Payload) + len(observed[0].Payload))
	if _, err := CompareStatusAndDiff(ctx, binding, source, base, payloads, observed, tight); !errors.Is(err, query.ErrDiffLimit) {
		t.Fatalf("cumulative input budget err=%v", err)
	}
}

func TestWorkspaceWatchReadObservedAndLocalDiffEndToEnd(t *testing.T) {
	root, meta := t.TempDir(), privateMetadataDir(t)
	ctx := context.Background()
	source := testChangeset(t, "watch-e2e-base")
	binding := Manifest{
		Base:          source,
		SparseVersion: 1,
		Sparse:        []model.Path{testPath(t, []byte("project"))},
		State:         Uncertain,
	}
	if err := Save(meta, binding); err != nil {
		t.Fatal(err)
	}
	limits := WatchLimits{Candidates: 4, CandidateBytes: 128, Queue: 8, Entries: 64, Bytes: 8192, Depth: 4, Descriptors: 4, Attempts: 12, Duration: time.Second}
	w, err := OpenWatch(root, meta, limits, &injectedBarrier{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()

	if err := os.MkdirAll(filepath.Join(root, "project"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "ignored"), 0755); err != nil {
		t.Fatal(err)
	}

	baseFiles := []ObservedFile{
		statusFile(t, "ignored/skip.txt", model.SetRegular, []byte("base ignored\n")),
		statusFile(t, "project/bin.dat", model.SetRegular, []byte{'x', 0, 'y'}),
		statusFile(t, "project/delete.txt", model.SetRegular, []byte("delete me\n")),
		statusFile(t, "project/link", model.SetSymlink, []byte("old-target")),
		statusFile(t, "project/mode.sh", model.SetRegular, []byte("echo ok\n")),
		statusFile(t, "project/oldname.txt", model.SetRegular, []byte("rename me\n")),
	}
	for _, bf := range baseFiles {
		full := filepath.Join(root, string(bf.Path.Bytes()))
		if bf.Tag == model.SetSymlink {
			if err := os.Symlink(string(bf.Payload), full); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(full, bf.Payload, 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Mutate workspace: outside-sparse edit + watch loss + mode-only + binary + delete + rename + symlink edit.
	watchFile(t, filepath.Join(root, "ignored", "skip.txt"), "changed ignored\n")
	if err := w.Observe([]WatchEvent{
		{Kind: WatchLoss},
		{Kind: WatchPath, Path: []byte("ignored/skip.txt")},
		{Kind: WatchPath, Path: []byte("project/mode.sh")},
	}); err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if err := os.Chmod(filepath.Join(root, "project", "mode.sh"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "project", "bin.dat"), []byte{'x', 0, 'z'}, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "project", "delete.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "project", "oldname.txt"), filepath.Join(root, "project", "newname.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "project", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("new-target", filepath.Join(root, "project", "link")); err != nil {
		t.Fatal(err)
	}

	scan := watchScan(t, w)
	observed, err := ReadObservedFiles(ctx, root, binding, scan.Entries, statusBudget())
	if err != nil {
		t.Fatalf("ReadObservedFiles: %v", err)
	}
	for _, obs := range observed {
		if string(obs.Path.Bytes()) == "ignored/skip.txt" {
			t.Fatalf("ReadObservedFiles should ignore unselected path")
		}
	}

	report, err := CompareStatusAndDiff(ctx, binding, source, statusBase(t, baseFiles), statusPayloads(t, baseFiles), observed, localDiffBudget())
	if err != nil {
		t.Fatalf("CompareStatusAndDiff: %v", err)
	}
	if len(report.Renames) != 1 || string(report.Renames[0].From.Bytes()) != "project/oldname.txt" || string(report.Renames[0].To.Bytes()) != "project/newname.txt" {
		t.Fatalf("renames=%+v", report.Renames)
	}

	byPath := make(map[string]LocalFileDiff, len(report.LocalDiffs))
	for _, ld := range report.LocalDiffs {
		byPath[string(ld.Delta.Path.Bytes())] = ld
	}
	if _, leaked := byPath["ignored/skip.txt"]; leaked {
		t.Fatalf("ignored path leaked into report")
	}
	if d := byPath["project/mode.sh"]; !d.ModeChanged || d.ContentChanged || d.Binary {
		t.Fatalf("mode.sh=%+v", d)
	}
	if d := byPath["project/bin.dat"]; !d.Binary || !d.ContentChanged || d.Text != nil {
		t.Fatalf("bin.dat=%+v", d)
	}
	if d := byPath["project/delete.txt"]; !d.ContentChanged || d.Binary || d.Text == nil {
		t.Fatalf("delete.txt=%+v", d)
	}
	if d := byPath["project/newname.txt"]; d.RenameFrom == nil || string(d.RenameFrom.Bytes()) != "project/oldname.txt" || d.ContentChanged {
		t.Fatalf("newname.txt=%+v", d)
	}
	if d := byPath["project/link"]; !d.Binary || !d.ContentChanged || d.Text != nil {
		t.Fatalf("link=%+v", d)
	}
}

func TestLocalDiffCrossKindRenameAndLineNulAndBudgets(t *testing.T) {
	ctx := context.Background()
	source := testChangeset(t, "cross-kind-and-budgets")
	binding := Manifest{Base: source, SparseVersion: 1, SparseAll: true, State: Uncertain}

	// 1. Cross-kind regular <-> symlink with identical canonical BlobID bytes
	// must NOT pair as renames or mark regular destinations Binary.
	same := []byte("shared-target-body\n")
	baseRegOnly := []ObservedFile{statusFile(t, "a-reg.txt", model.SetRegular, same)}
	obsSymOnly := []ObservedFile{statusFile(t, "b-sym", model.SetSymlink, same)}
	if rep, err := CompareStatusAndDiff(ctx, binding, source, statusBase(t, baseRegOnly), statusPayloads(t, baseRegOnly), obsSymOnly, localDiffBudget()); err != nil || len(rep.Renames) != 0 {
		t.Fatalf("expected 0 reg->sym renames, got rep=%+v err=%v", rep, err)
	}
	baseSymOnly := []ObservedFile{statusFile(t, "a-sym", model.SetSymlink, same)}
	obsRegOnly := []ObservedFile{statusFile(t, "b-reg.txt", model.SetRegular, same)}
	reportCross, err := CompareStatusAndDiff(ctx, binding, source, statusBase(t, baseSymOnly), statusPayloads(t, baseSymOnly), obsRegOnly, localDiffBudget())
	if err != nil {
		t.Fatalf("cross-kind CompareStatusAndDiff: %v", err)
	}
	if len(reportCross.Renames) != 0 {
		t.Fatalf("expected 0 sym->reg renames, got %+v", reportCross.Renames)
	}
	for _, ld := range reportCross.LocalDiffs {
		if string(ld.Delta.Path.Bytes()) == "b-reg.txt" && (ld.Binary || ld.RenameFrom != nil || !ld.ContentChanged || ld.Text == nil) {
			t.Fatalf("b-reg.txt misclassified: %+v", ld)
		}
	}

	// 2. Binary detection must see NUL even when Lines=1 trips before the NUL byte.
	obsNul := []ObservedFile{statusFile(t, "nul.dat", model.SetRegular, []byte("x\ny\n\x00"))}
	tightLines := localDiffBudget()
	tightLines.Text.Lines = 1
	tightLines.Text.Context = 1
	repNul, err := CompareStatusAndDiff(ctx, binding, source, nil, nil, obsNul, tightLines)
	if err != nil || len(repNul.LocalDiffs) != 1 || !repNul.LocalDiffs[0].Binary || repNul.LocalDiffs[0].Text != nil {
		t.Fatalf("NUL with Lines=1 failed: rep=%+v err=%v", repNul, err)
	}

	// 3. Exact OutputBytes exhaustion on file 1 still allows subsequent binary file 2.
	bFirst := []ObservedFile{statusFile(t, "1-text.txt", model.SetRegular, []byte("a\n"))}
	obsFirst := []ObservedFile{
		statusFile(t, "1-text.txt", model.SetRegular, []byte("b\n")),
		statusFile(t, "2-bin.dat", model.SetRegular, []byte{0x01, 0x00, 0x02}),
	}
	repMeasure, err := CompareStatusAndDiff(ctx, binding, source, statusBase(t, bFirst), statusPayloads(t, bFirst), obsFirst[:1], localDiffBudget())
	if err != nil || len(repMeasure.LocalDiffs) != 1 || repMeasure.LocalDiffs[0].Text == nil {
		t.Fatalf("measure diff: %+v err=%v", repMeasure, err)
	}
	exactOutBudget := localDiffBudget()
	exactOutBudget.Text.OutputBytes = uint64(len(repMeasure.LocalDiffs[0].Text.Hunk))
	repExactOut, err := CompareStatusAndDiff(ctx, binding, source, statusBase(t, bFirst), statusPayloads(t, bFirst), obsFirst, exactOutBudget)
	if err != nil || len(repExactOut.LocalDiffs) != 2 || !repExactOut.LocalDiffs[1].Binary {
		t.Fatalf("binary after exact OutputBytes exhaustion failed: rep=%+v err=%v", repExactOut, err)
	}

	// 4. Cumulative Lines budget decrements across multiple text files.
	twoBase := []ObservedFile{
		statusFile(t, "f1.txt", model.SetRegular, []byte("a1\n")),
		statusFile(t, "f2.txt", model.SetRegular, []byte("b1\n")),
	}
	twoObs := []ObservedFile{
		statusFile(t, "f1.txt", model.SetRegular, []byte("a2\n")),
		statusFile(t, "f2.txt", model.SetRegular, []byte("b2\n")),
	}
	cumLines := localDiffBudget()
	cumLines.Text.Lines = 3
	cumLines.Text.Context = 1
	if _, err := CompareStatusAndDiff(ctx, binding, source, statusBase(t, twoBase), statusPayloads(t, twoBase), twoObs, cumLines); !errors.Is(err, query.ErrDiffLimit) {
		t.Fatalf("expected cumulative Lines ErrDiffLimit (3 < 4), got %v", err)
	}
	cumLines.Text.Lines = 4
	if _, err := CompareStatusAndDiff(ctx, binding, source, statusBase(t, twoBase), statusPayloads(t, twoBase), twoObs, cumLines); err != nil {
		t.Fatalf("expected exact cumulative Lines=4 pass, got %v", err)
	}

	// 5. Unpaired deletion larger than remaining InputBytes fails with ErrDiffLimit
	// before hashing the deleted base payload (even if mismatched).
	bigDelBase := []ObservedFile{statusFile(t, "big.txt", model.SetRegular, bytes.Repeat([]byte("z"), 1024))}
	smallInBudget := localDiffBudget()
	smallInBudget.Text.InputBytes = 1
	corruptPayloads := statusPayloads(t, bigDelBase)
	for k := range corruptPayloads {
		corruptPayloads[k] = bytes.Repeat([]byte("x"), 1024)
	}
	if _, err := CompareStatusAndDiff(ctx, binding, source, statusBase(t, bigDelBase), corruptPayloads, nil, smallInBudget); !errors.Is(err, query.ErrDiffLimit) {
		t.Fatalf("expected ErrDiffLimit before hashing oversized deletion, got %v", err)
	}

	// 6. Empty regular-file addition/deletion (need=0, needLines=0) succeeds
	// regardless of path sort order after earlier files exhaust InputBytes/OutputBytes/Lines.
	emptyAfterBase := []ObservedFile{statusFile(t, "1-full.txt", model.SetRegular, []byte("aa\n"))}
	emptyAfterObs := []ObservedFile{
		statusFile(t, "1-full.txt", model.SetRegular, []byte("bb\n")),
		statusFile(t, "2-empty.txt", model.SetRegular, nil),
	}
	exactEmptyOut := localDiffBudget()
	exactEmptyOut.Text.InputBytes = uint64(len(emptyAfterBase[0].Payload) + len(emptyAfterObs[0].Payload))
	exactEmptyOut.Text.Lines = 2
	exactEmptyOut.Text.Context = 1
	mRep, err := CompareStatusAndDiff(ctx, binding, source, statusBase(t, emptyAfterBase), statusPayloads(t, emptyAfterBase), emptyAfterObs[:1], localDiffBudget())
	if err != nil || len(mRep.LocalDiffs) != 1 || mRep.LocalDiffs[0].Text == nil {
		t.Fatalf("measure empty-after: %+v err=%v", mRep, err)
	}
	exactEmptyOut.Text.OutputBytes = uint64(len(mRep.LocalDiffs[0].Text.Hunk))
	if rep, err := CompareStatusAndDiff(ctx, binding, source, statusBase(t, emptyAfterBase), statusPayloads(t, emptyAfterBase), emptyAfterObs, exactEmptyOut); err != nil || len(rep.LocalDiffs) != 2 {
		t.Fatalf("empty file after exhausted budget failed: rep=%+v err=%v", rep, err)
	}
}

func TestReadObservedFilesNoFollowMissingAndBounds(t *testing.T) {
	ctx := context.Background()
	source := testChangeset(t, "read-observed-safety")
	binding := Manifest{
		Base:          source,
		SparseVersion: 1,
		Sparse:        []model.Path{testPath(t, []byte("project"))},
		State:         Uncertain,
	}

	// 1. Intermediate in-root symlink directory must be rejected (ErrStatusInput).
	rootSym := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rootSym, "outside"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootSym, "outside", "secret.txt"), []byte("secret"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("outside", filepath.Join(rootSym, "outside", "nested-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("outside", filepath.Join(rootSym, "project")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadObservedFiles(ctx, rootSym, binding, []WatchEntry{{Path: testPath(t, []byte("project/secret.txt"))}}, statusBudget()); !errors.Is(err, ErrStatusInput) {
		t.Fatalf("intermediate in-root symlink dir regular read err=%v, want ErrStatusInput", err)
	}
	if _, err := ReadObservedFiles(ctx, rootSym, binding, []WatchEntry{{Path: testPath(t, []byte("project/nested-link"))}}, statusBudget()); !errors.Is(err, ErrStatusInput) {
		t.Fatalf("intermediate in-root symlink dir symlink read err=%v, want ErrStatusInput", err)
	}

	// 2. Vanished / concurrently renamed entry must NOT be skipped silently.
	rootMissing := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rootMissing, "project"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadObservedFiles(ctx, rootMissing, binding, []WatchEntry{{Path: testPath(t, []byte("project/renamed-away.txt"))}}, statusBudget()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing scanned entry err=%v, want os.ErrNotExist", err)
	}

	// 3. Entry count and PathBytes bounds reject excessive 0-byte selected files.
	rootBounds := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rootBounds, "project"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(rootBounds, "project", name), nil, 0644); err != nil {
			t.Fatal(err)
		}
	}
	entries := []WatchEntry{
		{Path: testPath(t, []byte("project/a"))},
		{Path: testPath(t, []byte("project/b"))},
	}
	tightEntries := StatusBudget{Entries: 1, PathBytes: 1024, PayloadBytes: 1024, Changes: 1}
	if _, err := ReadObservedFiles(ctx, rootBounds, binding, entries, tightEntries); !errors.Is(err, ErrStatusLimit) {
		t.Fatalf("expected ErrStatusLimit on entry cap, got %v", err)
	}
	tightPathBytes := StatusBudget{Entries: 10, PathBytes: 10, PayloadBytes: 1024, Changes: 10}
	if _, err := ReadObservedFiles(ctx, rootBounds, binding, entries, tightPathBytes); !errors.Is(err, ErrStatusLimit) {
		t.Fatalf("expected ErrStatusLimit on path bytes cap, got %v", err)
	}
	unselected := []WatchEntry{
		{Path: testPath(t, []byte("ignored/one")), Mode: 0},
		{Path: testPath(t, []byte("ignored/two")), Mode: 0},
	}
	if _, err := ReadObservedFiles(ctx, rootBounds, binding, unselected, tightEntries); !errors.Is(err, ErrStatusLimit) {
		t.Fatalf("expected ErrStatusLimit charging unselected entries, got %v", err)
	}
	if _, err := ReadObservedFiles(ctx, rootBounds, binding, unselected, tightPathBytes); !errors.Is(err, ErrStatusLimit) {
		t.Fatalf("expected ErrStatusLimit charging unselected path bytes, got %v", err)
	}

	// 4. Non-directory WatchEntry replaced by an on-disk directory must fail (ErrStatusInput).
	rootDirSwap := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rootDirSwap, "project", "mutated"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadObservedFiles(ctx, rootDirSwap, binding, []WatchEntry{{Path: testPath(t, []byte("project/mutated")), Mode: 0}}, statusBudget()); !errors.Is(err, ErrStatusInput) {
		t.Fatalf("file-to-dir mutation err=%v, want ErrStatusInput", err)
	}

	// 5. Stale symlink replaced by regular/dir before Readlink returns ErrStatusInput (mapped EINVAL).
	if err := os.WriteFile(filepath.Join(rootDirSwap, "project", "not-a-link"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	dirRoot, err := os.OpenRoot(filepath.Join(rootDirSwap, "project"))
	if err != nil {
		t.Fatal(err)
	}
	defer dirRoot.Close()
	if _, err := readlinkRootBounded(dirRoot, "not-a-link", 1024); !errors.Is(err, ErrStatusInput) {
		t.Fatalf("readlink on non-symlink err=%v, want ErrStatusInput", err)
	}

	// 6. Symlink workspace root itself is rejected; duplicate WatchEntry paths are rejected;
	// symlink target exceeding PayloadBytes returns ErrStatusLimit.
	symRoot := filepath.Join(t.TempDir(), "root-link")
	if err := os.Symlink(rootBounds, symRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadObservedFiles(ctx, symRoot, binding, entries[:1], statusBudget()); !errors.Is(err, ErrStatusInput) {
		t.Fatalf("symlink root err=%v, want ErrStatusInput", err)
	}
	if _, err := ReadObservedFiles(ctx, rootBounds, binding, []WatchEntry{entries[0], entries[0]}, statusBudget()); !errors.Is(err, ErrStatusInput) {
		t.Fatalf("duplicate WatchEntry err=%v, want ErrStatusInput", err)
	}
	if err := os.Symlink("long-target-name", filepath.Join(rootBounds, "project", "big-link")); err != nil {
		t.Fatal(err)
	}
	tightLinkPayload := StatusBudget{Entries: 8, PathBytes: 1024, PayloadBytes: 4, Changes: 8}
	if _, err := ReadObservedFiles(ctx, rootBounds, binding, []WatchEntry{{Path: testPath(t, []byte("project/big-link"))}}, tightLinkPayload); !errors.Is(err, ErrStatusLimit) {
		t.Fatalf("oversized symlink payload err=%v, want ErrStatusLimit", err)
	}
}

func TestCanonicalStatusAndDiffComplete(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{11}
	encodeBlob := func(raw []byte) (model.BlobID, []byte) {
		id, err := model.HashBlob(ctx, uint64(len(raw)), bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := model.EncodeBlob(ctx, &buf, uint64(len(raw)), bytes.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
		return id, buf.Bytes()
	}
	makeSource := func(input model.ChangesetInput) derived.TreeSourceFrame {
		v, err := model.NewChangeset(input)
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

	baseFiles := []ObservedFile{
		statusFile(t, "outside/skip.txt", model.SetRegular, []byte("outside\n")),
		statusFile(t, "project/bin.dat", model.SetRegular, []byte{0x00, 0x10}),
		statusFile(t, "project/del.txt", model.SetRegular, []byte("gone\n")),
		statusFile(t, "project/edit.txt", model.SetRegular, []byte("a\nb\n")),
		statusFile(t, "project/mode.sh", model.SetRegular, []byte("echo 1\n")),
		statusFile(t, "project/move-src.txt", model.SetRegular, []byte("same-rename-body\n")),
	}
	rows := statusBase(t, baseFiles)
	blobs := make(map[model.BlobID][]byte, len(baseFiles))
	for _, bf := range baseFiles {
		id, frame := encodeBlob(bf.Payload)
		blobs[id] = frame
	}
	root := makeSource(model.ChangesetInput{RepoID: repo, Operations: rows[:3]})
	head := makeSource(model.ChangesetInput{RepoID: repo, Parents: []model.ChangesetID{root.ID}, Operations: rows[3:]})
	sources := []derived.TreeSourceFrame{root, head}

	graph := derived.TreeGraphBudget{Visits: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, ContextBytes: 64 << 20}
	objects := derived.TreeObjectGraphBudget{Graph: graph, BlobBytes: 1 << 20}
	step := derived.TreeCheckedWriteBudget{Parent: objects, Candidate: objects, Rewrite: derived.TreeChangesetBudget{Rewrite: derived.TreeRewriteBudget{Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes, WriteBytes: 4096 * derived.MaxTreePageBytes}, Operations: 4096, InputBytes: model.MaxChangesetPayload}}
	budget := CanonicalLocalDiffBudget{
		Replay:   derived.TreeReplayBudget{Sources: 4, SourceBytes: model.MaxChangesetPayload + 88, Pages: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, Step: step},
		Snapshot: derived.TreeEntriesBudget{Graph: graph, Entries: 16, PathBytes: 1024},
		Compare:  localDiffBudget(),
	}
	binding := Manifest{Base: head.ID, SparseVersion: 1, Sparse: []model.Path{testPath(t, []byte("project"))}, State: Uncertain}
	observed := []ObservedFile{
		statusFile(t, "outside/skip.txt", model.SetRegular, []byte("ignored-edit\n")),
		statusFile(t, "project/bin.dat", model.SetRegular, []byte{0x00, 0x20}),
		statusFile(t, "project/edit.txt", model.SetRegular, []byte("a\nb2\n")),
		statusFile(t, "project/mode.sh", model.SetExecutable, []byte("echo 1\n")),
		statusFile(t, "project/move-dst.txt", model.SetExecutable, []byte("same-rename-body\n")),
	}
	report, usage, err := CompareCanonicalStatusAndDiff(ctx, repo, binding, sources, blobs, observed, budget)
	if err != nil {
		t.Fatalf("CompareCanonicalStatusAndDiff: %v", err)
	}
	if usage.Replay.Sources != 2 || usage.Snapshot.Visits == 0 || len(report.Renames) != 1 || string(report.Renames[0].From.Bytes()) != "project/move-src.txt" || !report.Renames[0].ModeChanged {
		t.Fatalf("unexpected canonical report=%+v usage=%+v", report, usage)
	}
	byPath := make(map[string]LocalFileDiff, len(report.LocalDiffs))
	for _, ld := range report.LocalDiffs {
		byPath[string(ld.Delta.Path.Bytes())] = ld
	}
	if !byPath["project/bin.dat"].Binary || !byPath["project/mode.sh"].ModeChanged || byPath["project/mode.sh"].ContentChanged || byPath["project/edit.txt"].Text == nil || byPath["project/del.txt"].Text == nil || byPath["project/move-dst.txt"].RenameFrom == nil {
		t.Fatalf("missing canonical local diff details: %+v", byPath)
	}

	// Upfront text budget rejection must happen before replay work.
	badText := budget
	badText.Compare.Text.InputBytes = 0
	if _, u, err := CompareCanonicalStatusAndDiff(ctx, repo, binding, sources, blobs, observed, badText); !errors.Is(err, query.ErrDiffLimit) || u.Replay.Sources != 0 {
		t.Fatalf("expected early ErrDiffLimit with zero replay usage, got u=%+v err=%v", u, err)
	}

	// Missing and corrupt canonical base blob frames fail closed.
	delID, _ := rows[2].Target()
	missingBlobs := make(map[model.BlobID][]byte, len(blobs))
	for k, v := range blobs {
		if k != delID {
			missingBlobs[k] = v
		}
	}
	if _, _, err := CompareCanonicalStatusAndDiff(ctx, repo, binding, sources, missingBlobs, observed, budget); err == nil {
		t.Fatalf("expected error on missing canonical base blob")
	}
	corruptBlobs := make(map[model.BlobID][]byte, len(blobs))
	for k, v := range blobs {
		corruptBlobs[k] = append([]byte(nil), v...)
	}
	corruptBlobs[delID][len(corruptBlobs[delID])-1] ^= 0xff
	if _, _, err := CompareCanonicalStatusAndDiff(ctx, repo, binding, sources, corruptBlobs, observed, budget); err == nil {
		t.Fatalf("expected error on corrupt canonical base blob frame")
	}

	// Exhausting InputBytes on a canonical base blob rejects with ErrDiffLimit after replay.
	tightIn := budget
	tightIn.Compare.Text.InputBytes = 1
	if _, u, err := CompareCanonicalStatusAndDiff(ctx, repo, binding, sources, blobs, observed, tightIn); !errors.Is(err, query.ErrDiffLimit) || u.Replay.Sources != 2 {
		t.Fatalf("expected ErrDiffLimit after replay, got u=%+v err=%v", u, err)
	}
}

func TestStatusIgnoredEventsBinaryAndModeOnlyEdgeCases(t *testing.T) {
	ctx := context.Background()
	source := testChangeset(t, "ignored-binary-mode-edges")
	binding := Manifest{
		Base:          source,
		SparseVersion: 1,
		Sparse:        []model.Path{testPath(t, []byte("project"))},
		State:         Clean, // Stale Clean / missed watcher event must never suppress disk comparison.
		DirtyPaths: []model.Path{
			testPath(t, []byte("outside/ignored")),
			testPath(t, []byte("project/reverted.txt")),
		},
	}
	baseFiles := []ObservedFile{
		statusFile(t, "outside/ignored", model.SetRegular, []byte("base-out\n")),
		statusFile(t, "project/bin-mode.dat", model.SetRegular, []byte{0x00, 0xaa, 0xbb}),
		statusFile(t, "project/empty-mode.sh", model.SetRegular, nil),
		statusFile(t, "project/reg-to-sym", model.SetRegular, []byte("same-target")),
		statusFile(t, "project/reverted.txt", model.SetRegular, []byte("unchanged\n")),
		statusFile(t, "project/unnotified.txt", model.SetRegular, []byte("before\n")),
	}
	observed := []ObservedFile{
		statusFile(t, "outside/ignored", model.SetRegular, []byte("edited-out\n")),
		statusFile(t, "project/bin-mode.dat", model.SetExecutable, []byte{0x00, 0xaa, 0xbb}),
		statusFile(t, "project/empty-mode.sh", model.SetExecutable, nil),
		statusFile(t, "project/reg-to-sym", model.SetSymlink, []byte("same-target")),
		statusFile(t, "project/reverted.txt", model.SetRegular, []byte("unchanged\n")),
		statusFile(t, "project/unnotified.txt", model.SetRegular, []byte("after\n")),
	}
	report, err := CompareStatusAndDiff(ctx, binding, source, statusBase(t, baseFiles), statusPayloads(t, baseFiles), observed, localDiffBudget())
	if err != nil {
		t.Fatalf("CompareStatusAndDiff: %v", err)
	}
	if len(report.Deltas) != 4 || len(report.LocalDiffs) != 4 {
		t.Fatalf("unexpected delta/diff counts: %+v", report)
	}
	byPath := make(map[string]LocalFileDiff, len(report.LocalDiffs))
	for _, ld := range report.LocalDiffs {
		byPath[string(ld.Delta.Path.Bytes())] = ld
	}
	if _, ok := byPath["outside/ignored"]; ok {
		t.Fatalf("unselected path leaked")
	}
	if _, ok := byPath["project/reverted.txt"]; ok {
		t.Fatalf("false dirty hint emitted spurious diff for unchanged file")
	}
	if d := byPath["project/bin-mode.dat"]; !d.Binary || !d.ModeChanged || d.ContentChanged || d.Text != nil {
		t.Fatalf("binary mode-only=%+v", d)
	}
	if d := byPath["project/empty-mode.sh"]; d.Binary || !d.ModeChanged || d.ContentChanged || d.Text != nil {
		t.Fatalf("empty mode-only=%+v", d)
	}
	if d := byPath["project/reg-to-sym"]; !d.Binary || !d.ModeChanged || d.ContentChanged || d.Text != nil {
		t.Fatalf("reg-to-sym same-bytes=%+v", d)
	}
	if d := byPath["project/unnotified.txt"]; d.Binary || d.ModeChanged || !d.ContentChanged || d.Text == nil {
		t.Fatalf("unnotified edit under Clean state=%+v", d)
	}
}
