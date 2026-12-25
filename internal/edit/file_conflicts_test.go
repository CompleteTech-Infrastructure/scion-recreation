package edit

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/changesets"
	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

func fileFixture(t *testing.T, mode model.OperationTag, content string) FileVersion {
	t.Helper()
	v, err := PresentFile(mode, []byte(content))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestWholeFileMergeDecisions(t *testing.T) {
	absent := AbsentFile()
	a := fileFixture(t, model.SetRegular, "a\r\n")
	b := fileFixture(t, model.SetRegular, "b\n")
	binary := fileFixture(t, model.SetRegular, "\x00\xff")
	link := fileFixture(t, model.SetSymlink, "../raw\xff")
	exec := fileFixture(t, model.SetExecutable, "a\r\n")
	for _, tc := range []struct {
		name                    string
		base, left, right, want FileVersion
		conflict                bool
	}{
		{"unchanged", a, a, a, a, false},
		{"one-side-edit", a, a, b, b, false},
		{"identical-edit", a, b, b, b, false},
		{"one-side-delete", a, a, absent, absent, false},
		{"both-delete", a, absent, absent, absent, false},
		{"one-side-add", absent, absent, binary, binary, false},
		{"identical-add", absent, link, link, link, false},
		{"mode-only", a, a, exec, exec, false},
		{"delete-modify", a, absent, b, FileVersion{}, true},
		{"distinct-add", absent, a, b, FileVersion{}, true},
		{"type-change", a, link, exec, FileVersion{}, true},
		{"mode-versus-bytes", a, exec, b, FileVersion{}, true},
		{"binary-versus-text", a, binary, b, FileVersion{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, swap := range []bool{false, true} {
				left, right := tc.left, tc.right
				if swap {
					left, right = right, left
				}
				got, c, err := MergeFileVersions(context.Background(), tc.base, left, right, 1024)
				if err != nil || got != tc.want || (c != nil) != tc.conflict {
					t.Fatalf("swap=%v result=%v conflict=%v err=%v", swap, got, c, err)
				}
				if c != nil && *c != (FileConflict{tc.base, left, right}) {
					t.Fatal("conflict rewrote exact side states")
				}
			}
		})
	}
}

func TestFileStatePresenceOwnershipAndBudgets(t *testing.T) {
	if _, err := PresentFile(model.SetRegular, nil); !errors.Is(err, ErrFileState) {
		t.Fatal("missing content accepted")
	}
	for _, mode := range []model.OperationTag{model.Delete, 255} {
		if _, err := PresentFile(mode, []byte{}); !errors.Is(err, ErrFileState) {
			t.Fatal("invalid present mode accepted")
		}
	}
	empty := fileFixture(t, model.SetRegular, "")
	content, present := empty.Content()
	if !present || content == nil || len(content) != 0 || empty.IsAbsent() || !AbsentFile().IsAbsent() {
		t.Fatal("empty and absent conflated")
	}
	got, c, err := MergeFileVersions(context.Background(), AbsentFile(), empty, AbsentFile(), 0)
	if err != nil || c != nil || got != empty {
		t.Fatal("zero budget rejected empty content")
	}
	input := []byte{0, 255}
	owned, err := PresentFile(model.SetSymlink, input)
	if err != nil {
		t.Fatal(err)
	}
	input[0] = 1
	out, _ := owned.Content()
	out[0] = 2
	again, _ := owned.Content()
	if !bytes.Equal(again, []byte{0, 255}) {
		t.Fatal("file value aliases caller bytes")
	}
	if mode, ok := owned.Mode(); !ok || mode != model.SetSymlink {
		t.Fatal("symlink mode changed")
	}
	for _, budget := range []uint64{5, 65 << 20} {
		got, c, err := MergeFileVersions(context.Background(), owned, owned, owned, budget)
		if !errors.Is(err, ErrFileBudget) || got != (FileVersion{}) || c != nil {
			t.Fatal("budget failure exposed a result")
		}
	}
	for i := 0; i < 3; i++ {
		states := []FileVersion{empty, empty, empty}
		states[i] = FileVersion{}
		got, c, err := MergeFileVersions(context.Background(), states[0], states[1], states[2], 0)
		if !errors.Is(err, ErrFileState) || got != (FileVersion{}) || c != nil {
			t.Fatal("missing side admitted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, c, err := MergeFileVersions(ctx, empty, empty, empty, 0); !errors.Is(err, context.Canceled) || got != (FileVersion{}) || c != nil {
		t.Fatal("cancellation exposed result")
	}
	if _, _, err := MergeFileVersions(nil, empty, empty, empty, 0); !errors.Is(err, ErrFileState) {
		t.Fatal("nil context accepted")
	}
}

func TestTextFileMergeComposition(t *testing.T) {
	regular := func(s string) FileVersion { return fileFixture(t, model.SetRegular, s) }
	executable := func(s string) FileVersion { return fileFixture(t, model.SetExecutable, s) }
	link := func(s string) FileVersion { return fileFixture(t, model.SetSymlink, s) }
	base := regular("a\nb\n")
	for _, tc := range []struct {
		name                    string
		base, left, right, want FileVersion
		conflict                bool
	}{
		{"disjoint-content", base, regular("A\nb\n"), regular("a\nB\n"), regular("A\nB\n"), false},
		{"mode-and-content", base, executable("a\nb\n"), regular("A\nb\n"), executable("A\nb\n"), false},
		{"same-mode-both-content", base, executable("A\nb\n"), executable("a\nB\n"), executable("A\nB\n"), false},
		{"mode-revert-and-content", executable("a\nb\n"), regular("a\nb\n"), executable("A\nb\n"), regular("A\nb\n"), false},
		{"empty-after-delete-lines", base, regular("b\n"), regular("a\n"), regular(""), false},
		{"raw-newline", regular("\xff\r\nb"), regular("\xff\r\nB"), executable("\xff\r\nb"), executable("\xff\r\nB"), false},
		{"identical", base, regular("x"), regular("x"), regular("x"), false},
		{"delete-modify", base, AbsentFile(), regular("A\nb\n"), FileVersion{}, true},
		{"distinct-additions", AbsentFile(), regular("a"), regular("b"), FileVersion{}, true},
		{"symlink-content", link("a\nb\n"), link("A\nb\n"), link("a\nB\n"), FileVersion{}, true},
		{"type-content", base, link("a\nb\n"), regular("A\nb\n"), FileVersion{}, true},
		{"overlap", base, regular("A\nb\n"), regular("Z\nb\n"), FileVersion{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, swap := range []bool{false, true} {
				left, right := tc.left, tc.right
				if swap {
					left, right = right, left
				}
				got, conflict, err := MergeTextFileVersions(context.Background(), tc.base, left, right, ThreeWayTextBudget{1024, 100, 10000, 100})
				if err != nil || got != tc.want || (conflict != nil) != tc.conflict {
					t.Fatal(got, conflict, err)
				}
				if conflict != nil && *conflict != (FileConflict{tc.base, left, right}) {
					t.Fatal("conflict lost exact states")
				}
			}
		})
	}
}

func TestTextFileMergeErrorsAndOpaqueFastPath(t *testing.T) {
	base := fileFixture(t, model.SetRegular, "a\nb\n")
	left := fileFixture(t, model.SetRegular, "A\nb\n")
	right := fileFixture(t, model.SetRegular, "a\nB\n")
	for _, tc := range []struct {
		budget ThreeWayTextBudget
		want   error
	}{
		{ThreeWayTextBudget{}, ErrTextLimit}, {ThreeWayTextBudget{11, 6, 8, 2}, ErrFileBudget},
		{ThreeWayTextBudget{12, 5, 8, 2}, ErrTextLimit}, {ThreeWayTextBudget{12, 6, 7, 2}, ErrTextLimit}, {ThreeWayTextBudget{12, 6, 8, 1}, ErrTextLimit},
	} {
		got, conflict, err := MergeTextFileVersions(context.Background(), base, left, right, tc.budget)
		if got.Validate() == nil || conflict != nil || !errors.Is(err, tc.want) {
			t.Fatal(tc, got, conflict, err)
		}
	}
	// Fast paths still admit all bytes but do not consume text work budgets.
	if got, conflict, err := MergeTextFileVersions(context.Background(), base, left, left, ThreeWayTextBudget{11, 1, 1, 1}); got.Validate() == nil || conflict != nil || !errors.Is(err, ErrFileBudget) {
		t.Fatal(got, conflict, err)
	}
	if got, conflict, err := MergeTextFileVersions(context.Background(), base, left, left, ThreeWayTextBudget{12, 1, 1, 1}); err != nil || conflict != nil || got != left {
		t.Fatal(got, conflict, err)
	}
	if got, conflict, err := MergeTextFileVersions(context.Background(), base, left, right, ThreeWayTextBudget{12, 6, 8, 2}); err != nil || conflict != nil || got != fileFixture(t, model.SetRegular, "A\nB\n") {
		t.Fatal(got, conflict, err)
	}
	for _, tc := range []struct {
		ctx  context.Context
		base FileVersion
		want error
	}{
		{nil, base, ErrFileState}, {context.Background(), FileVersion{}, ErrFileState},
	} {
		got, conflict, err := MergeTextFileVersions(tc.ctx, tc.base, left, right, ThreeWayTextBudget{100, 100, 100, 100})
		if got.Validate() == nil || conflict != nil || !errors.Is(err, tc.want) {
			t.Fatal(got, conflict, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, conflict, err := MergeTextFileVersions(ctx, base, left, right, ThreeWayTextBudget{100, 100, 100, 100}); got.Validate() == nil || conflict != nil || !errors.Is(err, context.Canceled) {
		t.Fatal(got, conflict, err)
	}
	a := fileFixture(t, model.SetRegular, "\x00")
	b := fileFixture(t, model.SetRegular, "\x00a")
	c := fileFixture(t, model.SetRegular, "\x00b")
	if got, conflict, err := MergeTextFileVersions(context.Background(), a, b, c, ThreeWayTextBudget{100, 100, 100, 100}); got.Validate() == nil || conflict != nil || !errors.Is(err, ErrTextInput) {
		t.Fatal(got, conflict, err)
	}
	// Unchanged/identical whole-file fast paths never parse or normalize bytes.
	if got, conflict, err := MergeTextFileVersions(context.Background(), a, b, b, ThreeWayTextBudget{100, 100, 100, 100}); err != nil || conflict != nil || got != b {
		t.Fatal(got, conflict, err)
	}
}

func TestCanonicalFileMergeStateMatrix(t *testing.T) {
	states := []FileVersion{AbsentFile(), fileFixture(t, model.SetRegular, ""), fileFixture(t, model.SetRegular, "a\x00"), fileFixture(t, model.SetExecutable, "a\x00"), fileFixture(t, model.SetSymlink, "../x")}
	for _, base := range states {
		for _, left := range states {
			for _, right := range states {
				versions := [3]FileVersion{base, left, right}
				var sides [3]CanonicalFileSide
				for i, v := range versions {
					if v.IsAbsent() {
						continue
					}
					content, _ := v.Content()
					mode, _ := v.Mode()
					ids, frames := canonicalMergeInputs(t, [3]string{string(content), "", ""})
					sides[i] = CanonicalFileSide{true, mode, ids[0], frames[0]}
				}
				want, conflict, err := MergeFileVersions(context.Background(), base, left, right, 100)
				if err != nil {
					t.Fatal(err)
				}
				got, gotConflict, err := MergeCanonicalFileVersions(context.Background(), sides, 100)
				if err != nil || got != want || (gotConflict == nil) != (conflict == nil) {
					t.Fatal(versions, got, gotConflict, err)
				}
				if conflict != nil && *conflict != *gotConflict {
					t.Fatal(gotConflict, conflict)
				}
			}
		}
	}
}

func TestCanonicalFileMergeRejectsUnverifiedStates(t *testing.T) {
	ids, frames := canonicalMergeInputs(t, [3]string{"a", "a", "a"})
	var sides [3]CanonicalFileSide
	for i := range sides {
		sides[i] = CanonicalFileSide{true, model.SetRegular, ids[i], frames[i]}
	}
	for i := range sides {
		for mode := 0; mode < 5; mode++ {
			bad := sides
			switch mode {
			case 0:
				bad[i].Frame = append([]byte(nil), frames[i]...)
				bad[i].Frame[len(bad[i].Frame)-1] ^= 1
			case 1:
				bad[i].Frame = frames[i][:len(frames[i])-1]
			case 2:
				bad[i].ID = model.BlobID{}
			case 3:
				bad[i].Mode = model.Delete
			case 4:
				bad[i].Present = false
			}
			got, conflict, err := MergeCanonicalFileVersions(context.Background(), bad, 100)
			if err == nil || got != (FileVersion{}) || conflict != nil {
				t.Fatal(i, mode, got, conflict, err)
			}
		}
	}
	if got, conflict, err := MergeCanonicalFileVersions(context.Background(), sides, 2); err != ErrFileBudget || got != (FileVersion{}) || conflict != nil {
		t.Fatal(got, conflict, err)
	}
	if got, conflict, err := MergeCanonicalFileVersions(context.Background(), sides, 3); err != nil || conflict != nil || got != fileFixture(t, model.SetRegular, "a") {
		t.Fatal(got, conflict, err)
	}
	emptyIDs, emptyFrames := canonicalMergeInputs(t, [3]string{"", "", ""})
	empty := [3]CanonicalFileSide{{}, {true, model.SetRegular, emptyIDs[1], emptyFrames[1]}, {}}
	if got, conflict, err := MergeCanonicalFileVersions(context.Background(), empty, 0); err != nil || conflict != nil || got.IsAbsent() || got != fileFixture(t, model.SetRegular, "") {
		t.Fatal("present-empty became absent", got, conflict, err)
	}
	empty[0].Frame = []byte{}
	if got, conflict, err := MergeCanonicalFileVersions(context.Background(), empty, 0); err != ErrFileState || got != (FileVersion{}) || conflict != nil {
		t.Fatal(got, conflict, err)
	}
	if got, conflict, err := MergeCanonicalFileVersions(nil, sides, 100); err != ErrFileState || got != (FileVersion{}) || conflict != nil {
		t.Fatal(got, conflict, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, conflict, err := MergeCanonicalFileVersions(ctx, sides, 100); err != context.Canceled || got != (FileVersion{}) || conflict != nil {
		t.Fatal(got, conflict, err)
	}
}

func TestCanonicalTextFileMergeParity(t *testing.T) {
	reg := func(s string) FileVersion { return fileFixture(t, model.SetRegular, s) }
	exec := func(s string) FileVersion { return fileFixture(t, model.SetExecutable, s) }
	link := func(s string) FileVersion { return fileFixture(t, model.SetSymlink, s) }
	for _, v := range [][3]FileVersion{
		{reg("a\nb\nc\n"), exec("A\nb\nc\n"), reg("a\nb\nC\n")},
		{reg("a"), reg("b"), reg("c")}, {reg("a"), AbsentFile(), reg("b")},
		{AbsentFile(), reg("a"), reg("b")}, {reg("a"), link("a"), reg("b")},
		{link("a"), link("b"), link("c")}, {AbsentFile(), reg(""), AbsentFile()},
		{reg("a\x00"), reg("a\x00"), exec("b\x00")},
		{reg("a\x00"), reg("b\x00"), reg("c\x00")},
		{reg("\xff\r\na"), reg("\xff\r\nA"), exec("\xff\r\na")},
	} {
		var sides [3]CanonicalFileSide
		for i, version := range v {
			if version.IsAbsent() {
				continue
			}
			content, _ := version.Content()
			mode, _ := version.Mode()
			ids, frames := canonicalMergeInputs(t, [3]string{string(content), "", ""})
			sides[i] = CanonicalFileSide{true, mode, ids[0], frames[0]}
		}
		budget := ThreeWayTextBudget{1024, 100, 1000, 100}
		want, conflict, wantErr := MergeTextFileVersions(context.Background(), v[0], v[1], v[2], budget)
		got, gotConflict, err := MergeCanonicalTextFileVersions(context.Background(), sides, budget)
		if !errors.Is(err, wantErr) || got != want || (gotConflict == nil) != (conflict == nil) {
			t.Fatal(v, got, gotConflict, err, wantErr)
		}
		if conflict != nil && *conflict != *gotConflict {
			t.Fatal(conflict, gotConflict)
		}
	}
}

func TestCanonicalTextFileMergeVerificationAndAdmission(t *testing.T) {
	ids, frames := canonicalMergeInputs(t, [3]string{"a", "a", "a"})
	var sides [3]CanonicalFileSide
	for i := range sides {
		sides[i] = CanonicalFileSide{true, model.SetRegular, ids[i], frames[i]}
	}
	for i := range sides {
		bad := sides
		bad[i].Frame = append([]byte(nil), frames[i]...)
		bad[i].Frame[len(bad[i].Frame)-1] ^= 1
		got, conflict, err := MergeCanonicalTextFileVersions(context.Background(), bad, ThreeWayTextBudget{3, 1, 1, 1})
		if err == nil || got != (FileVersion{}) || conflict != nil {
			t.Fatal(i, got, conflict, err)
		}
	}
	for _, budget := range []ThreeWayTextBudget{{}, {3, 0, 1, 1}, {3, 1, 4000001, 1}, {65 << 20, 1, 1, 1}} {
		got, conflict, err := MergeCanonicalTextFileVersions(context.Background(), sides, budget)
		if err != ErrTextLimit || got != (FileVersion{}) || conflict != nil {
			t.Fatal(got, conflict, err)
		}
	}
	if got, conflict, err := MergeCanonicalTextFileVersions(context.Background(), sides, ThreeWayTextBudget{2, 1, 1, 1}); err != ErrFileBudget || got != (FileVersion{}) || conflict != nil {
		t.Fatal(got, conflict, err)
	}
	// Three input lines exceed Lines=1, but verified whole-file equality needs
	// no text analysis; work admission is intentionally not consumed here.
	if got, conflict, err := MergeCanonicalTextFileVersions(context.Background(), sides, ThreeWayTextBudget{3, 1, 1, 1}); err != nil || conflict != nil || got != fileFixture(t, model.SetRegular, "a") {
		t.Fatal(got, conflict, err)
	}
	if got, conflict, err := MergeCanonicalTextFileVersions(nil, sides, ThreeWayTextBudget{3, 1, 1, 1}); err != ErrFileState || got != (FileVersion{}) || conflict != nil {
		t.Fatal(got, conflict, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, conflict, err := MergeCanonicalTextFileVersions(ctx, sides, ThreeWayTextBudget{3, 1, 1, 1}); err != context.Canceled || got != (FileVersion{}) || conflict != nil {
		t.Fatal(got, conflict, err)
	}
}

func TestPrepareFileOperationCanonicalRoundTrip(t *testing.T) {
	path, err := model.NewPath([]byte("dir/\xff"))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []model.OperationTag{model.SetRegular, model.SetExecutable, model.SetSymlink} {
		for _, content := range []string{"", "a\x00b", "\xff\r\na", "../target"} {
			version := fileFixture(t, mode, content)
			got, err := PrepareFileOperation(context.Background(), path, version, uint64(len(content)))
			if err != nil || got.Operation.Path() != path || got.Operation.Tag() != mode || len(got.BlobFrame) != len(content)+22 {
				t.Fatal(got, err)
			}
			id, present := got.Operation.Target()
			if !present {
				t.Fatal("SET target missing")
			}
			var decoded bytes.Buffer
			n, err := model.DecodeBlob(context.Background(), bytes.NewReader(got.BlobFrame), id, &decoded, uint64(len(content)))
			if err != nil || n != uint64(len(content)) || decoded.String() != content {
				t.Fatal(n, err)
			}
			again, err := PrepareFileOperation(context.Background(), path, version, uint64(len(content)))
			if err != nil || again.Operation != got.Operation || !bytes.Equal(again.BlobFrame, got.BlobFrame) {
				t.Fatal("not deterministic", err)
			}
			got.BlobFrame[0] ^= 1
			original, _ := version.Content()
			if string(original) != content || again.BlobFrame[0] == got.BlobFrame[0] {
				t.Fatal("frame aliases immutable input or another output")
			}
		}
	}
	deleted, err := PrepareFileOperation(context.Background(), path, AbsentFile(), 0)
	if err != nil || deleted.Operation.Path() != path || deleted.Operation.Tag() != model.Delete || deleted.BlobFrame != nil {
		t.Fatal(deleted, err)
	}
	if _, ok := deleted.Operation.Target(); ok {
		t.Fatal("DELETE carried target")
	}
}

func TestPrepareFileOperationRejectsBeforeOutput(t *testing.T) {
	path, err := model.NewPath([]byte("file"))
	if err != nil {
		t.Fatal(err)
	}
	version := fileFixture(t, model.SetRegular, "abc")
	for _, tc := range []struct {
		path    model.Path
		version FileVersion
		limit   uint64
		want    error
	}{
		{path, version, 2, ErrFileBudget}, {path, version, 65 << 20, ErrFileBudget},
		{model.Path{}, version, 3, ErrFileState}, {path, FileVersion{}, 3, ErrFileState},
	} {
		got, err := PrepareFileOperation(context.Background(), tc.path, tc.version, tc.limit)
		if err != tc.want || got.Operation != (model.Operation{}) || got.BlobFrame != nil {
			t.Fatal(got, err)
		}
	}
	if got, err := PrepareFileOperation(nil, path, version, 3); err != ErrFileState || got.Operation != (model.Operation{}) || got.BlobFrame != nil {
		t.Fatal(got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := PrepareFileOperation(ctx, path, version, 3); err != context.Canceled || got.Operation != (model.Operation{}) || got.BlobFrame != nil {
		t.Fatal(got, err)
	}
}

func TestPrepareFileOperationsSharedAdmissionAndOwnership(t *testing.T) {
	var entries []ResolvedFileEntry
	for i, state := range []FileVersion{AbsentFile(), fileFixture(t, model.SetRegular, ""), fileFixture(t, model.SetExecutable, "ab"), fileFixture(t, model.SetSymlink, "ab")} {
		path, err := model.NewPath([]byte{byte('a' + i)})
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, ResolvedFileEntry{path, state})
	}
	budget := FilePreparationBudget{4, 4, 4, 70} // 3 headers + two 2-byte payloads.
	got, err := PrepareFileOperations(context.Background(), entries, budget)
	if err != nil || len(got) != 4 {
		t.Fatal(got, err)
	}
	for i, entry := range entries {
		want, err := PrepareFileOperation(context.Background(), entry.Path, entry.Version, uint64(len(entry.Version.content)))
		if err != nil || got[i].Operation != want.Operation || !bytes.Equal(got[i].BlobFrame, want.BlobFrame) {
			t.Fatal(i, got[i], want, err)
		}
	}
	if got[0].BlobFrame != nil || len(got[1].BlobFrame) != 22 {
		t.Fatal("absence/empty conflated")
	}
	left, _ := got[2].Operation.Target()
	right, _ := got[3].Operation.Target()
	if left != right || got[2].Operation.Tag() == got[3].Operation.Tag() {
		t.Fatal("identity/mode mismatch")
	}
	got[2].BlobFrame[0] ^= 1
	if got[2].BlobFrame[0] == got[3].BlobFrame[0] {
		t.Fatal("duplicate content shares mutable frame")
	}
	for _, b := range []FilePreparationBudget{{3, 4, 4, 70}, {4, 3, 4, 70}, {4, 4, 3, 70}, {4, 4, 4, 69}} {
		if out, err := PrepareFileOperations(context.Background(), entries, b); err != ErrFileBudget || out != nil {
			t.Fatal(b, out, err)
		}
	}
	if out, err := PrepareFileOperations(context.Background(), entries[:1], FilePreparationBudget{1, 1, 0, 0}); err != nil || len(out) != 1 || out[0].BlobFrame != nil {
		t.Fatal(out, err)
	}
	if out, err := PrepareFileOperations(context.Background(), nil, FilePreparationBudget{1, 1, 0, 0}); err != nil || out != nil {
		t.Fatal(out, err)
	}
	for _, bad := range [][]ResolvedFileEntry{{entries[0], entries[0]}, {entries[1], entries[0]}, {entries[0], {entries[1].Path, FileVersion{}}}, {{model.Path{}, AbsentFile()}}} {
		if out, err := PrepareFileOperations(context.Background(), bad, budget); err != ErrFileState || out != nil {
			t.Fatal(out, err)
		}
	}
	if out, err := PrepareFileOperations(nil, entries, budget); err != ErrFileState || out != nil {
		t.Fatal(out, err)
	}
}

// Cancel after the first complete candidate has been appended; a second entry
// context check must discard it. The threshold is discovered via a baseline
// one-entry call, avoiding dependence on codec check counts.
type preparationCancelContext struct {
	context.Context
	calls, cancelAt int
}

func (c *preparationCancelContext) Err() error {
	c.calls++
	if c.cancelAt > 0 && c.calls >= c.cancelAt {
		return context.Canceled
	}
	return nil
}

func TestPrepareFileOperationsLateCancellationDiscardsPrefix(t *testing.T) {
	a, _ := model.NewPath([]byte("a"))
	b, _ := model.NewPath([]byte("b"))
	state := fileFixture(t, model.SetRegular, "content")
	budget := FilePreparationBudget{2, 2, 14, 58}
	baseline := &preparationCancelContext{Context: context.Background()}
	if out, err := PrepareFileOperations(baseline, []ResolvedFileEntry{{a, state}}, budget); err != nil || len(out) != 1 {
		t.Fatal(out, err)
	}
	// The second present row adds three pre-encoding checks (admission,
	// path collection, prefix search). Cancel at second candidate entry.
	late := &preparationCancelContext{Context: context.Background(), cancelAt: baseline.calls + 3}
	if out, err := PrepareFileOperations(late, []ResolvedFileEntry{{a, state}, {b, state}}, budget); err != context.Canceled || out != nil {
		t.Fatal(out, err)
	}
}

func TestMergeFileEntriesCollectsAllConflictsWithoutPartialResolution(t *testing.T) {
	path := func(s string) model.Path {
		p, err := model.NewPath([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, b, c := fileFixture(t, model.SetRegular, "a"), fileFixture(t, model.SetRegular, "b"), fileFixture(t, model.SetRegular, "c")
	entries := []FileMergeEntry{
		{path("A"), a, b, c},
		{path("a"), a, a, b},
		{path("\xff"), a, AbsentFile(), c},
	}
	got, conflicts, err := MergeFileEntries(context.Background(), entries, FileMergeBudget{3, 3, 8})
	if err != nil || got != nil || len(conflicts) != 2 {
		t.Fatal(got, conflicts, err)
	}
	for i, entry := range []FileMergeEntry{entries[0], entries[2]} {
		if conflicts[i].Path != entry.Path || conflicts[i].Sides != (FileConflict{entry.Base, entry.Left, entry.Right}) {
			t.Fatal(conflicts)
		}
	}
	conflicts[0] = PathFileConflict{}
	if entries[0].Path != path("A") || entries[0].Left != b {
		t.Fatal("output aliases input slice")
	}
	entries[0].Right = b
	entries[2].Left = c
	got, conflicts, err = MergeFileEntries(context.Background(), entries, FileMergeBudget{3, 3, 9})
	if err != nil || conflicts != nil || len(got) != 3 {
		t.Fatal(got, conflicts, err)
	}
	for i, entry := range entries {
		want, conflict, err := MergeFileVersions(context.Background(), entry.Base, entry.Left, entry.Right, 9)
		if err != nil || conflict != nil || got[i] != (ResolvedFileEntry{entry.Path, want}) {
			t.Fatal(got, err)
		}
	}
}

func TestMergeFileEntriesSharedAdmissionAndLateCancellation(t *testing.T) {
	a, _ := model.NewPath([]byte("a"))
	b, _ := model.NewPath([]byte("b"))
	state := fileFixture(t, model.SetSymlink, "x")
	entries := []FileMergeEntry{{a, state, state, state}, {b, state, state, state}}
	for _, budget := range []FileMergeBudget{{1, 2, 6}, {2, 1, 6}, {2, 2, 5}, {}, {4097, 2, 6}, {2, 65 << 20, 6}, {2, 2, 65 << 20}} {
		if got, conflicts, err := MergeFileEntries(context.Background(), entries, budget); err != ErrFileBudget || got != nil || conflicts != nil {
			t.Fatal(got, conflicts, err)
		}
	}
	for _, bad := range [][]FileMergeEntry{{entries[0], entries[0]}, {entries[1], entries[0]}, {{a, state, state, FileVersion{}}}, {{model.Path{}, state, state, state}}} {
		if got, conflicts, err := MergeFileEntries(context.Background(), bad, FileMergeBudget{2, 2, 6}); err != ErrFileState || got != nil || conflicts != nil {
			t.Fatal(got, conflicts, err)
		}
	}
	if got, conflicts, err := MergeFileEntries(context.Background(), nil, FileMergeBudget{1, 1, 0}); err != nil || got != nil || conflicts != nil {
		t.Fatal(got, conflicts, err)
	}
	if got, conflicts, err := MergeFileEntries(context.Background(), []FileMergeEntry{{a, AbsentFile(), AbsentFile(), AbsentFile()}}, FileMergeBudget{1, 1, 0}); err != nil || conflicts != nil || len(got) != 1 || !got[0].Version.IsAbsent() {
		t.Fatal(got, conflicts, err)
	}
	baseline := &preparationCancelContext{Context: context.Background()}
	if got, conflicts, err := MergeFileEntries(baseline, entries[:1], FileMergeBudget{2, 2, 6}); err != nil || conflicts != nil || len(got) != 1 {
		t.Fatal(got, conflicts, err)
	}
	// Second preflight adds one check, then cancel at second merge's entry.
	late := &preparationCancelContext{Context: context.Background(), cancelAt: baseline.calls + 1}
	if got, conflicts, err := MergeFileEntries(late, entries, FileMergeBudget{2, 2, 6}); err != context.Canceled || got != nil || conflicts != nil {
		t.Fatal(got, conflicts, err)
	}
	if got, conflicts, err := MergeFileEntries(nil, entries, FileMergeBudget{2, 2, 6}); err != ErrFileState || got != nil || conflicts != nil {
		t.Fatal(got, conflicts, err)
	}
}

func TestCanonicalFileBatchParityAndSharedAdmission(t *testing.T) {
	ids, frames := canonicalMergeInputs(t, [3]string{"x", "y", "z"})
	var sides [3]CanonicalFileSide
	for i := range sides {
		sides[i] = CanonicalFileSide{true, model.SetRegular, ids[i], frames[i]}
	}
	a, _ := model.NewPath([]byte("a"))
	b, _ := model.NewPath([]byte("\xff"))
	entries := []CanonicalFileMergeEntry{{a, sides}, {b, sides}}
	budget := FileMergeBudget{2, 2, 6}
	out, conflicts, err := MergeCanonicalFileEntries(context.Background(), entries, budget)
	if err != nil || out != nil || len(conflicts) != 2 {
		t.Fatal(out, conflicts, err)
	}
	_, want, err := MergeCanonicalFileVersions(context.Background(), sides, 3)
	if err != nil || want == nil {
		t.Fatal(want, err)
	}
	for i, conflict := range conflicts {
		if conflict.Path != entries[i].Path || conflict.Sides != *want {
			t.Fatal(conflict)
		}
	}
	entries[0].Sides[2] = sides[1]
	entries[1].Sides[1] = sides[0]
	out, conflicts, err = MergeCanonicalFileEntries(context.Background(), entries, budget)
	if err != nil || conflicts != nil || len(out) != 2 {
		t.Fatal(out, conflicts, err)
	}
	for i, entry := range entries {
		want, conflict, err := MergeCanonicalFileVersions(context.Background(), entry.Sides, 3)
		if err != nil || conflict != nil || out[i] != (ResolvedFileEntry{entry.Path, want}) {
			t.Fatal(out, conflict, err)
		}
	}
	for _, bad := range []FileMergeBudget{{1, 2, 6}, {2, 1, 6}, {2, 2, 5}, {}, {4097, 2, 6}, {2, 65 << 20, 6}, {2, 2, 65 << 20}} {
		if out, conflicts, err := MergeCanonicalFileEntries(context.Background(), entries, bad); err != ErrFileBudget || out != nil || conflicts != nil {
			t.Fatal(out, conflicts, err)
		}
	}
	// A later corrupt frame must suppress even an earlier valid conflict.
	entries[0].Sides = sides
	for side := range sides {
		bad := append([]CanonicalFileMergeEntry(nil), entries...)
		bad[1].Sides = sides
		bad[1].Sides[side].Frame = append([]byte(nil), frames[side]...)
		bad[1].Sides[side].Frame[len(frames[side])-1] ^= 1
		if out, conflicts, err := MergeCanonicalFileEntries(context.Background(), bad, budget); err == nil || out != nil || conflicts != nil {
			t.Fatal(out, conflicts, err)
		}
	}
}

func TestCanonicalFileBatchEmptyInvalidAndCancellation(t *testing.T) {
	a, _ := model.NewPath([]byte("a"))
	b, _ := model.NewPath([]byte("b"))
	ids, frames := canonicalMergeInputs(t, [3]string{"", "", ""})
	empty := CanonicalFileSide{true, model.SetExecutable, ids[0], frames[0]}
	entries := []CanonicalFileMergeEntry{{a, [3]CanonicalFileSide{{}, empty, empty}}, {b, [3]CanonicalFileSide{}}}
	budget := FileMergeBudget{2, 2, 0}
	out, conflicts, err := MergeCanonicalFileEntries(context.Background(), entries, budget)
	if err != nil || conflicts != nil || len(out) != 2 || out[0].Version.IsAbsent() || !out[1].Version.IsAbsent() {
		t.Fatal(out, conflicts, err)
	}
	if out, conflicts, err := MergeCanonicalFileEntries(context.Background(), nil, budget); err != nil || out != nil || conflicts != nil {
		t.Fatal(out, conflicts, err)
	}
	badSide := CanonicalFileSide{Frame: []byte{}}
	for _, bad := range [][]CanonicalFileMergeEntry{{entries[0], entries[0]}, {entries[1], entries[0]}, {{model.Path{}, [3]CanonicalFileSide{}}}, {{a, [3]CanonicalFileSide{badSide}}}, {{a, [3]CanonicalFileSide{{Present: true}}}}} {
		if out, conflicts, err := MergeCanonicalFileEntries(context.Background(), bad, budget); err != ErrFileState || out != nil || conflicts != nil {
			t.Fatal(out, conflicts, err)
		}
	}
	if out, conflicts, err := MergeCanonicalFileEntries(nil, entries, budget); err != ErrFileState || out != nil || conflicts != nil {
		t.Fatal(out, conflicts, err)
	}
	baseline := &preparationCancelContext{Context: context.Background()}
	if _, _, err := MergeCanonicalFileEntries(baseline, entries, budget); err != nil {
		t.Fatal(err)
	}
	// Every cancellation point, including after verified staging and final
	// merge resolution, must suppress both result collections.
	for at := 1; at <= baseline.calls; at++ {
		ctx := &preparationCancelContext{Context: context.Background(), cancelAt: at}
		if out, conflicts, err := MergeCanonicalFileEntries(ctx, entries, budget); err != context.Canceled || out != nil || conflicts != nil {
			t.Fatal(at, out, conflicts, err)
		}
	}
}

func TestCanonicalTreeFileMergeDerivesAllSides(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{8}
	ids, frames := canonicalMergeInputs(t, [3]string{"a\x00", "b\x00", "c\x00"})
	blobs := map[model.BlobID][]byte{ids[0]: frames[0], ids[1]: frames[1], ids[2]: frames[2]}
	path, _ := model.NewPath([]byte("\xff"))
	makeSource := func(parents []model.ChangesetID, tag model.OperationTag, blob *model.BlobID) derived.TreeSourceFrame {
		op, err := model.NewOperation(path, tag, blob)
		if err != nil {
			t.Fatal(err)
		}
		v, err := model.NewChangeset(model.ChangesetInput{RepoID: repo, Parents: parents, Operations: []model.Operation{op}})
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
	base := makeSource(nil, model.SetRegular, &ids[0])
	left := makeSource([]model.ChangesetID{base.ID}, model.SetExecutable, &ids[1])
	right := makeSource([]model.ChangesetID{base.ID}, model.SetSymlink, &ids[2])
	deleted := makeSource([]model.ChangesetID{left.ID, right.ID}, model.Delete, nil)
	sources := []derived.TreeSourceFrame{base, left, right, deleted}
	graph := derived.TreeObjectGraphBudget{Graph: derived.TreeGraphBudget{Visits: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, ContextBytes: 64 << 20}, BlobBytes: 1 << 20}
	step := derived.TreeCheckedWriteBudget{Parent: graph, Candidate: graph, Rewrite: derived.TreeChangesetBudget{Rewrite: derived.TreeRewriteBudget{Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes, WriteBytes: 4096 * derived.MaxTreePageBytes}, Operations: 4096, InputBytes: model.MaxChangesetPayload}}
	budget := TreeFileMergeBudget{Replay: derived.TreeReplayBudget{Sources: 4, SourceBytes: 1 << 20, Pages: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, Step: step}, Lookup: [3]derived.TreeLookupBudget{{Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes}, {Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes}, {Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes}}, Payload: 6}
	for _, selected := range [][3]model.ChangesetID{{base.ID, left.ID, right.ID}, {base.ID, left.ID, left.ID}, {base.ID, base.ID, right.ID}, {base.ID, deleted.ID, right.ID}, {deleted.ID, deleted.ID, deleted.ID}} {
		got, conflict, used, err := MergeCanonicalTreeFile(ctx, repo, selected, path, sources, blobs, budget)
		if err != nil || used.Replay.Sources != 4 {
			t.Fatal(got, conflict, used, err)
		}
		states := map[model.ChangesetID]FileVersion{base.ID: fileFixture(t, model.SetRegular, "a\x00"), left.ID: fileFixture(t, model.SetExecutable, "b\x00"), right.ID: fileFixture(t, model.SetSymlink, "c\x00"), deleted.ID: AbsentFile()}
		want, wantConflict, err := MergeFileVersions(ctx, states[selected[0]], states[selected[1]], states[selected[2]], 6)
		if err != nil || got != want || (conflict == nil) != (wantConflict == nil) {
			t.Fatal(got, conflict, want, wantConflict, err)
		}
		if conflict != nil && *conflict != *wantConflict {
			t.Fatal(conflict, wantConflict)
		}
	}
	selected := [3]model.ChangesetID{base.ID, left.ID, right.ID}
	bad := append([]derived.TreeSourceFrame(nil), sources...)
	bad[3].Frame = append([]byte(nil), deleted.Frame...)
	bad[3].Frame[len(deleted.Frame)-1] ^= 1
	if got, conflict, _, err := MergeCanonicalTreeFile(ctx, repo, selected, path, bad, blobs, budget); err == nil || got.Validate() == nil || conflict != nil {
		t.Fatal(got, conflict, err)
	}
	if got, conflict, _, err := MergeCanonicalTreeFile(ctx, repo, selected, path, sources, nil, budget); err == nil || got.Validate() == nil || conflict != nil {
		t.Fatal(got, conflict, err)
	}
	short := budget
	short.Payload--
	if got, conflict, _, err := MergeCanonicalTreeFile(ctx, repo, selected, path, sources, blobs, short); err != ErrFileBudget || got.Validate() == nil || conflict != nil {
		t.Fatal(got, conflict, err)
	}
	short = budget
	short.Lookup[2].ReadBytes = 1
	if got, conflict, _, err := MergeCanonicalTreeFile(ctx, repo, selected, path, sources, blobs, short); err != metadata.ErrResourceExhausted || got.Validate() == nil || conflict != nil {
		t.Fatal(got, conflict, err)
	}
	if got, conflict, _, err := MergeCanonicalTreeFile(ctx, repo, selected, path, sources[:2], blobs, budget); err != metadata.ErrNotFound || got.Validate() == nil || conflict != nil {
		t.Fatal(got, conflict, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got, conflict, _, err := MergeCanonicalTreeFile(cancelled, repo, selected, path, sources, blobs, budget); err != context.Canceled || got.Validate() == nil || conflict != nil {
		t.Fatal(got, conflict, err)
	}
}

func TestCanonicalTreeTextMergeParityAndFailureIsolation(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{6}
	path, _ := model.NewPath([]byte("a"))
	graph := derived.TreeObjectGraphBudget{Graph: derived.TreeGraphBudget{Visits: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, ContextBytes: 64 << 20}, BlobBytes: 1 << 20}
	step := derived.TreeCheckedWriteBudget{Parent: graph, Candidate: graph, Rewrite: derived.TreeChangesetBudget{Rewrite: derived.TreeRewriteBudget{Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes, WriteBytes: 4096 * derived.MaxTreePageBytes}, Operations: 4096, InputBytes: model.MaxChangesetPayload}}
	budget := TreeTextFileMergeBudget{Replay: derived.TreeReplayBudget{Sources: 3, SourceBytes: 1 << 20, Pages: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, Step: step}, Lookup: [3]derived.TreeLookupBudget{{Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes}, {Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes}, {Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes}}, Text: ThreeWayTextBudget{100, 100, 100, 100}}
	for _, tc := range []struct {
		content [3]string
		tags    [3]model.OperationTag
	}{
		{[3]string{"a\nb\n", "A\nb\n", "a\nB\n"}, [3]model.OperationTag{model.SetRegular, model.SetExecutable, model.SetRegular}},
		{[3]string{"a\n", "b\n", "c\n"}, [3]model.OperationTag{model.SetRegular, model.SetRegular, model.SetRegular}},
		{[3]string{"a", "b", "c"}, [3]model.OperationTag{model.SetRegular, model.Delete, model.SetRegular}},
		{[3]string{"a", "b", "c"}, [3]model.OperationTag{model.SetSymlink, model.SetSymlink, model.SetSymlink}},
		{[3]string{"\x00", "\x00b", "\x00b"}, [3]model.OperationTag{model.SetRegular, model.SetRegular, model.SetRegular}},
		{[3]string{"\x00", "\x00b", "\x00c"}, [3]model.OperationTag{model.SetRegular, model.SetRegular, model.SetRegular}},
	} {
		ids, frames := canonicalMergeInputs(t, tc.content)
		blobs := map[model.BlobID][]byte{}
		var sources []derived.TreeSourceFrame
		var selected [3]model.ChangesetID
		var states [3]FileVersion
		for i := range selected {
			blobs[ids[i]] = frames[i]
			var blob *model.BlobID
			states[i] = AbsentFile()
			if tc.tags[i] != model.Delete {
				blob = &ids[i]
				states[i] = fileFixture(t, tc.tags[i], tc.content[i])
			}
			op, err := model.NewOperation(path, tc.tags[i], blob)
			if err != nil {
				t.Fatal(err)
			}
			change := model.ChangesetInput{RepoID: repo, Operations: []model.Operation{op}}
			if i != 0 {
				change.Parents = []model.ChangesetID{selected[0]}
			}
			v, err := model.NewChangeset(change)
			if err != nil {
				t.Fatal(err)
			}
			selected[i], err = model.HashChangeset(ctx, v)
			if err != nil {
				t.Fatal(err)
			}
			// Equal left/right revisions need only one canonical DAG entry.
			if i == 2 && selected[2] == selected[1] {
				continue
			}
			var frame bytes.Buffer
			if err := model.EncodeChangeset(ctx, &frame, v); err != nil {
				t.Fatal(err)
			}
			sources = append(sources, derived.TreeSourceFrame{ID: selected[i], Frame: frame.Bytes()})
		}
		got, conflict, _, err := MergeCanonicalTreeTextFile(ctx, repo, selected, path, sources, blobs, budget)
		want, wantConflict, wantErr := MergeTextFileVersions(ctx, states[0], states[1], states[2], budget.Text)
		if !errors.Is(err, wantErr) || got != want || (conflict == nil) != (wantConflict == nil) {
			t.Fatal(got, conflict, err, want, wantConflict, wantErr)
		}
		if conflict != nil && *conflict != *wantConflict {
			t.Fatal(conflict, wantConflict)
		}
		bad := budget
		bad.Text.Cells = 0
		if got, conflict, used, err := MergeCanonicalTreeTextFile(ctx, repo, selected, path, sources, blobs, bad); err != ErrTextLimit || got.Validate() == nil || conflict != nil || used != (TreeFileMergeUsage{}) {
			t.Fatal(got, conflict, used, err)
		}
		corrupt := append([]derived.TreeSourceFrame(nil), sources...)
		last := len(corrupt) - 1
		corrupt[last].Frame = append([]byte(nil), corrupt[last].Frame...)
		corrupt[last].Frame[len(corrupt[last].Frame)-1] ^= 1
		if got, conflict, _, err := MergeCanonicalTreeTextFile(ctx, repo, selected, path, corrupt, blobs, budget); err == nil || got.Validate() == nil || conflict != nil {
			t.Fatal(got, conflict, err)
		}
	}
}

func TestResolveFileEntriesRequiresExactCompleteConflictSet(t *testing.T) {
	path := func(s string) model.Path {
		p, err := model.NewPath([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, b, c := fileFixture(t, model.SetRegular, "a"), fileFixture(t, model.SetExecutable, "b"), fileFixture(t, model.SetSymlink, "c")
	entries := []FileMergeEntry{{path("A"), a, b, c}, {path("a"), a, a, b}, {path("\xff"), a, AbsentFile(), c}}
	manual := fileFixture(t, model.SetRegular, "new\x00")
	resolutions := []ResolvedFileEntry{{entries[0].Path, manual}, {entries[2].Path, AbsentFile()}}
	budget := FileMergeBudget{3, 3, 12} // Eight original bytes plus four manual bytes.
	got, err := ResolveFileEntries(context.Background(), entries, resolutions, budget)
	if err != nil || len(got) != 3 {
		t.Fatal(got, err)
	}
	want := []ResolvedFileEntry{{entries[0].Path, manual}, {entries[1].Path, b}, {entries[2].Path, AbsentFile()}}
	for i := range want {
		if got[i] != want[i] {
			t.Fatal(got, want)
		}
	}
	// Result owns its slice; immutable values may safely be shared.
	got[0] = ResolvedFileEntry{}
	if resolutions[0].Version != manual || resolutions[0].Path != entries[0].Path {
		t.Fatal("resolution input mutated")
	}
	for _, bad := range [][]ResolvedFileEntry{nil, resolutions[:1], {resolutions[0], resolutions[0]}, {resolutions[1], resolutions[0]}, {{entries[1].Path, manual}, resolutions[1]}, {{entries[0].Path, FileVersion{}}, resolutions[1]}, {resolutions[0], resolutions[1], {entries[1].Path, b}}} {
		if out, err := ResolveFileEntries(context.Background(), entries, bad, budget); err != ErrFileState || out != nil {
			t.Fatal(out, err)
		}
	}
	short := budget
	short.Payload--
	if out, err := ResolveFileEntries(context.Background(), entries, resolutions, short); err != ErrFileBudget || out != nil {
		t.Fatal(out, err)
	}
	// Resolutions cannot override an automatic winner.
	if out, err := ResolveFileEntries(context.Background(), entries[1:2], []ResolvedFileEntry{{entries[1].Path, manual}}, budget); err != ErrFileState || out != nil {
		t.Fatal(out, err)
	}
	if out, err := ResolveFileEntries(context.Background(), entries[1:2], nil, budget); err != nil || len(out) != 1 || out[0].Version != b {
		t.Fatal(out, err)
	}
	if out, err := ResolveFileEntries(context.Background(), nil, nil, FileMergeBudget{1, 1, 0}); err != nil || out != nil {
		t.Fatal(out, err)
	}
	baseline := &preparationCancelContext{Context: context.Background()}
	if out, err := ResolveFileEntries(baseline, entries, resolutions, budget); err != nil || len(out) != 3 {
		t.Fatal(out, err)
	}
	// Exercise every observed checkpoint, including after manual and automatic
	// results have been privately appended. These are test intentions, not runs.
	for at := 1; at <= baseline.calls; at++ {
		ctx := &preparationCancelContext{Context: context.Background(), cancelAt: at}
		if out, err := ResolveFileEntries(ctx, entries, resolutions, budget); err != context.Canceled || out != nil {
			t.Fatal(at, out, err)
		}
	}
	if out, err := ResolveFileEntries(nil, entries, resolutions, budget); err != ErrFileState || out != nil {
		t.Fatal(out, err)
	}
}

func TestPrepareFileOperationsRejectsImpossiblePresentAncestors(t *testing.T) {
	path := func(s string) model.Path {
		p, err := model.NewPath([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	regular := fileFixture(t, model.SetRegular, "x")
	budget := FilePreparationBudget{4, 100, 100, 200}
	for _, mode := range []model.OperationTag{model.SetRegular, model.SetExecutable, model.SetSymlink} {
		ancestor := fileFixture(t, mode, "")
		for _, names := range [][]string{{"a", "a/b"}, {"a", "a-", "a/b"}, {"\xff", "\xff-", "\xff/b"}} {
			var entries []ResolvedFileEntry
			for i, name := range names {
				state := regular
				if i == 0 {
					state = ancestor
				}
				entries = append(entries, ResolvedFileEntry{path(name), state})
			}
			if out, err := PrepareFileOperations(context.Background(), entries, budget); err != ErrFileState || out != nil {
				t.Fatal(mode, names, out, err)
			}
		}
	}
	for _, entries := range [][]ResolvedFileEntry{
		{{path("a"), AbsentFile()}, {path("a/b"), regular}},
		{{path("a"), regular}, {path("a/b"), AbsentFile()}},
		{{path("a"), regular}, {path("a-"), regular}, {path("ab"), regular}},
		{{path("a/b"), regular}, {path("a/c"), regular}},
	} {
		out, err := PrepareFileOperations(context.Background(), entries, budget)
		if err != nil || len(out) != len(entries) {
			t.Fatal(out, err)
		}
		for i, entry := range entries {
			want, err := PrepareFileOperation(context.Background(), entry.Path, entry.Version, 100)
			if err != nil || out[i].Operation != want.Operation || !bytes.Equal(out[i].BlobFrame, want.BlobFrame) {
				t.Fatal(out[i], want, err)
			}
		}
	}
}

func TestCanonicalTreeFilesUnionAndAllConflicts(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{7}
	paths := []model.Path{}
	for _, raw := range []string{"a", "b", "\xff"} {
		p, err := model.NewPath([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	graph := derived.TreeObjectGraphBudget{Graph: derived.TreeGraphBudget{Visits: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, ContextBytes: 64 << 20}, BlobBytes: 1 << 20}
	step := derived.TreeCheckedWriteBudget{Parent: graph, Candidate: graph, Rewrite: derived.TreeChangesetBudget{Rewrite: derived.TreeRewriteBudget{Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes, WriteBytes: 4096 * derived.MaxTreePageBytes}, Operations: 4096, InputBytes: model.MaxChangesetPayload}}
	enum := derived.TreeEntriesBudget{Graph: graph.Graph, Entries: 3, PathBytes: 6}
	budget := TreeFilesMergeBudget{Replay: derived.TreeReplayBudget{Sources: 4, SourceBytes: 1 << 20, Pages: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, Step: step}, Enumeration: [3]derived.TreeEntriesBudget{enum, enum, enum}, Merge: FileMergeBudget{3, 3, 100}}
	for _, conflictCase := range []bool{false, true} {
		ids, frames := canonicalMergeInputs(t, [3]string{"a\x00", "b\x00", "c\x00"})
		blobs := map[model.BlobID][]byte{ids[0]: frames[0], ids[1]: frames[1], ids[2]: frames[2]}
		makeSource := func(parents []model.ChangesetID, tags []model.OperationTag, targets []model.BlobID) derived.TreeSourceFrame {
			var ops []model.Operation
			for i, tag := range tags {
				var id *model.BlobID
				if tag != model.Delete {
					id = &targets[i]
				}
				op, err := model.NewOperation(paths[i], tag, id)
				if err != nil {
					t.Fatal(err)
				}
				ops = append(ops, op)
			}
			value, err := model.NewChangeset(model.ChangesetInput{RepoID: repo, Parents: parents, Operations: ops})
			if err != nil {
				t.Fatal(err)
			}
			id, err := model.HashChangeset(ctx, value)
			if err != nil {
				t.Fatal(err)
			}
			var frame bytes.Buffer
			if err := model.EncodeChangeset(ctx, &frame, value); err != nil {
				t.Fatal(err)
			}
			return derived.TreeSourceFrame{ID: id, Frame: frame.Bytes()}
		}
		base := makeSource(nil, []model.OperationTag{model.SetRegular, model.SetSymlink}, []model.BlobID{ids[0], ids[0]})
		leftTags := []model.OperationTag{model.SetExecutable}
		leftIDs := []model.BlobID{ids[1]}
		if conflictCase {
			leftTags = append(leftTags, model.Delete)
			leftIDs = append(leftIDs, model.BlobID{})
		}
		left := makeSource([]model.ChangesetID{base.ID}, leftTags, leftIDs)
		rightA := ids[0]
		if conflictCase {
			rightA = ids[2]
		}
		right := makeSource([]model.ChangesetID{base.ID}, []model.OperationTag{model.SetRegular, model.SetSymlink, model.SetRegular}, []model.BlobID{rightA, ids[2], ids[1]})
		selected := [3]model.ChangesetID{base.ID, left.ID, right.ID}
		sources := []derived.TreeSourceFrame{base, left, right}
		got, conflicts, used, err := MergeCanonicalTreeFiles(ctx, repo, selected, sources, blobs, budget)
		if err != nil || used.Replay.Sources != 3 {
			t.Fatal(got, conflicts, used, err)
		}
		if conflictCase {
			if got != nil || len(conflicts) != 2 || conflicts[0].Path != paths[0] || conflicts[1].Path != paths[1] || !conflicts[1].Sides.Left.IsAbsent() {
				t.Fatal(got, conflicts)
			}
		} else {
			want := []ResolvedFileEntry{{paths[0], fileFixture(t, model.SetExecutable, "b\x00")}, {paths[1], fileFixture(t, model.SetSymlink, "c\x00")}, {paths[2], fileFixture(t, model.SetRegular, "b\x00")}}
			if len(got) != 3 || conflicts != nil {
				t.Fatal(got, conflicts)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatal(got, want)
				}
			}
		}
		// Shared payload counts each repeated side, not unique blob identities.
		exact := budget
		exact.Merge.Payload = 14
		if conflictCase {
			exact.Merge.Payload = 12
		}
		if got, conflicts, _, err := MergeCanonicalTreeFiles(ctx, repo, selected, sources, blobs, exact); err != nil || (conflictCase && len(conflicts) != 2) || (!conflictCase && len(got) != 3) {
			t.Fatal(got, conflicts, err)
		}
		exact.Merge.Payload--
		if got, conflicts, _, err := MergeCanonicalTreeFiles(ctx, repo, selected, sources, blobs, exact); err != ErrFileBudget || got != nil || conflicts != nil {
			t.Fatal(got, conflicts, err)
		}
		repeated := [3]model.ChangesetID{base.ID, base.ID, base.ID}
		exact.Merge.Payload = 12
		if got, conflicts, used, err := MergeCanonicalTreeFiles(ctx, repo, repeated, sources, blobs, exact); err != nil || len(got) != 2 || conflicts != nil || used.Enumeration[0] != used.Enumeration[1] || used.Enumeration[1] != used.Enumeration[2] {
			t.Fatal(got, conflicts, used, err)
		}
		empty := makeSource(nil, nil, nil)
		if got, conflicts, _, err := MergeCanonicalTreeFiles(ctx, repo, [3]model.ChangesetID{empty.ID, empty.ID, empty.ID}, []derived.TreeSourceFrame{empty}, nil, budget); err != nil || got != nil || conflicts != nil {
			t.Fatal(got, conflicts, err)
		}
		// Every failure suppresses even already-discovered conflicts.
		for _, field := range []string{"entries", "paths", "payload", "enumeration"} {
			short := budget
			switch field {
			case "entries":
				short.Merge.Entries = 2
			case "paths":
				short.Merge.PathBytes = 2
			case "payload":
				short.Merge.Payload = 1
			case "enumeration":
				short.Enumeration[2].Entries = 2
			}
			if got, conflicts, _, err := MergeCanonicalTreeFiles(ctx, repo, selected, sources, blobs, short); err == nil || got != nil || conflicts != nil {
				t.Fatal(field, got, conflicts, err)
			}
		}
		bad := budget
		bad.Enumeration[2].Graph.Visits = 0
		if got, conflicts, used, err := MergeCanonicalTreeFiles(ctx, repo, selected, sources, nil, bad); err != metadata.ErrInvalidArgument || got != nil || conflicts != nil || used != (TreeFilesMergeUsage{}) {
			t.Fatal(got, conflicts, used, err)
		}
		later := makeSource([]model.ChangesetID{right.ID}, nil, nil)
		later.Frame[len(later.Frame)-1] ^= 1
		if got, conflicts, _, err := MergeCanonicalTreeFiles(ctx, repo, selected, append(sources, later), blobs, budget); err == nil || got != nil || conflicts != nil {
			t.Fatal(got, conflicts, err)
		}
		missingBlobs := map[model.BlobID][]byte{ids[0]: frames[0], ids[1]: frames[1]}
		if got, conflicts, _, err := MergeCanonicalTreeFiles(ctx, repo, selected, sources, missingBlobs, budget); err == nil || got != nil || conflicts != nil {
			t.Fatal(got, conflicts, err)
		}
		baseline := &preparationCancelContext{Context: ctx}
		if _, _, _, err := MergeCanonicalTreeFiles(baseline, repo, selected, sources, blobs, budget); err != nil {
			t.Fatal(err)
		}
		for _, at := range []int{baseline.calls - 1, baseline.calls} {
			cancel := &preparationCancelContext{Context: ctx, cancelAt: at}
			if got, conflicts, _, err := MergeCanonicalTreeFiles(cancel, repo, selected, sources, blobs, budget); err != context.Canceled || got != nil || conflicts != nil {
				t.Fatal(at, got, conflicts, err)
			}
		}
		missing := selected
		missing[2] = later.ID
		if got, conflicts, _, err := MergeCanonicalTreeFiles(ctx, repo, missing, sources, blobs, budget); err != metadata.ErrNotFound || got != nil || conflicts != nil {
			t.Fatal(got, conflicts, err)
		}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if got, conflicts, _, err := MergeCanonicalTreeFiles(cancelled, repo, selected, sources, blobs, budget); err != context.Canceled || got != nil || conflicts != nil {
			t.Fatal(got, conflicts, err)
		}
	}
}

func testAuthFixture(t *testing.T, now time.Time, rules ...authz.PathRule) (*authz.RepositoryPolicyEngine, *authz.PathPolicyEngine, authz.Identity, authz.RepositoryScope) {
	t.Helper()
	scope := authz.RepositoryScope{TenantID: "tenant-1", RepositoryID: "repo-1"}
	id := authz.Identity{
		Principal: authz.PrincipalID{Issuer: "https://issuer.local", Subject: "alice", Class: authz.Human},
		Audience:  "canopy-control",
		ExpiresAt: now.Add(time.Hour),
	}
	policy := authz.RepositoryPolicy{
		Scope: scope,
		Roles: []authz.RepositoryRole{{
			Name:  "writer",
			Allow: []authz.RepositoryCapability{authz.RepositoryRead, authz.RepositoryWrite},
		}},
		Members: []authz.RepositoryMember{{
			Principal: id.Principal,
			Active:    true,
			Roles:     []string{"writer"},
		}},
	}
	repoEngine, err := authz.NewRepositoryPolicy(policy, id.Audience, func() (time.Time, error) { return now, nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) == 0 {
		rules = []authz.PathRule{
			{Principal: id.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList}},
			{Principal: id.Principal, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead, authz.PathWrite}},
			{Principal: id.Principal, Selector: authz.PathSelector{Path: []byte("readonly")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
			{Principal: id.Principal, Selector: authz.PathSelector{Path: []byte("secret")}, Deny: []authz.PathAction{authz.PathRead, authz.PathWrite}},
			{Principal: id.Principal, Selector: authz.PathSelector{Path: []byte("secret/allowed_child")}, Allow: []authz.PathAction{authz.PathRead, authz.PathWrite}},
			{Principal: id.Principal, Selector: authz.PathSelector{Path: []byte("locked")}, Deny: []authz.PathAction{authz.PathTraverse}},
			{Principal: id.Principal, Selector: authz.PathSelector{Path: []byte("locked/sub")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathRead, authz.PathWrite}},
		}
	}
	pathEngine, err := authz.NewPathPolicy(authz.PathPolicy{Scope: scope, Rules: rules}, repoEngine)
	if err != nil {
		t.Fatal(err)
	}
	return repoEngine, pathEngine, id, scope
}

func testCanonicalBlob(t *testing.T, content []byte) (model.BlobID, []byte) {
	t.Helper()
	ctx := context.Background()
	id, err := model.HashBlob(ctx, uint64(len(content)), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := model.EncodeBlob(ctx, &buf, uint64(len(content)), bytes.NewReader(content)); err != nil {
		t.Fatal(err)
	}
	return id, buf.Bytes()
}

type fakeMetadataPort struct {
	mu          sync.Mutex
	pubs        map[model.ChangesetID]metadata.Publication
	publishCall int
	lastReq     metadata.PublishRequest
	publishErr  error
}

func newFakeMetadataPort() *fakeMetadataPort {
	return &fakeMetadataPort{pubs: make(map[model.ChangesetID]metadata.Publication)}
}

func (f *fakeMetadataPort) Publish(_ context.Context, s metadata.Scope, req metadata.PublishRequest) (metadata.Publication, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.publishCall++
	f.lastReq = req
	if f.publishErr != nil {
		return metadata.Publication{}, f.publishErr
	}
	pub := metadata.Publication{
		Repository: s.Repository,
		Changeset:  req.ID,
		ID:         metadata.PublicationID("pub-" + req.Mutation.Key),
		Event:      req.Event,
	}
	f.pubs[req.ID] = pub
	return pub, nil
}

func (f *fakeMetadataPort) GetPublication(_ context.Context, _ metadata.Scope, id model.ChangesetID) (metadata.Publication, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	pub, ok := f.pubs[id]
	if !ok {
		return metadata.Publication{}, metadata.ErrNotFound
	}
	return pub, nil
}

func (f *fakeMetadataPort) GetPublicationStatus(_ context.Context, _ metadata.Scope, _ string) (metadata.PublicationStatus, error) {
	return metadata.PublicationStatus{}, metadata.ErrNotFound
}

func (f *fakeMetadataPort) CASRef(_ context.Context, _ metadata.Scope, _ metadata.RefCAS) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrUnavailable
}

func (f *fakeMetadataPort) GetRef(_ context.Context, _ metadata.Scope, _ string) (metadata.RefValue, error) {
	return metadata.RefValue{}, metadata.ErrNotFound
}

func (f *fakeMetadataPort) PutDerived(_ context.Context, _ metadata.Scope, _ metadata.DerivedWrite) (metadata.DerivedResult, error) {
	return metadata.DerivedResult{}, metadata.ErrUnavailable
}

func (f *fakeMetadataPort) GetDerived(_ context.Context, _ metadata.Scope, _ metadata.DerivedIdentity) (metadata.DerivedResult, error) {
	return metadata.DerivedResult{}, metadata.ErrNotFound
}

func (f *fakeMetadataPort) ListOutbox(_ context.Context, _ metadata.Scope, _ metadata.OutboxQuery) (metadata.OutboxPage, error) {
	return metadata.OutboxPage{}, metadata.ErrUnavailable
}

func (f *fakeMetadataPort) AckOutbox(_ context.Context, _ metadata.Scope, _ metadata.EventID) error {
	return metadata.ErrUnavailable
}

type fakeTreeValidator struct {
	calls      int
	err        error
	onValidate func()
}

func (f *fakeTreeValidator) ValidateFinalTree(_ context.Context, _ metadata.Scope, _ changesets.TreeInput, _ changesets.TreeBudget) error {
	f.calls++
	if f.onValidate != nil {
		f.onValidate()
	}
	return f.err
}

type fakeAliasLookup struct {
	value metadata.RefValue
	state uint8
	err   error
}

func (f fakeAliasLookup) LookupAlias(_ context.Context, _ metadata.Scope, _ string) (metadata.RefValue, uint8, error) {
	return f.value, f.state, f.err
}

func TestClassifyAndResolveAllFileConflictKinds(t *testing.T) {
	absent := AbsentFile()
	regA := fileFixture(t, model.SetRegular, "alpha\n")
	regB := fileFixture(t, model.SetRegular, "beta\n")
	regC := fileFixture(t, model.SetRegular, "gamma\n")
	execA := fileFixture(t, model.SetExecutable, "alpha\n")
	execB := fileFixture(t, model.SetExecutable, "beta\n")
	linkA := fileFixture(t, model.SetSymlink, "../target-a")
	linkB := fileFixture(t, model.SetSymlink, "../target-b")
	binNul := fileFixture(t, model.SetRegular, "hdr\x00body")
	binBadUTF8 := fileFixture(t, model.SetRegular, "\xff\xfe\xfd")

	for _, tc := range []struct {
		name string
		c    FileConflict
		want FileConflictKind
	}{
		{"delete_modify_left_absent", FileConflict{regA, absent, regB}, ConflictDeleteModify},
		{"delete_modify_with_mode", FileConflict{regA, execA, absent}, ConflictDeleteModify},
		{"delete_modify_with_symlink", FileConflict{linkA, absent, linkB}, ConflictDeleteModify},
		{"symlink_vs_symlink", FileConflict{linkA, linkB, fileFixture(t, model.SetSymlink, "c")}, ConflictSymlink},
		{"symlink_vs_regular", FileConflict{regA, linkA, regB}, ConflictSymlink},
		{"symlink_vs_exec", FileConflict{regA, linkA, execA}, ConflictSymlink},
		{"mode_exec_vs_reg", FileConflict{regA, execA, regB}, ConflictMode},
		{"mode_exec_both_diff", FileConflict{regA, execA, execB}, ConflictMode},
		{"mode_add_add_different_mode", FileConflict{absent, execA, regB}, ConflictMode},
		{"mode_both_changed_from_exec", FileConflict{execA, regB, regC}, ConflictMode},
		{"binary_nul_vs_text", FileConflict{regA, binNul, regB}, ConflictBinary},
		{"binary_non_utf8", FileConflict{binNul, binBadUTF8, regB}, ConflictBinary},
		{"add_add_text", FileConflict{absent, regA, regB}, ConflictAddAdd},
		{"content_text", FileConflict{regA, regB, regC}, ConflictContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, swap := range []bool{false, true} {
				c := tc.c
				if swap {
					c.Left, c.Right = c.Right, c.Left
				}
				got, err := ClassifyFileConflict(c)
				if err != nil || got != tc.want {
					t.Fatalf("swap=%v got=%q err=%v want=%q", swap, got, err, tc.want)
				}
			}
		})
	}
	for _, nonConflict := range []FileConflict{
		{regA, regA, regB},
		{regA, regB, regA},
		{absent, absent, absent},
		{regA, absent, absent},
		{FileVersion{}, regA, regB},
	} {
		if got, err := ClassifyFileConflict(nonConflict); err != ErrFileState || got != "" {
			t.Fatalf("non-conflict accepted: %v -> %q, %v", nonConflict, got, err)
		}
	}

	// Verify ResolveCanonicalFileEntries + ResolveCanonicalTreeFiles across all
	// C1 conflict categories in a single canonical DAG.
	ctx := context.Background()
	repo := [16]byte{11}
	pBin, _ := model.NewPath([]byte("a-bin"))
	pDel, _ := model.NewPath([]byte("b-del"))
	pLink, _ := model.NewPath([]byte("c-link"))
	pMode, _ := model.NewPath([]byte("d-mode"))
	pAuto, _ := model.NewPath([]byte("e-auto"))

	type blobDef struct {
		raw []byte
	}
	raws := map[string][]byte{
		"bin0":  {0x00, 0x01},
		"bin1":  {0x00, 0x02},
		"bin2":  {0xff, 0xfe},
		"del0":  []byte("old"),
		"del2":  []byte("modified"),
		"link0": []byte("a"),
		"link1": []byte("b"),
		"mode0": []byte("run"),
		"mode2": []byte("run-v2"),
		"auto1": []byte("ok"),
	}
	blobs := make(map[model.BlobID][]byte)
	ids := make(map[string]model.BlobID)
	for k, v := range raws {
		id, frame := testCanonicalBlob(t, v)
		blobs[id] = frame
		ids[k] = id
	}
	makeCommit := func(parents []model.ChangesetID, ops ...model.Operation) derived.TreeSourceFrame {
		cs, err := model.NewChangeset(model.ChangesetInput{RepoID: repo, Parents: parents, Operations: ops})
		if err != nil {
			t.Fatal(err)
		}
		id, err := model.HashChangeset(ctx, cs)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := model.EncodeChangeset(ctx, &buf, cs); err != nil {
			t.Fatal(err)
		}
		return derived.TreeSourceFrame{ID: id, Frame: buf.Bytes()}
	}
	opSet := func(p model.Path, tag model.OperationTag, key string) model.Operation {
		id := ids[key]
		op, err := model.NewOperation(p, tag, &id)
		if err != nil {
			t.Fatal(err)
		}
		return op
	}
	opDel := func(p model.Path) model.Operation {
		op, err := model.NewOperation(p, model.Delete, nil)
		if err != nil {
			t.Fatal(err)
		}
		return op
	}

	base := makeCommit(nil,
		opSet(pBin, model.SetRegular, "bin0"),
		opSet(pDel, model.SetRegular, "del0"),
		opSet(pLink, model.SetSymlink, "link0"),
		opSet(pMode, model.SetRegular, "mode0"),
	)
	left := makeCommit([]model.ChangesetID{base.ID},
		opSet(pBin, model.SetRegular, "bin1"),
		opDel(pDel),
		opSet(pLink, model.SetSymlink, "link1"),
		opSet(pMode, model.SetExecutable, "mode0"),
		opSet(pAuto, model.SetRegular, "auto1"),
	)
	right := makeCommit([]model.ChangesetID{base.ID},
		opSet(pBin, model.SetRegular, "bin2"),
		opSet(pDel, model.SetRegular, "del2"),
		opSet(pLink, model.SetRegular, "mode0"),
		opSet(pMode, model.SetRegular, "mode2"),
	)

	graph := derived.TreeObjectGraphBudget{Graph: derived.TreeGraphBudget{Visits: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, ContextBytes: 64 << 20}, BlobBytes: 1 << 20}
	step := derived.TreeCheckedWriteBudget{Parent: graph, Candidate: graph, Rewrite: derived.TreeChangesetBudget{Rewrite: derived.TreeRewriteBudget{Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes, WriteBytes: 4096 * derived.MaxTreePageBytes}, Operations: 4096, InputBytes: model.MaxChangesetPayload}}
	enum := derived.TreeEntriesBudget{Graph: graph.Graph, Entries: 16, PathBytes: 1024}
	budget := TreeFilesMergeBudget{
		Replay:      derived.TreeReplayBudget{Sources: 4, SourceBytes: 1 << 20, Pages: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, Step: step},
		Enumeration: [3]derived.TreeEntriesBudget{enum, enum, enum},
		Merge:       FileMergeBudget{Entries: 16, PathBytes: 1024, Payload: 4096},
	}

	selected := [3]model.ChangesetID{base.ID, left.ID, right.ID}
	sources := []derived.TreeSourceFrame{base, left, right}
	_, conflicts, _, err := MergeCanonicalTreeFiles(ctx, repo, selected, sources, blobs, budget)
	if err != nil || len(conflicts) != 4 {
		t.Fatalf("got conflicts=%v err=%v", conflicts, err)
	}
	wantKinds := []FileConflictKind{ConflictBinary, ConflictDeleteModify, ConflictSymlink, ConflictMode}
	for i, c := range conflicts {
		k, err := ClassifyFileConflict(c.Sides)
		if err != nil || k != wantKinds[i] {
			t.Fatalf("conflict %d (%s): got=%q err=%v want=%q", i, c.Path.Bytes(), k, err, wantKinds[i])
		}
	}

	manualBin := fileFixture(t, model.SetRegular, "\x00merged")
	manualLink := fileFixture(t, model.SetSymlink, "../final")
	manualMode := fileFixture(t, model.SetExecutable, "run-final")
	resolutions := []ResolvedFileEntry{
		{Path: pBin, Version: manualBin},
		{Path: pDel, Version: AbsentFile()},
		{Path: pLink, Version: manualLink},
		{Path: pMode, Version: manualMode},
	}
	resolved, _, err := ResolveCanonicalTreeFiles(ctx, repo, selected, sources, blobs, resolutions, budget)
	if err != nil {
		t.Fatal(err)
	}
	want := []ResolvedFileEntry{
		{Path: pBin, Version: manualBin},
		{Path: pDel, Version: AbsentFile()},
		{Path: pLink, Version: manualLink},
		{Path: pMode, Version: manualMode},
		{Path: pAuto, Version: fileFixture(t, model.SetRegular, "ok")},
	}
	if len(resolved) != len(want) {
		t.Fatalf("len=%d want=%d", len(resolved), len(want))
	}
	for i := range want {
		if resolved[i] != want[i] {
			t.Fatalf("entry %d=%v want=%v", i, resolved[i], want[i])
		}
	}
	if _, _, err := ResolveCanonicalTreeFiles(ctx, repo, selected, sources, blobs, resolutions[:3], budget); err != ErrFileState {
		t.Fatalf("partial resolutions accepted: %v", err)
	}
	// ResolveCanonicalFileEntries matches canonical slice parity.
	canonEntries := []CanonicalFileMergeEntry{
		{Path: pBin, Sides: [3]CanonicalFileSide{{true, model.SetRegular, ids["bin0"], blobs[ids["bin0"]]}, {true, model.SetRegular, ids["bin1"], blobs[ids["bin1"]]}, {true, model.SetRegular, ids["bin2"], blobs[ids["bin2"]]}}},
		{Path: pDel, Sides: [3]CanonicalFileSide{{true, model.SetRegular, ids["del0"], blobs[ids["del0"]]}, {}, {true, model.SetRegular, ids["del2"], blobs[ids["del2"]]}}},
	}
	canonResolved, err := ResolveCanonicalFileEntries(ctx, canonEntries, resolutions[:2], budget.Merge)
	if err != nil || len(canonResolved) != 2 || canonResolved[0].Version != manualBin || !canonResolved[1].Version.IsAbsent() {
		t.Fatalf("canonResolved=%v err=%v", canonResolved, err)
	}
}

func TestFilterFileConflictsPermissionMatrix(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	repoEngine, pathEngine, id, scope := testAuthFixture(t, now)
	ctx := context.Background()
	p := func(s string) model.Path {
		out, err := model.NewPath([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	a := fileFixture(t, model.SetRegular, "a")
	b := fileFixture(t, model.SetRegular, "b")
	c := fileFixture(t, model.SetExecutable, "c")
	link := fileFixture(t, model.SetSymlink, "x")
	bin := fileFixture(t, model.SetRegular, "\x00bin")

	allConflicts := []PathFileConflict{
		{Path: p("%73ecret/conflict"), Sides: FileConflict{a, b, c}},
		{Path: p("locked/sub/file"), Sides: FileConflict{a, link, b}},
		{Path: p("public-sibling/file"), Sides: FileConflict{a, b, bin}},
		{Path: p("public/bin"), Sides: FileConflict{a, b, bin}},
		{Path: p("public/del"), Sides: FileConflict{a, AbsentFile(), b}},
		{Path: p("secret/allowed_child/bypass"), Sides: FileConflict{a, b, c}},
		{Path: p("secret/file"), Sides: FileConflict{a, b, c}},
	}
	// Caller lacks explicit grant on "%73ecret" and "public-sibling", plus denied
	// on "locked" (traverse) and "secret" (read overrides deeper allow).
	visible, err := FilterFileConflicts(ctx, pathEngine, id, scope, 0, allConflicts)
	if err != nil {
		t.Fatal(err)
	}
	if len(visible) != 2 || visible[0] != allConflicts[3] || visible[1] != allConflicts[4] {
		t.Fatalf("unexpected visible conflicts: %v", visible)
	}
	// Mutating output slice does not affect input slice.
	visible[0] = PathFileConflict{}
	if allConflicts[3].Path.Compare(p("public/bin")) != 0 {
		t.Fatal("input conflicts mutated")
	}

	// All hidden conflicts are indistinguishable from zero conflicts.
	hiddenOnly := []PathFileConflict{allConflicts[1], allConflicts[5], allConflicts[6]}
	gotHidden, err := FilterFileConflicts(ctx, pathEngine, id, scope, 0, hiddenOnly)
	gotEmpty, errEmpty := FilterFileConflicts(ctx, pathEngine, id, scope, 0, nil)
	if err != nil || errEmpty != nil || gotHidden != nil || gotEmpty != nil {
		t.Fatalf("hidden vs empty leakage: hidden=(%v,%v) empty=(%v,%v)", gotHidden, err, gotEmpty, errEmpty)
	}

	// Unauthorized callers fail closed even on nil conflicts.
	expired := id
	expired.ExpiresAt = now.Add(-time.Second)
	wrongScope := authz.RepositoryScope{TenantID: "other", RepositoryID: "repo-1"}
	noReadEngine, err := authz.NewPathPolicy(authz.PathPolicy{
		Scope: scope,
		Rules: []authz.PathRule{{Principal: id.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathList}}},
	}, repoEngine)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		engine  *authz.PathPolicyEngine
		id      authz.Identity
		scope   authz.RepositoryScope
		version uint64
	}{
		{"nil_engine", nil, id, scope, 0},
		{"expired_identity", pathEngine, expired, scope, 0},
		{"wrong_scope", pathEngine, id, wrongScope, 0},
		{"stale_version", pathEngine, id, scope, 1},
		{"no_root_traverse", noReadEngine, id, scope, 0},
	} {
		if out, err := FilterFileConflicts(ctx, tc.engine, tc.id, tc.scope, tc.version, nil); err != authz.ErrPathDenied || out != nil {
			t.Fatalf("%s: got out=%v err=%v", tc.name, out, err)
		}
	}

	// Malformed/unsorted/non-conflict inputs fail closed for authorized caller.
	for _, bad := range [][]PathFileConflict{
		{allConflicts[4], allConflicts[3]},
		{allConflicts[3], allConflicts[3]},
		{{Path: model.Path{}, Sides: FileConflict{a, b, c}}},
		{{Path: p("public/ok"), Sides: FileConflict{a, a, b}}},
	} {
		if out, err := FilterFileConflicts(ctx, pathEngine, id, scope, 0, bad); err != ErrFileState || out != nil {
			t.Fatalf("bad conflicts accepted: %v -> out=%v err=%v", bad, out, err)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if out, err := FilterFileConflicts(cancelled, pathEngine, id, scope, 0, allConflicts); err != context.Canceled || out != nil {
		t.Fatalf("cancelled: out=%v err=%v", out, err)
	}
	if out, err := FilterFileConflicts(nil, pathEngine, id, scope, 0, allConflicts); err != ErrFileState || out != nil {
		t.Fatalf("nil ctx: out=%v err=%v", out, err)
	}

	// Concurrent policy update during filtering must either succeed consistently
	// or fail cleanly with ErrPathDenied (never partial/race).
	adminID := authz.Identity{
		Principal: authz.PrincipalID{Issuer: "https://issuer.local", Subject: "admin", Class: authz.Human},
		Audience:  "canopy-control",
		ExpiresAt: now.Add(time.Hour),
	}
	racePolicy := authz.RepositoryPolicy{
		Scope: scope,
		Roles: []authz.RepositoryRole{
			{Name: "writer", Allow: []authz.RepositoryCapability{authz.RepositoryRead}},
			{Name: "admin", Allow: []authz.RepositoryCapability{authz.RepositoryRead, authz.RepositoryAdmin}},
		},
		Members: []authz.RepositoryMember{
			{Principal: id.Principal, Active: true, Roles: []string{"writer"}},
			{Principal: adminID.Principal, Active: true, Roles: []string{"admin"}},
		},
	}
	raceRepo, err := authz.NewRepositoryPolicy(racePolicy, id.Audience, func() (time.Time, error) { return now, nil })
	if err != nil {
		t.Fatal(err)
	}
	racePath, err := authz.NewPathPolicy(authz.PathPolicy{
		Scope: scope,
		Rules: []authz.PathRule{
			{Principal: id.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList}},
			{Principal: id.Principal, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathList, authz.PathRead}},
		},
	}, raceRepo)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := FilterFileConflicts(ctx, racePath, id, scope, 0, allConflicts)
			if err != nil {
				if err != authz.ErrPathDenied || out != nil {
					errs <- err
				}
				return
			}
			if len(out) != 2 {
				errs <- errors.New("partial filtered conflict slice observed")
			}
		}()
	}
	nextPolicy := racePolicy
	nextPolicy.Version = 1
	if err := raceRepo.Update(ctx, adminID, scope, 0, nextPolicy); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestPublishResolvedTreeMergeBlocksUnresolvedAndHidden(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	ctx := context.Background()
	repoID := [16]byte{21}
	repoEngine, pathEngine, id, authScope := testAuthFixture(t, now)

	path := func(s string) model.Path {
		out, err := model.NewPath([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	pBin := path("public/bin")
	pDel := path("public/del")
	pLink := path("public/link")
	pMode := path("public/mode")
	pSame := path("public/same")
	pRO := path("readonly/mod")
	pSecret := path("secret/hidden")

	raws := map[string][]byte{
		"bin0":  {0x00, 0x10},
		"bin1":  {0x00, 0x20},
		"bin2":  {0xff, 0x30},
		"del0":  []byte("base"),
		"del2":  []byte("edit"),
		"link0": []byte("l0"),
		"link1": []byte("l1"),
		"mode0": []byte("sh"),
		"mode2": []byte("sh-2"),
		"same":  []byte("unchanged"),
		"ro0":   []byte("ro-base"),
		"ro2":   []byte("ro-right"),
		"sec0":  []byte("top-secret"),
		"sec1":  []byte("secret-left"),
		"sec2":  []byte("secret-right"),
	}
	blobs := make(map[model.BlobID][]byte)
	ids := make(map[string]model.BlobID)
	for k, v := range raws {
		bid, frame := testCanonicalBlob(t, v)
		blobs[bid] = frame
		ids[k] = bid
	}
	opSet := func(p model.Path, tag model.OperationTag, key string) model.Operation {
		bid := ids[key]
		op, err := model.NewOperation(p, tag, &bid)
		if err != nil {
			t.Fatal(err)
		}
		return op
	}
	opDel := func(p model.Path) model.Operation {
		op, err := model.NewOperation(p, model.Delete, nil)
		if err != nil {
			t.Fatal(err)
		}
		return op
	}
	makeCommit := func(parents []model.ChangesetID, ops ...model.Operation) derived.TreeSourceFrame {
		cs, err := model.NewChangeset(model.ChangesetInput{RepoID: repoID, Parents: parents, Operations: ops})
		if err != nil {
			t.Fatal(err)
		}
		cid, err := model.HashChangeset(ctx, cs)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := model.EncodeChangeset(ctx, &buf, cs); err != nil {
			t.Fatal(err)
		}
		return derived.TreeSourceFrame{ID: cid, Frame: buf.Bytes()}
	}

	graph := derived.TreeObjectGraphBudget{Graph: derived.TreeGraphBudget{Visits: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, ContextBytes: 64 << 20}, BlobBytes: 1 << 20}
	step := derived.TreeCheckedWriteBudget{Parent: graph, Candidate: graph, Rewrite: derived.TreeChangesetBudget{Rewrite: derived.TreeRewriteBudget{Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes, WriteBytes: 4096 * derived.MaxTreePageBytes}, Operations: 4096, InputBytes: model.MaxChangesetPayload}}
	enum := derived.TreeEntriesBudget{Graph: graph.Graph, Entries: 32, PathBytes: 4096}
	mergeBudget := TreeFilesMergeBudget{
		Replay:      derived.TreeReplayBudget{Sources: 8, SourceBytes: 1 << 20, Pages: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, Step: step},
		Enumeration: [3]derived.TreeEntriesBudget{enum, enum, enum},
		Merge:       FileMergeBudget{Entries: 32, PathBytes: 4096, Payload: 8192},
	}
	prepBudget := FilePreparationBudget{Entries: 32, PathBytes: 4096, Payload: 8192, Frames: 16384}
	csBudget := changesets.Budget{
		MaxPayloadBytes: 64 << 10, MaxParents: 8, MaxOperations: 64, MaxAliasBytes: 256, MaxDuration: 5 * time.Second,
		Tree: changesets.TreeBudget{MaxPages: 64, MaxEntries: 64, MaxReadBytes: 64 << 10, MaxMemoryBytes: 64 << 10, MaxSteps: 64, MaxQueue: 64},
	}

	base := makeCommit(nil,
		opSet(pBin, model.SetRegular, "bin0"),
		opSet(pDel, model.SetRegular, "del0"),
		opSet(pLink, model.SetSymlink, "link0"),
		opSet(pMode, model.SetRegular, "mode0"),
		opSet(pSame, model.SetRegular, "same"),
		opSet(pSecret, model.SetRegular, "sec0"),
	)
	left := makeCommit([]model.ChangesetID{base.ID},
		opSet(pBin, model.SetRegular, "bin1"),
		opSet(pDel, model.SetRegular, "del2"),
		opSet(pLink, model.SetSymlink, "link1"),
		opSet(pMode, model.SetExecutable, "mode0"),
	)
	right := makeCommit([]model.ChangesetID{base.ID},
		opSet(pBin, model.SetRegular, "bin2"),
		opDel(pDel),
		opSet(pLink, model.SetRegular, "mode0"),
		opSet(pMode, model.SetRegular, "mode2"),
	)

	newHarness := func(parentIDs ...model.ChangesetID) (*fakeMetadataPort, *fakeTreeValidator, MergePublishPorts) {
		meta := newFakeMetadataPort()
		for i, pid := range parentIDs {
			meta.pubs[pid] = metadata.Publication{
				Repository: repoID, Changeset: pid,
				ID: metadata.PublicationID("parent-" + string(rune('a'+i))), Event: metadata.EventID("ev-" + string(rune('a'+i))),
			}
		}
		tv := &fakeTreeValidator{}
		return meta, tv, MergePublishPorts{
			Authz:      pathEngine,
			RepoAuthz:  repoEngine,
			Changesets: changesets.Ports{Aliases: fakeAliasLookup{state: changesets.AliasAbsentState}, Trees: tv},
			Metadata:   meta,
		}
	}

	scope := metadata.Scope{Repository: repoID, Principal: id.Principal.Subject, Session: "sess-1", PolicyVersion: 0}
	baseReq := MergePublishRequest{
		Scope:           scope,
		AuthScope:       authScope,
		Selected:        [3]model.ChangesetID{base.ID, left.ID, right.ID},
		Sources:         []derived.TreeSourceFrame{base, left, right},
		Blobs:           blobs,
		Mutation:        metadata.Mutation{Key: "merge-1", RequestDigest: [32]byte{1}},
		Event:           "evt-merge-1",
		Base:            changesets.BaseExpectation{Mode: changesets.BaseDetached},
		MergeBudget:     mergeBudget,
		PrepBudget:      prepBudget,
		ChangesetBudget: csBudget,
	}

	// 1. Unresolved visible conflicts MUST block publication and return authorized conflicts.
	meta, tv, ports := newHarness(left.ID, right.ID)
	res, err := PublishResolvedTreeMerge(ctx, id, baseReq, ports)
	if err != ErrFileConflictUnresolved || res.Published || len(res.Conflicts) != 4 || meta.publishCall != 0 || tv.calls != 0 {
		t.Fatalf("unresolved published/leaked: res=%+v err=%v pubCalls=%d tvCalls=%d", res, err, meta.publishCall, tv.calls)
	}

	// 2. Partial explicit resolutions MUST block publication.
	partialReq := baseReq
	resolvedBin := fileFixture(t, model.SetRegular, "\x00merged")
	resolvedLink := fileFixture(t, model.SetSymlink, "../final")
	resolvedMode := fileFixture(t, model.SetExecutable, "run-final")
	partialReq.Resolutions = []ResolvedFileEntry{{Path: pBin, Version: resolvedBin}, {Path: pDel, Version: AbsentFile()}}
	if res, err := PublishResolvedTreeMerge(ctx, id, partialReq, ports); err != ErrFileState || res.Published || len(res.Conflicts) != 4 || meta.publishCall != 0 {
		t.Fatalf("partial resolution published: res=%+v err=%v pubCalls=%d", res, err, meta.publishCall)
	}

	// 3. Complete explicit resolutions publish cleanly even when untouched secret/hidden exists.
	fullReq := baseReq
	fullReq.Resolutions = []ResolvedFileEntry{
		{Path: pBin, Version: resolvedBin},
		{Path: pDel, Version: AbsentFile()},
		{Path: pLink, Version: resolvedLink},
		{Path: pMode, Version: resolvedMode},
	}
	res, err = PublishResolvedTreeMerge(ctx, id, fullReq, ports)
	if err != nil || !res.Published || meta.publishCall != 1 || tv.calls != 1 {
		t.Fatalf("resolved merge failed: res=%+v err=%v pubCalls=%d tvCalls=%d", res, err, meta.publishCall, tv.calls)
	}
	snap := meta.lastReq.Changeset.Snapshot()
	if len(snap.Parents) != 2 || snap.Parents[0] != left.ID || snap.Parents[1] != right.ID {
		t.Fatalf("unexpected merge parents: %v", snap.Parents)
	}
	// Only the 4 changed files appear in delta operations (public/same and secret/hidden omitted).
	if len(res.Operations) != 4 || len(snap.Operations) != 4 {
		t.Fatalf("unexpected operation count: %d / %d", len(res.Operations), len(snap.Operations))
	}
	if snap.Operations[0].Path() != pBin || snap.Operations[0].Tag() != model.SetRegular ||
		snap.Operations[1].Path() != pDel || snap.Operations[1].Tag() != model.Delete ||
		snap.Operations[2].Path() != pLink || snap.Operations[2].Tag() != model.SetSymlink ||
		snap.Operations[3].Path() != pMode || snap.Operations[3].Tag() != model.SetExecutable {
		t.Fatalf("unexpected operations: %+v", snap.Operations)
	}

	// 4. Hidden conflict MUST block publication AND suppress all hidden conflicts.
	leftSecret := makeCommit([]model.ChangesetID{base.ID}, opSet(pSecret, model.SetRegular, "sec1"))
	rightSecret := makeCommit([]model.ChangesetID{base.ID}, opSet(pSecret, model.SetRegular, "sec2"))
	metaH, tvH, portsH := newHarness(leftSecret.ID, rightSecret.ID)
	hiddenReq := baseReq
	hiddenReq.Selected = [3]model.ChangesetID{base.ID, leftSecret.ID, rightSecret.ID}
	hiddenReq.Sources = []derived.TreeSourceFrame{base, leftSecret, rightSecret}
	if res, err := PublishResolvedTreeMerge(ctx, id, hiddenReq, portsH); err != authz.ErrPathDenied || res.Published || res.Conflicts != nil || metaH.publishCall != 0 || tvH.calls != 0 {
		t.Fatalf("hidden conflict leaked/published: res=%+v err=%v pubCalls=%d", res, err, metaH.publishCall)
	}
	// Hidden-path resolution probe fails with ErrPathDenied without revealing conflict presence.
	probeReq := hiddenReq
	probeReq.Resolutions = []ResolvedFileEntry{{Path: pSecret, Version: AbsentFile()}}
	if res, err := PublishResolvedTreeMerge(ctx, id, probeReq, portsH); err != authz.ErrPathDenied || res.Published || metaH.publishCall != 0 {
		t.Fatalf("hidden probe leaked: res=%+v err=%v pubCalls=%d", res, err, metaH.publishCall)
	}

	// 5. Read-only target modified cleanly by right MUST fail authorization and never publish.
	rightRO := makeCommit([]model.ChangesetID{base.ID}, opSet(pRO, model.SetRegular, "ro2"))
	metaRO, _, portsRO := newHarness(base.ID, rightRO.ID)
	roReq := baseReq
	roReq.Selected = [3]model.ChangesetID{base.ID, base.ID, rightRO.ID}
	roReq.Sources = []derived.TreeSourceFrame{base, rightRO}
	if res, err := PublishResolvedTreeMerge(ctx, id, roReq, portsRO); err != authz.ErrPathDenied || res.Published || metaRO.publishCall != 0 {
		t.Fatalf("readonly write succeeded: res=%+v err=%v pubCalls=%d", res, err, metaRO.publishCall)
	}

	// 6. Incompatible file/directory ancestor in merged tree and TreeValidator failures block Publish.
	pDir := path("public/dir")
	pDirChild := path("public/dir/child")
	leftAnc := makeCommit([]model.ChangesetID{base.ID}, opSet(pDir, model.SetRegular, "same"))
	rightAnc := makeCommit([]model.ChangesetID{base.ID}, opSet(pDirChild, model.SetRegular, "same"))
	metaAnc, tvAnc, portsAnc := newHarness(leftAnc.ID, rightAnc.ID)
	ancReq := baseReq
	ancReq.Selected = [3]model.ChangesetID{base.ID, leftAnc.ID, rightAnc.ID}
	ancReq.Sources = []derived.TreeSourceFrame{base, leftAnc, rightAnc}
	if res, err := PublishResolvedTreeMerge(ctx, id, ancReq, portsAnc); err != ErrFileState || res.Published || metaAnc.publishCall != 0 || tvAnc.calls != 0 {
		t.Fatalf("impossible ancestor published: res=%+v err=%v pubCalls=%d", res, err, metaAnc.publishCall)
	}
	tv.err = metadata.ErrConflict
	meta.publishCall = 0
	if res, err := PublishResolvedTreeMerge(ctx, id, fullReq, ports); err == nil || res.Published || meta.publishCall != 0 {
		t.Fatalf("tree validation error still published: res=%+v err=%v pubCalls=%d", res, err, meta.publishCall)
	}

	// 7. Policy version bump after validation but before Publish aborts cleanly before Publish.
	adminID := authz.Identity{
		Principal: authz.PrincipalID{Issuer: "https://issuer.local", Subject: "admin", Class: authz.Human},
		Audience:  "canopy-control",
		ExpiresAt: now.Add(time.Hour),
	}
	bumpPolicy := authz.RepositoryPolicy{
		Scope: authScope,
		Roles: []authz.RepositoryRole{
			{Name: "writer", Allow: []authz.RepositoryCapability{authz.RepositoryRead, authz.RepositoryWrite}},
			{Name: "admin", Allow: []authz.RepositoryCapability{authz.RepositoryRead, authz.RepositoryAdmin}},
		},
		Members: []authz.RepositoryMember{
			{Principal: id.Principal, Active: true, Roles: []string{"writer"}},
			{Principal: adminID.Principal, Active: true, Roles: []string{"admin"}},
		},
	}
	bumpRepo, err := authz.NewRepositoryPolicy(bumpPolicy, id.Audience, func() (time.Time, error) { return now, nil })
	if err != nil {
		t.Fatal(err)
	}
	bumpPath, err := authz.NewPathPolicy(authz.PathPolicy{
		Scope: authScope,
		Rules: []authz.PathRule{
			{Principal: id.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse}},
			{Principal: id.Principal, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathRead, authz.PathWrite}},
		},
	}, bumpRepo)
	if err != nil {
		t.Fatal(err)
	}
	metaBump, tvBump, portsBump := newHarness(left.ID, right.ID)
	portsBump.Authz = bumpPath
	portsBump.RepoAuthz = bumpRepo
	tvBump.onValidate = func() {
		next := bumpPolicy
		next.Version = 1
		if err := bumpRepo.Update(ctx, adminID, authScope, 0, next); err != nil {
			t.Fatal(err)
		}
	}
	if res, err := PublishResolvedTreeMerge(ctx, id, fullReq, portsBump); err != authz.ErrPathDenied || res.Published || metaBump.publishCall != 0 {
		t.Fatalf("stale policy published: res=%+v err=%v pubCalls=%d", res, err, metaBump.publishCall)
	}

	// 8. RepositoryRead-only caller and missing RepoAuthz MUST fail closed even on empty/no-op merge.
	readOnlyPolicy := authz.RepositoryPolicy{
		Scope:   authScope,
		Roles:   []authz.RepositoryRole{{Name: "reader", Allow: []authz.RepositoryCapability{authz.RepositoryRead}}},
		Members: []authz.RepositoryMember{{Principal: id.Principal, Active: true, Roles: []string{"reader"}}},
	}
	roRepo, err := authz.NewRepositoryPolicy(readOnlyPolicy, id.Audience, func() (time.Time, error) { return now, nil })
	if err != nil {
		t.Fatal(err)
	}
	roPath, err := authz.NewPathPolicy(authz.PathPolicy{
		Scope: authScope,
		Rules: []authz.PathRule{
			{Principal: id.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse}},
			{Principal: id.Principal, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathRead, authz.PathWrite}},
		},
	}, roRepo)
	if err != nil {
		t.Fatal(err)
	}
	noopReq := baseReq
	noopReq.Selected = [3]model.ChangesetID{base.ID, base.ID, base.ID}
	noopReq.Sources = []derived.TreeSourceFrame{base}
	metaNoWrite, _, portsNoWrite := newHarness(base.ID)
	portsNoWrite.Authz = roPath
	portsNoWrite.RepoAuthz = roRepo
	if res, err := PublishResolvedTreeMerge(ctx, id, noopReq, portsNoWrite); err != authz.ErrPathDenied || res.Published || metaNoWrite.publishCall != 0 {
		t.Fatalf("read-only user published no-op merge: res=%+v err=%v pubCalls=%d", res, err, metaNoWrite.publishCall)
	}
	portsNilRepo := portsNoWrite
	portsNilRepo.RepoAuthz = nil
	if res, err := PublishResolvedTreeMerge(ctx, id, noopReq, portsNilRepo); err != authz.ErrPathDenied || res.Published || metaNoWrite.publishCall != 0 {
		t.Fatalf("nil RepoAuthz published no-op merge: res=%+v err=%v pubCalls=%d", res, err, metaNoWrite.publishCall)
	}

	// 9. Caller-supplied Parents must keep FirstParent == Selected[1] (and empty for BaseRoot).
	badParentReq := fullReq
	badParentReq.Parents = []model.ChangesetID{right.ID, left.ID}
	if res, err := PublishResolvedTreeMerge(ctx, id, badParentReq, ports); err != ErrFileState || res.Published || meta.publishCall != 0 {
		t.Fatalf("mismatched first parent accepted: res=%+v err=%v pubCalls=%d", res, err, meta.publishCall)
	}
	badRootReq := fullReq
	badRootReq.Base = changesets.BaseExpectation{Mode: changesets.BaseRoot}
	badRootReq.Parents = []model.ChangesetID{left.ID}
	if res, err := PublishResolvedTreeMerge(ctx, id, badRootReq, ports); err != ErrFileState || res.Published || meta.publishCall != 0 {
		t.Fatalf("BaseRoot with non-empty parents accepted: res=%+v err=%v pubCalls=%d", res, err, meta.publishCall)
	}

	// 10. Batched SourceAccess handles >1 MiB aggregate path bytes in FilterFileConflicts and PublishResolvedTreeMerge.
	var largeConflicts []PathFileConflict
	var largeOpsRight []model.Operation
	reg1, reg2 := fileFixture(t, model.SetRegular, "x"), fileFixture(t, model.SetRegular, "y")
	comp := string(bytes.Repeat([]byte{'d'}, 255))
	basePrefix := "public/"
	for d := 0; d < 28; d++ {
		basePrefix += comp + "/"
	}
	for d := 0; d < 10; d++ {
		dirPrefix := basePrefix + string([]byte{'s', byte('0' + d)}) + "/"
		for f := 0; f < 16; f++ {
			name := dirPrefix + string([]byte{'f', byte('a' + f)})
			lp := path(name)
			largeConflicts = append(largeConflicts, PathFileConflict{Path: lp, Sides: FileConflict{fileFixture(t, model.SetRegular, "b"), reg1, reg2}})
			if len(largeOpsRight) < 80 {
				largeOpsRight = append(largeOpsRight, opSet(lp, model.SetRegular, "del2"))
			}
		}
	}
	filteredLarge, err := FilterFileConflicts(ctx, pathEngine, id, authScope, 0, largeConflicts)
	if err != nil || len(filteredLarge) != 160 {
		t.Fatalf("large FilterFileConflicts (>1 MiB path bytes) failed: len=%d err=%v", len(filteredLarge), err)
	}
	largeBase := makeCommit(nil)
	largeLeft := makeCommit([]model.ChangesetID{largeBase.ID})
	largeRight := makeCommit([]model.ChangesetID{largeBase.ID}, largeOpsRight...)
	metaLarge, tvLarge, portsLarge := newHarness(largeLeft.ID, largeRight.ID)
	largeEnum := derived.TreeEntriesBudget{Graph: graph.Graph, Entries: 512, PathBytes: 4 << 20}
	largeReplay := mergeBudget.Replay
	largeReplay.SourceBytes = 8 << 20
	largeMergeBudget := TreeFilesMergeBudget{
		Replay:      largeReplay,
		Enumeration: [3]derived.TreeEntriesBudget{largeEnum, largeEnum, largeEnum},
		Merge:       FileMergeBudget{Entries: 512, PathBytes: 2 << 20, Payload: 64 << 10},
	}
	largeReq := MergePublishRequest{
		Scope:           scope,
		AuthScope:       authScope,
		Selected:        [3]model.ChangesetID{largeBase.ID, largeLeft.ID, largeRight.ID},
		Sources:         []derived.TreeSourceFrame{largeBase, largeLeft, largeRight},
		Blobs:           blobs,
		Mutation:        metadata.Mutation{Key: "merge-large", RequestDigest: [32]byte{2}},
		Event:           "evt-merge-large",
		Base:            changesets.BaseExpectation{Mode: changesets.BaseDetached},
		MergeBudget:     largeMergeBudget,
		PrepBudget:      FilePreparationBudget{Entries: 512, PathBytes: 2 << 20, Payload: 64 << 10, Frames: 128 << 10},
		ChangesetBudget: changesets.Budget{MaxPayloadBytes: 4 << 20, MaxParents: 8, MaxOperations: 512, MaxAliasBytes: 256, MaxDuration: 5 * time.Second, Tree: csBudget.Tree},
	}
	if res, err := PublishResolvedTreeMerge(ctx, id, largeReq, portsLarge); err != nil || !res.Published || metaLarge.publishCall != 1 || tvLarge.calls != 1 {
		t.Fatalf("large PublishResolvedTreeMerge (>1 MiB path bytes) failed: res=%+v err=%v pubCalls=%d", res, err, metaLarge.publishCall)
	}

	// 11. PathList omission/denial checks in FilterFileConflicts and PublishResolvedTreeMerge.
	noRootListRepo, noRootListPath, idList, scopeList := testAuthFixture(t, now,
		authz.PathRule{Principal: id.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse}},
		authz.PathRule{Principal: id.Principal, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead, authz.PathWrite}},
	)
	listConflicts := []PathFileConflict{{Path: pBin, Sides: FileConflict{fileFixture(t, model.SetRegular, "b"), reg1, reg2}}}
	if vis, err := FilterFileConflicts(ctx, noRootListPath, idList, scopeList, 0, listConflicts); err != nil || vis != nil {
		t.Fatalf("missing ROOT PathList exposed conflict: vis=%v err=%v", vis, err)
	}
	metaList, _, portsNoRootList := newHarness(left.ID, right.ID)
	portsNoRootList.Authz = noRootListPath
	portsNoRootList.RepoAuthz = noRootListRepo
	if res, err := PublishResolvedTreeMerge(ctx, idList, baseReq, portsNoRootList); err != authz.ErrPathDenied || res.Published || res.Conflicts != nil || metaList.publishCall != 0 {
		t.Fatalf("missing ROOT PathList disclosed/published conflict: res=%+v err=%v", res, err)
	}

	pNoRead := path("noread/conflict")
	pDenyList := path("denylist/deep/conflict")
	parentListRepo, parentListPath, _, _ := testAuthFixture(t, now,
		authz.PathRule{Principal: id.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList}},
		authz.PathRule{Principal: id.Principal, Selector: authz.PathSelector{Path: []byte("noread")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList}},
		authz.PathRule{Principal: id.Principal, Selector: authz.PathSelector{Path: []byte("denylist")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathRead, authz.PathWrite}, Deny: []authz.PathAction{authz.PathList}},
		authz.PathRule{Principal: id.Principal, Selector: authz.PathSelector{Path: []byte("denylist/deep")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead, authz.PathWrite}},
		authz.PathRule{Principal: id.Principal, Selector: authz.PathSelector{Path: []byte("public")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathRead}},
	)
	mixedListConflicts := []PathFileConflict{
		{Path: pDenyList, Sides: FileConflict{fileFixture(t, model.SetRegular, "b"), reg1, reg2}},
		{Path: pNoRead, Sides: FileConflict{fileFixture(t, model.SetRegular, "b"), reg1, reg2}},
		{Path: pBin, Sides: FileConflict{fileFixture(t, model.SetRegular, "b"), reg1, reg2}},
	}
	visMixed, err := FilterFileConflicts(ctx, parentListPath, idList, scopeList, 0, mixedListConflicts)
	if err != nil || len(visMixed) != 1 || visMixed[0].Path != pBin {
		t.Fatalf("missing/denied ancestor PathList leaked: vis=%v err=%v", visMixed, err)
	}
	denyListLeft := makeCommit([]model.ChangesetID{base.ID}, opSet(pDenyList, model.SetRegular, "same"))
	denyListRight := makeCommit([]model.ChangesetID{base.ID}, opSet(pDenyList, model.SetRegular, "del2"))
	metaDenyList, _, portsDenyList := newHarness(denyListLeft.ID, denyListRight.ID)
	portsDenyList.Authz = parentListPath
	portsDenyList.RepoAuthz = parentListRepo
	denyListReq := baseReq
	denyListReq.Selected = [3]model.ChangesetID{base.ID, denyListLeft.ID, denyListRight.ID}
	denyListReq.Sources = []derived.TreeSourceFrame{base, denyListLeft, denyListRight}
	if res, err := PublishResolvedTreeMerge(ctx, idList, denyListReq, portsDenyList); err != authz.ErrPathDenied || res.Published || res.Conflicts != nil || metaDenyList.publishCall != 0 {
		t.Fatalf("denied ancestor PathList disclosed/published conflict: res=%+v err=%v", res, err)
	}

	// 12. BaseRoot write-only caller cannot exfiltrate unchanged present files without PathRead.
	writeOnlyRepo, writeOnlyPath, _, _ := testAuthFixture(t, now,
		authz.PathRule{Principal: id.Principal, Selector: authz.PathSelector{Root: true}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList}},
		authz.PathRule{Principal: id.Principal, Selector: authz.PathSelector{Path: []byte("writeonly")}, Allow: []authz.PathAction{authz.PathTraverse, authz.PathList, authz.PathWrite}, Deny: []authz.PathAction{authz.PathRead}},
	)
	pWO := path("writeonly/secret")
	woBase := makeCommit(nil, opSet(pWO, model.SetRegular, "same"))
	metaWO, tvWO, portsWO := newHarness()
	portsWO.Authz = writeOnlyPath
	portsWO.RepoAuthz = writeOnlyRepo
	woRootReq := MergePublishRequest{
		Scope:           scope,
		AuthScope:       authScope,
		Selected:        [3]model.ChangesetID{woBase.ID, woBase.ID, woBase.ID},
		Sources:         []derived.TreeSourceFrame{woBase},
		Blobs:           blobs,
		Mutation:        metadata.Mutation{Key: "merge-wo-root", RequestDigest: [32]byte{3}},
		Event:           "evt-merge-wo-root",
		Base:            changesets.BaseExpectation{Mode: changesets.BaseRoot},
		MergeBudget:     mergeBudget,
		PrepBudget:      prepBudget,
		ChangesetBudget: csBudget,
	}
	if res, err := PublishResolvedTreeMerge(ctx, id, woRootReq, portsWO); err != authz.ErrPathDenied || res.Published || len(res.Operations) != 0 || metaWO.publishCall != 0 || tvWO.calls != 0 {
		t.Fatalf("BaseRoot write-only exfiltrated file: res=%+v err=%v pubCalls=%d", res, err, metaWO.publishCall)
	}

	// 13. Oversized Resolutions (>64 MiB PathBytes) rejected before allocation/auth.
	var hugeRes []ResolvedFileEntry
	hugePad := string(bytes.Repeat([]byte{'p'}, 65000))
	for i := 0; i < 1100; i++ {
		hugeRes = append(hugeRes, ResolvedFileEntry{Path: path(hugePad + string([]byte{byte('a' + i/26), byte('a' + i%26)})), Version: reg1})
	}
	hugeResReq := baseReq
	hugeResReq.Resolutions = hugeRes
	if res, err := PublishResolvedTreeMerge(ctx, id, hugeResReq, ports); err != ErrFileBudget || res.Published || meta.publishCall != 0 {
		t.Fatalf("oversized resolutions (>64 MiB) accepted: res=%+v err=%v", res, err)
	}
}
