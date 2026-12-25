package edit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"

	"canopy.local/canopy/internal/model"
)

func TestTextHunkComposition(t *testing.T) {
	for _, tc := range []struct {
		name, base, want string
		left, right      []TextHunk
	}{
		{"disjoint", "a\nb\nc\n", "A\nb\nC\n", []TextHunk{{0, 1, []byte("A")}}, []TextHunk{{4, 5, []byte("C")}}},
		{"adjacent", "ab", "XY", []TextHunk{{0, 1, []byte("X")}}, []TextHunk{{1, 2, []byte("Y")}}},
		{"identical", "abc", "aXc", []TextHunk{{1, 2, []byte("X")}}, []TextHunk{{1, 2, []byte("X")}}},
		{"same-insertion", "ab", "aXb", []TextHunk{{1, 1, []byte("X")}}, []TextHunk{{1, 1, []byte("X")}}},
		{"delete", "abc", "a", []TextHunk{{1, 2, nil}}, []TextHunk{{2, 3, nil}}},
		{"raw-newlines", "\xff\r\na", "\xff\r\nA", nil, []TextHunk{{3, 4, []byte("A")}}},
		{"empty", "", "", nil, nil},
		{"empty-insertion", "", "\x00\xff", []TextHunk{{0, 0, []byte{0, 255}}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, swap := range []bool{false, true} {
				left, right := tc.left, tc.right
				if swap {
					left, right = right, left
				}
				got, conflict, err := MergeTextHunks(context.Background(), []byte(tc.base), left, right, TextMergeBudget{1024, 10})
				if err != nil || conflict != nil || !bytes.Equal(got, []byte(tc.want)) {
					t.Fatalf("swap=%v got=%q conflict=%v err=%v", swap, got, conflict, err)
				}
			}
		})
	}
}

func TestTextHunkConflicts(t *testing.T) {
	for _, tc := range []struct {
		left, right TextHunk
	}{
		{TextHunk{0, 2, []byte("X")}, TextHunk{1, 3, []byte("Y")}},
		{TextHunk{1, 1, []byte("X")}, TextHunk{1, 1, []byte("Y")}},
		{TextHunk{0, 2, nil}, TextHunk{0, 0, []byte("X")}},
		{TextHunk{0, 2, nil}, TextHunk{2, 2, []byte("X")}},
		{TextHunk{0, 3, nil}, TextHunk{1, 1, []byte("X")}},
	} {
		for _, swap := range []bool{false, true} {
			left, right := tc.left, tc.right
			if swap {
				left, right = right, left
			}
			got, conflict, err := MergeTextHunks(context.Background(), []byte("abc"), []TextHunk{left}, []TextHunk{right}, TextMergeBudget{1024, 10})
			if err != nil || got != nil || conflict == nil || *conflict != (TextConflict{0, 0}) {
				t.Fatalf("conflicting hunks escaped: output=%q conflict=%v err=%v", got, conflict, err)
			}
		}
	}
	// First conflict indices must refer to the original side, not sorted order.
	got, c, err := MergeTextHunks(context.Background(), []byte("abcd"), []TextHunk{{2, 3, nil}}, []TextHunk{{0, 1, nil}, {2, 4, nil}}, TextMergeBudget{1024, 10})
	if err != nil || got != nil || c == nil || *c != (TextConflict{0, 1}) {
		t.Fatalf("original indices lost: %v %v", c, err)
	}
}

func TestTextHunkBoundaryInsertionFirstConflict(t *testing.T) {
	adjacent := []TextHunk{{0, 1, []byte("A")}, {1, 2, []byte("B")}}
	insertion := []TextHunk{{1, 1, []byte("X")}}
	for _, swap := range []bool{false, true} {
		t.Run(map[bool]string{false: "left-replacements", true: "right-replacements"}[swap], func(t *testing.T) {
			left, right := adjacent, insertion
			if swap {
				left, right = right, left
			}
			out, conflict, err := MergeTextHunks(context.Background(), []byte("ab"), left, right, TextMergeBudget{16, 3})
			if err != nil || out != nil || conflict == nil || *conflict != (TextConflict{0, 0}) {
				t.Fatalf("first boundary overlap lost: output=%q conflict=%v err=%v", out, conflict, err)
			}
		})
	}
}

func TestTextHunkRejectionAndOwnership(t *testing.T) {
	for _, hunks := range [][]TextHunk{
		{{2, 1, nil}}, {{0, 4, nil}}, {{1, 2, nil}, {0, 1, nil}},
		{{0, 2, nil}, {1, 3, nil}}, {{0, 0, nil}, {0, 1, nil}},
		{{0, 1, nil}, {1, 1, []byte("x")}},
	} {
		got, conflict, err := MergeTextHunks(context.Background(), []byte("abc"), hunks, nil, TextMergeBudget{1024, 10})
		if !errors.Is(err, ErrTextInput) || got != nil || conflict != nil {
			t.Fatalf("invalid side accepted: %v %v", hunks, err)
		}
	}
	for _, budget := range []TextMergeBudget{{0, 1}, {1, 0}, {65 << 20, 1}, {1, 1000001}, {2, 10}, {10, 1}} {
		got, conflict, err := MergeTextHunks(context.Background(), []byte("a"), []TextHunk{{0, 0, []byte("x")}}, []TextHunk{{1, 1, []byte("y")}}, budget)
		if !errors.Is(err, ErrTextLimit) || got != nil || conflict != nil {
			t.Fatalf("budget accepted: %v %v", budget, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, c, err := MergeTextHunks(ctx, nil, nil, nil, TextMergeBudget{1, 1}); !errors.Is(err, context.Canceled) || got != nil || c != nil {
		t.Fatalf("cancellation ignored: %v", err)
	}
	if _, _, err := MergeTextHunks(nil, nil, nil, nil, TextMergeBudget{1, 1}); !errors.Is(err, ErrTextInput) {
		t.Fatalf("nil context accepted: %v", err)
	}
	base, replacement := []byte("ab"), []byte("X")
	out, c, err := MergeTextHunks(context.Background(), base, []TextHunk{{0, 1, replacement}}, nil, TextMergeBudget{3, 1})
	if err != nil || c != nil {
		t.Fatal(err, c)
	}
	base[1], replacement[0] = 'z', 'Y'
	if string(out) != "Xb" {
		t.Fatal("output aliases input")
	}
}

// Exercise an equal edit before the first conflict in both side orientations.
func TestTextHunkConflictAfterCoalescing(t *testing.T) {
	left := []TextHunk{{0, 1, []byte("X")}, {2, 4, nil}}
	right := []TextHunk{{0, 1, []byte("X")}, {3, 5, nil}}
	for _, swap := range []bool{false, true} {
		if swap {
			left, right = right, left
		}
		out, c, err := MergeTextHunks(context.Background(), []byte("abcde"), left, right, TextMergeBudget{16, 4})
		if err != nil || out != nil || c == nil || *c != (TextConflict{1, 1}) {
			t.Fatalf("coalescing lost conflict indices: %v %v", c, err)
		}
	}
}

type textCancelContext struct {
	context.Context
	cancel          context.CancelFunc
	calls, cancelAt int
}

func (c *textCancelContext) Err() error {
	c.calls++
	if c.calls == c.cancelAt {
		c.cancel()
	}
	return c.Context.Err()
}

func TestTextHunkCancellationDuringMerge(t *testing.T) {
	base := bytes.Repeat([]byte("a"), 3*(32<<10)+9)
	left := []TextHunk{{1, 2, []byte("X")}, {uint64(len(base) - 2), uint64(len(base) - 1), []byte("Y")}}
	right := []TextHunk{{4, 5, []byte("R")}}
	budget := TextMergeBudget{uint64(len(base) + 3), 3}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	probe := &textCancelContext{Context: ctx, cancel: cancel}
	out, conflict, err := MergeTextHunks(probe, base, left, right, budget)
	if err != nil || conflict != nil || len(out) != len(base) {
		t.Fatalf("uncanceled merge failed: len=%d conflict=%v err=%v", len(out), conflict, err)
	}
	// This fixture reaches validation, ordering, each hunk, four copy chunks
	// in its long unchanged span, and final completion. Keep a minimum so a
	// removed cancellation check cannot silently shrink the sweep below.
	const minimumCheckpoints = 21
	if probe.calls < minimumCheckpoints {
		t.Fatalf("cancellation checkpoints lost: got %d, need at least %d", probe.calls, minimumCheckpoints)
	}
	for cancelAt := 1; cancelAt <= probe.calls; cancelAt++ {
		inner, stop := context.WithCancel(context.Background())
		canceled := &textCancelContext{Context: inner, cancel: stop, cancelAt: cancelAt}
		out, conflict, err := MergeTextHunks(canceled, base, left, right, budget)
		stop()
		if !errors.Is(err, context.Canceled) || out != nil || conflict != nil {
			t.Fatalf("checkpoint %d: output len=%d conflict=%v err=%v", cancelAt, len(out), conflict, err)
		}
	}
}

func TestTextHunkMaximumBudgetAccepted(t *testing.T) {
	out, conflict, err := MergeTextHunks(context.Background(), nil, nil, nil, TextMergeBudget{64 << 20, 1000000})
	if err != nil || conflict != nil || out == nil || len(out) != 0 {
		t.Fatalf("maximum budget rejected: output=%v conflict=%v err=%v", out, conflict, err)
	}
}

func TestThreeWayTextMerge(t *testing.T) {
	for _, tc := range []struct { name, base, left, right, want string; conflict bool }{
		{"separated-multiple", "a\nb\nc\nd\ne\n", "A\nb\nc\nd\nE\n", "a\nb\nC\nd\ne\n", "A\nb\nC\nd\nE\n", false},
		{"adjacent-lines", "a\nb\n", "A\nb\n", "a\nB\n", "A\nB\n", false},
		{"identical", "a\n", "A\n", "A\n", "A\n", false},
		{"empty", "", "", "", "", false},
		{"empty-add", "", "A", "A", "A", false},
		{"one-delete", "a\n", "", "a\n", "", false},
		{"raw-newline", "\xff\r\na", "\xff\r\nA", "\xff\r\na", "\xff\r\nA", false},
		{"newline-removal", "a\n", "a", "a\n", "a", false},
		{"overlap", "a\n", "A\n", "B\n", "", true},
		{"insert-boundary", "a\nb\n", "a\nX\nb\n", "a\nB\n", "", true},
		{"delete-modify", "a\n", "", "A\n", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, swap := range []bool{false, true} {
				left, right := tc.left, tc.right
				if swap { left, right = right, left }
				got, conflict, err := MergeText(context.Background(), []byte(tc.base), []byte(left), []byte(right), ThreeWayTextBudget{1024, 100, 10000, 100})
				if err != nil || (conflict != nil) != tc.conflict || (!tc.conflict && !bytes.Equal(got, []byte(tc.want))) || (tc.conflict && got != nil) { t.Fatalf("got %q conflict %v err %v", got, conflict, err) }
			}
		})
	}
}

// Every one-sided edit must round-trip exactly, including repeated-line LCS
// ties, insertions/deletions and unterminated final lines.
func TestThreeWayTextOneSidedRoundTrip(t *testing.T) {
	inputs := []string{"", "a", "a\n", "b\n", "a\na\n", "a\nb\n", "b\na\n", "a\nb\na\n", "b\na\nb", "\n\n", "\xff\r\n"}
	for _, base := range inputs {
		for _, side := range inputs {
			for _, swap := range []bool{false, true} {
				left, right := side, base
				if swap { left, right = right, left }
				got, conflict, err := MergeText(context.Background(), []byte(base), []byte(left), []byte(right), ThreeWayTextBudget{1024, 100, 10000, 100})
				if err != nil || conflict != nil || !bytes.Equal(got, []byte(side)) { t.Fatalf("base %q side %q got %q %v %v", base, side, got, conflict, err) }
			}
		}
	}
}

func TestThreeWayTextLimitsAndInput(t *testing.T) {
	for _, budget := range []ThreeWayTextBudget{
		{}, {65<<20, 1, 1, 1}, {100, 1000001, 1, 1}, {100, 100, 4000001, 1}, {100, 100, 100, 1000001},
		{5, 3, 4, 1}, {6, 2, 4, 1}, {6, 3, 3, 1}, {6, 3, 4, 0},
	} {
		got, conflict, err := MergeText(context.Background(), []byte("a\n"), []byte("A\n"), []byte("a\n"), budget)
		if got != nil || conflict != nil || !errors.Is(err, ErrTextLimit) { t.Fatal(budget, got, conflict, err) }
	}
	got, conflict, err := MergeText(context.Background(), []byte("a\n"), []byte("A\n"), []byte("a\n"), ThreeWayTextBudget{6, 3, 4, 1})
	if err != nil || conflict != nil || string(got) != "A\n" { t.Fatal(got, conflict, err) }
	for _, budget := range []ThreeWayTextBudget{{12, 6, 7, 2}, {12, 6, 8, 1}} {
		got, conflict, err := MergeText(context.Background(), []byte("a\nb\n"), []byte("A\nb\n"), []byte("a\nB\n"), budget)
		if got != nil || conflict != nil || !errors.Is(err, ErrTextLimit) { t.Fatal(budget, got, conflict, err) }
	}
	ctx, cancel := context.WithCancel(context.Background()); cancel()
	for _, tc := range []struct { ctx context.Context; base, left, right []byte; want error }{
		{nil, nil, nil, nil, ErrTextInput}, {ctx, nil, nil, nil, context.Canceled},
		{context.Background(), []byte{0}, nil, nil, ErrTextInput},
		{context.Background(), nil, []byte{0}, nil, ErrTextInput},
		{context.Background(), nil, nil, []byte{0}, ErrTextInput},
	} {
		got, conflict, err := MergeText(tc.ctx, tc.base, tc.left, tc.right, ThreeWayTextBudget{100, 100, 100, 100})
		if got != nil || conflict != nil || !errors.Is(err, tc.want) { t.Fatal(got, conflict, err) }
	}
}

func canonicalMergeInputs(t *testing.T, inputs [3]string) ([3]model.BlobID, [3][]byte) {
	t.Helper()
	var ids [3]model.BlobID
	var frames [3][]byte
	for i, input := range inputs {
		var err error
		ids[i], err = model.HashBlob(context.Background(), uint64(len(input)), bytes.NewReader([]byte(input)))
		if err != nil { t.Fatal(err) }
		var frame bytes.Buffer
		if err := model.EncodeBlob(context.Background(), &frame, uint64(len(input)), bytes.NewReader([]byte(input))); err != nil { t.Fatal(err) }
		frames[i] = frame.Bytes()
	}
	return ids, frames
}

func TestCanonicalTextMergeMatchesPayloads(t *testing.T) {
	budget := ThreeWayTextBudget{1024, 100, 1000, 100}
	for _, inputs := range [][3]string{
		{"", "", ""}, {"a\nb\nc\n", "A\nb\nc\n", "a\nb\nC\n"},
		{"a", "b", "c"}, {"a", "", ""}, {"same", "same", "same"},
		{"\xff\r\na", "\xff\r\nA", "\xff\r\na"},
	} {
		ids, frames := canonicalMergeInputs(t, inputs)
		want, conflict, err := MergeText(context.Background(), []byte(inputs[0]), []byte(inputs[1]), []byte(inputs[2]), budget)
		if err != nil { t.Fatal(err) }
		got, gotConflict, err := MergeCanonicalText(context.Background(), ids, frames, budget)
		if err != nil || !bytes.Equal(got, want) || (gotConflict == nil) != (conflict == nil) { t.Fatal(inputs, got, gotConflict, err) }
		if conflict != nil && *conflict != *gotConflict { t.Fatal(conflict, gotConflict) }
	}
}

func TestCanonicalTextMergeRejectsEveryUnverifiedSide(t *testing.T) {
	ids, frames := canonicalMergeInputs(t, [3]string{"a", "a", "a"})
	budget := ThreeWayTextBudget{100, 100, 1000, 100}
	for side := 0; side < 3; side++ {
		for mode := 0; mode < 5; mode++ {
			badIDs, badFrames := ids, frames
			frame := append([]byte(nil), frames[side]...)
			switch mode {
			case 0: frame[len(frame)-1] ^= 1
			case 1: frame = frame[:len(frame)-1]
			case 2: frame = append(frame, 0)
			case 3: badIDs[side] = model.BlobID{}
			case 4: frame[21] = 255 // Declared payload cannot exceed remaining budget.
			}
			badFrames[side] = frame
			got, conflict, err := MergeCanonicalText(context.Background(), badIDs, badFrames, budget)
			if err == nil || got != nil || conflict != nil { t.Fatal(side, mode, got, conflict, err) }
		}
	}
	for _, budget := range []ThreeWayTextBudget{{}, {2, 100, 100, 100}, {100, 2, 100, 100}, {65<<20, 100, 100, 100}, {100, 100, 4000001, 100}} {
		got, conflict, err := MergeCanonicalText(context.Background(), ids, frames, budget)
		if !errors.Is(err, ErrTextLimit) || got != nil || conflict != nil { t.Fatal(budget, got, conflict, err) }
	}
	ids, frames = canonicalMergeInputs(t, [3]string{"a", "", ""})
	if got, conflict, err := MergeCanonicalText(context.Background(), ids, frames, ThreeWayTextBudget{1, 1, 4, 2}); err != nil || conflict != nil || len(got) != 0 { t.Fatal("zero remaining payload allowance", got, conflict, err) }
	ids, frames = canonicalMergeInputs(t, [3]string{"", "", "\x00"})
	if got, conflict, err := MergeCanonicalText(context.Background(), ids, frames, budget); !errors.Is(err, ErrTextInput) || got != nil || conflict != nil { t.Fatal(got, conflict, err) }
	ctx, cancel := context.WithCancel(context.Background()); cancel()
	if got, conflict, err := MergeCanonicalText(ctx, ids, frames, budget); !errors.Is(err, context.Canceled) || got != nil || conflict != nil { t.Fatal(got, conflict, err) }
	if got, conflict, err := MergeCanonicalText(nil, ids, frames, budget); !errors.Is(err, ErrTextInput) || got != nil || conflict != nil { t.Fatal(got, conflict, err) }
}

func TestThreeWayTextTwoSidedRepeatedLinesAndConflictIndices(t *testing.T) {
	budget := ThreeWayTextBudget{4096, 512, 65536, 512}
	for _, tc := range []struct {
		name, base, left, right, want string
		conflict                      *TextConflict
	}{
		{
			name:  "repeated-lines-disjoint-interior",
			base:  "x\na\nx\nb\nx\nc\nx\n",
			left:  "x\nA\nx\nb\nx\nC\nx\n",
			right: "x\na\nx\nB\nx\nc\nx\n",
			want:  "x\nA\nx\nB\nx\nC\nx\n",
		},
		{
			name:  "repeated-lines-coalesced-plus-disjoint",
			base:  "r\n1\nr\n2\nr\n3\nr\n",
			left:  "R\n1\nr\n2\nr\n3\nr\n",
			right: "R\n1\nr\n2\nr\nTHREE\nr\n",
			want:  "R\n1\nr\n2\nr\nTHREE\nr\n",
		},
		{
			name:  "repeated-lines-prepend-and-append",
			base:  "a\nb\na\n",
			left:  "X\na\nb\na\n",
			right: "a\nb\na\nY\n",
			want:  "X\na\nb\na\nY\n",
		},
		{
			name:  "repeated-lines-lcs-tiebreak-coalesce",
			base:  "a\na\nb\n",
			left:  "b\n",
			right: "b\na\n",
			want:  "b\na\n",
		},
		{
			name:     "derived-conflict-nonzero-right-index",
			base:     "a\nb\nc\nd\ne\n",
			left:     "a\nb\nL\nd\ne\n",
			right:    "R1\nb\nR2\nd\ne\n",
			conflict: &TextConflict{Left: 0, Right: 1},
		},
		{
			name:     "derived-conflict-nonzero-left-index",
			base:     "a\nb\nc\nd\ne\n",
			left:     "L1\nb\nL2\nd\ne\n",
			right:    "a\nb\nR\nd\ne\n",
			conflict: &TextConflict{Left: 1, Right: 0},
		},
		{
			name:     "derived-conflict-after-coalesced-line-hunk",
			base:     "a\nb\nc\nd\ne\n",
			left:     "SAME\nb\nL\nd\ne\n",
			right:    "SAME\nb\nR\nd\ne\n",
			conflict: &TextConflict{Left: 1, Right: 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, conflict, err := MergeText(context.Background(), []byte(tc.base), []byte(tc.left), []byte(tc.right), budget)
			if err != nil {
				t.Fatal(err)
			}
			if tc.conflict != nil {
				if got != nil || conflict == nil || *conflict != *tc.conflict {
					t.Fatalf("got=%q conflict=%v want=%v", got, conflict, *tc.conflict)
				}
				// Swapping sides must swap Left/Right conflict indices.
				gotSwap, conflictSwap, err := MergeText(context.Background(), []byte(tc.base), []byte(tc.right), []byte(tc.left), budget)
				wantSwap := TextConflict{Left: tc.conflict.Right, Right: tc.conflict.Left}
				if err != nil || gotSwap != nil || conflictSwap == nil || *conflictSwap != wantSwap {
					t.Fatalf("swap: got=%q conflict=%v want=%v err=%v", gotSwap, conflictSwap, wantSwap, err)
				}
				return
			}
			if conflict != nil || string(got) != tc.want {
				t.Fatalf("got=%q conflict=%v want=%q", got, conflict, tc.want)
			}
			// Verify swap symmetry for non-conflicting cases as well.
			gotSwap, conflictSwap, err := MergeText(context.Background(), []byte(tc.base), []byte(tc.right), []byte(tc.left), budget)
			if err != nil || conflictSwap != nil || string(gotSwap) != tc.want {
				t.Fatalf("swap: got=%q conflict=%v want=%q err=%v", gotSwap, conflictSwap, tc.want, err)
			}
		})
	}
}

func TestThreeWayTextNewlineAndRawBytesMatrix(t *testing.T) {
	budget := ThreeWayTextBudget{4096, 256, 4096, 256}
	for _, tc := range []struct {
		name, base, left, right, want string
		wantConflict                  *TextConflict
	}{
		{"crlf-disjoint", "a\r\nb\r\nc\r\n", "A\r\nb\r\nc\r\n", "a\r\nb\r\nC\r\n", "A\r\nb\r\nC\r\n", nil},
		{"crlf-and-drop-final-eol", "a\r\nb\r\nc\r\n", "A\r\nb\r\nc\r\n", "a\r\nb\r\nc", "A\r\nb\r\nc", nil},
		{"add-final-lf-vs-first-line", "a\nb", "a\nb\n", "A\nb", "A\nb\n", nil},
		{"standalone-cr-not-line-split", "a\rb\nc\n", "a\rB\nc\n", "a\rb\nC\n", "a\rB\nC\n", nil},
		{"standalone-cr-same-line-conflict", "a\rb\n", "A\rb\n", "a\rB\n", "", &TextConflict{0, 0}},
		{"raw-nonutf8-disjoint", "\xff\xfe\nmid\n\x80\x81\n", "\xff\xfe!\nmid\n\x80\x81\n", "\xff\xfe\nmid\n\x80\x81?\n", "\xff\xfe!\nmid\n\x80\x81?\n", nil},
		{"raw-nonutf8-byte-change-disjoint", "\xff\xfe\nmid\n\x80\x81\n", "\xfe\xfe\nmid\n\x80\x81\n", "\xff\xfe\nmid\n\x80\x82\n", "\xfe\xfe\nmid\n\x80\x82\n", nil},
		{"eol-append-vs-drop-eol-conflict", "a\nb\n", "a\nb\nc\n", "a\nb", "", &TextConflict{0, 0}},
		{"crlf-vs-lf-conflict", "a\nb\n", "a\r\nb\n", "A\nb\n", "", &TextConflict{0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, swap := range []bool{false, true} {
				left, right := tc.left, tc.right
				wantC := tc.wantConflict
				if swap {
					left, right = right, left
					if wantC != nil {
						swapped := TextConflict{Left: wantC.Right, Right: wantC.Left}
						wantC = &swapped
					}
				}
				got, conflict, err := MergeText(context.Background(), []byte(tc.base), []byte(left), []byte(right), budget)
				if err != nil {
					t.Fatalf("swap=%v err=%v", swap, err)
				}
				if wantC != nil {
					if got != nil || conflict == nil || *conflict != *wantC {
						t.Fatalf("swap=%v expected conflict %v: got=%q conflict=%v", swap, *wantC, got, conflict)
					}
					continue
				}
				if conflict != nil || string(got) != tc.want {
					t.Fatalf("swap=%v got=%q conflict=%v want=%q", swap, got, conflict, tc.want)
				}
			}
		})
	}
}

func TestThreeWayTextCancellationEveryPhase(t *testing.T) {
	// 1. Larger interior DP mismatch block (40 lines per side -> 41x41 DP table
	//    per side) + >64 KiB single-line chunk fixture so removing DP table-fill
	//    polls drops >150 calls and fails the checkpoint minimum and sweep.
	var dpBaseBuf, dpLeftBuf, dpRightBuf, dpWantBuf bytes.Buffer
	dpBaseBuf.WriteString("p\n")
	dpLeftBuf.WriteString("p\n")
	dpRightBuf.WriteString("p\n")
	dpWantBuf.WriteString("p\n")
	for i := 0; i < 40; i++ {
		bLine := fmt.Sprintf("base-%02d\n", i)
		lLine := fmt.Sprintf("left-%02d\n", i)
		dpBaseBuf.WriteString(bLine)
		dpLeftBuf.WriteString(lLine)
		dpRightBuf.WriteString(bLine)
		dpWantBuf.WriteString(lLine)
	}
	longSpan := string(bytes.Repeat([]byte("z"), 70000))
	dpBaseBuf.WriteString(longSpan + "\n")
	dpLeftBuf.WriteString(longSpan + "\n")
	dpRightBuf.WriteString(longSpan + "\n")
	dpWantBuf.WriteString(longSpan + "\n")
	for i := 0; i < 40; i++ {
		bLine := fmt.Sprintf("tail-base-%02d\n", i)
		rLine := fmt.Sprintf("tail-right-%02d\n", i)
		dpBaseBuf.WriteString(bLine)
		dpLeftBuf.WriteString(bLine)
		dpRightBuf.WriteString(rLine)
		dpWantBuf.WriteString(rLine)
	}
	dpBaseBuf.WriteString("s\n")
	dpLeftBuf.WriteString("s\n")
	dpRightBuf.WriteString("s\n")
	dpWantBuf.WriteString("s\n")

	dpBase, dpLeft, dpRight, dpWant := dpBaseBuf.Bytes(), dpLeftBuf.Bytes(), dpRightBuf.Bytes(), dpWantBuf.Bytes()
	dpBudget := ThreeWayTextBudget{Bytes: 512 << 10, Lines: 512, Cells: 16384, Hunks: 32}

	dpProbe := &textCancelContext{Context: context.Background(), cancel: func() {}}
	dpGot, dpConflict, err := MergeText(dpProbe, dpBase, dpLeft, dpRight, dpBudget)
	if err != nil || dpConflict != nil || !bytes.Equal(dpGot, dpWant) {
		t.Fatalf("dp probe failed: err=%v conflict=%v", err, dpConflict)
	}
	// 1 entry + 3*83=249 splits + 2 prefix + 160 DP table-fill polls + 160 backtrack + 15 hunk chunks = 587.
	// Deleting either DP table-fill poll drops total calls to <= 507, failing dpMinCalls = 550.
	const dpMinCalls = 550
	if dpProbe.calls < dpMinCalls {
		t.Fatalf("expected >=%d checkpoints across split/DP-fill/backtrack/merge chunks, got %d", dpMinCalls, dpProbe.calls)
	}
	// Sweep all post-split checkpoints (250..dpProbe.calls) plus entry checkpoints.
	for point := 1; point <= dpProbe.calls; point++ {
		if point > 10 && point <= 249 {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		c := &textCancelContext{Context: ctx, cancel: cancel, cancelAt: point}
		got, gotConflict, err := MergeText(c, dpBase, dpLeft, dpRight, dpBudget)
		cancel()
		if !errors.Is(err, context.Canceled) || got != nil || gotConflict != nil {
			t.Fatalf("dp checkpoint %d/%d: got len=%d conflict=%v err=%v", point, dpProbe.calls, len(got), gotConflict, err)
		}
	}

	// 2. Multi-line fixture sweeping post-split checkpoints (diff/LCS/merge).
	var baseBuf, leftBuf, rightBuf bytes.Buffer
	for i := 0; i < 600; i++ {
		line := fmt.Sprintf("line-%04d-0123456789abcdef0123456789abcdef0123456789abcdef\n", i)
		baseBuf.WriteString(line)
		switch i {
		case 10:
			leftBuf.WriteString("LEFT-EDIT-10\n")
		case 580:
			leftBuf.WriteString("LEFT-EDIT-580\n")
		default:
			leftBuf.WriteString(line)
		}
		if i == 250 {
			rightBuf.WriteString("RIGHT-EDIT-250\n")
		} else {
			rightBuf.WriteString(line)
		}
	}
	base, left, right := baseBuf.Bytes(), leftBuf.Bytes(), rightBuf.Bytes()
	budget := ThreeWayTextBudget{Bytes: 256 << 10, Lines: 4096, Cells: 4000000, Hunks: 64}

	probe := &textCancelContext{Context: context.Background(), cancel: func() {}}
	out, conflict, err := MergeText(probe, base, left, right, budget)
	if err != nil || conflict != nil || len(out) == 0 {
		t.Fatalf("probe failed: len=%d conflict=%v err=%v", len(out), conflict, err)
	}
	const splitCalls = 3 * 600
	if probe.calls <= splitCalls+50 {
		t.Fatalf("expected substantial post-split checkpoints (>%d), got %d", splitCalls+50, probe.calls)
	}
	for point := splitCalls + 1; point <= probe.calls; point++ {
		if point < probe.calls-30 && (point-splitCalls)%29 != 0 {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		c := &textCancelContext{Context: ctx, cancel: cancel, cancelAt: point}
		got, gotConflict, err := MergeText(c, base, left, right, budget)
		cancel()
		if !errors.Is(err, context.Canceled) || got != nil || gotConflict != nil {
			t.Fatalf("checkpoint %d/%d: got len=%d conflict=%v err=%v", point, probe.calls, len(got), gotConflict, err)
		}
	}
}

func TestCanonicalTextMergeMidDecodeCancellationAndIndependence(t *testing.T) {
	// >40 KiB payloads force DecodeBlob through multiple 32 KiB read chunks per side.
	var baseBuf, leftBuf, rightBuf, wantBuf bytes.Buffer
	for i := 0; i < 700; i++ {
		line := fmt.Sprintf("rec-%04d-abcdefghijklmnopqrstuvwxyz0123456789abcdef0123456789\n", i)
		baseBuf.WriteString(line)
		switch i {
		case 5:
			leftBuf.WriteString("LEFT-5\n")
			rightBuf.WriteString(line)
			wantBuf.WriteString("LEFT-5\n")
		case 690:
			leftBuf.WriteString(line)
			rightBuf.WriteString("RIGHT-690\n")
			wantBuf.WriteString("RIGHT-690\n")
		default:
			leftBuf.WriteString(line)
			rightBuf.WriteString(line)
			wantBuf.WriteString(line)
		}
	}
	inputs := [3]string{baseBuf.String(), leftBuf.String(), rightBuf.String()}
	want := wantBuf.Bytes()
	ids, frames := canonicalMergeInputs(t, inputs)
	budget := ThreeWayTextBudget{Bytes: 256 << 10, Lines: 4096, Cells: 4000000, Hunks: 64}

	// Measure exact DecodeBlob ctx.Err() polls on frames[0] and frames[1] directly.
	var decodeCalls [2]int
	for side := 0; side < 2; side++ {
		dProbe := &textCancelContext{Context: context.Background(), cancel: func() {}}
		if _, err := model.DecodeBlob(dProbe, bytes.NewReader(frames[side]), ids[side], io.Discard, budget.Bytes); err != nil {
			t.Fatalf("DecodeBlob probe side %d failed: %v", side, err)
		}
		if dProbe.calls < 4 {
			t.Fatalf("expected >=4 DecodeBlob polls on >40 KiB side %d, got %d", side, dProbe.calls)
		}
		decodeCalls[side] = dProbe.calls
	}

	// Prove DecodeBlob honors ctx across EVERY header and payload chunk poll
	// on frame[0] (when frame[1] is corrupt) and frame[1] (when frame[2] is corrupt).
	for _, corruptSide := range []int{1, 2} {
		badFrames := frames
		badFrames[corruptSide] = []byte{0}
		if got, c, err := MergeCanonicalText(context.Background(), ids, badFrames, budget); err == nil || errors.Is(err, context.Canceled) || got != nil || c != nil {
			t.Fatalf("corrupt side %d: unexpected err=%v got=%v c=%v", corruptSide, err, got, c)
		}
		limit := 1 + decodeCalls[0]
		if corruptSide == 2 {
			limit += decodeCalls[1]
		}
		for point := 1; point <= limit; point++ {
			ctx, cancel := context.WithCancel(context.Background())
			c := &textCancelContext{Context: ctx, cancel: cancel, cancelAt: point}
			got, gotConflict, err := MergeCanonicalText(c, ids, badFrames, budget)
			cancel()
			if !errors.Is(err, context.Canceled) || got != nil || gotConflict != nil {
				t.Fatalf("corruptSide=%d checkpoint=%d/%d: expected context.Canceled before reaching corrupt frame, got err=%v", corruptSide, point, limit, err)
			}
		}
	}

	probe := &textCancelContext{Context: context.Background(), cancel: func() {}}
	gotProbe, conflict, err := MergeCanonicalText(probe, ids, frames, budget)
	if err != nil || conflict != nil || !bytes.Equal(gotProbe, want) {
		t.Fatalf("probe mismatch: len=%d want=%d conflict=%v err=%v", len(gotProbe), len(want), conflict, err)
	}
	for point := 1; point <= probe.calls; point++ {
		if point > 20 && point < probe.calls-20 && point%37 != 0 {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		c := &textCancelContext{Context: ctx, cancel: cancel, cancelAt: point}
		got, gotConflict, err := MergeCanonicalText(c, ids, frames, budget)
		cancel()
		if !errors.Is(err, context.Canceled) || got != nil || gotConflict != nil {
			t.Fatalf("checkpoint %d/%d: got len=%d conflict=%v err=%v", point, probe.calls, len(got), gotConflict, err)
		}
	}

	// Post-return independence: mutating frames and keeping both outputs live catches shared-buffer reuse.
	_, framesCopy := canonicalMergeInputs(t, inputs)
	got, conflict, err := MergeCanonicalText(context.Background(), ids, framesCopy, budget)
	if err != nil || conflict != nil || !bytes.Equal(got, want) {
		t.Fatalf("copy run mismatch: err=%v conflict=%v", err, conflict)
	}
	for i := range framesCopy {
		for j := range framesCopy[i] {
			framesCopy[i][j] ^= 0xff
		}
	}
	if !bytes.Equal(got, want) {
		t.Fatal("mutating input frames altered returned output")
	}
	again, conflict, err := MergeCanonicalText(context.Background(), ids, frames, budget)
	if err != nil || conflict != nil || !bytes.Equal(again, want) {
		t.Fatalf("second run mismatch: err=%v conflict=%v", err, conflict)
	}
	// Mutate got AFTER obtaining again, and vice versa, to catch buffer reuse/aliasing.
	got[0] ^= 0xff
	if !bytes.Equal(again, want) {
		t.Fatal("mutating first output altered second output (shared buffer reuse)")
	}
	again[0] ^= 0xff
	third, conflict, err := MergeCanonicalText(context.Background(), ids, frames, budget)
	if err != nil || conflict != nil || !bytes.Equal(third, want) {
		t.Fatalf("mutating second output altered third output: err=%v conflict=%v", err, conflict)
	}
}

func TestTextMergeConcurrentReadOnly(t *testing.T) {
	inputs := [3]string{"a\nb\nc\nd\n", "A\nb\nc\nd\n", "a\nb\nc\nD\n"}
	want := []byte("A\nb\nc\nD\n")
	ids, frames := canonicalMergeInputs(t, inputs)
	conflictIDs, conflictFrames := canonicalMergeInputs(t, [3]string{"a\nb\n", "X\nb\n", "Y\nb\n"})
	budget := ThreeWayTextBudget{1024, 64, 1024, 16}

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iter := 0; iter < 25; iter++ {
				got, c, err := MergeCanonicalText(context.Background(), ids, frames, budget)
				if err != nil || c != nil || !bytes.Equal(got, want) {
					errs <- fmt.Errorf("merge mismatch: err=%v c=%v", err, c)
					return
				}
				gotC, c2, err := MergeCanonicalText(context.Background(), conflictIDs, conflictFrames, budget)
				if err != nil || gotC != nil || c2 == nil || *c2 != (TextConflict{0, 0}) {
					errs <- fmt.Errorf("conflict mismatch: err=%v c=%v", err, c2)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}
