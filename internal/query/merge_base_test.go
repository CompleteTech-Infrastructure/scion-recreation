package query

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"canopy.local/canopy/internal/model"
)

func mergeBaseOracle(left, right int, parents [][]int) []model.ChangesetID {
	var result []model.ChangesetID
	for a := range parents {
		if !ancestryOracle(a, left, parents) || !ancestryOracle(a, right, parents) { continue }
		best := true
		for other := range parents {
			if other != a && ancestryOracle(other, left, parents) && ancestryOracle(other, right, parents) && ancestryOracle(a, other, parents) { best = false; break }
		}
		if best { result = append(result, graphID(uint64(a))) }
	}
	return result
}

func mergeBaseGraph(t *testing.T, parents [][]int) *GraphBuilder {
	t.Helper()
	b := graphBuilder(t, GraphBudget{Nodes: uint64(len(parents)), References: 100000})
	for i, ps := range parents {
		var ids []model.ChangesetID
		for _, p := range ps { ids = append(ids, graphID(uint64(p))) }
		if _, err := b.Add(context.Background(), graphID(uint64(i)), ids); err != nil { t.Fatal(err) }
	}
	return b
}

func TestMergeBasesAllPairsOracle(t *testing.T) {
	parents := make([][]int, 32)
	for i := range parents {
		if i > 0 && i%7 != 0 {
			parents[i] = []int{(i-1)/2}
			if other := i/3; other != parents[i][0] { parents[i] = append(parents[i], other) }
		}
	}
	b := mergeBaseGraph(t, parents)
	for left := range parents {
		for right := range parents {
			got, work, err := b.MergeBases(context.Background(), graphID(uint64(left)), graphID(uint64(right)), MergeBaseBudget{32, 1000, 32})
			if err != nil || !reflect.DeepEqual(got, mergeBaseOracle(left, right, parents)) { t.Fatalf("%d/%d: %v %v", left, right, got, err) }
			if work.Nodes > 32 || work.SideVisits > 2*work.Nodes || work.CommonNodes > work.Nodes || work.ParentEdges > 1000 { t.Fatal(work) }
		}
	}
}

func TestMergeBasesCrissCrossAndBudgets(t *testing.T) {
	b := mergeBaseGraph(t, [][]int{nil, {0}, {0}, {2, 1}, {1, 2}, {3}, {4}, nil})
	budget := MergeBaseBudget{8, 100, 8}
	for _, tc := range []struct { left, right uint64; want []model.ChangesetID }{
		{3, 4, []model.ChangesetID{graphID(1), graphID(2)}},
		{4, 3, []model.ChangesetID{graphID(1), graphID(2)}},
		{5, 6, []model.ChangesetID{graphID(1), graphID(2)}},
		{3, 3, []model.ChangesetID{graphID(3)}},
		{3, 5, []model.ChangesetID{graphID(3)}},
		{0, 0, []model.ChangesetID{graphID(0)}},
		{3, 7, nil},
	} {
		for repeat := 0; repeat < 10; repeat++ {
			got, _, err := b.MergeBases(context.Background(), graphID(tc.left), graphID(tc.right), budget)
			if err != nil || !reflect.DeepEqual(got, tc.want) { t.Fatal(tc, got, err) }
		}
	}
	got, work, err := b.MergeBases(context.Background(), graphID(3), graphID(4), MergeBaseBudget{5, 10, 2})
	if err != nil || len(got) != 2 || work != (MergeBaseWork{5, 8, 3, 10}) { t.Fatal(got, work, err) }
	for _, limit := range []MergeBaseBudget{{4, 10, 2}, {5, 9, 2}, {5, 10, 1}} {
		got, _, err := b.MergeBases(context.Background(), graphID(3), graphID(4), limit)
		if got != nil || !errors.Is(err, ErrGraphBudget) { t.Fatal(limit, got, err) }
	}
	// Returned slices are independent and cannot mutate later answers.
	got[0] = graphID(99)
	again, _, err := b.MergeBases(context.Background(), graphID(3), graphID(4), budget)
	if err != nil || again[0] != graphID(1) { t.Fatal(again, err) }
}

func TestMergeBasesDeepAndCancellation(t *testing.T) {
	parents := make([][]int, 2048)
	for i := 1; i < len(parents); i++ { parents[i] = []int{i-1} }
	b := mergeBaseGraph(t, parents)
	got, work, err := b.MergeBases(context.Background(), graphID(2047), graphID(2047), MergeBaseBudget{2048, 6141, 1})
	if err != nil || !reflect.DeepEqual(got, []model.ChangesetID{graphID(2047)}) || work != (MergeBaseWork{2048, 4096, 2048, 6141}) { t.Fatal(got, work, err) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mid := &ancestryCancelContext{Context: ctx, cancel: cancel}
	got, work, err = b.MergeBases(mid, graphID(2047), graphID(2046), MergeBaseBudget{2048, 10000, 1})
	if got != nil || !errors.Is(err, context.Canceled) || work.ParentEdges != 1 { t.Fatal(got, work, err) }
}

func TestMergeBasesInvalidAndMissing(t *testing.T) {
	b := mergeBaseGraph(t, [][]int{nil})
	for _, budget := range []MergeBaseBudget{{}, {1, 0, 1}, {0, 1, 1}, {1, 1, 0}, {1, 1, 2}, {1000001, 1, 1}, {1, 16000001, 1}} {
		got, work, err := b.MergeBases(context.Background(), graphID(0), graphID(0), budget)
		if got != nil || !errors.Is(err, ErrGraphBudget) || work != (MergeBaseWork{}) { t.Fatal(got, work, err) }
	}
	for _, pair := range [][2]model.ChangesetID{{graphID(99), graphID(0)}, {graphID(0), graphID(99)}} {
		got, work, err := b.MergeBases(context.Background(), pair[0], pair[1], MergeBaseBudget{1, 1, 1})
		if got != nil || !errors.Is(err, ErrAncestryUnavailable) || work != (MergeBaseWork{}) { t.Fatal(got, work, err) }
	}
	var zero GraphBuilder
	for _, builder := range []*GraphBuilder{nil, &zero} {
		if got, _, err := builder.MergeBases(context.Background(), graphID(0), graphID(0), MergeBaseBudget{1, 1, 1}); got != nil || !errors.Is(err, ErrGraphInput) { t.Fatal(got, err) }
	}
	if got, _, err := b.MergeBases(nil, graphID(0), graphID(0), MergeBaseBudget{1, 1, 1}); got != nil || !errors.Is(err, ErrGraphInput) { t.Fatal(got, err) }
	if got, _, err := b.MergeBases(context.Background(), model.ChangesetID{}, graphID(0), MergeBaseBudget{1, 1, 1}); got != nil || !errors.Is(err, ErrGraphInput) { t.Fatal(got, err) }
}

func TestMergeBasesUnsignedFullDigestOrder(t *testing.T) {
	b := graphBuilder(t, GraphBudget{Nodes: 5, References: 20})
	var roots []model.ChangesetID
	for _, ends := range [][2]byte{{0x7f, 0xff}, {0x80, 0x00}, {0x80, 0x01}} {
		var digest [32]byte
		digest[0], digest[31] = ends[0], ends[1]
		typed, _ := model.NewTypedID(model.ChangesetKind, digest)
		id, _ := model.NewChangesetID(typed)
		if _, err := b.Add(context.Background(), id, nil); err != nil { t.Fatal(err) }
		roots = append(roots, id)
	}
	if _, err := b.Add(context.Background(), graphID(100), []model.ChangesetID{roots[2], roots[0], roots[1]}); err != nil { t.Fatal(err) }
	if _, err := b.Add(context.Background(), graphID(101), []model.ChangesetID{roots[1], roots[2], roots[0]}); err != nil { t.Fatal(err) }
	got, _, err := b.MergeBases(context.Background(), graphID(100), graphID(101), MergeBaseBudget{5, 6, 3})
	if err != nil || !reflect.DeepEqual(got, roots) { t.Fatal(got, err) }
}

func canonicalMergeBaseOracle(left, right model.ChangesetID, parents map[model.ChangesetID][]model.ChangesetID) []model.ChangesetID {
	ancestors := func(start model.ChangesetID) map[model.ChangesetID]struct{} {
		seen := map[model.ChangesetID]struct{}{start: {}}
		queue := []model.ChangesetID{start}
		for head := 0; head < len(queue); head++ {
			for _, p := range parents[queue[head]] {
				if _, ok := seen[p]; ok {
					continue
				}
				seen[p] = struct{}{}
				queue = append(queue, p)
			}
		}
		return seen
	}
	leftAnc := ancestors(left)
	rightAnc := ancestors(right)
	var common []model.ChangesetID
	for id := range leftAnc {
		if _, ok := rightAnc[id]; ok {
			common = append(common, id)
		}
	}
	var best []model.ChangesetID
	for _, cand := range common {
		dominated := false
		for _, other := range common {
			if other == cand {
				continue
			}
			otherAnc := ancestors(other)
			if _, ok := otherAnc[cand]; ok {
				dominated = true
				break
			}
		}
		if !dominated {
			best = append(best, cand)
		}
	}
	sort.Slice(best, func(i, j int) bool {
		ab, err := best[i].TypedID().MarshalBinary()
		if err != nil {
			panic(err)
		}
		zb, err := best[j].TypedID().MarshalBinary()
		if err != nil {
			panic(err)
		}
		return bytes.Compare(ab, zb) < 0
	})
	return best
}

func TestMergeBasesMultipleBestAsymmetricAndCrissCrossLadder(t *testing.T) {
	// Multi-level criss-cross ladder plus asymmetric-generation best bases:
	// roots: 0, 1, 2, 3
	// 4->[0], 5->[1], 6->[2,3], 7->[6], 8->[7] (gen 4)
	// level-1 criss-cross: 9->[4,5], 10->[5,4] (gen 3)
	// level-2 criss-cross + third base 8: 11->[9,10,8], 12->[10,9,8] (gen 5)
	// asymmetric deep extensions: 13->[11]->14->[13]->15->[14], 16->[12,0]
	// best bases of (15, 16) are {9, 10, 8} across distinct generations (3 and 4).
	parents := [][]int{
		nil,        // 0
		nil,        // 1
		nil,        // 2
		nil,        // 3
		{0},        // 4
		{1},        // 5
		{2, 3},     // 6
		{6},        // 7
		{7},        // 8
		{4, 5},     // 9
		{5, 4},     // 10
		{9, 10, 8}, // 11
		{10, 9, 8}, // 12
		{11},       // 13
		{13},       // 14
		{14},       // 15
		{12, 0},    // 16
	}
	b := mergeBaseGraph(t, parents)
	budget := MergeBaseBudget{Nodes: 32, ParentEdges: 256, Results: 16}
	for _, pair := range [][2]int{{11, 12}, {15, 16}, {16, 15}, {9, 10}, {13, 12}} {
		want := mergeBaseOracle(pair[0], pair[1], parents)
		got, _, err := b.MergeBases(context.Background(), graphID(uint64(pair[0])), graphID(uint64(pair[1])), budget)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%v: got=%v want=%v err=%v", pair, got, want, err)
		}
	}
	got, _, err := b.MergeBases(context.Background(), graphID(15), graphID(16), budget)
	wantThree := []model.ChangesetID{graphID(8), graphID(9), graphID(10)}
	if err != nil || !reflect.DeepEqual(got, wantThree) {
		t.Fatalf("15/16 got=%v want=%v err=%v", got, wantThree, err)
	}

	// 4-best-base asymmetric fan-out with dominated intermediate common ancestors.
	fourParents := [][]int{
		nil,          // 0: shared root (dominated)
		nil,          // 1: best base A (gen 1)
		{0},          // 2: best base B (gen 2)
		{0},          // 3: dominated branch point
		{3},          // 4: best base C (gen 3)
		{3},          // 5: dominated intermediate
		{5},          // 6: best base D (gen 4)
		{1, 2, 4, 6}, // 7: left merge
		{6, 4, 2, 1}, // 8: right merge
		{7, 3},       // 9: left tip
		{8, 0},       // 10: right tip
	}
	fb := mergeBaseGraph(t, fourParents)
	gotFour, _, err := fb.MergeBases(context.Background(), graphID(9), graphID(10), budget)
	wantFour := mergeBaseOracle(9, 10, fourParents)
	expectedFour := []model.ChangesetID{graphID(1), graphID(2), graphID(4), graphID(6)}
	if err != nil || !reflect.DeepEqual(gotFour, wantFour) || !reflect.DeepEqual(gotFour, expectedFour) {
		t.Fatalf("4-base got=%v oracle=%v expected=%v err=%v", gotFour, wantFour, expectedFour, err)
	}
}

func TestMergeBasesUnrelatedMultiNodeHistories(t *testing.T) {
	// Two completely disjoint multi-node DAGs (0..5 and 6..11), each with diamonds/criss-crosses.
	parents := [][]int{
		nil,     // 0 (comp A)
		{0},     // 1
		{0},     // 2
		{1, 2},  // 3
		{2, 1},  // 4
		{3, 4},  // 5
		nil,     // 6 (comp B)
		nil,     // 7
		{6, 7},  // 8
		{7, 6},  // 9
		{8},     // 10
		{9, 10}, // 11
	}
	b := mergeBaseGraph(t, parents)
	budget := MergeBaseBudget{Nodes: 16, ParentEdges: 64, Results: 16}
	for a := 0; a <= 5; a++ {
		for c := 6; c <= 11; c++ {
			for _, pair := range [][2]int{{a, c}, {c, a}} {
				got, work, err := b.MergeBases(context.Background(), graphID(uint64(pair[0])), graphID(uint64(pair[1])), budget)
				want := mergeBaseOracle(pair[0], pair[1], parents)
				if err != nil || got != nil || len(want) != 0 || work.CommonNodes != 0 {
					t.Fatalf("%v: got=%v want=%v work=%+v err=%v", pair, got, want, work, err)
				}
			}
		}
	}
}

func TestMergeBasesCanonicalFramesOracleAndOrder(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0xca, 0xfe}
	g, err := NewCanonicalGraph(repo, GraphBudget{Nodes: 32, References: 256}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	parentMap := make(map[model.ChangesetID][]model.ChangesetID)
	admit := func(msg string, ps ...model.ChangesetID) model.ChangesetID {
		t.Helper()
		id, frame := canonicalGraphFrame(t, repo, ps, msg)
		if _, err := g.AddFrame(ctx, id, frame); err != nil {
			t.Fatal(msg, err)
		}
		parentMap[id] = append([]model.ChangesetID(nil), ps...)
		return id
	}

	// Component A: 3 best common ancestors at different depths + criss-cross + repeated parents.
	r0 := admit("r0")
	r1 := admit("r1")
	a1 := admit("a1", r0)
	b1 := admit("b1", r0, r1)
	c1Mid := admit("c1-mid", r1)
	c1 := admit("c1", c1Mid) // gen 3, independent of a1 and b1
	ccLeft := admit("cc-left", a1, b1)
	ccRight := admit("cc-right", b1, a1, b1) // repeated parent in canonical sequence
	leftTip := admit("left-tip", ccLeft, c1)
	rightTip := admit("right-tip", c1, ccRight)

	// Component B: unrelated canonical history.
	uRoot := admit("u-root")
	uLeft := admit("u-left", uRoot)
	uRight := admit("u-right", uRoot)
	uMerge := admit("u-merge", uLeft, uRight)

	budget := MergeBaseBudget{Nodes: 32, ParentEdges: 256, Results: 16}
	for _, tc := range []struct {
		name        string
		left, right model.ChangesetID
		wantCount   int
	}{
		{"criss-cross-plus-c1", leftTip, rightTip, 3},
		{"criss-cross-swapped", rightTip, leftTip, 3},
		{"criss-cross-core", ccLeft, ccRight, 2},
		{"ancestor-relation", b1, rightTip, 1},
		{"reflexive-repeated", ccRight, ccRight, 1},
		{"unrelated-multi-node", leftTip, uMerge, 0},
		{"unrelated-swapped", uMerge, rightTip, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _, err := g.MergeBases(ctx, tc.left, tc.right, budget)
			want := canonicalMergeBaseOracle(tc.left, tc.right, parentMap)
			if err != nil || len(got) != tc.wantCount || !reflect.DeepEqual(got, want) {
				t.Fatalf("got=%v want=%v err=%v", got, want, err)
			}
			// Verify full 35-byte canonical unsigned TID ascending order.
			for i := 1; i < len(got); i++ {
				prev, _ := got[i-1].TypedID().MarshalBinary()
				curr, _ := got[i].TypedID().MarshalBinary()
				if bytes.Compare(prev, curr) >= 0 {
					t.Fatalf("not strictly sorted at %d: %x >= %x", i, prev, curr)
				}
			}
		})
	}
}

type mergeBaseCancelAtContext struct {
	context.Context
	cancel   context.CancelFunc
	cancelAt int
	calls    int
}

func (c *mergeBaseCancelAtContext) Err() error {
	c.calls++
	if c.calls >= c.cancelAt {
		c.cancel()
	}
	return c.Context.Err()
}

func TestMergeBasesCancellationEveryPhaseAndFailureWork(t *testing.T) {
	// Graph: 0 root; 1->{0}; 2->{0}; 3->{1,2}; 4->{2,1} (5 nodes, multiple edges, 3 common nodes).
	b := mergeBaseGraph(t, [][]int{nil, {0}, {0}, {1, 2}, {2, 1}})
	budget := MergeBaseBudget{Nodes: 5, ParentEdges: 20, Results: 2}

	probe := &mergeBaseCancelAtContext{Context: context.Background(), cancel: func() {}, cancelAt: 1 << 30}
	if _, _, err := b.MergeBases(probe, graphID(3), graphID(4), budget); err != nil {
		t.Fatal(err)
	}
	if probe.calls < 10 {
		t.Fatalf("expected many cancellation checkpoints, got %d", probe.calls)
	}
	for point := 1; point <= probe.calls; point++ {
		ctx, cancel := context.WithCancel(context.Background())
		c := &mergeBaseCancelAtContext{Context: ctx, cancel: cancel, cancelAt: point}
		got, work, err := b.MergeBases(c, graphID(3), graphID(4), budget)
		cancel()
		if got != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("checkpoint %d/%d: got=%v err=%v", point, probe.calls, got, err)
		}
		if work.Nodes > budget.Nodes || work.ParentEdges > budget.ParentEdges || work.CommonNodes > work.Nodes {
			t.Fatalf("checkpoint %d: work exceeded budget: %+v", point, work)
		}
	}

	// DeadlineExceeded pre-expired context.
	dlCtx, dlCancel := context.WithDeadline(context.Background(), time.Time{})
	defer dlCancel()
	if got, work, err := b.MergeBases(dlCtx, graphID(3), graphID(4), budget); got != nil || !errors.Is(err, context.DeadlineExceeded) || work != (MergeBaseWork{}) {
		t.Fatalf("deadline: got=%v work=%+v err=%v", got, work, err)
	}
	// Right invalid ID returns ErrGraphInput with zero work.
	if got, work, err := b.MergeBases(context.Background(), graphID(0), model.ChangesetID{}, budget); got != nil || !errors.Is(err, ErrGraphInput) || work != (MergeBaseWork{}) {
		t.Fatalf("right invalid: got=%v work=%+v err=%v", got, work, err)
	}

	// Verify exact failure-time work counters across every exhaustion path:
	// 1. Side-0 ParentEdges exhaustion (left=3 has 2 edges).
	if got, work, err := b.MergeBases(context.Background(), graphID(3), graphID(4), MergeBaseBudget{5, 1, 2}); got != nil || !errors.Is(err, ErrGraphBudget) || work != (MergeBaseWork{2, 1, 0, 1}) {
		t.Fatalf("side0 parent edges: got=%v work=%+v err=%v", got, work, err)
	}
	// 2. Side-0 Nodes exhaustion (left=3 discovers 3, then 1, then 2 -> limit 2 fails on 2).
	if got, work, err := b.MergeBases(context.Background(), graphID(3), graphID(4), MergeBaseBudget{2, 10, 2}); got != nil || !errors.Is(err, ErrGraphBudget) || work != (MergeBaseWork{2, 1, 0, 2}) {
		t.Fatalf("side0 nodes: got=%v work=%+v err=%v", got, work, err)
	}
	// 3. Side-1 Nodes exhaustion (side-0 uses 4 nodes for 3->{1,2}->{0}, side-1 start 4 fails on Nodes=4).
	if got, work, err := b.MergeBases(context.Background(), graphID(3), graphID(4), MergeBaseBudget{4, 10, 2}); got != nil || !errors.Is(err, ErrGraphBudget) || work != (MergeBaseWork{4, 4, 0, 4}) {
		t.Fatalf("side1 nodes: got=%v work=%+v err=%v", got, work, err)
	}
	// 4. Side-1 ParentEdges exhaustion (side-0 uses 4 edges; budget 5 fails in side-1 on 2nd edge).
	if got, work, err := b.MergeBases(context.Background(), graphID(3), graphID(4), MergeBaseBudget{5, 5, 2}); got != nil || !errors.Is(err, ErrGraphBudget) || work != (MergeBaseWork{5, 5, 0, 5}) {
		t.Fatalf("side1 parent edges: got=%v work=%+v err=%v", got, work, err)
	}
	// 5. Elimination ParentEdges exhaustion (side-0 + side-1 use 8 edges; elimination needs 2 more -> budget 9 fails).
	if got, work, err := b.MergeBases(context.Background(), graphID(3), graphID(4), MergeBaseBudget{5, 9, 2}); got != nil || !errors.Is(err, ErrGraphBudget) || work.ParentEdges != 9 || work.SideVisits != 8 || work.CommonNodes == 0 {
		t.Fatalf("elim parent edges: got=%v work=%+v err=%v", got, work, err)
	}
	// 6. Collection Results exhaustion (Results=1 with 2 best bases).
	if got, work, err := b.MergeBases(context.Background(), graphID(3), graphID(4), MergeBaseBudget{5, 10, 1}); got != nil || !errors.Is(err, ErrGraphBudget) || work != (MergeBaseWork{5, 8, 3, 10}) {
		t.Fatalf("results limit: got=%v work=%+v err=%v", got, work, err)
	}
}

func TestMergeBasesConcurrentReadOnly(t *testing.T) {
	ctx := context.Background()
	repo := [16]byte{0x42}
	g, err := NewCanonicalGraph(repo, GraphBudget{Nodes: 16, References: 64}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	parentMap := make(map[model.ChangesetID][]model.ChangesetID)
	admit := func(msg string, ps ...model.ChangesetID) model.ChangesetID {
		id, frame := canonicalGraphFrame(t, repo, ps, msg)
		if _, err := g.AddFrame(ctx, id, frame); err != nil {
			t.Fatal(err)
		}
		parentMap[id] = append([]model.ChangesetID(nil), ps...)
		return id
	}
	r0 := admit("r0")
	a := admit("a", r0)
	b := admit("b", r0)
	c := admit("c", a, b)
	d := admit("d", b, a)
	u := admit("u")

	pairs := [][2]model.ChangesetID{{c, d}, {d, c}, {c, c}, {a, d}, {c, u}}
	wants := make([][]model.ChangesetID, len(pairs))
	for i, p := range pairs {
		wants[i] = canonicalMergeBaseOracle(p[0], p[1], parentMap)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 8*len(pairs))
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iter := 0; iter < 20; iter++ {
				for i, p := range pairs {
					got, _, err := g.MergeBases(ctx, p[0], p[1], MergeBaseBudget{16, 64, 16})
					if err != nil {
						errs <- err
						return
					}
					if !reflect.DeepEqual(got, wants[i]) {
						errs <- errors.New("concurrent merge-base mismatch")
						return
					}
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
