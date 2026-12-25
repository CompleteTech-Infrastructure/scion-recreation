//go:build darwin || linux

package derived_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
	"canopy.local/canopy/internal/storage/treepages"
)

type mutAuth struct{ denied bool }

func (a *mutAuth) Authorize(_ context.Context, _ derived.TreePageID, _ string) error {
	if a.denied {
		return errors.New("denied")
	}
	return nil
}

type spyMutStore struct {
	get               func(context.Context, derived.TreePageID) ([]byte, error)
	put               func(context.Context, derived.TreePageID, []byte) error
	reads, writes     uint64
	readBytes, wBytes uint64
}

func (s *spyMutStore) GetCandidate(ctx context.Context, id derived.TreePageID) ([]byte, error) {
	s.reads++
	b, err := s.get(ctx, id)
	s.readBytes += uint64(len(b))
	return b, err
}

func (s *spyMutStore) PutCandidate(ctx context.Context, id derived.TreePageID, frame []byte) error {
	s.writes++
	s.wBytes += uint64(len(frame))
	return s.put(ctx, id, frame)
}

func mutLimits() derived.TreeMutationLimits {
	return derived.TreeMutationLimits{
		Actions:   100000,
		Terminals: 50000,
		PageBytes: 100000 * derived.MaxTreePageBytes,
		MaxDepth:  65536,
	}
}

func mutQuantum(actions uint64) derived.TreeMutationQuantum {
	return derived.TreeMutationQuantum{
		Actions:   actions,
		Terminals: actions,
		PageBytes: actions * derived.MaxTreePageBytes,
	}
}

func mutBlob(t *testing.T, seed string) model.BlobID {
	t.Helper()
	tid, err := model.NewTypedID(model.BlobKind, sha256.Sum256([]byte(seed)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := model.NewBlobID(tid)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mutPath(t *testing.T, raw []byte) model.Path {
	t.Helper()
	p, err := model.NewPath(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mutOp(t *testing.T, raw []byte, tag model.OperationTag, blob *model.BlobID) model.Operation {
	t.Helper()
	op, err := model.NewOperation(mutPath(t, raw), tag, blob)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func openMutStore(t *testing.T, dir string, auth treepages.Authority, frames map[derived.TreePageID][]byte) (*treepages.Staging, *treepages.MutationStore) {
	t.Helper()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := treepages.OpenStaging(dir, treepages.Options{MaxStoredBytes: 16 << 20, MaxCandidates: 8192, MaxConcurrentOps: 2, RecoveryBatch: 128}, auth)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	for i := 0; ; i++ {
		done, err := s.RecoverTemps(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if done {
			break
		}
		if i == 100 {
			t.Fatal("recovery did not complete")
		}
	}
	ms, err := treepages.NewMutationStore(s)
	if err != nil {
		t.Fatal(err)
	}
	for id, b := range frames {
		if err := ms.PutCandidate(context.Background(), id, b); err != nil {
			t.Fatal(err)
		}
	}
	return s, ms
}

func runMutCursor(t *testing.T, root derived.TreePageID, store derived.TreeCandidateStore, op model.Operation, limits derived.TreeMutationLimits, q derived.TreeMutationQuantum) (derived.TreeMutationProgress, int) {
	t.Helper()
	c, err := derived.NewTreeMutationCursor(root, store, op, limits)
	if err != nil {
		t.Fatal(err)
	}
	var prevTotal derived.TreeMutationUsage
	for calls := 1; calls <= 20000; calls++ {
		p, err := c.Advance(context.Background(), q)
		if err != nil {
			t.Fatalf("advance %d: %v (progress=%+v)", calls, err, p)
		}
		if p.Quantum.Actions() > q.Actions || p.Quantum.Terminals > q.Terminals || p.Quantum.PageBytes() > q.PageBytes {
			t.Fatalf("quantum overrun: %+v > %+v", p.Quantum, q)
		}
		if p.Total.Actions() < prevTotal.Actions() || p.Total.PageBytes() < prevTotal.PageBytes() {
			t.Fatalf("non-monotonic usage: %+v -> %+v", prevTotal, p.Total)
		}
		prevTotal = p.Total
		if p.Completed {
			if p.CandidateRoot.Validate() != nil {
				t.Fatalf("completed with invalid root: %+v", p)
			}
			again, err := c.Advance(context.Background(), q)
			if err != nil || !again.Completed || again.CandidateRoot != p.CandidateRoot || again.Quantum != (derived.TreeMutationUsage{}) {
				t.Fatalf("post-completion mismatch: %+v err=%v", again, err)
			}
			return p, calls
		}
		if p.CandidateRoot != (derived.TreePageID{}) {
			t.Fatalf("non-zero root while pending: %+v", p)
		}
	}
	t.Fatal("mutation did not complete")
	return derived.TreeMutationProgress{}, 0
}

func readStagedGraph(t *testing.T, store *treepages.MutationStore, root derived.TreePageID) map[derived.TreePageID][]byte {
	t.Helper()
	frames := make(map[derived.TreePageID][]byte)
	queue := []derived.TreePageID{root}
	for len(queue) > 0 {
		id := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if _, ok := frames[id]; ok {
			continue
		}
		b, err := store.GetCandidate(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		frames[id] = b
		p, err := derived.DecodeUnlinkedTreePage(b, id)
		if err != nil {
			t.Fatal(err)
		}
		if p.Tag == 4 {
			queue = append(queue, p.Directory)
		}
		for _, ch := range p.Children {
			queue = append(queue, ch.ID)
		}
	}
	return frames
}

func TestStoredTreeMutationMatchesOracleAndPreservesFrames(t *testing.T) {
	emptyFrame, emptyRoot, err := derived.EncodeTreePageAt(derived.UnlinkedTreePage{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	b1 := mutBlob(t, "file-1")
	b2 := mutBlob(t, "file-2")
	bExec := mutBlob(t, "exec-1")
	bSym := mutBlob(t, "sym-1")
	rawNonUTF := []byte{0xff, 0x5c, 'A', '/', 0x01, 'e', 0xcc, 0x81}

	type step struct {
		path []byte
		tag  model.OperationTag
		blob *model.BlobID
	}
	history := []step{
		{[]byte("abc"), model.SetRegular, &b1},
		{[]byte("ax"), model.SetExecutable, &bExec},
		{[]byte("a"), model.SetSymlink, &bSym},
		{[]byte("ab"), model.SetRegular, &b2},
		{rawNonUTF, model.SetRegular, &b1},
		{[]byte("a"), model.Delete, nil},
		{[]byte("a/sub/leaf"), model.SetRegular, &b2},
		{[]byte("a/sub/leaf"), model.SetExecutable, &bExec},
		{[]byte("a/sub/leaf"), model.SetExecutable, &bExec}, // identical terminal no-op
		{[]byte("a/sub"), model.Delete, nil},                // delete directory no-op
		{[]byte("absent/path"), model.Delete, nil},          // absent delete no-op
		{[]byte("a/sub/leaf"), model.Delete, nil},           // prune empty directory and merge "a"+"b"
		{[]byte("ax"), model.Delete, nil},
		{[]byte("abc"), model.Delete, nil},
		{rawNonUTF, model.Delete, nil},
		{[]byte("ab"), model.Delete, nil}, // deletes last leaf -> empty root
		{[]byte("ab"), model.Delete, nil}, // delete on empty root no-op
	}

	for _, qActions := range []uint64{1, 2, 4096} {
		t.Run(fmt.Sprintf("quantum_%d", qActions), func(t *testing.T) {
			dir := t.TempDir()
			s, ms := openMutStore(t, dir, &mutAuth{}, map[derived.TreePageID][]byte{emptyRoot: emptyFrame})
			spy := &spyMutStore{get: ms.GetCandidate, put: ms.PutCandidate}

			oracleRoot := emptyRoot
			oracleFrames := map[derived.TreePageID][]byte{emptyRoot: emptyFrame}
			curRoot := emptyRoot
			budget := derived.TreeRewriteBudget{Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes, WriteBytes: 4096 * derived.MaxTreePageBytes}

			for i, st := range history {
				op := mutOp(t, st.path, st.tag, st.blob)
				// Snapshot existing file stats before mutation.
				entriesBefore, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				inodes := make(map[string]os.FileInfo, len(entriesBefore))
				for _, e := range entriesBefore {
					if e.Name() == ".staging" {
						continue
					}
					info, err := os.Stat(filepath.Join(dir, e.Name()))
					if err != nil {
						t.Fatal(err)
					}
					inodes[e.Name()] = info
				}

				prevRoot := curRoot
				writesBefore := spy.writes
				p, _ := runMutCursor(t, curRoot, spy, op, mutLimits(), mutQuantum(qActions))
				curRoot = p.CandidateRoot

				var added map[derived.TreePageID][]byte
				if st.tag == model.Delete {
					oracleRoot, added, err = derived.DeleteTreeLeaf(context.Background(), oracleRoot, oracleFrames, op.Path(), budget)
				} else {
					oracleRoot, added, err = derived.SetTreeLeaf(context.Background(), oracleRoot, oracleFrames, op.Path(), byte(st.tag), *st.blob, budget)
				}
				if err != nil {
					t.Fatalf("step %d oracle: %v", i, err)
				}
				for id, frame := range added {
					oracleFrames[id] = frame
				}
				if curRoot != oracleRoot {
					t.Fatalf("step %d root mismatch: got %x want %x", i, curRoot, oracleRoot)
				}
				if curRoot == prevRoot && spy.writes != writesBefore {
					t.Fatalf("step %d no-op performed %d writes", i, spy.writes-writesBefore)
				}
				for name, before := range inodes {
					after, err := os.Stat(filepath.Join(dir, name))
					if err != nil || !os.SameFile(before, after) {
						t.Fatalf("step %d modified existing frame %s", i, name)
					}
				}
			}

			// Close s before reopening s2 from disk and reading back a fresh tree.
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			_, ms2 := openMutStore(t, dir, &mutAuth{}, nil)
			p, _ := runMutCursor(t, curRoot, ms2, mutOp(t, []byte("reopened/exec"), model.SetExecutable, &bExec), mutLimits(), mutQuantum(1))
			graph := readStagedGraph(t, ms2, p.CandidateRoot)
			row, _, err := derived.LookupTreeLeaf(context.Background(), p.CandidateRoot, graph, mutPath(t, []byte("reopened/exec")), derived.TreeLookupBudget{Pages: 64, ReadBytes: 64 * derived.MaxTreePageBytes})
			if err != nil || row.Tag() != model.SetExecutable {
				t.Fatalf("reopen readback failed: row=%+v err=%v", row, err)
			}
		})
	}
}

func TestStoredTreeMutationAnchorsAndExtremePathsTinyQuanta(t *testing.T) {
	emptyFrame, emptyRoot, _ := derived.EncodeTreePageAt(derived.UnlinkedTreePage{}, nil, nil)
	b1 := mutBlob(t, "anchor-1")
	b2 := mutBlob(t, "anchor-2")
	oracleBudget := derived.TreeRewriteBudget{Pages: 4096, ReadBytes: 4096 * derived.MaxTreePageBytes, WriteBytes: 4096 * derived.MaxTreePageBytes}

	applyOracle := func(t *testing.T, oracleRoot derived.TreePageID, oracleFrames map[derived.TreePageID][]byte, op model.Operation) derived.TreePageID {
		t.Helper()
		var next derived.TreePageID
		var added map[derived.TreePageID][]byte
		var err error
		if op.Tag() == model.Delete {
			next, added, err = derived.DeleteTreeLeaf(context.Background(), oracleRoot, oracleFrames, op.Path(), oracleBudget)
		} else {
			blob, _ := op.Target()
			next, added, err = derived.SetTreeLeaf(context.Background(), oracleRoot, oracleFrames, op.Path(), byte(op.Tag()), blob, oracleBudget)
		}
		if err != nil {
			t.Fatalf("oracle failed: %v", err)
		}
		for id, f := range added {
			oracleFrames[id] = f
		}
		return next
	}

	for _, length := range []int{255, 256, 511, 512, 65535} {
		t.Run(fmt.Sprintf("comp_%d", length), func(t *testing.T) {
			_, ms := openMutStore(t, t.TempDir(), &mutAuth{}, map[derived.TreePageID][]byte{emptyRoot: emptyFrame})
			oracleFrames := map[derived.TreePageID][]byte{emptyRoot: emptyFrame}
			oracleRoot := emptyRoot

			pLong := bytes.Repeat([]byte{'a'}, length)
			op1 := mutOp(t, pLong, model.SetRegular, &b1)
			res, calls := runMutCursor(t, emptyRoot, ms, op1, mutLimits(), mutQuantum(1))
			if length == 65535 && calls < 250 {
				t.Fatalf("expected multi-quantum suspension on 65535 path, got %d calls", calls)
			}
			oracleRoot = applyOracle(t, oracleRoot, oracleFrames, op1)
			if res.CandidateRoot != oracleRoot {
				t.Fatalf("step1 root mismatch vs oracle: got %x want %x", res.CandidateRoot, oracleRoot)
			}

			// Split at anchor prefix (length-1) and verify merge on delete against oracle.
			pShort := bytes.Repeat([]byte{'a'}, length-1)
			pShort[len(pShort)-1] = 'b'
			op2 := mutOp(t, pShort, model.SetSymlink, &b2)
			res2, _ := runMutCursor(t, res.CandidateRoot, ms, op2, mutLimits(), mutQuantum(1))
			oracleRoot = applyOracle(t, oracleRoot, oracleFrames, op2)
			if res2.CandidateRoot != oracleRoot {
				t.Fatalf("step2 root mismatch vs oracle: got %x want %x", res2.CandidateRoot, oracleRoot)
			}

			op3 := mutOp(t, pShort, model.Delete, nil)
			res3, _ := runMutCursor(t, res2.CandidateRoot, ms, op3, mutLimits(), mutQuantum(1))
			oracleRoot = applyOracle(t, oracleRoot, oracleFrames, op3)
			if res3.CandidateRoot != oracleRoot || res3.CandidateRoot != res.CandidateRoot {
				t.Fatalf("step3 delete merge mismatch: got %x oracle %x orig %x", res3.CandidateRoot, oracleRoot, res.CandidateRoot)
			}
			graph := readStagedGraph(t, ms, res3.CandidateRoot)
			if _, err := derived.CheckTreePageGraph(context.Background(), res3.CandidateRoot, graph, derived.TreeGraphBudget{Visits: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, ContextBytes: 64 << 20}); err != nil {
				t.Fatalf("graph check failed: %v", err)
			}
		})
	}

	t.Run("deep_1024_components", func(t *testing.T) {
		_, ms := openMutStore(t, t.TempDir(), &mutAuth{}, map[derived.TreePageID][]byte{emptyRoot: emptyFrame})
		oracleFrames := map[derived.TreePageID][]byte{emptyRoot: emptyFrame}
		oracleRoot := emptyRoot

		deep := bytes.Repeat([]byte("d/"), 1023)
		deep = append(deep, 'z')
		op1 := mutOp(t, deep, model.SetRegular, &b1)
		res, calls := runMutCursor(t, emptyRoot, ms, op1, mutLimits(), mutQuantum(3))
		if calls < 300 {
			t.Fatalf("expected many quanta for 1024-component path, got %d calls", calls)
		}
		oracleRoot = applyOracle(t, oracleRoot, oracleFrames, op1)
		if res.CandidateRoot != oracleRoot {
			t.Fatalf("deep set root mismatch vs oracle: got %x want %x", res.CandidateRoot, oracleRoot)
		}

		op2 := mutOp(t, deep, model.Delete, nil)
		res2, _ := runMutCursor(t, res.CandidateRoot, ms, op2, mutLimits(), mutQuantum(3))
		oracleRoot = applyOracle(t, oracleRoot, oracleFrames, op2)
		if res2.CandidateRoot != oracleRoot || res2.CandidateRoot != emptyRoot {
			t.Fatalf("deep delete root mismatch: got %x oracle %x", res2.CandidateRoot, oracleRoot)
		}
	})
}

func TestStoredTreeMutationSyntheticMillionLogicalDAGBoundedIO(t *testing.T) {
	// Synthetic 16,387,064 logical-entry shared-page DAG over 4 physical frames
	// (254^3 paths). Proves bounded point I/O only, NOT 16M physical entries or verified-scale.
	bOld := mutBlob(t, "dag-old")
	bNew := mutBlob(t, "dag-new")
	leafB, leafID, err := derived.EncodeTreePageAt(derived.UnlinkedTreePage{Label: []byte{'z'}, Tag: 1, Blob: bOld}, nil, []byte{1, 1, 1})
	if err != nil {
		t.Fatal(err)
	}
	makeFan := func(target derived.TreePageID, prefix []byte) (derived.TreePageID, []byte) {
		p := derived.UnlinkedTreePage{}
		for i := 1; i <= 255; i++ {
			if i == '/' {
				continue
			}
			p.Children = append(p.Children, derived.TreePageChild{Edge: byte(i), ID: target})
		}
		b, id, err := derived.EncodeTreePageAt(p, nil, prefix)
		if err != nil {
			t.Fatal(err)
		}
		return id, b
	}
	brID, brB := makeFan(leafID, []byte{1, 1})
	midID, midB := makeFan(brID, []byte{1})
	topID, topB := makeFan(midID, nil)

	dir := t.TempDir()
	s, ms := openMutStore(t, dir, &mutAuth{}, map[derived.TreePageID][]byte{leafID: leafB, brID: brB, midID: midB, topID: topB})
	spy := &spyMutStore{get: ms.GetCandidate, put: ms.PutCandidate}

	targetPath := []byte{1, 2, 3, 'z'}
	res, _ := runMutCursor(t, topID, spy, mutOp(t, targetPath, model.SetExecutable, &bNew), mutLimits(), mutQuantum(2))
	if res.Total.Reads > 10 || res.Total.Writes > 4 || spy.reads != res.Total.Reads || spy.writes != res.Total.Writes {
		t.Fatalf("unbounded point IO on 16M logical DAG: %+v spy=%d/%d", res.Total, spy.reads, spy.writes)
	}

	// Close, reopen from disk, verify mutated path and untouched sibling path.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	_, ms2 := openMutStore(t, dir, &mutAuth{}, nil)
	verifyPath := func(root derived.TreePageID, raw []byte, wantTag model.OperationTag, wantBlob model.BlobID) {
		cur := root
		var pos int
		for {
			b, err := ms2.GetCandidate(context.Background(), cur)
			if err != nil {
				t.Fatal(err)
			}
			p, err := derived.DecodeTreePageAt(b, cur, nil, raw[:pos])
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(raw[pos:], p.Label) {
				t.Fatalf("path %x label mismatch at %d: %x", raw, pos, p.Label)
			}
			pos += len(p.Label)
			if pos == len(raw) {
				if p.Tag != byte(wantTag) || p.Blob != wantBlob {
					t.Fatalf("path %x got tag=%d blob=%v want %d/%v", raw, p.Tag, p.Blob, wantTag, wantBlob)
				}
				return
			}
			found := false
			for _, ch := range p.Children {
				if ch.Edge == raw[pos] {
					cur = ch.ID
					pos++
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("path %x missing edge %x at %d", raw, raw[pos], pos)
			}
		}
	}
	verifyPath(res.CandidateRoot, targetPath, model.SetExecutable, bNew)
	verifyPath(res.CandidateRoot, []byte{2, 2, 3, 'z'}, model.SetRegular, bOld)
	t.Logf("synthetic 16,387,064 logical-entry shared-page DAG (4 base physical frames): reads=%d writes=%d", res.Total.Reads, res.Total.Writes)
}

func TestStoredTreeMutationFailuresAreStickyAndZeroRoot(t *testing.T) {
	b1 := mutBlob(t, "f1")
	b2 := mutBlob(t, "f2")
	fLeaf, idLeaf, _ := derived.EncodeTreePageAt(derived.UnlinkedTreePage{Label: []byte("b"), Tag: 1, Blob: b1}, []byte("a"), nil)
	fRoot, idRoot, _ := derived.EncodeTreePageAt(derived.UnlinkedTreePage{Label: []byte("a"), Tag: 4, Directory: idLeaf}, nil, nil)
	baseFrames := map[derived.TreePageID][]byte{idRoot: fRoot, idLeaf: fLeaf}

	cases := []string{"missing", "corruptRead", "corruptOccupiedWrite", "denied", "cancel", "cancelOnWrite", "actionsLimit", "multiQuantumActionsLimit", "terminalsLimit", "bytesLimit", "multiQuantumBytesReserveLimit", "depthLimit", "oversized", "badContext", "fileAncestorConflict", "dirTargetConflict"}
	for _, kind := range cases {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			auth := &mutAuth{}
			_, ms := openMutStore(t, dir, auth, baseFrames)
			spy := &spyMutStore{get: ms.GetCandidate, put: ms.PutCandidate}
			limits := mutLimits()
			op := mutOp(t, []byte("a/b"), model.SetRegular, &b2)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			wantErr := error(nil)

			switch kind {
			case "missing":
				rawID, _ := idLeaf.MarshalBinary()
				if err := os.Remove(filepath.Join(dir, "candidate-tree-v1-"+hex.EncodeToString(rawID))); err != nil {
					t.Fatal(err)
				}
				wantErr = treepages.ErrNotFound
			case "corruptRead":
				rawID, _ := idLeaf.MarshalBinary()
				name := filepath.Join(dir, "candidate-tree-v1-"+hex.EncodeToString(rawID))
				_ = os.Chmod(name, 0600)
				_ = os.WriteFile(name, []byte("torn"), 0400)
				_ = os.Chmod(name, 0400)
				wantErr = treepages.ErrCorruptData
			case "corruptOccupiedWrite":
				// Compute exact expected new leaf frame, then pre-corrupt its candidate file on disk.
				_, expectLeafID, _ := derived.EncodeTreePageAt(derived.UnlinkedTreePage{Label: []byte("b"), Tag: 1, Blob: b2}, []byte("a"), nil)
				rawID, _ := expectLeafID.MarshalBinary()
				name := filepath.Join(dir, "candidate-tree-v1-"+hex.EncodeToString(rawID))
				if err := os.WriteFile(name, make([]byte, 24), 0400); err != nil {
					t.Fatal(err)
				}
				wantErr = treepages.ErrCorruptData
			case "denied":
				auth.denied = true
				wantErr = treepages.ErrPermissionDenied
			case "cancel":
				cancel()
				wantErr = context.Canceled
			case "cancelOnWrite":
				spy.put = func(ctx context.Context, id derived.TreePageID, frame []byte) error {
					cancel()
					return ms.PutCandidate(ctx, id, frame)
				}
				wantErr = context.Canceled
			case "actionsLimit":
				limits.Actions = 1
				wantErr = metadata.ErrResourceExhausted
			case "multiQuantumActionsLimit":
				limits.Actions = 2
				c, err := derived.NewTreeMutationCursor(idRoot, spy, op, limits)
				if err != nil {
					t.Fatal(err)
				}
				p, err := c.Advance(ctx, mutQuantum(1))
				if err != nil || p.Completed {
					t.Fatalf("first quantum failed: %+v err=%v", p, err)
				}
				p, err = c.Advance(ctx, mutQuantum(1))
				if !errors.Is(err, metadata.ErrResourceExhausted) || p.Completed || p.CandidateRoot != (derived.TreePageID{}) {
					t.Fatalf("multiQuantumActionsLimit got %+v err=%v", p, err)
				}
				if p2, err2 := c.Advance(context.Background(), mutQuantum(1)); err2 != err || p2.Completed || p2.CandidateRoot != (derived.TreePageID{}) {
					t.Fatalf("multiQuantumActionsLimit not sticky: %+v err=%v", p2, err2)
				}
				if spy.reads != 2 || spy.writes != 0 {
					t.Fatalf("multiQuantumActionsLimit IO mismatch: %d/%d", spy.reads, spy.writes)
				}
				return
			case "terminalsLimit":
				limits.Terminals = 1
				wantErr = metadata.ErrResourceExhausted
			case "bytesLimit":
				limits.PageBytes = derived.MaxTreePageBytes
				wantErr = metadata.ErrResourceExhausted
			case "multiQuantumBytesReserveLimit":
				limits.PageBytes = uint64(len(fRoot)) + 2*uint64(len(fLeaf)) + derived.MaxTreePageBytes - 1
				c, err := derived.NewTreeMutationCursor(idRoot, spy, op, limits)
				if err != nil {
					t.Fatal(err)
				}
				for step := 0; step < 2; step++ {
					p, err := c.Advance(ctx, mutQuantum(1))
					if err != nil || p.Completed {
						t.Fatalf("quantum %d failed: %+v err=%v", step, p, err)
					}
				}
				p, err := c.Advance(ctx, mutQuantum(1))
				if !errors.Is(err, metadata.ErrResourceExhausted) || p.Completed || p.CandidateRoot != (derived.TreePageID{}) {
					t.Fatalf("multiQuantumBytesReserveLimit got %+v err=%v", p, err)
				}
				if p2, err2 := c.Advance(context.Background(), mutQuantum(1)); err2 != err || p2.Completed || p2.CandidateRoot != (derived.TreePageID{}) {
					t.Fatalf("multiQuantumBytesReserveLimit not sticky: %+v err=%v", p2, err2)
				}
				if spy.reads != 2 || spy.writes != 1 {
					t.Fatalf("multiQuantumBytesReserveLimit IO mismatch: %d/%d", spy.reads, spy.writes)
				}
				return
			case "depthLimit":
				limits.MaxDepth = 1
				wantErr = metadata.ErrResourceExhausted
			case "oversized":
				spy.get = func(context.Context, derived.TreePageID) ([]byte, error) {
					return make([]byte, derived.MaxTreePageBytes+1), nil
				}
				wantErr = derived.ErrTreePage
			case "badContext":
				// Valid page at d=0, invalid at d=2 due to 254-byte label.
				badF, badID, _ := derived.EncodeTreePageAt(derived.UnlinkedTreePage{Label: bytes.Repeat([]byte{'z'}, 254), Tag: 1, Blob: b1}, nil, nil)
				topF, topID, _ := derived.EncodeTreePageAt(derived.UnlinkedTreePage{Label: []byte("x"), Children: []derived.TreePageChild{{Edge: 'y', ID: badID}, {Edge: 'z', ID: badID}}}, nil, nil)
				_ = ms.PutCandidate(context.Background(), badID, badF)
				_ = ms.PutCandidate(context.Background(), topID, topF)
				c, err := derived.NewTreeMutationCursor(topID, spy, mutOp(t, append([]byte("xy"), bytes.Repeat([]byte{'z'}, 254)...), model.SetRegular, &b2), limits)
				if err != nil {
					t.Fatal(err)
				}
				p, err := c.Advance(ctx, mutQuantum(10))
				if !errors.Is(err, derived.ErrTreePage) || p.Completed || p.CandidateRoot != (derived.TreePageID{}) {
					t.Fatalf("badContext got %+v err=%v", p, err)
				}
				return
			case "fileAncestorConflict":
				op = mutOp(t, []byte("a/b/c"), model.SetRegular, &b2)
				wantErr = metadata.ErrConflict
			case "dirTargetConflict":
				op = mutOp(t, []byte("a"), model.SetRegular, &b2)
				wantErr = metadata.ErrConflict
			}

			c, err := derived.NewTreeMutationCursor(idRoot, spy, op, limits)
			if err != nil {
				t.Fatal(err)
			}
			p, err := c.Advance(ctx, mutQuantum(10))
			if !errors.Is(err, wantErr) || p.Completed || p.CandidateRoot != (derived.TreePageID{}) {
				t.Fatalf("got p=%+v err=%v want %v", p, err, wantErr)
			}
			if kind == "missing" && (spy.reads != 2 || spy.writes != 0) {
				t.Fatalf("missing read count=%d/%d", spy.reads, spy.writes)
			}
			if kind == "cancel" && (spy.reads != 0 || spy.writes != 0) {
				t.Fatalf("cancel unexpectedly did IO: reads=%d writes=%d", spy.reads, spy.writes)
			}
			if (kind == "actionsLimit" || kind == "bytesLimit" || kind == "terminalsLimit") && (spy.reads != 1 || spy.writes != 0) {
				t.Fatalf("%s unexpected IO count: reads=%d writes=%d", kind, spy.reads, spy.writes)
			}
			if kind == "oversized" && (p.Total.ReadBytes != derived.MaxTreePageBytes || spy.reads != 1) {
				t.Fatalf("oversized did not charge MaxTreePageBytes: %+v", p.Total)
			}
			if kind == "denied" && (p.Total.ReadBytes != derived.MaxTreePageBytes || spy.reads != 1) {
				t.Fatalf("denied read did not charge reserved MaxTreePageBytes: %+v", p.Total)
			}
			reads, writes := spy.reads, spy.writes
			p2, err2 := c.Advance(context.Background(), mutQuantum(10))
			if err2 != err || p2.Completed || p2.CandidateRoot != (derived.TreePageID{}) || spy.reads != reads || spy.writes != writes {
				t.Fatalf("sticky failure violated: %+v err=%v vs %v", p2, err2, err)
			}
		})
	}
}

func TestStoredTreeMutationRetryAfterFailureReusesStagedPages(t *testing.T) {
	emptyFrame, emptyRoot, _ := derived.EncodeTreePageAt(derived.UnlinkedTreePage{}, nil, nil)
	b1 := mutBlob(t, "retry-1")
	op := mutOp(t, []byte("a/b/c/d"), model.SetExecutable, &b1)
	oracleRoot, oracleAdded, err := derived.SetTreeLeaf(context.Background(), emptyRoot, map[derived.TreePageID][]byte{emptyRoot: emptyFrame}, op.Path(), byte(op.Tag()), b1, derived.TreeRewriteBudget{Pages: 64, ReadBytes: 64 * derived.MaxTreePageBytes, WriteBytes: 64 * derived.MaxTreePageBytes})
	if err != nil {
		t.Fatal(err)
	}
	_, wantDID, err := derived.EncodeTreePageAt(derived.UnlinkedTreePage{Label: []byte("d"), Tag: byte(model.SetExecutable), Blob: b1}, []byte("a/b/c"), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, wantCID, err := derived.EncodeTreePageAt(derived.UnlinkedTreePage{Label: []byte("c"), Tag: 4, Directory: wantDID}, []byte("a/b"), nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, mode := range []string{"cancelMidBuild", "limitMidBuild"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			s, ms := openMutStore(t, dir, &mutAuth{}, map[derived.TreePageID][]byte{emptyRoot: emptyFrame})
			var stagedByC1 []derived.TreePageID
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			limits := mutLimits()
			wantErr := context.Canceled
			if mode == "limitMidBuild" {
				limits.Actions = 3 // 1 read (empty root) + 2 suffix writes ("d", "c"), fails before "b"
				wantErr = metadata.ErrResourceExhausted
			}
			spy := &spyMutStore{
				get: ms.GetCandidate,
				put: func(ctx context.Context, id derived.TreePageID, frame []byte) error {
					if err := ms.PutCandidate(ctx, id, frame); err != nil {
						return err
					}
					stagedByC1 = append(stagedByC1, id)
					if mode == "cancelMidBuild" && len(stagedByC1) == 2 {
						cancel()
					}
					return nil
				},
			}

			c1, err := derived.NewTreeMutationCursor(emptyRoot, spy, op, limits)
			if err != nil {
				t.Fatal(err)
			}
			p1, err := c1.Advance(ctx, mutQuantum(10))
			if !errors.Is(err, wantErr) || p1.Completed || p1.CandidateRoot != (derived.TreePageID{}) || spy.writes != 2 || len(stagedByC1) != 2 {
				t.Fatalf("expected partial-write %v with 2 writes: %+v err=%v writes=%d staged=%d", wantErr, p1, err, spy.writes, len(stagedByC1))
			}
			if stagedByC1[0] == stagedByC1[1] || stagedByC1[0] != wantDID || stagedByC1[1] != wantCID {
				t.Fatalf("expected bottom-up [dID,cID]=[%x,%x], got [%x,%x]", wantDID, wantCID, stagedByC1[0], stagedByC1[1])
			}
			for _, id := range stagedByC1 {
				if _, ok := oracleAdded[id]; !ok {
					t.Fatalf("staged ID %x not in oracleAdded", id)
				}
			}
			if pSticky, errSticky := c1.Advance(context.Background(), mutQuantum(10)); errSticky != err || pSticky.Completed || pSticky.CandidateRoot != (derived.TreePageID{}) {
				t.Fatalf("failed cursor not sticky: %+v err=%v", pSticky, errSticky)
			}

			// Record inodes of the exact 2 distinct staged candidate pages before reopening and retrying.
			partialInodes := make(map[derived.TreePageID]os.FileInfo, 2)
			for _, id := range stagedByC1 {
				rawID, _ := id.MarshalBinary()
				info, err := os.Stat(filepath.Join(dir, "candidate-tree-v1-"+hex.EncodeToString(rawID)))
				if err != nil {
					t.Fatal(err)
				}
				partialInodes[id] = info
			}
			if len(partialInodes) != 2 {
				t.Fatalf("expected 2 distinct partial inodes, got %d", len(partialInodes))
			}

			// Close and reopen real Staging, then retry with a fresh spied cursor.
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			_, ms2 := openMutStore(t, dir, &mutAuth{}, nil)
			retriedPuts := make(map[derived.TreePageID]bool)
			spy2 := &spyMutStore{
				get: ms2.GetCandidate,
				put: func(ctx context.Context, id derived.TreePageID, frame []byte) error {
					retriedPuts[id] = true
					return ms2.PutCandidate(ctx, id, frame)
				},
			}
			p2, _ := runMutCursor(t, emptyRoot, spy2, op, mutLimits(), mutQuantum(1))
			if p2.CandidateRoot != oracleRoot {
				t.Fatalf("retry root mismatch: got %x want %x", p2.CandidateRoot, oracleRoot)
			}
			for id, before := range partialInodes {
				if !retriedPuts[id] {
					t.Fatalf("retry did not resubmit already-staged page %x for compare-if-absent", id)
				}
				rawID, _ := id.MarshalBinary()
				after, err := os.Stat(filepath.Join(dir, "candidate-tree-v1-"+hex.EncodeToString(rawID)))
				if err != nil || !os.SameFile(before, after) {
					t.Fatalf("retry replaced already-staged page %x", id)
				}
			}
			graph := readStagedGraph(t, ms2, p2.CandidateRoot)
			if len(graph) != len(oracleAdded) {
				t.Fatalf("graph size mismatch: got %d want %d", len(graph), len(oracleAdded))
			}
			for id, frame := range oracleAdded {
				if !bytes.Equal(graph[id], frame) {
					t.Fatalf("graph frame mismatch for %x", id)
				}
			}
		})
	}
}

func TestStoredTreeMutationConfigConcurrencyAndValidationBeforeIO(t *testing.T) {
	b1 := mutBlob(t, "c1")
	fEmpty, idEmpty, _ := derived.EncodeTreePageAt(derived.UnlinkedTreePage{}, nil, nil)
	if _, err := treepages.NewMutationStore(nil); !errors.Is(err, treepages.ErrInvalidArgument) {
		t.Fatal(err)
	}
	var nilMS *treepages.MutationStore
	if _, err := nilMS.GetCandidate(context.Background(), idEmpty); !errors.Is(err, treepages.ErrInvalidArgument) {
		t.Fatal(err)
	}
	if err := nilMS.PutCandidate(context.Background(), idEmpty, fEmpty); !errors.Is(err, treepages.ErrInvalidArgument) {
		t.Fatal(err)
	}
	_, msValid := openMutStore(t, t.TempDir(), &mutAuth{}, nil)
	if cid, err := msValid.StageCandidate(context.Background(), idEmpty, fEmpty); err != nil || cid.PageID() != idEmpty {
		t.Fatalf("StageCandidate: %+v err=%v", cid, err)
	}

	var zero derived.TreeMutationCursor
	if p, err := zero.Advance(context.Background(), mutQuantum(1)); !errors.Is(err, metadata.ErrInvalidArgument) || p.Completed || p.CandidateRoot != (derived.TreePageID{}) {
		t.Fatal(p, err)
	}

	called := false
	spy := &spyMutStore{
		get: func(context.Context, derived.TreePageID) ([]byte, error) { called = true; return fEmpty, nil },
		put: func(context.Context, derived.TreePageID, []byte) error { called = true; return nil },
	}
	var typedNil *spyMutStore
	validOp := mutOp(t, []byte("x"), model.SetRegular, &b1)
	for _, store := range []derived.TreeCandidateStore{nil, typedNil} {
		if _, err := derived.NewTreeMutationCursor(idEmpty, store, validOp, mutLimits()); !errors.Is(err, metadata.ErrInvalidArgument) {
			t.Fatal(err)
		}
	}
	if _, err := derived.NewTreeMutationCursor(derived.TreePageID{}, spy, validOp, mutLimits()); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatal(err)
	}
	if _, err := derived.NewTreeMutationCursor(idEmpty, spy, model.Operation{}, mutLimits()); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatal(err)
	}
	for _, mod := range []func(*derived.TreeMutationLimits){
		func(l *derived.TreeMutationLimits) { l.Actions = 0 },
		func(l *derived.TreeMutationLimits) { l.Terminals = 0 },
		func(l *derived.TreeMutationLimits) { l.PageBytes = 1 },
		func(l *derived.TreeMutationLimits) { l.MaxDepth = 0 },
		func(l *derived.TreeMutationLimits) { l.MaxDepth = 65537 },
	} {
		l := mutLimits()
		mod(&l)
		if _, err := derived.NewTreeMutationCursor(idEmpty, spy, validOp, l); !errors.Is(err, metadata.ErrInvalidArgument) {
			t.Fatal(err)
		}
	}
	if called {
		t.Fatal("constructor performed store I/O on invalid inputs")
	}

	entered, release := make(chan struct{}), make(chan struct{})
	blocking := &spyMutStore{
		get: func(ctx context.Context, _ derived.TreePageID) ([]byte, error) {
			close(entered)
			select {
			case <-release:
				return fEmpty, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
		put: func(context.Context, derived.TreePageID, []byte) error { return nil },
	}
	c, err := derived.NewTreeMutationCursor(idEmpty, blocking, validOp, mutLimits())
	if err != nil {
		t.Fatal(err)
	}
	badQ := mutQuantum(1)
	badQ.Actions = 4097
	if _, err := c.Advance(context.Background(), badQ); !errors.Is(err, metadata.ErrInvalidArgument) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		p, err := c.Advance(ctx, mutQuantum(1))
		if p.Completed || p.CandidateRoot != (derived.TreePageID{}) {
			done <- errors.New("canceled call completed")
			return
		}
		done <- err
	}()
	<-entered
	if p, err := c.Advance(context.Background(), mutQuantum(1)); !errors.Is(err, derived.ErrTreeMutationBusy) || p.Completed {
		t.Fatal(p, err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(release)

	// Post-completion cancellation must fail and remain sticky on live context.
	_, msDone := openMutStore(t, t.TempDir(), &mutAuth{}, map[derived.TreePageID][]byte{idEmpty: fEmpty})
	cDone, err := derived.NewTreeMutationCursor(idEmpty, msDone, validOp, mutLimits())
	if err != nil {
		t.Fatal(err)
	}
	pDone, err := cDone.Advance(context.Background(), mutQuantum(10))
	if err != nil || !pDone.Completed || pDone.CandidateRoot == (derived.TreePageID{}) {
		t.Fatalf("expected completion: %+v err=%v", pDone, err)
	}
	cCanceled, cancelDone := context.WithCancel(context.Background())
	cancelDone()
	pPost, err := cDone.Advance(cCanceled, mutQuantum(10))
	if !errors.Is(err, context.Canceled) || pPost.Completed || pPost.CandidateRoot != (derived.TreePageID{}) {
		t.Fatalf("post-completion cancel ignored: %+v err=%v", pPost, err)
	}
	pLive, err2 := cDone.Advance(context.Background(), mutQuantum(10))
	if err2 != err || pLive.Completed || pLive.CandidateRoot != (derived.TreePageID{}) {
		t.Fatalf("post-completion cancel not sticky: %+v err=%v", pLive, err2)
	}
}
