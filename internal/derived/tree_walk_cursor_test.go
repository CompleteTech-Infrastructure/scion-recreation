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

type cursorAuthority struct{ denied bool }

func (a *cursorAuthority) Authorize(context.Context, derived.TreePageID, string) error {
	if a.denied {
		return errors.New("denied")
	}
	return nil
}

type cursorReader struct {
	get          func(context.Context, derived.TreePageID) ([]byte, error)
	reads, bytes uint64
}

func (r *cursorReader) GetCandidate(c context.Context, id derived.TreePageID) ([]byte, error) {
	r.reads++
	b, e := r.get(c, id)
	r.bytes += uint64(len(b))
	return b, e
}
func cursorLimits() derived.TreeWalkLimits {
	return derived.TreeWalkLimits{Fetches: 20000, Terminals: 10000, PageBytes: 20000 * derived.MaxTreePageBytes, MaxDepth: 65536}
}
func cursorQuantum() derived.TreeWalkQuantum {
	return derived.TreeWalkQuantum{Fetches: 4096, Terminals: 4096, PageBytes: 4096 * derived.MaxTreePageBytes}
}
func cursorStore(t *testing.T, a *cursorAuthority, frames map[derived.TreePageID][]byte) (*treepages.Staging, string) {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	s, e := treepages.OpenStaging(root, treepages.Options{MaxStoredBytes: 8 << 20, MaxCandidates: 4096, MaxConcurrentOps: 2, RecoveryBatch: 64}, a)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = s.Close() })
	for i := 0; ; i++ {
		done, e := s.RecoverTemps(context.Background())
		if e != nil {
			t.Fatal(e)
		}
		if done {
			break
		}
		if i == 10 {
			t.Fatal("fixture recovery did not complete")
		}
	}
	for id, b := range frames {
		if _, e := s.Stage(context.Background(), id, bytes.NewReader(b)); e != nil {
			t.Fatal(e)
		}
	}
	return s, root
}
func cursorEncode(t *testing.T, p derived.UnlinkedTreePage, component []byte) (derived.TreePageID, []byte) {
	t.Helper()
	b, id, e := derived.EncodeTreePageAt(p, nil, component)
	if e != nil {
		t.Fatal(e)
	}
	return id, b
}

// Seed TREE-CURSOR-299-v1. One shared branch appears under each root edge;
// its shared file page is expanded under every distinct component prefix.
func cursorWide(t *testing.T, roots, leaves int) (derived.TreePageID, map[derived.TreePageID][]byte, uint64, uint64) {
	t.Helper()
	tid, _ := model.NewTypedID(model.BlobKind, sha256.Sum256([]byte("cursor-file")))
	blob, _ := model.NewBlobID(tid)
	leaf, b := cursorEncode(t, derived.UnlinkedTreePage{Label: []byte("z"), Tag: 1, Blob: blob}, []byte{1, 1})
	frames := map[derived.TreePageID][]byte{leaf: b}
	branch := derived.UnlinkedTreePage{}
	for i := 1; len(branch.Children) < leaves; i++ {
		if i == '/' {
			continue
		}
		branch.Children = append(branch.Children, derived.TreePageChild{Edge: byte(i), ID: leaf})
	}
	bid, b := cursorEncode(t, branch, []byte{1})
	frames[bid] = b
	top := derived.UnlinkedTreePage{}
	for i := 1; i <= roots; i++ {
		top.Children = append(top.Children, derived.TreePageChild{Edge: byte(i), ID: bid})
	}
	root, b := cursorEncode(t, top, nil)
	frames[root] = b
	return root, frames, uint64(roots * leaves), uint64(roots + 1 + roots*(leaves+1) + roots*leaves)
}
func TestStoredTreeCursorCrossesQuantumWithoutSkippingSharedContexts(t *testing.T) {
	root, frames, terms, fetches := cursorWide(t, 22, 254)
	s, _ := cursorStore(t, &cursorAuthority{}, frames)
	r := &cursorReader{get: s.GetCandidate}
	c, e := derived.NewTreeWalkCursor(root, r, cursorLimits())
	if e != nil {
		t.Fatal(e)
	}
	var p derived.TreeWalkProgress
	calls := 0
	for ; calls < 20; calls++ {
		p, e = c.Advance(context.Background(), cursorQuantum())
		if e != nil {
			t.Fatal(e)
		}
		if p.Quantum.Fetches > 4096 || p.Quantum.Terminals > 4096 || p.Quantum.PageBytes > 4096*derived.MaxTreePageBytes {
			t.Fatal("quantum overrun", p)
		}
		if p.TopologyDone {
			break
		}
	}
	if !p.TopologyDone || calls < 2 || p.Total.Terminals != terms || p.Total.Fetches != fetches || p.Total.Fetches != r.reads || p.Total.PageBytes != r.bytes {
		t.Fatalf("calls=%d progress=%+v reads=%d bytes=%d expected=%d/%d", calls+1, p, r.reads, r.bytes, terms, fetches)
	}
	before := r.reads
	p, e = c.Advance(context.Background(), cursorQuantum())
	if e != nil || !p.TopologyDone || r.reads != before || p.Quantum != (derived.TreeWalkUsage{}) {
		t.Fatal("completion repeated work", p, e)
	}
	if _, e := derived.CheckTreePageGraph(context.Background(), root, frames, derived.TreeGraphBudget{Visits: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, ContextBytes: 64 << 20}); !errors.Is(e, metadata.ErrResourceExhausted) {
		t.Fatal("single quantum unexpectedly sufficient", e)
	}
	t.Logf("seed TREE-CURSOR-299-v1: actual private frames=%d; occurrences=%d; fetches=%d; bytes=%d; quanta=%d", len(frames), terms, fetches, r.bytes, calls+1)
}
func cursorAsymmetricTag4WithChildren(t *testing.T) (derived.TreePageID, map[derived.TreePageID][]byte) {
	t.Helper()
	tid1, _ := model.NewTypedID(model.BlobKind, sha256.Sum256([]byte("asym-1")))
	tid2, _ := model.NewTypedID(model.BlobKind, sha256.Sum256([]byte("asym-2")))
	tid3, _ := model.NewTypedID(model.BlobKind, sha256.Sum256([]byte("asym-3")))
	tid4, _ := model.NewTypedID(model.BlobKind, sha256.Sum256([]byte("asym-4")))
	blob1, _ := model.NewBlobID(tid1)
	blob2, _ := model.NewBlobID(tid2)
	blob3, _ := model.NewBlobID(tid3)
	blob4, _ := model.NewBlobID(tid4)

	// Shared subdir under two asymmetric directory prefixes ("a/" and "ab/").
	subFile, bSubFile := cursorEncode(t, derived.UnlinkedTreePage{Label: []byte("ile"), Tag: 1, Blob: blob1}, []byte{'f'})
	subFile2, bSubFile2 := cursorEncode(t, derived.UnlinkedTreePage{Label: []byte("one"), Tag: 2, Blob: blob2}, []byte{'g'})
	subDir, bSubDir := cursorEncode(t, derived.UnlinkedTreePage{
		Children: []derived.TreePageChild{{Edge: 'f', ID: subFile}, {Edge: 'g', ID: subFile2}},
	}, nil)
	contBZ, bContBZ := cursorEncode(t, derived.UnlinkedTreePage{Tag: 2, Blob: blob2}, []byte{'a', 'b', 'z'})
	contB, bContB := cursorEncode(t, derived.UnlinkedTreePage{
		Tag:       4,
		Directory: subDir,
		Children:  []derived.TreePageChild{{Edge: 'z', ID: contBZ}},
	}, []byte{'a', 'b'})
	contC, bContC := cursorEncode(t, derived.UnlinkedTreePage{Label: []byte("t"), Tag: 3, Blob: blob3}, []byte{'a', 'c'})
	dirA, bDirA := cursorEncode(t, derived.UnlinkedTreePage{
		Tag:       4,
		Directory: subDir,
		Children:  []derived.TreePageChild{{Edge: 'b', ID: contB}, {Edge: 'c', ID: contC}},
	}, []byte{'a'})
	leafX, bLeafX := cursorEncode(t, derived.UnlinkedTreePage{Label: []byte("y"), Tag: 1, Blob: blob4}, []byte{'x'})
	root, bRoot := cursorEncode(t, derived.UnlinkedTreePage{
		Children: []derived.TreePageChild{{Edge: 'a', ID: dirA}, {Edge: 'x', ID: leafX}},
	}, nil)

	return root, map[derived.TreePageID][]byte{
		root:     bRoot,
		dirA:     bDirA,
		subDir:   bSubDir,
		subFile:  bSubFile,
		subFile2: bSubFile2,
		contB:    bContB,
		contBZ:   bContBZ,
		contC:    bContC,
		leafX:    bLeafX,
	}
}

func cursorReferenceLazyDFS(t *testing.T, root derived.TreePageID, frames map[derived.TreePageID][]byte) (terminals uint64, fetches uint64, paths []string) {
	t.Helper()
	var walk func(id derived.TreePageID, dir, comp []byte)
	walk = func(id derived.TreePageID, dir, comp []byte) {
		fetches++ // initial enter
		p, err := derived.DecodeTreePageAt(frames[id], id, dir, comp)
		if err != nil {
			t.Fatal(err)
		}
		fullComp := append(append([]byte(nil), comp...), p.Label...)
		fullPath := fullComp
		if len(dir) > 0 {
			fullPath = append(append(append([]byte(nil), dir...), '/'), fullComp...)
		}
		if p.Tag != 0 {
			terminals++
			paths = append(paths, fmt.Sprintf("%d:%s", p.Tag, string(fullPath)))
		}
		if p.Tag == 4 {
			walk(p.Directory, fullPath, nil)
			fetches++ // parent re-read after directory child
		}
		for i, ch := range p.Children {
			walk(ch.ID, dir, append(append([]byte(nil), fullComp...), ch.Edge))
			if i < len(p.Children)-1 || p.Tag == 4 || len(p.Children) > 0 {
				fetches++ // parent re-read on child return / exit check
			}
		}
		if p.Tag != 4 && len(p.Children) == 0 {
			// Leaf frame finishes immediately on the initial enter read (no extra re-read).
			return
		}
	}
	walk(root, nil, nil)
	return terminals, fetches, paths
}

func TestStoredTreeCursorMatchesSmallTopologyOracle(t *testing.T) {
	wideRoot, wideFrames, wideTerms, wideFetches := cursorWide(t, 2, 2)
	asymRoot, asymFrames := cursorAsymmetricTag4WithChildren(t)
	asymTerms, asymFetches, asymPaths := cursorReferenceLazyDFS(t, asymRoot, asymFrames)
	if asymTerms != 9 || asymFetches != 23 {
		t.Fatalf("unexpected asymmetric oracle counts: terms=%d fetches=%d paths=%v", asymTerms, asymFetches, asymPaths)
	}

	topologies := []struct {
		name    string
		root    derived.TreePageID
		frames  map[derived.TreePageID][]byte
		terms   uint64
		fetches uint64
	}{
		{"wide", wideRoot, wideFrames, wideTerms, wideFetches},
		{"asymmetric_tag4_children", asymRoot, asymFrames, asymTerms, asymFetches},
	}

	for _, topo := range topologies {
		t.Run(topo.name, func(t *testing.T) {
			s, _ := cursorStore(t, &cursorAuthority{}, topo.frames)
			want, e := derived.CheckTreePageGraph(context.Background(), topo.root, topo.frames, derived.TreeGraphBudget{Visits: 4096, PageBytes: 4096 * derived.MaxTreePageBytes, ContextBytes: 64 << 20})
			if e != nil {
				t.Fatal(e)
			}
			for _, n := range []uint64{1, 2, 4, 4096} {
				t.Run(fmt.Sprint(n), func(t *testing.T) {
					r := &cursorReader{get: s.GetCandidate}
					c, e := derived.NewTreeWalkCursor(topo.root, r, cursorLimits())
					if e != nil {
						t.Fatal(e)
					}
					q := cursorQuantum()
					q.Fetches = n
					if n == 4 {
						q.PageBytes = derived.MaxTreePageBytes
					}
					q.Terminals = 1
					for i := 0; i < 100; i++ {
						p, e := c.Advance(context.Background(), q)
						if e != nil {
							t.Fatal(e)
						}
						if p.TopologyDone {
							if p.Total.Terminals != topo.terms || p.Total.Terminals != want.Terminals || p.Total.Fetches != topo.fetches || p.Total.Fetches != r.reads || p.Total.PageBytes != r.bytes {
								t.Fatalf("got=%+v reads=%d bytes=%d wantTerms=%d wantFetches=%d oracle=%+v", p.Total, r.reads, r.bytes, topo.terms, topo.fetches, want)
							}
							return
						}
					}
					t.Fatal("no completion")
				})
			}
		})
	}
}

func TestStoredTreeCursorCumulativeAndReservationBoundaries(t *testing.T) {
	root, frames := cursorAsymmetricTag4WithChildren(t)
	s, _ := cursorStore(t, &cursorAuthority{}, frames)
	firstFrameLen := uint64(len(frames[root]))
	if firstFrameLen >= derived.MaxTreePageBytes {
		t.Fatalf("expected small root frame, got %d", firstFrameLen)
	}

	// Pre-read reservation boundary on quantum PageBytes: MaxTreePageBytes + r - 1
	// allows the first read (r bytes) then stops pending before the second read.
	r := &cursorReader{get: s.GetCandidate}
	c, e := derived.NewTreeWalkCursor(root, r, cursorLimits())
	if e != nil {
		t.Fatal(e)
	}
	q := cursorQuantum()
	q.PageBytes = derived.MaxTreePageBytes + firstFrameLen - 1
	p, e := c.Advance(context.Background(), q)
	if e != nil || p.TopologyDone || p.Quantum.Fetches != 1 || p.Quantum.PageBytes != firstFrameLen || r.reads != 1 {
		t.Fatalf("quantum reservation boundary failed: p=%+v err=%v reads=%d", p, e, r.reads)
	}
	// Exact MaxTreePageBytes + firstFrameLen permits a second read on a fresh cursor.
	r2 := &cursorReader{get: s.GetCandidate}
	c2, e := derived.NewTreeWalkCursor(root, r2, cursorLimits())
	if e != nil {
		t.Fatal(e)
	}
	qExact := cursorQuantum()
	qExact.PageBytes = derived.MaxTreePageBytes + firstFrameLen
	p2, e := c2.Advance(context.Background(), qExact)
	if e != nil || p2.TopologyDone || r2.reads != 2 {
		t.Fatalf("exact quantum reservation boundary failed: p=%+v err=%v reads=%d", p2, e, r2.reads)
	}

	// Pre-read reservation boundary on cumulative TreeWalkLimits.PageBytes:
	// MaxTreePageBytes + r - 1 admits 1 read then stops before the 2nd read with ErrResourceExhausted,
	// whereas MaxTreePageBytes + r admits the 2nd read.
	limBytes := cursorLimits()
	limBytes.PageBytes = derived.MaxTreePageBytes + firstFrameLen - 1
	rb := &cursorReader{get: s.GetCandidate}
	cb, e := derived.NewTreeWalkCursor(root, rb, limBytes)
	if e != nil {
		t.Fatal(e)
	}
	pb, e := cb.Advance(context.Background(), cursorQuantum())
	if !errors.Is(e, metadata.ErrResourceExhausted) || pb.TopologyDone || rb.reads != 1 {
		t.Fatalf("cumulative bytes boundary did not reject before 2nd read: p=%+v err=%v reads=%d", pb, e, rb.reads)
	}
	limBytesExact := cursorLimits()
	limBytesExact.PageBytes = derived.MaxTreePageBytes + firstFrameLen
	rbe := &cursorReader{get: s.GetCandidate}
	cbe, e := derived.NewTreeWalkCursor(root, rbe, limBytesExact)
	if e != nil {
		t.Fatal(e)
	}
	pbe, e := cbe.Advance(context.Background(), cursorQuantum())
	if !errors.Is(e, metadata.ErrResourceExhausted) || pbe.TopologyDone || pbe.Total.Fetches != 2 || rbe.reads != 2 {
		t.Fatalf("exact cumulative bytes boundary failed: p=%+v err=%v reads=%d", pbe, e, rbe.reads)
	}

	// Multi-quantum cumulative PageBytes exhaustion across >= 2 quanta:
	// Quantum 1 (Fetches=1) succeeds pending; Quantum 2 reads frame 2 then hits PageBytes limit before frame 3.
	secondFrameID := derived.TreePageID{}
	rootPage, err := derived.DecodeUnlinkedTreePage(frames[root], root)
	if err != nil {
		t.Fatal(err)
	}
	secondFrameID = rootPage.Children[0].ID
	secondFrameLen := uint64(len(frames[secondFrameID]))
	limMultiBytes := cursorLimits()
	limMultiBytes.PageBytes = derived.MaxTreePageBytes + firstFrameLen + secondFrameLen - 1
	rmb := &cursorReader{get: s.GetCandidate}
	cmb, e := derived.NewTreeWalkCursor(root, rmb, limMultiBytes)
	if e != nil {
		t.Fatal(e)
	}
	qb := cursorQuantum()
	qb.Fetches = 1
	pmb1, e := cmb.Advance(context.Background(), qb)
	if e != nil || pmb1.TopologyDone || pmb1.Total.Fetches != 1 || rmb.reads != 1 {
		t.Fatalf("multi-quantum cumulative bytes quantum 1: p=%+v err=%v reads=%d", pmb1, e, rmb.reads)
	}
	pmb2, e := cmb.Advance(context.Background(), cursorQuantum())
	if !errors.Is(e, metadata.ErrResourceExhausted) || pmb2.TopologyDone || rmb.reads != 2 {
		t.Fatalf("multi-quantum cumulative bytes quantum 2: p=%+v err=%v reads=%d", pmb2, e, rmb.reads)
	}

	// Multi-quantum cumulative exhaustion across >= 2 quanta for Fetches and Terminals.
	limFetches := cursorLimits()
	limFetches.Fetches = 3
	rf := &cursorReader{get: s.GetCandidate}
	cf, e := derived.NewTreeWalkCursor(root, rf, limFetches)
	if e != nil {
		t.Fatal(e)
	}
	qf := cursorQuantum()
	qf.Fetches = 2
	if pf1, e := cf.Advance(context.Background(), qf); e != nil || pf1.TopologyDone || pf1.Total.Fetches != 2 {
		t.Fatalf("cumulative fetches quantum 1: p=%+v err=%v", pf1, e)
	}
	pf2, e := cf.Advance(context.Background(), qf)
	if !errors.Is(e, metadata.ErrResourceExhausted) || pf2.TopologyDone || pf2.Total.Fetches != 3 || rf.reads != 3 {
		t.Fatalf("cumulative fetches quantum 2: p=%+v err=%v reads=%d", pf2, e, rf.reads)
	}

	limTerms := cursorLimits()
	limTerms.Terminals = 2
	rt := &cursorReader{get: s.GetCandidate}
	ct, e := derived.NewTreeWalkCursor(root, rt, limTerms)
	if e != nil {
		t.Fatal(e)
	}
	qt1 := cursorQuantum()
	qt1.Fetches = 3 // root(0), dirA(1 terminal), subDir(0) -> pending with 1 terminal
	pt1, e := ct.Advance(context.Background(), qt1)
	if e != nil || pt1.TopologyDone || pt1.Total.Terminals != 1 {
		t.Fatalf("cumulative terminals quantum 1: p=%+v err=%v", pt1, e)
	}
	qt2 := cursorQuantum()
	qt2.Fetches = 1 // subFile(1 terminal); next frame is entered subDir (entry=0) -> pending with 2 terminals
	pt2, e := ct.Advance(context.Background(), qt2)
	if e != nil || pt2.TopologyDone || pt2.Total.Terminals != 2 {
		t.Fatalf("cumulative terminals quantum 2: p=%+v err=%v", pt2, e)
	}
	pt3, e := ct.Advance(context.Background(), cursorQuantum())
	if !errors.Is(e, metadata.ErrResourceExhausted) || pt3.TopologyDone || pt3.Total.Terminals != 2 || pt3.Total.Fetches != 5 || rt.reads != 5 {
		t.Fatalf("cumulative terminals quantum 3: p=%+v err=%v reads=%d", pt3, e, rt.reads)
	}
}

// A shared frame staged in treepages.Staging must still be context-validated
// on every occurrence after quantum resumes: valid as directory target of a
// Tag-4 page labeled "a" (offset 0), invalid as "b" continuation (prefix "ab").
func TestStoredTreeCursorValidatesSharedFrameContextAcrossQuanta(t *testing.T) {
	tid, _ := model.NewTypedID(model.BlobKind, sha256.Sum256([]byte("shared-context-mismatch")))
	blob, _ := model.NewBlobID(tid)
	termID, termFrame := cursorEncode(t, derived.UnlinkedTreePage{
		Label: bytes.Repeat([]byte{'z'}, 254),
		Tag:   1,
		Blob:  blob,
	}, nil)
	root, rootFrame := cursorEncode(t, derived.UnlinkedTreePage{
		Label:     []byte("a"),
		Tag:       4,
		Directory: termID,
		Children:  []derived.TreePageChild{{Edge: 'b', ID: termID}},
	}, nil)
	frames := map[derived.TreePageID][]byte{
		root:   rootFrame,
		termID: termFrame,
	}
	s, _ := cursorStore(t, &cursorAuthority{}, frames)
	r := &cursorReader{get: s.GetCandidate}
	c, e := derived.NewTreeWalkCursor(root, r, cursorLimits())
	if e != nil {
		t.Fatal(e)
	}
	q1 := cursorQuantum()
	q1.Fetches = 1

	p1, e := c.Advance(context.Background(), q1)
	if e != nil || p1.TopologyDone || p1.Total.Terminals != 1 || r.reads != 1 {
		t.Fatalf("quantum 1 (enter Tag-4 a): p=%+v err=%v reads=%d", p1, e, r.reads)
	}
	p2, e := c.Advance(context.Background(), q1)
	if e != nil || p2.TopologyDone || p2.Total.Terminals != 2 || r.reads != 2 {
		t.Fatalf("quantum 2 (accept shared frame under dir a/): p=%+v err=%v reads=%d", p2, e, r.reads)
	}
	p3, e := c.Advance(context.Background(), q1)
	if e != nil || p3.TopologyDone || r.reads != 3 {
		t.Fatalf("quantum 3 (re-enter root before b continuation): p=%+v err=%v reads=%d", p3, e, r.reads)
	}
	p4, e := c.Advance(context.Background(), q1)
	if !errors.Is(e, derived.ErrTreePage) || p4.TopologyDone || r.reads != 4 {
		t.Fatalf("quantum 4 (reject shared frame at prefix ab): p=%+v err=%v reads=%d", p4, e, r.reads)
	}
	p5, e2 := c.Advance(context.Background(), cursorQuantum())
	if !errors.Is(e2, derived.ErrTreePage) || e2 != e || p5.TopologyDone || r.reads != 4 {
		t.Fatalf("sticky retry resumed after shared context failure: p=%+v err=%v reads=%d", p5, e2, r.reads)
	}
}
func TestStoredTreeCursorEmptyDirectoryAndLongPaths(t *testing.T) {
	tid, _ := model.NewTypedID(model.BlobKind, sha256.Sum256([]byte("target")))
	blob, _ := model.NewBlobID(tid)
	for _, raw := range [][]byte{nil, []byte("dir/sub/file"), bytes.Repeat([]byte{'x'}, 65535)} {
		t.Run(fmt.Sprint(len(raw)), func(t *testing.T) {
			var root derived.TreePageID
			var frames map[derived.TreePageID][]byte
			var e error
			if raw == nil {
				id, b := cursorEncode(t, derived.UnlinkedTreePage{}, nil)
				root, frames = id, map[derived.TreePageID][]byte{id: b}
			} else {
				path, e := model.NewPath(raw)
				if e != nil {
					t.Fatal(e)
				}
				root, frames, e = derived.BuildSingleLeafTree(context.Background(), path, 1, blob, derived.TreeBuildBudget{Pages: 4096, Bytes: 4096 * derived.MaxTreePageBytes})
				if e != nil {
					t.Fatal(e)
				}
			}
			s, _ := cursorStore(t, &cursorAuthority{}, frames)
			c, e := derived.NewTreeWalkCursor(root, s, cursorLimits())
			if e != nil {
				t.Fatal(e)
			}
			q := cursorQuantum()
			q.Fetches = 1
			for i := 0; i < 2000; i++ {
				p, e := c.Advance(context.Background(), q)
				if e != nil {
					t.Fatal(e)
				}
				if p.TopologyDone {
					want := uint64(0)
					if raw != nil {
						want = 1 + uint64(bytes.Count(raw, []byte{'/'}))
					}
					if p.Total.Terminals != want {
						t.Fatal(p, want)
					}
					return
				}
			}
			t.Fatal("not done")
		})
	}
}
func TestStoredTreeCursorFailuresAreStickyAndNeverComplete(t *testing.T) {
	readerSentinel := errors.New("backend failed")
	cases := []struct {
		kind string
		want error
	}{
		{"missing", treepages.ErrNotFound},
		{"corrupt", treepages.ErrCorruptData},
		{"badDigest", derived.ErrTreePage},
		{"badSyntax", derived.ErrTreePage},
		{"denied", treepages.ErrPermissionDenied},
		{"cancel", context.Canceled},
		{"bytes", metadata.ErrResourceExhausted},
		{"fetches", metadata.ErrResourceExhausted},
		{"terminals", metadata.ErrResourceExhausted},
		{"depth", metadata.ErrResourceExhausted},
		{"oversized", derived.ErrTreePage},
		{"readerError", readerSentinel},
		{"cancelOnRead", context.Canceled},
		{"badContext", derived.ErrTreePage},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			root, frames, _, _ := cursorWide(t, 2, 2)
			a := &cursorAuthority{}
			s, dir := cursorStore(t, a, frames)
			r := &cursorReader{get: s.GetCandidate}
			limits := cursorLimits()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch tc.kind {
			case "missing":
				for id := range frames {
					if id != root {
						b, _ := id.MarshalBinary()
						if e := os.Remove(filepath.Join(dir, "candidate-tree-v1-"+hex.EncodeToString(b))); e != nil {
							t.Fatal(e)
						}
						break
					}
				}
			case "corrupt":
				b, _ := root.MarshalBinary()
				name := filepath.Join(dir, "candidate-tree-v1-"+hex.EncodeToString(b))
				if e := os.Chmod(name, 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(name, []byte("torn"), 0400); e != nil {
					t.Fatal(e)
				}
				if e := os.Chmod(name, 0400); e != nil {
					t.Fatal(e)
				}
			case "badDigest":
				rp, err := derived.DecodeUnlinkedTreePage(frames[root], root)
				if err != nil {
					t.Fatal(err)
				}
				wrong := append([]byte(nil), frames[rp.Children[0].ID]...)
				r.get = func(context.Context, derived.TreePageID) ([]byte, error) { return wrong, nil }
			case "badSyntax":
				r.get = func(context.Context, derived.TreePageID) ([]byte, error) { return []byte("malformed-frame"), nil }
			case "denied":
				a.denied = true
			case "cancel":
				cancel()
			case "bytes":
				limits.PageBytes = derived.MaxTreePageBytes
			case "fetches":
				limits.Fetches = 1
			case "terminals":
				limits.Terminals = 1
			case "depth":
				limits.MaxDepth = 1
			case "oversized":
				r.get = func(context.Context, derived.TreePageID) ([]byte, error) {
					return make([]byte, derived.MaxTreePageBytes+1), nil
				}
			case "readerError":
				r.get = func(context.Context, derived.TreePageID) ([]byte, error) {
					return []byte("some data"), readerSentinel
				}
			case "cancelOnRead":
				r.get = func(_ context.Context, id derived.TreePageID) ([]byte, error) { cancel(); return frames[id], nil }
			case "badContext":
				// A 254-byte label is valid at offset zero but cannot fit
				// the 253-byte anchor remainder at component offset two.
				tid, _ := model.NewTypedID(model.BlobKind, sha256.Sum256([]byte("long")))
				blob, _ := model.NewBlobID(tid)
				id, b := cursorEncode(t, derived.UnlinkedTreePage{Label: bytes.Repeat([]byte{'z'}, 254), Tag: 1, Blob: blob}, nil)
				parent := derived.UnlinkedTreePage{Label: []byte("x"), Children: []derived.TreePageChild{{Edge: 'y', ID: id}, {Edge: 'z', ID: id}}}
				var bp []byte
				root, bp = cursorEncode(t, parent, nil)
				frames = map[derived.TreePageID][]byte{root: bp, id: b}
				r.get = func(_ context.Context, id derived.TreePageID) ([]byte, error) { return frames[id], nil }
			}
			c, e := derived.NewTreeWalkCursor(root, r, limits)
			if e != nil {
				t.Fatal(e)
			}
			p, e := c.Advance(ctx, cursorQuantum())
			if !errors.Is(e, tc.want) || p.TopologyDone {
				t.Fatalf("got p=%+v err=%v; want %v", p, e, tc.want)
			}
			if (tc.kind == "badDigest" || tc.kind == "badSyntax") && r.reads != 1 {
				t.Fatalf("%s expected exactly 1 read before rejection, got %d", tc.kind, r.reads)
			}
			reads := r.reads
			p, e2 := c.Advance(context.Background(), cursorQuantum())
			if e2 != e || p.TopologyDone || r.reads != reads {
				t.Fatal("failed attempt resumed", p, e, e2)
			}
		})
	}
}
func TestStoredTreeCursorConcurrentAdmissionAndCancellation(t *testing.T) {
	root, b := cursorEncode(t, derived.UnlinkedTreePage{}, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	r := &cursorReader{get: func(ctx context.Context, _ derived.TreePageID) ([]byte, error) {
		close(entered)
		select {
		case <-release:
			return b, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	c, e := derived.NewTreeWalkCursor(root, r, cursorLimits())
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		p, e := c.Advance(ctx, cursorQuantum())
		if p.TopologyDone {
			result <- errors.New("canceled operation completed")
			return
		}
		result <- e
	}()
	<-entered
	p, e := c.Advance(context.Background(), cursorQuantum())
	if !errors.Is(e, derived.ErrTreeWalkBusy) || p.TopologyDone {
		t.Fatal(p, e)
	}
	cancel()
	if e := <-result; !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}
func TestStoredTreeCursorRejectsZeroAndInvalidConfiguration(t *testing.T) {
	root, b := cursorEncode(t, derived.UnlinkedTreePage{}, nil)
	r := &cursorReader{get: func(context.Context, derived.TreePageID) ([]byte, error) { return b, nil }}
	var zero derived.TreeWalkCursor
	if p, e := zero.Advance(context.Background(), cursorQuantum()); !errors.Is(e, metadata.ErrInvalidArgument) || p.TopologyDone {
		t.Fatal(p, e)
	}
	var nilReader *cursorReader
	for _, reader := range []derived.TreeCandidateReader{nil, nilReader} {
		if _, e := derived.NewTreeWalkCursor(root, reader, cursorLimits()); !errors.Is(e, metadata.ErrInvalidArgument) {
			t.Fatal(e)
		}
	}
	for _, change := range []func(*derived.TreeWalkLimits){func(l *derived.TreeWalkLimits) { l.Fetches = 0 }, func(l *derived.TreeWalkLimits) { l.Terminals = 0 }, func(l *derived.TreeWalkLimits) { l.PageBytes = 1 }, func(l *derived.TreeWalkLimits) { l.MaxDepth = 65537 }} {
		l := cursorLimits()
		change(&l)
		if _, e := derived.NewTreeWalkCursor(root, r, l); !errors.Is(e, metadata.ErrInvalidArgument) {
			t.Fatal(e)
		}
	}
	c, e := derived.NewTreeWalkCursor(root, r, cursorLimits())
	if e != nil {
		t.Fatal(e)
	}
	q := cursorQuantum()
	q.Fetches = 4097
	if _, e = c.Advance(context.Background(), q); !errors.Is(e, metadata.ErrInvalidArgument) {
		t.Fatal(e)
	}
	if p, e := c.Advance(context.Background(), cursorQuantum()); e != nil || !p.TopologyDone {
		t.Fatal("invalid call poisoned valid cursor", p, e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p, e := c.Advance(ctx, cursorQuantum()); !errors.Is(e, context.Canceled) || p.TopologyDone {
		t.Fatal("completed cursor ignores cancellation", p, e)
	}
	beforeReads := r.reads
	if p, e := c.Advance(context.Background(), cursorQuantum()); !errors.Is(e, context.Canceled) || p.TopologyDone || r.reads != beforeReads {
		t.Fatalf("post-completion cancel was not sticky on live context: p=%+v err=%v reads=%d/%d", p, e, r.reads, beforeReads)
	}
}
