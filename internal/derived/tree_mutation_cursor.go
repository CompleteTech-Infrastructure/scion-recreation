package derived

import (
	"bytes"
	"context"
	"errors"
	"math"
	"reflect"
	"sort"
	"sync/atomic"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

// TreeCandidateStore is trusted service composition, never request input.
// GetCandidate must honor cancellation, read at most MaxTreePageBytes+1 bytes,
// authorize every lookup, and return owned immutable bytes. PutCandidate must
// honor cancellation, authorize staging, persist compare-if-absent, and reject
// mismatched occupied IDs. The treepages.MutationStore adapter implements this.
type TreeCandidateStore interface {
	GetCandidate(context.Context, TreePageID) ([]byte, error)
	PutCandidate(context.Context, TreePageID, []byte) error
}

// TreeMutationLimits admits cumulative work for one in-process point mutation.
// Actions bounds combined Reads+Writes (including ancestor re-reads and
// compare-if-absent writes). Terminals bounds terminal entries encountered on
// unentered reads and emitted on writes. PageBytes bounds combined ReadBytes+WriteBytes.
// MaxDepth bounds the lazy path stack (1..65536). Zero never means unlimited.
type TreeMutationLimits struct {
	Actions, Terminals, PageBytes uint64
	MaxDepth                      int
}

// TreeMutationQuantum caps one Advance call by TREE-v1 quantum bounds:
// Actions 1..4096, Terminals 1..4096, PageBytes MaxTreePageBytes..4096*MaxTreePageBytes.
type TreeMutationQuantum struct{ Actions, Terminals, PageBytes uint64 }

// TreeMutationUsage records private work counters.
type TreeMutationUsage struct {
	Reads, Writes, Terminals, ReadBytes, WriteBytes uint64
}

func (u TreeMutationUsage) Actions() uint64   { return u.Reads + u.Writes }
func (u TreeMutationUsage) PageBytes() uint64 { return u.ReadBytes + u.WriteBytes }

// TreeMutationProgress is private candidate progress, NOT a durable checkpoint,
// retention/blob receipt, publication or authorized projection. CandidateRoot is
// always zero unless Completed is true and err is nil.
type TreeMutationProgress struct {
	Quantum, Total TreeMutationUsage
	Completed      bool
	CandidateRoot  TreePageID
}

var ErrTreeMutationBusy = errors.New("tree mutation cursor busy")

type treeMutPhase uint8

const (
	mutDescend treeMutPhase = iota
	mutSplitOld
	mutBuildSuffix
	mutSplitParent
	mutEmitLeaf
	mutAttachDirSuffix
	mutAttachChildSuffix
	mutEmptyDone
	mutNormalize
	mutNormalizeWrite
	mutAscendRead
	mutAscendWrite
	mutEmitEmptyRoot
)

type treeMutFrame struct {
	id            TreePageID
	dirEnd        int
	compStart     int
	compEnd       int
	pos           int
	childIdx      int
	directoryEdge bool
}

// TreeMutationCursor applies one typed SET or DELETE point mutation against a
// private TreeCandidateStore across bounded resumable Advance calls. It retains
// only one 65535-byte path snapshot, a bounded lazy ID/offset stack, an active
// ancestor ID set, and at most one decoded page. No whole frame map, cache,
// repository lock, or Go call-stack recursion is used. Provider, validation,
// cancellation, and cumulative-limit errors are sticky with zero CandidateRoot.
type TreeMutationCursor struct {
	busy      atomic.Bool
	root      TreePageID
	store     TreeCandidateStore
	op        model.Operation
	raw       []byte
	limits    TreeMutationLimits
	used      TreeMutationUsage
	phase     treeMutPhase
	stack     []treeMutFrame
	active    map[TreePageID]bool
	completed bool
	result    TreePageID
	failure   error

	curPage         UnlinkedTreePage
	splitCommon     int
	splitOldEdge    byte
	splitOldID      TreePageID
	pendingEdge     byte
	pendingChildIdx int

	sufFirstCompStart int
	sufFirstOffset    int
	sufCompStart      int
	sufCompEnd        int
	sufBegin          int
	sufOffset         int
	sufResult         TreePageID
	sufCont           TreePageID
	sufReturnPhase    treeMutPhase

	replacement TreePageID
	empty       bool
}

func isNilTreeStore(store TreeCandidateStore) bool {
	if store == nil {
		return true
	}
	v := reflect.ValueOf(store)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

func nextCompEnd(raw []byte, start int) int {
	if n := bytes.IndexByte(raw[start:], '/'); n >= 0 {
		return start + n
	}
	return len(raw)
}

func encodedPageBytes(p UnlinkedTreePage) uint64 {
	n := uint64(24 + len(p.Label) + 40*len(p.Children))
	if p.Tag >= 1 && p.Tag <= 3 {
		n += model.TypedIDSize
	} else if p.Tag == 4 {
		n += TreePageIDSize
	}
	return n
}

func validTreeMutationQuantum(q TreeMutationQuantum) bool {
	return q.Actions > 0 && q.Actions <= 4096 && q.Terminals > 0 && q.Terminals <= 4096 &&
		q.PageBytes >= MaxTreePageBytes && q.PageBytes <= 4096*MaxTreePageBytes
}

// NewTreeMutationCursor snapshots the typed path/operation and initializes a
// bounded point-mutation attempt without performing any store I/O.
func NewTreeMutationCursor(root TreePageID, store TreeCandidateStore, op model.Operation, limits TreeMutationLimits) (*TreeMutationCursor, error) {
	if root.Validate() != nil || isNilTreeStore(store) || op.Path().Validate() != nil ||
		limits.Actions == 0 || limits.Actions > math.MaxInt64 ||
		limits.Terminals == 0 || limits.Terminals > math.MaxInt64 ||
		limits.PageBytes < MaxTreePageBytes || limits.PageBytes > math.MaxInt64 ||
		limits.MaxDepth < 1 || limits.MaxDepth > 65536 {
		return nil, metadata.ErrInvalidArgument
	}
	raw := op.Path().Bytes()
	snapPath, err := model.NewPath(raw)
	if err != nil {
		return nil, metadata.ErrInvalidArgument
	}
	var targetPtr *model.BlobID
	if op.Tag() != model.Delete {
		target, ok := op.Target()
		if !ok || target.Validate() != nil {
			return nil, metadata.ErrInvalidArgument
		}
		targetPtr = &target
	}
	snapOp, err := model.NewOperation(snapPath, op.Tag(), targetPtr)
	if err != nil {
		return nil, metadata.ErrInvalidArgument
	}
	stack := make([]treeMutFrame, 1, min(limits.MaxDepth, 64))
	stack[0] = treeMutFrame{id: root, compEnd: nextCompEnd(raw, 0)}
	return &TreeMutationCursor{
		root:   root,
		store:  store,
		op:     snapOp,
		raw:    raw,
		limits: limits,
		stack:  stack,
		active: make(map[TreePageID]bool),
	}, nil
}

func (c *TreeMutationCursor) initSuffix(firstCompStart, firstOffset int, ret treeMutPhase) {
	compEnd := len(c.raw)
	compStart := bytes.LastIndexByte(c.raw[:compEnd], '/') + 1
	begin := 0
	if compStart == firstCompStart {
		begin = firstOffset
	}
	offset := ((compEnd - compStart) / 256) * 256
	if offset < begin {
		offset = begin
	}
	c.sufFirstCompStart = firstCompStart
	c.sufFirstOffset = firstOffset
	c.sufCompStart = compStart
	c.sufCompEnd = compEnd
	c.sufBegin = begin
	c.sufOffset = offset
	c.sufResult = TreePageID{}
	c.sufCont = TreePageID{}
	c.sufReturnPhase = ret
}

func (c *TreeMutationCursor) popFrame() {
	f := c.stack[len(c.stack)-1]
	delete(c.active, f.id)
	c.stack = c.stack[:len(c.stack)-1]
}

// Advance executes at most one bounded quantum of reads/writes toward applying
// the snapshotted mutation. It suspends with Completed=false and nil error on
// quantum exhaustion, preserving cumulative job limits across calls.
func (c *TreeMutationCursor) Advance(ctx context.Context, q TreeMutationQuantum) (p TreeMutationProgress, err error) {
	if c == nil || c.store == nil || c.limits.MaxDepth == 0 || ctx == nil || !validTreeMutationQuantum(q) {
		return p, metadata.ErrInvalidArgument
	}
	if !c.busy.CompareAndSwap(false, true) {
		return p, ErrTreeMutationBusy
	}
	defer c.busy.Store(false)
	p.Total = c.used
	if c.failure != nil {
		return p, c.failure
	}
	fail := func(e error) (TreeMutationProgress, error) {
		c.failure = e
		c.curPage = UnlinkedTreePage{}
		p.Total = c.used
		p.Completed = false
		p.CandidateRoot = TreePageID{}
		return p, e
	}
	readPage := func(id TreePageID, dir, prefix []byte, needTerminal bool) (UnlinkedTreePage, bool, error) {
		term := uint64(0)
		if needTerminal {
			term = 1
		}
		if c.used.Actions() == c.limits.Actions || MaxTreePageBytes > c.limits.PageBytes-c.used.PageBytes() || term > c.limits.Terminals-c.used.Terminals {
			return UnlinkedTreePage{}, false, metadata.ErrResourceExhausted
		}
		if p.Quantum.Actions() == q.Actions || MaxTreePageBytes > q.PageBytes-p.Quantum.PageBytes() || term > q.Terminals-p.Quantum.Terminals {
			return UnlinkedTreePage{}, true, nil
		}
		c.used.Reads++
		p.Quantum.Reads++
		frame, e := c.store.GetCandidate(ctx, id)
		n := uint64(len(frame))
		charge := min(n, uint64(MaxTreePageBytes))
		c.used.ReadBytes += charge
		p.Quantum.ReadBytes += charge
		if n > MaxTreePageBytes {
			return UnlinkedTreePage{}, false, errors.Join(ErrTreePage, e)
		}
		if e != nil {
			return UnlinkedTreePage{}, false, e
		}
		if e = ctx.Err(); e != nil {
			return UnlinkedTreePage{}, false, e
		}
		pg, e := DecodeTreePageAt(frame, id, dir, prefix)
		if e != nil {
			return UnlinkedTreePage{}, false, e
		}
		if needTerminal && pg.Tag != 0 {
			c.used.Terminals++
			p.Quantum.Terminals++
		}
		return pg, false, nil
	}
	writePage := func(pg UnlinkedTreePage, dir, prefix []byte) (TreePageID, bool, error) {
		if len(pg.Label) > 255 || len(pg.Children) > 254 {
			return TreePageID{}, false, ErrTreePage
		}
		n := encodedPageBytes(pg)
		if n > MaxTreePageBytes {
			return TreePageID{}, false, ErrTreePage
		}
		term := uint64(0)
		if pg.Tag != 0 {
			term = 1
		}
		if c.used.Actions() == c.limits.Actions || n > c.limits.PageBytes-c.used.PageBytes() || term > c.limits.Terminals-c.used.Terminals {
			return TreePageID{}, false, metadata.ErrResourceExhausted
		}
		if p.Quantum.Actions() == q.Actions || n > q.PageBytes-p.Quantum.PageBytes() || term > q.Terminals-p.Quantum.Terminals {
			return TreePageID{}, true, nil
		}
		frame, id, e := EncodeTreePageAt(pg, dir, prefix)
		if e != nil {
			return TreePageID{}, false, e
		}
		if uint64(len(frame)) != n {
			return TreePageID{}, false, ErrTreePage
		}
		c.used.Writes++
		p.Quantum.Writes++
		c.used.WriteBytes += n
		p.Quantum.WriteBytes += n
		c.used.Terminals += term
		p.Quantum.Terminals += term
		if e = c.store.PutCandidate(ctx, id, frame); e != nil {
			return TreePageID{}, false, e
		}
		if e = ctx.Err(); e != nil {
			return TreePageID{}, false, e
		}
		return id, false, nil
	}
	top := func() *treeMutFrame { return &c.stack[len(c.stack)-1] }
	frameCtx := func(f *treeMutFrame) (dir, prefix []byte) {
		if f.dirEnd != 0 {
			dir = c.raw[:f.dirEnd]
		}
		return dir, c.raw[f.compStart:f.pos]
	}
	descendChild := func(f *treeMutFrame, nextID TreePageID, dirEnd, compStart, compEnd, pos int, dirEdge bool, childIdx int) error {
		if len(c.stack) == c.limits.MaxDepth {
			return metadata.ErrResourceExhausted
		}
		if c.active[nextID] || nextID == f.id {
			return ErrTreePage
		}
		c.active[f.id] = true
		f.directoryEdge = dirEdge
		f.childIdx = childIdx
		c.stack = append(c.stack, treeMutFrame{id: nextID, dirEnd: dirEnd, compStart: compStart, compEnd: compEnd, pos: pos})
		return nil
	}

	for {
		if e := ctx.Err(); e != nil {
			return fail(e)
		}
		if c.completed {
			p.Total = c.used
			p.Completed = true
			p.CandidateRoot = c.result
			return p, nil
		}
		switch c.phase {
		case mutDescend:
			f := top()
			dir, prefix := frameCtx(f)
			pg, suspend, e := readPage(f.id, dir, prefix, true)
			if e != nil {
				return fail(e)
			}
			if suspend {
				p.Total = c.used
				return p, nil
			}
			common := 0
			for common < len(pg.Label) && f.pos+common < f.compEnd && pg.Label[common] == c.raw[f.pos+common] {
				common++
			}
			if c.op.Tag() == model.Delete {
				if common < len(pg.Label) {
					c.completed, c.result = true, c.root
					continue
				}
				nextPos := f.pos + len(pg.Label)
				if nextPos == f.compEnd {
					if f.compEnd == len(c.raw) {
						if pg.Tag < 1 || pg.Tag > 3 {
							c.completed, c.result = true, c.root
							continue
						}
						pg.Tag, pg.Blob = 0, model.BlobID{}
						c.curPage = pg
						c.active[f.id] = true
						c.phase = mutNormalize
						continue
					}
					if pg.Tag != 4 {
						c.completed, c.result = true, c.root
						continue
					}
					ns := f.compEnd + 1
					if e = descendChild(f, pg.Directory, f.compEnd, ns, nextCompEnd(c.raw, ns), ns, true, -1); e != nil {
						return fail(e)
					}
					continue
				}
				edge := c.raw[nextPos]
				i := sort.Search(len(pg.Children), func(i int) bool { return pg.Children[i].Edge >= edge })
				if i == len(pg.Children) || pg.Children[i].Edge != edge {
					c.completed, c.result = true, c.root
					continue
				}
				if e = descendChild(f, pg.Children[i].ID, f.dirEnd, f.compStart, f.compEnd, nextPos+1, false, i); e != nil {
					return fail(e)
				}
				continue
			}

			// SET path descent.
			if common < len(pg.Label) {
				c.curPage = pg
				c.splitCommon = common
				c.splitOldEdge = pg.Label[common]
				c.active[f.id] = true
				c.phase = mutSplitOld
				continue
			}
			nextPos := f.pos + len(pg.Label)
			if nextPos == f.compEnd {
				if f.compEnd == len(c.raw) {
					if pg.Tag == 4 {
						return fail(metadata.ErrConflict)
					}
					target, _ := c.op.Target()
					if pg.Tag == byte(c.op.Tag()) && pg.Blob == target {
						c.completed, c.result = true, c.root
						continue
					}
					pg.Tag, pg.Blob = byte(c.op.Tag()), target
					c.curPage = pg
					c.active[f.id] = true
					c.phase = mutEmitLeaf
					continue
				}
				if pg.Tag >= 1 && pg.Tag <= 3 {
					return fail(metadata.ErrConflict)
				}
				if pg.Tag == 4 {
					ns := f.compEnd + 1
					if e = descendChild(f, pg.Directory, f.compEnd, ns, nextCompEnd(c.raw, ns), ns, true, -1); e != nil {
						return fail(e)
					}
					continue
				}
				c.curPage = pg
				c.active[f.id] = true
				c.initSuffix(f.compEnd+1, 0, mutAttachDirSuffix)
				c.phase = mutBuildSuffix
				continue
			}
			edge := c.raw[nextPos]
			i := sort.Search(len(pg.Children), func(i int) bool { return pg.Children[i].Edge >= edge })
			if i < len(pg.Children) && pg.Children[i].Edge == edge {
				if e = descendChild(f, pg.Children[i].ID, f.dirEnd, f.compStart, f.compEnd, nextPos+1, false, i); e != nil {
					return fail(e)
				}
				continue
			}
			if pg.Tag == 0 && len(pg.Children) == 0 {
				c.active[f.id] = true
				c.initSuffix(0, 0, mutEmptyDone)
				c.phase = mutBuildSuffix
				continue
			}
			c.curPage = pg
			c.pendingEdge = edge
			c.pendingChildIdx = i
			c.active[f.id] = true
			c.initSuffix(f.compStart, (nextPos+1)-f.compStart, mutAttachChildSuffix)
			c.phase = mutBuildSuffix

		case mutSplitOld:
			f := top()
			dir, prefix := frameCtx(f)
			oldPrefix := make([]byte, len(prefix)+c.splitCommon+1)
			copy(oldPrefix, prefix)
			copy(oldPrefix[len(prefix):], c.curPage.Label[:c.splitCommon+1])
			old := c.curPage
			old.Label = c.curPage.Label[c.splitCommon+1:]
			oldID, suspend, e := writePage(old, dir, oldPrefix)
			if e != nil {
				return fail(e)
			}
			if suspend {
				p.Total = c.used
				return p, nil
			}
			c.splitOldID = oldID
			c.curPage = UnlinkedTreePage{}
			splitPos := f.pos + c.splitCommon
			if splitPos == f.compEnd && f.compEnd == len(c.raw) {
				c.phase = mutSplitParent
			} else if splitPos == f.compEnd {
				c.initSuffix(f.compEnd+1, 0, mutSplitParent)
				c.phase = mutBuildSuffix
			} else {
				c.initSuffix(f.compStart, (splitPos+1)-f.compStart, mutSplitParent)
				c.phase = mutBuildSuffix
			}

		case mutBuildSuffix:
			comp := c.raw[c.sufCompStart:c.sufCompEnd]
			var dir []byte
			if c.sufCompStart > 0 {
				dir = c.raw[:c.sufCompStart-1]
			}
			last := c.sufOffset + 255 - c.sufOffset%256
			var pg UnlinkedTreePage
			if last >= len(comp) {
				pg.Label = comp[c.sufOffset:]
				if c.sufCompEnd == len(c.raw) {
					target, _ := c.op.Target()
					pg.Tag, pg.Blob = byte(c.op.Tag()), target
				} else {
					pg.Tag, pg.Directory = 4, c.sufResult
				}
			} else {
				pg.Label = comp[c.sufOffset:last]
				pg.Children = []TreePageChild{{Edge: comp[last], ID: c.sufCont}}
			}
			id, suspend, e := writePage(pg, dir, comp[:c.sufOffset])
			if e != nil {
				return fail(e)
			}
			if suspend {
				p.Total = c.used
				return p, nil
			}
			c.sufCont = id
			if c.sufOffset == c.sufBegin {
				c.sufResult = c.sufCont
				if c.sufCompStart == c.sufFirstCompStart {
					c.replacement = c.sufResult
					c.phase = c.sufReturnPhase
					continue
				}
				c.sufCompEnd = c.sufCompStart - 1
				c.sufCompStart = bytes.LastIndexByte(c.raw[:c.sufCompEnd], '/') + 1
				c.sufBegin = 0
				if c.sufCompStart == c.sufFirstCompStart {
					c.sufBegin = c.sufFirstOffset
				}
				c.sufOffset = ((c.sufCompEnd - c.sufCompStart) / 256) * 256
				if c.sufOffset < c.sufBegin {
					c.sufOffset = c.sufBegin
				}
				c.sufCont = TreePageID{}
			} else {
				c.sufOffset -= 256
				if c.sufOffset < c.sufBegin {
					c.sufOffset = c.sufBegin
				}
			}

		case mutSplitParent:
			f := top()
			dir, prefix := frameCtx(f)
			splitPos := f.pos + c.splitCommon
			pg := UnlinkedTreePage{
				Label:    c.raw[f.pos:splitPos],
				Children: []TreePageChild{{Edge: c.splitOldEdge, ID: c.splitOldID}},
			}
			if splitPos == f.compEnd {
				if f.compEnd == len(c.raw) {
					target, _ := c.op.Target()
					pg.Tag, pg.Blob = byte(c.op.Tag()), target
				} else {
					pg.Tag, pg.Directory = 4, c.replacement
				}
			} else {
				pg.Children = append(pg.Children, TreePageChild{Edge: c.raw[splitPos], ID: c.replacement})
				if pg.Children[0].Edge > pg.Children[1].Edge {
					pg.Children[0], pg.Children[1] = pg.Children[1], pg.Children[0]
				}
			}
			id, suspend, e := writePage(pg, dir, prefix)
			if e != nil {
				return fail(e)
			}
			if suspend {
				p.Total = c.used
				return p, nil
			}
			c.replacement = id
			c.popFrame()
			c.phase = mutAscendRead

		case mutEmitLeaf:
			f := top()
			dir, prefix := frameCtx(f)
			id, suspend, e := writePage(c.curPage, dir, prefix)
			if e != nil {
				return fail(e)
			}
			if suspend {
				p.Total = c.used
				return p, nil
			}
			c.curPage = UnlinkedTreePage{}
			c.replacement = id
			c.popFrame()
			c.phase = mutAscendRead

		case mutAttachDirSuffix:
			f := top()
			dir, prefix := frameCtx(f)
			pg := c.curPage
			pg.Tag, pg.Directory = 4, c.replacement
			id, suspend, e := writePage(pg, dir, prefix)
			if e != nil {
				return fail(e)
			}
			if suspend {
				p.Total = c.used
				return p, nil
			}
			c.curPage = UnlinkedTreePage{}
			c.replacement = id
			c.popFrame()
			c.phase = mutAscendRead

		case mutAttachChildSuffix:
			f := top()
			dir, prefix := frameCtx(f)
			pg := c.curPage
			children := make([]TreePageChild, len(c.curPage.Children)+1)
			copy(children, c.curPage.Children[:c.pendingChildIdx])
			children[c.pendingChildIdx] = TreePageChild{Edge: c.pendingEdge, ID: c.replacement}
			copy(children[c.pendingChildIdx+1:], c.curPage.Children[c.pendingChildIdx:])
			pg.Children = children
			id, suspend, e := writePage(pg, dir, prefix)
			if e != nil {
				return fail(e)
			}
			if suspend {
				p.Total = c.used
				return p, nil
			}
			c.curPage = UnlinkedTreePage{}
			c.replacement = id
			c.popFrame()
			c.phase = mutAscendRead

		case mutEmptyDone:
			c.popFrame()
			c.completed, c.result = true, c.replacement

		case mutNormalize:
			f := top()
			dir, prefix := frameCtx(f)
			if c.curPage.Tag == 0 && len(c.curPage.Children) == 0 {
				c.curPage = UnlinkedTreePage{}
				c.empty = true
				c.replacement = TreePageID{}
				c.popFrame()
				c.phase = mutAscendRead
				continue
			}
			capLen := 255 - len(prefix)%256
			if c.curPage.Tag == 0 && len(c.curPage.Children) == 1 && len(c.curPage.Label) < capLen {
				childID := c.curPage.Children[0].ID
				if c.active[childID] {
					return fail(ErrTreePage)
				}
				childPrefix := make([]byte, len(prefix)+len(c.curPage.Label)+1)
				copy(childPrefix, prefix)
				copy(childPrefix[len(prefix):], c.curPage.Label)
				childPrefix[len(childPrefix)-1] = c.curPage.Children[0].Edge
				child, suspend, e := readPage(childID, dir, childPrefix, true)
				if e != nil {
					return fail(e)
				}
				if suspend {
					p.Total = c.used
					return p, nil
				}
				if len(c.curPage.Label)+1+len(child.Label) > capLen {
					return fail(ErrTreePage)
				}
				label := make([]byte, len(c.curPage.Label)+1+len(child.Label))
				copy(label, c.curPage.Label)
				label[len(c.curPage.Label)] = c.curPage.Children[0].Edge
				copy(label[len(c.curPage.Label)+1:], child.Label)
				child.Label = label
				c.curPage = child
				continue
			}
			c.phase = mutNormalizeWrite

		case mutNormalizeWrite:
			f := top()
			dir, prefix := frameCtx(f)
			id, suspend, e := writePage(c.curPage, dir, prefix)
			if e != nil {
				return fail(e)
			}
			if suspend {
				p.Total = c.used
				return p, nil
			}
			c.curPage = UnlinkedTreePage{}
			c.replacement = id
			c.empty = false
			c.popFrame()
			c.phase = mutAscendRead

		case mutAscendRead:
			if len(c.stack) == 0 {
				if c.empty {
					c.phase = mutEmitEmptyRoot
					continue
				}
				c.completed, c.result = true, c.replacement
				continue
			}
			f := top()
			dir, prefix := frameCtx(f)
			pg, suspend, e := readPage(f.id, dir, prefix, false)
			if e != nil {
				return fail(e)
			}
			if suspend {
				p.Total = c.used
				return p, nil
			}
			if f.directoryEdge {
				if pg.Tag != 4 {
					return fail(ErrTreePage)
				}
				if c.empty {
					pg.Tag, pg.Directory = 0, TreePageID{}
				} else {
					pg.Directory = c.replacement
				}
			} else {
				if f.childIdx < 0 || f.childIdx >= len(pg.Children) {
					return fail(ErrTreePage)
				}
				if c.empty {
					pg.Children = append(pg.Children[:f.childIdx], pg.Children[f.childIdx+1:]...)
				} else {
					pg.Children[f.childIdx].ID = c.replacement
				}
			}
			c.curPage = pg
			if c.op.Tag() == model.Delete {
				c.phase = mutNormalize
			} else {
				c.phase = mutAscendWrite
			}

		case mutAscendWrite:
			f := top()
			dir, prefix := frameCtx(f)
			id, suspend, e := writePage(c.curPage, dir, prefix)
			if e != nil {
				return fail(e)
			}
			if suspend {
				p.Total = c.used
				return p, nil
			}
			c.curPage = UnlinkedTreePage{}
			c.replacement = id
			c.popFrame()
			c.phase = mutAscendRead

		case mutEmitEmptyRoot:
			id, suspend, e := writePage(UnlinkedTreePage{}, nil, nil)
			if e != nil {
				return fail(e)
			}
			if suspend {
				p.Total = c.used
				return p, nil
			}
			c.empty = false
			c.completed, c.result = true, id
		}
	}
}
