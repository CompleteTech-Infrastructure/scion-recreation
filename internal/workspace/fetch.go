//go:build darwin || linux

package workspace

import (
	"bytes"
	"compress/gzip"
	"container/list"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"sort"
	"strings"
	"sync"

	commonv1 "canopy.local/canopy/api/gen/common/v1"
	objectsv1 "canopy.local/canopy/api/gen/objects/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/cache"
	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/objectrpc"
	storage "canopy.local/canopy/internal/storage/metadata"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// MaxFetchTreePages caps contextual tree page visits in one FetchWantedTree call.
	MaxFetchTreePages uint64 = 65536
	// MaxFetchBlobs caps distinct or selected file blobs in one FetchWantedTree call.
	MaxFetchBlobs uint64 = 65536
	// MaxFetchBlobBytes caps aggregate canonical blob frame bytes in one FetchWantedTree call.
	MaxFetchBlobBytes uint64 = 256 << 20
	// MaxFetchDepth caps the explicit DFS traversal stack.
	MaxFetchDepth = 65536
)

var (
	ErrFetchInvalid = errors.New("invalid wanted-tree fetch argument")
	ErrFetchBudget  = errors.New("wanted-tree fetch budget exhausted")
	ErrFetchCorrupt = errors.New("corrupt tree page or canonical blob")
	ErrFetchMissing = errors.New("required tree page or blob missing")
	ErrFetchDenied  = errors.New("wanted-tree fetch denied or unauthorized")
)

// TreePageCache caches verified derived directory page frames locally.
type TreePageCache interface {
	GetTreePage(ctx context.Context, id derived.TreePageID) (frame []byte, ok bool, err error)
	PutTreePage(ctx context.Context, id derived.TreePageID, frame []byte) error
}

// BlobFrameCache caches verified canonical blob frames locally.
type BlobFrameCache interface {
	GetBlobFrame(ctx context.Context, id model.BlobID) (frame []byte, ok bool, err error)
	PutBlobFrame(ctx context.Context, id model.BlobID, frame []byte) error
}

// PathVisibilityAuthorizer optionally filters directory descent and file selection
// against current authorized repository visibility before missing objects are fetched.
type PathVisibilityAuthorizer interface {
	AuthorizePath(ctx context.Context, path model.Path, isDir bool) (bool, error)
}

// ObjectBatchGrantProvider supplies an authority-issued ReadContext and ordered
// WantedObjects (matching each requested BlobID) for ObjectService.GetObjects batches.
type ObjectBatchGrantProvider interface {
	PrepareGetObjectsBatch(ctx context.Context, blobs []model.BlobID) (*commonv1.ReadContext, []*objectsv1.WantedObject, error)
}

// WantedTreeBudget bounds tree traversal, blob transfer, RPC batching, and cache reads.
type WantedTreeBudget struct {
	TreePages        uint64
	TreeBytes        uint64
	Blobs            uint64
	BlobBytes        uint64
	MaxObjectBytes   uint64
	MaxDepth         int
	BatchSize        uint32
	MaxResponseBytes uint32
	MaxStreamBytes   uint32
	MaxConcurrency   uint32
}

// DefaultWantedTreeBudget returns bounded defaults matching protocol and tree limits.
func DefaultWantedTreeBudget() WantedTreeBudget {
	return WantedTreeBudget{
		TreePages:      4096,
		TreeBytes:      4096 * derived.MaxTreePageBytes,
		Blobs:          4096,
		BlobBytes:      objectrpc.MaxStreamBytes,
		MaxObjectBytes: objectrpc.MaxWholeFrameBytes,
		MaxDepth:       4096,
		BatchSize:      objectrpc.MaxWantedObjects,
	}
}

func (b WantedTreeBudget) normalizeAndValidate() (WantedTreeBudget, error) {
	if b.TreePages == 0 || b.TreePages > MaxFetchTreePages ||
		b.TreeBytes == 0 || b.TreeBytes > MaxFetchTreePages*derived.MaxTreePageBytes ||
		b.Blobs == 0 || b.Blobs > MaxFetchBlobs ||
		b.BlobBytes == 0 || b.BlobBytes > MaxFetchBlobBytes ||
		b.MaxObjectBytes == 0 || b.MaxObjectBytes > objectrpc.MaxWholeFrameBytes ||
		b.MaxDepth <= 0 || b.MaxDepth > MaxFetchDepth ||
		b.BatchSize > objectrpc.MaxWantedObjects {
		return WantedTreeBudget{}, ErrFetchInvalid
	}
	if b.BatchSize == 0 {
		b.BatchSize = objectrpc.MaxWantedObjects
	}
	if b.MaxResponseBytes != 0 && (b.MaxResponseBytes < objectrpc.MinResponseMessageBytes || b.MaxResponseBytes > objectrpc.MaxResponseMessageBytes) {
		return WantedTreeBudget{}, ErrFetchInvalid
	}
	if b.MaxStreamBytes != 0 && (uint64(b.MaxStreamBytes) < objectrpc.StreamTerminalReserveBytes || uint64(b.MaxStreamBytes) > objectrpc.MaxStreamBytes) {
		return WantedTreeBudget{}, ErrFetchInvalid
	}
	if b.MaxConcurrency > uint32(objectsv1.ProtocolLimit_MAX_IN_FLIGHT) {
		return WantedTreeBudget{}, ErrFetchInvalid
	}
	return b, nil
}

// WantedTreeConfig configures sparse tree traversal and missing-object transfer.
// Exactly zero or one blob transport (Objects or RPCClient+BatchGrants) may be set;
// when unset, missing blobs fail closed with ErrFetchMissing while cached blobs succeed.
type WantedTreeConfig struct {
	Trees            derived.TreeCandidateReader
	TreeCache        TreePageCache
	Objects          objectrpc.ObjectStore
	RPCClient        objectsv1.ObjectServiceClient
	BatchGrants      ObjectBatchGrantProvider
	BlobCache        BlobFrameCache
	Authorizer       PathVisibilityAuthorizer
	PreferredCodecs  []objectsv1.StorageCodec
	RetainBlobFrames bool
	Budget           WantedTreeBudget
}

// WantedTreeCounters records tree/blob hits, fetches, and pruned subtrees for verification.
type WantedTreeCounters struct {
	TreePagesVisited   uint64
	TreePagesCached    uint64
	TreePagesFetched   uint64
	TreeBytesFetched   uint64
	TreeBytesCached    uint64
	SubtreesPruned     uint64
	RadixEdgesPruned   uint64
	SelectedFiles      uint64
	BlobsUnique        uint64
	BlobsCached        uint64
	BlobsFetched       uint64
	BlobBatches        uint64
	BlobBytesFetched   uint64
	BlobBytesCached    uint64
	BlobsSkippedResume uint64
}

// WantedTreeResult returns canonical sorted selected entries, optional verified blob frames,
// any server-issued resume tokens, and exact transfer/pruning counters.
type WantedTreeResult struct {
	Entries      []model.Operation
	BlobFrames   map[model.BlobID][]byte
	ResumeTokens map[model.BlobID][]byte
	Counters     WantedTreeCounters
}

type cachedTreeEntry struct {
	id    derived.TreePageID
	frame []byte
	elem  *list.Element
}

// MemoryTreePageCache is a concurrency-safe, bounded LRU cache for verified tree pages.
type MemoryTreePageCache struct {
	mu       sync.Mutex
	maxPages int
	maxBytes uint64
	bytes    uint64
	entries  map[derived.TreePageID]*cachedTreeEntry
	lru      *list.List
}

// NewMemoryTreePageCache creates a bounded in-memory TreePageCache.
func NewMemoryTreePageCache(maxPages int, maxBytes uint64) (*MemoryTreePageCache, error) {
	if maxPages <= 0 || uint64(maxPages) > MaxFetchTreePages || maxBytes < derived.MaxTreePageBytes || maxBytes > MaxFetchTreePages*derived.MaxTreePageBytes {
		return nil, ErrFetchInvalid
	}
	return &MemoryTreePageCache{
		maxPages: maxPages,
		maxBytes: maxBytes,
		entries:  make(map[derived.TreePageID]*cachedTreeEntry),
		lru:      list.New(),
	}, nil
}

// GetTreePage validates and returns a cloned cached page frame, evicting corrupt data.
func (c *MemoryTreePageCache) GetTreePage(ctx context.Context, id derived.TreePageID) ([]byte, bool, error) {
	if c == nil || ctx == nil {
		return nil, false, ErrFetchInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if id.Validate() != nil {
		return nil, false, ErrFetchInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[id]
	if !ok {
		return nil, false, nil
	}
	if _, err := derived.DecodeUnlinkedTreePage(ent.frame, id); err != nil {
		c.removeLocked(ent)
		return nil, false, errors.Join(ErrFetchCorrupt, err)
	}
	c.lru.MoveToFront(ent.elem)
	return bytes.Clone(ent.frame), true, nil
}

// PutTreePage verifies and caches a tree page frame within configured bounds.
func (c *MemoryTreePageCache) PutTreePage(ctx context.Context, id derived.TreePageID, frame []byte) error {
	if c == nil || ctx == nil {
		return ErrFetchInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if id.Validate() != nil || len(frame) > derived.MaxTreePageBytes {
		return ErrFetchInvalid
	}
	if _, err := derived.DecodeUnlinkedTreePage(frame, id); err != nil {
		return errors.Join(ErrFetchCorrupt, err)
	}
	size := uint64(len(frame))
	if size > c.maxBytes {
		return ErrFetchBudget
	}
	owned := bytes.Clone(frame)

	c.mu.Lock()
	defer c.mu.Unlock()
	if ent, exists := c.entries[id]; exists {
		c.bytes -= uint64(len(ent.frame))
		ent.frame = owned
		c.bytes += size
		c.lru.MoveToFront(ent.elem)
	} else {
		ent := &cachedTreeEntry{id: id, frame: owned}
		ent.elem = c.lru.PushFront(ent)
		c.entries[id] = ent
		c.bytes += size
	}
	for (len(c.entries) > c.maxPages || c.bytes > c.maxBytes) && c.lru.Len() > 0 {
		oldest := c.lru.Back().Value.(*cachedTreeEntry)
		c.removeLocked(oldest)
	}
	return nil
}

func (c *MemoryTreePageCache) removeLocked(ent *cachedTreeEntry) {
	delete(c.entries, ent.id)
	c.lru.Remove(ent.elem)
	c.bytes -= uint64(len(ent.frame))
}

// CacheStoreBlobAdapter adapts *cache.Store to BlobFrameCache.
type CacheStoreBlobAdapter struct {
	store *cache.Store
}

// NewCacheStoreBlobAdapter wraps a non-nil *cache.Store as a BlobFrameCache.
func NewCacheStoreBlobAdapter(store *cache.Store) (*CacheStoreBlobAdapter, error) {
	if store == nil {
		return nil, ErrFetchInvalid
	}
	return &CacheStoreBlobAdapter{store: store}, nil
}

// GetBlobFrame looks up a verified canonical blob frame in the backing cache store.
func (a *CacheStoreBlobAdapter) GetBlobFrame(ctx context.Context, id model.BlobID) ([]byte, bool, error) {
	if a == nil || a.store == nil || ctx == nil || id.Validate() != nil {
		return nil, false, ErrFetchInvalid
	}
	frame, _, err := a.store.GetFrame(ctx, id.TypedID())
	if err != nil {
		if errors.Is(err, cache.ErrNotFound) {
			return nil, false, nil
		}
		return nil, false, mapFetchError(err)
	}
	return frame, true, nil
}

// PutBlobFrame stores a verified canonical blob frame in the backing cache store.
func (a *CacheStoreBlobAdapter) PutBlobFrame(ctx context.Context, id model.BlobID, frame []byte) error {
	if a == nil || a.store == nil || ctx == nil || id.Validate() != nil {
		return ErrFetchInvalid
	}
	_, err := a.store.PutFrame(ctx, id.TypedID(), frame)
	if err != nil {
		return mapFetchError(err)
	}
	return nil
}

// FetchWantedTree recursively traverses only selected subtrees from root, checking
// local caches before requesting missing trees (via TreeCandidateReader) and missing
// blobs (via ObjectStore or ObjectServiceClient.GetObjects). Excluded subtrees and
// cached objects are never fetched unnecessarily.
func FetchWantedTree(ctx context.Context, root derived.TreePageID, selection *SparseSelection, cfg WantedTreeConfig) (WantedTreeResult, error) {
	var res WantedTreeResult
	if ctx == nil || root.Validate() != nil || selection == nil {
		return res, ErrFetchInvalid
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	budget, err := cfg.Budget.normalizeAndValidate()
	if err != nil {
		return res, err
	}
	if err := validateFetchTransports(cfg); err != nil {
		return res, err
	}
	if selection.Empty() {
		res.Counters.SubtreesPruned = 1
		return res, nil
	}
	if root == derived.EmptyTreePageID() {
		return res, nil
	}

	entries, err := traverseWantedTree(ctx, root, selection, cfg, budget, &res.Counters)
	if err != nil {
		return WantedTreeResult{Counters: res.Counters}, err
	}
	uniqueBlobs := collectUniqueBlobs(entries)
	res.Counters.SelectedFiles = uint64(len(entries))
	res.Counters.BlobsUnique = uint64(len(uniqueBlobs))

	missing, cachedFrames, totalBlobBytes, err := checkCachedBlobs(ctx, uniqueBlobs, cfg, budget, &res.Counters)
	if err != nil {
		return WantedTreeResult{Counters: res.Counters}, err
	}
	if len(missing) > 0 {
		fetchedFrames, resumeTokens, err := fetchMissingBlobs(ctx, missing, cfg, budget, totalBlobBytes, &res.Counters)
		if err != nil {
			return WantedTreeResult{Counters: res.Counters, ResumeTokens: resumeTokens}, err
		}
		if len(resumeTokens) > 0 {
			res.ResumeTokens = resumeTokens
		}
		if cfg.RetainBlobFrames {
			for k, v := range fetchedFrames {
				cachedFrames[k] = v
			}
		}
	}

	res.Entries = entries
	if cfg.RetainBlobFrames {
		res.BlobFrames = cachedFrames
	}
	return res, nil
}

func validateFetchTransports(cfg WantedTreeConfig) error {
	if cfg.Trees == nil && cfg.TreeCache == nil {
		return ErrFetchInvalid
	}
	hasStore := cfg.Objects != nil
	hasRPC := cfg.RPCClient != nil || cfg.BatchGrants != nil
	if hasStore && hasRPC {
		return ErrFetchInvalid
	}
	if hasRPC && (cfg.RPCClient == nil || cfg.BatchGrants == nil) {
		return ErrFetchInvalid
	}
	return nil
}

func (s *SparseSelection) mayContainRadixPrefix(dir, compPrefix []byte) bool {
	if s == nil {
		return false
	}
	if s.all {
		return true
	}
	if len(dir) > 0 && s.selects(string(dir)) {
		return true
	}
	var cand string
	if len(dir) == 0 {
		cand = string(compPrefix)
	} else {
		cand = string(dir) + "/" + string(compPrefix)
	}
	i := sort.SearchStrings(s.ordered, cand)
	return i < len(s.ordered) && strings.HasPrefix(s.ordered[i], cand)
}

type fetchTreeWork struct {
	id                      derived.TreePageID
	base, dirEnd, compStart int
	components              int
	edge                    byte
	appendEdge, exit        bool
}

func traverseWantedTree(ctx context.Context, root derived.TreePageID, selection *SparseSelection, cfg WantedTreeConfig, budget WantedTreeBudget, counters *WantedTreeCounters) ([]model.Operation, error) {
	stack := []fetchTreeWork{{id: root}}
	active := make(map[derived.TreePageID]bool)
	seenPaths := make(map[string]struct{})
	var entries []model.Operation
	var path []byte
	var totalTreeBytes uint64

	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		w := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if w.exit {
			delete(active, w.id)
			continue
		}
		if counters.TreePagesVisited == budget.TreePages {
			return nil, ErrFetchBudget
		}
		counters.TreePagesVisited++
		if active[w.id] {
			return nil, errors.Join(ErrFetchCorrupt, derived.ErrTreePage)
		}
		if w.base > len(path) {
			return nil, errors.Join(ErrFetchCorrupt, derived.ErrTreePage)
		}
		path = path[:w.base]
		if w.appendEdge {
			if uint64(len(path)+1) > model.MaxPathBytes {
				return nil, errors.Join(ErrFetchCorrupt, derived.ErrTreePage)
			}
			path = append(path, w.edge)
		}

		frame, fromCache, err := loadTreePageFrame(ctx, w.id, cfg, budget.TreeBytes-totalTreeBytes)
		if err != nil {
			return nil, err
		}
		totalTreeBytes += uint64(len(frame))
		if fromCache {
			counters.TreePagesCached++
			counters.TreeBytesCached += uint64(len(frame))
		} else {
			counters.TreePagesFetched++
			counters.TreeBytesFetched += uint64(len(frame))
		}

		page, err := derived.DecodeTreePageAt(frame, w.id, path[:w.dirEnd], path[w.compStart:])
		if err != nil {
			return nil, errors.Join(ErrFetchCorrupt, err)
		}
		if !fromCache && cfg.TreeCache != nil {
			if err := cfg.TreeCache.PutTreePage(ctx, w.id, frame); err != nil {
				return nil, err
			}
		}

		if uint64(len(path)+len(page.Label)) > model.MaxPathBytes {
			return nil, errors.Join(ErrFetchCorrupt, derived.ErrTreePage)
		}
		active[w.id] = true
		stack = append(stack, fetchTreeWork{id: w.id, exit: true})
		path = append(path, page.Label...)

		if err := handleTreePageTerminal(ctx, page, path, selection, cfg, budget, &entries, seenPaths); err != nil {
			return nil, err
		}

		for i := len(page.Children) - 1; i >= 0; i-- {
			child := page.Children[i]
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			var compPrefix []byte
			compPrefix = append(compPrefix, path[w.compStart:]...)
			compPrefix = append(compPrefix, child.Edge)
			if !selection.mayContainRadixPrefix(path[:w.dirEnd], compPrefix) {
				counters.RadixEdgesPruned++
				continue
			}
			if len(stack) >= budget.MaxDepth {
				return nil, ErrFetchBudget
			}
			stack = append(stack, fetchTreeWork{
				id:         child.ID,
				base:       len(path),
				dirEnd:     w.dirEnd,
				compStart:  w.compStart,
				components: w.components,
				edge:       child.Edge,
				appendEdge: true,
			})
		}

		if page.Tag == 4 {
			if err := maybeQueueDirectorySubtree(ctx, page, path, w.components, selection, cfg, budget, counters, &stack); err != nil {
				return nil, err
			}
		}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Path().Compare(entries[j].Path()) < 0 })
	if err := validateSortedEntriesPrefixFree(ctx, entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func loadTreePageFrame(ctx context.Context, id derived.TreePageID, cfg WantedTreeConfig, remainingBytes uint64) ([]byte, bool, error) {
	if cfg.TreeCache != nil {
		frame, ok, err := cfg.TreeCache.GetTreePage(ctx, id)
		if err != nil {
			return nil, false, err
		}
		if ok {
			if len(frame) > derived.MaxTreePageBytes {
				return nil, false, errors.Join(ErrFetchCorrupt, derived.ErrTreePage)
			}
			if uint64(len(frame)) > remainingBytes {
				return nil, false, ErrFetchBudget
			}
			return frame, true, nil
		}
	}
	if cfg.Trees == nil {
		return nil, false, ErrFetchMissing
	}
	frame, err := cfg.Trees.GetCandidate(ctx, id)
	if err != nil {
		return nil, false, mapFetchError(err)
	}
	if len(frame) > derived.MaxTreePageBytes {
		return nil, false, errors.Join(ErrFetchCorrupt, derived.ErrTreePage)
	}
	if uint64(len(frame)) > remainingBytes {
		return nil, false, ErrFetchBudget
	}
	return frame, false, nil
}

func handleTreePageTerminal(
	ctx context.Context,
	page derived.UnlinkedTreePage,
	fullPath []byte,
	selection *SparseSelection,
	cfg WantedTreeConfig,
	budget WantedTreeBudget,
	entries *[]model.Operation,
	seenPaths map[string]struct{},
) error {
	if page.Tag < 1 || page.Tag > 3 {
		return nil
	}
	filePath, err := model.NewPath(fullPath)
	if err != nil {
		return errors.Join(ErrFetchCorrupt, err)
	}
	if !selection.Selects(filePath) {
		return nil
	}
	if cfg.Authorizer != nil {
		allowed, err := cfg.Authorizer.AuthorizePath(ctx, filePath, false)
		if err != nil {
			return mapFetchError(err)
		}
		if !allowed {
			return nil
		}
	}
	rawKey := string(filePath.Bytes())
	if _, dup := seenPaths[rawKey]; dup {
		return errors.Join(ErrFetchCorrupt, derived.ErrTreePage)
	}
	seenPaths[rawKey] = struct{}{}

	if uint64(len(*entries)) >= budget.Blobs {
		return ErrFetchBudget
	}
	op, err := model.NewOperation(filePath, model.OperationTag(page.Tag), &page.Blob)
	if err != nil {
		return errors.Join(ErrFetchCorrupt, err)
	}
	*entries = append(*entries, op)
	return nil
}

func collectUniqueBlobs(entries []model.Operation) []model.BlobID {
	if len(entries) == 0 {
		return nil
	}
	seen := make(map[model.BlobID]struct{}, len(entries))
	unique := make([]model.BlobID, 0, len(entries))
	for _, op := range entries {
		id, ok := op.Target()
		if !ok {
			continue
		}
		if _, exists := seen[id]; !exists {
			seen[id] = struct{}{}
			unique = append(unique, id)
		}
	}
	return unique
}

func maybeQueueDirectorySubtree(
	ctx context.Context,
	page derived.UnlinkedTreePage,
	dirBytes []byte,
	components int,
	selection *SparseSelection,
	cfg WantedTreeConfig,
	budget WantedTreeBudget,
	counters *WantedTreeCounters,
	stack *[]fetchTreeWork,
) error {
	if page.Directory == derived.EmptyTreePageID() {
		return errors.Join(ErrFetchCorrupt, derived.ErrTreePage)
	}
	dirPath, err := model.NewPath(dirBytes)
	if err != nil {
		return errors.Join(ErrFetchCorrupt, err)
	}
	if !selection.MayContain(dirPath) {
		counters.SubtreesPruned++
		return nil
	}
	if cfg.Authorizer != nil {
		allowed, err := cfg.Authorizer.AuthorizePath(ctx, dirPath, true)
		if err != nil {
			return mapFetchError(err)
		}
		if !allowed {
			counters.SubtreesPruned++
			return nil
		}
	}
	if components+1 >= model.MaxPathComponents || uint64(len(dirBytes)+2) > model.MaxPathBytes {
		return errors.Join(ErrFetchCorrupt, derived.ErrTreePage)
	}
	if len(*stack) >= budget.MaxDepth {
		return ErrFetchBudget
	}
	*stack = append(*stack, fetchTreeWork{
		id:         page.Directory,
		base:       len(dirBytes),
		dirEnd:     len(dirBytes),
		compStart:  len(dirBytes) + 1,
		components: components + 1,
		edge:       '/',
		appendEdge: true,
	})
	return nil
}

func validateSortedEntriesPrefixFree(ctx context.Context, entries []model.Operation) error {
	seen := make(map[string]struct{}, len(entries))
	for i, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		cur := entry.Path().Bytes()
		if i > 0 && bytes.Compare(entries[i-1].Path().Bytes(), cur) >= 0 {
			return errors.Join(ErrFetchCorrupt, derived.ErrTreePage)
		}
		raw := string(cur)
		for j := 0; j < len(raw); j++ {
			if raw[j] == '/' {
				if _, ancestor := seen[raw[:j]]; ancestor {
					return errors.Join(ErrFetchCorrupt, derived.ErrTreePage)
				}
			}
		}
		seen[raw] = struct{}{}
	}
	return nil
}

func checkCachedBlobs(ctx context.Context, uniqueBlobs []model.BlobID, cfg WantedTreeConfig, budget WantedTreeBudget, counters *WantedTreeCounters) ([]model.BlobID, map[model.BlobID][]byte, uint64, error) {
	retained := make(map[model.BlobID][]byte)
	if cfg.BlobCache == nil {
		return uniqueBlobs, retained, 0, nil
	}
	var missing []model.BlobID
	var totalBytes uint64
	for _, id := range uniqueBlobs {
		if err := ctx.Err(); err != nil {
			return nil, nil, totalBytes, err
		}
		frame, ok, err := cfg.BlobCache.GetBlobFrame(ctx, id)
		if err != nil {
			return nil, nil, totalBytes, err
		}
		if !ok {
			missing = append(missing, id)
			continue
		}
		if err := verifyCanonicalBlobFrame(ctx, id, frame, budget.MaxObjectBytes); err != nil {
			return nil, nil, totalBytes, err
		}
		size := uint64(len(frame))
		if size > budget.BlobBytes-totalBytes {
			return nil, nil, totalBytes, ErrFetchBudget
		}
		totalBytes += size
		counters.BlobsCached++
		counters.BlobBytesCached += size
		if cfg.RetainBlobFrames {
			retained[id] = bytes.Clone(frame)
		}
	}
	return missing, retained, totalBytes, nil
}

func fetchMissingBlobs(ctx context.Context, missing []model.BlobID, cfg WantedTreeConfig, budget WantedTreeBudget, totalBytes uint64, counters *WantedTreeCounters) (map[model.BlobID][]byte, map[model.BlobID][]byte, error) {
	if cfg.Objects == nil && cfg.RPCClient == nil {
		return nil, nil, ErrFetchMissing
	}
	if cfg.RPCClient != nil {
		return fetchMissingBlobsViaRPC(ctx, missing, cfg, budget, totalBytes, counters)
	}
	return fetchMissingBlobsViaStore(ctx, missing, cfg, budget, totalBytes, counters)
}

func fetchMissingBlobsViaStore(ctx context.Context, missing []model.BlobID, cfg WantedTreeConfig, budget WantedTreeBudget, totalBytes uint64, counters *WantedTreeCounters) (map[model.BlobID][]byte, map[model.BlobID][]byte, error) {
	codecs := cfg.PreferredCodecs
	if len(codecs) == 0 {
		codecs = []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_GZIP, objectsv1.StorageCodec_CODEC_RAW}
	}
	retained := make(map[model.BlobID][]byte)
	for _, id := range missing {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		stored, err := cfg.Objects.OpenObject(ctx, objectsv1.ObjectKind_RAW_BLOB, id.TypedID(), codecs)
		if err != nil {
			return nil, nil, mapFetchError(err)
		}
		counters.BlobBatches++
		frame, err := readAndVerifyStoredObject(ctx, id, stored, minUint64(budget.MaxObjectBytes, budget.BlobBytes-totalBytes))
		if err != nil {
			return nil, nil, err
		}
		totalBytes += uint64(len(frame))
		counters.BlobsFetched++
		counters.BlobBytesFetched += uint64(len(frame))
		if cfg.BlobCache != nil {
			if err := cfg.BlobCache.PutBlobFrame(ctx, id, frame); err != nil {
				return nil, nil, err
			}
		}
		if cfg.RetainBlobFrames {
			retained[id] = frame
		}
	}
	return retained, nil, nil
}

func fetchMissingBlobsViaRPC(ctx context.Context, missing []model.BlobID, cfg WantedTreeConfig, budget WantedTreeBudget, totalBytes uint64, counters *WantedTreeCounters) (map[model.BlobID][]byte, map[model.BlobID][]byte, error) {
	retained := make(map[model.BlobID][]byte)
	tokens := make(map[model.BlobID][]byte)
	batchSize := int(budget.BatchSize)
	for start := 0; start < len(missing); start += batchSize {
		if err := ctx.Err(); err != nil {
			return nil, tokens, err
		}
		end := start + batchSize
		if end > len(missing) {
			end = len(missing)
		}
		batch := missing[start:end]
		readCtx, wanted, err := cfg.BatchGrants.PrepareGetObjectsBatch(ctx, batch)
		if err != nil {
			return nil, tokens, mapFetchError(err)
		}
		if err := validatePreparedBatch(batch, readCtx, wanted); err != nil {
			return nil, tokens, err
		}
		req := &objectsv1.GetObjectsRequest{
			Context:        readCtx,
			Wanted:         wanted,
			MaxObjects:     uint32(len(wanted)),
			MaxStreamBytes: budget.MaxStreamBytes,
			MaxConcurrency: budget.MaxConcurrency,
			Transport: &objectsv1.RequestContext{
				ApiVersion:       objectrpc.APIVersion,
				RequestId:        append([]byte(nil), readCtx.Request.RequestId...),
				MaxResponseBytes: budget.MaxResponseBytes,
			},
		}
		stream, err := cfg.RPCClient.GetObjects(ctx, req)
		counters.BlobBatches++
		if err != nil {
			return nil, tokens, mapFetchError(err)
		}
		summary, err := objectrpc.ReceiveObjects(ctx, stream, wanted, budget.MaxResponseBytes, uint64(budget.MaxStreamBytes))
		if err != nil {
			return nil, tokens, mapFetchError(err)
		}
		if len(summary.Items) != len(batch) {
			return nil, tokens, ErrFetchCorrupt
		}
		var batchErr error
		for i, item := range summary.Items {
			id := batch[i]
			if item.ErrorCode != objectsv1.ErrorCode_ERROR_UNSPECIFIED {
				if batchErr == nil {
					batchErr = mapProtoErrorCode(item.ErrorCode)
				}
				continue
			}
			if item.Verified == nil || item.Verified.ID != id.TypedID() {
				if batchErr == nil {
					batchErr = ErrFetchCorrupt
				}
				continue
			}
			if len(item.Verified.ResumeToken) > 0 {
				tokens[id] = bytes.Clone(item.Verified.ResumeToken)
			}
			if item.Verified.Skipped {
				counters.BlobsSkippedResume++
				continue
			}
			frame := item.Verified.CanonicalFrame
			if err := verifyCanonicalBlobFrame(ctx, id, frame, budget.MaxObjectBytes); err != nil {
				if batchErr == nil {
					batchErr = err
				}
				continue
			}
			size := uint64(len(frame))
			if size > budget.BlobBytes-totalBytes {
				if batchErr == nil {
					batchErr = ErrFetchBudget
				}
				continue
			}
			totalBytes += size
			counters.BlobsFetched++
			counters.BlobBytesFetched += size
			if cfg.BlobCache != nil {
				if err := cfg.BlobCache.PutBlobFrame(ctx, id, frame); err != nil && batchErr == nil {
					batchErr = err
				}
			}
			if cfg.RetainBlobFrames {
				retained[id] = bytes.Clone(frame)
			}
		}
		if batchErr != nil {
			return nil, tokens, batchErr
		}
	}
	return retained, tokens, nil
}

func validatePreparedBatch(batch []model.BlobID, readCtx *commonv1.ReadContext, wanted []*objectsv1.WantedObject) error {
	if readCtx == nil || readCtx.Request == nil || len(readCtx.Request.RequestId) != 16 || len(wanted) != len(batch) {
		return ErrFetchInvalid
	}
	for i, w := range wanted {
		if w == nil || w.ObjectId == nil || w.ObjectKind != objectsv1.ObjectKind_RAW_BLOB ||
			w.Grant == nil || len(w.Grant.OpaqueAuthorityToken) == 0 {
			return ErrFetchInvalid
		}
		rawTID, err := batch[i].TypedID().MarshalBinary()
		if err != nil || !bytes.Equal(w.ObjectId.CanonicalTid, rawTID) {
			return ErrFetchInvalid
		}
	}
	return nil
}

func readAndVerifyStoredObject(ctx context.Context, id model.BlobID, stored objectrpc.StoredObject, maxFrameBytes uint64) ([]byte, error) {
	if stored.Reader != nil {
		defer stored.Reader.Close()
	}
	env := stored.Envelope
	if env == nil || stored.Reader == nil ||
		env.EnvelopeVersion != objectrpc.EnvelopeVersion ||
		env.ObjectKind != objectsv1.ObjectKind_RAW_BLOB ||
		env.ObjectId == nil || len(env.LogicalSha256) != 32 ||
		env.LogicalFrameBytes < 22 || env.LogicalFrameBytes > objectrpc.MaxWholeFrameBytes ||
		env.EncodedBytes == 0 || env.EncodedBytes > objectrpc.MaxWholeEncodedBytes {
		return nil, ErrFetchCorrupt
	}
	if env.LogicalFrameBytes > maxFrameBytes {
		return nil, ErrFetchBudget
	}
	tid := id.TypedID()
	wantTID, err := tid.MarshalBinary()
	if err != nil || !bytes.Equal(env.ObjectId.CanonicalTid, wantTID) {
		return nil, ErrFetchCorrupt
	}
	digest := tid.Digest()
	if !bytes.Equal(env.LogicalSha256, digest[:]) {
		return nil, ErrFetchCorrupt
	}
	encoded, err := io.ReadAll(io.LimitReader(stored.Reader, int64(env.EncodedBytes)+1))
	if err != nil {
		return nil, mapFetchError(err)
	}
	if uint64(len(encoded)) != env.EncodedBytes {
		return nil, ErrFetchCorrupt
	}

	var frame []byte
	switch env.Codec {
	case objectsv1.StorageCodec_CODEC_RAW:
		if env.EncodedBytes != env.LogicalFrameBytes {
			return nil, ErrFetchCorrupt
		}
		frame = encoded
	case objectsv1.StorageCodec_CODEC_GZIP:
		if env.EncodedBytes > objectrpc.MaxWholeEncodedBytes {
			return nil, ErrFetchCorrupt
		}
		minEncoded := env.LogicalFrameBytes / objectrpc.MaxExpansionRatio
		if env.LogicalFrameBytes%objectrpc.MaxExpansionRatio != 0 {
			minEncoded++
		}
		if env.EncodedBytes < minEncoded {
			return nil, ErrFetchCorrupt
		}
		br := bytes.NewReader(encoded)
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, ErrFetchCorrupt
		}
		gz.Multistream(false)
		decoded, decErr := io.ReadAll(io.LimitReader(gz, int64(env.LogicalFrameBytes)+1))
		closeErr := gz.Close()
		if decErr != nil || closeErr != nil || uint64(len(decoded)) != env.LogicalFrameBytes || br.Len() != 0 {
			return nil, ErrFetchCorrupt
		}
		frame = decoded
	default:
		return nil, ErrFetchCorrupt
	}

	if err := verifyCanonicalBlobFrame(ctx, id, frame, maxFrameBytes); err != nil {
		return nil, err
	}
	return frame, nil
}

func verifyCanonicalBlobFrame(ctx context.Context, id model.BlobID, frame []byte, maxBytes uint64) error {
	if len(frame) < 22 || uint64(len(frame)) > objectrpc.MaxWholeFrameBytes {
		return ErrFetchCorrupt
	}
	if uint64(len(frame)) > maxBytes {
		return ErrFetchBudget
	}
	if sha256.Sum256(frame) != id.TypedID().Digest() {
		return ErrFetchCorrupt
	}
	payloadLimit := uint64(len(frame) - 22)
	if _, err := model.DecodeBlob(ctx, bytes.NewReader(frame), id, io.Discard, payloadLimit); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.Join(ErrFetchCorrupt, err)
	}
	return nil
}

func minUint64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func mapProtoErrorCode(code objectsv1.ErrorCode) error {
	switch code {
	case objectsv1.ErrorCode_NOT_FOUND:
		return ErrFetchMissing
	case objectsv1.ErrorCode_PERMISSION_DENIED, objectsv1.ErrorCode_UNAUTHENTICATED:
		return ErrFetchDenied
	case objectsv1.ErrorCode_RESOURCE_EXHAUSTED:
		return ErrFetchBudget
	case objectsv1.ErrorCode_CORRUPT_DATA:
		return ErrFetchCorrupt
	case objectsv1.ErrorCode_DEADLINE_EXCEEDED:
		return context.DeadlineExceeded
	default:
		return errors.Join(ErrFetchMissing, storage.ErrUnavailable)
	}
}

func mapFetchError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if st, ok := status.FromError(err); ok {
		switch st.Code() {
		case codes.Canceled:
			return context.Canceled
		case codes.DeadlineExceeded:
			return context.DeadlineExceeded
		case codes.PermissionDenied, codes.Unauthenticated:
			return errors.Join(ErrFetchDenied, err)
		case codes.NotFound:
			return errors.Join(ErrFetchMissing, err)
		case codes.ResourceExhausted:
			return errors.Join(ErrFetchBudget, err)
		case codes.DataLoss:
			return errors.Join(ErrFetchCorrupt, err)
		}
	}
	switch {
	case errors.Is(err, ErrFetchDenied), errors.Is(err, authz.ErrPathDenied), errors.Is(err, authz.ErrRepositoryDenied), errors.Is(err, storage.ErrPermissionDenied):
		return errors.Join(ErrFetchDenied, err)
	case errors.Is(err, ErrFetchBudget), errors.Is(err, storage.ErrResourceExhausted), errors.Is(err, cache.ErrResourceExhausted):
		return errors.Join(ErrFetchBudget, err)
	case errors.Is(err, ErrFetchCorrupt), errors.Is(err, derived.ErrTreePage), errors.Is(err, objectrpc.ErrCorruptObject), errors.Is(err, cache.ErrCorruptData), errors.Is(err, storage.ErrCorruptData):
		return errors.Join(ErrFetchCorrupt, err)
	case errors.Is(err, ErrFetchMissing), errors.Is(err, derived.ErrTreePageMissing), errors.Is(err, objectrpc.ErrObjectNotFound), errors.Is(err, cache.ErrNotFound), errors.Is(err, storage.ErrNotFound):
		return errors.Join(ErrFetchMissing, err)
	default:
		return err
	}
}
