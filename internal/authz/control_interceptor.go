package authz

import (
	"bytes"
	"context"
	"sync/atomic"
	"weak"

	"canopy.local/canopy/internal/model"
)

// SourcePathAccess is one trusted handler's resolved input or output path check.
// It is not a wire request, revision proof, object grant, or existence assertion.
type SourcePathAccess struct {
	Selection PathSelector
	Action    PathAction
}

// SourceAccess is a bounded set of required rights compiled by trusted service
// composition, never accepted as the caller's description of its own rights.
// The service must enumerate every disclosed/modified input and output path,
// including both rename sides and merge conflicts. Metadata and history flags
// describe all disclosed fields/edges, not caller preferences. Empty path sets
// are rejected; pathless ref/history operations require separate authorization.
// Inputs must not be mutated concurrently with evaluation.
type SourceAccess struct {
	Paths        []SourcePathAccess
	ReadMetadata bool
	ReadHistory  bool
}

// DiffAccess describes trusted input checks for a diff. Trusted handlers
// resolve revision/branch aliases before calling and must filter discovered
// outputs with FilterDiffEntries. Empty Paths checks root list/traverse rights.
type DiffAccess struct {
	Paths           []PathSelector
	IncludeMetadata bool
	IncludeHistory  bool
}

// DiffOutputEntry describes one discovered diff entry before emission.
// Both Path and optional OldPath (for renames/copies) must be authorized.
type DiffOutputEntry struct {
	Path       []byte
	HasOldPath bool
	OldPath    []byte
}

// HistoryAccess describes trusted input checks for path history, blame, or
// copy-candidate queries against any revision or alias resolved by the handler.
type HistoryAccess struct {
	Path            PathSelector
	IncludeMetadata bool
}

// HistoryOutputEntry describes one discovered history or copy-candidate row.
type HistoryOutputEntry struct {
	Path          []byte
	HasSourcePath bool
	SourcePath    []byte
}

// MergeAccess describes all input reads, write outputs, and unresolved
// conflict paths for merge, cherry-pick, rebase, or revert operations.
// RepositoryWrite is always required for the mutation operation itself.
type MergeAccess struct {
	ReadPaths       [][]byte
	WritePaths      [][]byte
	ConflictPaths   [][]byte
	IncludeMetadata bool
	IncludeHistory  bool
}

// RefAccess describes a ref lookup or compare-and-swap update.
// Adapters disclosing target commit IDs on GetRef must set IncludeHistory.
// For writes (Write=true), RepositoryWrite is required and AffectedPaths must
// be non-empty (every path checked for PathWrite) unless NoPathChanges is true
// with empty AffectedPaths.
type RefAccess struct {
	Name            []byte
	Write           bool
	NoPathChanges   bool
	AffectedPaths   [][]byte
	IncludeMetadata bool
	IncludeHistory  bool
}

// SourceOutputState tracks cumulative visible-output bounds across bounded
// discovery batches so hidden rows cannot overflow or disclose hidden volume.
type SourceOutputState struct {
	VisiblePaths int
	VisibleBytes int
}

const (
	MaxSourceAccessPaths      = 4096
	MaxSourceAccessBytes      = 1 << 20
	MaxSourceDiscoveryEntries = 4096
	MaxSourceDiscoveryBytes   = 1 << 20
)

func capabilityMask(readMeta, readHist bool) uint8 {
	var required uint8
	if readMeta {
		required |= repositoryBit(RepositoryMetadataRead) | repositoryBit(RepositoryRead)
	}
	if readHist {
		required |= repositoryBit(RepositoryHistoryRead) | repositoryBit(RepositoryRead)
	}
	return required
}

func (e *PathPolicyEngine) evalSourceChecks(ctx context.Context, identity Identity,
	scope RepositoryScope, version uint64, required uint8, checks []SourcePathAccess,
	remaining int, allowEmpty bool) (PathDecision, error) {
	deny := func() (PathDecision, error) { return PathDecision{}, ErrPathDenied }
	if ctx == nil || ctx.Err() != nil || e == nil || e.repository == nil ||
		scope != e.scope || version != e.version || remaining < 0 ||
		(!allowEmpty && len(checks) == 0) || len(checks) > MaxSourceAccessPaths {
		return deny()
	}
	for _, check := range checks {
		if ctx.Err() != nil || len(check.Selection.Path) > remaining {
			return deny()
		}
		remaining -= len(check.Selection.Path)
		if pathBit(check.Action) == 0 || !pathSelectorValid(check.Selection) ||
			(check.Selection.Root && (check.Action == PathRead || check.Action == PathWrite)) {
			return deny()
		}
		if check.Action == PathWrite {
			required |= repositoryBit(RepositoryWrite)
		} else {
			required |= repositoryBit(RepositoryRead)
		}
	}
	r := e.repository
	r.mu.RLock()
	defer r.mu.RUnlock()
	s := r.current
	if s == nil || s.scope != scope || s.version != version ||
		!r.repositoryIdentity(ctx, identity) ||
		repositoryEffective(s, identity.Principal)&required != required {
		return deny()
	}
	allowed := true
	for _, check := range checks {
		if ctx.Err() != nil {
			return deny()
		}
		if !e.pathAllowed(identity.Principal, check.Selection, check.Action) {
			allowed = false
		}
	}
	if !allowed || !r.repositoryIdentity(ctx, identity) {
		return deny()
	}
	return PathDecision{Allowed: true, PolicyVersion: version}, nil
}

// EvaluateSourceAccess atomically checks a mixed read/write batch against one
// current repository-policy head. This is an internal authorization primitive,
// NOT a gRPC interceptor or an implementation of a source endpoint. Authentic
// identity/session/view binding, exact revision and alias resolution, complete
// path discovery and response projection remain trusted adapter obligations.
// A successful decision is neither a lease nor permission to reuse the result
// after policy changes: reauthorize before emission and bind mutations to the
// exact policy at commit. This method performs no storage or existence lookups
// and returns the same zero result and error for all unsuccessful checks.
func (e *PathPolicyEngine) EvaluateSourceAccess(ctx context.Context, identity Identity,
	scope RepositoryScope, version uint64, access SourceAccess) (PathDecision, error) {
	return e.evalSourceChecks(ctx, identity, scope, version,
		capabilityMask(access.ReadMetadata, access.ReadHistory),
		access.Paths, MaxSourceAccessBytes, false)
}

// AuthorizeDiff enforces current-policy read/list/metadata/history permissions
// on diff inputs regardless of historical revision or alias.
func (e *PathPolicyEngine) AuthorizeDiff(ctx context.Context, identity Identity,
	scope RepositoryScope, version uint64, access DiffAccess) (PathDecision, error) {
	req := capabilityMask(access.IncludeMetadata, access.IncludeHistory) | repositoryBit(RepositoryRead)
	if len(access.Paths) == 0 {
		return e.evalSourceChecks(ctx, identity, scope, version, req,
			[]SourcePathAccess{{Selection: PathSelector{Root: true}, Action: PathList}},
			MaxSourceAccessBytes, false)
	}
	if len(access.Paths) > MaxSourceAccessPaths {
		return PathDecision{}, ErrPathDenied
	}
	checks := make([]SourcePathAccess, len(access.Paths))
	for i, sel := range access.Paths {
		action := PathRead
		if sel.Root {
			action = PathList
		}
		checks[i] = SourcePathAccess{Selection: sel, Action: action}
	}
	return e.evalSourceChecks(ctx, identity, scope, version, req, checks, MaxSourceAccessBytes, false)
}

type pathPair struct {
	primary   []byte
	hasSecond bool
	secondary []byte
}

type pathTrieNode struct {
	rights   pathRights
	children map[string]*pathTrieNode
}

type namedTrieNode struct {
	exact    bool
	children map[string]*namedTrieNode
}

type cachedPrincipalTrie struct {
	engine    weak.Pointer[PathPolicyEngine]
	principal PrincipalID
	root      *pathTrieNode
}

var principalTrieCache [64]atomic.Pointer[cachedPrincipalTrie]

func trieCacheIndex(scope RepositoryScope, version uint64, principal PrincipalID) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64) ^ version
	h *= prime64
	mixStr := func(s string) {
		for i := 0; i < len(s); i++ {
			h ^= uint64(s[i])
			h *= prime64
		}
		h ^= 0xff
		h *= prime64
	}
	mixStr(scope.TenantID)
	mixStr(scope.RepositoryID)
	mixStr(principal.Issuer)
	mixStr(principal.Subject)
	mixStr(string(principal.Class))
	return h & 63
}

func (e *PathPolicyEngine) principalPathTrie(principal PrincipalID) *pathTrieNode {
	idx := trieCacheIndex(e.scope, e.version, principal)
	if hit := principalTrieCache[idx].Load(); hit != nil && hit.engine.Value() == e && hit.principal == principal {
		return hit.root
	}
	root := buildPathTrie(e.rules[principal])
	principalTrieCache[idx].Store(&cachedPrincipalTrie{
		engine:    weak.Make(e),
		principal: principal,
		root:      root,
	})
	return root
}

func buildPathTrie(prRules map[string]pathRights) *pathTrieNode {
	root := &pathTrieNode{rights: prRules[""]}
	if !root.rights.permits(pathBit(PathTraverse)) || len(prRules) <= 1 {
		return root
	}
	for k, r := range prRules {
		if k == "" {
			continue
		}
		cur := root
		segStart := 0
		for i := 0; i <= len(k); i++ {
			if i != len(k) && k[i] != '/' {
				continue
			}
			seg := k[segStart:i]
			if cur.children == nil {
				cur.children = make(map[string]*pathTrieNode)
			}
			next := cur.children[seg]
			if next == nil {
				next = &pathTrieNode{}
				cur.children[seg] = next
			}
			cur = next
			segStart = i + 1
		}
		cur.rights = r
	}
	return root
}

func buildNamedTrie(paths [][]byte) *namedTrieNode {
	if len(paths) == 0 {
		return nil
	}
	root := &namedTrieNode{}
	for _, p := range paths {
		cur := root
		segStart := 0
		for i := 0; i <= len(p); i++ {
			if i != len(p) && p[i] != '/' {
				continue
			}
			seg := string(p[segStart:i])
			if cur.children == nil {
				cur.children = make(map[string]*namedTrieNode)
			}
			next := cur.children[seg]
			if next == nil {
				next = &namedTrieNode{}
				cur.children[seg] = next
			}
			cur = next
			segStart = i + 1
		}
		cur.exact = true
	}
	return root
}

func pathVisibleInOutputTrie(root *pathTrieNode, path []byte, namedRoot *namedTrieNode) bool {
	if root == nil {
		return false
	}
	rights := root.rights
	if !rights.permits(pathBit(PathTraverse)) {
		return false
	}
	trieNode := root
	namedNode := namedRoot
	segStart := 0
	for i := 0; i <= len(path); i++ {
		if i != len(path) && path[i] != '/' {
			continue
		}
		seg := string(path[segStart:i])
		if namedNode != nil {
			namedNode = namedNode.children[seg]
		}
		if !rights.permits(pathBit(PathList)) {
			if i < len(path) {
				if namedNode == nil {
					return false
				}
			} else if namedNode == nil || !namedNode.exact {
				return false
			}
		}
		if trieNode != nil {
			trieNode = trieNode.children[seg]
			if trieNode != nil {
				rights = rights.with(trieNode.rights)
			}
		}
		if i < len(path) {
			if !rights.permits(pathBit(PathTraverse)) {
				return false
			}
			segStart = i + 1
		}
	}
	return rights.permits(pathBit(PathRead))
}

// filterPathPairs snapshots at most one bounded discovery batch (checking input
// bounds before cloning/allocating/locking), checks repository/policy head and
// identity twice, and filters rows in a single linear O(len) root-to-leaf trie
// walk. Public caps (state) apply to visible rows only; consumed records how
// many entries from the input batch were evaluated so callers can continue.
func (e *PathPolicyEngine) filterPathPairs(ctx context.Context, identity Identity,
	scope RepositoryScope, version uint64, required uint8, namedPaths [][]byte,
	state *SourceOutputState, count int, itemAt func(int) pathPair) ([]pathPair, int, PathDecision, error) {
	deny := func() ([]pathPair, int, PathDecision, error) { return nil, 0, PathDecision{}, ErrPathDenied }
	if ctx == nil || ctx.Err() != nil || e == nil || e.repository == nil ||
		scope != e.scope || version != e.version || count < 0 ||
		len(namedPaths) > MaxSourceAccessPaths {
		return deny()
	}
	if state == nil {
		state = &SourceOutputState{}
	}
	if state.VisiblePaths < 0 || state.VisiblePaths > MaxSourceAccessPaths ||
		state.VisibleBytes < 0 || state.VisibleBytes > MaxSourceAccessBytes {
		return deny()
	}
	var clonedNamed [][]byte
	if len(namedPaths) > 0 {
		if count > 0 {
			clonedNamed = make([][]byte, 0, len(namedPaths))
		}
		namedRem := MaxSourceAccessBytes
		for _, p := range namedPaths {
			if ctx.Err() != nil || len(p) == 0 || uint64(len(p)) > model.MaxPathBytes || len(p) > namedRem {
				return deny()
			}
			cp := bytes.Clone(p)
			if model.ValidatePath(cp) != nil {
				return deny()
			}
			namedRem -= len(cp)
			if count > 0 {
				clonedNamed = append(clonedNamed, cp)
			}
		}
	}

	batchCap := min(count, MaxSourceDiscoveryEntries)
	snapshot := make([]pathPair, 0, batchCap)
	discRem := MaxSourceDiscoveryBytes
	for i := 0; i < count && len(snapshot) < MaxSourceDiscoveryEntries; i++ {
		if ctx.Err() != nil {
			return deny()
		}
		rawPair := itemAt(i)
		if !rawPair.hasSecond && len(rawPair.secondary) != 0 {
			return deny()
		}
		if len(rawPair.primary) == 0 || uint64(len(rawPair.primary)) > model.MaxPathBytes {
			return deny()
		}
		if rawPair.hasSecond && (len(rawPair.secondary) == 0 || uint64(len(rawPair.secondary)) > model.MaxPathBytes) {
			return deny()
		}
		need := len(rawPair.primary) + len(rawPair.secondary)
		if need > discRem {
			if len(snapshot) == 0 {
				return deny()
			}
			break
		}
		p := bytes.Clone(rawPair.primary)
		var sec []byte
		if rawPair.hasSecond {
			sec = bytes.Clone(rawPair.secondary)
		}
		if model.ValidatePath(p) != nil || (rawPair.hasSecond && model.ValidatePath(sec) != nil) {
			return deny()
		}
		discRem -= need
		snapshot = append(snapshot, pathPair{primary: p, hasSecond: rawPair.hasSecond, secondary: sec})
	}
	consumed := len(snapshot)

	r := e.repository
	r.mu.RLock()
	defer r.mu.RUnlock()
	s := r.current
	if s == nil || s.scope != scope || s.version != version ||
		!r.repositoryIdentity(ctx, identity) ||
		repositoryEffective(s, identity.Principal)&required != required ||
		!e.pathAllowed(identity.Principal, PathSelector{Root: true}, PathTraverse) {
		return deny()
	}
	if consumed == 0 {
		return nil, 0, PathDecision{Allowed: true, PolicyVersion: version}, nil
	}
	rootTrie := e.principalPathTrie(identity.Principal)
	namedTrie := buildNamedTrie(clonedNamed)
	var visible []pathPair
	visPaths := state.VisiblePaths
	visBytes := state.VisibleBytes
	for _, pair := range snapshot {
		if ctx.Err() != nil {
			return deny()
		}
		ok := pathVisibleInOutputTrie(rootTrie, pair.primary, namedTrie)
		if pair.hasSecond && !pathVisibleInOutputTrie(rootTrie, pair.secondary, namedTrie) {
			ok = false
		}
		if ok {
			addPaths := 1
			addBytes := len(pair.primary)
			if pair.hasSecond {
				addPaths++
				addBytes += len(pair.secondary)
			}
			if visPaths+addPaths > MaxSourceAccessPaths || visBytes+addBytes > MaxSourceAccessBytes {
				return deny()
			}
			visPaths += addPaths
			visBytes += addBytes
			visible = append(visible, pair)
		}
	}
	if !r.repositoryIdentity(ctx, identity) {
		return deny()
	}
	state.VisiblePaths = visPaths
	state.VisibleBytes = visBytes
	return visible, consumed, PathDecision{Allowed: true, PolicyVersion: version}, nil
}

// FilterDiffEntries filters one bounded discovery batch of diff rows, removing
// entries disclosing any denied Path or OldPath under the current policy head
// without revealing hidden counts or placeholders. Callers iterate in bounded
// batches using consumed and a shared SourceOutputState.
func (e *PathPolicyEngine) FilterDiffEntries(ctx context.Context, identity Identity,
	scope RepositoryScope, version uint64, includeMetadata, includeHistory bool,
	namedPaths [][]byte, state *SourceOutputState, entries []DiffOutputEntry) ([]DiffOutputEntry, int, PathDecision, error) {
	req := capabilityMask(includeMetadata, includeHistory) | repositoryBit(RepositoryRead)
	kept, consumed, dec, err := e.filterPathPairs(ctx, identity, scope, version, req, namedPaths, state, len(entries), func(i int) pathPair {
		return pathPair{primary: entries[i].Path, hasSecond: entries[i].HasOldPath, secondary: entries[i].OldPath}
	})
	if err != nil {
		return nil, 0, PathDecision{}, err
	}
	if len(kept) == 0 {
		return nil, consumed, dec, nil
	}
	visible := make([]DiffOutputEntry, len(kept))
	for i, pair := range kept {
		visible[i] = DiffOutputEntry{Path: pair.primary, HasOldPath: pair.hasSecond, OldPath: pair.secondary}
	}
	return visible, consumed, dec, nil
}

// AuthorizeHistory enforces current-policy history, read, and optional metadata
// permissions on a non-root target path across any historical revision or alias.
func (e *PathPolicyEngine) AuthorizeHistory(ctx context.Context, identity Identity,
	scope RepositoryScope, version uint64, access HistoryAccess) (PathDecision, error) {
	if access.Path.Root {
		return PathDecision{}, ErrPathDenied
	}
	req := capabilityMask(access.IncludeMetadata, true)
	return e.evalSourceChecks(ctx, identity, scope, version, req,
		[]SourcePathAccess{{Selection: access.Path, Action: PathRead}},
		MaxSourceAccessBytes, false)
}

// FilterHistoryEntries filters one bounded discovery batch of history or
// copy-candidate rows under the current policy head. Callers iterate in bounded
// batches using consumed and a shared SourceOutputState.
func (e *PathPolicyEngine) FilterHistoryEntries(ctx context.Context, identity Identity,
	scope RepositoryScope, version uint64, includeMetadata bool,
	namedPaths [][]byte, state *SourceOutputState, entries []HistoryOutputEntry) ([]HistoryOutputEntry, int, PathDecision, error) {
	req := capabilityMask(includeMetadata, true)
	kept, consumed, dec, err := e.filterPathPairs(ctx, identity, scope, version, req, namedPaths, state, len(entries), func(i int) pathPair {
		return pathPair{primary: entries[i].Path, hasSecond: entries[i].HasSourcePath, secondary: entries[i].SourcePath}
	})
	if err != nil {
		return nil, 0, PathDecision{}, err
	}
	if len(kept) == 0 {
		return nil, consumed, dec, nil
	}
	visible := make([]HistoryOutputEntry, len(kept))
	for i, pair := range kept {
		visible[i] = HistoryOutputEntry{Path: pair.primary, HasSourcePath: pair.hasSecond, SourcePath: pair.secondary}
	}
	return visible, consumed, dec, nil
}

// AuthorizeMerge atomically checks RepositoryWrite plus all merge/edit read
// inputs, write outputs, and conflict paths (which require both read and write).
func (e *PathPolicyEngine) AuthorizeMerge(ctx context.Context, identity Identity,
	scope RepositoryScope, version uint64, access MergeAccess) (PathDecision, error) {
	if len(access.ReadPaths) > MaxSourceAccessPaths || len(access.WritePaths) > MaxSourceAccessPaths ||
		len(access.ConflictPaths) > MaxSourceAccessPaths/2 {
		return PathDecision{}, ErrPathDenied
	}
	total := len(access.ReadPaths) + len(access.WritePaths) + 2*len(access.ConflictPaths)
	if total == 0 || total > MaxSourceAccessPaths {
		return PathDecision{}, ErrPathDenied
	}
	checks := make([]SourcePathAccess, 0, total)
	for _, p := range access.ReadPaths {
		checks = append(checks, SourcePathAccess{Selection: PathSelector{Path: p}, Action: PathRead})
	}
	for _, p := range access.WritePaths {
		checks = append(checks, SourcePathAccess{Selection: PathSelector{Path: p}, Action: PathWrite})
	}
	for _, p := range access.ConflictPaths {
		checks = append(checks,
			SourcePathAccess{Selection: PathSelector{Path: p}, Action: PathRead},
			SourcePathAccess{Selection: PathSelector{Path: p}, Action: PathWrite},
		)
	}
	req := capabilityMask(access.IncludeMetadata, access.IncludeHistory) | repositoryBit(RepositoryWrite)
	return e.evalSourceChecks(ctx, identity, scope, version, req, checks, MaxSourceAccessBytes, false)
}

// AuthorizeRef enforces repository and path rights for ref lookups and CAS
// updates without disclosing denied paths.
func (e *PathPolicyEngine) AuthorizeRef(ctx context.Context, identity Identity,
	scope RepositoryScope, version uint64, access RefAccess) (PathDecision, error) {
	if len(access.Name) == 0 || len(access.Name) > int(model.MaxPathBytes) || bytes.IndexByte(access.Name, 0) >= 0 ||
		len(access.AffectedPaths) > MaxSourceAccessPaths {
		return PathDecision{}, ErrPathDenied
	}
	req := capabilityMask(access.IncludeMetadata, access.IncludeHistory)
	action := PathRead
	allowEmpty := true
	if access.Write {
		req |= repositoryBit(RepositoryWrite)
		action = PathWrite
		if access.NoPathChanges {
			if len(access.AffectedPaths) != 0 {
				return PathDecision{}, ErrPathDenied
			}
		} else {
			allowEmpty = false
		}
	} else {
		if access.NoPathChanges {
			return PathDecision{}, ErrPathDenied
		}
		req |= repositoryBit(RepositoryRead)
	}
	checks := make([]SourcePathAccess, len(access.AffectedPaths))
	for i, p := range access.AffectedPaths {
		checks[i] = SourcePathAccess{Selection: PathSelector{Path: p}, Action: action}
	}
	return e.evalSourceChecks(ctx, identity, scope, version, req,
		checks, MaxSourceAccessBytes-len(access.Name), allowEmpty)
}
