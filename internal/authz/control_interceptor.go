package authz

import (
	"bytes"
	"context"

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

// DiffAccess describes trusted input checks for a diff across two revisions or
// aliases. Empty Paths checks root traversal only (output filtering remains
// mandatory via FilterDiffEntries).
type DiffAccess struct {
	OldRevision, NewRevision string
	Paths                    []PathSelector
	IncludeMetadata          bool
	IncludeHistory           bool
}

// DiffOutputEntry describes one discovered diff entry before emission.
// Both Path and optional OldPath (for renames/copies) must be authorized.
type DiffOutputEntry struct {
	Path       []byte
	HasOldPath bool
	OldPath    []byte
}

// HistoryAccess describes trusted input checks for path history, blame, or
// copy-candidate queries against any revision or alias.
type HistoryAccess struct {
	Revision        string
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
type MergeAccess struct {
	BaseRevision    string
	ReadPaths       [][]byte
	WritePaths      [][]byte
	ConflictPaths   [][]byte
	IncludeMetadata bool
	IncludeHistory  bool
}

// RefAccess describes a ref lookup or compare-and-swap update.
type RefAccess struct {
	Name            []byte
	Write           bool
	AffectedPaths   []SourcePathAccess
	IncludeMetadata bool
	IncludeHistory  bool
}

const (
	MaxSourceAccessPaths = 4096
	MaxSourceAccessBytes = 1 << 20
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
			[]SourcePathAccess{{Selection: PathSelector{Root: true}, Action: PathTraverse}},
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

func (e *PathPolicyEngine) filterPathPairs(ctx context.Context, identity Identity,
	scope RepositoryScope, version uint64, required uint8, count int,
	itemAt func(int) pathPair) ([]int, PathDecision, error) {
	deny := func() ([]int, PathDecision, error) { return nil, PathDecision{}, ErrPathDenied }
	if ctx == nil || ctx.Err() != nil || e == nil || e.repository == nil ||
		scope != e.scope || version != e.version || count < 0 || count > MaxSourceAccessPaths {
		return deny()
	}
	remaining := MaxSourceAccessBytes
	for i := 0; i < count; i++ {
		pair := itemAt(i)
		if ctx.Err() != nil || model.ValidatePath(pair.primary) != nil || len(pair.primary) > remaining {
			return deny()
		}
		remaining -= len(pair.primary)
		if pair.hasSecond {
			if model.ValidatePath(pair.secondary) != nil || len(pair.secondary) > remaining {
				return deny()
			}
			remaining -= len(pair.secondary)
		} else if len(pair.secondary) != 0 {
			return deny()
		}
	}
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
	var kept []int
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			return deny()
		}
		pair := itemAt(i)
		ok := e.pathAllowed(identity.Principal, PathSelector{Path: pair.primary}, PathRead)
		if pair.hasSecond && !e.pathAllowed(identity.Principal, PathSelector{Path: pair.secondary}, PathRead) {
			ok = false
		}
		if ok {
			kept = append(kept, i)
		}
	}
	if !r.repositoryIdentity(ctx, identity) {
		return deny()
	}
	return kept, PathDecision{Allowed: true, PolicyVersion: version}, nil
}

// FilterDiffEntries removes diff rows disclosing any denied Path or OldPath
// under the current policy head without revealing hidden counts or placeholders.
func (e *PathPolicyEngine) FilterDiffEntries(ctx context.Context, identity Identity,
	scope RepositoryScope, version uint64, includeMetadata, includeHistory bool,
	entries []DiffOutputEntry) ([]DiffOutputEntry, PathDecision, error) {
	req := capabilityMask(includeMetadata, includeHistory) | repositoryBit(RepositoryRead)
	kept, dec, err := e.filterPathPairs(ctx, identity, scope, version, req, len(entries), func(i int) pathPair {
		return pathPair{primary: entries[i].Path, hasSecond: entries[i].HasOldPath, secondary: entries[i].OldPath}
	})
	if err != nil {
		return nil, PathDecision{}, err
	}
	var visible []DiffOutputEntry
	for _, i := range kept {
		entry := entries[i]
		out := DiffOutputEntry{Path: bytes.Clone(entry.Path), HasOldPath: entry.HasOldPath}
		if entry.HasOldPath {
			out.OldPath = bytes.Clone(entry.OldPath)
		}
		visible = append(visible, out)
	}
	return visible, dec, nil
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

// FilterHistoryEntries omits history or copy-candidate rows disclosing denied
// historical or source paths under the current policy head.
func (e *PathPolicyEngine) FilterHistoryEntries(ctx context.Context, identity Identity,
	scope RepositoryScope, version uint64, includeMetadata bool,
	entries []HistoryOutputEntry) ([]HistoryOutputEntry, PathDecision, error) {
	req := capabilityMask(includeMetadata, true)
	kept, dec, err := e.filterPathPairs(ctx, identity, scope, version, req, len(entries), func(i int) pathPair {
		return pathPair{primary: entries[i].Path, hasSecond: entries[i].HasSourcePath, secondary: entries[i].SourcePath}
	})
	if err != nil {
		return nil, PathDecision{}, err
	}
	var visible []HistoryOutputEntry
	for _, i := range kept {
		entry := entries[i]
		out := HistoryOutputEntry{Path: bytes.Clone(entry.Path), HasSourcePath: entry.HasSourcePath}
		if entry.HasSourcePath {
			out.SourcePath = bytes.Clone(entry.SourcePath)
		}
		visible = append(visible, out)
	}
	return visible, dec, nil
}

// AuthorizeMerge atomically checks all merge/edit read inputs, write outputs,
// and conflict paths (which require both read and write rights).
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
	return e.evalSourceChecks(ctx, identity, scope, version,
		capabilityMask(access.IncludeMetadata, access.IncludeHistory),
		checks, MaxSourceAccessBytes, false)
}

// AuthorizeRef enforces repository and optional affected-path rights for ref
// reads and compare-and-swap updates without disclosing denied paths.
func (e *PathPolicyEngine) AuthorizeRef(ctx context.Context, identity Identity,
	scope RepositoryScope, version uint64, access RefAccess) (PathDecision, error) {
	if len(access.Name) == 0 || len(access.Name) > int(model.MaxPathBytes) || bytes.IndexByte(access.Name, 0) >= 0 {
		return PathDecision{}, ErrPathDenied
	}
	req := capabilityMask(access.IncludeMetadata, access.IncludeHistory)
	if access.Write {
		req |= repositoryBit(RepositoryWrite)
	} else {
		req |= repositoryBit(RepositoryRead)
	}
	return e.evalSourceChecks(ctx, identity, scope, version, req,
		access.AffectedPaths, MaxSourceAccessBytes-len(access.Name), true)
}
