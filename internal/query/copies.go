package query

import (
	"bytes"
	"context"
	"errors"
	"math"
	"reflect"
	"time"

	controlv1 "canopy.local/canopy/api/gen/control/v1"
	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
	"google.golang.org/protobuf/proto"
)

const (
	CopyControlAPIVersion uint32 = 1

	MaxCopyQueryCandidates    int    = 4096
	MaxCopyQueryFanout        int    = 4096
	MaxCopyQueryWorkUnits     uint64 = 1000000
	MaxCopyQueryResponseBytes uint64 = 16 << 20
	MaxViewSelectionIDBytes   int    = 256
)

// CopyDetectionMode selects optional copy/rename candidate attachment on diff queries.
type CopyDetectionMode uint8

const (
	CopyDetectNone CopyDetectionMode = iota
	CopyDetectRenames
	CopyDetectCopies
)

func (m CopyDetectionMode) valid() bool {
	return m == CopyDetectNone || m == CopyDetectRenames || m == CopyDetectCopies
}

// CopyAuthorizer enforces authenticated repository, source changeset (#38 IAM-05),
// and per-path authorization before exposing diff deltas or copy/rename candidates.
type CopyAuthorizer interface {
	AuthorizeRepoRead(ctx context.Context, scope metadata.Scope) error
	AuthorizeChangesetRead(ctx context.Context, scope metadata.Scope, cs model.ChangesetID) error
	AuthorizePath(ctx context.Context, scope metadata.Scope, path model.Path) (bool, error)
}

// CopyQueryConfig configures bounded stored-tree traversal, candidate indexing,
// fan-out limits, and RPC response limits for CopyQueryService.
type CopyQueryConfig struct {
	TreeEntriesBudget derived.TreeEntriesBudget
	CopyIndexBudget   derived.CopyCandidateBudget
	DiffCompareBudget FileDiffBudget
	MaxCandidates     int
	MaxFanout         int
	MaxWorkUnits      uint64
	MaxResponseBytes  uint64
	Clock             func() (time.Time, error)
	TraceID           func() ([16]byte, error)
}

// CopyQueryPorts supplies authoritative metadata, persistent tree pages (#69),
// optional blob content reader, and authorization enforcement (#38).
type CopyQueryPorts struct {
	Metadata   metadata.Port
	Trees      derived.TreeCandidateReader
	Blobs      derived.CopyBlobReader
	Authorizer CopyAuthorizer
}

// CopyQueryService serves bounded, permission-filtered copy/rename candidate
// attachment on diffs (#79 + #81) and direct FindCopies queries.
type CopyQueryService struct {
	cfg   CopyQueryConfig
	ports CopyQueryPorts
}

// DiffCopyOptions controls optional bounded copy/rename candidate attachment on diffs.
type DiffCopyOptions struct {
	Mode                  CopyDetectionMode
	IncludeSimilar        bool
	IncludeModified       bool
	MinScore              uint32
	MaxCandidatesPerDelta int
	MaxTotalCandidates    int
	MaxFanoutPerDelta     int
	ExpectedPolicyVersion uint64
}

// DiffWithCopiesRequest requests a bounded diff between two published commits
// with optional deterministic copy/rename candidate detection.
type DiffWithCopiesRequest struct {
	OldChangeset model.ChangesetID
	NewChangeset model.ChangesetID
	Options      DiffCopyOptions
}

// AnnotatedFileDelta pairs one FileDelta with optional ranked copy/rename origin
// candidates permitted under the caller's current policy.
type AnnotatedFileDelta struct {
	Delta        FileDelta
	OldPath      model.Path
	Candidates   []derived.CopyCandidate
	Truncated    bool
	FanoutCapped bool
}

// DiffWithCopiesResult returns permission-filtered deltas and bounded attachment stats.
type DiffWithCopiesResult struct {
	Deltas            []AnnotatedFileDelta
	CandidatesSkipped bool
	WorkUnits         uint64
}

// FindCopiesQuery requests bounded authorized copy/similarity candidates for Path.
type FindCopiesQuery struct {
	Changeset             model.ChangesetID
	SourceChangeset       model.ChangesetID // optional; defaults to Changeset when zero
	Path                  model.Path
	IncludeSimilar        bool
	MinScore              uint32
	CandidateBudget       int
	MaxFanout             int
	ExpectedPolicyVersion uint64
	ViewSelectionID       []byte
}

// FindCopiesResult returns deterministically ranked authorized candidates for Path.
type FindCopiesResult struct {
	Source       model.ChangesetID
	TargetPath   model.Path
	Candidates   []derived.CopyCandidate
	Truncated    bool
	FanoutCapped bool
	WorkUnits    uint64
}

func isNilCopyValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}

func validCopyScope(ctx context.Context, scope metadata.Scope) error {
	if ctx == nil || scope.Principal == "" || scope.Session == "" {
		return metadata.ErrInvalidArgument
	}
	return ctx.Err()
}

// NewCopyQueryService validates configuration and ports and returns a reusable service.
func NewCopyQueryService(cfg CopyQueryConfig, ports CopyQueryPorts) (*CopyQueryService, error) {
	if isNilCopyValue(ports.Metadata) || isNilCopyValue(ports.Trees) || isNilCopyValue(ports.Authorizer) {
		return nil, metadata.ErrFailedPrecondition
	}
	if cfg.MaxCandidates <= 0 || cfg.MaxCandidates > MaxCopyQueryCandidates ||
		cfg.MaxFanout <= 0 || cfg.MaxFanout > MaxCopyQueryFanout ||
		cfg.MaxWorkUnits == 0 || cfg.MaxWorkUnits > MaxCopyQueryWorkUnits {
		return nil, metadata.ErrInvalidArgument
	}
	if cfg.MaxResponseBytes == 0 {
		cfg.MaxResponseBytes = MaxCopyQueryResponseBytes
	} else if cfg.MaxResponseBytes > MaxCopyQueryResponseBytes {
		return nil, metadata.ErrInvalidArgument
	}
	// Probe config sub-budgets cleanly before accepting the service.
	if _, err := DiffFileEntries(context.Background(), nil, nil, cfg.DiffCompareBudget); err != nil {
		return nil, metadata.ErrInvalidArgument
	}
	if cfg.TreeEntriesBudget.Entries == 0 || cfg.TreeEntriesBudget.Entries > 4096 ||
		cfg.TreeEntriesBudget.PathBytes == 0 || cfg.TreeEntriesBudget.PathBytes > 64<<20 {
		return nil, metadata.ErrInvalidArgument
	}
	hasBlobs := !isNilCopyValue(ports.Blobs)
	if !hasBlobs && (cfg.CopyIndexBudget.Blobs != 0 || cfg.CopyIndexBudget.BlobBytes != 0 || cfg.CopyIndexBudget.ShinglesPerBlob != 0) {
		return nil, metadata.ErrInvalidArgument
	}
	if cfg.CopyIndexBudget.Entries == 0 || cfg.CopyIndexBudget.Entries > derived.MaxCopyCandidateEntries ||
		cfg.CopyIndexBudget.PathBytes == 0 || cfg.CopyIndexBudget.PathBytes > derived.MaxCopyCandidatePathBytes {
		return nil, metadata.ErrInvalidArgument
	}
	if hasBlobs {
		if cfg.CopyIndexBudget.Blobs == 0 || cfg.CopyIndexBudget.Blobs > derived.MaxCopyCandidateEntries ||
			cfg.CopyIndexBudget.BlobBytes == 0 || cfg.CopyIndexBudget.BlobBytes > derived.MaxCopyCandidateBlobBytes ||
			cfg.CopyIndexBudget.MaxBlobSize == 0 || cfg.CopyIndexBudget.MaxBlobSize > derived.MaxCopyCandidateBlobSize ||
			cfg.CopyIndexBudget.ShinglesPerBlob <= 0 || cfg.CopyIndexBudget.ShinglesPerBlob > derived.MaxCopyShinglesPerBlob ||
			cfg.CopyIndexBudget.MaxBucketFanout <= 0 || cfg.CopyIndexBudget.MaxBucketFanout > derived.MaxCopyBucketFanout {
			return nil, metadata.ErrInvalidArgument
		}
	}
	if cfg.TraceID == nil {
		cfg.TraceID = func() ([16]byte, error) { return [16]byte{}, nil }
	}
	return &CopyQueryService{cfg: cfg, ports: ports}, nil
}

type copyQueryAuthBridge struct {
	auth CopyAuthorizer
}

func (b copyQueryAuthBridge) AuthorizeCopyPath(ctx context.Context, scope metadata.Scope, path model.Path) (bool, error) {
	return b.auth.AuthorizePath(ctx, scope, path)
}

func (s *CopyQueryService) loadAuthorizedTreeEntries(ctx context.Context, scope metadata.Scope, cs model.ChangesetID) ([]model.Operation, derived.TreeGraphUsage, error) {
	pub, err := s.ports.Metadata.GetPublication(ctx, scope, cs)
	if err != nil {
		return nil, derived.TreeGraphUsage{}, err
	}
	if pub.Repository != scope.Repository || pub.Changeset != cs {
		return nil, derived.TreeGraphUsage{}, metadata.ErrCorruptData
	}
	ident := metadata.DerivedIdentity{
		Repository: scope.Repository,
		Changeset:  cs,
		Kind:       "TREE",
		Version:    1,
	}
	treeRes, err := s.ports.Metadata.GetDerived(ctx, scope, ident)
	if err != nil {
		return nil, derived.TreeGraphUsage{}, err
	}
	if treeRes.Identity != ident || treeRes.Value.Validate() != nil {
		return nil, derived.TreeGraphUsage{}, metadata.ErrCorruptData
	}
	root, err := derived.ParseTreePageID(treeRes.Value.Bytes())
	if err != nil {
		return nil, derived.TreeGraphUsage{}, metadata.ErrCorruptData
	}
	rows, usage, err := derived.ReadStoredTreeEntries(ctx, root, s.ports.Trees, s.cfg.TreeEntriesBudget)
	if err != nil {
		return nil, usage, err
	}
	visible := make([]model.Operation, 0, len(rows))
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, usage, err
		}
		allowed, err := s.ports.Authorizer.AuthorizePath(ctx, scope, row.Path())
		if err != nil {
			return nil, usage, err
		}
		if allowed {
			visible = append(visible, row)
		}
	}
	return visible, usage, nil
}

// DiffWithCopies compares two published changesets and optionally attaches
// deterministic, policy-filtered copy or rename origin candidates within budget.
func (s *CopyQueryService) DiffWithCopies(ctx context.Context, scope metadata.Scope, req DiffWithCopiesRequest) (DiffWithCopiesResult, error) {
	var zero DiffWithCopiesResult
	if s == nil {
		return zero, metadata.ErrFailedPrecondition
	}
	if err := validCopyScope(ctx, scope); err != nil {
		return zero, err
	}
	if req.OldChangeset.Validate() != nil || req.NewChangeset.Validate() != nil || !req.Options.Mode.valid() {
		return zero, metadata.ErrInvalidArgument
	}
	if req.Options.ExpectedPolicyVersion != scope.PolicyVersion {
		return zero, metadata.ErrFailedPrecondition
	}
	if req.Options.Mode != CopyDetectNone {
		if req.Options.MinScore == 0 || req.Options.MinScore > derived.CopyExactScore ||
			req.Options.MaxCandidatesPerDelta <= 0 || req.Options.MaxCandidatesPerDelta > s.cfg.MaxCandidates ||
			req.Options.MaxTotalCandidates <= 0 || req.Options.MaxTotalCandidates > s.cfg.MaxCandidates ||
			req.Options.MaxFanoutPerDelta <= 0 || req.Options.MaxFanoutPerDelta > s.cfg.MaxFanout {
			return zero, metadata.ErrInvalidArgument
		}
	}

	if err := s.ports.Authorizer.AuthorizeRepoRead(ctx, scope); err != nil {
		return zero, err
	}
	if err := s.ports.Authorizer.AuthorizeChangesetRead(ctx, scope, req.OldChangeset); err != nil {
		return zero, err
	}
	if err := s.ports.Authorizer.AuthorizeChangesetRead(ctx, scope, req.NewChangeset); err != nil {
		return zero, err
	}

	oldRows, oldUsage, err := s.loadAuthorizedTreeEntries(ctx, scope, req.OldChangeset)
	if err != nil {
		return zero, err
	}
	newRows, newUsage, err := s.loadAuthorizedTreeEntries(ctx, scope, req.NewChangeset)
	if err != nil {
		return zero, err
	}

	deltas, err := DiffFileEntries(ctx, oldRows, newRows, s.cfg.DiffCompareBudget)
	if err != nil {
		return zero, err
	}

	workUnits := oldUsage.Visits + newUsage.Visits + uint64(len(deltas))
	if workUnits == 0 {
		workUnits = 1
	}
	if workUnits > s.cfg.MaxWorkUnits {
		return zero, metadata.ErrResourceExhausted
	}

	out := make([]AnnotatedFileDelta, len(deltas))
	for i, d := range deltas {
		out[i] = AnnotatedFileDelta{Delta: d}
	}
	if req.Options.Mode == CopyDetectNone {
		return DiffWithCopiesResult{Deltas: out, WorkUnits: workUnits}, nil
	}

	var indexRows []model.Operation
	if req.Options.Mode == CopyDetectRenames {
		// Rename candidates only come from paths deleted from OldChangeset.
		deleted := make(map[model.Path]bool)
		for _, d := range deltas {
			if d.BeforePresent && !d.AfterPresent {
				deleted[d.Path] = true
			}
		}
		for _, op := range oldRows {
			if deleted[op.Path()] {
				indexRows = append(indexRows, op)
			}
		}
	} else {
		indexRows = oldRows
	}

	copyIdx, buildUsage, err := derived.NewCopyCandidateIndex(ctx, req.OldChangeset, indexRows, s.ports.Blobs, s.cfg.CopyIndexBudget)
	if err != nil {
		return zero, err
	}
	workUnits += buildUsage.BlobsRead
	if workUnits > s.cfg.MaxWorkUnits {
		return zero, metadata.ErrResourceExhausted
	}

	bridge := copyQueryAuthBridge{auth: s.ports.Authorizer}
	totalAttached := 0
	skipped := false

	for i := range out {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		d := out[i].Delta
		applicable := (!d.BeforePresent && d.AfterPresent) || (req.Options.IncludeModified && d.BeforePresent && d.AfterPresent && d.ContentChanged)
		if !applicable {
			continue
		}
		if totalAttached >= req.Options.MaxTotalCandidates {
			skipped = true
			continue
		}
		remaining := min(req.Options.MaxCandidatesPerDelta, req.Options.MaxTotalCandidates-totalAttached)
		targetBlob, ok := d.After.Target()
		if !ok {
			return zero, metadata.ErrCorruptData
		}
		candRes, err := copyIdx.QueryCandidates(ctx, scope, bridge, derived.CopyCandidateQuery{
			TargetPath:     d.Path,
			TargetBlob:     targetBlob,
			BlobReader:     s.ports.Blobs,
			IncludeExact:   true,
			IncludeSimilar: req.Options.IncludeSimilar,
			MinScore:       req.Options.MinScore,
			MaxCandidates:  remaining,
			MaxFanout:      req.Options.MaxFanoutPerDelta,
		})
		if err != nil {
			return zero, err
		}
		workUnits += uint64(len(candRes.Candidates)) + 1
		if workUnits > s.cfg.MaxWorkUnits {
			return zero, metadata.ErrResourceExhausted
		}
		out[i].Candidates = candRes.Candidates
		out[i].Truncated = candRes.Truncated
		out[i].FanoutCapped = candRes.FanoutCapped
		if len(candRes.Candidates) > 0 {
			out[i].OldPath = candRes.Candidates[0].Path
		}
		totalAttached += len(candRes.Candidates)
	}

	return DiffWithCopiesResult{
		Deltas:            out,
		CandidatesSkipped: skipped,
		WorkUnits:         workUnits,
	}, nil
}

// FindCopies queries bounded, deterministically ranked, permission-filtered copy
// candidates for q.Path in q.Changeset (searching q.SourceChangeset if set, or
// q.Changeset itself otherwise).
func (s *CopyQueryService) FindCopies(ctx context.Context, scope metadata.Scope, q FindCopiesQuery) (FindCopiesResult, error) {
	var zero FindCopiesResult
	if s == nil {
		return zero, metadata.ErrFailedPrecondition
	}
	if err := validCopyScope(ctx, scope); err != nil {
		return zero, err
	}
	if q.Changeset.Validate() != nil || q.Path.Validate() != nil ||
		len(q.ViewSelectionID) > MaxViewSelectionIDBytes ||
		q.CandidateBudget <= 0 || q.CandidateBudget > s.cfg.MaxCandidates ||
		q.MaxFanout <= 0 || q.MaxFanout > s.cfg.MaxFanout ||
		q.MinScore == 0 || q.MinScore > derived.CopyExactScore {
		return zero, metadata.ErrInvalidArgument
	}
	if q.SourceChangeset != (model.ChangesetID{}) && q.SourceChangeset.Validate() != nil {
		return zero, metadata.ErrInvalidArgument
	}
	if q.ExpectedPolicyVersion != scope.PolicyVersion {
		return zero, metadata.ErrFailedPrecondition
	}

	searchCS := q.SourceChangeset
	if searchCS == (model.ChangesetID{}) {
		searchCS = q.Changeset
	}

	// Enforce repository, source changeset, and target path permissions BEFORE probing storage.
	if err := s.ports.Authorizer.AuthorizeRepoRead(ctx, scope); err != nil {
		return zero, err
	}
	if err := s.ports.Authorizer.AuthorizeChangesetRead(ctx, scope, q.Changeset); err != nil {
		return zero, err
	}
	if searchCS != q.Changeset {
		if err := s.ports.Authorizer.AuthorizeChangesetRead(ctx, scope, searchCS); err != nil {
			return zero, err
		}
	}
	targetAllowed, err := s.ports.Authorizer.AuthorizePath(ctx, scope, q.Path)
	if err != nil {
		return zero, err
	}
	if !targetAllowed {
		return zero, metadata.ErrPermissionDenied
	}

	targetRows, targetUsage, err := s.loadAuthorizedTreeEntries(ctx, scope, q.Changeset)
	if err != nil {
		return zero, err
	}
	var targetBlob model.BlobID
	foundTarget := false
	for _, row := range targetRows {
		if row.Path() == q.Path {
			if id, ok := row.Target(); ok {
				targetBlob = id
				foundTarget = true
			}
			break
		}
	}
	if !foundTarget {
		return zero, metadata.ErrNotFound
	}

	searchRows := targetRows
	var searchUsage derived.TreeGraphUsage
	if searchCS != q.Changeset {
		searchRows, searchUsage, err = s.loadAuthorizedTreeEntries(ctx, scope, searchCS)
		if err != nil {
			return zero, err
		}
	}

	copyIdx, buildUsage, err := derived.NewCopyCandidateIndex(ctx, searchCS, searchRows, s.ports.Blobs, s.cfg.CopyIndexBudget)
	if err != nil {
		return zero, err
	}

	bridge := copyQueryAuthBridge{auth: s.ports.Authorizer}
	res, err := copyIdx.QueryCandidates(ctx, scope, bridge, derived.CopyCandidateQuery{
		TargetPath:     q.Path,
		TargetBlob:     targetBlob,
		BlobReader:     s.ports.Blobs,
		IncludeExact:   true,
		IncludeSimilar: q.IncludeSimilar,
		MinScore:       q.MinScore,
		MaxCandidates:  q.CandidateBudget,
		MaxFanout:      q.MaxFanout,
	})
	if err != nil {
		return zero, err
	}

	workUnits := targetUsage.Visits + searchUsage.Visits + buildUsage.BlobsRead + uint64(len(res.Candidates)) + 1
	if workUnits > s.cfg.MaxWorkUnits {
		return zero, metadata.ErrResourceExhausted
	}
	return FindCopiesResult{
		Source:       searchCS,
		TargetPath:   q.Path,
		Candidates:   res.Candidates,
		Truncated:    res.Truncated,
		FanoutCapped: res.FanoutCapped,
		WorkUnits:    workUnits,
	}, nil
}

// HandleFindCopies serves canopy.control.v1.QueryService/FindCopies over an
// authenticated scope, enforcing policy version presence, work-unit budgets,
// and response-byte caps cleanly.
func (s *CopyQueryService) HandleFindCopies(ctx context.Context, scope metadata.Scope, req *controlv1.FindCopiesRequest) (*controlv1.FindCopiesResponse, error) {
	if s == nil {
		return &controlv1.FindCopiesResponse{
			Context: copyRPCErrorContext(nil, [16]byte{}, controlv1.ErrorCode_FAILED_PRECONDITION, "service uninitialized"),
		}, nil
	}
	traceID, traceErr := s.cfg.TraceID()
	if traceErr != nil {
		return &controlv1.FindCopiesResponse{
			Context: copyRPCErrorContext(nil, [16]byte{}, controlv1.ErrorCode_UNAVAILABLE, "trace unavailable"),
		}, nil
	}
	var reqID []byte
	if req != nil && req.Context != nil {
		reqID = bytes.Clone(req.Context.RequestId)
	}
	if req == nil || req.Context == nil || req.Context.ApiVersion != CopyControlAPIVersion ||
		len(req.Context.RepositoryId) != 16 || req.ExpectedPolicyVersion == nil ||
		len(req.ViewSelectionId) > MaxViewSelectionIDBytes ||
		req.ChangesetId == nil || req.CandidateBudget == 0 {
		return &controlv1.FindCopiesResponse{
			Context: copyRPCErrorContext(reqID, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "invalid find copies request"),
		}, nil
	}

	var repo [16]byte
	copy(repo[:], req.Context.RepositoryId)
	if repo != scope.Repository {
		return &controlv1.FindCopiesResponse{
			Context: copyRPCErrorContext(reqID, traceID, controlv1.ErrorCode_PERMISSION_DENIED, "repository scope mismatch"),
		}, nil
	}
	if err := validCopyScope(ctx, scope); err != nil {
		return &controlv1.FindCopiesResponse{
			Context: copyRPCErrorContextFromErr(reqID, traceID, err),
		}, nil
	}
	csID, err := model.ParseChangesetID(req.ChangesetId.Value)
	if err != nil {
		return &controlv1.FindCopiesResponse{
			Context: copyRPCErrorContext(reqID, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "invalid changeset id"),
		}, nil
	}
	path, err := model.NewPath(req.Path)
	if err != nil {
		return &controlv1.FindCopiesResponse{
			Context: copyRPCErrorContext(reqID, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "invalid path"),
		}, nil
	}

	callCtx := ctx
	var cancel context.CancelFunc
	if req.Context.DeadlineUnixNanos != nil {
		if *req.Context.DeadlineUnixNanos > uint64(math.MaxInt64) {
			return &controlv1.FindCopiesResponse{
				Context: copyRPCErrorContext(reqID, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "invalid deadline"),
			}, nil
		}
		deadline := time.Unix(0, int64(*req.Context.DeadlineUnixNanos))
		if s.cfg.Clock != nil {
			now, err := s.cfg.Clock()
			if err != nil {
				return &controlv1.FindCopiesResponse{
					Context: copyRPCErrorContext(reqID, traceID, controlv1.ErrorCode_UNAVAILABLE, "clock unavailable"),
				}, nil
			}
			if !deadline.After(now) {
				return &controlv1.FindCopiesResponse{
					Context: copyRPCErrorContext(reqID, traceID, controlv1.ErrorCode_DEADLINE_EXCEEDED, "request deadline exceeded"),
				}, nil
			}
			callCtx, cancel = context.WithTimeout(ctx, deadline.Sub(now))
		} else {
			callCtx, cancel = context.WithDeadline(ctx, deadline)
		}
		defer cancel()
	}

	if req.CandidateBudget > uint32(s.cfg.MaxCandidates) {
		return &controlv1.FindCopiesResponse{
			Context: copyRPCErrorContext(reqID, traceID, controlv1.ErrorCode_RESOURCE_EXHAUSTED, "candidate_budget exceeds maximum"),
		}, nil
	}
	maxFanout := s.cfg.MaxFanout
	if req.Context.MaxWorkUnits > 0 && uint64(maxFanout) > uint64(req.Context.MaxWorkUnits) {
		maxFanout = int(req.Context.MaxWorkUnits)
	}
	minScore := derived.CopyExactScore
	includeSimilar := false
	if !isNilCopyValue(s.ports.Blobs) {
		minScore = 5000
		includeSimilar = true
	}
	res, err := s.FindCopies(callCtx, scope, FindCopiesQuery{
		Changeset:             csID,
		Path:                  path,
		IncludeSimilar:        includeSimilar,
		MinScore:              minScore,
		CandidateBudget:       int(req.CandidateBudget),
		MaxFanout:             maxFanout,
		ExpectedPolicyVersion: *req.ExpectedPolicyVersion,
		ViewSelectionID:       req.ViewSelectionId,
	})
	if err != nil {
		return &controlv1.FindCopiesResponse{
			Context: copyRPCErrorContextFromErr(reqID, traceID, err),
		}, nil
	}
	if req.Context.MaxWorkUnits > 0 && res.WorkUnits > uint64(req.Context.MaxWorkUnits) {
		return &controlv1.FindCopiesResponse{
			Context: copyRPCErrorContext(reqID, traceID, controlv1.ErrorCode_RESOURCE_EXHAUSTED, "work budget exceeded"),
		}, nil
	}

	rawSrc, err := res.Source.TypedID().MarshalBinary()
	if err != nil {
		return &controlv1.FindCopiesResponse{
			Context: copyRPCErrorContext(reqID, traceID, controlv1.ErrorCode_CORRUPT_DATA, "corrupt source changeset"),
		}, nil
	}

	cands := make([]*controlv1.CopyCandidate, len(res.Candidates))
	for i, c := range res.Candidates {
		cands[i] = &controlv1.CopyCandidate{
			Path:            c.Path.Bytes(),
			SourceChangeset: &controlv1.ChangesetId{Value: append([]byte(nil), rawSrc...)},
		}
	}

	resp := &controlv1.FindCopiesResponse{
		Context: &controlv1.ResponseContext{
			ApiVersion: CopyControlAPIVersion,
			RequestId:  reqID,
			TraceId:    append([]byte(nil), traceID[:]...),
		},
		AuthorizedCandidates: cands,
		WorkUnits:            res.WorkUnits,
	}
	maxResp := s.cfg.MaxResponseBytes
	if req.Context.MaxResponseBytes > 0 && req.Context.MaxResponseBytes < maxResp {
		maxResp = req.Context.MaxResponseBytes
	}
	if uint64(proto.Size(resp)) > maxResp {
		return &controlv1.FindCopiesResponse{
			Context: copyRPCErrorContext(reqID, traceID, controlv1.ErrorCode_RESOURCE_EXHAUSTED, "response exceeds budget"),
		}, nil
	}
	return resp, nil
}

func copyRPCErrorContext(reqID []byte, traceID [16]byte, code controlv1.ErrorCode, msg string) *controlv1.ResponseContext {
	return &controlv1.ResponseContext{
		ApiVersion: CopyControlAPIVersion,
		RequestId:  bytes.Clone(reqID),
		TraceId:    append([]byte(nil), traceID[:]...),
		Error: &controlv1.Error{
			Code:        code,
			SafeMessage: []byte(msg),
		},
	}
}

func copyRPCErrorContextFromErr(reqID []byte, traceID [16]byte, err error) *controlv1.ResponseContext {
	code := controlv1.ErrorCode_UNAVAILABLE
	msg := "query failed"
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		code = controlv1.ErrorCode_DEADLINE_EXCEEDED
		msg = "deadline exceeded"
	case errors.Is(err, context.Canceled):
		code = controlv1.ErrorCode_UNAVAILABLE
		msg = "request canceled"
	case errors.Is(err, metadata.ErrPermissionDenied):
		code = controlv1.ErrorCode_PERMISSION_DENIED
		msg = "permission denied"
	case errors.Is(err, metadata.ErrNotFound):
		code = controlv1.ErrorCode_NOT_FOUND
		msg = "resource not found"
	case errors.Is(err, metadata.ErrInvalidArgument), errors.Is(err, ErrFileDiffInput), errors.Is(err, ErrDiffInput):
		code = controlv1.ErrorCode_INVALID_ARGUMENT
		msg = "invalid argument"
	case errors.Is(err, metadata.ErrFailedPrecondition):
		code = controlv1.ErrorCode_FAILED_PRECONDITION
		msg = "failed precondition"
	case errors.Is(err, metadata.ErrResourceExhausted), errors.Is(err, ErrFileDiffLimit), errors.Is(err, ErrDiffLimit):
		code = controlv1.ErrorCode_RESOURCE_EXHAUSTED
		msg = "resource exhausted"
	case errors.Is(err, metadata.ErrCorruptData):
		code = controlv1.ErrorCode_CORRUPT_DATA
		msg = "corrupt data"
	}
	return copyRPCErrorContext(reqID, traceID, code, msg)
}
