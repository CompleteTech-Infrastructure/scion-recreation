package derived

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

const (
	MaxRebuildIDBytes        = 128
	MaxRebuildTargets        = 10000
	MaxRebuildMismatches     = 256
	MaxTrackedRebuilds       = 4096
	MaxActiveRebuildRequests = 256
)

var (
	// ErrRebuildBusy reports concurrent step/activation execution on the same rebuild ID.
	ErrRebuildBusy = fmt.Errorf("%w: rebuild busy", metadata.ErrConflict)
	// ErrRebuildShadowMismatch reports a shadow comparison mismatch blocking activation.
	ErrRebuildShadowMismatch = fmt.Errorf("%w: shadow comparison mismatch", metadata.ErrFailedPrecondition)
)

// RebuildAction identifies an authorized index rebuild or versioned read operation.
type RebuildAction string

const (
	RebuildActionStart    RebuildAction = "derived.rebuild.start"
	RebuildActionStep     RebuildAction = "derived.rebuild.step"
	RebuildActionActivate RebuildAction = "derived.rebuild.activate"
	RebuildActionAbort    RebuildAction = "derived.rebuild.abort"
	RebuildActionRead     RebuildAction = "derived.rebuild.read"
)

// RebuildAuthorizer enforces authentication, session, policy freshness, and
// repository authorization before reading, building, or activating index versions.
// Note: key may be Key{Kind: kind, Version: 0} for unactivated ActiveVersion
// queries, or Key{} for repository-wide ListRebuilds authorization.
type RebuildAuthorizer interface {
	AuthorizeRebuild(ctx context.Context, scope metadata.Scope, action RebuildAction, key Key) error
}

// ShadowComparator compares an old active derived result against a rebuilt
// candidate result for the same changeset. Returning match=false blocks activation.
type ShadowComparator interface {
	CompareShadow(ctx context.Context, scope metadata.Scope, changeset model.ChangesetID, oldRes, newRes metadata.DerivedResult) (match bool, reason string, err error)
}

// ShadowCompareFunc adapts a function to ShadowComparator.
type ShadowCompareFunc func(ctx context.Context, scope metadata.Scope, changeset model.ChangesetID, oldRes, newRes metadata.DerivedResult) (bool, string, error)

// CompareShadow invokes f(ctx, scope, changeset, oldRes, newRes).
func (f ShadowCompareFunc) CompareShadow(ctx context.Context, scope metadata.Scope, changeset model.ChangesetID, oldRes, newRes metadata.DerivedResult) (bool, string, error) {
	return f(ctx, scope, changeset, oldRes, newRes)
}

// ExactValueShadowComparator verifies that the old and new index versions
// produced identical DerivedValueID bytes for the same repository and changeset.
var ExactValueShadowComparator ShadowComparator = ShadowCompareFunc(func(ctx context.Context, scope metadata.Scope, changeset model.ChangesetID, oldRes, newRes metadata.DerivedResult) (bool, string, error) {
	if ctx == nil {
		return false, "", metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return false, "", err
	}
	if oldRes.Identity.Repository != scope.Repository || newRes.Identity.Repository != scope.Repository ||
		oldRes.Identity.Changeset != changeset || newRes.Identity.Changeset != changeset {
		return false, "", metadata.ErrCorruptData
	}
	if oldRes.Value.Validate() != nil || newRes.Value.Validate() != nil {
		return false, "", metadata.ErrCorruptData
	}
	if oldRes.Value != newRes.Value {
		return false, "derived value mismatch between old and new versions", nil
	}
	return true, "", nil
})

// RebuildPhase tracks the lifecycle of a side-by-side version rebuild.
type RebuildPhase uint8

const (
	RebuildPlanned RebuildPhase = iota + 1
	RebuildBuilding
	RebuildVerified
	RebuildMismatched
	RebuildFailed
	RebuildActivated
	RebuildAborted
)

// ShadowMismatch records one concrete changeset discrepancy discovered during
// shadow comparison.
type ShadowMismatch struct {
	Changeset model.ChangesetID
	OldResult metadata.DerivedResult
	NewResult metadata.DerivedResult
	Reason    string
}

// RebuildStatus is an immutable snapshot of one side-by-side rebuild job.
type RebuildStatus struct {
	ID               string
	Repository       [16]byte
	OldKey           Key
	NewKey           Key
	Mode             ScheduleMode
	Phase            RebuildPhase
	TotalTargets     int
	CompletedTargets int
	ComparedTargets  int
	MismatchCount    int
	Mismatches       []ShadowMismatch
	LastError        error
}

// ActiveVersionState reports the currently active version for (Repository, Kind).
type ActiveVersionState struct {
	Repository [16]byte
	Kind       string
	Version    uint32
}

// RebuildConfig configures bounded side-by-side index version rebuilds and
// explicit activation routing.
type RebuildConfig struct {
	Registry          *Registry
	MaxActiveRebuilds int
	MaxTracked        int
	MaxTargets        int
	MaxMismatches     int
	InitialVersions   map[string]uint32
}

// RebuildPorts supplies required evaluation, metadata, authorization, and
// shadow comparison ports.
type RebuildPorts struct {
	Evaluator    *Evaluator
	OldEvaluator *Evaluator
	Metadata     metadata.Port
	Authorizer   RebuildAuthorizer
	Comparator   ShadowComparator
}

// RebuildRequest defines a bounded side-by-side index version build.
type RebuildRequest struct {
	RebuildID string
	OldKey    Key
	NewKey    Key
	Targets   []model.ChangesetID
	Mode      ScheduleMode
}

// ActivateRequest explicitly activates a fully built, shadow-verified index version
// using an optimistic expected active version check.
type ActivateRequest struct {
	RebuildID             string
	Kind                  string
	ExpectedActiveVersion uint32
	NewVersion            uint32
}

type activeKindKey struct {
	repo [16]byte
	kind string
}

type rebuildIDKey struct {
	repo [16]byte
	id   string
}

type targetKey struct {
	repo [16]byte
	key  Key
}

type rebuildRecord struct {
	id               string
	repo             [16]byte
	oldKey           Key
	newKey           Key
	mode             ScheduleMode
	targets          []model.ChangesetID
	phase            RebuildPhase
	completedTargets int
	comparedTargets  int
	mismatchCount    int
	mismatches       []ShadowMismatch
	lastError        error
	stepping         bool
	slotHeld         bool
}

func (r *rebuildRecord) statusLocked() RebuildStatus {
	out := RebuildStatus{
		ID:               r.id,
		Repository:       r.repo,
		OldKey:           r.oldKey,
		NewKey:           r.newKey,
		Mode:             r.mode,
		Phase:            r.phase,
		TotalTargets:     len(r.targets),
		CompletedTargets: r.completedTargets,
		ComparedTargets:  r.comparedTargets,
		MismatchCount:    r.mismatchCount,
		LastError:        r.lastError,
	}
	if len(r.mismatches) > 0 {
		out.Mismatches = make([]ShadowMismatch, len(r.mismatches))
		copy(out.Mismatches, r.mismatches)
	}
	return out
}

func (r *rebuildRecord) canEvictLocked() bool {
	return r.phase == RebuildActivated || r.phase == RebuildAborted ||
		r.phase == RebuildFailed || r.phase == RebuildMismatched
}

func (m *RebuildManager) releaseActiveSlotLocked(rec *rebuildRecord) {
	if !rec.slotHeld {
		return
	}
	rec.slotHeld = false
	tk := targetKey{repo: rec.repo, key: rec.newKey}
	if m.activeByKey[tk] == rec.id {
		delete(m.activeByKey, tk)
	}
	if m.activeRebuild > 0 {
		m.activeRebuild--
	}
}

// RebuildManager builds new index versions beside old active versions with
// shadow comparison and explicit optimistic activation, leaving legacy clients
// unchanged and blocking activation of partial or mismatched rebuilds.
type RebuildManager struct {
	reg        *Registry
	cfg        RebuildConfig
	ports      RebuildPorts
	initActive map[string]uint32

	mu            sync.Mutex
	active        map[activeKindKey]uint32
	rebuilds      map[rebuildIDKey]*rebuildRecord
	rebuildRing   []rebuildIDKey
	activeByKey   map[targetKey]string
	activeRebuild int
}

// NewRebuildManager validates configuration and ports and returns a RebuildManager.
func NewRebuildManager(cfg RebuildConfig, ports RebuildPorts) (*RebuildManager, error) {
	if cfg.Registry == nil {
		return nil, metadata.ErrInvalidArgument
	}
	if isNilInterfaceValue(ports.Evaluator) || isNilInterfaceValue(ports.Metadata) || isNilInterfaceValue(ports.Authorizer) {
		return nil, metadata.ErrFailedPrecondition
	}
	if ports.OldEvaluator == nil {
		ports.OldEvaluator = ports.Evaluator
	}
	if isNilInterfaceValue(ports.Comparator) {
		ports.Comparator = ExactValueShadowComparator
	}

	if cfg.MaxActiveRebuilds == 0 {
		cfg.MaxActiveRebuilds = MaxActiveRebuildRequests
	}
	if cfg.MaxTracked == 0 {
		cfg.MaxTracked = MaxTrackedRebuilds
	}
	if cfg.MaxTargets == 0 {
		cfg.MaxTargets = MaxRebuildTargets
	}
	if cfg.MaxMismatches == 0 {
		cfg.MaxMismatches = MaxRebuildMismatches
	}
	if cfg.MaxActiveRebuilds < 1 || cfg.MaxActiveRebuilds > MaxActiveRebuildRequests ||
		cfg.MaxTracked < 1 || cfg.MaxTracked > MaxTrackedRebuilds ||
		cfg.MaxTargets < 1 || cfg.MaxTargets > MaxRebuildTargets ||
		cfg.MaxMismatches < 1 || cfg.MaxMismatches > MaxRebuildMismatches {
		return nil, metadata.ErrInvalidArgument
	}

	initActive := make(map[string]uint32, len(cfg.InitialVersions))
	for kind, ver := range cfg.InitialVersions {
		k := Key{Kind: strings.Clone(kind), Version: ver}
		if _, err := cfg.Registry.Lookup(k); err != nil {
			return nil, err
		}
		initActive[k.Kind] = k.Version
	}

	return &RebuildManager{
		reg:         cfg.Registry,
		cfg:         cfg,
		ports:       ports,
		initActive:  initActive,
		active:      make(map[activeKindKey]uint32),
		rebuilds:    make(map[rebuildIDKey]*rebuildRecord),
		activeByKey: make(map[targetKey]string),
	}, nil
}

func validateRebuildScope(ctx context.Context, scope metadata.Scope) error {
	if ctx == nil || scope.Principal == "" || scope.Session == "" {
		return metadata.ErrInvalidArgument
	}
	return ctx.Err()
}

func (m *RebuildManager) activeVersionLocked(repo [16]byte, kind string) (uint32, bool) {
	if v, ok := m.active[activeKindKey{repo: repo, kind: kind}]; ok {
		return v, true
	}
	if v, ok := m.initActive[kind]; ok {
		return v, true
	}
	return 0, false
}

// ActiveVersion returns the currently active version for (scope.Repository, kind).
func (m *RebuildManager) ActiveVersion(ctx context.Context, scope metadata.Scope, kind string) (Key, error) {
	if m == nil {
		return Key{}, metadata.ErrFailedPrecondition
	}
	if err := validateRebuildScope(ctx, scope); err != nil {
		return Key{}, err
	}
	if !validName(kind) {
		return Key{}, metadata.ErrInvalidArgument
	}

	m.mu.Lock()
	ver, ok := m.activeVersionLocked(scope.Repository, kind)
	m.mu.Unlock()
	if !ok {
		if err := m.ports.Authorizer.AuthorizeRebuild(ctx, scope, RebuildActionRead, Key{Kind: strings.Clone(kind)}); err != nil {
			return Key{}, err
		}
		return Key{}, metadata.ErrNotFound
	}
	key := Key{Kind: strings.Clone(kind), Version: ver}
	if err := m.ports.Authorizer.AuthorizeRebuild(ctx, scope, RebuildActionRead, key); err != nil {
		return Key{}, err
	}
	if err := ctx.Err(); err != nil {
		return Key{}, err
	}
	return key, nil
}

// ReadActive reads or evaluates the currently active version for (scope.Repository, kind).
// Unactivated or mismatched shadow builds never alter ReadActive results.
func (m *RebuildManager) ReadActive(ctx context.Context, scope metadata.Scope, kind string, cs model.ChangesetID, mode ScheduleMode) (metadata.DerivedResult, EvalUsage, error) {
	key, err := m.ActiveVersion(ctx, scope, kind)
	if err != nil {
		return metadata.DerivedResult{}, EvalUsage{}, err
	}
	return m.readWithKey(ctx, scope, key, cs, mode)
}

// ReadVersion reads or evaluates an explicit index Key{Kind, Version}, allowing
// legacy clients to remain pinned to an older version unchanged before, during,
// and after side-by-side rebuilds and new-version activations.
func (m *RebuildManager) ReadVersion(ctx context.Context, scope metadata.Scope, key Key, cs model.ChangesetID, mode ScheduleMode) (metadata.DerivedResult, EvalUsage, error) {
	if m == nil {
		return metadata.DerivedResult{}, EvalUsage{}, metadata.ErrFailedPrecondition
	}
	if err := validateRebuildScope(ctx, scope); err != nil {
		return metadata.DerivedResult{}, EvalUsage{}, err
	}
	if _, err := m.reg.Lookup(key); err != nil {
		return metadata.DerivedResult{}, EvalUsage{}, err
	}
	if err := m.ports.Authorizer.AuthorizeRebuild(ctx, scope, RebuildActionRead, key); err != nil {
		return metadata.DerivedResult{}, EvalUsage{}, err
	}
	if err := ctx.Err(); err != nil {
		return metadata.DerivedResult{}, EvalUsage{}, err
	}
	return m.readWithKey(ctx, scope, key, cs, mode)
}

func (m *RebuildManager) readWithKey(ctx context.Context, scope metadata.Scope, key Key, cs model.ChangesetID, mode ScheduleMode) (metadata.DerivedResult, EvalUsage, error) {
	if cs.Validate() != nil || !mode.valid() {
		return metadata.DerivedResult{}, EvalUsage{}, metadata.ErrInvalidArgument
	}
	id := metadata.DerivedIdentity{
		Repository: scope.Repository,
		Changeset:  cs,
		Kind:       strings.Clone(key.Kind),
		Version:    key.Version,
	}
	eval := m.ports.Evaluator
	if m.ports.OldEvaluator != nil {
		if initVer, hasInit := m.initActive[key.Kind]; hasInit && key.Version <= initVer {
			eval = m.ports.OldEvaluator
		} else {
			m.mu.Lock()
			activeVer, hasActive := m.activeVersionLocked(scope.Repository, key.Kind)
			m.mu.Unlock()
			if hasActive && key.Version < activeVer {
				eval = m.ports.OldEvaluator
			}
		}
	}
	return eval.Evaluate(ctx, scope, id, mode)
}

// StartRebuild registers a bounded side-by-side rebuild job for NewKey without
// altering the active version serving existing clients.
func (m *RebuildManager) StartRebuild(ctx context.Context, scope metadata.Scope, req RebuildRequest) (RebuildStatus, error) {
	if m == nil {
		return RebuildStatus{}, metadata.ErrFailedPrecondition
	}
	if err := validateRebuildScope(ctx, scope); err != nil {
		return RebuildStatus{}, err
	}
	if len(req.RebuildID) == 0 || len(req.RebuildID) > MaxRebuildIDBytes ||
		!req.Mode.valid() || len(req.Targets) == 0 || len(req.Targets) > m.cfg.MaxTargets {
		return RebuildStatus{}, metadata.ErrInvalidArgument
	}
	if _, err := m.reg.Lookup(req.NewKey); err != nil {
		return RebuildStatus{}, err
	}
	if req.OldKey != (Key{}) {
		if _, err := m.reg.Lookup(req.OldKey); err != nil {
			return RebuildStatus{}, err
		}
		if req.OldKey == req.NewKey {
			return RebuildStatus{}, metadata.ErrInvalidArgument
		}
	}

	seenTargets := make(map[model.ChangesetID]bool, len(req.Targets))
	targets := make([]model.ChangesetID, 0, len(req.Targets))
	for _, t := range req.Targets {
		if t.Validate() != nil {
			return RebuildStatus{}, metadata.ErrInvalidArgument
		}
		if !seenTargets[t] {
			seenTargets[t] = true
			targets = append(targets, t)
		}
	}

	if err := m.ports.Authorizer.AuthorizeRebuild(ctx, scope, RebuildActionStart, req.NewKey); err != nil {
		return RebuildStatus{}, err
	}
	if err := ctx.Err(); err != nil {
		return RebuildStatus{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	rk := rebuildIDKey{repo: scope.Repository, id: strings.Clone(req.RebuildID)}
	if _, exists := m.rebuilds[rk]; exists {
		return RebuildStatus{}, metadata.ErrConflict
	}

	curVer, hasActive := m.activeVersionLocked(scope.Repository, req.NewKey.Kind)
	if hasActive {
		if req.OldKey == (Key{}) {
			// Upgrading an already-active kind requires explicit OldKey for shadow comparison.
			return RebuildStatus{}, metadata.ErrFailedPrecondition
		}
		if req.OldKey.Kind == req.NewKey.Kind && req.OldKey.Version != curVer {
			return RebuildStatus{}, metadata.ErrConflict
		}
		if req.NewKey.Version == curVer {
			return RebuildStatus{}, metadata.ErrConflict
		}
	}

	tk := targetKey{repo: scope.Repository, key: Key{Kind: strings.Clone(req.NewKey.Kind), Version: req.NewKey.Version}}
	if otherID, busy := m.activeByKey[tk]; busy && otherID != "" {
		return RebuildStatus{}, metadata.ErrConflict
	}
	if m.activeRebuild >= m.cfg.MaxActiveRebuilds {
		return RebuildStatus{}, metadata.ErrResourceExhausted
	}

	for len(m.rebuilds) >= m.cfg.MaxTracked && len(m.rebuildRing) > 0 {
		evictIdx := -1
		for i, candKey := range m.rebuildRing {
			if cand, ok := m.rebuilds[candKey]; ok && cand.canEvictLocked() && !cand.stepping {
				evictIdx = i
				break
			}
		}
		if evictIdx < 0 {
			return RebuildStatus{}, metadata.ErrResourceExhausted
		}
		evictKey := m.rebuildRing[evictIdx]
		m.rebuildRing = append(m.rebuildRing[:evictIdx], m.rebuildRing[evictIdx+1:]...)
		delete(m.rebuilds, evictKey)
	}

	rec := &rebuildRecord{
		id:       rk.id,
		repo:     scope.Repository,
		oldKey:   Key{Kind: strings.Clone(req.OldKey.Kind), Version: req.OldKey.Version},
		newKey:   tk.key,
		mode:     req.Mode,
		targets:  targets,
		phase:    RebuildPlanned,
		slotHeld: true,
	}
	m.rebuilds[rk] = rec
	m.rebuildRing = append(m.rebuildRing, rk)
	m.activeByKey[tk] = rk.id
	m.activeRebuild++
	return rec.statusLocked(), nil
}

// RunRebuildStep builds and shadow-compares up to batchSize targets for rebuildID.
// Partial or mismatched batches leave the old active version intact and do not
// allow activation.
func (m *RebuildManager) RunRebuildStep(ctx context.Context, scope metadata.Scope, rebuildID string, batchSize int) (status RebuildStatus, err error) {
	if m == nil {
		return RebuildStatus{}, metadata.ErrFailedPrecondition
	}
	if err := validateRebuildScope(ctx, scope); err != nil {
		return RebuildStatus{}, err
	}
	if len(rebuildID) == 0 || len(rebuildID) > MaxRebuildIDBytes || batchSize <= 0 || batchSize > m.cfg.MaxTargets {
		return RebuildStatus{}, metadata.ErrInvalidArgument
	}

	m.mu.Lock()
	rk := rebuildIDKey{repo: scope.Repository, id: rebuildID}
	rec, ok := m.rebuilds[rk]
	if !ok {
		m.mu.Unlock()
		return RebuildStatus{}, metadata.ErrNotFound
	}
	if rec.stepping {
		m.mu.Unlock()
		return RebuildStatus{}, ErrRebuildBusy
	}
	if rec.canEvictLocked() {
		st := rec.statusLocked()
		m.mu.Unlock()
		if rec.phase == RebuildMismatched {
			return st, ErrRebuildShadowMismatch
		}
		if rec.phase == RebuildFailed && rec.lastError != nil {
			return st, rec.lastError
		}
		return st, metadata.ErrFailedPrecondition
	}
	if rec.phase == RebuildVerified {
		st := rec.statusLocked()
		m.mu.Unlock()
		return st, nil
	}

	startIdx := rec.completedTargets
	endIdx := min(len(rec.targets), startIdx+batchSize)
	batchTargets := append([]model.ChangesetID(nil), rec.targets[startIdx:endIdx]...)
	oldKey := rec.oldKey
	newKey := rec.newKey
	mode := rec.mode
	rec.stepping = true
	rec.phase = RebuildBuilding
	m.mu.Unlock()

	var stepErr error
	var builtCount int
	var comparedCount int
	var newMismatches []ShadowMismatch
	var mismatchOverflow bool

	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		rec.stepping = false
		if rec.phase == RebuildAborted {
			status = rec.statusLocked()
			return
		}
		rec.completedTargets += builtCount
		rec.comparedTargets += comparedCount
		if len(newMismatches) > 0 {
			rec.mismatchCount += len(newMismatches)
			avail := m.cfg.MaxMismatches - len(rec.mismatches)
			if avail > 0 {
				take := min(avail, len(newMismatches))
				rec.mismatches = append(rec.mismatches, newMismatches[:take]...)
			}
		}
		if mismatchOverflow || rec.mismatchCount > 0 {
			rec.phase = RebuildMismatched
			if stepErr == nil || !errors.Is(stepErr, ErrRebuildShadowMismatch) {
				stepErr = ErrRebuildShadowMismatch
			}
			rec.lastError = stepErr
			m.releaseActiveSlotLocked(rec)
		} else if stepErr != nil {
			rec.phase = RebuildFailed
			rec.lastError = stepErr
			m.releaseActiveSlotLocked(rec)
		} else if rec.completedTargets == len(rec.targets) && rec.comparedTargets == len(rec.targets) {
			rec.phase = RebuildVerified
			rec.lastError = nil
		} else {
			rec.phase = RebuildBuilding
		}
		status = rec.statusLocked()
		err = stepErr
	}()

	if stepErr = m.ports.Authorizer.AuthorizeRebuild(ctx, scope, RebuildActionStep, newKey); stepErr != nil {
		return RebuildStatus{}, stepErr
	}
	if stepErr = ctx.Err(); stepErr != nil {
		return RebuildStatus{}, stepErr
	}

	newIDs := make([]metadata.DerivedIdentity, len(batchTargets))
	for i, csID := range batchTargets {
		newIDs[i] = metadata.DerivedIdentity{
			Repository: scope.Repository,
			Changeset:  csID,
			Kind:       newKey.Kind,
			Version:    newKey.Version,
		}
	}

	evalRes, evalErr := m.ports.Evaluator.EvaluateBatch(ctx, scope, newIDs, mode)
	if evalErr != nil {
		stepErr = evalErr
		return RebuildStatus{}, stepErr
	}

	for i, csID := range batchTargets {
		if stepErr = ctx.Err(); stepErr != nil {
			return RebuildStatus{}, stepErr
		}
		newID := newIDs[i]
		evalVal, exists := evalRes.Results[newID]
		if !exists {
			stepErr = metadata.ErrCorruptData
			return RebuildStatus{}, stepErr
		}
		persistedNew, getErr := m.ports.Metadata.GetDerived(ctx, scope, newID)
		if getErr != nil {
			stepErr = getErr
			return RebuildStatus{}, stepErr
		}
		if cmpErr := metadata.CompareDerived(evalVal, persistedNew); cmpErr != nil {
			stepErr = metadata.ErrCorruptData
			return RebuildStatus{}, stepErr
		}
		builtCount++

		if oldKey != (Key{}) {
			oldID := metadata.DerivedIdentity{
				Repository: scope.Repository,
				Changeset:  csID,
				Kind:       oldKey.Kind,
				Version:    oldKey.Version,
			}
			oldRes, oldErr := m.ports.Metadata.GetDerived(ctx, scope, oldID)
			if oldErr != nil {
				stepErr = oldErr
				return RebuildStatus{}, stepErr
			}
			match, reason, cmpErr := m.ports.Comparator.CompareShadow(ctx, scope, csID, oldRes, persistedNew)
			if cmpErr != nil {
				stepErr = cmpErr
				return RebuildStatus{}, stepErr
			}
			comparedCount++
			if !match {
				if len(newMismatches) < m.cfg.MaxMismatches {
					newMismatches = append(newMismatches, ShadowMismatch{
						Changeset: csID,
						OldResult: oldRes,
						NewResult: persistedNew,
						Reason:    strings.Clone(reason),
					})
				} else {
					mismatchOverflow = true
				}
			}
		} else {
			comparedCount++
		}
	}

	if len(newMismatches) > 0 || mismatchOverflow {
		stepErr = ErrRebuildShadowMismatch
	}
	return RebuildStatus{}, stepErr
}

func (m *RebuildManager) snapshotStatus(rk rebuildIDKey) RebuildStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.rebuilds[rk]
	if !ok {
		return RebuildStatus{}
	}
	return rec.statusLocked()
}

// RunRebuild executes bounded batches until the rebuild finishes, mismatches,
// or fails, never activating automatically.
func (m *RebuildManager) RunRebuild(ctx context.Context, scope metadata.Scope, rebuildID string, batchSize int) (RebuildStatus, error) {
	for {
		st, err := m.RunRebuildStep(ctx, scope, rebuildID, batchSize)
		if err != nil {
			return m.snapshotStatus(rebuildIDKey{repo: scope.Repository, id: rebuildID}), err
		}
		if st.Phase == RebuildVerified {
			return st, nil
		}
	}
}

// Activate explicitly promotes a fully built, shadow-verified rebuild version to
// become the active version for (scope.Repository, req.Kind). Partial, failed, or
// mismatched rebuilds are rejected without disturbing existing active clients.
func (m *RebuildManager) Activate(ctx context.Context, scope metadata.Scope, req ActivateRequest) (ActiveVersionState, error) {
	if m == nil {
		return ActiveVersionState{}, metadata.ErrFailedPrecondition
	}
	if err := validateRebuildScope(ctx, scope); err != nil {
		return ActiveVersionState{}, err
	}
	if len(req.RebuildID) == 0 || len(req.RebuildID) > MaxRebuildIDBytes || !validName(req.Kind) || req.NewVersion == 0 {
		return ActiveVersionState{}, metadata.ErrInvalidArgument
	}

	key := Key{Kind: strings.Clone(req.Kind), Version: req.NewVersion}
	if err := m.ports.Authorizer.AuthorizeRebuild(ctx, scope, RebuildActionActivate, key); err != nil {
		return ActiveVersionState{}, err
	}
	if err := ctx.Err(); err != nil {
		return ActiveVersionState{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	rk := rebuildIDKey{repo: scope.Repository, id: req.RebuildID}
	rec, ok := m.rebuilds[rk]
	if !ok {
		return ActiveVersionState{}, metadata.ErrNotFound
	}
	if rec.stepping {
		return ActiveVersionState{}, ErrRebuildBusy
	}
	if rec.newKey.Kind != req.Kind || rec.newKey.Version != req.NewVersion {
		return ActiveVersionState{}, metadata.ErrInvalidArgument
	}
	if rec.phase == RebuildActivated {
		return ActiveVersionState{}, metadata.ErrConflict
	}
	if rec.phase != RebuildVerified || rec.completedTargets != len(rec.targets) ||
		rec.comparedTargets != len(rec.targets) || rec.mismatchCount != 0 {
		return ActiveVersionState{}, metadata.ErrFailedPrecondition
	}

	curVer, hasActive := m.activeVersionLocked(scope.Repository, req.Kind)
	if hasActive {
		if req.ExpectedActiveVersion != curVer {
			return ActiveVersionState{}, metadata.ErrConflict
		}
		if rec.oldKey == (Key{}) {
			return ActiveVersionState{}, metadata.ErrConflict
		}
		if rec.oldKey.Kind == req.Kind && rec.oldKey.Version != curVer {
			return ActiveVersionState{}, metadata.ErrConflict
		}
	} else if req.ExpectedActiveVersion != 0 {
		return ActiveVersionState{}, metadata.ErrConflict
	}

	m.active[activeKindKey{repo: scope.Repository, kind: key.Kind}] = key.Version
	rec.phase = RebuildActivated
	m.releaseActiveSlotLocked(rec)

	return ActiveVersionState{
		Repository: scope.Repository,
		Kind:       key.Kind,
		Version:    key.Version,
	}, nil
}

// AbortRebuild cancels an unactivated rebuild without disturbing active clients.
func (m *RebuildManager) AbortRebuild(ctx context.Context, scope metadata.Scope, rebuildID string) (RebuildStatus, error) {
	if m == nil {
		return RebuildStatus{}, metadata.ErrFailedPrecondition
	}
	if err := validateRebuildScope(ctx, scope); err != nil {
		return RebuildStatus{}, err
	}
	if len(rebuildID) == 0 || len(rebuildID) > MaxRebuildIDBytes {
		return RebuildStatus{}, metadata.ErrInvalidArgument
	}

	m.mu.Lock()
	rk := rebuildIDKey{repo: scope.Repository, id: rebuildID}
	rec, ok := m.rebuilds[rk]
	if !ok {
		m.mu.Unlock()
		return RebuildStatus{}, metadata.ErrNotFound
	}
	if rec.stepping {
		m.mu.Unlock()
		return RebuildStatus{}, ErrRebuildBusy
	}
	if rec.phase == RebuildActivated {
		m.mu.Unlock()
		return RebuildStatus{}, metadata.ErrConflict
	}
	newKey := rec.newKey
	m.mu.Unlock()

	if err := m.ports.Authorizer.AuthorizeRebuild(ctx, scope, RebuildActionAbort, newKey); err != nil {
		return RebuildStatus{}, err
	}
	if err := ctx.Err(); err != nil {
		return RebuildStatus{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok = m.rebuilds[rk]
	if !ok {
		return RebuildStatus{}, metadata.ErrNotFound
	}
	if rec.stepping {
		return RebuildStatus{}, ErrRebuildBusy
	}
	if rec.phase == RebuildActivated {
		return RebuildStatus{}, metadata.ErrConflict
	}
	if rec.phase != RebuildAborted {
		rec.phase = RebuildAborted
		m.releaseActiveSlotLocked(rec)
	}
	return rec.statusLocked(), nil
}

// GetRebuild returns a cloned snapshot of rebuildID for scope.Repository.
func (m *RebuildManager) GetRebuild(ctx context.Context, scope metadata.Scope, rebuildID string) (RebuildStatus, error) {
	if m == nil {
		return RebuildStatus{}, metadata.ErrFailedPrecondition
	}
	if err := validateRebuildScope(ctx, scope); err != nil {
		return RebuildStatus{}, err
	}
	if len(rebuildID) == 0 || len(rebuildID) > MaxRebuildIDBytes {
		return RebuildStatus{}, metadata.ErrInvalidArgument
	}

	m.mu.Lock()
	rec, ok := m.rebuilds[rebuildIDKey{repo: scope.Repository, id: rebuildID}]
	if !ok {
		m.mu.Unlock()
		return RebuildStatus{}, metadata.ErrNotFound
	}
	st := rec.statusLocked()
	m.mu.Unlock()

	if err := m.ports.Authorizer.AuthorizeRebuild(ctx, scope, RebuildActionRead, st.NewKey); err != nil {
		return RebuildStatus{}, err
	}
	if err := ctx.Err(); err != nil {
		return RebuildStatus{}, err
	}
	return st, nil
}

// ListRebuilds returns snapshots of tracked rebuilds in scope.Repository ordered by ID.
func (m *RebuildManager) ListRebuilds(ctx context.Context, scope metadata.Scope) ([]RebuildStatus, error) {
	if m == nil {
		return nil, metadata.ErrFailedPrecondition
	}
	if err := validateRebuildScope(ctx, scope); err != nil {
		return nil, err
	}
	if err := m.ports.Authorizer.AuthorizeRebuild(ctx, scope, RebuildActionRead, Key{}); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	m.mu.Lock()
	var out []RebuildStatus
	for rk, rec := range m.rebuilds {
		if rk.repo == scope.Repository {
			out = append(out, rec.statusLocked())
		}
	}
	m.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out, nil
}
