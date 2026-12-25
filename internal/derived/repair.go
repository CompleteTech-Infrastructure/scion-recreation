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
	MaxRepairTargets  = 10000
	MaxTrackedRepairs = 4096
	MaxRepairFindings = 10000
)

var (
	// ErrRepairDigestMismatch reports that a stored derived artifact failed
	// digest or deterministic content verification.
	ErrRepairDigestMismatch = fmt.Errorf("%w: derived digest mismatch", metadata.ErrCorruptData)
	// ErrRepairQuarantined reports that a derived entry is quarantined and
	// cannot be served as valid.
	ErrRepairQuarantined = fmt.Errorf("%w: derived result quarantined", metadata.ErrCorruptData)
	// ErrRepairCorruptSource reports that an authoritative source changeset
	// failed repository binding or canonical hash verification.
	ErrRepairCorruptSource = fmt.Errorf("%w: immutable source verification failed", metadata.ErrCorruptData)
)

// RepairAction identifies an authorized inspect, repair, or verified read call.
type RepairAction string

const (
	RepairActionInspect RepairAction = "derived.repair.inspect"
	RepairActionRepair  RepairAction = "derived.repair.repair"
	RepairActionRead    RepairAction = "derived.repair.read"
)

// RepairAuthorizer enforces authentication, session, policy freshness, and
// repository authorization before inspecting, repairing, or reading derived state.
type RepairAuthorizer interface {
	AuthorizeRepair(ctx context.Context, scope metadata.Scope, action RepairAction, key Key) error
}

// NewRepairRebuildAuthorizer adapts a RebuildAuthorizer to RepairAuthorizer.
func NewRepairRebuildAuthorizer(auth RebuildAuthorizer) (RepairAuthorizer, error) {
	if isNilInterfaceValue(auth) {
		return nil, metadata.ErrInvalidArgument
	}
	return repairRebuildAuthAdapter{auth: auth}, nil
}

type repairRebuildAuthAdapter struct {
	auth RebuildAuthorizer
}

func (a repairRebuildAuthAdapter) AuthorizeRepair(ctx context.Context, scope metadata.Scope, action RepairAction, key Key) error {
	var ra RebuildAction
	switch action {
	case RepairActionInspect, RepairActionRead:
		ra = RebuildActionRead
	case RepairActionRepair:
		ra = RebuildActionStep
	default:
		return metadata.ErrInvalidArgument
	}
	return a.auth.AuthorizeRebuild(ctx, scope, ra, key)
}

// DerivedArtifactVerifier verifies that stored derived index artifacts exist and
// match the cryptographic digest/structure of DerivedResult.
type DerivedArtifactVerifier interface {
	VerifyArtifact(ctx context.Context, scope metadata.Scope, res metadata.DerivedResult) error
}

// VerifyArtifactFunc adapts a function to DerivedArtifactVerifier.
type VerifyArtifactFunc func(ctx context.Context, scope metadata.Scope, res metadata.DerivedResult) error

// VerifyArtifact invokes f(ctx, scope, res).
func (f VerifyArtifactFunc) VerifyArtifact(ctx context.Context, scope metadata.Scope, res metadata.DerivedResult) error {
	return f(ctx, scope, res)
}

// NewTreePageArtifactVerifier returns a DerivedArtifactVerifier that parses the
// TREE-v1 DerivedValueID and runs bounded ReadStoredTreeEntries across the
// reachable persistent page closure to confirm existence and SHA-256 integrity.
func NewTreePageArtifactVerifier(reader TreeCandidateReader, budget TreeEntriesBudget) (DerivedArtifactVerifier, error) {
	if isNilInterfaceValue(reader) {
		return nil, metadata.ErrInvalidArgument
	}
	if budget.Entries == 0 || budget.Entries > 4096 || budget.PathBytes == 0 || budget.PathBytes > 64<<20 {
		return nil, metadata.ErrInvalidArgument
	}
	return repairTreeArtifactVerifier{reader: reader, budget: budget}, nil
}

type repairTreeArtifactVerifier struct {
	reader TreeCandidateReader
	budget TreeEntriesBudget
}

func (v repairTreeArtifactVerifier) VerifyArtifact(ctx context.Context, _ metadata.Scope, res metadata.DerivedResult) error {
	if ctx == nil {
		return metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if res.Value.Validate() != nil {
		return ErrRepairDigestMismatch
	}
	pageID, err := ParseTreePageID(res.Value.Bytes())
	if err != nil {
		return errors.Join(ErrRepairDigestMismatch, err)
	}
	_, _, err = ReadStoredTreeEntries(ctx, pageID, v.reader, v.budget)
	if err != nil {
		if errors.Is(err, ErrTreePageMissing) || errors.Is(err, metadata.ErrNotFound) {
			return errors.Join(metadata.ErrNotFound, err)
		}
		if errors.Is(err, ErrTreePage) || errors.Is(err, metadata.ErrCorruptData) {
			return errors.Join(ErrRepairDigestMismatch, err)
		}
		return err
	}
	return nil
}

// QuarantineEvidence captures non-destructive corruption evidence without
// altering immutable source data or erasing quarantined mappings.
type QuarantineEvidence struct {
	Identity      metadata.DerivedIdentity
	StoredResult  metadata.DerivedResult
	HasStored     bool
	ExpectedValue metadata.DerivedValueID
	HasExpected   bool
	Reason        string
	Cause         error
}

// QuarantineSink optionally persists immutable quarantine evidence discovered
// during inspection, repair, or verified reads.
type QuarantineSink interface {
	RecordQuarantine(ctx context.Context, scope metadata.Scope, evidence QuarantineEvidence) error
}

// RepairIssueKind classifies anomalies found while inspecting derived results.
type RepairIssueKind uint8

const (
	RepairIssueNone RepairIssueKind = iota
	RepairIssueMissing
	RepairIssueMissingArtifact
	RepairIssueDigestMismatch
	RepairIssueQuarantined
)

// RepairOutcome classifies the per-target outcome of a Repair call.
type RepairOutcome uint8

const (
	RepairOutcomeHealthy RepairOutcome = iota + 1
	RepairOutcomeRebuilt
	RepairOutcomeRebuiltFenced
	RepairOutcomeBlockedQuarantined
)

// RepairFinding describes one detected corrupt or missing derived identity.
type RepairFinding struct {
	Identity      metadata.DerivedIdentity
	Issue         RepairIssueKind
	StoredValue   metadata.DerivedValueID
	HasStored     bool
	ExpectedValue metadata.DerivedValueID
	HasExpected   bool
	Err           error
}

// RepairTargetResult describes the per-target repair action and verified output.
type RepairTargetResult struct {
	SourceIdentity  metadata.DerivedIdentity
	EffectiveResult metadata.DerivedResult
	Outcome         RepairOutcome
	InitialIssue    RepairIssueKind
}

// InspectRequest configures bounded corruption and missing-output inspection.
type InspectRequest struct {
	Key                 Key
	Targets             []model.ChangesetID
	IncludeParents      bool
	VerifyDeterministic bool
}

// InspectReport summarizes anomalies found across inspected derived identities.
type InspectReport struct {
	Key         Key
	Checked     int
	Healthy     int
	Findings    []RepairFinding
	FirstErr    error
	Quarantined int
}

// RepairRequest configures bounded recovery of missing or corrupt derived outputs
// from authoritative published changesets.
type RepairRequest struct {
	Key            Key
	RepairKey      Key
	Targets        []model.ChangesetID
	Mode           ScheduleMode
	IncludeParents bool
}

// RepairReport summarizes outcomes across all repaired/verified identities.
type RepairReport struct {
	Key            Key
	RepairKey      Key
	Results        []RepairTargetResult
	RebuiltCount   int
	FencedCount    int
	HealthyCount   int
	BlockedCount   int
	Findings       []RepairFinding
	QuarantinedNow int
}

// RepairConfig bounds RepairManager traversal, findings retention, and quarantine tracking.
type RepairConfig struct {
	Registry    *Registry
	MaxTargets  int
	MaxFindings int
	MaxTracked  int
}

// RepairPorts supplies authoritative read-only changesets, evaluation, metadata,
// artifact digest verification, authorization, and optional quarantine evidence sink.
type RepairPorts struct {
	Evaluator        *Evaluator
	Metadata         metadata.Port
	Changesets       ChangesetLoader
	ArtifactVerifier DerivedArtifactVerifier
	Authorizer       RepairAuthorizer
	CausalInputs     CausalInputFunc
	Computers        map[Key]Computer
	QuarantineSink   QuarantineSink
}

type repairQuarantineKey struct {
	id metadata.DerivedIdentity
}

// RepairManager detects missing, quarantined, and digest-mismatched derived
// outputs, never serves unverified/digest-mismatched indexes as valid, and
// rebuilds derived outputs from authoritative immutable changesets.
type RepairManager struct {
	reg       *Registry
	cfg       RepairConfig
	ports     RepairPorts
	computers map[Key]Computer
	causalFn  CausalInputFunc

	mu          sync.Mutex
	quarantined map[metadata.DerivedIdentity]QuarantineEvidence
	qRing       []metadata.DerivedIdentity
}

// NewRepairManager validates configuration and ports and returns a RepairManager.
func NewRepairManager(cfg RepairConfig, ports RepairPorts) (*RepairManager, error) {
	if cfg.Registry == nil {
		return nil, metadata.ErrInvalidArgument
	}
	if isNilInterfaceValue(ports.Evaluator) || isNilInterfaceValue(ports.Metadata) ||
		isNilInterfaceValue(ports.Changesets) || isNilInterfaceValue(ports.ArtifactVerifier) ||
		isNilInterfaceValue(ports.Authorizer) {
		return nil, metadata.ErrFailedPrecondition
	}
	if cfg.MaxTargets == 0 {
		cfg.MaxTargets = MaxRepairTargets
	}
	if cfg.MaxFindings == 0 {
		cfg.MaxFindings = MaxRepairFindings
	}
	if cfg.MaxTracked == 0 {
		cfg.MaxTracked = MaxTrackedRepairs
	}
	if cfg.MaxTargets < 1 || cfg.MaxTargets > MaxRepairTargets ||
		cfg.MaxFindings < 1 || cfg.MaxFindings > MaxRepairFindings ||
		cfg.MaxTracked < 1 || cfg.MaxTracked > MaxTrackedRepairs {
		return nil, metadata.ErrInvalidArgument
	}
	causal := ports.CausalInputs
	if causal == nil {
		causal = ParentZeroCausalInputs
	}
	comps := make(map[Key]Computer, len(ports.Computers))
	for k, c := range ports.Computers {
		if _, err := cfg.Registry.Lookup(k); err != nil {
			return nil, err
		}
		if isNilInterfaceValue(c) {
			return nil, metadata.ErrInvalidArgument
		}
		comps[Key{Kind: strings.Clone(k.Kind), Version: k.Version}] = c
	}

	return &RepairManager{
		reg:         cfg.Registry,
		cfg:         cfg,
		ports:       ports,
		computers:   comps,
		causalFn:    causal,
		quarantined: make(map[metadata.DerivedIdentity]QuarantineEvidence),
	}, nil
}

func repairValidateScope(ctx context.Context, scope metadata.Scope) error {
	if ctx == nil || scope.Principal == "" || scope.Session == "" {
		return metadata.ErrInvalidArgument
	}
	return ctx.Err()
}

func repairDeduplicateTargets(targets []model.ChangesetID, max int) ([]model.ChangesetID, error) {
	if len(targets) == 0 || len(targets) > max {
		return nil, metadata.ErrInvalidArgument
	}
	seen := make(map[model.ChangesetID]bool, len(targets))
	out := make([]model.ChangesetID, 0, len(targets))
	for _, id := range targets {
		if id.Validate() != nil {
			return nil, metadata.ErrInvalidArgument
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

// ReadVerified reads one derived output at key for cs, strictly verifying
// quarantine state and stored artifact digest before returning any result.
// It never serves a quarantined or digest-mismatched index as valid.
func (m *RepairManager) ReadVerified(ctx context.Context, scope metadata.Scope, key Key, cs model.ChangesetID) (metadata.DerivedResult, error) {
	if m == nil {
		return metadata.DerivedResult{}, metadata.ErrFailedPrecondition
	}
	if err := repairValidateScope(ctx, scope); err != nil {
		return metadata.DerivedResult{}, err
	}
	if cs.Validate() != nil {
		return metadata.DerivedResult{}, metadata.ErrInvalidArgument
	}
	if _, err := m.reg.Lookup(key); err != nil {
		return metadata.DerivedResult{}, err
	}
	if err := m.ports.Authorizer.AuthorizeRepair(ctx, scope, RepairActionRead, key); err != nil {
		return metadata.DerivedResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return metadata.DerivedResult{}, err
	}

	id := metadata.DerivedIdentity{
		Repository: scope.Repository,
		Changeset:  cs,
		Kind:       strings.Clone(key.Kind),
		Version:    key.Version,
	}
	if ev, q := m.getQuarantined(id); q {
		return metadata.DerivedResult{}, errors.Join(ErrRepairQuarantined, ev.Cause)
	}

	res, err := m.ports.Metadata.GetDerived(ctx, scope, id)
	if err != nil {
		if errors.Is(err, metadata.ErrCorruptData) {
			ev := QuarantineEvidence{
				Identity: id,
				Reason:   "metadata reported quarantined or corrupt derived entry",
				Cause:    err,
			}
			if recErr := m.recordQuarantine(ctx, scope, ev); recErr != nil {
				return metadata.DerivedResult{}, errors.Join(ErrRepairQuarantined, recErr)
			}
			return metadata.DerivedResult{}, errors.Join(ErrRepairQuarantined, err)
		}
		return metadata.DerivedResult{}, err
	}
	if res.Identity != id || res.Value.Validate() != nil {
		ev := QuarantineEvidence{
			Identity:     id,
			StoredResult: res,
			HasStored:    true,
			Reason:       "derived metadata result identity or value syntax mismatch",
			Cause:        ErrRepairDigestMismatch,
		}
		if recErr := m.recordQuarantine(ctx, scope, ev); recErr != nil {
			return metadata.DerivedResult{}, errors.Join(ErrRepairDigestMismatch, recErr)
		}
		return metadata.DerivedResult{}, ErrRepairDigestMismatch
	}
	if err := m.ports.ArtifactVerifier.VerifyArtifact(ctx, scope, res); err != nil {
		if errors.Is(err, metadata.ErrCorruptData) || errors.Is(err, ErrRepairDigestMismatch) ||
			errors.Is(err, ErrTreePage) || errors.Is(err, metadata.ErrNotFound) {
			ev := QuarantineEvidence{
				Identity:     id,
				StoredResult: res,
				HasStored:    true,
				Reason:       "stored derived artifact failed digest or existence verification",
				Cause:        errors.Join(ErrRepairDigestMismatch, err),
			}
			if recErr := m.recordQuarantine(ctx, scope, ev); recErr != nil {
				return metadata.DerivedResult{}, errors.Join(ErrRepairDigestMismatch, err, recErr)
			}
			return metadata.DerivedResult{}, ev.Cause
		}
		return metadata.DerivedResult{}, err
	}
	return res, nil
}

// Inspect scans requested targets (and causal parents when IncludeParents is set)
// in topological parent-first order, verifying authoritative source hashes,
// metadata presence/quarantine, artifact digests, and optional deterministic recompute.
func (m *RepairManager) Inspect(ctx context.Context, scope metadata.Scope, req InspectRequest) (InspectReport, error) {
	if m == nil {
		return InspectReport{}, metadata.ErrFailedPrecondition
	}
	if err := repairValidateScope(ctx, scope); err != nil {
		return InspectReport{}, err
	}
	reg, err := m.reg.Lookup(req.Key)
	if err != nil {
		return InspectReport{}, err
	}
	targets, err := repairDeduplicateTargets(req.Targets, m.cfg.MaxTargets)
	if err != nil {
		return InspectReport{}, err
	}
	if req.VerifyDeterministic {
		if _, ok := m.computers[reg.Key]; !ok {
			return InspectReport{}, ErrUnknownKind
		}
	}
	if err := m.ports.Authorizer.AuthorizeRepair(ctx, scope, RepairActionInspect, reg.Key); err != nil {
		return InspectReport{}, err
	}
	if err := ctx.Err(); err != nil {
		return InspectReport{}, err
	}

	plan, err := m.buildTopologicalPlan(ctx, scope, reg, targets, req.IncludeParents)
	if err != nil {
		return InspectReport{}, err
	}

	report := InspectReport{Key: reg.Key}
	verifiedVals := make(map[metadata.DerivedIdentity]metadata.DerivedResult, len(plan.ordered))
	failedNodes := make(map[metadata.DerivedIdentity]bool)

	for _, node := range plan.ordered {
		if err := ctx.Err(); err != nil {
			return InspectReport{}, err
		}
		report.Checked++
		finding, res, ok, err := m.inspectNode(ctx, scope, node, req.VerifyDeterministic, verifiedVals, failedNodes)
		if err != nil {
			if report.FirstErr == nil {
				report.FirstErr = err
			}
			return report, err
		}
		if ok {
			report.Healthy++
			verifiedVals[node.id] = res
			continue
		}
		failedNodes[node.id] = true
		if len(report.Findings) < m.cfg.MaxFindings {
			report.Findings = append(report.Findings, finding)
		}
		if finding.Issue == RepairIssueDigestMismatch || finding.Issue == RepairIssueMissingArtifact || finding.Issue == RepairIssueQuarantined {
			report.Quarantined++
		}
	}
	return report, nil
}

// Repair detects corrupt/missing derived entries in topological parent-first order
// and rebuilds them from authoritative published changesets without modifying
// source changesets or clearing/serving quarantined digest-mismatched indexes.
func (m *RepairManager) Repair(ctx context.Context, scope metadata.Scope, req RepairRequest) (RepairReport, error) {
	if m == nil {
		return RepairReport{}, metadata.ErrFailedPrecondition
	}
	if err := repairValidateScope(ctx, scope); err != nil {
		return RepairReport{}, err
	}
	if !req.Mode.valid() {
		return RepairReport{}, metadata.ErrInvalidArgument
	}
	srcReg, err := m.reg.Lookup(req.Key)
	if err != nil {
		return RepairReport{}, err
	}
	var hasRepairKey bool
	var repairReg Registration
	if req.RepairKey != (Key{}) {
		if req.RepairKey == req.Key {
			return RepairReport{}, metadata.ErrInvalidArgument
		}
		repairReg, err = m.reg.Lookup(req.RepairKey)
		if err != nil {
			return RepairReport{}, err
		}
		hasRepairKey = true
	}
	targets, err := repairDeduplicateTargets(req.Targets, m.cfg.MaxTargets)
	if err != nil {
		return RepairReport{}, err
	}
	if err := m.ports.Authorizer.AuthorizeRepair(ctx, scope, RepairActionRepair, srcReg.Key); err != nil {
		return RepairReport{}, err
	}
	if hasRepairKey {
		if err := m.ports.Authorizer.AuthorizeRepair(ctx, scope, RepairActionRepair, repairReg.Key); err != nil {
			return RepairReport{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return RepairReport{}, err
	}

	plan, err := m.buildTopologicalPlan(ctx, scope, srcReg, targets, req.IncludeParents)
	if err != nil {
		return RepairReport{}, err
	}

	report := RepairReport{
		Key:       srcReg.Key,
		RepairKey: repairReg.Key,
		Results:   make([]RepairTargetResult, 0, len(plan.ordered)),
	}
	verifiedVals := make(map[metadata.DerivedIdentity]metadata.DerivedResult, len(plan.ordered))
	failedNodes := make(map[metadata.DerivedIdentity]bool)
	_, canRecompute := m.computers[srcReg.Key]

	for _, node := range plan.ordered {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		finding, res, healthy, err := m.inspectNode(ctx, scope, node, canRecompute, verifiedVals, failedNodes)
		if err != nil {
			return report, err
		}
		if healthy {
			verifiedVals[node.id] = res
			if !hasRepairKey {
				report.HealthyCount++
				report.Results = append(report.Results, RepairTargetResult{
					SourceIdentity:  node.id,
					EffectiveResult: res,
					Outcome:         RepairOutcomeHealthy,
					InitialIssue:    RepairIssueNone,
				})
				continue
			}
		} else {
			failedNodes[node.id] = true
			if len(report.Findings) < m.cfg.MaxFindings {
				report.Findings = append(report.Findings, finding)
			}
		}

		// Missing outputs on an unquarantined key can be rebuilt directly at SourceKey
		// when no separate fenced RepairKey is requested and no ancestor is quarantined/corrupt.
		if !healthy && finding.Issue == RepairIssueMissing && !hasRepairKey {
			qAnc, ancErr, checkErr := m.hasUnhealthyQuarantinedAncestor(ctx, scope, node, report.Findings)
			if checkErr != nil {
				return report, checkErr
			}
			if qAnc {
				finding.Issue = RepairIssueQuarantined
				finding.Err = ancErr
			} else {
				evalRes, err := m.rebuildAndVerifySingle(ctx, scope, node.id, req.Mode)
				if err == nil {
					verifiedVals[node.id] = evalRes
					delete(failedNodes, node.id)
					report.RebuiltCount++
					report.Results = append(report.Results, RepairTargetResult{
						SourceIdentity:  node.id,
						EffectiveResult: evalRes,
						Outcome:         RepairOutcomeRebuilt,
						InitialIssue:    RepairIssueMissing,
					})
					continue
				}
				if !errors.Is(err, metadata.ErrCorruptData) && !errors.Is(err, ErrRepairDigestMismatch) && !errors.Is(err, ErrRepairQuarantined) {
					return report, err
				}
				finding.Issue = RepairIssueQuarantined
				finding.Err = err
			}
		}

		// Corrupt, quarantined, or digest-mismatched outputs require fenced repair into
		// RepairKey (preserving immutable source data and existing quarantine evidence).
		if !healthy && (finding.Issue == RepairIssueQuarantined || finding.Issue == RepairIssueDigestMismatch || finding.Issue == RepairIssueMissingArtifact) {
			report.QuarantinedNow++
			if !hasRepairKey {
				report.BlockedCount++
				report.Results = append(report.Results, RepairTargetResult{
					SourceIdentity: node.id,
					Outcome:        RepairOutcomeBlockedQuarantined,
					InitialIssue:   finding.Issue,
				})
				return report, errors.Join(ErrRepairQuarantined, finding.Err)
			}
		}

		if hasRepairKey {
			fencedID := metadata.DerivedIdentity{
				Repository: scope.Repository,
				Changeset:  node.csID,
				Kind:       repairReg.Key.Kind,
				Version:    repairReg.Key.Version,
			}
			fencedRes, err := m.rebuildAndVerifySingle(ctx, scope, fencedID, req.Mode)
			if err != nil {
				return report, err
			}
			if healthy {
				report.HealthyCount++
			} else {
				report.FencedCount++
			}
			report.Results = append(report.Results, RepairTargetResult{
				SourceIdentity:  node.id,
				EffectiveResult: fencedRes,
				Outcome:         RepairOutcomeRebuiltFenced,
				InitialIssue:    finding.Issue,
			})
		}
	}

	return report, nil
}

// Quarantined returns all tracked quarantined identities and their preserved
// evidence snapshots for scope.Repository in deterministic order.
func (m *RepairManager) Quarantined(ctx context.Context, scope metadata.Scope) ([]QuarantineEvidence, error) {
	if m == nil {
		return nil, metadata.ErrFailedPrecondition
	}
	if err := repairValidateScope(ctx, scope); err != nil {
		return nil, err
	}
	if err := m.ports.Authorizer.AuthorizeRepair(ctx, scope, RepairActionRead, Key{}); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]QuarantineEvidence, 0, len(m.quarantined))
	for id, ev := range m.quarantined {
		if id.Repository == scope.Repository {
			out = append(out, ev)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return lessDerivedIdentity(out[i].Identity, out[j].Identity)
	})
	return out, nil
}

type repairPlanNode struct {
	id         metadata.DerivedIdentity
	csID       model.ChangesetID
	reg        Registration
	cs         model.Changeset
	causalIDs  []metadata.DerivedIdentity
	depIDs     []metadata.DerivedIdentity
	allPrereqs []metadata.DerivedIdentity
}

type repairPlan struct {
	ordered []*repairPlanNode
}

func (m *RepairManager) buildTopologicalPlan(
	ctx context.Context,
	scope metadata.Scope,
	reg Registration,
	targets []model.ChangesetID,
	includeParents bool,
) (repairPlan, error) {
	type frame struct {
		id      metadata.DerivedIdentity
		entered bool
	}

	visitState := make(map[metadata.DerivedIdentity]uint8)
	onStack := make(map[metadata.DerivedIdentity]bool)
	nodes := make(map[metadata.DerivedIdentity]*repairPlanNode)
	ordered := make([]*repairPlanNode, 0, len(targets))

	stack := make([]frame, 0, len(targets))
	for i := len(targets) - 1; i >= 0; i-- {
		id := metadata.DerivedIdentity{
			Repository: scope.Repository,
			Changeset:  targets[i],
			Kind:       strings.Clone(reg.Key.Kind),
			Version:    reg.Key.Version,
		}
		if !onStack[id] {
			onStack[id] = true
			stack = append(stack, frame{id: id})
		}
	}

	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return repairPlan{}, err
		}
		top := &stack[len(stack)-1]
		id := top.id
		if visitState[id] == 2 {
			delete(onStack, id)
			stack = stack[:len(stack)-1]
			continue
		}
		if top.entered {
			visitState[id] = 2
			delete(onStack, id)
			stack = stack[:len(stack)-1]
			ordered = append(ordered, nodes[id])
			continue
		}
		if len(nodes) >= MaxEvaluatorNodes {
			return repairPlan{}, metadata.ErrResourceExhausted
		}

		nodeReg, err := m.reg.Lookup(Key{Kind: id.Kind, Version: id.Version})
		if err != nil {
			return repairPlan{}, err
		}
		cs, err := m.ports.Changesets.GetPublishedChangeset(ctx, scope, id.Changeset)
		if err != nil {
			return repairPlan{}, err
		}
		if cs.Validate() != nil || cs.Snapshot().RepoID != scope.Repository {
			return repairPlan{}, ErrRepairCorruptSource
		}
		csHash, hashErr := model.HashChangeset(ctx, cs)
		if hashErr != nil {
			if ctx.Err() != nil {
				return repairPlan{}, ctx.Err()
			}
			return repairPlan{}, ErrRepairCorruptSource
		}
		if csHash != id.Changeset {
			return repairPlan{}, ErrRepairCorruptSource
		}

		depIDs := make([]metadata.DerivedIdentity, len(nodeReg.Dependencies))
		for i, dk := range nodeReg.Dependencies {
			depIDs[i] = metadata.DerivedIdentity{
				Repository: scope.Repository,
				Changeset:  id.Changeset,
				Kind:       dk.Kind,
				Version:    dk.Version,
			}
		}
		causalIDs, err := m.causalFn(ctx, scope, id, cs, nodeReg)
		if err != nil {
			return repairPlan{}, err
		}
		for _, cid := range causalIDs {
			if cid.Validate() != nil || cid.Repository != scope.Repository {
				return repairPlan{}, metadata.ErrInvalidArgument
			}
		}
		allPrereqs := make([]metadata.DerivedIdentity, 0, len(depIDs)+len(causalIDs))
		allPrereqs = append(allPrereqs, depIDs...)
		allPrereqs = append(allPrereqs, causalIDs...)

		nodes[id] = &repairPlanNode{
			id:         id,
			csID:       id.Changeset,
			reg:        nodeReg,
			cs:         cs,
			causalIDs:  causalIDs,
			depIDs:     depIDs,
			allPrereqs: allPrereqs,
		}
		visitState[id] = 1
		top.entered = true

		if includeParents {
			for i := len(allPrereqs) - 1; i >= 0; i-- {
				prereq := allPrereqs[i]
				switch visitState[prereq] {
				case 1:
					return repairPlan{}, ErrDependencyCycle
				case 0:
					if !onStack[prereq] {
						onStack[prereq] = true
						stack = append(stack, frame{id: prereq})
					}
				}
			}
		}
	}

	return repairPlan{ordered: ordered}, nil
}

func (m *RepairManager) inspectNode(
	ctx context.Context,
	scope metadata.Scope,
	node *repairPlanNode,
	verifyDeterministic bool,
	verifiedVals map[metadata.DerivedIdentity]metadata.DerivedResult,
	failedNodes map[metadata.DerivedIdentity]bool,
) (RepairFinding, metadata.DerivedResult, bool, error) {
	if ev, q := m.getQuarantined(node.id); q {
		return RepairFinding{
			Identity:  node.id,
			Issue:     RepairIssueQuarantined,
			HasStored: ev.HasStored,
			StoredValue: func() metadata.DerivedValueID {
				if ev.HasStored {
					return ev.StoredResult.Value
				}
				return metadata.DerivedValueID{}
			}(),
			Err: errors.Join(ErrRepairQuarantined, ev.Cause),
		}, metadata.DerivedResult{}, false, nil
	}

	res, err := m.ports.Metadata.GetDerived(ctx, scope, node.id)
	if err != nil {
		if errors.Is(err, metadata.ErrNotFound) {
			return RepairFinding{
				Identity: node.id,
				Issue:    RepairIssueMissing,
				Err:      err,
			}, metadata.DerivedResult{}, false, nil
		}
		if errors.Is(err, metadata.ErrCorruptData) {
			ev := QuarantineEvidence{
				Identity: node.id,
				Reason:   "metadata GetDerived returned ErrCorruptData",
				Cause:    err,
			}
			if recErr := m.recordQuarantine(ctx, scope, ev); recErr != nil {
				return RepairFinding{}, metadata.DerivedResult{}, false, recErr
			}
			return RepairFinding{
				Identity: node.id,
				Issue:    RepairIssueQuarantined,
				Err:      errors.Join(ErrRepairQuarantined, err),
			}, metadata.DerivedResult{}, false, nil
		}
		return RepairFinding{}, metadata.DerivedResult{}, false, err
	}

	if res.Identity != node.id || res.Value.Validate() != nil {
		ev := QuarantineEvidence{
			Identity:     node.id,
			StoredResult: res,
			HasStored:    true,
			Reason:       "derived result identity or value syntax mismatch",
			Cause:        ErrRepairDigestMismatch,
		}
		if recErr := m.recordQuarantine(ctx, scope, ev); recErr != nil {
			return RepairFinding{}, metadata.DerivedResult{}, false, recErr
		}
		return RepairFinding{
			Identity:    node.id,
			Issue:       RepairIssueDigestMismatch,
			StoredValue: res.Value,
			HasStored:   true,
			Err:         ErrRepairDigestMismatch,
		}, metadata.DerivedResult{}, false, nil
	}

	if err := m.ports.ArtifactVerifier.VerifyArtifact(ctx, scope, res); err != nil {
		issue := RepairIssueDigestMismatch
		if errors.Is(err, metadata.ErrNotFound) {
			issue = RepairIssueMissingArtifact
		} else if !errors.Is(err, metadata.ErrCorruptData) && !errors.Is(err, ErrRepairDigestMismatch) &&
			!errors.Is(err, ErrTreePage) {
			return RepairFinding{}, metadata.DerivedResult{}, false, err
		}
		ev := QuarantineEvidence{
			Identity:     node.id,
			StoredResult: res,
			HasStored:    true,
			Reason:       "artifact digest or presence check failed",
			Cause:        err,
		}
		if recErr := m.recordQuarantine(ctx, scope, ev); recErr != nil {
			return RepairFinding{}, metadata.DerivedResult{}, false, recErr
		}
		return RepairFinding{
			Identity:    node.id,
			Issue:       issue,
			StoredValue: res.Value,
			HasStored:   true,
			Err:         err,
		}, metadata.DerivedResult{}, false, nil
	}

	if verifyDeterministic {
		if comp, ok := m.computers[node.reg.Key]; ok {
			depRes, depErr, okDeps, transientDepErr := m.collectResults(ctx, scope, node.depIDs, verifiedVals, failedNodes)
			if transientDepErr != nil {
				return RepairFinding{}, metadata.DerivedResult{}, false, transientDepErr
			}
			causalRes, causalErr, okCausal, transientCausalErr := m.collectResults(ctx, scope, node.causalIDs, verifiedVals, failedNodes)
			if transientCausalErr != nil {
				return RepairFinding{}, metadata.DerivedResult{}, false, transientCausalErr
			}
			if !okDeps || !okCausal {
				prereqErr := depErr
				if prereqErr == nil {
					prereqErr = causalErr
				}
				issue := RepairIssueMissingArtifact
				if errors.Is(prereqErr, metadata.ErrCorruptData) || errors.Is(prereqErr, ErrRepairQuarantined) || errors.Is(prereqErr, ErrRepairDigestMismatch) {
					issue = RepairIssueQuarantined
				}
				return RepairFinding{
					Identity:    node.id,
					Issue:       issue,
					StoredValue: res.Value,
					HasStored:   true,
					Err:         prereqErr,
				}, metadata.DerivedResult{}, false, nil
			}
			out, err := comp.Compute(ctx, NodeInput{
				Scope:         scope,
				Identity:      node.id,
				Registration:  clone(node.reg),
				Changeset:     node.cs,
				DepResults:    depRes,
				CausalResults: causalRes,
			})
			if err != nil {
				return RepairFinding{}, metadata.DerivedResult{}, false, err
			}
			if out.Value != res.Value {
				ev := QuarantineEvidence{
					Identity:      node.id,
					StoredResult:  res,
					HasStored:     true,
					ExpectedValue: out.Value,
					HasExpected:   true,
					Reason:        "stored derived digest disagrees with deterministic authoritative recomputation",
					Cause:         ErrRepairDigestMismatch,
				}
				if recErr := m.recordQuarantine(ctx, scope, ev); recErr != nil {
					return RepairFinding{}, metadata.DerivedResult{}, false, recErr
				}
				return RepairFinding{
					Identity:      node.id,
					Issue:         RepairIssueDigestMismatch,
					StoredValue:   res.Value,
					HasStored:     true,
					ExpectedValue: out.Value,
					HasExpected:   true,
					Err:           ErrRepairDigestMismatch,
				}, metadata.DerivedResult{}, false, nil
			}
		}
	}

	return RepairFinding{}, res, true, nil
}

// verifyStoredPrerequisite reads and artifact-verifies one prerequisite identity.
// Missing entries return found=false with corruptErr=metadata.ErrNotFound; corrupt
// or digest-mismatched entries are quarantined and return corruptErr != nil.
func (m *RepairManager) verifyStoredPrerequisite(
	ctx context.Context,
	scope metadata.Scope,
	id metadata.DerivedIdentity,
) (res metadata.DerivedResult, found bool, corruptErr error, transientErr error) {
	r, err := m.ports.Metadata.GetDerived(ctx, scope, id)
	if err != nil {
		if errors.Is(err, metadata.ErrNotFound) {
			return metadata.DerivedResult{}, false, err, nil
		}
		if errors.Is(err, metadata.ErrCorruptData) {
			ev := QuarantineEvidence{
				Identity: id,
				Reason:   "prerequisite derived mapping reported ErrCorruptData",
				Cause:    err,
			}
			if recErr := m.recordQuarantine(ctx, scope, ev); recErr != nil {
				return metadata.DerivedResult{}, false, nil, recErr
			}
			return metadata.DerivedResult{}, false, errors.Join(ErrRepairQuarantined, err), nil
		}
		return metadata.DerivedResult{}, false, nil, err
	}
	if r.Identity != id || r.Value.Validate() != nil {
		ev := QuarantineEvidence{
			Identity:     id,
			StoredResult: r,
			HasStored:    true,
			Reason:       "prerequisite derived result identity or value syntax mismatch",
			Cause:        ErrRepairDigestMismatch,
		}
		if recErr := m.recordQuarantine(ctx, scope, ev); recErr != nil {
			return metadata.DerivedResult{}, false, nil, recErr
		}
		return metadata.DerivedResult{}, false, ErrRepairDigestMismatch, nil
	}
	if err := m.ports.ArtifactVerifier.VerifyArtifact(ctx, scope, r); err != nil {
		if errors.Is(err, metadata.ErrCorruptData) || errors.Is(err, ErrRepairDigestMismatch) ||
			errors.Is(err, ErrTreePage) || errors.Is(err, metadata.ErrNotFound) {
			ev := QuarantineEvidence{
				Identity:     id,
				StoredResult: r,
				HasStored:    true,
				Reason:       "prerequisite derived artifact failed verification",
				Cause:        errors.Join(ErrRepairDigestMismatch, err),
			}
			if recErr := m.recordQuarantine(ctx, scope, ev); recErr != nil {
				return metadata.DerivedResult{}, false, nil, recErr
			}
			return metadata.DerivedResult{}, false, ev.Cause, nil
		}
		return metadata.DerivedResult{}, false, nil, err
	}
	return r, true, nil, nil
}

func (m *RepairManager) collectResults(
	ctx context.Context,
	scope metadata.Scope,
	ids []metadata.DerivedIdentity,
	verifiedVals map[metadata.DerivedIdentity]metadata.DerivedResult,
	failedNodes map[metadata.DerivedIdentity]bool,
) ([]metadata.DerivedResult, error, bool, error) {
	if len(ids) == 0 {
		return nil, nil, true, nil
	}
	out := make([]metadata.DerivedResult, len(ids))
	for i, id := range ids {
		if failedNodes[id] {
			return nil, ErrRepairQuarantined, false, nil
		}
		if ev, q := m.getQuarantined(id); q {
			return nil, errors.Join(ErrRepairQuarantined, ev.Cause), false, nil
		}
		if r, ok := verifiedVals[id]; ok {
			out[i] = r
			continue
		}
		r, found, corruptErr, transientErr := m.verifyStoredPrerequisite(ctx, scope, id)
		if transientErr != nil {
			return nil, nil, false, transientErr
		}
		if !found {
			return nil, corruptErr, false, nil
		}
		verifiedVals[id] = r
		out[i] = r
	}
	return out, nil, true, nil
}

func (m *RepairManager) hasUnhealthyQuarantinedAncestor(
	ctx context.Context,
	scope metadata.Scope,
	node *repairPlanNode,
	findings []RepairFinding,
) (bool, error, error) {
	for _, prereq := range node.allPrereqs {
		if ev, q := m.getQuarantined(prereq); q {
			return true, errors.Join(ErrRepairQuarantined, ev.Cause), nil
		}
		for _, f := range findings {
			if f.Identity == prereq && (f.Issue == RepairIssueQuarantined || f.Issue == RepairIssueDigestMismatch || f.Issue == RepairIssueMissingArtifact) {
				return true, f.Err, nil
			}
		}
		_, _, corruptErr, transientErr := m.verifyStoredPrerequisite(ctx, scope, prereq)
		if transientErr != nil {
			return false, nil, transientErr
		}
		if corruptErr != nil && !errors.Is(corruptErr, metadata.ErrNotFound) {
			return true, corruptErr, nil
		}
	}
	return false, nil, nil
}

func (m *RepairManager) rebuildAndVerifySingle(
	ctx context.Context,
	scope metadata.Scope,
	id metadata.DerivedIdentity,
	mode ScheduleMode,
) (metadata.DerivedResult, error) {
	res, _, err := m.ports.Evaluator.Evaluate(ctx, scope, id, mode)
	if err != nil {
		return metadata.DerivedResult{}, err
	}
	if res.Identity != id || res.Value.Validate() != nil {
		return metadata.DerivedResult{}, ErrRepairDigestMismatch
	}
	if err := m.ports.ArtifactVerifier.VerifyArtifact(ctx, scope, res); err != nil {
		ev := QuarantineEvidence{
			Identity:     id,
			StoredResult: res,
			HasStored:    true,
			Reason:       "rebuilt artifact failed post-publish digest verification",
			Cause:        errors.Join(ErrRepairDigestMismatch, err),
		}
		if recErr := m.recordQuarantine(ctx, scope, ev); recErr != nil {
			return metadata.DerivedResult{}, errors.Join(ev.Cause, recErr)
		}
		return metadata.DerivedResult{}, ev.Cause
	}
	return res, nil
}

func (m *RepairManager) getQuarantined(id metadata.DerivedIdentity) (QuarantineEvidence, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ev, ok := m.quarantined[id]
	return ev, ok
}

func (m *RepairManager) recordQuarantine(ctx context.Context, scope metadata.Scope, ev QuarantineEvidence) error {
	if !isNilInterfaceValue(m.ports.QuarantineSink) {
		if err := m.ports.QuarantineSink.RecordQuarantine(ctx, scope, ev); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.quarantined[ev.Identity]; exists {
		return nil
	}
	for len(m.quarantined) >= m.cfg.MaxTracked && len(m.qRing) > 0 {
		oldest := m.qRing[0]
		m.qRing = m.qRing[1:]
		delete(m.quarantined, oldest)
	}
	m.quarantined[ev.Identity] = ev
	m.qRing = append(m.qRing, ev.Identity)
	return nil
}
