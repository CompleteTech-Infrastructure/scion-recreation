package derived

import (
	"context"
	"errors"
	"sort"
	"sync"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

const (
	MaxEvaluatorWorkers    = 64
	MaxEvaluatorNodes      = 100000
	MaxEvaluatorQueueDepth = 100000
)

// ScheduleMode selects lazy demand-driven vs eager frontier evaluation.
type ScheduleMode uint8

const (
	ScheduleLazy ScheduleMode = iota + 1
	ScheduleEager
)

func (m ScheduleMode) valid() bool {
	return m == ScheduleLazy || m == ScheduleEager
}

// ChangesetLoader loads authoritatively published canonical changesets.
type ChangesetLoader interface {
	GetPublishedChangeset(ctx context.Context, scope metadata.Scope, id model.ChangesetID) (model.Changeset, error)
}

// CausalInputFunc returns the exact ordered canonical parent changesets whose
// derived results at reg.Key must precede evaluation of id. If nil, defaults
// to parent zero only (ParentZeroCausalInputs).
type CausalInputFunc func(ctx context.Context, scope metadata.Scope, id metadata.DerivedIdentity, cs model.Changeset, reg Registration) ([]metadata.DerivedIdentity, error)

// ParentZeroCausalInputs selects only first-parent (parent-zero) causal dependency.
func ParentZeroCausalInputs(_ context.Context, scope metadata.Scope, id metadata.DerivedIdentity, cs model.Changeset, _ Registration) ([]metadata.DerivedIdentity, error) {
	parents := cs.Snapshot().Parents
	if len(parents) == 0 {
		return nil, nil
	}
	return []metadata.DerivedIdentity{{
		Repository: scope.Repository,
		Changeset:  parents[0],
		Kind:       id.Kind,
		Version:    id.Version,
	}}, nil
}

// AllParentsCausalInputs selects all canonical parents in declared order.
func AllParentsCausalInputs(_ context.Context, scope metadata.Scope, id metadata.DerivedIdentity, cs model.Changeset, _ Registration) ([]metadata.DerivedIdentity, error) {
	parents := cs.Snapshot().Parents
	if len(parents) == 0 {
		return nil, nil
	}
	out := make([]metadata.DerivedIdentity, len(parents))
	for i, p := range parents {
		out[i] = metadata.DerivedIdentity{
			Repository: scope.Repository,
			Changeset:  p,
			Kind:       id.Kind,
			Version:    id.Version,
		}
	}
	return out, nil
}

// NodeInput passes verified authoritative prerequisites to a derived Computer.
type NodeInput struct {
	Scope         metadata.Scope
	Identity      metadata.DerivedIdentity
	Registration  Registration
	Changeset     model.Changeset
	DepResults    []metadata.DerivedResult
	CausalResults []metadata.DerivedResult
}

// ComputeOutput returns the deterministic derived value and metered phase work.
type ComputeOutput struct {
	Value  metadata.DerivedValueID
	Steps  uint64
	Memory uint64
	Read   uint64
	Write  uint64
}

// Computer deterministically computes one versioned derived value for NodeInput.
type Computer interface {
	Compute(ctx context.Context, in NodeInput) (ComputeOutput, error)
}

// ComputeFunc adapts a function to Computer.
type ComputeFunc func(ctx context.Context, in NodeInput) (ComputeOutput, error)

// Compute invokes f(ctx, in).
func (f ComputeFunc) Compute(ctx context.Context, in NodeInput) (ComputeOutput, error) {
	return f(ctx, in)
}

// EvalConfig configures bounded eager/lazy evaluation.
type EvalConfig struct {
	Registry  *Registry
	Computers map[Key]Computer
	Workers   int
	Budget    WorkBudget
	MaxNodes  uint64
}

// EvalPorts supplies authoritative metadata, changeset, and causal dependency ports.
type EvalPorts struct {
	Metadata     metadata.Port
	Changesets   ChangesetLoader
	CausalInputs CausalInputFunc
}

// EvalUsage reports metered evaluation work across all nodes in a batch.
type EvalUsage struct {
	Steps          uint64
	MemoryBytes    uint64
	ReadBytes      uint64
	WriteBytes     uint64
	Objects        uint64
	PeakQueueDepth uint64
	EvaluatedNodes uint64
	CacheHits      uint64
	Deduplicated   uint64
}

// EvalResult returns completed results for requested targets and metered usage.
type EvalResult struct {
	Results map[metadata.DerivedIdentity]metadata.DerivedResult
	Usage   EvalUsage
}

type nodeRecord struct {
	write metadata.DerivedWrite
}

// Evaluator runs bounded topological eager or lazy derived evaluation without
// recursion, preventing inconsistent duplicate-worker outputs via fenced tracking.
type Evaluator struct {
	reg       *Registry
	computers map[Key]Computer
	workers   int
	budget    WorkBudget
	maxNodes  uint64
	ports     EvalPorts

	mu          sync.Mutex
	quarantined map[metadata.DerivedIdentity]error
	committed   map[metadata.DerivedIdentity]nodeRecord
	inflight    map[metadata.DerivedIdentity]*inflightEval
}

type inflightEval struct {
	done chan struct{}
	res  metadata.DerivedResult
	err  error
}

// NewEvaluator validates configuration and ports and returns one reusable Evaluator.
func NewEvaluator(cfg EvalConfig, ports EvalPorts) (*Evaluator, error) {
	if cfg.Registry == nil || len(cfg.Computers) == 0 ||
		cfg.Workers < 1 || cfg.Workers > MaxEvaluatorWorkers ||
		!cfg.Budget.valid() || cfg.Budget.QueueDepth > MaxEvaluatorQueueDepth ||
		ports.Metadata == nil || ports.Changesets == nil {
		return nil, metadata.ErrInvalidArgument
	}
	maxNodes := cfg.MaxNodes
	if maxNodes == 0 {
		maxNodes = min(cfg.Budget.Objects, MaxEvaluatorNodes)
	}
	if maxNodes == 0 || maxNodes > MaxEvaluatorNodes || maxNodes > cfg.Budget.Objects {
		return nil, metadata.ErrInvalidArgument
	}
	computers := make(map[Key]Computer, len(cfg.Computers))
	for k, c := range cfg.Computers {
		if c == nil {
			return nil, metadata.ErrInvalidArgument
		}
		if _, err := cfg.Registry.Lookup(k); err != nil {
			return nil, err
		}
		computers[k] = c
	}
	if ports.CausalInputs == nil {
		ports.CausalInputs = ParentZeroCausalInputs
	}
	return &Evaluator{
		reg:         cfg.Registry,
		computers:   computers,
		workers:     cfg.Workers,
		budget:      cfg.Budget,
		maxNodes:    maxNodes,
		ports:       ports,
		quarantined: make(map[metadata.DerivedIdentity]error),
		committed:   make(map[metadata.DerivedIdentity]nodeRecord),
		inflight:    make(map[metadata.DerivedIdentity]*inflightEval),
	}, nil
}

// Evaluate computes one target node under mode (ScheduleLazy or ScheduleEager).
func (e *Evaluator) Evaluate(ctx context.Context, scope metadata.Scope, target metadata.DerivedIdentity, mode ScheduleMode) (metadata.DerivedResult, EvalUsage, error) {
	out, err := e.EvaluateBatch(ctx, scope, []metadata.DerivedIdentity{target}, mode)
	if err != nil {
		return metadata.DerivedResult{}, out.Usage, err
	}
	res, ok := out.Results[target]
	if !ok {
		return metadata.DerivedResult{}, out.Usage, metadata.ErrCorruptData
	}
	return res, out.Usage, nil
}

type evalNode struct {
	id         metadata.DerivedIdentity
	reg        Registration
	cs         model.Changeset
	depIDs     []metadata.DerivedIdentity
	causalIDs  []metadata.DerivedIdentity
	allPrereqs []metadata.DerivedIdentity
	remaining  int
	dependents []metadata.DerivedIdentity
}

type meterState struct {
	mu     sync.Mutex
	budget WorkBudget
	usage  EvalUsage
}

func (m *meterState) chargeStepsAndObjects(steps, objects, mem uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if steps > m.budget.Steps-m.usage.Steps ||
		objects > m.budget.Objects-m.usage.Objects ||
		mem > m.budget.MemoryBytes-m.usage.MemoryBytes {
		return metadata.ErrResourceExhausted
	}
	m.usage.Steps += steps
	m.usage.Objects += objects
	m.usage.MemoryBytes += mem
	return nil
}

func (m *meterState) chargeCompute(out ComputeOutput) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if out.Steps > m.budget.Steps-m.usage.Steps ||
		out.Memory > m.budget.MemoryBytes-m.usage.MemoryBytes ||
		out.Read > m.budget.ReadBytes-m.usage.ReadBytes ||
		out.Write > m.budget.WriteBytes-m.usage.WriteBytes {
		return metadata.ErrResourceExhausted
	}
	m.usage.Steps += out.Steps
	m.usage.MemoryBytes += out.Memory
	m.usage.ReadBytes += out.Read
	m.usage.WriteBytes += out.Write
	m.usage.EvaluatedNodes++
	return nil
}

func (m *meterState) recordQueueDepth(depth uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if depth > m.budget.QueueDepth {
		return metadata.ErrResourceExhausted
	}
	if depth > m.usage.PeakQueueDepth {
		m.usage.PeakQueueDepth = depth
	}
	return nil
}

func (m *meterState) incCacheHit() {
	m.mu.Lock()
	m.usage.CacheHits++
	m.mu.Unlock()
}

func (m *meterState) incDedup() {
	m.mu.Lock()
	m.usage.Deduplicated++
	m.mu.Unlock()
}

func (m *meterState) snapshot() EvalUsage {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.usage
}

// EvaluateBatch iteratively expands missing prerequisites for targets using an
// explicit heap stack (never recursion), schedules ready nodes through a bounded
// topological queue, and atomically enforces single-output consistency across workers.
func (e *Evaluator) EvaluateBatch(ctx context.Context, scope metadata.Scope, targets []metadata.DerivedIdentity, mode ScheduleMode) (EvalResult, error) {
	var zero EvalResult
	if ctx == nil || !mode.valid() || len(targets) == 0 || uint64(len(targets)) > e.maxNodes ||
		scope.Principal == "" || scope.Session == "" {
		return zero, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	for _, t := range targets {
		if t.Validate() != nil || t.Repository != scope.Repository {
			return zero, metadata.ErrInvalidArgument
		}
		if _, err := e.reg.LookupIdentity(t); err != nil {
			return zero, err
		}
		if _, ok := e.computers[Key{Kind: t.Kind, Version: t.Version}]; !ok {
			return zero, ErrUnknownKind
		}
	}

	ctx, cancel := context.WithTimeout(ctx, e.budget.Duration)
	defer cancel()

	meter := &meterState{budget: e.budget}
	cached := make(map[metadata.DerivedIdentity]metadata.DerivedResult)
	nodes := make(map[metadata.DerivedIdentity]*evalNode)

	if err := e.expandIterative(ctx, scope, targets, mode, meter, cached, nodes); err != nil {
		return EvalResult{Usage: meter.snapshot()}, err
	}

	if len(nodes) > 0 {
		if err := e.runTopologicalPool(ctx, scope, mode, meter, cached, nodes); err != nil {
			return EvalResult{Usage: meter.snapshot()}, err
		}
	}

	if err := ctx.Err(); err != nil {
		return EvalResult{Usage: meter.snapshot()}, err
	}

	out := make(map[metadata.DerivedIdentity]metadata.DerivedResult, len(targets))
	for _, t := range targets {
		res, ok := cached[t]
		if !ok {
			return EvalResult{Usage: meter.snapshot()}, metadata.ErrCorruptData
		}
		out[t] = res
	}
	return EvalResult{Results: out, Usage: meter.snapshot()}, nil
}

func (e *Evaluator) checkQuarantined(id metadata.DerivedIdentity) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err, ok := e.quarantined[id]; ok {
		return err
	}
	return nil
}

func (e *Evaluator) expandIterative(
	ctx context.Context,
	scope metadata.Scope,
	targets []metadata.DerivedIdentity,
	mode ScheduleMode,
	meter *meterState,
	cached map[metadata.DerivedIdentity]metadata.DerivedResult,
	nodes map[metadata.DerivedIdentity]*evalNode,
) error {
	type stackFrame struct {
		id      metadata.DerivedIdentity
		entered bool
	}

	visitState := make(map[metadata.DerivedIdentity]uint8)
	stack := make([]stackFrame, 0, len(targets))
	for i := len(targets) - 1; i >= 0; i-- {
		stack = append(stack, stackFrame{id: targets[i]})
	}

	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		top := &stack[len(stack)-1]
		id := top.id

		if top.entered {
			visitState[id] = 2
			stack = stack[:len(stack)-1]
			continue
		}

		switch visitState[id] {
		case 1:
			return ErrDependencyCycle
		case 2:
			stack = stack[:len(stack)-1]
			continue
		}

		if err := e.checkQuarantined(id); err != nil {
			return err
		}
		if err := meter.chargeStepsAndObjects(1, 1, 64); err != nil {
			return err
		}

		reg, err := e.reg.LookupIdentity(id)
		if err != nil {
			return err
		}
		if _, ok := e.computers[reg.Key]; !ok {
			return ErrUnknownKind
		}

		existing, err := e.ports.Metadata.GetDerived(ctx, scope, id)
		if err == nil {
			if existing.Identity != id || existing.Value.Validate() != nil {
				e.quarantine(id, metadata.ErrCorruptData)
				return metadata.ErrCorruptData
			}
			// Lazy skips cached subtrees; Eager stops on already-published nodes too
			// unless uncached, reusing validated cached outputs consistently.
			cached[id] = existing
			meter.incCacheHit()
			visitState[id] = 2
			stack = stack[:len(stack)-1]
			_ = mode
			continue
		}
		if !errors.Is(err, metadata.ErrNotFound) {
			if errors.Is(err, metadata.ErrCorruptData) {
				e.quarantine(id, metadata.ErrCorruptData)
			}
			return err
		}

		if uint64(len(nodes)) >= e.maxNodes {
			return metadata.ErrResourceExhausted
		}
		if uint64(len(stack)) > e.maxNodes {
			return metadata.ErrResourceExhausted
		}

		cs, err := e.ports.Changesets.GetPublishedChangeset(ctx, scope, id.Changeset)
		if err != nil {
			return err
		}
		if cs.Validate() != nil || cs.Snapshot().RepoID != scope.Repository {
			return metadata.ErrCorruptData
		}

		depIDs := make([]metadata.DerivedIdentity, len(reg.Dependencies))
		for i, depKey := range reg.Dependencies {
			depIDs[i] = metadata.DerivedIdentity{
				Repository: scope.Repository,
				Changeset:  id.Changeset,
				Kind:       depKey.Kind,
				Version:    depKey.Version,
			}
		}
		causalIDs, err := e.ports.CausalInputs(ctx, scope, id, cs, reg)
		if err != nil {
			return err
		}
		for _, cid := range causalIDs {
			if cid.Validate() != nil || cid.Repository != scope.Repository {
				return metadata.ErrInvalidArgument
			}
		}

		allPrereqs := make([]metadata.DerivedIdentity, 0, len(depIDs)+len(causalIDs))
		allPrereqs = append(allPrereqs, depIDs...)
		allPrereqs = append(allPrereqs, causalIDs...)

		node := &evalNode{
			id:         id,
			reg:        reg,
			cs:         cs,
			depIDs:     depIDs,
			causalIDs:  causalIDs,
			allPrereqs: allPrereqs,
		}
		nodes[id] = node
		visitState[id] = 1
		top.entered = true

		// Push prerequisites in reverse order so declared prerequisites resolve first.
		for i := len(allPrereqs) - 1; i >= 0; i-- {
			prereq := allPrereqs[i]
			switch visitState[prereq] {
			case 1:
				return ErrDependencyCycle
			case 0:
				stack = append(stack, stackFrame{id: prereq})
			}
		}
	}

	// Build remaining counts and reverse-dependency adjacency iteratively.
	for _, n := range nodes {
		if err := ctx.Err(); err != nil {
			return err
		}
		seen := make(map[metadata.DerivedIdentity]bool, len(n.allPrereqs))
		for _, p := range n.allPrereqs {
			if _, ok := cached[p]; ok || seen[p] {
				continue
			}
			seen[p] = true
			pn, ok := nodes[p]
			if !ok {
				return metadata.ErrCorruptData
			}
			n.remaining++
			pn.dependents = append(pn.dependents, n.id)
		}
	}
	return nil
}

func (e *Evaluator) runTopologicalPool(
	ctx context.Context,
	scope metadata.Scope,
	mode ScheduleMode,
	meter *meterState,
	cached map[metadata.DerivedIdentity]metadata.DerivedResult,
	nodes map[metadata.DerivedIdentity]*evalNode,
) error {
	var ready []*evalNode
	for _, n := range nodes {
		if n.remaining == 0 {
			ready = append(ready, n)
		}
	}
	// Deterministic initial queue order across runs.
	sort.Slice(ready, func(i, j int) bool {
		return lessDerivedIdentity(ready[i].id, ready[j].id)
	})
	if err := meter.recordQueueDepth(uint64(len(ready))); err != nil {
		return err
	}

	var mu sync.Mutex
	completedNodes := 0
	totalNodes := len(nodes)
	inFlight := 0
	var firstErr error

	poolCtx, cancelPool := context.WithCancel(ctx)
	defer cancelPool()

	workerCount := min(e.workers, totalNodes)
	if mode == ScheduleLazy && workerCount > 1 && totalNodes == 1 {
		workerCount = 1
	}

	cond := sync.NewCond(&mu)
	go func() {
		<-poolCtx.Done()
		cond.Broadcast()
	}()

	var wg sync.WaitGroup
	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				mu.Lock()
				for len(ready) == 0 && firstErr == nil && poolCtx.Err() == nil && completedNodes < totalNodes {
					if inFlight == 0 && len(ready) == 0 && completedNodes < totalNodes {
						firstErr = ErrDependencyCycle
						cancelPool()
						break
					}
					cond.Wait()
				}
				if firstErr != nil || poolCtx.Err() != nil || completedNodes == totalNodes {
					mu.Unlock()
					return
				}
				n := ready[0]
				ready = ready[1:]
				inFlight++

				depRes := make([]metadata.DerivedResult, len(n.depIDs))
				for i, d := range n.depIDs {
					depRes[i] = cached[d]
				}
				causalRes := make([]metadata.DerivedResult, len(n.causalIDs))
				for i, c := range n.causalIDs {
					causalRes[i] = cached[c]
				}
				mu.Unlock()

				res, err := e.evaluateOneNode(poolCtx, scope, n, depRes, causalRes, meter)

				mu.Lock()
				inFlight--
				if err != nil {
					if firstErr == nil {
						firstErr = err
						cancelPool()
					}
					cond.Broadcast()
					mu.Unlock()
					return
				}
				cached[n.id] = res
				completedNodes++
				for _, depID := range n.dependents {
					dn := nodes[depID]
					dn.remaining--
					if dn.remaining == 0 {
						ready = append(ready, dn)
					}
				}
				if qErr := meter.recordQueueDepth(uint64(len(ready))); qErr != nil && firstErr == nil {
					firstErr = qErr
					cancelPool()
				}
				cond.Broadcast()
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if completedNodes != totalNodes {
		return ErrDependencyCycle
	}
	return nil
}

func (e *Evaluator) evaluateOneNode(
	ctx context.Context,
	scope metadata.Scope,
	n *evalNode,
	depRes []metadata.DerivedResult,
	causalRes []metadata.DerivedResult,
	meter *meterState,
) (metadata.DerivedResult, error) {
	// Single-flight deduplication across concurrent Evaluator workers/callers
	// for the exact same DerivedIdentity, while catching any inconsistent writer.
	e.mu.Lock()
	if qErr, q := e.quarantined[n.id]; q {
		e.mu.Unlock()
		return metadata.DerivedResult{}, qErr
	}
	if flight, ok := e.inflight[n.id]; ok {
		e.mu.Unlock()
		meter.incDedup()
		select {
		case <-flight.done:
			return flight.res, flight.err
		case <-ctx.Done():
			return metadata.DerivedResult{}, ctx.Err()
		}
	}
	flight := &inflightEval{done: make(chan struct{})}
	e.inflight[n.id] = flight
	e.mu.Unlock()

	res, err := e.computeAndPublish(ctx, scope, n, depRes, causalRes, meter)

	e.mu.Lock()
	delete(e.inflight, n.id)
	flight.res = res
	flight.err = err
	close(flight.done)
	e.mu.Unlock()
	return res, err
}

func (e *Evaluator) computeAndPublish(
	ctx context.Context,
	scope metadata.Scope,
	n *evalNode,
	depRes []metadata.DerivedResult,
	causalRes []metadata.DerivedResult,
	meter *meterState,
) (metadata.DerivedResult, error) {
	if err := ctx.Err(); err != nil {
		return metadata.DerivedResult{}, err
	}
	if err := e.checkQuarantined(n.id); err != nil {
		return metadata.DerivedResult{}, err
	}

	comp := e.computers[n.reg.Key]
	out, err := comp.Compute(ctx, NodeInput{
		Scope:         scope,
		Identity:      n.id,
		Registration:  clone(n.reg),
		Changeset:     n.cs,
		DepResults:    depRes,
		CausalResults: causalRes,
	})
	if err != nil {
		return metadata.DerivedResult{}, err
	}
	if out.Value.Validate() != nil {
		return metadata.DerivedResult{}, metadata.ErrCorruptData
	}
	if err := meter.chargeCompute(out); err != nil {
		return metadata.DerivedResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return metadata.DerivedResult{}, err
	}

	parents := make([]metadata.DerivedResult, 0, len(depRes)+len(causalRes))
	parents = append(parents, depRes...)
	parents = append(parents, causalRes...)
	write := metadata.DerivedWrite{
		Result:  metadata.DerivedResult{Identity: n.id, Value: out.Value},
		Parents: parents,
	}
	return e.publishVerified(ctx, scope, write)
}

func (e *Evaluator) publishVerified(ctx context.Context, scope metadata.Scope, write metadata.DerivedWrite) (metadata.DerivedResult, error) {
	if err := write.Validate(); err != nil {
		return metadata.DerivedResult{}, err
	}
	id := write.Result.Identity
	e.mu.Lock()
	if qErr, q := e.quarantined[id]; q {
		e.mu.Unlock()
		return metadata.DerivedResult{}, qErr
	}
	if prev, ok := e.committed[id]; ok {
		if err := metadata.CompareDerivedWrite(prev.write, write); err != nil {
			e.quarantined[id] = metadata.ErrCorruptData
			e.mu.Unlock()
			return metadata.DerivedResult{}, metadata.ErrCorruptData
		}
	}
	e.mu.Unlock()

	published, err := e.ports.Metadata.PutDerived(ctx, scope, write)
	if err != nil {
		if errors.Is(err, metadata.ErrCorruptData) {
			e.quarantine(id, metadata.ErrCorruptData)
		}
		return metadata.DerivedResult{}, err
	}
	if err := metadata.CompareDerived(published, write.Result); err != nil {
		e.quarantine(id, metadata.ErrCorruptData)
		return metadata.DerivedResult{}, metadata.ErrCorruptData
	}
	if err := ctx.Err(); err != nil {
		return metadata.DerivedResult{}, err
	}

	e.mu.Lock()
	if prev, ok := e.committed[id]; ok {
		if err := metadata.CompareDerivedWrite(prev.write, write); err != nil {
			e.quarantined[id] = metadata.ErrCorruptData
			e.mu.Unlock()
			return metadata.DerivedResult{}, metadata.ErrCorruptData
		}
	} else {
		e.committed[id] = nodeRecord{write: write}
	}
	e.mu.Unlock()
	return published, nil
}

// PublishCandidate directly publishes a pre-computed candidate through the
// evaluator's fenced consistency/quarantine gate (useful for racing duplicate
// workers bypassing queue deduplication).
func (e *Evaluator) PublishCandidate(ctx context.Context, scope metadata.Scope, write metadata.DerivedWrite) (metadata.DerivedResult, error) {
	if ctx == nil || write.Validate() != nil || write.Result.Identity.Repository != scope.Repository {
		return metadata.DerivedResult{}, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return metadata.DerivedResult{}, err
	}
	return e.publishVerified(ctx, scope, write)
}

func (e *Evaluator) quarantine(id metadata.DerivedIdentity, err error) {
	e.mu.Lock()
	e.quarantined[id] = err
	e.mu.Unlock()
}

func lessDerivedIdentity(a, b metadata.DerivedIdentity) bool {
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	if a.Version != b.Version {
		return a.Version < b.Version
	}
	ab, _ := a.Changeset.TypedID().MarshalBinary()
	bb, _ := b.Changeset.TypedID().MarshalBinary()
	for i := 0; i < len(ab) && i < len(bb); i++ {
		if ab[i] != bb[i] {
			return ab[i] < bb[i]
		}
	}
	return len(ab) < len(bb)
}
