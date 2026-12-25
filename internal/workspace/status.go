package workspace

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"

	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/query"
	storage "canopy.local/canopy/internal/storage/metadata"
)

var ErrStatusInput = errors.New("invalid workspace status snapshot")
var ErrStatusLimit = errors.New("workspace status snapshot budget exhausted")

// ObservedFile is one stable, complete file observation. Payload is exact file
// content or symlink target bytes, never followed or normalized. Tag is one of
// the canonical SET modes; directories are not observations. The caller owns
// filesystem race detection and must not mutate inputs during status creation.
type ObservedFile struct {
	Path    model.Path
	Tag     model.OperationTag
	Payload []byte
}

// CanonicalStatusBudget gives replay, complete base enumeration and status
// comparison separate admission quanta. Total work is their sum, including all
// replay step limits. It is not one cumulative allocation or CPU-time budget.
type CanonicalStatusBudget struct {
	Replay   derived.TreeReplayBudget
	Snapshot derived.TreeEntriesBudget
	Compare  StatusBudget
}
type CanonicalStatusUsage struct {
	Replay   derived.TreeReplayUsage
	Snapshot derived.TreeGraphUsage
}

// CanonicalLocalDiffBudget configures canonical replay, base enumeration,
// snapshot comparison, and cumulative local text diff bounds.
type CanonicalLocalDiffBudget struct {
	Replay   derived.TreeReplayBudget
	Snapshot derived.TreeEntriesBudget
	Compare  LocalDiffBudget
}

// CompareCanonicalStatus derives binding.Base from the complete supplied
// topologically ordered canonical DAG and verified blobs before comparing
// observed workspace bytes. Every source, including unrelated/later sources and
// nonzero parents, must verify. Parent zero alone supplies each tree's base.
// A missing requested source fails only after successful complete replay.
//
// This removes caller-asserted base rows, NOT the need for stable complete
// filesystem observations, trusted manifest provenance, source publication,
// authorization, or durable clean-state reconciliation. No storage is mutated.
// All outputs/errors/usage are private. Inputs must remain stable. A failure in
// any phase returns nil deltas; usage is attempted work, not verified freshness.
func CompareCanonicalStatus(ctx context.Context, repository [16]byte, binding Manifest, sources []derived.TreeSourceFrame, blobs map[model.BlobID][]byte, observed []ObservedFile, budget CanonicalStatusBudget) ([]query.FileDelta, CanonicalStatusUsage, error) {
	return replayAndCompareCanonical(ctx, repository, binding, sources, blobs, observed, budget)
}

// CompareCanonicalStatusAndDiff replays the canonical DAG to verify binding.Base,
// decodes only the required base blob frames from blobs within budget, and
// returns exact deltas, rename candidates, and bounded local diffs.
func CompareCanonicalStatusAndDiff(ctx context.Context, repository [16]byte, binding Manifest, sources []derived.TreeSourceFrame, blobs map[model.BlobID][]byte, observed []ObservedFile, budget CanonicalLocalDiffBudget) (StatusReport, CanonicalStatusUsage, error) {
	var zero StatusReport
	var used CanonicalStatusUsage
	if ctx == nil {
		return zero, used, ErrStatusInput
	}
	if _, err := query.DiffText(ctx, nil, nil, budget.Compare.Text); err != nil {
		return zero, used, err
	}
	deltas, used, err := replayAndCompareCanonical(ctx, repository, binding, sources, blobs, observed, CanonicalStatusBudget{
		Replay:   budget.Replay,
		Snapshot: budget.Snapshot,
		Compare:  budget.Compare.Status,
	})
	if err != nil {
		return zero, used, err
	}
	report, err := buildStatusReport(ctx, binding, deltas, observed, budget.Compare.Text, func(id model.BlobID, extraBytes, remainingInput uint64) ([]byte, error) {
		if extraBytes > remainingInput {
			return nil, query.ErrDiffLimit
		}
		frame, ok := blobs[id]
		if !ok {
			return nil, storage.ErrNotFound
		}
		allowed := remainingInput - extraBytes
		if uint64(len(frame)) >= 22 && uint64(len(frame)-22) > allowed {
			return nil, query.ErrDiffLimit
		}
		var buf bytes.Buffer
		if _, err := model.DecodeBlob(ctx, bytes.NewReader(frame), id, &buf, allowed); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	})
	if err != nil {
		return zero, used, err
	}
	return report, used, nil
}

func replayAndCompareCanonical(ctx context.Context, repository [16]byte, binding Manifest, sources []derived.TreeSourceFrame, blobs map[model.BlobID][]byte, observed []ObservedFile, budget CanonicalStatusBudget) ([]query.FileDelta, CanonicalStatusUsage, error) {
	var used CanonicalStatusUsage
	bad := func(err error) ([]query.FileDelta, CanonicalStatusUsage, error) { return nil, used, err }
	// Validate comparison/selection admission before expensive canonical work.
	if _, err := CompareStatusSnapshot(ctx, binding, binding.Base, nil, nil, budget.Compare); err != nil {
		return bad(err)
	}
	if uint64(len(observed)) > budget.Compare.Entries {
		return bad(ErrStatusLimit)
	}
	writes, pages, replay, err := derived.ReplayCanonicalTreeDAG(ctx, repository, sources, blobs, budget.Replay)
	used.Replay = replay
	if err != nil {
		return bad(err)
	}
	for _, write := range writes {
		if err := ctx.Err(); err != nil {
			return bad(err)
		}
		if write.Result.Identity.Changeset != binding.Base {
			continue
		}
		root, err := derived.ParseTreePageID(write.Result.Value.Bytes())
		if err != nil {
			return bad(err)
		}
		rows, snapshot, err := derived.ReadTreeEntries(ctx, root, pages, budget.Snapshot)
		used.Snapshot = snapshot
		if err != nil {
			return bad(err)
		}
		deltas, err := CompareStatusSnapshot(ctx, binding, binding.Base, rows, observed, budget.Compare)
		if err != nil {
			return bad(err)
		}
		return deltas, used, nil
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	return bad(storage.ErrNotFound)
}

// StatusBudget bounds combined input rows/path bytes, selected payload bytes
// hashed, and output changes. Rows/changes cap at 8192; byte caps are 64 MiB.
// Path copies, hashing and comparison are separate bounded passes, not an RSS
// bound. Unselected content is not hashed or charged against PayloadBytes.
type StatusBudget struct{ Entries, PathBytes, PayloadBytes, Changes uint64 }

// CompareStatusSnapshot computes exact content/mode/add/delete status for the
// manifest's literal sparse selection. baseSource must equal binding.Base;
// callers must establish that base is that revision's complete canonical tree
// and observed covers EVERY selected current file, including unchanged files.
// Both inputs must be strictly raw-path sorted, unique, and valid leaf sets.
// Missing selected observations mean deletion, never "not scanned yet".
//
// This private helper does not read a filesystem, validate a WatchScan token,
// infer status from dirty hints/stat equality, authorize paths, or mark Clean.
// Clean/Dirty/Uncertain and DirtyPaths do not suppress comparison. A complete
// stable content scan is required even after ignored/lost watcher events.
// A zero delta list is equality of these supplied snapshots, not evidence of
// current filesystem cleanliness/durability. Errors return no partial deltas.
// Exact blob identity handles binary/empty files and symlink payloads without
// text classification. Rename/copy inference and local text patches are separate.
func CompareStatusSnapshot(ctx context.Context, binding Manifest, baseSource model.ChangesetID, base []model.Operation, observed []ObservedFile, budget StatusBudget) ([]query.FileDelta, error) {
	if ctx == nil {
		return nil, ErrStatusInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if binding.Base.Validate() != nil || baseSource != binding.Base {
		return nil, ErrStatusInput
	}
	if budget.Entries == 0 || budget.Entries > 8192 || budget.PathBytes == 0 || budget.PathBytes > 64<<20 || budget.PayloadBytes == 0 || budget.PayloadBytes > 64<<20 || budget.Changes == 0 || budget.Changes > budget.Entries {
		return nil, ErrStatusLimit
	}
	if uint64(len(base)) > budget.Entries || uint64(len(observed)) > budget.Entries-uint64(len(base)) {
		return nil, ErrStatusLimit
	}
	selection, err := CompileSparseSelection(binding.SparseVersion, binding.SparseAll, binding.Sparse)
	if err != nil {
		return nil, err
	}
	var pathBytes, payloadBytes uint64
	// Raw sorting does not make ancestors adjacent: a, a-, a/b is sorted.
	// Each side gets its own bounded set, covering excluded paths as well.
	seen := make(map[string]struct{})
	chargePath := func(path model.Path) error {
		if path.Validate() != nil {
			return ErrStatusInput
		}
		raw := path.Bytes()
		n := uint64(len(raw))
		if n > budget.PathBytes-pathBytes {
			return ErrStatusLimit
		}
		pathBytes += n
		for i, b := range raw {
			if i%(32<<10) == 0 {
				if err := ctx.Err(); err != nil {
					return err
				}
			}
			if b == '/' {
				if _, exists := seen[string(raw[:i])]; exists {
					return ErrStatusInput
				}
			}
		}
		seen[string(raw)] = struct{}{}
		return nil
	}
	var before []model.Operation
	for i, row := range base {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := chargePath(row.Path()); err != nil {
			return nil, err
		}
		id, present := row.Target()
		if !present || id.Validate() != nil || (i > 0 && base[i-1].Path().Compare(row.Path()) >= 0) {
			return nil, ErrStatusInput
		}
		if selection.Selects(row.Path()) {
			before = append(before, row)
		}
	}
	clear(seen)
	// Admit all selected payloads before hashing any. Unselected observations
	// still require valid ordered paths/modes and charge row/path scan bounds.
	for i, row := range observed {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := chargePath(row.Path); err != nil {
			return nil, err
		}
		if row.Tag < model.SetRegular || row.Tag > model.SetSymlink || (i > 0 && observed[i-1].Path.Compare(row.Path) >= 0) {
			return nil, ErrStatusInput
		}
		if !selection.Selects(row.Path) {
			continue
		}
		n := uint64(len(row.Payload))
		if n > budget.PayloadBytes-payloadBytes {
			return nil, ErrStatusLimit
		}
		payloadBytes += n
	}
	var after []model.Operation
	for _, row := range observed {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !selection.Selects(row.Path) {
			continue
		}
		id, err := model.HashBlob(ctx, uint64(len(row.Payload)), bytes.NewReader(row.Payload))
		if err != nil {
			return nil, err
		}
		op, err := model.NewOperation(row.Path, row.Tag, &id)
		if err != nil {
			return nil, err
		}
		after = append(after, op)
	}
	return query.DiffFileEntries(ctx, before, after, query.FileDiffBudget{Entries: budget.Entries, PathBytes: budget.PathBytes, Changes: budget.Changes})
}

// RenameCandidate pairs a deleted base path with an added selected path whose
// verified canonical blob identity matches exactly. Exact-content matching is a
// heuristic candidate, not commit-time history attribution.
type RenameCandidate struct {
	From        model.Path
	To          model.Path
	Blob        model.BlobID
	BeforeTag   model.OperationTag
	AfterTag    model.OperationTag
	ModeChanged bool
}

// LocalFileDiff holds the status and bounded local diff for one changed
// selected path. Binary and symlink payloads set Binary=true with nil Text;
// mode-only edits and exact-content renames have ContentChanged=false and nil Text.
type LocalFileDiff struct {
	Delta          query.FileDelta
	RenameFrom     *model.Path
	Binary         bool
	ModeChanged    bool
	ContentChanged bool
	Text           *query.TextDiff
}

// StatusReport combines exact file deltas, exact-content rename candidates, and
// bounded per-file local diffs relative to the workspace base.
type StatusReport struct {
	Deltas     []query.FileDelta
	Renames    []RenameCandidate
	LocalDiffs []LocalFileDiff
}

// LocalDiffBudget bounds status comparison plus aggregate text-diff input/output.
type LocalDiffBudget struct {
	Status StatusBudget
	Text   query.TextDiffBudget
}

type renameKey struct {
	symlink bool
	blob    model.BlobID
}

// InferRenameCandidates deterministically pairs deleted and added entries with
// identical canonical BlobIDs in raw-byte path order, never pairing symlinks
// with regular/executable files.
func InferRenameCandidates(ctx context.Context, deltas []query.FileDelta) ([]RenameCandidate, error) {
	if ctx == nil {
		return nil, ErrStatusInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ordered := append([]query.FileDelta(nil), deltas...)
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].Path.Compare(ordered[j].Path) < 0
	})
	deleted := make(map[renameKey][]query.FileDelta)
	for _, d := range ordered {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if d.BeforePresent && !d.AfterPresent {
			id, ok := d.Before.Target()
			if !ok {
				return nil, ErrStatusInput
			}
			k := renameKey{symlink: d.Before.Tag() == model.SetSymlink, blob: id}
			deleted[k] = append(deleted[k], d)
		}
	}
	var renames []RenameCandidate
	for _, d := range ordered {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if d.BeforePresent || !d.AfterPresent {
			continue
		}
		id, ok := d.After.Target()
		if !ok {
			return nil, ErrStatusInput
		}
		k := renameKey{symlink: d.After.Tag() == model.SetSymlink, blob: id}
		sources := deleted[k]
		if len(sources) == 0 {
			continue
		}
		src := sources[0]
		if len(sources) == 1 {
			delete(deleted, k)
		} else {
			deleted[k] = sources[1:]
		}
		renames = append(renames, RenameCandidate{
			From:        src.Path,
			To:          d.Path,
			Blob:        id,
			BeforeTag:   src.Before.Tag(),
			AfterTag:    d.After.Tag(),
			ModeChanged: src.Before.Tag() != d.After.Tag(),
		})
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return renames, nil
}

// CompareStatusAndDiff computes exact status deltas, rename candidates, and
// bounded local text/binary/mode-only diffs relative to the workspace base.
func CompareStatusAndDiff(ctx context.Context, binding Manifest, baseSource model.ChangesetID, base []model.Operation, basePayloads map[model.BlobID][]byte, observed []ObservedFile, budget LocalDiffBudget) (StatusReport, error) {
	var zero StatusReport
	if ctx == nil {
		return zero, ErrStatusInput
	}
	if _, err := query.DiffText(ctx, nil, nil, budget.Text); err != nil {
		return zero, err
	}
	deltas, err := CompareStatusSnapshot(ctx, binding, baseSource, base, observed, budget.Status)
	if err != nil {
		return zero, err
	}
	return buildStatusReport(ctx, binding, deltas, observed, budget.Text, func(id model.BlobID, extraBytes, remainingInput uint64) ([]byte, error) {
		b, ok := basePayloads[id]
		if !ok {
			return nil, storage.ErrNotFound
		}
		if uint64(len(b)) > remainingInput || extraBytes > remainingInput-uint64(len(b)) {
			return nil, query.ErrDiffLimit
		}
		gotID, err := model.HashBlob(ctx, uint64(len(b)), bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		if gotID != id {
			return nil, ErrStatusInput
		}
		return b, nil
	})
}

func buildStatusReport(ctx context.Context, binding Manifest, deltas []query.FileDelta, observed []ObservedFile, textBudget query.TextDiffBudget, loadBase func(id model.BlobID, extraBytes, remainingInput uint64) ([]byte, error)) (StatusReport, error) {
	var zero StatusReport
	renames, err := InferRenameCandidates(ctx, deltas)
	if err != nil {
		return zero, err
	}
	renameByTo := make(map[model.Path]RenameCandidate, len(renames))
	pairedFrom := make(map[model.Path]struct{}, len(renames))
	for _, r := range renames {
		renameByTo[r.To] = r
		pairedFrom[r.From] = struct{}{}
	}
	obsPayloads := make(map[model.Path][]byte)
	selection, _ := CompileSparseSelection(binding.SparseVersion, binding.SparseAll, binding.Sparse)
	for _, row := range observed {
		if selection.Selects(row.Path) {
			obsPayloads[row.Path] = row.Payload
		}
	}
	remaining := textBudget
	verifiedBase := make(map[model.BlobID][]byte)
	lookupBasePayload := func(id model.BlobID, extraBytes uint64) ([]byte, error) {
		if b, ok := verifiedBase[id]; ok {
			if uint64(len(b)) > remaining.InputBytes || extraBytes > remaining.InputBytes-uint64(len(b)) {
				return nil, query.ErrDiffLimit
			}
			return b, nil
		}
		b, err := loadBase(id, extraBytes, remaining.InputBytes)
		if err != nil {
			return nil, err
		}
		verifiedBase[id] = b
		return b, nil
	}

	var diffs []LocalFileDiff
	for _, d := range deltas {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		if d.BeforePresent && !d.AfterPresent {
			if _, paired := pairedFrom[d.Path]; paired {
				continue
			}
			oldID, _ := d.Before.Target()
			if d.Before.Tag() == model.SetSymlink {
				diffs = append(diffs, LocalFileDiff{Delta: d, Binary: true, ContentChanged: true})
				continue
			}
			oldBytes, err := lookupBasePayload(oldID, 0)
			if err != nil {
				return zero, err
			}
			td, binaryFile, err := diffLocalBytes(ctx, oldBytes, nil, &remaining)
			if err != nil {
				return zero, err
			}
			diffs = append(diffs, LocalFileDiff{Delta: d, Binary: binaryFile, ContentChanged: true, Text: td})
			continue
		}
		if !d.BeforePresent && d.AfterPresent {
			if r, isRename := renameByTo[d.Path]; isRename {
				from := r.From
				isBin := r.BeforeTag == model.SetSymlink || r.AfterTag == model.SetSymlink
				if !isBin {
					if b, ok := obsPayloads[d.Path]; ok && bytes.IndexByte(b, 0) >= 0 {
						isBin = true
					}
				}
				diffs = append(diffs, LocalFileDiff{
					Delta:       d,
					RenameFrom:  &from,
					Binary:      isBin,
					ModeChanged: r.ModeChanged,
				})
				continue
			}
			if d.After.Tag() == model.SetSymlink {
				diffs = append(diffs, LocalFileDiff{Delta: d, Binary: true, ContentChanged: true})
				continue
			}
			td, binaryFile, err := diffLocalBytes(ctx, nil, obsPayloads[d.Path], &remaining)
			if err != nil {
				return zero, err
			}
			diffs = append(diffs, LocalFileDiff{Delta: d, Binary: binaryFile, ContentChanged: true, Text: td})
			continue
		}
		// Modification (BeforePresent && AfterPresent).
		if !d.ContentChanged {
			isBin := d.Before.Tag() == model.SetSymlink || d.After.Tag() == model.SetSymlink
			if !isBin && bytes.IndexByte(obsPayloads[d.Path], 0) >= 0 {
				isBin = true
			}
			diffs = append(diffs, LocalFileDiff{Delta: d, Binary: isBin, ModeChanged: d.ModeChanged})
			continue
		}
		if d.Before.Tag() == model.SetSymlink || d.After.Tag() == model.SetSymlink {
			diffs = append(diffs, LocalFileDiff{Delta: d, Binary: true, ModeChanged: d.ModeChanged, ContentChanged: true})
			continue
		}
		oldID, _ := d.Before.Target()
		newBytes := obsPayloads[d.Path]
		oldBytes, err := lookupBasePayload(oldID, uint64(len(newBytes)))
		if err != nil {
			return zero, err
		}
		td, binaryFile, err := diffLocalBytes(ctx, oldBytes, newBytes, &remaining)
		if err != nil {
			return zero, err
		}
		diffs = append(diffs, LocalFileDiff{
			Delta:          d,
			Binary:         binaryFile,
			ModeChanged:    d.ModeChanged,
			ContentChanged: true,
			Text:           td,
		})
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	return StatusReport{Deltas: deltas, Renames: renames, LocalDiffs: diffs}, nil
}

func countDiffLines(b []byte) uint64 {
	if len(b) == 0 {
		return 0
	}
	n := uint64(bytes.Count(b, []byte{'\n'}))
	if b[len(b)-1] != '\n' {
		n++
	}
	return n
}

func diffLocalBytes(ctx context.Context, oldBytes, newBytes []byte, remaining *query.TextDiffBudget) (*query.TextDiff, bool, error) {
	if uint64(len(oldBytes)) > remaining.InputBytes || uint64(len(newBytes)) > remaining.InputBytes-uint64(len(oldBytes)) {
		return nil, false, query.ErrDiffLimit
	}
	need := uint64(len(oldBytes)) + uint64(len(newBytes))
	// Classify NUL-bearing payloads before text line/output budget checks so
	// large/multi-line binary payloads or exhausted text OutputBytes still report Binary.
	if bytes.IndexByte(oldBytes, 0) >= 0 || bytes.IndexByte(newBytes, 0) >= 0 {
		remaining.InputBytes -= need
		return nil, true, nil
	}
	needLines := countDiffLines(oldBytes) + countDiffLines(newBytes)
	if need == 0 && needLines == 0 {
		return &query.TextDiff{}, false, nil
	}
	if remaining.InputBytes == 0 || remaining.OutputBytes == 0 || remaining.Lines == 0 || needLines > remaining.Lines {
		return nil, false, query.ErrDiffLimit
	}
	callBudget := *remaining
	if callBudget.Context > callBudget.Lines {
		callBudget.Context = callBudget.Lines
	}
	td, err := query.DiffText(ctx, oldBytes, newBytes, callBudget)
	if err != nil {
		return nil, false, err
	}
	remaining.InputBytes -= need
	remaining.OutputBytes -= uint64(len(td.Hunk))
	remaining.Lines -= needLines
	copyTD := td
	return &copyTD, false, nil
}

// ReadObservedFiles safely reads selected regular files and symlinks from root
// for the supplied WatchEntry inventory without following any intermediate or
// terminal symlinks, bounded by budget. Unselected and directory entries are ignored.
func ReadObservedFiles(ctx context.Context, root string, binding Manifest, entries []WatchEntry, budget StatusBudget) ([]ObservedFile, error) {
	if ctx == nil || root == "" {
		return nil, ErrStatusInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if budget.Entries == 0 || budget.Entries > 8192 || budget.PathBytes == 0 || budget.PathBytes > 64<<20 || budget.PayloadBytes == 0 || budget.PayloadBytes > 64<<20 || budget.Changes == 0 || budget.Changes > budget.Entries {
		return nil, ErrStatusLimit
	}
	if uint64(len(entries)) > budget.Entries {
		return nil, ErrStatusLimit
	}
	selection, err := CompileSparseSelection(binding.SparseVersion, binding.SparseAll, binding.Sparse)
	if err != nil {
		return nil, err
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !rootInfo.IsDir() {
		return nil, ErrStatusInput
	}
	rootDir, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rootDir.Close() }()
	dotInfo, err := rootDir.Stat(".")
	if err != nil {
		return nil, err
	}
	if !dotInfo.IsDir() || !os.SameFile(rootInfo, dotInfo) {
		return nil, ErrStatusInput
	}

	var usedEntries, usedPathBytes, usedPayload uint64
	var out []ObservedFile
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if entry.Path.Validate() != nil {
			return nil, ErrStatusInput
		}
		if _, dup := seen[string(entry.Path.Bytes())]; dup {
			return nil, ErrStatusInput
		}
		seen[string(entry.Path.Bytes())] = struct{}{}
		usedEntries++
		if usedEntries > budget.Entries {
			return nil, ErrStatusLimit
		}
		plen := uint64(len(entry.Path.Bytes()))
		if plen > budget.PathBytes-usedPathBytes {
			return nil, ErrStatusLimit
		}
		usedPathBytes += plen
		if entry.Mode.IsDir() || !selection.Selects(entry.Path) {
			continue
		}

		obs, err := readObservedEntryNoFollow(ctx, rootDir, entry.Path, budget.PayloadBytes-usedPayload)
		if err != nil {
			return nil, err
		}
		usedPayload += uint64(len(obs.Payload))
		out = append(out, obs)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path.Compare(out[j].Path) < 0 })
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func readObservedEntryNoFollow(ctx context.Context, rootDir *os.Root, path model.Path, remPayload uint64) (ObservedFile, error) {
	parts := strings.Split(string(path.Bytes()), "/")
	curRoot := rootDir
	defer func() {
		if curRoot != rootDir {
			_ = curRoot.Close()
		}
	}()
	for i := 0; i < len(parts)-1; i++ {
		part := parts[i]
		lstatInfo, err := curRoot.Lstat(part)
		if err != nil {
			if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
				return ObservedFile{}, ErrStatusInput
			}
			return ObservedFile{}, err
		}
		if !lstatInfo.IsDir() {
			return ObservedFile{}, ErrStatusInput
		}
		nextRoot, err := curRoot.OpenRoot(part)
		if err != nil {
			if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
				return ObservedFile{}, ErrStatusInput
			}
			return ObservedFile{}, err
		}
		if curRoot != rootDir {
			_ = curRoot.Close()
		}
		curRoot = nextRoot
		dotInfo, err := curRoot.Stat(".")
		if err != nil {
			return ObservedFile{}, err
		}
		if !dotInfo.IsDir() || !os.SameFile(lstatInfo, dotInfo) {
			return ObservedFile{}, ErrStatusInput
		}
	}

	leaf := parts[len(parts)-1]
	lstatInfo, err := curRoot.Lstat(leaf)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return ObservedFile{}, ErrStatusInput
		}
		return ObservedFile{}, err
	}
	if lstatInfo.Mode()&os.ModeSymlink != 0 {
		target, rerr := readlinkRootBounded(curRoot, leaf, remPayload)
		if rerr != nil {
			return ObservedFile{}, rerr
		}
		return ObservedFile{Path: path, Tag: model.SetSymlink, Payload: target}, nil
	}
	if !lstatInfo.Mode().IsRegular() {
		return ObservedFile{}, ErrStatusInput
	}

	f, err := curRoot.OpenFile(leaf, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return ObservedFile{}, ErrStatusInput
		}
		if info, lerr := curRoot.Lstat(leaf); lerr == nil && !info.Mode().IsRegular() {
			return ObservedFile{}, ErrStatusInput
		}
		return ObservedFile{}, err
	}
	defer f.Close()

	fstat, err := f.Stat()
	if err != nil {
		return ObservedFile{}, err
	}
	if !fstat.Mode().IsRegular() || !os.SameFile(lstatInfo, fstat) {
		return ObservedFile{}, ErrStatusInput
	}
	data, err := readFileBounded(ctx, f, remPayload)
	if err != nil {
		return ObservedFile{}, err
	}
	tag := model.SetRegular
	if fstat.Mode().Perm()&0111 != 0 {
		tag = model.SetExecutable
	}
	return ObservedFile{Path: path, Tag: tag, Payload: data}, nil
}

func readlinkRootBounded(dir *os.Root, leaf string, maxBytes uint64) ([]byte, error) {
	target, err := dir.Readlink(leaf)
	if err != nil {
		if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
			return nil, ErrStatusInput
		}
		return nil, err
	}
	if uint64(len(target)) > maxBytes {
		return nil, ErrStatusLimit
	}
	return []byte(target), nil
}

func readFileBounded(ctx context.Context, f *os.File, maxBytes uint64) ([]byte, error) {
	var out []byte
	buf := make([]byte, min(uint64(32<<10), maxBytes+1))
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rem := maxBytes - uint64(len(out))
		step := min(uint64(len(buf)), rem+1)
		n, err := f.Read(buf[:step])
		if n > 0 {
			if uint64(n) > rem {
				return nil, ErrStatusLimit
			}
			out = append(out, buf[:n]...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return nil, err
		}
	}
}
