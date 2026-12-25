package derived

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

var (
	ErrLineOriginInput  = errors.New("invalid private line-origin input")
	ErrLineOriginBinary = errors.New("NUL-bearing content is not admitted as text")
	ErrLineOriginBudget = errors.New("private line-origin budget exhausted")
)

// LineOriginSpan is a PRIVATE zero-based half-open line interval. Numbering is
// local to this algorithm, not a definition of the public RPC's line numbering.
// Adjacent intervals with the same origin are coalesced; no author data is held.
type LineOriginSpan struct {
	Start, End uint64
	Origin     model.ChangesetID
}

// LineOriginBudget bounds combined input bytes/lines, allocated LCS cells,
// conservative byte-comparison work and output intervals. Maximums are 1 MiB,
// 4096 lines, 1M cells and 64 MiB comparisons. These are not measured RSS limits.
type LineOriginBudget struct{ InputBytes, Lines, Cells, CompareBytes, Spans uint64 }
type LineOriginUsage struct{ InputBytes, Lines, Cells, CompareBytes uint64 }

// DeriveFirstParentLineOrigins propagates one supplied first-parent origin ID
// per old line through an exact-byte longest-common-subsequence alignment.
// Matching lines inherit their old origin; unmatched new lines belong to current.
// Duplicate-line ties skip the old line before inserting a new line; matching
// equal current lines is preferred. It does not detect moved/copied lines beyond
// that ordered alignment or consult additional parents.
//
// LF terminates a line and remains part of its identity. An empty file has zero
// lines; a final non-LF suffix is one line; a final LF adds no phantom line.
// CR and non-UTF8 bytes stay literal. Any NUL in either side rejects as binary;
// callers must explicitly admit text, since absence of NUL is not a universal
// binary classifier. Adding/removing a final newline changes that line's origin.
//
// Origin provenance, first-parent selection, canonical blob/source verification,
// repository membership, publication and all disclosure permissions are caller
// obligations. This is not a durable index, history walker or public endpoint.
// Inputs must remain stable. No error/cancellation returns partial intervals.
func DeriveFirstParentLineOrigins(ctx context.Context, current model.ChangesetID, before, after []byte, prior []model.ChangesetID, budget LineOriginBudget) ([]LineOriginSpan, LineOriginUsage, error) {
	var used LineOriginUsage
	bad := func(err error) ([]LineOriginSpan, LineOriginUsage, error) { return nil, used, err }
	if ctx == nil || current.Validate() != nil {
		return bad(ErrLineOriginInput)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	if !validLineOriginBudget(budget) {
		return bad(ErrLineOriginBudget)
	}
	if uint64(len(before)) > budget.InputBytes || uint64(len(after)) > budget.InputBytes-uint64(len(before)) {
		return bad(ErrLineOriginBudget)
	}
	used.InputBytes = uint64(len(before) + len(after))
	split := func(data []byte) ([][]byte, error) {
		var lines [][]byte
		start := 0
		add := func(end int) error {
			if used.Lines == budget.Lines {
				return ErrLineOriginBudget
			}
			used.Lines++
			lines = append(lines, data[start:end])
			start = end
			return nil
		}
		for i, b := range data {
			if i%4096 == 0 {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			if b == 0 {
				return nil, ErrLineOriginBinary
			}
			if b == '\n' {
				if err := add(i + 1); err != nil {
					return nil, err
				}
			}
		}
		if start < len(data) {
			if err := add(len(data)); err != nil {
				return nil, err
			}
		}
		return lines, nil
	}
	old, err := split(before)
	if err != nil {
		return bad(err)
	}
	next, err := split(after)
	if err != nil {
		return bad(err)
	}
	if len(prior) != len(old) {
		return bad(ErrLineOriginInput)
	}
	for _, id := range prior {
		if err := ctx.Err(); err != nil {
			return bad(err)
		}
		if id.Validate() != nil {
			return bad(ErrLineOriginInput)
		}
	}
	width := len(next) + 1
	cells := uint64(len(old)+1) * uint64(width)
	if cells > budget.Cells {
		return bad(ErrLineOriginBudget)
	}
	used.Cells = cells
	matrix := make([]uint32, int(cells))
	const matched uint32 = 1 << 31
	score := func(i, j int) uint32 { return matrix[i*width+j] &^ matched }
	for i := len(old) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return bad(err)
		}
		for j := len(next) - 1; j >= 0; j-- {
			if err := ctx.Err(); err != nil {
				return bad(err)
			}
			equal := false
			if len(old[i]) == len(next[j]) {
				// Reserve both complete line lengths before comparison; the
				// recorded cost is conservative, not actual bytes inspected.
				cost := uint64(len(old[i]) + len(next[j]))
				if cost > budget.CompareBytes-used.CompareBytes {
					return bad(ErrLineOriginBudget)
				}
				used.CompareBytes += cost
				equal = bytes.Equal(old[i], next[j])
			}
			if equal {
				matrix[i*width+j] = matched | (score(i+1, j+1) + 1)
			} else {
				v := score(i+1, j)
				if other := score(i, j+1); other > v {
					v = other
				}
				matrix[i*width+j] = v
			}
		}
	}
	var spans []LineOriginSpan
	for i, j := 0, 0; j < len(next); {
		if err := ctx.Err(); err != nil {
			return bad(err)
		}
		origin := current
		if i < len(old) {
			if matrix[i*width+j]&matched != 0 {
				origin = prior[i]
				i++
			} else if score(i+1, j) >= score(i, j+1) {
				i++
				continue
			}
		}
		if len(spans) != 0 && spans[len(spans)-1].Origin == origin {
			spans[len(spans)-1].End++
		} else {
			if uint64(len(spans)) == budget.Spans {
				return bad(ErrLineOriginBudget)
			}
			spans = append(spans, LineOriginSpan{uint64(j), uint64(j + 1), origin})
		}
		j++
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	return spans, used, nil
}

func validLineOriginBudget(b LineOriginBudget) bool {
	return b.InputBytes > 0 && b.InputBytes <= 1<<20 && b.Lines > 0 && b.Lines <= 4096 && b.Cells > 0 && b.Cells <= 1<<20 && b.CompareBytes > 0 && b.CompareBytes <= 64<<20 && b.Spans > 0 && b.Spans <= b.Lines
}

var ErrLineOriginAbsent = errors.New("selected path has no current file")

// CanonicalBlameBudget admits complete DAG/history work plus at most one LCS
// attempt per changed text blob in the selected current file lifetime. Each
// attempt has its own Derive ceiling; summed work is not one LCS quantum.
// BlobBytes separately caps aggregate complete frames decoded for blame (at
// most 1 MiB), beyond the history replay's earlier blob integrity passes.
type CanonicalBlameBudget struct {
	History   CanonicalPathHistoryBudget
	Derive    LineOriginBudget
	BlobBytes uint64
}
type CanonicalBlameUsage struct {
	History            CanonicalPathHistoryUsage
	BlobBytes, Updates uint64
	Lines              LineOriginUsage
}

// CanonicalLineOrigins is a PRIVATE source/path-bound text result. Mode and Blob
// describe the selected present regular/executable file; empty content is valid.
// Spans use this algorithm's zero-based intervals, not public RPC numbering.
type CanonicalLineOrigins struct {
	Source model.ChangesetID
	Path   model.Path
	Mode   model.OperationTag
	Blob   model.BlobID
	Spans  []LineOriginSpan
}

// ReadCanonicalDAGLineOrigins derives origins internally from checked canonical
// DAG/path history. It starts at the latest absent-to-present event in the
// selected first-parent lineage, so deletion/re-add never inherits old origins.
// Earlier lifetimes are not text-classified (but still integrity-checked by
// replay). Mode-only regular/executable changes preserve origins. Every state
// in the current lifetime must be explicitly admitted regular/executable text;
// symlink states reject, NUL rejects, and a currently absent path has a distinct
// PRIVATE ErrLineOriginAbsent result. No rename/copy/all-parent inference occurs.
//
// Source publication, durable retention and authorization remain external.
// This is not a durable index or public endpoint. Inputs must stay stable.
// All errors return a zero result; usage/errors must never expose hidden data.
func ReadCanonicalDAGLineOrigins(ctx context.Context, repository [16]byte, source model.ChangesetID, path model.Path, sources []TreeSourceFrame, blobs map[model.BlobID][]byte, budget CanonicalBlameBudget) (CanonicalLineOrigins, CanonicalBlameUsage, error) {
	var used CanonicalBlameUsage
	bad := func(err error) (CanonicalLineOrigins, CanonicalBlameUsage, error) {
		return CanonicalLineOrigins{}, used, err
	}
	if ctx == nil || source.Validate() != nil || path.Validate() != nil {
		return bad(ErrLineOriginInput)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	if !validLineOriginBudget(budget.Derive) || budget.BlobBytes == 0 || budget.BlobBytes > 1<<20 {
		return bad(ErrLineOriginBudget)
	}
	history, historyUsage, err := ReadCanonicalDAGPathHistory(ctx, repository, source, path, sources, blobs, budget.History)
	used.History = historyUsage
	if err != nil {
		return bad(err)
	}
	if len(history) == 0 || !history[0].AfterPresent {
		return bad(ErrLineOriginAbsent)
	}
	start := -1
	for i, event := range history {
		if !event.BeforePresent && event.AfterPresent {
			start = i
			break
		}
	}
	if start == -1 {
		return bad(ErrLineOriginInput)
	}
	var previous model.Operation
	var content []byte
	var spans []LineOriginSpan
	for i := start; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return bad(err)
		}
		event := history[i]
		if !event.AfterPresent || (i != start && (!event.BeforePresent || event.Before != previous)) {
			return bad(ErrLineOriginInput)
		}
		tag := event.After.Tag()
		if tag != model.SetRegular && tag != model.SetExecutable {
			return bad(ErrLineOriginInput)
		}
		id, present := event.After.Target()
		if !present {
			return bad(ErrLineOriginInput)
		}
		priorID, hadPrior := previous.Target()
		if hadPrior && priorID == id {
			previous = event.After
			continue
		}
		frame, exists := blobs[id]
		if !exists {
			return bad(ErrTreeBlobMissing)
		}
		if uint64(len(frame)) > budget.BlobBytes-used.BlobBytes {
			return bad(ErrLineOriginBudget)
		}
		used.BlobBytes += uint64(len(frame))
		var decoded bytes.Buffer
		if _, err := model.DecodeBlob(ctx, bytes.NewReader(frame), id, &decoded, uint64(len(frame))); err != nil {
			return bad(err)
		}
		var prior []model.ChangesetID
		for _, span := range spans {
			for line := span.Start; line < span.End; line++ {
				if err := ctx.Err(); err != nil {
					return bad(err)
				}
				prior = append(prior, span.Origin)
			}
		}
		used.Updates++
		nextSpans, work, err := DeriveFirstParentLineOrigins(ctx, event.Changeset, content, decoded.Bytes(), prior, budget.Derive)
		used.Lines.InputBytes += work.InputBytes
		used.Lines.Lines += work.Lines
		used.Lines.Cells += work.Cells
		used.Lines.CompareBytes += work.CompareBytes
		if err != nil {
			return bad(err)
		}
		spans, content, previous = nextSpans, decoded.Bytes(), event.After
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	id, _ := previous.Target()
	return CanonicalLineOrigins{Source: source, Path: path, Mode: previous.Tag(), Blob: id, Spans: spans}, used, nil
}

const (
	blameRecordMagic     = "CBLAME\x00V1\x00"
	blameDefaultMaxSpans = uint64(4096)
)

// BlameAction identifies an audited blame index operation.
type BlameAction uint8

const (
	BlameActionIndex BlameAction = iota + 1
	BlameActionQuery
)

// BlameAuthorizer is constructor-only trusted authorization policy.
// Implementations must verify authentication, repository/path authorization,
// and policy currency before probing index state or returning line origins.
type BlameAuthorizer interface {
	AuthorizeBlame(ctx context.Context, scope metadata.Scope, source model.ChangesetID, path model.Path, action BlameAction) error
}

// BlameBlobReader fetches canonical framed blob bytes by BlobID for text
// attribution. Returned frames are hash/syntax verified via model.DecodeBlob.
type BlameBlobReader interface {
	ReadBlobFrame(ctx context.Context, scope metadata.Scope, id model.BlobID, maxFrameBytes uint64) ([]byte, error)
}

// BlameIndexLimits bounds persisted blame computation, history lifetimes,
// blob frame reads, and LCS attribution budgets. Zero never means unlimited.
type BlameIndexLimits struct {
	MaxBlobFrameBytes  uint64
	MaxLifetimeUpdates uint64
	MaxHistoryEntries  uint64
	LineOrigin         LineOriginBudget
}

func (l BlameIndexLimits) valid() bool {
	return l.MaxBlobFrameBytes >= 22 && l.MaxBlobFrameBytes <= 22+(1<<20) &&
		l.MaxLifetimeUpdates > 0 && l.MaxLifetimeUpdates <= 4096 &&
		l.MaxHistoryEntries > 0 && l.MaxHistoryEntries <= 4096 &&
		validLineOriginBudget(l.LineOrigin)
}

// BlameLineRange selects a zero-based half-open line interval [Start, End).
type BlameLineRange struct {
	Start, End uint64
}

// BlameQuery requests attributed line origins for (Source, Path).
type BlameQuery struct {
	Source                model.ChangesetID
	Path                  model.Path
	Range                 *BlameLineRange
	MaxSpans              uint64
	ExpectedPolicyVersion uint64
}

// BlameResult holds verified persisted line-attribution spans and explicit C2
// text properties (Empty, LineCount, HasFinalNewline).
type BlameResult struct {
	Repository      [16]byte
	Source          model.ChangesetID
	Path            model.Path
	Mode            model.OperationTag
	Blob            model.BlobID
	LineCount       uint64
	HasFinalNewline bool
	Empty           bool
	Spans           []LineOriginSpan
}

// BlameQueryUsage reports bounded blame attribution work and cache reuse.
type BlameQueryUsage struct {
	CacheHit     bool
	HistorySteps uint64
	Updates      uint64
	BlobBytes    uint64
	Lines        LineOriginUsage
}

// BlameIndex persistently computes, caches, and slices first-parent line
// attributions under an os.Root using PathHistoryIndex and BlameBlobReader.
type BlameIndex struct {
	mu      sync.Mutex
	root    *os.Root
	dir     string
	history *PathHistoryIndex
	blobs   BlameBlobReader
	auth    BlameAuthorizer
	limits  BlameIndexLimits
	seq     uint64
}

func blameValidScope(scope metadata.Scope) bool {
	return scope.Principal != "" && scope.Session != ""
}

// OpenBlameIndex opens or initializes a checksummed atomic os.Root blame index.
func OpenBlameIndex(
	ctx context.Context,
	dir string,
	history *PathHistoryIndex,
	blobs BlameBlobReader,
	auth BlameAuthorizer,
	limits BlameIndexLimits,
) (*BlameIndex, error) {
	if ctx == nil || dir == "" || history == nil || !history.validInitialized() ||
		isNilInterfaceValue(blobs) || isNilInterfaceValue(auth) || !limits.valid() {
		return nil, metadata.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, sub := range []string{dir, filepath.Join(dir, "entries"), filepath.Join(dir, "tmp")} {
		if err := os.MkdirAll(sub, 0o700); err != nil {
			return nil, err
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	idx := &BlameIndex{
		root:    root,
		dir:     dir,
		history: history,
		blobs:   blobs,
		auth:    auth,
		limits:  limits,
	}
	if err := idx.cleanupTemp(); err != nil {
		_ = root.Close()
		return nil, err
	}
	return idx, nil
}

// Close releases the underlying os.Root handle.
func (idx *BlameIndex) Close() error {
	if idx == nil {
		return nil
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if idx.root == nil {
		return nil
	}
	err := idx.root.Close()
	idx.root = nil
	return err
}

func (idx *BlameIndex) validInitialized() bool {
	return idx != nil && idx.history != nil && idx.history.validInitialized() &&
		!isNilInterfaceValue(idx.blobs) && !isNilInterfaceValue(idx.auth) && idx.limits.valid()
}

func (idx *BlameIndex) isClosed() bool {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	return idx.root == nil
}

func (idx *BlameIndex) cleanupTemp() error {
	entries, err := os.ReadDir(filepath.Join(idx.dir, "tmp"))
	if err != nil {
		return err
	}
	for _, e := range entries {
		_ = idx.root.Remove(filepath.Join("tmp", e.Name()))
	}
	return nil
}

func blameRecordRel(repo [16]byte, cs model.ChangesetID, path model.Path) string {
	rawCS, _ := cs.TypedID().MarshalBinary()
	pathSum := sha256.Sum256(path.Bytes())
	return filepath.Join("entries", hex.EncodeToString(repo[:])+"_"+hex.EncodeToString(rawCS)+"_"+hex.EncodeToString(pathSum[:]))
}

func blameCountTextStats(data []byte) (lineCount uint64, hasFinalNewline bool, empty bool) {
	if len(data) == 0 {
		return 0, false, true
	}
	hasFinalNewline = data[len(data)-1] == '\n'
	lineCount = uint64(bytes.Count(data, []byte{'\n'}))
	if !hasFinalNewline {
		lineCount++
	}
	return lineCount, hasFinalNewline, false
}

func blameEncodeRecord(r BlameResult) ([]byte, error) {
	rawCS, err := r.Source.TypedID().MarshalBinary()
	if err != nil {
		return nil, metadata.ErrInvalidArgument
	}
	rawBlob, err := r.Blob.TypedID().MarshalBinary()
	if err != nil {
		return nil, metadata.ErrInvalidArgument
	}
	p := r.Path.Bytes()
	if len(p) == 0 || len(p) > int(model.MaxPathBytes) || (r.Mode != model.SetRegular && r.Mode != model.SetExecutable) {
		return nil, metadata.ErrInvalidArgument
	}
	if uint64(len(r.Spans)) > blameDefaultMaxSpans {
		return nil, ErrLineOriginBudget
	}
	var flags byte
	if r.HasFinalNewline {
		flags |= 1
	}
	if r.Empty {
		flags |= 2
	}

	buf := make([]byte, 0, len(blameRecordMagic)+16+model.TypedIDSize+2+len(p)+1+model.TypedIDSize+8+1+4+len(r.Spans)*(16+model.TypedIDSize)+32)
	buf = append(buf, blameRecordMagic...)
	buf = append(buf, r.Repository[:]...)
	buf = append(buf, rawCS...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(p)))
	buf = append(buf, p...)
	buf = append(buf, byte(r.Mode))
	buf = append(buf, rawBlob...)
	buf = binary.BigEndian.AppendUint64(buf, r.LineCount)
	buf = append(buf, flags)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(r.Spans)))

	var prevEnd uint64
	for i, sp := range r.Spans {
		if sp.Start != prevEnd || sp.End <= sp.Start || sp.End > r.LineCount {
			return nil, metadata.ErrInvalidArgument
		}
		if i > 0 && r.Spans[i-1].Origin == sp.Origin {
			return nil, metadata.ErrInvalidArgument
		}
		rawOrig, err := sp.Origin.TypedID().MarshalBinary()
		if err != nil {
			return nil, metadata.ErrInvalidArgument
		}
		buf = binary.BigEndian.AppendUint64(buf, sp.Start)
		buf = binary.BigEndian.AppendUint64(buf, sp.End)
		buf = append(buf, rawOrig...)
		prevEnd = sp.End
	}
	if prevEnd != r.LineCount {
		return nil, metadata.ErrInvalidArgument
	}
	sum := sha256.Sum256(buf)
	buf = append(buf, sum[:]...)
	return buf, nil
}

func blameDecodeRecord(raw []byte) (BlameResult, error) {
	var r BlameResult
	minHeader := len(blameRecordMagic) + 16 + model.TypedIDSize + 2 + 1 + 1 + model.TypedIDSize + 8 + 1 + 4 + 32
	if len(raw) < minHeader || string(raw[:len(blameRecordMagic)]) != blameRecordMagic {
		return r, metadata.ErrCorruptData
	}
	body := raw[:len(raw)-32]
	wantSum := sha256.Sum256(body)
	if !bytes.Equal(wantSum[:], raw[len(raw)-32:]) {
		return r, metadata.ErrCorruptData
	}
	b := body[len(blameRecordMagic):]
	copy(r.Repository[:], b[:16])
	b = b[16:]
	cs, err := model.ParseChangesetID(b[:model.TypedIDSize])
	if err != nil {
		return r, metadata.ErrCorruptData
	}
	r.Source = cs
	b = b[model.TypedIDSize:]
	if len(b) < 2 {
		return r, metadata.ErrCorruptData
	}
	pLen := int(binary.BigEndian.Uint16(b[:2]))
	b = b[2:]
	if pLen == 0 || pLen > len(b) {
		return r, metadata.ErrCorruptData
	}
	path, err := model.NewPath(b[:pLen])
	if err != nil {
		return r, metadata.ErrCorruptData
	}
	r.Path = path
	b = b[pLen:]
	if len(b) < 1+model.TypedIDSize+8+1+4 {
		return r, metadata.ErrCorruptData
	}
	r.Mode = model.OperationTag(b[0])
	if r.Mode != model.SetRegular && r.Mode != model.SetExecutable {
		return r, metadata.ErrCorruptData
	}
	b = b[1:]
	blob, err := model.ParseBlobID(b[:model.TypedIDSize])
	if err != nil {
		return r, metadata.ErrCorruptData
	}
	r.Blob = blob
	b = b[model.TypedIDSize:]
	r.LineCount = binary.BigEndian.Uint64(b[:8])
	flags := b[8]
	r.HasFinalNewline = (flags & 1) != 0
	r.Empty = (flags & 2) != 0
	if r.Empty != (r.LineCount == 0) || (flags&^byte(3)) != 0 || (r.Empty && r.HasFinalNewline) {
		return r, metadata.ErrCorruptData
	}
	count := binary.BigEndian.Uint32(b[9:13])
	b = b[13:]
	if uint64(count) > blameDefaultMaxSpans || len(b) != int(count)*(16+model.TypedIDSize) {
		return r, metadata.ErrCorruptData
	}
	r.Spans = make([]LineOriginSpan, 0, count)
	var prevEnd uint64
	for i := uint32(0); i < count; i++ {
		st := binary.BigEndian.Uint64(b[:8])
		en := binary.BigEndian.Uint64(b[8:16])
		orig, err := model.ParseChangesetID(b[16 : 16+model.TypedIDSize])
		if err != nil || st != prevEnd || en <= st || en > r.LineCount {
			return BlameResult{}, metadata.ErrCorruptData
		}
		if i > 0 && r.Spans[i-1].Origin == orig {
			return BlameResult{}, metadata.ErrCorruptData
		}
		r.Spans = append(r.Spans, LineOriginSpan{Start: st, End: en, Origin: orig})
		prevEnd = en
		b = b[16+model.TypedIDSize:]
	}
	if prevEnd != r.LineCount {
		return BlameResult{}, metadata.ErrCorruptData
	}
	return r, nil
}

func (idx *BlameIndex) readCached(repo [16]byte, cs model.ChangesetID, path model.Path) (BlameResult, bool, error) {
	rel := blameRecordRel(repo, cs, path)
	idx.mu.Lock()
	if idx.root == nil {
		idx.mu.Unlock()
		return BlameResult{}, false, metadata.ErrUnavailable
	}
	f, err := idx.root.Open(rel)
	idx.mu.Unlock()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return BlameResult{}, false, nil
		}
		return BlameResult{}, false, err
	}
	defer f.Close()
	const maxBytes = int64(256*1024 + int(model.MaxPathBytes))
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return BlameResult{}, false, err
	}
	if int64(len(raw)) > maxBytes {
		return BlameResult{}, false, metadata.ErrCorruptData
	}
	res, err := blameDecodeRecord(raw)
	if err != nil {
		return BlameResult{}, false, err
	}
	if res.Repository != repo || res.Source != cs || res.Path != path {
		return BlameResult{}, false, metadata.ErrCorruptData
	}
	return res, true, nil
}

func (idx *BlameIndex) writeCompareIfAbsent(res BlameResult) error {
	encoded, err := blameEncodeRecord(res)
	if err != nil {
		return err
	}
	rel := blameRecordRel(res.Repository, res.Source, res.Path)
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if idx.root == nil {
		return metadata.ErrUnavailable
	}
	if existingFile, err := idx.root.Open(rel); err == nil {
		existing, rErr := io.ReadAll(io.LimitReader(existingFile, int64(len(encoded))+1))
		_ = existingFile.Close()
		if rErr != nil || !bytes.Equal(existing, encoded) {
			return metadata.ErrCorruptData
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	idx.seq++
	tmpRel := filepath.Join("tmp", fmt.Sprintf("blame-%d", idx.seq))
	tf, err := idx.root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	_, wErr := tf.Write(encoded)
	sErr := tf.Sync()
	cErr := tf.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		_ = idx.root.Remove(tmpRel)
		return metadata.ErrUnavailable
	}
	if err := idx.root.Link(tmpRel, rel); err != nil {
		_ = idx.root.Remove(tmpRel)
		if errors.Is(err, os.ErrExist) {
			existingFile, oErr := idx.root.Open(rel)
			if oErr != nil {
				return oErr
			}
			existing, rErr := io.ReadAll(io.LimitReader(existingFile, int64(len(encoded))+1))
			_ = existingFile.Close()
			if rErr != nil || !bytes.Equal(existing, encoded) {
				return metadata.ErrCorruptData
			}
			return nil
		}
		return err
	}
	_ = idx.root.Remove(tmpRel)
	return nil
}

func (idx *BlameIndex) readDecodedBlob(ctx context.Context, scope metadata.Scope, id model.BlobID, totalBytes *uint64) ([]byte, error) {
	frame, err := idx.blobs.ReadBlobFrame(ctx, scope, id, idx.limits.MaxBlobFrameBytes)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if uint64(len(frame)) > idx.limits.MaxBlobFrameBytes {
		return nil, ErrLineOriginBudget
	}
	if uint64(len(frame)) > idx.limits.LineOrigin.InputBytes+22 {
		return nil, ErrLineOriginBudget
	}
	var decoded bytes.Buffer
	if _, err := model.DecodeBlob(ctx, bytes.NewReader(frame), id, &decoded, idx.limits.LineOrigin.InputBytes); err != nil {
		return nil, err
	}
	*totalBytes += uint64(len(frame))
	return decoded.Bytes(), nil
}

func (idx *BlameIndex) collectLifetime(
	ctx context.Context,
	scope metadata.Scope,
	source model.ChangesetID,
	path model.Path,
	policyVersion uint64,
	used *BlameQueryUsage,
) ([]PathHistoryStep, error) {
	var all []PathHistoryStep
	var cursor string
	foundStart := false
	for !foundStart {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pg, err := idx.history.QueryPathHistory(ctx, scope, PathHistoryQuery{
			Start:                 source,
			Path:                  path,
			Cursor:                cursor,
			MaxEntries:            pathHistoryMaxPageEntries,
			ExpectedPolicyVersion: policyVersion,
		})
		if err != nil {
			return nil, err
		}
		for _, step := range pg.Entries {
			used.HistorySteps++
			if len(all) == 0 && !step.AfterPresent {
				return nil, ErrLineOriginAbsent
			}
			if uint64(len(all)) == idx.limits.MaxHistoryEntries {
				return nil, ErrLineOriginBudget
			}
			all = append(all, step)
			if !step.BeforePresent && step.AfterPresent {
				foundStart = true
				break
			}
		}
		if foundStart || pg.NextCursor == "" {
			break
		}
		cursor = pg.NextCursor
	}
	if len(all) == 0 {
		return nil, ErrLineOriginAbsent
	}
	if !foundStart {
		return nil, ErrLineOriginInput
	}
	return all, nil
}

func blameSliceResult(res BlameResult, r *BlameLineRange, maxSpans uint64) (BlameResult, error) {
	if r != nil && r.End <= r.Start {
		return BlameResult{}, ErrLineOriginInput
	}
	out := res
	out.Spans = nil
	for _, sp := range res.Spans {
		s := sp
		if r != nil {
			if s.End <= r.Start || s.Start >= r.End {
				continue
			}
			if s.Start < r.Start {
				s.Start = r.Start
			}
			if s.End > r.End {
				s.End = r.End
			}
		}
		if len(out.Spans) > 0 && out.Spans[len(out.Spans)-1].Origin == s.Origin && out.Spans[len(out.Spans)-1].End == s.Start {
			out.Spans[len(out.Spans)-1].End = s.End
			continue
		}
		if uint64(len(out.Spans)) == maxSpans {
			return BlameResult{}, ErrLineOriginBudget
		}
		out.Spans = append(out.Spans, s)
	}
	return out, nil
}

// IndexBlame computes and persists first-parent line attributions for
// (source, path) under scope using incremental cached parent reuse.
func (idx *BlameIndex) IndexBlame(
	ctx context.Context,
	scope metadata.Scope,
	source model.ChangesetID,
	path model.Path,
) (BlameResult, BlameQueryUsage, error) {
	var used BlameQueryUsage
	bad := func(err error) (BlameResult, BlameQueryUsage, error) {
		return BlameResult{}, used, err
	}
	if !idx.validInitialized() || ctx == nil || !blameValidScope(scope) || source.Validate() != nil || path.Validate() != nil {
		return bad(ErrLineOriginInput)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	if err := idx.auth.AuthorizeBlame(ctx, scope, source, path, BlameActionIndex); err != nil {
		return bad(err)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	if idx.isClosed() {
		return bad(metadata.ErrUnavailable)
	}
	return idx.computeOrLoad(ctx, scope, source, path, scope.PolicyVersion, &used)
}

func (idx *BlameIndex) computeOrLoad(
	ctx context.Context,
	scope metadata.Scope,
	source model.ChangesetID,
	path model.Path,
	policyVersion uint64,
	used *BlameQueryUsage,
) (BlameResult, BlameQueryUsage, error) {
	bad := func(err error) (BlameResult, BlameQueryUsage, error) {
		return BlameResult{}, *used, err
	}
	if cached, ok, err := idx.readCached(scope.Repository, source, path); err != nil {
		return bad(err)
	} else if ok {
		used.CacheHit = true
		if cached.Spans != nil {
			cached.Spans = append([]LineOriginSpan(nil), cached.Spans...)
		}
		return cached, *used, nil
	}

	lifetime, err := idx.collectLifetime(ctx, scope, source, path, policyVersion, used)
	if err != nil {
		return bad(err)
	}
	if uint64(len(lifetime)) > idx.limits.MaxLifetimeUpdates {
		return bad(ErrLineOriginBudget)
	}

	// Validate every state in the current lifetime is regular or executable text
	// and verify strict Before == prev.After continuity across steps.
	for i, ev := range lifetime {
		if !ev.AfterPresent || (ev.After.Tag() != model.SetRegular && ev.After.Tag() != model.SetExecutable) {
			return bad(ErrLineOriginInput)
		}
		if _, ok := ev.After.Target(); !ok {
			return bad(ErrLineOriginInput)
		}
		if i < len(lifetime)-1 {
			if !ev.BeforePresent || ev.Before != lifetime[i+1].After {
				return bad(ErrLineOriginInput)
			}
		} else if ev.BeforePresent {
			return bad(ErrLineOriginInput)
		}
	}

	// Find newest cached milestone inside the current lifetime so we only compute
	// subsequent transitions incrementally.
	baseIdx := len(lifetime) - 1
	var previous model.Operation
	var prevRes BlameResult
	var haveBase bool
	for i := 0; i < len(lifetime); i++ {
		ev := lifetime[i]
		if c, ok, err := idx.readCached(scope.Repository, ev.Changeset, path); err != nil {
			return bad(err)
		} else if ok {
			id, _ := ev.After.Target()
			if c.Mode != ev.After.Tag() || c.Blob != id {
				return bad(metadata.ErrCorruptData)
			}
			baseIdx = i - 1
			previous = ev.After
			prevRes = c
			haveBase = true
			break
		}
	}

	var prevContent []byte
	var prevContentLoaded bool
	if haveBase && baseIdx >= 0 {
		// Only load prevRes's blob if at least one remaining step changes blob ID.
		needPrevContent := false
		for i := baseIdx; i >= 0; i-- {
			id, _ := lifetime[i].After.Target()
			if id != prevRes.Blob {
				needPrevContent = true
				break
			}
		}
		if needPrevContent {
			prevContent, err = idx.readDecodedBlob(ctx, scope, prevRes.Blob, &used.BlobBytes)
			if err != nil {
				return bad(err)
			}
			if bytes.IndexByte(prevContent, 0) >= 0 {
				return bad(ErrLineOriginBinary)
			}
			prevContentLoaded = true
		}
	}

	var curRes BlameResult
	if haveBase {
		curRes = prevRes
	}
	for i := baseIdx; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return bad(err)
		}
		ev := lifetime[i]
		id, _ := ev.After.Target()
		priorID, hasPrior := previous.Target()
		if hasPrior && priorID == id {
			curRes.Source = ev.Changeset
			curRes.Mode = ev.After.Tag()
			if err := idx.writeCompareIfAbsent(curRes); err != nil {
				return bad(err)
			}
			previous = ev.After
			continue
		}
		if haveBase && !prevContentLoaded {
			prevContent, err = idx.readDecodedBlob(ctx, scope, prevRes.Blob, &used.BlobBytes)
			if err != nil {
				return bad(err)
			}
			if bytes.IndexByte(prevContent, 0) >= 0 {
				return bad(ErrLineOriginBinary)
			}
			prevContentLoaded = true
		}
		nextContent, err := idx.readDecodedBlob(ctx, scope, id, &used.BlobBytes)
		if err != nil {
			return bad(err)
		}
		var priorOrigins []model.ChangesetID
		for _, sp := range curRes.Spans {
			for line := sp.Start; line < sp.End; line++ {
				if err := ctx.Err(); err != nil {
					return bad(err)
				}
				priorOrigins = append(priorOrigins, sp.Origin)
			}
		}
		used.Updates++
		spans, work, err := DeriveFirstParentLineOrigins(ctx, ev.Changeset, prevContent, nextContent, priorOrigins, idx.limits.LineOrigin)
		used.Lines.InputBytes += work.InputBytes
		used.Lines.Lines += work.Lines
		used.Lines.Cells += work.Cells
		used.Lines.CompareBytes += work.CompareBytes
		if err != nil {
			return bad(err)
		}
		lineCount, hasFinalNL, empty := blameCountTextStats(nextContent)
		curRes = BlameResult{
			Repository:      scope.Repository,
			Source:          ev.Changeset,
			Path:            path,
			Mode:            ev.After.Tag(),
			Blob:            id,
			LineCount:       lineCount,
			HasFinalNewline: hasFinalNL,
			Empty:           empty,
			Spans:           spans,
		}
		if err := idx.writeCompareIfAbsent(curRes); err != nil {
			return bad(err)
		}
		prevContent = nextContent
		prevContentLoaded = true
		haveBase = true
		previous = ev.After
	}

	// If source itself did not modify path (lifetime[0].Changeset != source), persist
	// alias attribution for (source, path) reusing lifetime[0]'s verified spans.
	if curRes.Source != source {
		curRes.Source = source
		if err := idx.writeCompareIfAbsent(curRes); err != nil {
			return bad(err)
		}
	}
	if curRes.Spans != nil {
		curRes.Spans = append([]LineOriginSpan(nil), curRes.Spans...)
	}
	return curRes, *used, nil
}

// QueryBlame authorizes, enforces policy currency, loads or incrementally
// computes/persists first-parent line attributions for (Source, Path), and
// slices results to req.Range and req.MaxSpans.
func (idx *BlameIndex) QueryBlame(ctx context.Context, scope metadata.Scope, req BlameQuery) (BlameResult, BlameQueryUsage, error) {
	var used BlameQueryUsage
	bad := func(err error) (BlameResult, BlameQueryUsage, error) {
		return BlameResult{}, used, err
	}
	if !idx.validInitialized() || ctx == nil || !blameValidScope(scope) ||
		req.Source.Validate() != nil || req.Path.Validate() != nil ||
		req.MaxSpans == 0 || req.MaxSpans > idx.limits.LineOrigin.Spans {
		return bad(ErrLineOriginInput)
	}
	if req.Range != nil && req.Range.End <= req.Range.Start {
		return bad(ErrLineOriginInput)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	if err := idx.auth.AuthorizeBlame(ctx, scope, req.Source, req.Path, BlameActionQuery); err != nil {
		return bad(err)
	}
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	if idx.isClosed() {
		return bad(metadata.ErrUnavailable)
	}
	if req.ExpectedPolicyVersion != scope.PolicyVersion {
		return bad(metadata.ErrFailedPrecondition)
	}

	full, used, err := idx.computeOrLoad(ctx, scope, req.Source, req.Path, req.ExpectedPolicyVersion, &used)
	if err != nil {
		return bad(err)
	}
	sliced, err := blameSliceResult(full, req.Range, req.MaxSpans)
	if err != nil {
		return bad(err)
	}
	return sliced, used, nil
}
