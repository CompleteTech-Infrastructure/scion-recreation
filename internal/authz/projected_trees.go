//go:build darwin || linux

package authz

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"reflect"
	"sort"
	"strings"
	"sync"

	commonv1 "canopy.local/canopy/api/gen/common/v1"
	controlv1 "canopy.local/canopy/api/gen/control/v1"
	"canopy.local/canopy/internal/derived"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

const (
	ManifestFormatVersion      uint32 = 1
	ProjectionAlgorithmVersion uint32 = 1

	MaxProjectedTreePages   uint64 = 4096
	MaxProjectedEntries     uint64 = 4096
	MaxProjectedPathBytes   uint64 = 16 << 20
	MaxProjectedPageSize    uint32 = 128
	MaxProjectedCursorBytes int    = 512
	MaxRetainedProjections  int    = 4096

	manifestProjectionDomain  = "CANOPY\x00AUTH-MANIFEST\x00V1\x00"
	manifestChildHandleDomain = "CANOPY\x00AUTH-MANIFEST-CHILD\x00V1\x00"
	manifestCursorDomain      = "CANOPY\x00PROJ-CURSOR\x00V1\x00"
	descendantProofDomain     = "CANOPY\x00DESCENDANT-PROOF\x00V1\x00"
)

var (
	ErrProjectionInvalid     = errors.New("invalid tree projection input")
	ErrProjectionDenied      = errors.New("projected manifest unavailable")
	ErrProjectionStale       = errors.New("projected manifest version stale")
	ErrProjectionLimit       = errors.New("projected manifest resource exhausted")
	ErrProjectionCorrupt     = errors.New("corrupt tree data during projection")
	ErrProjectionUnavailable = errors.New("projection authority unavailable")
)

// TreeRootResolver resolves the authoritative root TreePageID for a source
// changeset revision inside a repository scope. Callers never supply raw
// TreePageIDs directly.
type TreeRootResolver interface {
	ResolveTreeRoot(ctx context.Context, scope RepositoryScope, revision model.ChangesetID) (derived.TreePageID, error)
}

// ProjectedEntryKind classifies a visible projected directory manifest entry.
type ProjectedEntryKind uint8

const (
	ProjectedEntryRegular ProjectedEntryKind = iota + 1
	ProjectedEntryExecutable
	ProjectedEntrySymlink
	ProjectedEntryDirectory
)

// ProjectedViewIdentity captures the versioned effective security view identity
// bound to a projected manifest without exposing raw tree digests or policy rules.
type ProjectedViewIdentity struct {
	EffectiveViewID  [32]byte
	PolicyVersion    uint64
	PolicyDigest     [32]byte
	AlgorithmVersion uint32
}

// DescendantBlobProof is an authority-signed reachability attestation for one
// readable file entry inside a projected manifest. It confers no rights by
// itself and binds repository, source revision, effective view, policy version,
// policy digest, exact path bytes, and target blob digest.
type DescendantBlobProof struct {
	Issuer          string
	KeyID           string
	Scope           RepositoryScope
	SourceRevision  model.ChangesetID
	EffectiveViewID [32]byte
	PolicyVersion   uint64
	PolicyDigest    [32]byte
	Path            []byte
	Blob            model.BlobID
	Signature       []byte
}

// ProjectedManifestEntry represents one visible child inside an authorized
// directory manifest. Hidden names, hidden child counts, raw TreePageIDs, and
// unreadable blob digests are omitted.
type ProjectedManifestEntry struct {
	Name              []byte
	Path              []byte
	Kind              ProjectedEntryKind
	Readable          bool
	Blob              model.BlobID
	BlobProof         *DescendantBlobProof
	ChildProjectionID [32]byte
}

// ProjectedManifestPage is a paginated traversable authorized directory manifest
// carrying an authority-issued versioned view identity and opaque projection ID.
type ProjectedManifestPage struct {
	Reference    *controlv1.AuthorizedManifestReference
	ViewIdentity ProjectedViewIdentity
	Selection    PathSelector
	Entries      []ProjectedManifestEntry
	NextCursor   string
}

// ProjectDirectoryRequest requests an authorized directory manifest at the
// current policy head for an authenticated session.
type ProjectDirectoryRequest struct {
	SourceRevision        model.ChangesetID
	Selection             PathSelector
	ExpectedPolicyVersion *uint64
	PageSize              uint32
	Cursor                string
}

// ProjectedManifestOptions bounds page reads, visible entry emission, path
// memory, and retained projection catalog entries.
type ProjectedManifestOptions struct {
	MaxPages               uint64
	MaxPageBytes           uint64
	MaxEntries             uint64
	MaxPathBytes           uint64
	MaxRetainedProjections int
}

// DefaultProjectedManifestOptions returns conservative bounds matching security-v1.
func DefaultProjectedManifestOptions() ProjectedManifestOptions {
	return ProjectedManifestOptions{
		MaxPages:               MaxProjectedTreePages,
		MaxPageBytes:           MaxProjectedTreePages * derived.MaxTreePageBytes,
		MaxEntries:             MaxProjectedEntries,
		MaxPathBytes:           MaxProjectedPathBytes,
		MaxRetainedProjections: MaxRetainedProjections,
	}
}

func (o ProjectedManifestOptions) validate() error {
	if o.MaxPages == 0 || o.MaxPages > MaxProjectedTreePages ||
		o.MaxPageBytes < derived.MaxTreePageBytes || o.MaxPageBytes > MaxProjectedTreePages*derived.MaxTreePageBytes ||
		o.MaxEntries == 0 || o.MaxEntries > MaxProjectedEntries ||
		o.MaxPathBytes < 4096 || o.MaxPathBytes > MaxProjectedPathBytes ||
		o.MaxRetainedProjections < 1 || o.MaxRetainedProjections > MaxRetainedProjections {
		return ErrProjectionInvalid
	}
	return nil
}

type projectionCatalogRecord struct {
	handleID        [32]byte
	manifestID      [32]byte
	scope           RepositoryScope
	principal       PrincipalID
	sessionID       [32]byte
	effectiveViewID [32]byte
	policyVersion   uint64
	policyDigest    [32]byte
	sourceRevision  model.ChangesetID
	selection       PathSelector
	selectionDigest [32]byte
}

// ProjectedManifestService projects persistent bounded directory trees into
// traversable manifests filtered by active repository and path policy.
type ProjectedManifestService struct {
	authority *PolicyAuthority
	trees     derived.TreeCandidateReader
	roots     TreeRootResolver
	opts      ProjectedManifestOptions

	mu          sync.Mutex
	catalog     map[[32]byte]projectionCatalogRecord
	catalogRing [][32]byte
}

func isNilInterface(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	}
	return false
}

// NewProjectedManifestService constructs a bounded projection authority backed by
// PolicyAuthority, a TreeCandidateReader, and a trusted TreeRootResolver.
func NewProjectedManifestService(authority *PolicyAuthority, trees derived.TreeCandidateReader, roots TreeRootResolver, opts ProjectedManifestOptions) (*ProjectedManifestService, error) {
	if authority == nil || isNilInterface(trees) || isNilInterface(roots) || opts.validate() != nil {
		return nil, ErrProjectionInvalid
	}
	return &ProjectedManifestService{
		authority: authority,
		trees:     trees,
		roots:     roots,
		opts:      opts,
		catalog:   make(map[[32]byte]projectionCatalogRecord),
	}, nil
}

func clonePathSelector(sel PathSelector) PathSelector {
	if sel.Root {
		return PathSelector{Root: true}
	}
	return PathSelector{Path: bytes.Clone(sel.Path)}
}

func cloneDescendantProof(p *DescendantBlobProof) *DescendantBlobProof {
	if p == nil {
		return nil
	}
	return &DescendantBlobProof{
		Issuer:          strings.Clone(p.Issuer),
		KeyID:           strings.Clone(p.KeyID),
		Scope:           RepositoryScope{TenantID: strings.Clone(p.Scope.TenantID), RepositoryID: strings.Clone(p.Scope.RepositoryID)},
		SourceRevision:  p.SourceRevision,
		EffectiveViewID: p.EffectiveViewID,
		PolicyVersion:   p.PolicyVersion,
		PolicyDigest:    p.PolicyDigest,
		Path:            bytes.Clone(p.Path),
		Blob:            p.Blob,
		Signature:       bytes.Clone(p.Signature),
	}
}

func cloneManifestEntry(e ProjectedManifestEntry) ProjectedManifestEntry {
	return ProjectedManifestEntry{
		Name:              bytes.Clone(e.Name),
		Path:              bytes.Clone(e.Path),
		Kind:              e.Kind,
		Readable:          e.Readable,
		Blob:              e.Blob,
		BlobProof:         cloneDescendantProof(e.BlobProof),
		ChildProjectionID: e.ChildProjectionID,
	}
}

func selectionDigest(sel PathSelector) [32]byte {
	b := []byte("CANOPY\x00SEL\x00V1\x00")
	if sel.Root {
		b = append(b, 1)
	} else {
		b = append(b, 0)
		b = binary.BigEndian.AppendUint32(b, uint32(len(sel.Path)))
		b = append(b, sel.Path...)
	}
	return sha256.Sum256(b)
}

func computeChildDirProjectionID(
	scope RepositoryScope,
	sourceRevision model.ChangesetID,
	viewID [32]byte,
	policyVersion uint64,
	policyDigest [32]byte,
	algVersion uint32,
	sel PathSelector,
) [32]byte {
	srcRaw, _ := sourceRevision.TypedID().MarshalBinary()
	b := []byte(manifestChildHandleDomain)
	b = appendScope(b, scope)
	b = append(b, srcRaw...)
	b = append(b, viewID[:]...)
	b = binary.BigEndian.AppendUint64(b, policyVersion)
	b = append(b, policyDigest[:]...)
	b = binary.BigEndian.AppendUint32(b, algVersion)
	selDig := selectionDigest(sel)
	b = append(b, selDig[:]...)
	return sha256.Sum256(b)
}

func computeManifestProjectionID(
	scope RepositoryScope,
	sourceRevision model.ChangesetID,
	viewID [32]byte,
	policyVersion uint64,
	policyDigest [32]byte,
	algVersion uint32,
	sel PathSelector,
	entries []ProjectedManifestEntry,
) [32]byte {
	srcRaw, _ := sourceRevision.TypedID().MarshalBinary()
	b := []byte(manifestProjectionDomain)
	b = appendScope(b, scope)
	b = append(b, srcRaw...)
	b = append(b, viewID[:]...)
	b = binary.BigEndian.AppendUint64(b, policyVersion)
	b = append(b, policyDigest[:]...)
	b = binary.BigEndian.AppendUint32(b, algVersion)
	selDig := selectionDigest(sel)
	b = append(b, selDig[:]...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(entries)))
	for _, e := range entries {
		b = append(b, byte(e.Kind))
		b = binary.BigEndian.AppendUint32(b, uint32(len(e.Path)))
		b = append(b, e.Path...)
		if e.Readable {
			b = append(b, 1)
			blobRaw, _ := e.Blob.TypedID().MarshalBinary()
			b = append(b, blobRaw...)
		} else {
			b = append(b, 0)
		}
		if e.Kind == ProjectedEntryDirectory {
			b = append(b, e.ChildProjectionID[:]...)
		}
	}
	return sha256.Sum256(b)
}

func descendantProofTranscript(
	issuer, keyID string,
	scope RepositoryScope,
	sourceRevision model.ChangesetID,
	viewID [32]byte,
	policyVersion uint64,
	policyDigest [32]byte,
	path []byte,
	blob model.BlobID,
) ([]byte, error) {
	if !boundedIdentityClaim(issuer) || !boundedIdentityClaim(keyID) || !repositoryScopeValid(scope) ||
		sourceRevision.Validate() != nil || viewID == ([32]byte{}) || model.ValidatePath(path) != nil ||
		blob.Validate() != nil {
		return nil, ErrProjectionInvalid
	}
	srcRaw, err := sourceRevision.TypedID().MarshalBinary()
	if err != nil {
		return nil, ErrProjectionInvalid
	}
	blobRaw, err := blob.TypedID().MarshalBinary()
	if err != nil {
		return nil, ErrProjectionInvalid
	}
	b := []byte(descendantProofDomain)
	b = appendFramedString(b, issuer)
	b = appendFramedString(b, keyID)
	b = appendScope(b, scope)
	b = append(b, srcRaw...)
	b = append(b, viewID[:]...)
	b = binary.BigEndian.AppendUint64(b, policyVersion)
	b = append(b, policyDigest[:]...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(path)))
	b = append(b, path...)
	b = append(b, blobRaw...)
	b = append(b, pathBit(PathRead))
	return b, nil
}

func signDescendantBlobProof(
	issuer, keyID string,
	key ed25519.PrivateKey,
	scope RepositoryScope,
	sourceRevision model.ChangesetID,
	viewID [32]byte,
	policyVersion uint64,
	policyDigest [32]byte,
	path []byte,
	blob model.BlobID,
) (*DescendantBlobProof, error) {
	transcript, err := descendantProofTranscript(issuer, keyID, scope, sourceRevision, viewID, policyVersion, policyDigest, path, blob)
	if err != nil {
		return nil, err
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrProjectionUnavailable
	}
	return &DescendantBlobProof{
		Issuer:          issuer,
		KeyID:           keyID,
		Scope:           scope,
		SourceRevision:  sourceRevision,
		EffectiveViewID: viewID,
		PolicyVersion:   policyVersion,
		PolicyDigest:    policyDigest,
		Path:            bytes.Clone(path),
		Blob:            blob,
		Signature:       ed25519.Sign(key, transcript),
	}, nil
}

// VerifyDescendantBlobProof verifies that proof is an authentic authority-issued
// reachability attestation bound to the caller's exact scope, session view,
// source revision, path bytes, blob digest, and current policy version.
func VerifyDescendantBlobProof(
	ctx context.Context,
	authorityKeys map[string]map[string]ed25519.PublicKey,
	scope RepositoryScope,
	actor VerifiedSession,
	sourceRevision model.ChangesetID,
	path []byte,
	blob model.BlobID,
	policyVersion uint64,
	policyDigest [32]byte,
	proof *DescendantBlobProof,
) error {
	if ctx == nil {
		return ErrProjectionInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if proof == nil || !repositoryScopeValid(scope) || sourceRevision.Validate() != nil ||
		model.ValidatePath(path) != nil || blob.Validate() != nil {
		return ErrProjectionDenied
	}
	claims := actor.Claims()
	if ScopeForSession(claims) != scope {
		return ErrProjectionDenied
	}
	expectedView := computeEffectiveViewID(scope, claims.Principal, claims.Session, policyVersion, policyDigest)
	if proof.Scope != scope ||
		proof.SourceRevision != sourceRevision ||
		!bytes.Equal(proof.Path, path) ||
		proof.Blob != blob ||
		proof.PolicyVersion != policyVersion ||
		proof.PolicyDigest != policyDigest ||
		proof.EffectiveViewID != expectedView {
		return ErrProjectionDenied
	}
	transcript, err := descendantProofTranscript(
		proof.Issuer, proof.KeyID, scope, sourceRevision, expectedView,
		policyVersion, policyDigest, path, blob,
	)
	if err != nil {
		return ErrProjectionDenied
	}
	key := authorityKeys[proof.Issuer][proof.KeyID]
	if len(key) != ed25519.PublicKeySize || len(proof.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(key, transcript, proof.Signature) {
		return ErrProjectionDenied
	}
	return nil
}

// projectedCursorTokenLen = 16 (domain) + 32 (handle) + 32 (manifest) + 8 (policyVer) + 32 (selDigest) + 4 (pageSize) + 8 (nextIndex) = 132 bytes.
const projectedCursorRawBytes = 16 + 32 + 32 + 8 + 32 + 4 + 8

func encodeProjectedCursor(handleID, manifestID [32]byte, policyVersion uint64, selDigest [32]byte, pageSize uint32, nextIndex uint64) string {
	var raw [projectedCursorRawBytes]byte
	copy(raw[:16], manifestCursorDomain[:16])
	copy(raw[16:48], handleID[:])
	copy(raw[48:80], manifestID[:])
	binary.BigEndian.PutUint64(raw[80:88], policyVersion)
	copy(raw[88:120], selDigest[:])
	binary.BigEndian.PutUint32(raw[120:124], pageSize)
	binary.BigEndian.PutUint64(raw[124:132], nextIndex)
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func decodeProjectedCursor(cursor string, handleID, manifestID [32]byte, policyVersion uint64, selDigest [32]byte, pageSize uint32) (uint64, error) {
	if cursor == "" {
		return 0, nil
	}
	expectedEncodedLen := base64.RawURLEncoding.EncodedLen(projectedCursorRawBytes)
	if len(cursor) > MaxProjectedCursorBytes || len(cursor) != expectedEncodedLen {
		return 0, ErrProjectionInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(raw) != projectedCursorRawBytes ||
		base64.RawURLEncoding.EncodeToString(raw) != cursor {
		return 0, ErrProjectionInvalid
	}
	if !bytes.Equal(raw[:16], []byte(manifestCursorDomain[:16])) {
		return 0, ErrProjectionInvalid
	}
	var curHandle, curManifest, curSel [32]byte
	copy(curHandle[:], raw[16:48])
	copy(curManifest[:], raw[48:80])
	curVer := binary.BigEndian.Uint64(raw[80:88])
	copy(curSel[:], raw[88:120])
	curSize := binary.BigEndian.Uint32(raw[120:124])
	nextIdx := binary.BigEndian.Uint64(raw[124:132])
	if curHandle != handleID || curManifest != manifestID || curVer != policyVersion ||
		curSel != selDigest || curSize != pageSize || nextIdx == 0 {
		return 0, ErrProjectionInvalid
	}
	return nextIdx, nil
}

func mapTreeReadError(ctx context.Context, err error) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, metadata.ErrUnavailable), errors.Is(err, ErrProjectionUnavailable):
		return ErrProjectionUnavailable
	case errors.Is(err, metadata.ErrResourceExhausted), errors.Is(err, ErrProjectionLimit):
		return ErrProjectionLimit
	default:
		return ErrProjectionCorrupt
	}
}

type walkBudgetState struct {
	pagesLeft     uint64
	pageBytesLeft uint64
}

func (b *walkBudgetState) fetchPage(ctx context.Context, reader derived.TreeCandidateReader, id derived.TreePageID) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b.pagesLeft == 0 {
		return nil, ErrProjectionLimit
	}
	b.pagesLeft--
	frame, err := reader.GetCandidate(ctx, id)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, mapTreeReadError(ctx, err)
	}
	if len(frame) > derived.MaxTreePageBytes {
		return nil, ErrProjectionCorrupt
	}
	if uint64(len(frame)) > b.pageBytesLeft {
		return nil, ErrProjectionLimit
	}
	b.pageBytesLeft -= uint64(len(frame))
	return frame, nil
}

// navigateToDirectory navigates from rootTree along selection.Path and returns
// the target directory's TreePageID. Missing paths or non-directory targets
// return ErrProjectionDenied so hidden/missing/file paths remain indistinguishable.
func navigateToDirectory(
	ctx context.Context,
	rootTree derived.TreePageID,
	sel PathSelector,
	reader derived.TreeCandidateReader,
	budget *walkBudgetState,
) (derived.TreePageID, []byte, error) {
	if sel.Root {
		return rootTree, nil, nil
	}
	raw := sel.Path
	current := rootTree
	start, pos := 0, 0
	end := bytes.IndexByte(raw, '/')
	if end < 0 {
		end = len(raw)
	}
	activeInComponent := make(map[derived.TreePageID]bool)
	for {
		if err := ctx.Err(); err != nil {
			return derived.TreePageID{}, nil, err
		}
		if activeInComponent[current] {
			return derived.TreePageID{}, nil, ErrProjectionCorrupt
		}
		activeInComponent[current] = true
		frame, err := budget.fetchPage(ctx, reader, current)
		if err != nil {
			return derived.TreePageID{}, nil, err
		}
		var dirPrefix []byte
		if start != 0 {
			dirPrefix = raw[:start-1]
		}
		page, err := derived.DecodeTreePageAt(frame, current, dirPrefix, raw[start:pos])
		if err != nil {
			return derived.TreePageID{}, nil, ErrProjectionCorrupt
		}
		if !bytes.HasPrefix(raw[pos:end], page.Label) {
			return derived.TreePageID{}, nil, ErrProjectionDenied
		}
		pos += len(page.Label)
		if pos == end {
			if page.Tag != 4 {
				return derived.TreePageID{}, nil, ErrProjectionDenied
			}
			if end == len(raw) {
				return page.Directory, raw, nil
			}
			clear(activeInComponent)
			current = page.Directory
			start, pos = end+1, end+1
			n := bytes.IndexByte(raw[start:], '/')
			end = len(raw)
			if n >= 0 {
				end = start + n
			}
			continue
		}
		edge := raw[pos]
		idx := sort.Search(len(page.Children), func(i int) bool { return page.Children[i].Edge >= edge })
		if idx == len(page.Children) || page.Children[idx].Edge != edge {
			return derived.TreePageID{}, nil, ErrProjectionDenied
		}
		current = page.Children[idx].ID
		pos++
	}
}

func entryKindFromTag(tag byte) (ProjectedEntryKind, bool) {
	switch tag {
	case 1:
		return ProjectedEntryRegular, true
	case 2:
		return ProjectedEntryExecutable, true
	case 3:
		return ProjectedEntrySymlink, true
	case 4:
		return ProjectedEntryDirectory, true
	default:
		return 0, false
	}
}

// projectSingleDirectory walks ONLY the radix trie pages of dirPage (never
// descending into p.Directory subtrees), filtering immediate children under
// pathEngine and sorting permitted entries in unsigned raw-byte order.
func (s *ProjectedManifestService) projectSingleDirectory(
	ctx context.Context,
	dirPage derived.TreePageID,
	dirPrefix []byte,
	budget *walkBudgetState,
	pathEngine *PathPolicyEngine,
	principal PrincipalID,
	scope RepositoryScope,
	sourceRevision model.ChangesetID,
	viewID [32]byte,
	policyVersion uint64,
	policyDigest [32]byte,
) ([]ProjectedManifestEntry, error) {
	type radixFrame struct {
		id         derived.TreePageID
		prefixLen  int
		edge       byte
		appendEdge bool
		exit       bool
	}
	stack := []radixFrame{{id: dirPage}}
	active := make(map[derived.TreePageID]bool)
	compBuf := make([]byte, 0, 256)
	var entries []ProjectedManifestEntry
	var visiblePathBytes uint64

	dirBaseLen := len(dirPrefix)
	if dirBaseLen != 0 {
		dirBaseLen++ // '/'
	}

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
		if active[w.id] || w.prefixLen > len(compBuf) {
			return nil, ErrProjectionCorrupt
		}
		compBuf = compBuf[:w.prefixLen]
		if w.appendEdge {
			if uint64(dirBaseLen+len(compBuf)+1) > model.MaxPathBytes {
				return nil, ErrProjectionCorrupt
			}
			compBuf = append(compBuf, w.edge)
		}

		frame, err := budget.fetchPage(ctx, s.trees, w.id)
		if err != nil {
			return nil, err
		}
		page, err := derived.DecodeTreePageAt(frame, w.id, dirPrefix, compBuf)
		if err != nil {
			return nil, ErrProjectionCorrupt
		}
		active[w.id] = true
		stack = append(stack, radixFrame{id: w.id, exit: true})

		if uint64(dirBaseLen+len(compBuf)+len(page.Label)) > model.MaxPathBytes {
			return nil, ErrProjectionCorrupt
		}
		compBuf = append(compBuf, page.Label...)

		if page.Tag != 0 {
			kind, ok := entryKindFromTag(page.Tag)
			if !ok {
				return nil, ErrProjectionCorrupt
			}
			fullPath := make([]byte, 0, dirBaseLen+len(compBuf))
			if len(dirPrefix) != 0 {
				fullPath = append(fullPath, dirPrefix...)
				fullPath = append(fullPath, '/')
			}
			fullPath = append(fullPath, compBuf...)
			if model.ValidatePath(fullPath) != nil {
				return nil, ErrProjectionCorrupt
			}
			sel := PathSelector{Path: fullPath}
			// Omit untraversable entries completely without placeholders or counts.
			if pathEngine.pathAllowed(principal, sel, PathTraverse) {
				if uint64(len(entries)) >= s.opts.MaxEntries {
					return nil, ErrProjectionLimit
				}
				entryBytes := uint64(len(compBuf)) + uint64(len(fullPath))
				if entryBytes > s.opts.MaxPathBytes-visiblePathBytes {
					return nil, ErrProjectionLimit
				}
				visiblePathBytes += entryBytes
				entry := ProjectedManifestEntry{
					Name: bytes.Clone(compBuf),
					Path: fullPath,
					Kind: kind,
				}
				if kind == ProjectedEntryDirectory {
					entry.ChildProjectionID = computeChildDirProjectionID(
						scope, sourceRevision, viewID, policyVersion, policyDigest, ProjectionAlgorithmVersion, sel,
					)
				} else if pathEngine.pathAllowed(principal, sel, PathRead) {
					proof, err := signDescendantBlobProof(
						s.authority.signerIssuer,
						s.authority.signerKeyID,
						s.authority.signerKey,
						scope,
						sourceRevision,
						viewID,
						policyVersion,
						policyDigest,
						fullPath,
						page.Blob,
					)
					if err != nil {
						return nil, err
					}
					entry.Readable = true
					entry.Blob = page.Blob
					entry.BlobProof = proof
				}
				entries = append(entries, entry)
			}
		}

		// Push radix continuation children in this directory ONLY; never descend into page.Directory.
		for _, child := range page.Children {
			if len(stack) >= 4096 {
				return nil, ErrProjectionLimit
			}
			stack = append(stack, radixFrame{
				id:         child.ID,
				prefixLen:  len(compBuf),
				edge:       child.Edge,
				appendEdge: true,
			})
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		return bytes.Compare(entries[i].Path, entries[j].Path) < 0
	})
	return entries, nil
}

func (s *ProjectedManifestService) retainCatalogRecord(rec projectionCatalogRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.catalog[rec.handleID]; exists {
		s.catalog[rec.handleID] = rec
		return
	}
	for len(s.catalogRing) >= s.opts.MaxRetainedProjections {
		evict := s.catalogRing[0]
		s.catalogRing = s.catalogRing[1:]
		delete(s.catalog, evict)
	}
	s.catalog[rec.handleID] = rec
	s.catalogRing = append(s.catalogRing, rec.handleID)
}

func (s *ProjectedManifestService) lookupCatalogRecord(id [32]byte) (projectionCatalogRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.catalog[id]
	return rec, ok
}

func (s *ProjectedManifestService) authorizeAndProject(
	ctx context.Context,
	scope RepositoryScope,
	actor VerifiedSession,
	claims SessionClaims,
	head PolicyVersionRecord,
	sourceRevision model.ChangesetID,
	sel PathSelector,
	handleOverride *[32]byte,
	pageSize uint32,
	cursor string,
) (ProjectedManifestPage, error) {
	repoEngine, pathEngine, err := s.authority.compileEngines(head.Snapshot)
	if err != nil {
		return ProjectedManifestPage{}, ErrProjectionUnavailable
	}
	_ = repoEngine
	id := identityFromSession(claims, s.authority.verifier.audience)
	viewID := computeEffectiveViewID(scope, claims.Principal, claims.Session, head.Version, head.Digest)

	// Authorize BEFORE touching TreeRootResolver or TreeCandidateReader so
	// denied callers cannot probe tree existence, cache warmth, or page work.
	if _, err := pathEngine.Evaluate(ctx, id, scope, head.Version, sel, PathList); err != nil {
		s.authority.auditFail(ctx, scope, claims, AuditAuthzDecision, "project_manifest", "projection", AuditResultDeny, head.Version, head.Digest, [32]byte{}, "path_denied")
		return ProjectedManifestPage{}, ErrProjectionDenied
	}

	rootTree, err := s.roots.ResolveTreeRoot(ctx, scope, sourceRevision)
	if err != nil {
		if ctx.Err() != nil {
			return ProjectedManifestPage{}, ctx.Err()
		}
		if errors.Is(err, metadata.ErrNotFound) || errors.Is(err, ErrPathDenied) {
			return ProjectedManifestPage{}, ErrProjectionDenied
		}
		if errors.Is(err, metadata.ErrUnavailable) || errors.Is(err, ErrProjectionUnavailable) {
			return ProjectedManifestPage{}, ErrProjectionUnavailable
		}
		return ProjectedManifestPage{}, ErrProjectionCorrupt
	}
	if rootTree.Validate() != nil {
		return ProjectedManifestPage{}, ErrProjectionCorrupt
	}

	budget := walkBudgetState{
		pagesLeft:     s.opts.MaxPages,
		pageBytesLeft: s.opts.MaxPageBytes,
	}
	dirPage, dirPrefix, err := navigateToDirectory(ctx, rootTree, sel, s.trees, &budget)
	if err != nil {
		return ProjectedManifestPage{}, err
	}

	entries, err := s.projectSingleDirectory(
		ctx, dirPage, dirPrefix, &budget, pathEngine, claims.Principal,
		scope, sourceRevision, viewID, head.Version, head.Digest,
	)
	if err != nil {
		return ProjectedManifestPage{}, err
	}

	manifestID := computeManifestProjectionID(
		scope, sourceRevision, viewID, head.Version, head.Digest,
		ProjectionAlgorithmVersion, sel, entries,
	)
	cursorHandle := manifestID
	if handleOverride != nil {
		cursorHandle = *handleOverride
	}
	selDig := selectionDigest(sel)
	startIdx, err := decodeProjectedCursor(cursor, cursorHandle, manifestID, head.Version, selDig, pageSize)
	if err != nil {
		return ProjectedManifestPage{}, err
	}
	if startIdx > uint64(len(entries)) {
		return ProjectedManifestPage{}, ErrProjectionInvalid
	}

	// Re-verify current policy version and revocation state before emitting any manifest.
	latestHead, err := s.authority.store.CurrentPolicyHead(ctx, scope)
	if err != nil {
		return ProjectedManifestPage{}, ErrProjectionUnavailable
	}
	if latestHead.Version != head.Version || latestHead.Digest != head.Digest {
		return ProjectedManifestPage{}, ErrProjectionStale
	}
	if rev, err := s.authority.store.IsPolicyVersionRevoked(ctx, scope, head.Version); err != nil {
		return ProjectedManifestPage{}, ErrProjectionUnavailable
	} else if rev {
		return ProjectedManifestPage{}, ErrProjectionStale
	}
	if err := s.authority.checkActorSession(ctx, scope, actor); err != nil {
		return ProjectedManifestPage{}, ErrUnauthenticated
	}

	_, ms, err := readSafeClock(ctx, s.authority.clock)
	if err != nil {
		return ProjectedManifestPage{}, ErrProjectionUnavailable
	}
	if _, err := s.authority.store.AppendAudit(ctx, PolicyAuditRecord{
		TimestampMillis: ms,
		Kind:            AuditAuthzDecision,
		Scope:           scope,
		Principal:       claims.Principal,
		SessionID:       claims.Session,
		Action:          "project_manifest",
		ResourceClass:   "projection",
		Result:          AuditResultAllow,
		PolicyVersion:   head.Version,
		PolicyDigest:    head.Digest,
		EffectiveViewID: viewID,
		TargetID:        manifestID,
		ReasonCode:      "allow",
	}); err != nil {
		return ProjectedManifestPage{}, ErrProjectionUnavailable
	}

	// Register this manifest and each visible traversable child directory handle.
	s.retainCatalogRecord(projectionCatalogRecord{
		handleID:        manifestID,
		manifestID:      manifestID,
		scope:           scope,
		principal:       claims.Principal,
		sessionID:       claims.Session,
		effectiveViewID: viewID,
		policyVersion:   head.Version,
		policyDigest:    head.Digest,
		sourceRevision:  sourceRevision,
		selection:       clonePathSelector(sel),
		selectionDigest: selDig,
	})
	for _, entry := range entries {
		if entry.Kind != ProjectedEntryDirectory {
			continue
		}
		childSel := PathSelector{Path: bytes.Clone(entry.Path)}
		s.retainCatalogRecord(projectionCatalogRecord{
			handleID:        entry.ChildProjectionID,
			manifestID:      [32]byte{},
			scope:           scope,
			principal:       claims.Principal,
			sessionID:       claims.Session,
			effectiveViewID: viewID,
			policyVersion:   head.Version,
			policyDigest:    head.Digest,
			sourceRevision:  sourceRevision,
			selection:       childSel,
			selectionDigest: selectionDigest(childSel),
		})
	}

	endIdx := startIdx + uint64(pageSize)
	if endIdx > uint64(len(entries)) {
		endIdx = uint64(len(entries))
	}
	pageEntries := make([]ProjectedManifestEntry, 0, endIdx-startIdx)
	for i := startIdx; i < endIdx; i++ {
		pageEntries = append(pageEntries, cloneManifestEntry(entries[i]))
	}
	var nextCursor string
	if endIdx < uint64(len(entries)) {
		nextCursor = encodeProjectedCursor(cursorHandle, manifestID, head.Version, selDig, pageSize, endIdx)
	}

	return ProjectedManifestPage{
		Reference: &controlv1.AuthorizedManifestReference{
			FormatVersion: ManifestFormatVersion,
			ProjectionId: &controlv1.ProjectionId{
				Value: append([]byte(nil), manifestID[:]...),
			},
		},
		ViewIdentity: ProjectedViewIdentity{
			EffectiveViewID:  viewID,
			PolicyVersion:    head.Version,
			PolicyDigest:     head.Digest,
			AlgorithmVersion: ProjectionAlgorithmVersion,
		},
		Selection:  clonePathSelector(sel),
		Entries:    pageEntries,
		NextCursor: nextCursor,
	}, nil
}

// ProjectDirectory authorizes the caller under current repository/path policy,
// resolves and filters only visible immediate entries at req.Selection, and
// emits a paginated traversable ProjectedManifestPage with versioned view ID.
func (s *ProjectedManifestService) ProjectDirectory(ctx context.Context, scope RepositoryScope, actor VerifiedSession, req ProjectDirectoryRequest) (ProjectedManifestPage, error) {
	if s == nil || ctx == nil {
		return ProjectedManifestPage{}, ErrProjectionInvalid
	}
	if err := ctx.Err(); err != nil {
		return ProjectedManifestPage{}, err
	}
	if !repositoryScopeValid(scope) || req.SourceRevision.Validate() != nil || !pathSelectorValid(req.Selection) ||
		req.PageSize == 0 || req.PageSize > MaxProjectedPageSize || len(req.Cursor) > MaxProjectedCursorBytes {
		return ProjectedManifestPage{}, ErrProjectionInvalid
	}
	if err := s.authority.checkActorSession(ctx, scope, actor); err != nil {
		return ProjectedManifestPage{}, ErrUnauthenticated
	}
	claims := actor.Claims()

	head, err := s.authority.store.CurrentPolicyHead(ctx, scope)
	if err != nil {
		if errors.Is(err, metadata.ErrNotFound) {
			return ProjectedManifestPage{}, ErrProjectionDenied
		}
		return ProjectedManifestPage{}, ErrProjectionUnavailable
	}
	if req.ExpectedPolicyVersion != nil && *req.ExpectedPolicyVersion != head.Version {
		s.authority.auditFail(ctx, scope, claims, AuditAuthzDecision, "project_manifest", "projection", AuditResultConflict, head.Version, head.Digest, [32]byte{}, "policy_version_mismatch")
		return ProjectedManifestPage{}, ErrProjectionStale
	}
	if rev, err := s.authority.store.IsPolicyVersionRevoked(ctx, scope, head.Version); err != nil {
		return ProjectedManifestPage{}, ErrProjectionUnavailable
	} else if rev {
		s.authority.auditFail(ctx, scope, claims, AuditAuthzDecision, "project_manifest", "projection", AuditResultRevoked, head.Version, head.Digest, [32]byte{}, "policy_revoked")
		return ProjectedManifestPage{}, ErrProjectionStale
	}

	return s.authorizeAndProject(ctx, scope, actor, claims, head, req.SourceRevision, req.Selection, nil, req.PageSize, req.Cursor)
}

// ResolveProjectionRead resolves a previously issued manifest projection ID or
// view-scoped ChildProjectionID under an active freshness-verified projection
// grant, re-checking current policy freshness and directory ACLs before returning.
func (s *ProjectedManifestService) ResolveProjectionRead(
	ctx context.Context,
	scope RepositoryScope,
	actor VerifiedSession,
	guard *PolicyFreshnessGuard,
	grant IssuedGrant,
	in *commonv1.ProjectionReadInput,
	pageSize uint32,
	cursor string,
) (ProjectedManifestPage, error) {
	if s == nil || ctx == nil || guard == nil || in == nil {
		return ProjectedManifestPage{}, ErrProjectionInvalid
	}
	if err := ctx.Err(); err != nil {
		return ProjectedManifestPage{}, err
	}
	if !repositoryScopeValid(scope) || len(in.ProjectionId) != 32 ||
		pageSize == 0 || pageSize > MaxProjectedPageSize || len(cursor) > MaxProjectedCursorBytes {
		return ProjectedManifestPage{}, ErrProjectionInvalid
	}
	if err := s.authority.checkActorSession(ctx, scope, actor); err != nil {
		return ProjectedManifestPage{}, ErrUnauthenticated
	}
	claims := actor.Claims()

	var requestedID [32]byte
	copy(requestedID[:], in.ProjectionId)
	if requestedID == ([32]byte{}) {
		return ProjectedManifestPage{}, ErrProjectionInvalid
	}

	if grant.TargetKind != GrantTargetProjection ||
		!bytes.Equal(grant.TargetID[:32], requestedID[:]) ||
		grant.TargetID[32] != 0 || grant.TargetID[33] != 0 || grant.TargetID[34] != 0 {
		return ProjectedManifestPage{}, ErrProjectionDenied
	}

	dec, err := guard.VerifyGrant(ctx, grant, GrantPurposeRead, claims.Principal, claims.Session)
	if err != nil {
		if errors.Is(err, ErrPolicyRestartRequired) || errors.Is(err, ErrPolicyStale) {
			return ProjectedManifestPage{}, ErrProjectionStale
		}
		if errors.Is(err, ErrPolicyFreshnessUnavailable) {
			return ProjectedManifestPage{}, ErrProjectionUnavailable
		}
		return ProjectedManifestPage{}, ErrProjectionDenied
	}
	expectedView := computeEffectiveViewID(scope, claims.Principal, claims.Session, dec.PolicyVersion, dec.PolicyDigest)
	if dec.EffectiveViewID != expectedView {
		return ProjectedManifestPage{}, ErrProjectionDenied
	}

	rec, ok := s.lookupCatalogRecord(requestedID)
	if !ok {
		return ProjectedManifestPage{}, ErrProjectionDenied
	}
	// Unknown or other-principal/other-session handles always return identical
	// ErrProjectionDenied without revealing whether the handle exists.
	if rec.scope != scope || rec.principal != claims.Principal || rec.sessionID != claims.Session {
		return ProjectedManifestPage{}, ErrProjectionDenied
	}
	if rec.effectiveViewID != expectedView || rec.policyVersion != dec.PolicyVersion || rec.policyDigest != dec.PolicyDigest {
		return ProjectedManifestPage{}, ErrProjectionStale
	}

	head, err := s.authority.store.CurrentPolicyHead(ctx, scope)
	if err != nil {
		return ProjectedManifestPage{}, ErrProjectionUnavailable
	}
	if head.Version != dec.PolicyVersion || head.Digest != dec.PolicyDigest {
		return ProjectedManifestPage{}, ErrProjectionStale
	}
	if rev, err := s.authority.store.IsPolicyVersionRevoked(ctx, scope, head.Version); err != nil {
		return ProjectedManifestPage{}, ErrProjectionUnavailable
	} else if rev {
		return ProjectedManifestPage{}, ErrProjectionStale
	}

	return s.authorizeAndProject(ctx, scope, actor, claims, head, rec.sourceRevision, rec.selection, &requestedID, pageSize, cursor)
}
