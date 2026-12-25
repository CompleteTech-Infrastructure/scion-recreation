//go:build darwin || linux

package migration

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"sync"
	"syscall"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

const (
	MappingProfileVersion uint16 = 1
	SourceSystemGit              = "git"
	NativeSignatureDomain        = "CANOPY\x00NATIVE-SIGNATURE\x00"

	mappingLogMagic          = "CNPYMAP\x00"
	mappingLogHeaderSize     = 15 // magic(8) + version(2) + kind(1) + payloadLen(4)
	mappingDigestSize        = 32
	maxMappingRecordBytes    = 1 << 20
	maxMappingPayloadBytes   = 256 << 10
	maxMappingTotalBytes     = 64 << 20
	maxMappingsHardCount     = 100000
	maxSourceSystemBytes     = 64
	maxSchemeBytes           = 32
	maxVerifierVersionBytes  = 128
	maxPolicySnapshotBytes   = 256
	maxSignatureFieldBytes   = 128 << 10
	mappingDomainDigestLabel = "CANOPY\x00MIGRATION-MAPPING\x00V1\x00"
	nativeSigDigestLabel     = "CANOPY\x00NATIVE-SIG-RECORD\x00V1\x00"
)

var (
	ErrMappingInvalid          = fmt.Errorf("invalid migration mapping: %w", metadata.ErrInvalidArgument)
	ErrMappingNotFound         = fmt.Errorf("migration mapping not found: %w", metadata.ErrNotFound)
	ErrMappingConflict         = fmt.Errorf("migration mapping conflict: %w", metadata.ErrConflict)
	ErrMappingCorrupt          = fmt.Errorf("corrupt migration mapping: %w", metadata.ErrCorruptData)
	ErrMappingLimit            = fmt.Errorf("migration mapping budget exhausted: %w", metadata.ErrResourceExhausted)
	ErrSignatureDomainMismatch = fmt.Errorf("signature class mismatch: %w", metadata.ErrFailedPrecondition)
)

type SourceHashAlgorithm string

const (
	HashAlgoSHA1   SourceHashAlgorithm = "sha1"
	HashAlgoSHA256 SourceHashAlgorithm = "sha256"
)

type SourceObjectKind string

const (
	SourceKindCommit SourceObjectKind = "commit"
	SourceKindBlob   SourceObjectKind = "blob"
	SourceKindTree   SourceObjectKind = "tree"
	SourceKindTag    SourceObjectKind = "tag"
)

type SignatureClass string

const (
	SignatureClassSourceGit SignatureClass = "SOURCE_GIT"
	SignatureClassNative    SignatureClass = "CANOPY_NATIVE"
)

type SourceSignatureScheme string

const (
	SignatureSchemeOpenPGP SourceSignatureScheme = "openpgp"
	SignatureSchemeSSH     SourceSignatureScheme = "ssh"
	SignatureSchemeX509    SourceSignatureScheme = "x509"
)

type SourceVerificationState string

const (
	VerificationUnverified  SourceVerificationState = "unverified"
	VerificationVerified    SourceVerificationState = "verified"
	VerificationInvalid     SourceVerificationState = "invalid"
	VerificationUnavailable SourceVerificationState = "unavailable"
)

// MappingStoreLimits configures positive finite limits bounded by store hard maxima.
type MappingStoreLimits struct {
	MaxMappings     int
	MaxRecordBytes  int
	MaxPayloadBytes int
	MaxTotalBytes   int64
}

func MappingStoreHardLimits() MappingStoreLimits {
	return MappingStoreLimits{
		MaxMappings:     maxMappingsHardCount,
		MaxRecordBytes:  maxMappingRecordBytes,
		MaxPayloadBytes: maxMappingPayloadBytes,
		MaxTotalBytes:   maxMappingTotalBytes,
	}
}

func (l MappingStoreLimits) validate() error {
	h := MappingStoreHardLimits()
	if l.MaxMappings <= 0 || l.MaxMappings > h.MaxMappings ||
		l.MaxRecordBytes <= 0 || l.MaxRecordBytes > h.MaxRecordBytes ||
		l.MaxPayloadBytes <= 0 || l.MaxPayloadBytes > h.MaxPayloadBytes ||
		l.MaxTotalBytes <= 0 || l.MaxTotalBytes > h.MaxTotalBytes ||
		l.MaxPayloadBytes > l.MaxRecordBytes ||
		int64(l.MaxRecordBytes) > l.MaxTotalBytes {
		return ErrMappingLimit
	}
	return nil
}

// SourceObjectRef identifies an exact full-width source object without abbreviation.
type SourceObjectRef struct {
	System    string
	Kind      SourceObjectKind
	Algorithm SourceHashAlgorithm
	OID       []byte
}

func (r SourceObjectRef) Clone() SourceObjectRef {
	out := r
	out.OID = bytes.Clone(r.OID)
	return out
}

func (r SourceObjectRef) Validate() error {
	if !validToken(r.System, maxSourceSystemBytes) {
		return ErrMappingInvalid
	}
	switch r.Kind {
	case SourceKindCommit, SourceKindBlob, SourceKindTree, SourceKindTag:
	default:
		return ErrMappingInvalid
	}
	wantLen, err := oidLength(r.Algorithm)
	if err != nil {
		return err
	}
	if len(r.OID) != wantLen {
		return ErrMappingInvalid
	}
	return nil
}

// ParseGitOIDHex parses a strict lowercase full-width hex Git object ID.
func ParseGitOIDHex(algo SourceHashAlgorithm, raw string) ([]byte, error) {
	wantLen, err := oidLength(algo)
	if err != nil {
		return nil, err
	}
	if len(raw) != wantLen*2 {
		return nil, ErrMappingInvalid
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, ErrMappingInvalid
		}
	}
	out, err := hex.DecodeString(raw)
	if err != nil || len(out) != wantLen {
		return nil, ErrMappingInvalid
	}
	return out, nil
}

// BuildGitLooseObject builds canonical loose Git object bytes ("<kind> <len>\x00<payload>").
func BuildGitLooseObject(kind SourceObjectKind, payload []byte) ([]byte, error) {
	switch kind {
	case SourceKindCommit, SourceKindBlob, SourceKindTree, SourceKindTag:
	default:
		return nil, ErrMappingInvalid
	}
	header := fmt.Sprintf("%s %d\x00", kind, len(payload))
	out := make([]byte, 0, len(header)+len(payload))
	out = append(out, header...)
	out = append(out, payload...)
	return out, nil
}

// VerifyGitObjectRaw verifies Git loose-object framing, hashes the raw object bytes
// under the declared source algorithm, and hashes the canonical KindBlob frame.
func VerifyGitObjectRaw(ctx context.Context, kind SourceObjectKind, algo SourceHashAlgorithm, rawGitObject []byte) ([]byte, model.BlobID, error) {
	if ctx == nil {
		return nil, model.BlobID{}, ErrMappingInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, model.BlobID{}, err
	}
	if len(rawGitObject) == 0 {
		return nil, model.BlobID{}, ErrMappingInvalid
	}
	sp := bytes.IndexByte(rawGitObject, ' ')
	nul := bytes.IndexByte(rawGitObject, 0)
	if sp <= 0 || nul <= sp+1 {
		return nil, model.BlobID{}, ErrMappingInvalid
	}
	if SourceObjectKind(rawGitObject[:sp]) != kind {
		return nil, model.BlobID{}, ErrMappingInvalid
	}
	sizeField := rawGitObject[sp+1 : nul]
	if !decimal(sizeField, false) {
		return nil, model.BlobID{}, ErrMappingInvalid
	}
	declaredLen, err := strconv.ParseUint(string(sizeField), 10, 64)
	if err != nil || declaredLen != uint64(len(rawGitObject)-nul-1) {
		return nil, model.BlobID{}, ErrMappingInvalid
	}
	var oid []byte
	switch algo {
	case HashAlgoSHA1:
		sum := sha1.Sum(rawGitObject)
		oid = sum[:]
	case HashAlgoSHA256:
		sum := sha256.Sum256(rawGitObject)
		oid = sum[:]
	default:
		return nil, model.BlobID{}, ErrMappingInvalid
	}
	blobID, err := model.HashBlob(ctx, uint64(len(rawGitObject)), bytes.NewReader(rawGitObject))
	if err != nil {
		return nil, model.BlobID{}, err
	}
	return oid, blobID, nil
}

// SourceSignatureProvenance preserves source-side signature bytes and verification
// provenance tied to the raw source object. It NEVER validates native canonical encodings.
type SourceSignatureProvenance struct {
	Class              SignatureClass
	Scheme             SourceSignatureScheme
	SignedPayload      []byte
	SignatureBytes     []byte
	SignerIdentity     []byte
	Verification       SourceVerificationState
	VerifierVersion    string
	PolicySnapshot     string
	VerifierTranscript []byte
}

// ValidatesNativeEncoding is always false: SOURCE_GIT signatures never verify native encodings.
func (p *SourceSignatureProvenance) ValidatesNativeEncoding() bool { return false }

func cloneNonEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return bytes.Clone(b)
}

func (p *SourceSignatureProvenance) Clone() *SourceSignatureProvenance {
	if p == nil {
		return nil
	}
	cp := *p
	cp.SignedPayload = cloneNonEmpty(p.SignedPayload)
	cp.SignatureBytes = cloneNonEmpty(p.SignatureBytes)
	cp.SignerIdentity = cloneNonEmpty(p.SignerIdentity)
	cp.VerifierTranscript = cloneNonEmpty(p.VerifierTranscript)
	return &cp
}

func (p *SourceSignatureProvenance) Validate() error {
	if p == nil {
		return nil
	}
	if p.Class != SignatureClassSourceGit {
		return ErrSignatureDomainMismatch
	}
	switch p.Scheme {
	case SignatureSchemeOpenPGP, SignatureSchemeSSH, SignatureSchemeX509:
	default:
		return ErrMappingInvalid
	}
	if len(p.SignedPayload) == 0 || len(p.SignedPayload) > maxSignatureFieldBytes ||
		len(p.SignatureBytes) == 0 || len(p.SignatureBytes) > maxSignatureFieldBytes ||
		len(p.SignerIdentity) > maxSignatureFieldBytes ||
		len(p.VerifierTranscript) > maxSignatureFieldBytes ||
		len(p.VerifierVersion) > maxVerifierVersionBytes ||
		len(p.PolicySnapshot) > maxPolicySnapshotBytes {
		return ErrMappingInvalid
	}
	switch p.Verification {
	case VerificationUnverified:
	case VerificationVerified:
		if p.VerifierVersion == "" || p.PolicySnapshot == "" {
			return ErrMappingInvalid
		}
	case VerificationInvalid, VerificationUnavailable:
		if p.VerifierVersion == "" {
			return ErrMappingInvalid
		}
	default:
		return ErrMappingInvalid
	}
	return nil
}

// SourceMappingRequest requests durable persistence of one source-to-native identity binding.
type SourceMappingRequest struct {
	Version           uint16
	Repository        [16]byte
	Source            SourceObjectRef
	NativeID          model.TypedID
	RawSourceBlob     model.BlobID
	RawSourceVerified bool
	RawSourceBytes    []byte
	Signature         *SourceSignatureProvenance
	MutationKey       string
}

// SourceMapping is an immutable durable binding between a source object and native TID.
type SourceMapping struct {
	Version           uint16
	Repository        [16]byte
	Source            SourceObjectRef
	NativeID          model.TypedID
	RawSourceBlob     model.BlobID
	RawSourceVerified bool
	Signature         *SourceSignatureProvenance
	MutationKey       string
	RequestDigest     [32]byte
}

func (m SourceMapping) Clone() SourceMapping {
	m.Source = m.Source.Clone()
	m.Signature = m.Signature.Clone()
	return m
}

// NativeSignatureTranscript constructs the normative native authorship transcript:
// ASCII "CANOPY\0NATIVE-SIGNATURE\0" followed by the target's 35-byte TID.
func NativeSignatureTranscript(target model.TypedID) ([]byte, error) {
	if err := target.Validate(); err != nil {
		return nil, ErrMappingInvalid
	}
	rawID, err := target.MarshalBinary()
	if err != nil {
		return nil, ErrMappingInvalid
	}
	out := make([]byte, 0, len(NativeSignatureDomain)+len(rawID))
	out = append(out, NativeSignatureDomain...)
	out = append(out, rawID...)
	return out, nil
}

// NativeSignatureRequest registers a detached native authorship signature bound to a native TID.
type NativeSignatureRequest struct {
	Version        uint16
	Repository     [16]byte
	Class          SignatureClass
	Target         model.TypedID
	Transcript     []byte
	Scheme         string
	SignatureBytes []byte
	SignerIdentity []byte
	MutationKey    string
}

// NativeSignatureAttestation is an immutable native signature record, distinct from SOURCE_GIT.
type NativeSignatureAttestation struct {
	Version        uint16
	Repository     [16]byte
	Class          SignatureClass
	Target         model.TypedID
	Transcript     []byte
	Scheme         string
	SignatureBytes []byte
	SignerIdentity []byte
	MutationKey    string
	RequestDigest  [32]byte
}

func (a NativeSignatureAttestation) Clone() NativeSignatureAttestation {
	a.Transcript = bytes.Clone(a.Transcript)
	a.SignatureBytes = bytes.Clone(a.SignatureBytes)
	a.SignerIdentity = bytes.Clone(a.SignerIdentity)
	return a
}

// VerifyNativeEncodingClaim proves that mapping.NativeID has an independent CANOPY_NATIVE
// attestation bound to the same repository and exact native transcript.
// Verified SOURCE_GIT provenance alone MUST fail with ErrSignatureDomainMismatch.
func VerifyNativeEncodingClaim(mapping SourceMapping, attestation *NativeSignatureAttestation) error {
	if err := mapping.validateRecord(); err != nil {
		return err
	}
	if attestation == nil {
		return ErrSignatureDomainMismatch
	}
	if attestation.Class != SignatureClassNative {
		return ErrSignatureDomainMismatch
	}
	if err := attestation.validateRecord(); err != nil {
		return err
	}
	if attestation.Repository != mapping.Repository || attestation.Target != mapping.NativeID {
		return ErrSignatureDomainMismatch
	}
	wantTranscript, err := NativeSignatureTranscript(mapping.NativeID)
	if err != nil {
		return err
	}
	if !bytes.Equal(attestation.Transcript, wantTranscript) {
		return ErrSignatureDomainMismatch
	}
	return nil
}

const (
	recordKindSourceMapping uint8 = 1
	recordKindNativeSig     uint8 = 2
	recordKindAlias         uint8 = 3
)

type mutationAlias struct {
	Repository    [16]byte
	MutationKey   string
	RequestDigest [32]byte
	TargetKind    uint8
	BindingKey    string
}

// DurableMappingStore persists append-only source/native mappings and native
// attestations to a private directory with checksummed records, flock exclusion,
// and fsync before in-memory visibility.
type DurableMappingStore struct {
	mu              sync.Mutex
	root            *os.Root
	lockFile        *os.File
	logFile         *os.File
	limits          MappingStoreLimits
	totalBytes      int64
	closed          bool
	tainted         error
	syncLog         func(*os.File) error
	byMutation      map[string]SourceMapping
	bySource        map[string]SourceMapping
	byNative        map[string]SourceMapping
	byNativeTarget  map[string][]SourceMapping
	nativeSigByMut  map[string]NativeSignatureAttestation
	nativeSigByBind map[string]NativeSignatureAttestation
	nativeSigs      map[string][]NativeSignatureAttestation
}

func secureMappingPath(info os.FileInfo, mode os.FileMode, dir bool) bool {
	if info == nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && info.Mode() == mode && info.IsDir() == dir
}

func openPrivateMappingFile(root *os.Root, name string) (f *os.File, created bool, err error) {
	before, statErr := root.Lstat(name)
	created = errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !created {
		return nil, false, statErr
	}
	if !created && !secureMappingPath(before, 0600, false) {
		return nil, false, ErrMappingInvalid
	}
	f, err = root.OpenFile(name, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, false, errors.Join(ErrMappingInvalid, err)
		}
		return nil, false, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !secureMappingPath(info, 0600, false) {
		return nil, false, ErrMappingInvalid
	}
	if !created {
		if !os.SameFile(before, info) {
			return nil, false, ErrMappingInvalid
		}
	} else {
		after, err := root.Lstat(name)
		if err != nil {
			return nil, false, err
		}
		if !secureMappingPath(after, 0600, false) || !os.SameFile(info, after) {
			return nil, false, ErrMappingInvalid
		}
	}
	cleanup = false
	return f, created, nil
}

// OpenDurableMappingStore opens or initializes a private 0700 directory for
// durable migration mapping persistence and replays/verifies every stored frame.
func OpenDurableMappingStore(dir string, limits MappingStoreLimits) (*DurableMappingStore, error) {
	return openDurableMappingStore(dir, limits, nil)
}

func openDurableMappingStore(dir string, limits MappingStoreLimits, syncLog func(*os.File) error) (*DurableMappingStore, error) {
	if dir == "" {
		return nil, ErrMappingInvalid
	}
	if err := limits.validate(); err != nil {
		return nil, err
	}
	dirFile, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, errors.Join(ErrMappingInvalid, err)
		}
		return nil, err
	}
	defer dirFile.Close()

	lstatInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	dirInfo, err := dirFile.Stat()
	if err != nil {
		return nil, err
	}
	if !secureMappingPath(lstatInfo, os.ModeDir|0700, true) ||
		!secureMappingPath(dirInfo, os.ModeDir|0700, true) ||
		!os.SameFile(lstatInfo, dirInfo) {
		return nil, ErrMappingInvalid
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	cleanupRoot := true
	defer func() {
		if cleanupRoot {
			_ = root.Close()
		}
	}()
	dotInfo, err := root.Lstat(".")
	if err != nil {
		return nil, err
	}
	if !secureMappingPath(dotInfo, os.ModeDir|0700, true) || !os.SameFile(dirInfo, dotInfo) {
		return nil, ErrMappingInvalid
	}
	lockFile, newLock, err := openPrivateMappingFile(root, "LOCK")
	if err != nil {
		return nil, err
	}
	cleanupLock := true
	defer func() {
		if cleanupLock {
			_ = lockFile.Close()
		}
	}()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(ErrMappingConflict, err)
	}
	if newLock {
		if err := dirFile.Sync(); err != nil {
			return nil, err
		}
	}
	logFile, newLog, err := openPrivateMappingFile(root, "mappings.log")
	if err != nil {
		return nil, err
	}
	cleanupLog := true
	defer func() {
		if cleanupLog {
			_ = logFile.Close()
		}
	}()
	if newLog {
		if err := dirFile.Sync(); err != nil {
			return nil, err
		}
	}
	s := &DurableMappingStore{
		root:            root,
		lockFile:        lockFile,
		logFile:         logFile,
		limits:          limits,
		syncLog:         syncLog,
		byMutation:      make(map[string]SourceMapping),
		bySource:        make(map[string]SourceMapping),
		byNative:        make(map[string]SourceMapping),
		byNativeTarget:  make(map[string][]SourceMapping),
		nativeSigByMut:  make(map[string]NativeSignatureAttestation),
		nativeSigByBind: make(map[string]NativeSignatureAttestation),
		nativeSigs:      make(map[string][]NativeSignatureAttestation),
	}
	if err := s.replayLog(); err != nil {
		return nil, err
	}
	cleanupRoot, cleanupLock, cleanupLog = false, false, false
	return s, nil
}

func (s *DurableMappingStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var errs []error
	if s.logFile != nil {
		errs = append(errs, s.logFile.Close())
	}
	if s.lockFile != nil {
		_ = syscall.Flock(int(s.lockFile.Fd()), syscall.LOCK_UN)
		errs = append(errs, s.lockFile.Close())
	}
	if s.root != nil {
		errs = append(errs, s.root.Close())
	}
	return errors.Join(errs...)
}

func (s *DurableMappingStore) replayLog() error {
	info, err := s.logFile.Stat()
	if err != nil {
		return err
	}
	if info.Size() > s.limits.MaxTotalBytes {
		return ErrMappingLimit
	}
	if _, err := s.logFile.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var offset int64
	for offset < info.Size() {
		var header [mappingLogHeaderSize]byte
		if _, err := io.ReadFull(s.logFile, header[:]); err != nil {
			return ErrMappingCorrupt
		}
		if string(header[:8]) != mappingLogMagic {
			return ErrMappingCorrupt
		}
		ver := binary.BigEndian.Uint16(header[8:10])
		kind := header[10]
		plen := binary.BigEndian.Uint32(header[11:15])
		frameSize := int64(mappingLogHeaderSize) + int64(plen) + mappingDigestSize
		if ver != MappingProfileVersion || int(plen) > s.limits.MaxPayloadBytes || frameSize > int64(s.limits.MaxRecordBytes) || offset+frameSize > info.Size() {
			return ErrMappingCorrupt
		}
		buf := make([]byte, int(plen)+mappingDigestSize)
		if _, err := io.ReadFull(s.logFile, buf); err != nil {
			return ErrMappingCorrupt
		}
		h := sha256.New()
		h.Write(header[:])
		h.Write(buf[:plen])
		var want [mappingDigestSize]byte
		copy(want[:], h.Sum(nil))
		if !bytes.Equal(buf[plen:], want[:]) {
			return ErrMappingCorrupt
		}
		payload := buf[:plen]
		switch kind {
		case recordKindSourceMapping:
			m, err := decodeSourceMapping(payload)
			if err != nil {
				return ErrMappingCorrupt
			}
			if err := s.indexLoadedMapping(m); err != nil {
				return ErrMappingCorrupt
			}
		case recordKindNativeSig:
			a, err := decodeNativeSignature(payload)
			if err != nil {
				return ErrMappingCorrupt
			}
			if err := s.indexLoadedNativeSig(a); err != nil {
				return ErrMappingCorrupt
			}
		case recordKindAlias:
			al, err := decodeMutationAlias(payload)
			if err != nil {
				return ErrMappingCorrupt
			}
			if err := s.indexLoadedAlias(al); err != nil {
				return ErrMappingCorrupt
			}
		default:
			return ErrMappingCorrupt
		}
		offset += frameSize
	}
	s.totalBytes = offset
	return nil
}

// RecordMapping validates and durably persists req under idempotency and conflict bounds.
func (s *DurableMappingStore) RecordMapping(ctx context.Context, req SourceMappingRequest) (SourceMapping, error) {
	if ctx == nil {
		return SourceMapping{}, ErrMappingInvalid
	}
	if err := ctx.Err(); err != nil {
		return SourceMapping{}, err
	}
	if err := s.validateSourceBytesSize(req); err != nil {
		return SourceMapping{}, err
	}
	m, err := buildValidatedSourceMapping(ctx, req)
	if err != nil {
		return SourceMapping{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return SourceMapping{}, ErrMappingInvalid
	}
	if s.tainted != nil {
		return SourceMapping{}, s.tainted
	}
	mutKey := mutationMapKey(m.Repository, m.MutationKey)
	if existing, ok := s.byMutation[mutKey]; ok {
		if existing.RequestDigest != m.RequestDigest {
			return SourceMapping{}, ErrMappingConflict
		}
		return existing.Clone(), nil
	}
	srcKey := sourceMapKey(m.Repository, m.Source)
	if existing, ok := s.bySource[srcKey]; ok {
		if !sameSourceBinding(existing, m) {
			return SourceMapping{}, ErrMappingConflict
		}
		// Identical immutable binding under a fresh MutationKey: record alias durably
		// so subsequent retries with this key remain consistent and conflict-checked.
		aliasPayload := encodeMutationAlias(mutationAlias{
			Repository:    m.Repository,
			MutationKey:   m.MutationKey,
			RequestDigest: m.RequestDigest,
			TargetKind:    recordKindSourceMapping,
			BindingKey:    srcKey,
		})
		if err := s.appendRecordLocked(recordKindAlias, aliasPayload); err != nil {
			return SourceMapping{}, err
		}
		aliasCopy := existing.Clone()
		aliasCopy.MutationKey = m.MutationKey
		aliasCopy.RequestDigest = m.RequestDigest
		s.byMutation[mutKey] = aliasCopy
		return aliasCopy.Clone(), nil
	}
	natAlgoKey := nativeAlgoMapKey(m.Repository, m.NativeID, m.Source.System, m.Source.Kind, m.Source.Algorithm)
	if existing, ok := s.byNative[natAlgoKey]; ok && !bytes.Equal(existing.Source.OID, m.Source.OID) {
		return SourceMapping{}, ErrMappingConflict
	}
	if err := ctx.Err(); err != nil {
		return SourceMapping{}, err
	}
	if err := s.appendRecordLocked(recordKindSourceMapping, encodeSourceMapping(m)); err != nil {
		return SourceMapping{}, err
	}
	s.indexSourceMappingLocked(m)
	return m.Clone(), nil
}

func (s *DurableMappingStore) validateSourceBytesSize(req SourceMappingRequest) error {
	if len(req.RawSourceBytes) > s.limits.MaxPayloadBytes*4 {
		return ErrMappingLimit
	}
	return nil
}

func (s *DurableMappingStore) GetByMutation(ctx context.Context, repo [16]byte, mutationKey string) (SourceMapping, error) {
	if ctx == nil || !validMutationKeyStr(mutationKey) {
		return SourceMapping{}, ErrMappingInvalid
	}
	if err := ctx.Err(); err != nil {
		return SourceMapping{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return SourceMapping{}, ErrMappingInvalid
	}
	if s.tainted != nil {
		return SourceMapping{}, s.tainted
	}
	m, ok := s.byMutation[mutationMapKey(repo, mutationKey)]
	if !ok {
		return SourceMapping{}, ErrMappingNotFound
	}
	return m.Clone(), nil
}

func (s *DurableMappingStore) GetBySource(ctx context.Context, repo [16]byte, src SourceObjectRef) (SourceMapping, error) {
	if ctx == nil || src.Validate() != nil {
		return SourceMapping{}, ErrMappingInvalid
	}
	if err := ctx.Err(); err != nil {
		return SourceMapping{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return SourceMapping{}, ErrMappingInvalid
	}
	if s.tainted != nil {
		return SourceMapping{}, s.tainted
	}
	m, ok := s.bySource[sourceMapKey(repo, src)]
	if !ok {
		return SourceMapping{}, ErrMappingNotFound
	}
	return m.Clone(), nil
}

func (s *DurableMappingStore) ListByNative(ctx context.Context, repo [16]byte, nativeID model.TypedID) ([]SourceMapping, error) {
	if ctx == nil || nativeID.Validate() != nil {
		return nil, ErrMappingInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrMappingInvalid
	}
	if s.tainted != nil {
		return nil, s.tainted
	}
	items := s.byNativeTarget[nativeTargetMapKey(repo, nativeID)]
	out := make([]SourceMapping, len(items))
	for i, item := range items {
		out[i] = item.Clone()
	}
	return out, nil
}

// RecordNativeSignature validates and durably persists a CANOPY_NATIVE signature attestation.
// SOURCE_GIT signatures and source-format transcripts are rejected with ErrSignatureDomainMismatch.
func (s *DurableMappingStore) RecordNativeSignature(ctx context.Context, req NativeSignatureRequest) (NativeSignatureAttestation, error) {
	if ctx == nil {
		return NativeSignatureAttestation{}, ErrMappingInvalid
	}
	if err := ctx.Err(); err != nil {
		return NativeSignatureAttestation{}, err
	}
	a, err := buildValidatedNativeSig(req)
	if err != nil {
		return NativeSignatureAttestation{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return NativeSignatureAttestation{}, ErrMappingInvalid
	}
	if s.tainted != nil {
		return NativeSignatureAttestation{}, s.tainted
	}
	mutKey := mutationMapKey(a.Repository, a.MutationKey)
	if existing, ok := s.nativeSigByMut[mutKey]; ok {
		if existing.RequestDigest != a.RequestDigest {
			return NativeSignatureAttestation{}, ErrMappingConflict
		}
		return existing.Clone(), nil
	}
	bindKey := nativeSigBindKey(a.Repository, a.Target, a.Scheme, a.SignerIdentity)
	if existing, ok := s.nativeSigByBind[bindKey]; ok {
		if !sameNativeSigBinding(existing, a) {
			return NativeSignatureAttestation{}, ErrMappingConflict
		}
		aliasPayload := encodeMutationAlias(mutationAlias{
			Repository:    a.Repository,
			MutationKey:   a.MutationKey,
			RequestDigest: a.RequestDigest,
			TargetKind:    recordKindNativeSig,
			BindingKey:    bindKey,
		})
		if err := s.appendRecordLocked(recordKindAlias, aliasPayload); err != nil {
			return NativeSignatureAttestation{}, err
		}
		aliasCopy := existing.Clone()
		aliasCopy.MutationKey = a.MutationKey
		aliasCopy.RequestDigest = a.RequestDigest
		s.nativeSigByMut[mutKey] = aliasCopy
		return aliasCopy.Clone(), nil
	}
	if err := ctx.Err(); err != nil {
		return NativeSignatureAttestation{}, err
	}
	if err := s.appendRecordLocked(recordKindNativeSig, encodeNativeSignature(a)); err != nil {
		return NativeSignatureAttestation{}, err
	}
	s.indexNativeSigLocked(a)
	return a.Clone(), nil
}

func (s *DurableMappingStore) GetNativeSignatures(ctx context.Context, repo [16]byte, target model.TypedID) ([]NativeSignatureAttestation, error) {
	if ctx == nil || target.Validate() != nil {
		return nil, ErrMappingInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrMappingInvalid
	}
	if s.tainted != nil {
		return nil, s.tainted
	}
	items := s.nativeSigs[nativeTargetMapKey(repo, target)]
	out := make([]NativeSignatureAttestation, len(items))
	for i, item := range items {
		out[i] = item.Clone()
	}
	return out, nil
}

func (s *DurableMappingStore) appendRecordLocked(kind uint8, payload []byte) error {
	totalEntries := len(s.byMutation) + len(s.nativeSigByMut)
	if totalEntries >= s.limits.MaxMappings {
		return ErrMappingLimit
	}
	if len(payload) > s.limits.MaxPayloadBytes {
		return ErrMappingLimit
	}
	frameSize := mappingLogHeaderSize + len(payload) + mappingDigestSize
	if frameSize > s.limits.MaxRecordBytes || int64(frameSize) > s.limits.MaxTotalBytes-s.totalBytes {
		return ErrMappingLimit
	}
	frame := make([]byte, frameSize)
	copy(frame[:8], mappingLogMagic)
	binary.BigEndian.PutUint16(frame[8:10], MappingProfileVersion)
	frame[10] = kind
	binary.BigEndian.PutUint32(frame[11:15], uint32(len(payload)))
	copy(frame[15:15+len(payload)], payload)
	sum := sha256.Sum256(frame[:15+len(payload)])
	copy(frame[15+len(payload):], sum[:])

	prevOffset := s.totalBytes
	if _, err := s.logFile.Seek(prevOffset, io.SeekStart); err != nil {
		return err
	}
	if err := writeAll(s.logFile, frame); err != nil {
		s.recoverFailedAppendLocked(prevOffset)
		if s.tainted != nil {
			return errors.Join(metadata.ErrOutcomeUnknown, err, s.tainted)
		}
		return err
	}
	if err := s.syncLogFileLocked(); err != nil {
		s.recoverFailedAppendLocked(prevOffset)
		return errors.Join(metadata.ErrOutcomeUnknown, err, s.tainted)
	}
	s.totalBytes = prevOffset + int64(frameSize)
	return nil
}

func (s *DurableMappingStore) syncLogFileLocked() error {
	if s.syncLog != nil {
		return s.syncLog(s.logFile)
	}
	return s.logFile.Sync()
}

func (s *DurableMappingStore) recoverFailedAppendLocked(prevOffset int64) {
	if tErr := s.logFile.Truncate(prevOffset); tErr != nil {
		s.tainted = errors.Join(ErrMappingCorrupt, tErr)
		return
	}
	if sErr := s.syncLogFileLocked(); sErr != nil {
		s.tainted = errors.Join(ErrMappingCorrupt, sErr)
	}
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func (s *DurableMappingStore) indexLoadedMapping(m SourceMapping) error {
	if len(s.byMutation)+len(s.nativeSigByMut) >= s.limits.MaxMappings {
		return ErrMappingLimit
	}
	if err := m.validateRecord(); err != nil {
		return err
	}
	mutKey := mutationMapKey(m.Repository, m.MutationKey)
	if _, exists := s.byMutation[mutKey]; exists {
		return ErrMappingCorrupt
	}
	srcKey := sourceMapKey(m.Repository, m.Source)
	if _, exists := s.bySource[srcKey]; exists {
		return ErrMappingCorrupt
	}
	natAlgoKey := nativeAlgoMapKey(m.Repository, m.NativeID, m.Source.System, m.Source.Kind, m.Source.Algorithm)
	if _, exists := s.byNative[natAlgoKey]; exists {
		return ErrMappingCorrupt
	}
	s.indexSourceMappingLocked(m)
	return nil
}

func (s *DurableMappingStore) indexSourceMappingLocked(m SourceMapping) {
	stored := m.Clone()
	s.byMutation[mutationMapKey(stored.Repository, stored.MutationKey)] = stored
	s.bySource[sourceMapKey(stored.Repository, stored.Source)] = stored
	s.byNative[nativeAlgoMapKey(stored.Repository, stored.NativeID, stored.Source.System, stored.Source.Kind, stored.Source.Algorithm)] = stored
	ntKey := nativeTargetMapKey(stored.Repository, stored.NativeID)
	s.byNativeTarget[ntKey] = append(s.byNativeTarget[ntKey], stored)
	sort.Slice(s.byNativeTarget[ntKey], func(i, j int) bool {
		a, b := s.byNativeTarget[ntKey][i].Source, s.byNativeTarget[ntKey][j].Source
		if a.System != b.System {
			return a.System < b.System
		}
		if a.Algorithm != b.Algorithm {
			return a.Algorithm < b.Algorithm
		}
		return bytes.Compare(a.OID, b.OID) < 0
	})
}

func (s *DurableMappingStore) indexLoadedNativeSig(a NativeSignatureAttestation) error {
	if len(s.byMutation)+len(s.nativeSigByMut) >= s.limits.MaxMappings {
		return ErrMappingLimit
	}
	if err := a.validateRecord(); err != nil {
		return err
	}
	mutKey := mutationMapKey(a.Repository, a.MutationKey)
	if _, exists := s.nativeSigByMut[mutKey]; exists {
		return ErrMappingCorrupt
	}
	bindKey := nativeSigBindKey(a.Repository, a.Target, a.Scheme, a.SignerIdentity)
	if _, exists := s.nativeSigByBind[bindKey]; exists {
		return ErrMappingCorrupt
	}
	s.indexNativeSigLocked(a)
	return nil
}

func (s *DurableMappingStore) indexNativeSigLocked(a NativeSignatureAttestation) {
	stored := a.Clone()
	s.nativeSigByMut[mutationMapKey(stored.Repository, stored.MutationKey)] = stored
	s.nativeSigByBind[nativeSigBindKey(stored.Repository, stored.Target, stored.Scheme, stored.SignerIdentity)] = stored
	ntKey := nativeTargetMapKey(stored.Repository, stored.Target)
	s.nativeSigs[ntKey] = append(s.nativeSigs[ntKey], stored)
}

func (s *DurableMappingStore) indexLoadedAlias(al mutationAlias) error {
	if len(s.byMutation)+len(s.nativeSigByMut) >= s.limits.MaxMappings {
		return ErrMappingLimit
	}
	mutKey := mutationMapKey(al.Repository, al.MutationKey)
	switch al.TargetKind {
	case recordKindSourceMapping:
		if _, exists := s.byMutation[mutKey]; exists {
			return ErrMappingCorrupt
		}
		base, ok := s.bySource[al.BindingKey]
		if !ok || al.Repository != base.Repository {
			return ErrMappingCorrupt
		}
		probe := base.Clone()
		probe.MutationKey = al.MutationKey
		probe.RequestDigest = computeSourceRequestDigest(probe)
		if probe.RequestDigest != al.RequestDigest {
			return ErrMappingCorrupt
		}
		s.byMutation[mutKey] = probe
	case recordKindNativeSig:
		if _, exists := s.nativeSigByMut[mutKey]; exists {
			return ErrMappingCorrupt
		}
		base, ok := s.nativeSigByBind[al.BindingKey]
		if !ok || al.Repository != base.Repository {
			return ErrMappingCorrupt
		}
		probe := base.Clone()
		probe.MutationKey = al.MutationKey
		probe.RequestDigest = computeNativeSigRequestDigest(probe)
		if probe.RequestDigest != al.RequestDigest {
			return ErrMappingCorrupt
		}
		s.nativeSigByMut[mutKey] = probe
	default:
		return ErrMappingCorrupt
	}
	return nil
}

func buildValidatedSourceMapping(ctx context.Context, req SourceMappingRequest) (SourceMapping, error) {
	if req.Version != MappingProfileVersion {
		return SourceMapping{}, ErrMappingInvalid
	}
	if !validMutationKeyStr(req.MutationKey) {
		return SourceMapping{}, ErrMappingInvalid
	}
	if err := req.Source.Validate(); err != nil {
		return SourceMapping{}, err
	}
	if err := req.NativeID.Validate(); err != nil {
		return SourceMapping{}, ErrMappingInvalid
	}
	switch req.Source.Kind {
	case SourceKindCommit:
		if req.NativeID.Kind() != model.ChangesetKind {
			return SourceMapping{}, ErrMappingInvalid
		}
	case SourceKindBlob:
		if req.NativeID.Kind() != model.BlobKind {
			return SourceMapping{}, ErrMappingInvalid
		}
	default:
		// Canonical v1 has no tree or tag object kind.
		return SourceMapping{}, ErrMappingInvalid
	}
	if err := req.RawSourceBlob.Validate(); err != nil {
		return SourceMapping{}, ErrMappingInvalid
	}
	if err := req.Signature.Validate(); err != nil {
		return SourceMapping{}, err
	}
	if req.RawSourceVerified && len(req.RawSourceBytes) == 0 {
		return SourceMapping{}, ErrMappingInvalid
	}
	if req.Signature != nil && req.Signature.Verification == VerificationVerified && !req.RawSourceVerified {
		return SourceMapping{}, ErrMappingInvalid
	}
	if len(req.RawSourceBytes) > 0 {
		gotOID, gotBlob, err := VerifyGitObjectRaw(ctx, req.Source.Kind, req.Source.Algorithm, req.RawSourceBytes)
		if err != nil {
			return SourceMapping{}, err
		}
		if !bytes.Equal(gotOID, req.Source.OID) || gotBlob != req.RawSourceBlob {
			return SourceMapping{}, ErrMappingInvalid
		}
	}
	m := SourceMapping{
		Version:           req.Version,
		Repository:        req.Repository,
		Source:            req.Source.Clone(),
		NativeID:          req.NativeID,
		RawSourceBlob:     req.RawSourceBlob,
		RawSourceVerified: req.RawSourceVerified,
		Signature:         req.Signature.Clone(),
		MutationKey:       req.MutationKey,
	}
	m.RequestDigest = computeSourceRequestDigest(m)
	return m, nil
}

func (m SourceMapping) validateRecord() error {
	if m.Version != MappingProfileVersion || !validMutationKeyStr(m.MutationKey) ||
		m.Source.Validate() != nil || m.NativeID.Validate() != nil || m.RawSourceBlob.Validate() != nil {
		return ErrMappingInvalid
	}
	switch m.Source.Kind {
	case SourceKindCommit:
		if m.NativeID.Kind() != model.ChangesetKind {
			return ErrMappingInvalid
		}
	case SourceKindBlob:
		if m.NativeID.Kind() != model.BlobKind {
			return ErrMappingInvalid
		}
	default:
		return ErrMappingInvalid
	}
	if err := m.Signature.Validate(); err != nil {
		return err
	}
	if m.Signature != nil && m.Signature.Verification == VerificationVerified && !m.RawSourceVerified {
		return ErrMappingInvalid
	}
	if m.RequestDigest != computeSourceRequestDigest(m) {
		return ErrMappingCorrupt
	}
	return nil
}

func buildValidatedNativeSig(req NativeSignatureRequest) (NativeSignatureAttestation, error) {
	if req.Version != MappingProfileVersion || !validMutationKeyStr(req.MutationKey) {
		return NativeSignatureAttestation{}, ErrMappingInvalid
	}
	if req.Class != SignatureClassNative {
		return NativeSignatureAttestation{}, ErrSignatureDomainMismatch
	}
	if err := req.Target.Validate(); err != nil {
		return NativeSignatureAttestation{}, ErrMappingInvalid
	}
	wantTranscript, err := NativeSignatureTranscript(req.Target)
	if err != nil {
		return NativeSignatureAttestation{}, err
	}
	if !bytes.Equal(req.Transcript, wantTranscript) {
		return NativeSignatureAttestation{}, ErrSignatureDomainMismatch
	}
	if !validToken(req.Scheme, maxSchemeBytes) ||
		len(req.SignatureBytes) == 0 || len(req.SignatureBytes) > maxSignatureFieldBytes ||
		len(req.SignerIdentity) == 0 || len(req.SignerIdentity) > maxSignatureFieldBytes {
		return NativeSignatureAttestation{}, ErrMappingInvalid
	}
	a := NativeSignatureAttestation{
		Version:        req.Version,
		Repository:     req.Repository,
		Class:          req.Class,
		Target:         req.Target,
		Transcript:     bytes.Clone(req.Transcript),
		Scheme:         req.Scheme,
		SignatureBytes: bytes.Clone(req.SignatureBytes),
		SignerIdentity: bytes.Clone(req.SignerIdentity),
		MutationKey:    req.MutationKey,
	}
	a.RequestDigest = computeNativeSigRequestDigest(a)
	return a, nil
}

func (a NativeSignatureAttestation) validateRecord() error {
	if a.Version != MappingProfileVersion || !validMutationKeyStr(a.MutationKey) ||
		!validToken(a.Scheme, maxSchemeBytes) ||
		len(a.SignatureBytes) == 0 || len(a.SignatureBytes) > maxSignatureFieldBytes ||
		len(a.SignerIdentity) == 0 || len(a.SignerIdentity) > maxSignatureFieldBytes {
		return ErrMappingInvalid
	}
	if a.Class != SignatureClassNative {
		return ErrSignatureDomainMismatch
	}
	wantTranscript, err := NativeSignatureTranscript(a.Target)
	if err != nil {
		return err
	}
	if !bytes.Equal(a.Transcript, wantTranscript) {
		return ErrSignatureDomainMismatch
	}
	if a.RequestDigest != computeNativeSigRequestDigest(a) {
		return ErrMappingCorrupt
	}
	return nil
}

func computeSourceRequestDigest(m SourceMapping) [32]byte {
	h := sha256.New()
	h.Write([]byte(mappingDomainDigestLabel))
	appendUint16(h, m.Version)
	h.Write(m.Repository[:])
	appendString(h, m.Source.System)
	appendString(h, string(m.Source.Kind))
	appendString(h, string(m.Source.Algorithm))
	appendBytes(h, m.Source.OID)
	rawNat, _ := m.NativeID.MarshalBinary()
	h.Write(rawNat)
	rawBlob, _ := m.RawSourceBlob.TypedID().MarshalBinary()
	h.Write(rawBlob)
	if m.RawSourceVerified {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	if m.Signature == nil {
		h.Write([]byte{0})
	} else {
		h.Write([]byte{1})
		appendString(h, string(m.Signature.Class))
		appendString(h, string(m.Signature.Scheme))
		appendBytes(h, m.Signature.SignedPayload)
		appendBytes(h, m.Signature.SignatureBytes)
		appendBytes(h, m.Signature.SignerIdentity)
		appendString(h, string(m.Signature.Verification))
		appendString(h, m.Signature.VerifierVersion)
		appendString(h, m.Signature.PolicySnapshot)
		appendBytes(h, m.Signature.VerifierTranscript)
	}
	appendString(h, m.MutationKey)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func computeNativeSigRequestDigest(a NativeSignatureAttestation) [32]byte {
	h := sha256.New()
	h.Write([]byte(nativeSigDigestLabel))
	appendUint16(h, a.Version)
	h.Write(a.Repository[:])
	appendString(h, string(a.Class))
	rawTarget, _ := a.Target.MarshalBinary()
	h.Write(rawTarget)
	appendBytes(h, a.Transcript)
	appendString(h, a.Scheme)
	appendBytes(h, a.SignatureBytes)
	appendBytes(h, a.SignerIdentity)
	appendString(h, a.MutationKey)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func sameSourceBinding(a, b SourceMapping) bool {
	if a.Version != b.Version || a.Repository != b.Repository ||
		a.Source.System != b.Source.System || a.Source.Kind != b.Source.Kind ||
		a.Source.Algorithm != b.Source.Algorithm || !bytes.Equal(a.Source.OID, b.Source.OID) ||
		a.NativeID != b.NativeID || a.RawSourceBlob != b.RawSourceBlob ||
		a.RawSourceVerified != b.RawSourceVerified {
		return false
	}
	if (a.Signature == nil) != (b.Signature == nil) {
		return false
	}
	if a.Signature == nil {
		return true
	}
	sa, sb := a.Signature, b.Signature
	return sa.Class == sb.Class && sa.Scheme == sb.Scheme &&
		bytes.Equal(sa.SignedPayload, sb.SignedPayload) &&
		bytes.Equal(sa.SignatureBytes, sb.SignatureBytes) &&
		bytes.Equal(sa.SignerIdentity, sb.SignerIdentity) &&
		sa.Verification == sb.Verification &&
		sa.VerifierVersion == sb.VerifierVersion &&
		sa.PolicySnapshot == sb.PolicySnapshot &&
		bytes.Equal(sa.VerifierTranscript, sb.VerifierTranscript)
}

func sameNativeSigBinding(a, b NativeSignatureAttestation) bool {
	return a.Version == b.Version && a.Repository == b.Repository &&
		a.Class == b.Class && a.Target == b.Target &&
		bytes.Equal(a.Transcript, b.Transcript) &&
		a.Scheme == b.Scheme &&
		bytes.Equal(a.SignatureBytes, b.SignatureBytes) &&
		bytes.Equal(a.SignerIdentity, b.SignerIdentity)
}

func encodeSourceMapping(m SourceMapping) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, m.Version)
	b = append(b, m.Repository[:]...)
	b = putLenString(b, m.Source.System)
	b = putLenString(b, string(m.Source.Kind))
	b = putLenString(b, string(m.Source.Algorithm))
	b = putLenBytes(b, m.Source.OID)
	rawNat, _ := m.NativeID.MarshalBinary()
	b = append(b, rawNat...)
	rawBlob, _ := m.RawSourceBlob.TypedID().MarshalBinary()
	b = append(b, rawBlob...)
	if m.RawSourceVerified {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	if m.Signature == nil {
		b = append(b, 0)
	} else {
		b = append(b, 1)
		b = putLenString(b, string(m.Signature.Class))
		b = putLenString(b, string(m.Signature.Scheme))
		b = putLenBytes(b, m.Signature.SignedPayload)
		b = putLenBytes(b, m.Signature.SignatureBytes)
		b = putLenBytes(b, m.Signature.SignerIdentity)
		b = putLenString(b, string(m.Signature.Verification))
		b = putLenString(b, m.Signature.VerifierVersion)
		b = putLenString(b, m.Signature.PolicySnapshot)
		b = putLenBytes(b, m.Signature.VerifierTranscript)
	}
	b = putLenString(b, m.MutationKey)
	b = append(b, m.RequestDigest[:]...)
	return b
}

func decodeSourceMapping(p []byte) (SourceMapping, error) {
	var m SourceMapping
	r := byteCursor(p)
	var err error
	if m.Version, err = r.u16(); err != nil {
		return m, err
	}
	if err = r.fixed(m.Repository[:]); err != nil {
		return m, err
	}
	if m.Source.System, err = r.str(); err != nil {
		return m, err
	}
	kindStr, err := r.str()
	if err != nil {
		return m, err
	}
	m.Source.Kind = SourceObjectKind(kindStr)
	algoStr, err := r.str()
	if err != nil {
		return m, err
	}
	m.Source.Algorithm = SourceHashAlgorithm(algoStr)
	if m.Source.OID, err = r.bytes(); err != nil {
		return m, err
	}
	var natBuf [model.TypedIDSize]byte
	if err = r.fixed(natBuf[:]); err != nil {
		return m, err
	}
	if m.NativeID, err = model.ParseTypedID(natBuf[:]); err != nil {
		return m, err
	}
	var blobBuf [model.TypedIDSize]byte
	if err = r.fixed(blobBuf[:]); err != nil {
		return m, err
	}
	if m.RawSourceBlob, err = model.ParseBlobID(blobBuf[:]); err != nil {
		return m, err
	}
	vFlag, err := r.u8()
	if err != nil || vFlag > 1 {
		return m, ErrMappingCorrupt
	}
	m.RawSourceVerified = vFlag == 1
	sigFlag, err := r.u8()
	if err != nil || sigFlag > 1 {
		return m, ErrMappingCorrupt
	}
	if sigFlag == 1 {
		sig := &SourceSignatureProvenance{}
		cls, err := r.str()
		if err != nil {
			return m, err
		}
		sig.Class = SignatureClass(cls)
		sch, err := r.str()
		if err != nil {
			return m, err
		}
		sig.Scheme = SourceSignatureScheme(sch)
		if sig.SignedPayload, err = r.bytes(); err != nil {
			return m, err
		}
		if sig.SignatureBytes, err = r.bytes(); err != nil {
			return m, err
		}
		if sig.SignerIdentity, err = r.bytes(); err != nil {
			return m, err
		}
		verState, err := r.str()
		if err != nil {
			return m, err
		}
		sig.Verification = SourceVerificationState(verState)
		if sig.VerifierVersion, err = r.str(); err != nil {
			return m, err
		}
		if sig.PolicySnapshot, err = r.str(); err != nil {
			return m, err
		}
		if sig.VerifierTranscript, err = r.bytes(); err != nil {
			return m, err
		}
		m.Signature = sig
	}
	if m.MutationKey, err = r.str(); err != nil {
		return m, err
	}
	if err = r.fixed(m.RequestDigest[:]); err != nil {
		return m, err
	}
	if len(r) != 0 {
		return m, ErrMappingCorrupt
	}
	return m, nil
}

func encodeNativeSignature(a NativeSignatureAttestation) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, a.Version)
	b = append(b, a.Repository[:]...)
	b = putLenString(b, string(a.Class))
	rawTarget, _ := a.Target.MarshalBinary()
	b = append(b, rawTarget...)
	b = putLenBytes(b, a.Transcript)
	b = putLenString(b, a.Scheme)
	b = putLenBytes(b, a.SignatureBytes)
	b = putLenBytes(b, a.SignerIdentity)
	b = putLenString(b, a.MutationKey)
	b = append(b, a.RequestDigest[:]...)
	return b
}

func decodeNativeSignature(p []byte) (NativeSignatureAttestation, error) {
	var a NativeSignatureAttestation
	r := byteCursor(p)
	var err error
	if a.Version, err = r.u16(); err != nil {
		return a, err
	}
	if err = r.fixed(a.Repository[:]); err != nil {
		return a, err
	}
	cls, err := r.str()
	if err != nil {
		return a, err
	}
	a.Class = SignatureClass(cls)
	var targetBuf [model.TypedIDSize]byte
	if err = r.fixed(targetBuf[:]); err != nil {
		return a, err
	}
	if a.Target, err = model.ParseTypedID(targetBuf[:]); err != nil {
		return a, err
	}
	if a.Transcript, err = r.bytes(); err != nil {
		return a, err
	}
	if a.Scheme, err = r.str(); err != nil {
		return a, err
	}
	if a.SignatureBytes, err = r.bytes(); err != nil {
		return a, err
	}
	if a.SignerIdentity, err = r.bytes(); err != nil {
		return a, err
	}
	if a.MutationKey, err = r.str(); err != nil {
		return a, err
	}
	if err = r.fixed(a.RequestDigest[:]); err != nil {
		return a, err
	}
	if len(r) != 0 {
		return a, ErrMappingCorrupt
	}
	return a, nil
}

func encodeMutationAlias(al mutationAlias) []byte {
	var b []byte
	b = append(b, al.Repository[:]...)
	b = putLenString(b, al.MutationKey)
	b = append(b, al.RequestDigest[:]...)
	b = append(b, al.TargetKind)
	b = putLenString(b, al.BindingKey)
	return b
}

func decodeMutationAlias(p []byte) (mutationAlias, error) {
	var al mutationAlias
	r := byteCursor(p)
	var err error
	if err = r.fixed(al.Repository[:]); err != nil {
		return al, err
	}
	if al.MutationKey, err = r.str(); err != nil {
		return al, err
	}
	if err = r.fixed(al.RequestDigest[:]); err != nil {
		return al, err
	}
	if al.TargetKind, err = r.u8(); err != nil {
		return al, err
	}
	if al.BindingKey, err = r.str(); err != nil {
		return al, err
	}
	if len(r) != 0 {
		return al, ErrMappingCorrupt
	}
	return al, nil
}

type byteCursor []byte

func (c *byteCursor) u8() (uint8, error) {
	if len(*c) < 1 {
		return 0, ErrMappingCorrupt
	}
	v := (*c)[0]
	*c = (*c)[1:]
	return v, nil
}

func (c *byteCursor) u16() (uint16, error) {
	if len(*c) < 2 {
		return 0, ErrMappingCorrupt
	}
	v := binary.BigEndian.Uint16((*c)[:2])
	*c = (*c)[2:]
	return v, nil
}

func (c *byteCursor) fixed(dst []byte) error {
	if len(*c) < len(dst) {
		return ErrMappingCorrupt
	}
	copy(dst, (*c)[:len(dst)])
	*c = (*c)[len(dst):]
	return nil
}

func (c *byteCursor) bytes() ([]byte, error) {
	if len(*c) < 4 {
		return nil, ErrMappingCorrupt
	}
	n := int(binary.BigEndian.Uint32((*c)[:4]))
	*c = (*c)[4:]
	if n < 0 || n > len(*c) {
		return nil, ErrMappingCorrupt
	}
	if n == 0 {
		return nil, nil
	}
	out := bytes.Clone((*c)[:n])
	*c = (*c)[n:]
	return out, nil
}

func (c *byteCursor) str() (string, error) {
	b, err := c.bytes()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func putLenBytes(dst, b []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(b)))
	return append(dst, b...)
}

func putLenString(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

func appendUint16(w io.Writer, v uint16) {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	_, _ = w.Write(b[:])
}

func appendBytes(w io.Writer, b []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	_, _ = w.Write(lenBuf[:])
	_, _ = w.Write(b)
}

func appendString(w io.Writer, s string) {
	appendBytes(w, []byte(s))
}

func oidLength(algo SourceHashAlgorithm) (int, error) {
	switch algo {
	case HashAlgoSHA1:
		return 20, nil
	case HashAlgoSHA256:
		return 32, nil
	default:
		return 0, ErrMappingInvalid
	}
}

func validMutationKeyStr(k string) bool {
	return len(k) > 0 && len(k) <= metadata.MaxMutationKeyBytes
}

func validToken(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func mutationMapKey(repo [16]byte, key string) string {
	return hex.EncodeToString(repo[:]) + "\x00" + key
}

func sourceMapKey(repo [16]byte, src SourceObjectRef) string {
	return fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s",
		hex.EncodeToString(repo[:]), src.System, src.Kind, src.Algorithm, hex.EncodeToString(src.OID))
}

func nativeAlgoMapKey(repo [16]byte, nativeID model.TypedID, sys string, kind SourceObjectKind, algo SourceHashAlgorithm) string {
	raw, _ := nativeID.MarshalBinary()
	return fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s",
		hex.EncodeToString(repo[:]), hex.EncodeToString(raw), sys, kind, algo)
}

func nativeTargetMapKey(repo [16]byte, nativeID model.TypedID) string {
	raw, _ := nativeID.MarshalBinary()
	return hex.EncodeToString(repo[:]) + "\x00" + hex.EncodeToString(raw)
}

func nativeSigBindKey(repo [16]byte, target model.TypedID, scheme string, signer []byte) string {
	raw, _ := target.MarshalBinary()
	return fmt.Sprintf("%s\x00%s\x00%s\x00%s",
		hex.EncodeToString(repo[:]), hex.EncodeToString(raw), scheme, hex.EncodeToString(signer))
}
