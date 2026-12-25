//go:build darwin || linux

package authz

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"

	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
)

const (
	AuditProfileVersion uint16 = 1

	auditDomainLabel    = "CANOPY\x00AUTHZ-AUDIT-CHAIN\x00V1\x00"
	auditIntentLabel    = "CANOPY\x00AUTHZ-AUDIT-INTENT\x00V1\x00"
	auditLogMagic       = "CNPYAUD\x00"
	auditLogHeaderSize  = 14 // magic(8) + version(2) + payloadLen(4)
	auditDigestSize     = 32
	maxAuditTokenBytes  = 128
	maxAuditTraceBytes  = 128
	maxAuditMutKeyBytes = 1024
	maxAuditRecordsHard = 100000
	maxAuditRecordBytes = 64 << 10
	maxAuditTotalBytes  = 64 << 20
)

var (
	ErrAuditInvalid        = errors.New("invalid authz audit input")
	ErrAuditConflict       = errors.New("authz audit mutation conflict")
	ErrAuditTampered       = errors.New("tampered or missing authz audit chain")
	ErrAuditLimit          = errors.New("authz audit budget exhausted")
	ErrAuditSensitive      = errors.New("audit record contains unredacted token or protected content")
	ErrAuditOutcomeUnknown = fmt.Errorf("authz audit outcome unknown: %w", metadata.ErrOutcomeUnknown)
)

type AuditCategory string

const (
	AuditCategoryPolicy     AuditCategory = "policy"
	AuditCategoryApproval   AuditCategory = "approval"
	AuditCategoryPermission AuditCategory = "permission"
	AuditCategorySession    AuditCategory = "session"
)

type AuditResourceClass string

const (
	AuditResourceRepository AuditResourceClass = "repository"
	AuditResourcePolicy     AuditResourceClass = "policy"
	AuditResourceChangeset  AuditResourceClass = "changeset"
	AuditResourceBlob       AuditResourceClass = "blob"
	AuditResourceProjection AuditResourceClass = "projection"
	AuditResourceRef        AuditResourceClass = "ref"
	AuditResourcePath       AuditResourceClass = "path"
	AuditResourceSession    AuditResourceClass = "session"
	AuditResourceApproval   AuditResourceClass = "approval"
	AuditResourceSearch     AuditResourceClass = "search"
)

type AuditOutcome string

const (
	AuditOutcomeAllow AuditOutcome = "allow"
	AuditOutcomeDeny  AuditOutcome = "deny"
	AuditOutcomeError AuditOutcome = "error"
)

// AuditStoreLimits configures positive finite ceilings for durable audit persistence.
type AuditStoreLimits struct {
	MaxRecords     int
	MaxRecordBytes int
	MaxTotalBytes  int64
}

func AuditStoreHardLimits() AuditStoreLimits {
	return AuditStoreLimits{
		MaxRecords:     maxAuditRecordsHard,
		MaxRecordBytes: maxAuditRecordBytes,
		MaxTotalBytes:  maxAuditTotalBytes,
	}
}

func (l AuditStoreLimits) validate() error {
	h := AuditStoreHardLimits()
	if l.MaxRecords <= 0 || l.MaxRecords > h.MaxRecords ||
		l.MaxRecordBytes <= 0 || l.MaxRecordBytes > h.MaxRecordBytes ||
		l.MaxTotalBytes <= 0 || l.MaxTotalBytes > h.MaxTotalBytes ||
		int64(l.MaxRecordBytes) > l.MaxTotalBytes {
		return ErrAuditLimit
	}
	return nil
}

// AuditActor identifies the authenticated principal and hashed session binding
// without retaining raw bearer tokens, proof bytes, or signatures.
type AuditActor struct {
	Principal     PrincipalID
	SessionDigest [32]byte
}

func (a AuditActor) Validate() error {
	if !repositoryPrincipalValid(a.Principal) {
		return ErrAuditInvalid
	}
	for _, field := range []string{a.Principal.Issuer, a.Principal.Subject} {
		if containsSensitiveAuditBytes(field) {
			return ErrAuditSensitive
		}
	}
	if a.SessionDigest == ([32]byte{}) {
		return ErrAuditInvalid
	}
	return nil
}

// AuditActorFromSession extracts a credential-free audit actor from VerifiedSession.
func AuditActorFromSession(s VerifiedSession) (AuditActor, error) {
	claims := s.Claims()
	actor := AuditActor{
		Principal:     claims.Principal,
		SessionDigest: s.ProofHash(),
	}
	if err := actor.Validate(); err != nil {
		return AuditActor{}, err
	}
	return actor, nil
}

// AuditDecisionInput captures a policy, approval, session, or permission-sensitive
// decision for tamper-evident logging while omitting tokens and hidden content.
type AuditDecisionInput struct {
	Category        AuditCategory
	Action          string
	ResourceClass   AuditResourceClass
	Outcome         AuditOutcome
	Scope           RepositoryScope
	Actor           AuditActor
	PolicyVersion   uint64
	EffectiveViewID string
	HasRevision     bool
	Revision        model.ChangesetID
	HiddenResource  bool
	TraceID         string
	ReasonCode      string
	MutationKey     string
}

// AuditRecord is one immutable link in the tamper-evident audit hash chain.
type AuditRecord struct {
	Version         uint16
	Sequence        uint64
	PrevHash        [32]byte
	RecordHash      [32]byte
	RecordedAtUnix  int64
	Category        AuditCategory
	Action          string
	ResourceClass   AuditResourceClass
	Outcome         AuditOutcome
	Scope           RepositoryScope
	Actor           AuditActor
	PolicyVersion   uint64
	EffectiveViewID string
	HasRevision     bool
	Revision        model.ChangesetID
	HiddenResource  bool
	TraceID         string
	ReasonCode      string
	MutationKey     string
	InputDigest     [32]byte
}

// AuditCheckpoint captures a retained chain head to detect trailing deletion or rollback.
type AuditCheckpoint struct {
	Sequence uint64
	HeadHash [32]byte
}

// AuditLogEntry is a redacted JSON-safe view of an AuditRecord omitting MutationKey
// and raw credentials/protected content.
type AuditLogEntry struct {
	Sequence        uint64             `json:"sequence"`
	PrevHashHex     string             `json:"prev_hash"`
	RecordHashHex   string             `json:"record_hash"`
	RecordedAtUnix  int64              `json:"recorded_at_unix"`
	Category        AuditCategory      `json:"category"`
	Action          string             `json:"action"`
	ResourceClass   AuditResourceClass `json:"resource_class"`
	Outcome         AuditOutcome       `json:"outcome"`
	TenantID        string             `json:"tenant_id"`
	RepositoryID    string             `json:"repository_id"`
	PrincipalIssuer string             `json:"principal_issuer"`
	PrincipalSubj   string             `json:"principal_subject"`
	PrincipalClass  PrincipalClass     `json:"principal_class"`
	SessionHashHex  string             `json:"session_digest"`
	PolicyVersion   uint64             `json:"policy_version"`
	EffectiveViewID string             `json:"effective_view_id,omitempty"`
	Revision        string             `json:"revision,omitempty"`
	HiddenResource  bool               `json:"hidden_resource,omitempty"`
	TraceID         string             `json:"trace_id"`
	ReasonCode      string             `json:"reason_code"`
}

// FormatLogEntry returns the redacted JSON-safe audit entry. HiddenResource entries
// never expose revision IDs even if present on internal metadata.
func (r AuditRecord) FormatLogEntry() (AuditLogEntry, error) {
	if err := r.validateChainLinkSyntax(); err != nil {
		return AuditLogEntry{}, err
	}
	revText := ""
	if r.HasRevision && !r.HiddenResource {
		revText = r.Revision.TypedID().String()
	}
	return AuditLogEntry{
		Sequence:        r.Sequence,
		PrevHashHex:     hex.EncodeToString(r.PrevHash[:]),
		RecordHashHex:   hex.EncodeToString(r.RecordHash[:]),
		RecordedAtUnix:  r.RecordedAtUnix,
		Category:        r.Category,
		Action:          r.Action,
		ResourceClass:   r.ResourceClass,
		Outcome:         r.Outcome,
		TenantID:        r.Scope.TenantID,
		RepositoryID:    r.Scope.RepositoryID,
		PrincipalIssuer: r.Actor.Principal.Issuer,
		PrincipalSubj:   r.Actor.Principal.Subject,
		PrincipalClass:  r.Actor.Principal.Class,
		SessionHashHex:  hex.EncodeToString(r.Actor.SessionDigest[:]),
		PolicyVersion:   r.PolicyVersion,
		EffectiveViewID: r.EffectiveViewID,
		Revision:        revText,
		HiddenResource:  r.HiddenResource,
		TraceID:         r.TraceID,
		ReasonCode:      r.ReasonCode,
	}, nil
}

// MarshalSafeJSON serializes the redacted AuditLogEntry, never raw AuditRecord mutation state.
func (r AuditRecord) MarshalSafeJSON() ([]byte, error) {
	entry, err := r.FormatLogEntry()
	if err != nil {
		return nil, err
	}
	return json.Marshal(entry)
}

// VerifyAuditChain verifies strict sequence continuity, genesis/prev hash linkage,
// individual record hashes, and optional expected head checkpoint.
func VerifyAuditChain(records []AuditRecord, expectedHead *AuditCheckpoint) error {
	var prevHash [32]byte
	for i, r := range records {
		wantSeq := uint64(i + 1)
		if r.Sequence != wantSeq {
			return ErrAuditTampered
		}
		if r.PrevHash != prevHash {
			return ErrAuditTampered
		}
		if err := r.validateChainLinkSyntax(); err != nil {
			return ErrAuditTampered
		}
		if r.RecordHash != computeAuditRecordHash(r) {
			return ErrAuditTampered
		}
		prevHash = r.RecordHash
	}
	if expectedHead != nil {
		if uint64(len(records)) != expectedHead.Sequence || prevHash != expectedHead.HeadHash {
			return ErrAuditTampered
		}
	}
	return nil
}

// DurableAuditStore persists an append-only tamper-evident hash chain of authz
// decisions in a private 0700 directory with flock exclusion and fsync before visibility.
type DurableAuditStore struct {
	mu         sync.Mutex
	root       *os.Root
	lockFile   *os.File
	logFile    *os.File
	now        IdentityClock
	limits     AuditStoreLimits
	totalBytes int64
	closed     bool
	tainted    error
	syncLog    func(*os.File) error
	records    []AuditRecord
	headHash   [32]byte
	byMutation map[string]AuditRecord
}

func secureAuditPath(info os.FileInfo, mode os.FileMode, dir bool) bool {
	if info == nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && info.Mode() == mode && info.IsDir() == dir
}

func openPrivateAuditFile(root *os.Root, name string) (f *os.File, created bool, err error) {
	before, statErr := root.Lstat(name)
	created = errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !created {
		return nil, false, statErr
	}
	if !created && !secureAuditPath(before, 0600, false) {
		return nil, false, ErrAuditInvalid
	}
	f, err = root.OpenFile(name, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, false, errors.Join(ErrAuditInvalid, err)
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
	if !secureAuditPath(info, 0600, false) {
		return nil, false, ErrAuditInvalid
	}
	if !created {
		if !os.SameFile(before, info) {
			return nil, false, ErrAuditInvalid
		}
	} else {
		after, err := root.Lstat(name)
		if err != nil {
			return nil, false, err
		}
		if !secureAuditPath(after, 0600, false) || !os.SameFile(info, after) {
			return nil, false, ErrAuditInvalid
		}
	}
	cleanup = false
	return f, created, nil
}

// OpenDurableAuditStore opens or initializes a private 0700 directory for audit logs
// and validates every stored frame and hash-chain link before returning.
func OpenDurableAuditStore(dir string, now IdentityClock, limits AuditStoreLimits) (*DurableAuditStore, error) {
	return openDurableAuditStore(dir, now, limits, nil)
}

func openDurableAuditStore(dir string, now IdentityClock, limits AuditStoreLimits, syncLog func(*os.File) error) (*DurableAuditStore, error) {
	if dir == "" || now == nil {
		return nil, ErrAuditInvalid
	}
	if err := limits.validate(); err != nil {
		return nil, err
	}
	dirFile, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, errors.Join(ErrAuditInvalid, err)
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
	if !secureAuditPath(lstatInfo, os.ModeDir|0700, true) ||
		!secureAuditPath(dirInfo, os.ModeDir|0700, true) ||
		!os.SameFile(lstatInfo, dirInfo) {
		return nil, ErrAuditInvalid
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
	if !secureAuditPath(dotInfo, os.ModeDir|0700, true) || !os.SameFile(dirInfo, dotInfo) {
		return nil, ErrAuditInvalid
	}
	lockFile, newLock, err := openPrivateAuditFile(root, "LOCK")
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
		return nil, errors.Join(ErrAuditConflict, err)
	}
	if newLock {
		if err := dirFile.Sync(); err != nil {
			return nil, err
		}
	}
	logFile, newLog, err := openPrivateAuditFile(root, "audit.log")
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
	s := &DurableAuditStore{
		root:       root,
		lockFile:   lockFile,
		logFile:    logFile,
		now:        now,
		limits:     limits,
		syncLog:    syncLog,
		byMutation: make(map[string]AuditRecord),
	}
	if err := s.replayLog(); err != nil {
		return nil, err
	}
	cleanupRoot, cleanupLock, cleanupLog = false, false, false
	return s, nil
}

func (s *DurableAuditStore) Close() error {
	if s == nil {
		return ErrAuditInvalid
	}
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

func (s *DurableAuditStore) replayLog() error {
	info, err := s.logFile.Stat()
	if err != nil {
		return err
	}
	if info.Size() > s.limits.MaxTotalBytes {
		return ErrAuditLimit
	}
	if _, err := s.logFile.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var offset int64
	for offset < info.Size() {
		if len(s.records) >= s.limits.MaxRecords {
			return ErrAuditLimit
		}
		var header [auditLogHeaderSize]byte
		if _, err := io.ReadFull(s.logFile, header[:]); err != nil {
			return ErrAuditTampered
		}
		if string(header[:8]) != auditLogMagic {
			return ErrAuditTampered
		}
		ver := binary.BigEndian.Uint16(header[8:10])
		plen := binary.BigEndian.Uint32(header[10:14])
		frameSize := int64(auditLogHeaderSize) + int64(plen) + auditDigestSize
		if ver != AuditProfileVersion || int(plen) > s.limits.MaxRecordBytes || frameSize > int64(s.limits.MaxRecordBytes) || offset+frameSize > info.Size() {
			return ErrAuditTampered
		}
		buf := make([]byte, int(plen)+auditDigestSize)
		if _, err := io.ReadFull(s.logFile, buf); err != nil {
			return ErrAuditTampered
		}
		h := sha256.New()
		h.Write(header[:])
		h.Write(buf[:plen])
		var want [auditDigestSize]byte
		copy(want[:], h.Sum(nil))
		if !bytes.Equal(buf[plen:], want[:]) {
			return ErrAuditTampered
		}
		rec, err := decodeChainAuditRecord(buf[:plen])
		if err != nil {
			return ErrAuditTampered
		}
		if rec.MutationKey != "" {
			mk := auditMutationKey(rec.Scope, rec.MutationKey)
			if _, exists := s.byMutation[mk]; exists {
				return ErrAuditTampered
			}
			s.byMutation[mk] = rec
		}
		s.records = append(s.records, rec)
		s.headHash = rec.RecordHash
		offset += frameSize
	}
	if err := VerifyAuditChain(s.records, nil); err != nil {
		return err
	}
	s.totalBytes = offset
	return nil
}

// Record validates, sanitizes, chains, fsyncs, and appends an audit decision.
// When MutationKey is non-empty, exact retries replay without appending a duplicate;
// altered inputs under the same key return ErrAuditConflict.
func (s *DurableAuditStore) Record(ctx context.Context, in AuditDecisionInput) (AuditRecord, error) {
	if s == nil || ctx == nil {
		return AuditRecord{}, ErrAuditInvalid
	}
	if err := ctx.Err(); err != nil {
		return AuditRecord{}, err
	}
	sanitized, intentDigest, err := validateAndSanitizeInput(in)
	if err != nil {
		return AuditRecord{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return AuditRecord{}, ErrAuditInvalid
	}
	if s.tainted != nil {
		return AuditRecord{}, s.tainted
	}
	if sanitized.MutationKey != "" {
		mk := auditMutationKey(sanitized.Scope, sanitized.MutationKey)
		if existing, ok := s.byMutation[mk]; ok {
			if existing.InputDigest != intentDigest {
				return AuditRecord{}, ErrAuditConflict
			}
			return existing, nil
		}
	}
	now, err := s.now()
	if err != nil || now.IsZero() || now.Unix() <= 0 || now.Unix() > maxIdentityUnix {
		return AuditRecord{}, ErrAuditInvalid
	}
	if err := ctx.Err(); err != nil {
		return AuditRecord{}, err
	}
	rec := AuditRecord{
		Version:         AuditProfileVersion,
		Sequence:        uint64(len(s.records) + 1),
		PrevHash:        s.headHash,
		RecordedAtUnix:  now.Unix(),
		Category:        sanitized.Category,
		Action:          sanitized.Action,
		ResourceClass:   sanitized.ResourceClass,
		Outcome:         sanitized.Outcome,
		Scope:           sanitized.Scope,
		Actor:           sanitized.Actor,
		PolicyVersion:   sanitized.PolicyVersion,
		EffectiveViewID: sanitized.EffectiveViewID,
		HasRevision:     sanitized.HasRevision,
		Revision:        sanitized.Revision,
		HiddenResource:  sanitized.HiddenResource,
		TraceID:         sanitized.TraceID,
		ReasonCode:      sanitized.ReasonCode,
		MutationKey:     sanitized.MutationKey,
		InputDigest:     intentDigest,
	}
	rec.RecordHash = computeAuditRecordHash(rec)

	if err := s.appendRecordLocked(rec); err != nil {
		return AuditRecord{}, err
	}
	s.records = append(s.records, rec)
	s.headHash = rec.RecordHash
	if rec.MutationKey != "" {
		s.byMutation[auditMutationKey(rec.Scope, rec.MutationKey)] = rec
	}
	return rec, nil
}

func (s *DurableAuditStore) appendRecordLocked(rec AuditRecord) error {
	if len(s.records) >= s.limits.MaxRecords {
		return ErrAuditLimit
	}
	payload := encodeChainAuditRecord(rec)
	frameSize := auditLogHeaderSize + len(payload) + auditDigestSize
	if frameSize > s.limits.MaxRecordBytes || int64(frameSize) > s.limits.MaxTotalBytes-s.totalBytes {
		return ErrAuditLimit
	}
	frame := make([]byte, frameSize)
	copy(frame[:8], auditLogMagic)
	binary.BigEndian.PutUint16(frame[8:10], AuditProfileVersion)
	binary.BigEndian.PutUint32(frame[10:14], uint32(len(payload)))
	copy(frame[14:14+len(payload)], payload)
	sum := sha256.Sum256(frame[:14+len(payload)])
	copy(frame[14+len(payload):], sum[:])

	prevOffset := s.totalBytes
	if _, err := s.logFile.Seek(prevOffset, io.SeekStart); err != nil {
		return err
	}
	if err := writeAuditAll(s.logFile, frame); err != nil {
		s.recoverAuditFailedAppendLocked(prevOffset)
		if s.tainted != nil {
			return errors.Join(ErrAuditOutcomeUnknown, err, s.tainted)
		}
		return err
	}
	if err := s.syncLogFileLocked(); err != nil {
		s.recoverAuditFailedAppendLocked(prevOffset)
		return errors.Join(ErrAuditOutcomeUnknown, err, s.tainted)
	}
	s.totalBytes = prevOffset + int64(frameSize)
	return nil
}

func (s *DurableAuditStore) syncLogFileLocked() error {
	if s.syncLog != nil {
		return s.syncLog(s.logFile)
	}
	return s.logFile.Sync()
}

func (s *DurableAuditStore) recoverAuditFailedAppendLocked(prevOffset int64) {
	if tErr := s.logFile.Truncate(prevOffset); tErr != nil {
		s.tainted = errors.Join(ErrAuditTampered, tErr)
		return
	}
	if sErr := s.syncLogFileLocked(); sErr != nil {
		s.tainted = errors.Join(ErrAuditTampered, sErr)
	}
}

func writeAuditAll(w io.Writer, b []byte) error {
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

// Checkpoint returns the durable chain sequence and head hash.
func (s *DurableAuditStore) Checkpoint() (AuditCheckpoint, error) {
	if s == nil {
		return AuditCheckpoint{}, ErrAuditInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return AuditCheckpoint{}, ErrAuditInvalid
	}
	if s.tainted != nil {
		return AuditCheckpoint{}, s.tainted
	}
	return AuditCheckpoint{
		Sequence: uint64(len(s.records)),
		HeadHash: s.headHash,
	}, nil
}

// Verify re-reads audit.log from disk and verifies the entire hash chain and optional checkpoint.
func (s *DurableAuditStore) Verify(ctx context.Context, expectedHead *AuditCheckpoint) error {
	if s == nil || ctx == nil {
		return ErrAuditInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrAuditInvalid
	}
	if s.tainted != nil {
		return s.tainted
	}
	info, err := s.logFile.Stat()
	if err != nil {
		return err
	}
	if info.Size() != s.totalBytes {
		return ErrAuditTampered
	}
	if _, err := s.logFile.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var diskRecords []AuditRecord
	var offset int64
	for offset < info.Size() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(diskRecords) >= s.limits.MaxRecords {
			return ErrAuditLimit
		}
		var header [auditLogHeaderSize]byte
		if _, err := io.ReadFull(s.logFile, header[:]); err != nil {
			return ErrAuditTampered
		}
		if string(header[:8]) != auditLogMagic {
			return ErrAuditTampered
		}
		ver := binary.BigEndian.Uint16(header[8:10])
		plen := binary.BigEndian.Uint32(header[10:14])
		frameSize := int64(auditLogHeaderSize) + int64(plen) + auditDigestSize
		if ver != AuditProfileVersion || int(plen) > s.limits.MaxRecordBytes || frameSize > int64(s.limits.MaxRecordBytes) || offset+frameSize > info.Size() {
			return ErrAuditTampered
		}
		buf := make([]byte, int(plen)+auditDigestSize)
		if _, err := io.ReadFull(s.logFile, buf); err != nil {
			return ErrAuditTampered
		}
		h := sha256.New()
		h.Write(header[:])
		h.Write(buf[:plen])
		var want [auditDigestSize]byte
		copy(want[:], h.Sum(nil))
		if !bytes.Equal(buf[plen:], want[:]) {
			return ErrAuditTampered
		}
		rec, err := decodeChainAuditRecord(buf[:plen])
		if err != nil {
			return ErrAuditTampered
		}
		diskRecords = append(diskRecords, rec)
		offset += frameSize
	}
	if err := VerifyAuditChain(diskRecords, expectedHead); err != nil {
		return err
	}
	if len(diskRecords) != len(s.records) {
		return ErrAuditTampered
	}
	for i := range diskRecords {
		if diskRecords[i] != s.records[i] {
			return ErrAuditTampered
		}
	}
	return nil
}

// ListSafe returns a bounded range of redacted AuditLogEntry records starting from
// 1-indexed sequence startSeq (pass 1 for beginning).
func (s *DurableAuditStore) ListSafe(ctx context.Context, startSeq uint64, limit int) ([]AuditLogEntry, error) {
	if s == nil || ctx == nil || startSeq == 0 || limit <= 0 || limit > 256 {
		return nil, ErrAuditInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrAuditInvalid
	}
	if s.tainted != nil {
		return nil, s.tainted
	}
	if startSeq > uint64(len(s.records)) {
		return nil, nil
	}
	startIdx := int(startSeq - 1)
	endIdx := min(len(s.records), startIdx+limit)
	out := make([]AuditLogEntry, 0, endIdx-startIdx)
	for i := startIdx; i < endIdx; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, err := s.records[i].FormatLogEntry()
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, nil
}

func validateAndSanitizeInput(in AuditDecisionInput) (AuditDecisionInput, [32]byte, error) {
	switch in.Category {
	case AuditCategoryPolicy, AuditCategoryApproval, AuditCategoryPermission, AuditCategorySession:
	default:
		return AuditDecisionInput{}, [32]byte{}, ErrAuditInvalid
	}
	switch in.ResourceClass {
	case AuditResourceRepository, AuditResourcePolicy, AuditResourceChangeset, AuditResourceBlob,
		AuditResourceProjection, AuditResourceRef, AuditResourcePath, AuditResourceSession,
		AuditResourceApproval, AuditResourceSearch:
	default:
		return AuditDecisionInput{}, [32]byte{}, ErrAuditInvalid
	}
	switch in.Outcome {
	case AuditOutcomeAllow, AuditOutcomeDeny, AuditOutcomeError:
	default:
		return AuditDecisionInput{}, [32]byte{}, ErrAuditInvalid
	}
	if !repositoryScopeValid(in.Scope) || containsSensitiveAuditBytes(in.Scope.TenantID) || containsSensitiveAuditBytes(in.Scope.RepositoryID) {
		return AuditDecisionInput{}, [32]byte{}, ErrAuditSensitiveOrInvalid(in.Scope.TenantID, in.Scope.RepositoryID)
	}
	if err := in.Actor.Validate(); err != nil {
		return AuditDecisionInput{}, [32]byte{}, err
	}
	if !validAuditToken(in.Action, maxAuditTokenBytes) || !validAuditToken(in.ReasonCode, maxAuditTokenBytes) || !validAuditToken(in.TraceID, maxAuditTraceBytes) {
		return AuditDecisionInput{}, [32]byte{}, errTokenSensitiveOrInvalid(in.Action, in.ReasonCode, in.TraceID)
	}
	if in.MutationKey != "" && !validAuditMutationKey(in.MutationKey) {
		return AuditDecisionInput{}, [32]byte{}, ErrAuditSensitiveOrInvalid(in.MutationKey)
	}
	if in.Outcome == AuditOutcomeAllow && (in.Category == AuditCategoryPermission || in.Category == AuditCategoryApproval) {
		if in.EffectiveViewID == "" {
			return AuditDecisionInput{}, [32]byte{}, ErrAuditInvalid
		}
	}
	if in.EffectiveViewID != "" && !validAuditToken(in.EffectiveViewID, maxAuditTokenBytes) {
		return AuditDecisionInput{}, [32]byte{}, errTokenSensitiveOrInvalid(in.EffectiveViewID)
	}
	out := in
	if out.HiddenResource {
		// Never persist or log a hidden revision ID on a denied/hidden resource decision.
		out.HasRevision = false
		out.Revision = model.ChangesetID{}
	} else if out.HasRevision {
		if err := out.Revision.Validate(); err != nil {
			return AuditDecisionInput{}, [32]byte{}, ErrAuditInvalid
		}
	} else if out.Revision != (model.ChangesetID{}) {
		return AuditDecisionInput{}, [32]byte{}, ErrAuditInvalid
	}
	return out, computeAuditInputDigest(out), nil
}

func ErrAuditSensitiveOrInvalid(fields ...string) error {
	for _, f := range fields {
		if containsSensitiveAuditBytes(f) {
			return ErrAuditSensitive
		}
	}
	return ErrAuditInvalid
}

func errTokenSensitiveOrInvalid(fields ...string) error {
	for _, f := range fields {
		if containsSensitiveAuditBytes(f) || strings.ContainsAny(f, "/\\") {
			return ErrAuditSensitive
		}
	}
	return ErrAuditInvalid
}

func isBase64URLByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '='
}

func scanBase64URLSegment(s string, start int) int {
	i := start
	for i < len(s) && isBase64URLByte(s[i]) {
		i++
	}
	return i
}

func containsJWT(s string) bool {
	for i := 0; i+3 <= len(s); {
		rel := strings.Index(s[i:], "eyJ")
		if rel < 0 {
			return false
		}
		pos := i + rel
		if pos == 0 || !isBase64URLByte(s[pos-1]) {
			end1 := scanBase64URLSegment(s, pos)
			if end1-pos >= 4 && end1 < len(s) && s[end1] == '.' {
				start2 := end1 + 1
				end2 := scanBase64URLSegment(s, start2)
				if end2-start2 >= 4 && end2 < len(s) && s[end2] == '.' {
					seg2 := s[start2:end2]
					start3 := end2 + 1
					end3 := scanBase64URLSegment(s, start3)
					if strings.HasPrefix(seg2, "eyJ") || end3-start3 >= 4 {
						return true
					}
				}
			}
		}
		i = pos + 3
	}
	return false
}

func containsSensitiveAuditBytes(s string) bool {
	if s == "" {
		return false
	}
	if strings.ContainsAny(s, "\x00\r\n") {
		return true
	}
	if containsJWT(s) {
		return true
	}
	lower := strings.ToLower(s)
	for _, marker := range []string{
		"bearer ",
		"authorization:",
		"-----begin",
		"canopy\x00obj\x00",
		"canopy\x00internal-",
		"token=",
		"secret=",
		"password=",
		"x-api-key:",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func validAuditToken(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen || containsSensitiveAuditBytes(s) || strings.ContainsAny(s, "/\\") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func validAuditMutationKey(s string) bool {
	if len(s) == 0 || len(s) > maxAuditMutKeyBytes || containsSensitiveAuditBytes(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func (r AuditRecord) validateChainLinkSyntax() error {
	if r.Version != AuditProfileVersion || r.Sequence == 0 || r.RecordedAtUnix <= 0 || r.RecordedAtUnix > maxIdentityUnix {
		return ErrAuditTampered
	}
	if r.HiddenResource && (r.HasRevision || r.Revision != (model.ChangesetID{})) {
		return ErrAuditTampered
	}
	_, wantDigest, err := validateAndSanitizeInput(AuditDecisionInput{
		Category:        r.Category,
		Action:          r.Action,
		ResourceClass:   r.ResourceClass,
		Outcome:         r.Outcome,
		Scope:           r.Scope,
		Actor:           r.Actor,
		PolicyVersion:   r.PolicyVersion,
		EffectiveViewID: r.EffectiveViewID,
		HasRevision:     r.HasRevision,
		Revision:        r.Revision,
		HiddenResource:  r.HiddenResource,
		TraceID:         r.TraceID,
		ReasonCode:      r.ReasonCode,
		MutationKey:     r.MutationKey,
	})
	if err != nil {
		return ErrAuditTampered
	}
	if r.InputDigest != wantDigest {
		return ErrAuditTampered
	}
	return nil
}

func computeAuditInputDigest(in AuditDecisionInput) [32]byte {
	h := sha256.New()
	h.Write([]byte(auditIntentLabel))
	auditWriteStr(h, string(in.Category))
	auditWriteStr(h, in.Action)
	auditWriteStr(h, string(in.ResourceClass))
	auditWriteStr(h, string(in.Outcome))
	auditWriteStr(h, in.Scope.TenantID)
	auditWriteStr(h, in.Scope.RepositoryID)
	auditWriteStr(h, in.Actor.Principal.Issuer)
	auditWriteStr(h, in.Actor.Principal.Subject)
	auditWriteStr(h, string(in.Actor.Principal.Class))
	h.Write(in.Actor.SessionDigest[:])
	auditWriteU64(h, in.PolicyVersion)
	auditWriteStr(h, in.EffectiveViewID)
	if in.HasRevision {
		h.Write([]byte{1})
		raw, _ := in.Revision.TypedID().MarshalBinary()
		h.Write(raw)
	} else {
		h.Write([]byte{0})
	}
	if in.HiddenResource {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	auditWriteStr(h, in.TraceID)
	auditWriteStr(h, in.ReasonCode)
	auditWriteStr(h, in.MutationKey)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func computeAuditRecordHash(r AuditRecord) [32]byte {
	h := sha256.New()
	h.Write([]byte(auditDomainLabel))
	var v [2]byte
	binary.BigEndian.PutUint16(v[:], r.Version)
	h.Write(v[:])
	auditWriteU64(h, r.Sequence)
	h.Write(r.PrevHash[:])
	auditWriteU64(h, uint64(r.RecordedAtUnix))
	auditWriteStr(h, string(r.Category))
	auditWriteStr(h, r.Action)
	auditWriteStr(h, string(r.ResourceClass))
	auditWriteStr(h, string(r.Outcome))
	auditWriteStr(h, r.Scope.TenantID)
	auditWriteStr(h, r.Scope.RepositoryID)
	auditWriteStr(h, r.Actor.Principal.Issuer)
	auditWriteStr(h, r.Actor.Principal.Subject)
	auditWriteStr(h, string(r.Actor.Principal.Class))
	h.Write(r.Actor.SessionDigest[:])
	auditWriteU64(h, r.PolicyVersion)
	auditWriteStr(h, r.EffectiveViewID)
	if r.HasRevision {
		h.Write([]byte{1})
		raw, _ := r.Revision.TypedID().MarshalBinary()
		h.Write(raw)
	} else {
		h.Write([]byte{0})
	}
	if r.HiddenResource {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	auditWriteStr(h, r.TraceID)
	auditWriteStr(h, r.ReasonCode)
	auditWriteStr(h, r.MutationKey)
	h.Write(r.InputDigest[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func encodeChainAuditRecord(r AuditRecord) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, r.Version)
	b = binary.BigEndian.AppendUint64(b, r.Sequence)
	b = append(b, r.PrevHash[:]...)
	b = append(b, r.RecordHash[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(r.RecordedAtUnix))
	b = auditPutStr(b, string(r.Category))
	b = auditPutStr(b, r.Action)
	b = auditPutStr(b, string(r.ResourceClass))
	b = auditPutStr(b, string(r.Outcome))
	b = auditPutStr(b, r.Scope.TenantID)
	b = auditPutStr(b, r.Scope.RepositoryID)
	b = auditPutStr(b, r.Actor.Principal.Issuer)
	b = auditPutStr(b, r.Actor.Principal.Subject)
	b = auditPutStr(b, string(r.Actor.Principal.Class))
	b = append(b, r.Actor.SessionDigest[:]...)
	b = binary.BigEndian.AppendUint64(b, r.PolicyVersion)
	b = auditPutStr(b, r.EffectiveViewID)
	if r.HasRevision {
		b = append(b, 1)
		raw, _ := r.Revision.TypedID().MarshalBinary()
		b = append(b, raw...)
	} else {
		b = append(b, 0)
	}
	if r.HiddenResource {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	b = auditPutStr(b, r.TraceID)
	b = auditPutStr(b, r.ReasonCode)
	b = auditPutStr(b, r.MutationKey)
	b = append(b, r.InputDigest[:]...)
	return b
}

func decodeChainAuditRecord(p []byte) (AuditRecord, error) {
	var r AuditRecord
	c := auditCursor(p)
	var err error
	if r.Version, err = c.u16(); err != nil {
		return r, err
	}
	if r.Sequence, err = c.u64(); err != nil {
		return r, err
	}
	if err = c.fixed(r.PrevHash[:]); err != nil {
		return r, err
	}
	if err = c.fixed(r.RecordHash[:]); err != nil {
		return r, err
	}
	ts, err := c.u64()
	if err != nil {
		return r, err
	}
	r.RecordedAtUnix = int64(ts)
	cat, err := c.str()
	if err != nil {
		return r, err
	}
	r.Category = AuditCategory(cat)
	if r.Action, err = c.str(); err != nil {
		return r, err
	}
	rc, err := c.str()
	if err != nil {
		return r, err
	}
	r.ResourceClass = AuditResourceClass(rc)
	outc, err := c.str()
	if err != nil {
		return r, err
	}
	r.Outcome = AuditOutcome(outc)
	if r.Scope.TenantID, err = c.str(); err != nil {
		return r, err
	}
	if r.Scope.RepositoryID, err = c.str(); err != nil {
		return r, err
	}
	if r.Actor.Principal.Issuer, err = c.str(); err != nil {
		return r, err
	}
	if r.Actor.Principal.Subject, err = c.str(); err != nil {
		return r, err
	}
	cls, err := c.str()
	if err != nil {
		return r, err
	}
	r.Actor.Principal.Class = PrincipalClass(cls)
	if err = c.fixed(r.Actor.SessionDigest[:]); err != nil {
		return r, err
	}
	if r.PolicyVersion, err = c.u64(); err != nil {
		return r, err
	}
	if r.EffectiveViewID, err = c.str(); err != nil {
		return r, err
	}
	hasRev, err := c.u8()
	if err != nil || hasRev > 1 {
		return r, ErrAuditTampered
	}
	r.HasRevision = hasRev == 1
	if r.HasRevision {
		var revBuf [model.TypedIDSize]byte
		if err = c.fixed(revBuf[:]); err != nil {
			return r, err
		}
		if r.Revision, err = model.ParseChangesetID(revBuf[:]); err != nil {
			return r, ErrAuditTampered
		}
	}
	hid, err := c.u8()
	if err != nil || hid > 1 {
		return r, ErrAuditTampered
	}
	r.HiddenResource = hid == 1
	if r.TraceID, err = c.str(); err != nil {
		return r, err
	}
	if r.ReasonCode, err = c.str(); err != nil {
		return r, err
	}
	if r.MutationKey, err = c.str(); err != nil {
		return r, err
	}
	if err = c.fixed(r.InputDigest[:]); err != nil {
		return r, err
	}
	if len(c) != 0 {
		return r, ErrAuditTampered
	}
	return r, nil
}

type auditCursor []byte

func (c *auditCursor) u8() (uint8, error) {
	if len(*c) < 1 {
		return 0, ErrAuditTampered
	}
	v := (*c)[0]
	*c = (*c)[1:]
	return v, nil
}

func (c *auditCursor) u16() (uint16, error) {
	if len(*c) < 2 {
		return 0, ErrAuditTampered
	}
	v := binary.BigEndian.Uint16((*c)[:2])
	*c = (*c)[2:]
	return v, nil
}

func (c *auditCursor) u64() (uint64, error) {
	if len(*c) < 8 {
		return 0, ErrAuditTampered
	}
	v := binary.BigEndian.Uint64((*c)[:8])
	*c = (*c)[8:]
	return v, nil
}

func (c *auditCursor) fixed(dst []byte) error {
	if len(*c) < len(dst) {
		return ErrAuditTampered
	}
	copy(dst, (*c)[:len(dst)])
	*c = (*c)[len(dst):]
	return nil
}

func (c *auditCursor) str() (string, error) {
	if len(*c) < 4 {
		return "", ErrAuditTampered
	}
	n := int(binary.BigEndian.Uint32((*c)[:4]))
	*c = (*c)[4:]
	if n < 0 || n > len(*c) {
		return "", ErrAuditTampered
	}
	s := string((*c)[:n])
	*c = (*c)[n:]
	return s, nil
}

func auditPutStr(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

func auditWriteU64(w io.Writer, v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	_, _ = w.Write(b[:])
}

func auditWriteStr(w io.Writer, s string) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(s)))
	_, _ = w.Write(l[:])
	_, _ = w.Write([]byte(s))
}

func auditMutationKey(scope RepositoryScope, key string) string {
	return scope.TenantID + "\x00" + scope.RepositoryID + "\x00" + key
}
