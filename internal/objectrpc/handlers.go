// Package objectrpc implements reusable versioned objects-v1 RPC handlers
// across authority, regional, and node serving tiers.
//
// Callers must front these handlers with transport.AdmissionGate so verified
// transport sessions, per-request AdmissionPermits, and strict original-wire
// validation run before any request enters the RPC layer.
package objectrpc

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"sort"
	"time"

	commonv1 "canopy.local/canopy/api/gen/common/v1"
	objectsv1 "canopy.local/canopy/api/gen/objects/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	APIVersion         uint32 = 1
	EnvelopeVersion    uint32 = 1
	RangePlanVersion   uint32 = 1
	MaxTimestampMillis int64  = 253402300799999

	MaxReadRequestBytes        = uint32(objectsv1.ProtocolLimit_MAX_READ_REQUEST_BYTES)
	MaxUploadRequestBytes      = uint32(objectsv1.ProtocolLimit_MAX_UPLOAD_REQUEST_BYTES)
	MaxResponseMessageBytes    = uint32(objectsv1.ProtocolLimit_MAX_RESPONSE_MESSAGE_BYTES)
	MinResponseMessageBytes    = uint32(objectsv1.ProtocolLimit_MIN_RESPONSE_MESSAGE_BYTES)
	MaxWholeFrameBytes         = uint64(objectsv1.ProtocolLimit_MAX_WHOLE_FRAME_BYTES)
	MaxWholeEncodedBytes       = uint64(objectsv1.ProtocolLimit_MAX_WHOLE_ENCODED_BYTES)
	MaxStreamBytes             = uint64(objectsv1.ProtocolLimit_MAX_STREAM_BYTES)
	StreamTerminalReserveBytes = uint64(objectsv1.ProtocolLimit_STREAM_TERMINAL_RESERVE_BYTES)
	MaxChunkBytes              = uint32(objectsv1.ProtocolLimit_MAX_CHUNK_BYTES)
	MaxWantedObjects           = uint32(objectsv1.ProtocolLimit_MAX_WANTED_OBJECTS)
	MaxStreamFrames            = uint32(objectsv1.ProtocolLimit_MAX_STREAM_FRAMES)
	MaxMetadataFrameBytes      = uint32(objectsv1.ProtocolLimit_MAX_METADATA_FRAME_BYTES)
	MaxRangeChunks             = uint32(objectsv1.ProtocolLimit_MAX_RANGE_CHUNKS)
	MaxProofBytes              = uint32(objectsv1.ProtocolLimit_MAX_PROOF_BYTES)
	MaxProofSiblings           = uint32(objectsv1.ProtocolLimit_MAX_PROOF_SIBLINGS)
	MaxRetryBudget             = uint32(objectsv1.ProtocolLimit_MAX_RETRY_BUDGET)
	MaxDeadlineMillis          = uint32(objectsv1.ProtocolLimit_MAX_DEADLINE_MILLIS)
	MaxExpansionRatio          = uint64(objectsv1.ProtocolLimit_MAX_EXPANSION_RATIO)
	MaxGrantTokenBytes         = int(objectsv1.ProtocolLimit_MAX_GRANT_TOKEN_BYTES)
	MaxResumeTokenBytes        = int(objectsv1.ProtocolLimit_MAX_RESUME_TOKEN_BYTES)
	MaxGrantMessageBytes       = int(objectsv1.ProtocolLimit_MAX_GRANT_MESSAGE_BYTES)
	MaxAudienceBytes           = int(objectsv1.ProtocolLimit_MAX_AUDIENCE_BYTES)
	MaxKeyIDBytes              = int(objectsv1.ProtocolLimit_MAX_KEY_ID_BYTES)
	MaxObjectEnvelopeBytes     = 1024
	MaxRangePlanBytes          = 4096
	MaxRangeRetryStreamCap     = uint64(1 << 40)
)

var (
	ErrInvalidConfig  = errors.New("invalid objectrpc configuration")
	ErrCorruptObject  = errors.New("corrupt canonical object or envelope")
	ErrStreamProtocol = errors.New("invalid GetObjects stream sequence or framing")
	ErrProofInvalid   = errors.New("invalid blob range plan or merkle proof")
	ErrObjectNotFound = errors.New("object not available")
)

// Tier identifies which serving tier hosts the common ObjectService implementation.
type Tier string

const (
	TierAuthority Tier = "authority"
	TierRegional  Tier = "regional"
	TierNode      Tier = "node"
)

// Config configures one ObjectServiceHandler instance.
type Config struct {
	Tier                    Tier
	ServingAudience         []byte
	UploadAudience          []byte
	SupportedCodecs         []objectsv1.StorageCodec
	DefaultMaxResponseBytes uint32
	DefaultMaxStreamBytes   uint64
	MaxClockError           time.Duration
	Clock                   func() (time.Time, error)
	TraceID                 func() ([16]byte, error)
	TrustedRangeKeys        map[string]ed25519.PublicKey
}

// StoredObject supplies canonical object metadata and a single-use encoded reader.
type StoredObject struct {
	Envelope *objectsv1.ObjectEnvelope
	Reader   io.ReadCloser
}

// ObjectStore reads whole canonical objects matching one preferred codec list.
type ObjectStore interface {
	OpenObject(ctx context.Context, kind objectsv1.ObjectKind, id model.TypedID, preferred []objectsv1.StorageCodec) (StoredObject, error)
}

// RangeStore reads Merkle range plans and verified blob chunk proofs.
type RangeStore interface {
	GetRangePlan(ctx context.Context, repo [16]byte, blob model.BlobID, interval PayloadInterval, viewID, audience []byte, policyVersion uint64) (*objectsv1.BlobRangePlan, error)
	ReadRangeChunks(ctx context.Context, repo [16]byte, blob model.BlobID, plan *objectsv1.BlobRangePlan, firstChunk uint64, chunkCount uint32) ([]*objectsv1.VerifiedBlobChunk, error)
}

// PayloadInterval is a half-open [Offset, Offset+Length) payload selection.
type PayloadInterval struct {
	Offset uint64
	Length uint64
}

// AuthorityErrorCode classifies authority validation outcomes without leaking hidden details.
type AuthorityErrorCode uint8

const (
	AuthorityOK AuthorityErrorCode = iota
	AuthorityDenied
	AuthorityInvalidInput
	AuthorityRestartRequired
	AuthorityUnavailable
	AuthorityConflict
	AuthorityResourceExhausted
	AuthorityFailedPrecondition
)

// AuthorityError binds a typed authority failure code.
type AuthorityError struct {
	Code AuthorityErrorCode
}

func (e AuthorityError) Error() string {
	switch e.Code {
	case AuthorityDenied:
		return "not available"
	case AuthorityInvalidInput:
		return "invalid input"
	case AuthorityRestartRequired:
		return "restart required"
	case AuthorityUnavailable:
		return "authority unavailable"
	case AuthorityConflict:
		return "stream conflict"
	case AuthorityResourceExhausted:
		return "resource exhausted"
	case AuthorityFailedPrecondition:
		return "failed precondition"
	default:
		return "authority error"
	}
}

// ReadBatchAuthRequest represents one validated GetObjects authorization check.
type ReadBatchAuthRequest struct {
	Session       authz.VerifiedSession
	ReadContext   *commonv1.ReadContext
	Wanted        []*objectsv1.WantedObject
	NowUnixMillis int64
}

// AuthorizedReadItem holds per-index authorization results from AuthorityPort.
type AuthorizedReadItem struct {
	Allowed             bool
	LogicalPayloadBytes uint64
	ExpiresUnixMillis   int64
	DenyCode            objectsv1.ErrorCode
}

// StreamLease binds an active authorized read stream call.
type StreamLease struct {
	StreamSessionID []byte
	BatchBinding    []byte
	PolicyVersion   uint64
	EffectiveViewID []byte
	Audience        []byte
	RepositoryID    [16]byte
	ExpiresMillis   int64
	Release         func()
}

// ReadBatchAuthResult is returned by AuthorityPort.AuthorizeReadBatch.
type ReadBatchAuthResult struct {
	Lease StreamLease
	Items []AuthorizedReadItem
}

// ByteReservation tracks logical payload bytes reserved before lookup and
// committed/released after delivery or failure.
type ByteReservation interface {
	CommitOrRelease(exposedPayloadBytes uint64) error
}

// CompletionStatus describes completion-token validation for resume/redeliver.
type CompletionStatus uint8

const (
	CompletionValid CompletionStatus = iota + 1
	CompletionFailedPrecondition
	CompletionNotFound
)

// RangeAuthRequest represents GetRangePlan / GetObjectRange authorization.
type RangeAuthRequest struct {
	Session       authz.VerifiedSession
	ReadContext   *commonv1.ReadContext
	BlobID        model.BlobID
	Grant         *commonv1.ObjectGrant
	Interval      PayloadInterval
	Plan          *objectsv1.BlobRangePlan // nil for GetRangePlan
	NowUnixMillis int64
}

// AuthorizedRange represents an approved range access decision.
type AuthorizedRange struct {
	Lease             StreamLease
	LogicalPayload    uint64
	ExpiresUnixMillis int64
}

// AuthorityPort validates read grants, freshness, completion tokens, and
// protected logical-byte ledgers across tiers.
type AuthorityPort interface {
	AuthorizeReadBatch(ctx context.Context, req ReadBatchAuthRequest) (ReadBatchAuthResult, error)
	ReserveLogicalBytes(ctx context.Context, lease StreamLease, payloadBytes uint64) (ByteReservation, error)
	CheckFreshness(ctx context.Context, lease StreamLease, itemIndex uint32, grant *commonv1.ObjectGrant, nowUnixMillis int64) error
	VerifyCompletionToken(ctx context.Context, lease StreamLease, itemIndex uint32, kind objectsv1.ObjectKind, id model.TypedID, envelopeVersion uint32, grant *commonv1.ObjectGrant, token []byte, nowUnixMillis int64) (CompletionStatus, error)
	IssueCompletionToken(ctx context.Context, lease StreamLease, itemIndex uint32, kind objectsv1.ObjectKind, id model.TypedID, envelopeVersion uint32, grant *commonv1.ObjectGrant, nowUnixMillis int64) ([]byte, error)
	AuthorizeRange(ctx context.Context, req RangeAuthRequest) (AuthorizedRange, error)
}

// Ports provides authority and storage dependencies for ObjectServiceHandler.
type Ports struct {
	Authority AuthorityPort
	Objects   ObjectStore
	Ranges    RangeStore
}

// ObjectServiceHandler implements objectsv1.ObjectServiceServer cleanly across tiers.
type ObjectServiceHandler struct {
	objectsv1.UnimplementedObjectServiceServer
	cfg           Config
	ports         Ports
	codecs        []objectsv1.StorageCodec
	limits        []objectsv1.ProtocolLimit
	trustedKeys   map[string]ed25519.PublicKey
	servingAud    []byte
	uploadAud     []byte
	maxRespBytes  uint32
	maxStreamByte uint64
}

// NewObjectService validates config and ports and returns one reusable handler.
func NewObjectService(cfg Config, ports Ports) (*ObjectServiceHandler, error) {
	switch cfg.Tier {
	case TierAuthority, TierRegional, TierNode:
	default:
		return nil, ErrInvalidConfig
	}
	if len(cfg.ServingAudience) == 0 || len(cfg.ServingAudience) > MaxAudienceBytes ||
		len(cfg.UploadAudience) == 0 || len(cfg.UploadAudience) > MaxAudienceBytes ||
		cfg.MaxClockError < 0 || cfg.Clock == nil ||
		ports.Authority == nil || ports.Objects == nil {
		return nil, ErrInvalidConfig
	}
	codecs, ok := normalizeSupportedCodecs(cfg.SupportedCodecs)
	if !ok {
		return nil, ErrInvalidConfig
	}
	maxResp := cfg.DefaultMaxResponseBytes
	if maxResp == 0 {
		maxResp = MaxResponseMessageBytes
	} else if maxResp < MinResponseMessageBytes || maxResp > MaxResponseMessageBytes {
		return nil, ErrInvalidConfig
	}
	maxStream := cfg.DefaultMaxStreamBytes
	if maxStream == 0 {
		maxStream = MaxStreamBytes
	} else if maxStream < StreamTerminalReserveBytes || maxStream > MaxStreamBytes {
		return nil, ErrInvalidConfig
	}
	keys := make(map[string]ed25519.PublicKey, len(cfg.TrustedRangeKeys))
	for k, pub := range cfg.TrustedRangeKeys {
		if len(k) == 0 || len(k) > MaxKeyIDBytes || len(pub) != ed25519.PublicKeySize {
			return nil, ErrInvalidConfig
		}
		keys[k] = append(ed25519.PublicKey(nil), pub...)
	}
	traceFn := cfg.TraceID
	if traceFn == nil {
		traceFn = defaultTraceID
	}
	cfgCopy := cfg
	cfgCopy.TraceID = traceFn
	return &ObjectServiceHandler{
		cfg:           cfgCopy,
		ports:         ports,
		codecs:        codecs,
		limits:        sortedProtocolLimits(),
		trustedKeys:   keys,
		servingAud:    append([]byte(nil), cfg.ServingAudience...),
		uploadAud:     append([]byte(nil), cfg.UploadAudience...),
		maxRespBytes:  maxResp,
		maxStreamByte: maxStream,
	}, nil
}

func defaultTraceID() ([16]byte, error) {
	var id [16]byte
	_, err := io.ReadFull(rand.Reader, id[:])
	return id, err
}

func normalizeSupportedCodecs(in []objectsv1.StorageCodec) ([]objectsv1.StorageCodec, bool) {
	if len(in) == 0 {
		return []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW}, true
	}
	seen := make(map[objectsv1.StorageCodec]bool, 2)
	var out []objectsv1.StorageCodec
	for _, c := range in {
		if c != objectsv1.StorageCodec_CODEC_RAW && c != objectsv1.StorageCodec_CODEC_GZIP {
			return nil, false
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	if !seen[objectsv1.StorageCodec_CODEC_RAW] || len(out) > 2 {
		return nil, false
	}
	return out, true
}

func sortedProtocolLimits() []objectsv1.ProtocolLimit {
	seen := make(map[int32]bool)
	vals := make([]int32, 0, len(objectsv1.ProtocolLimit_name))
	for k := range objectsv1.ProtocolLimit_name {
		if k <= 0 || seen[k] {
			continue
		}
		seen[k] = true
		vals = append(vals, k)
	}
	sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })
	out := make([]objectsv1.ProtocolLimit, len(vals))
	for i, v := range vals {
		out[i] = objectsv1.ProtocolLimit(v)
	}
	return out
}

func (h *ObjectServiceHandler) hasCodec(c objectsv1.StorageCodec) bool {
	for _, sc := range h.codecs {
		if sc == c {
			return true
		}
	}
	return false
}

func (h *ObjectServiceHandler) nowUnixMillis(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now, err := h.cfg.Clock()
	if err != nil || now.IsZero() {
		return 0, status.Error(codes.Unavailable, "clock unavailable")
	}
	ms := now.UnixMilli()
	if ms < 0 || ms > MaxTimestampMillis {
		return 0, status.Error(codes.Unavailable, "clock out of range")
	}
	return ms, nil
}

func (h *ObjectServiceHandler) expiryFresh(nowMillis, expiryMillis int64) bool {
	if expiryMillis <= 0 || expiryMillis > MaxTimestampMillis {
		return false
	}
	errMillis := h.cfg.MaxClockError.Milliseconds()
	if errMillis < 0 || nowMillis > MaxTimestampMillis-errMillis {
		return false
	}
	return nowMillis+errMillis < expiryMillis
}

func setCorrelationTrailers(ctx context.Context, reqID []byte, traceID [16]byte) {
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], APIVersion)
	rid := make([]byte, 16)
	if len(reqID) == 16 {
		copy(rid, reqID)
	}
	_ = grpc.SetTrailer(ctx, metadata.Pairs(
		"api-version1-bin", string(ver[:]),
		"request-id16-bin", string(rid),
		"trace-id16-bin", string(traceID[:]),
	))
}

func newResponseMetadata(reqID []byte, traceID [16]byte) *objectsv1.ResponseMetadata {
	rid := append([]byte(nil), reqID...)
	return &objectsv1.ResponseMetadata{
		ApiVersion: APIVersion,
		RequestId:  rid,
		TraceId:    append([]byte(nil), traceID[:]...),
	}
}

func authenticateCall(ctx context.Context) (transport.AdmittedSession, error) {
	if ctx == nil {
		return transport.AdmittedSession{}, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	if err := ctx.Err(); err != nil {
		return transport.AdmittedSession{}, status.FromContextError(err).Err()
	}
	admitted, ok := transport.AdmittedSessionFromContext(ctx)
	if !ok || admitted.Permit == nil || admitted.Session.ProofHash() == ([32]byte{}) {
		return transport.AdmittedSession{}, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	return admitted, nil
}

func (h *ObjectServiceHandler) validateTransportAndDiscovery(tr *objectsv1.RequestContext, dc *commonv1.DiscoveryContext) (uint32, error) {
	if tr == nil || dc == nil {
		return 0, status.Error(codes.InvalidArgument, "missing transport or discovery context")
	}
	if tr.ApiVersion != APIVersion || len(tr.RequestId) != 16 {
		return 0, status.Error(codes.InvalidArgument, "invalid transport envelope")
	}
	if dc.ApiVersion == nil || *dc.ApiVersion != APIVersion || len(dc.RepositoryId) != 16 || len(dc.RequestId) != 16 {
		return 0, status.Error(codes.InvalidArgument, "invalid discovery context")
	}
	if !bytes.Equal(tr.RequestId, dc.RequestId) {
		return 0, status.Error(codes.InvalidArgument, "request_id mismatch")
	}
	effResp := h.maxRespBytes
	if tr.MaxResponseBytes != 0 {
		if tr.MaxResponseBytes < MinResponseMessageBytes || tr.MaxResponseBytes > MaxResponseMessageBytes {
			return 0, status.Error(codes.InvalidArgument, "invalid max_response_bytes")
		}
		if tr.MaxResponseBytes < effResp {
			effResp = tr.MaxResponseBytes
		}
	}
	if tr.RequestedDeadlineMillis > MaxDeadlineMillis {
		return 0, status.Error(codes.InvalidArgument, "invalid requested_deadline_millis")
	}
	if tr.RetryBudget > MaxRetryBudget {
		return 0, status.Error(codes.InvalidArgument, "invalid retry_budget")
	}
	return effResp, nil
}

func (h *ObjectServiceHandler) validateReadContext(tr *objectsv1.RequestContext, rc *commonv1.ReadContext) (uint32, error) {
	if rc == nil {
		return 0, status.Error(codes.InvalidArgument, "missing read context")
	}
	effResp, err := h.validateTransportAndDiscovery(tr, rc.Request)
	if err != nil {
		return 0, err
	}
	if len(rc.StreamSessionId) != 32 || len(rc.BatchBinding) != 32 ||
		len(rc.EffectiveViewId) != 32 || rc.PolicyVersion == nil ||
		len(rc.PrincipalSessionBinding) != 32 || len(rc.Audience) == 0 || len(rc.Audience) > MaxAudienceBytes {
		return 0, status.Error(codes.InvalidArgument, "invalid read context fields")
	}
	if !bytes.Equal(rc.Audience, h.servingAud) {
		return 0, status.Error(codes.NotFound, "not available")
	}
	return effResp, nil
}

func validateObjectGrantStructure(g *commonv1.ObjectGrant, rc *commonv1.ReadContext, servingAud []byte) error {
	if g == nil || rc == nil || rc.Request == nil {
		return status.Error(codes.NotFound, "not available")
	}
	if len(g.OpaqueAuthorityToken) == 0 || len(g.OpaqueAuthorityToken) > MaxGrantTokenBytes ||
		len(g.ExactScopeBinding) != 32 || len(g.Audience) == 0 || len(g.Audience) > MaxAudienceBytes ||
		g.PolicyVersion == nil || len(g.EffectiveViewId) != 32 || g.ExpiresUnixMillis == nil ||
		*g.ExpiresUnixMillis <= 0 || *g.ExpiresUnixMillis > MaxTimestampMillis ||
		len(g.RepositoryId) != 16 || len(g.PrincipalSessionBinding) != 32 ||
		g.Version == nil || *g.Version != commonv1.GrantVersion_GRANTS_V1 ||
		g.Purpose == nil || *g.Purpose != commonv1.GrantPurpose_READ {
		return status.Error(codes.NotFound, "not available")
	}
	if !bytes.Equal(g.Audience, servingAud) ||
		*g.PolicyVersion != *rc.PolicyVersion ||
		!bytes.Equal(g.EffectiveViewId, rc.EffectiveViewId) ||
		!bytes.Equal(g.RepositoryId, rc.Request.RepositoryId) ||
		!bytes.Equal(g.PrincipalSessionBinding, rc.PrincipalSessionBinding) {
		return status.Error(codes.NotFound, "not available")
	}
	if proto.Size(g) > MaxGrantMessageBytes {
		return status.Error(codes.NotFound, "not available")
	}
	return nil
}

func parseWantedTypedID(tidMsg *objectsv1.TypedObjectId, kind objectsv1.ObjectKind) (model.TypedID, error) {
	if tidMsg == nil || (kind != objectsv1.ObjectKind_RAW_BLOB && kind != objectsv1.ObjectKind_RAW_CHANGESET) {
		return model.TypedID{}, status.Error(codes.InvalidArgument, "invalid wanted object kind or id")
	}
	tid, err := model.ParseTypedID(tidMsg.CanonicalTid)
	if err != nil {
		return model.TypedID{}, status.Error(codes.InvalidArgument, "invalid canonical tid")
	}
	if (kind == objectsv1.ObjectKind_RAW_BLOB && tid.Kind() != model.BlobKind) ||
		(kind == objectsv1.ObjectKind_RAW_CHANGESET && tid.Kind() != model.ChangesetKind) {
		return model.TypedID{}, status.Error(codes.InvalidArgument, "object_kind disagrees with tid")
	}
	return tid, nil
}

func mapAuthorityGRPCError(err error) error {
	var ae AuthorityError
	if errors.As(err, &ae) {
		switch ae.Code {
		case AuthorityDenied:
			return status.Error(codes.NotFound, "not available")
		case AuthorityInvalidInput:
			return status.Error(codes.InvalidArgument, "invalid argument")
		case AuthorityRestartRequired, AuthorityFailedPrecondition:
			return status.Error(codes.FailedPrecondition, "failed precondition")
		case AuthorityConflict:
			return status.Error(codes.Aborted, "conflict")
		case AuthorityResourceExhausted:
			return status.Error(codes.ResourceExhausted, "resource exhausted")
		case AuthorityUnavailable:
			return status.Error(codes.Unavailable, "unavailable")
		}
	}
	return status.Error(codes.Unavailable, "unavailable")
}

func mapAuthorityItemError(err error) objectsv1.ErrorCode {
	var ae AuthorityError
	if errors.As(err, &ae) {
		switch ae.Code {
		case AuthorityDenied:
			return objectsv1.ErrorCode_NOT_FOUND
		case AuthorityInvalidInput:
			return objectsv1.ErrorCode_INVALID_ARGUMENT
		case AuthorityRestartRequired, AuthorityFailedPrecondition:
			return objectsv1.ErrorCode_FAILED_PRECONDITION
		case AuthorityConflict:
			return objectsv1.ErrorCode_CONFLICT
		case AuthorityResourceExhausted:
			return objectsv1.ErrorCode_RESOURCE_EXHAUSTED
		case AuthorityUnavailable:
			return objectsv1.ErrorCode_UNAVAILABLE
		}
	}
	return objectsv1.ErrorCode_UNAVAILABLE
}

// Capabilities returns endpoint limits and audience metadata without disclosing
// repository or authorization state.
func (h *ObjectServiceHandler) Capabilities(ctx context.Context, req *objectsv1.CapabilitiesRequest) (*objectsv1.CapabilitiesResponse, error) {
	traceID, err := h.cfg.TraceID()
	if err != nil {
		return nil, status.Error(codes.Unavailable, "trace unavailable")
	}
	if _, err := authenticateCall(ctx); err != nil {
		setCorrelationTrailers(ctx, nil, traceID)
		return nil, err
	}
	if req == nil {
		setCorrelationTrailers(ctx, nil, traceID)
		return nil, status.Error(codes.InvalidArgument, "missing request")
	}
	var rawReqID []byte
	if req.Transport != nil {
		rawReqID = req.Transport.RequestId
	}
	maxResp, err := h.validateTransportAndDiscovery(req.Transport, req.Context)
	if err != nil {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return nil, err
	}
	apiVer := APIVersion
	maxBlob := model.MaxBlobPayload
	maxCS := model.MaxChangesetPayload
	maxItems := MaxWantedObjects
	maxReq := MaxReadRequestBytes
	maxUp := MaxUploadRequestBytes
	uploadFrame := model.MaxBlobPayload + 22
	return &objectsv1.CapabilitiesResponse{
		Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
		Result: &objectsv1.CapabilitiesResponse_Value{
			Value: &objectsv1.Capabilities{
				EnvelopeVersions:    []uint32{EnvelopeVersion},
				Codecs:              append([]objectsv1.StorageCodec(nil), h.codecs...),
				CanonicalVersions:   []uint32{uint32(model.CanonicalVersion)},
				Limits:              append([]objectsv1.ProtocolLimit(nil), h.limits...),
				MaxBlobPayloadBytes: maxBlob,
				MaxUploadFrameBytes: uploadFrame,
				Discovery: &commonv1.DiscoveryCapabilities{
					ApiVersion:               &apiVer,
					ServingAudience:          append([]byte(nil), h.servingAud...),
					UploadAudience:           append([]byte(nil), h.uploadAud...),
					MaxBlobPayloadBytes:      &maxBlob,
					MaxChangesetPayloadBytes: &maxCS,
					MaxReadItems:             &maxItems,
					MaxRequestBytes:          &maxReq,
					MaxUploadRequestBytes:    &maxUp,
					MaxResponseBytes:         &maxResp,
				},
			},
		},
	}, nil
}

// GetObjects streams bounded, hash-verified canonical objects for an authorized
// ordered wanted list without disclosing hidden objects or returning incomplete results.
func (h *ObjectServiceHandler) GetObjects(req *objectsv1.GetObjectsRequest, stream grpc.ServerStreamingServer[objectsv1.GetObjectsResponse]) error {
	if stream == nil {
		return status.Error(codes.InvalidArgument, "missing stream")
	}
	ctx := stream.Context()
	traceID, err := h.cfg.TraceID()
	if err != nil {
		return status.Error(codes.Unavailable, "trace unavailable")
	}
	admitted, err := authenticateCall(ctx)
	if err != nil {
		setCorrelationTrailers(ctx, nil, traceID)
		return err
	}
	if req == nil {
		setCorrelationTrailers(ctx, nil, traceID)
		return status.Error(codes.InvalidArgument, "missing request")
	}
	var rawReqID []byte
	if req.Transport != nil {
		rawReqID = req.Transport.RequestId
	}
	effResp, err := h.validateReadContext(req.Transport, req.Context)
	if err != nil {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return err
	}
	effMaxObj := MaxWantedObjects
	if req.MaxObjects != 0 {
		if req.MaxObjects > MaxWantedObjects {
			setCorrelationTrailers(ctx, rawReqID, traceID)
			return status.Error(codes.InvalidArgument, "invalid max_objects")
		}
		effMaxObj = req.MaxObjects
	}
	if len(req.Wanted) == 0 || uint32(len(req.Wanted)) > effMaxObj {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return status.Error(codes.InvalidArgument, "invalid wanted count")
	}
	effMaxStream := h.maxStreamByte
	if req.MaxStreamBytes != 0 {
		if uint64(req.MaxStreamBytes) < StreamTerminalReserveBytes || uint64(req.MaxStreamBytes) > MaxStreamBytes {
			setCorrelationTrailers(ctx, rawReqID, traceID)
			return status.Error(codes.InvalidArgument, "invalid max_stream_bytes")
		}
		if uint64(req.MaxStreamBytes) < effMaxStream {
			effMaxStream = uint64(req.MaxStreamBytes)
		}
	}
	if req.MaxConcurrency > uint32(objectsv1.ProtocolLimit_MAX_IN_FLIGHT) {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return status.Error(codes.InvalidArgument, "invalid max_concurrency")
	}
	parsedIDs := make([]model.TypedID, len(req.Wanted))
	seenTID := make(map[model.TypedID]bool, len(req.Wanted))
	for i, w := range req.Wanted {
		if w == nil || len(w.ResumeToken) > MaxResumeTokenBytes {
			setCorrelationTrailers(ctx, rawReqID, traceID)
			return status.Error(codes.InvalidArgument, "invalid wanted entry")
		}
		switch w.ResumeAction {
		case objectsv1.ResumeAction_RESUME_UNSPECIFIED:
			if len(w.ResumeToken) != 0 {
				setCorrelationTrailers(ctx, rawReqID, traceID)
				return status.Error(codes.InvalidArgument, "resume_token invalid for RESUME_UNSPECIFIED")
			}
		case objectsv1.ResumeAction_SKIP_VERIFIED, objectsv1.ResumeAction_REDELIVER:
			if len(w.ResumeToken) == 0 {
				setCorrelationTrailers(ctx, rawReqID, traceID)
				return status.Error(codes.InvalidArgument, "missing resume_token")
			}
		default:
			setCorrelationTrailers(ctx, rawReqID, traceID)
			return status.Error(codes.InvalidArgument, "unknown resume_action")
		}
		tid, err := parseWantedTypedID(w.ObjectId, w.ObjectKind)
		if err != nil {
			setCorrelationTrailers(ctx, rawReqID, traceID)
			return err
		}
		if seenTID[tid] {
			setCorrelationTrailers(ctx, rawReqID, traceID)
			return status.Error(codes.InvalidArgument, "duplicate wanted tid")
		}
		seenTID[tid] = true
		parsedIDs[i] = tid
	}
	nowMS, err := h.nowUnixMillis(ctx)
	if err != nil {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return err
	}
	authRes, err := h.ports.Authority.AuthorizeReadBatch(ctx, ReadBatchAuthRequest{
		Session:       admitted.Session,
		ReadContext:   req.Context,
		Wanted:        req.Wanted,
		NowUnixMillis: nowMS,
	})
	if err != nil {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return mapAuthorityGRPCError(err)
	}
	if authRes.Lease.Release != nil {
		defer authRes.Lease.Release()
	}
	if len(authRes.Items) != len(req.Wanted) || !h.expiryFresh(nowMS, authRes.Lease.ExpiresMillis) {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return status.Error(codes.NotFound, "not available")
	}
	if err := admitted.Permit.ReserveReadStream(); err != nil {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return status.Error(codes.ResourceExhausted, "resource exhausted")
	}

	chunkCap := min(MaxChunkBytes, effResp-MaxMetadataFrameBytes)
	state := &getObjectsEmitter{
		handler:      h,
		ctx:          ctx,
		stream:       stream,
		admitted:     admitted,
		lease:        authRes.Lease,
		reqID:        req.Transport.RequestId,
		traceID:      traceID,
		effResp:      effResp,
		effMaxStream: effMaxStream,
		chunkCap:     chunkCap,
	}

	exhaustedAllRemaining := false
	for i, w := range req.Wanted {
		if err := ctx.Err(); err != nil {
			return status.FromContextError(err).Err()
		}
		if exhaustedAllRemaining {
			if err := state.sendErrorTerminal(uint32(i), objectsv1.ErrorCode_RESOURCE_EXHAUSTED, nil); err != nil {
				return err
			}
			continue
		}
		item := authRes.Items[i]
		if !item.Allowed {
			code := item.DenyCode
			if code == objectsv1.ErrorCode_ERROR_UNSPECIFIED {
				code = objectsv1.ErrorCode_NOT_FOUND
			}
			if err := state.sendErrorTerminal(uint32(i), code, nil); err != nil {
				return err
			}
			continue
		}
		if err := validateObjectGrantStructure(w.Grant, req.Context, h.servingAud); err != nil {
			if err := state.sendErrorTerminal(uint32(i), objectsv1.ErrorCode_NOT_FOUND, nil); err != nil {
				return err
			}
			continue
		}
		nowMS, err = h.nowUnixMillis(ctx)
		if err != nil {
			return err
		}
		if !h.expiryFresh(nowMS, item.ExpiresUnixMillis) || !h.expiryFresh(nowMS, *w.Grant.ExpiresUnixMillis) {
			return status.Error(codes.FailedPrecondition, "grant expired")
		}
		if err := h.ports.Authority.CheckFreshness(ctx, authRes.Lease, uint32(i), w.Grant, nowMS); err != nil {
			code := mapAuthorityItemError(err)
			if err := state.sendErrorTerminal(uint32(i), code, nil); err != nil {
				return err
			}
			continue
		}
		if w.ResumeAction == objectsv1.ResumeAction_SKIP_VERIFIED || w.ResumeAction == objectsv1.ResumeAction_REDELIVER {
			st, err := h.ports.Authority.VerifyCompletionToken(ctx, authRes.Lease, uint32(i), w.ObjectKind, parsedIDs[i], EnvelopeVersion, w.Grant, w.ResumeToken, nowMS)
			if err != nil {
				if err := state.sendErrorTerminal(uint32(i), mapAuthorityItemError(err), nil); err != nil {
					return err
				}
				continue
			}
			if st == CompletionFailedPrecondition {
				if err := state.sendErrorTerminal(uint32(i), objectsv1.ErrorCode_FAILED_PRECONDITION, nil); err != nil {
					return err
				}
				continue
			}
			if st != CompletionValid {
				if err := state.sendErrorTerminal(uint32(i), objectsv1.ErrorCode_NOT_FOUND, nil); err != nil {
					return err
				}
				continue
			}
			if w.ResumeAction == objectsv1.ResumeAction_SKIP_VERIFIED {
				if err := state.sendSuccessTerminal(uint32(i), objectsv1.ObjectOutcomeCode_SKIPPED_VERIFIED, w.Grant, w.ResumeToken); err != nil {
					return err
				}
				continue
			}
		}

		budgetExhausted, err := state.deliverWantedObject(uint32(i), w, parsedIDs[i], item)
		if err != nil {
			return err
		}
		if budgetExhausted {
			exhaustedAllRemaining = true
		}
	}
	return state.sendComplete(uint32(len(req.Wanted)))
}

type getObjectsEmitter struct {
	handler        *ObjectServiceHandler
	ctx            context.Context
	stream         grpc.ServerStreamingServer[objectsv1.GetObjectsResponse]
	admitted       transport.AdmittedSession
	lease          StreamLease
	reqID          []byte
	traceID        [16]byte
	effResp        uint32
	effMaxStream   uint64
	chunkCap       uint32
	seq            uint32
	frames         uint32
	streamBytes    uint64
	completedCount uint32
}

func (e *getObjectsEmitter) sendFrame(msg *objectsv1.GetObjectsResponse, isData bool, payloadLen int) error {
	if err := e.ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	if e.frames >= MaxStreamFrames {
		return status.Error(codes.ResourceExhausted, "stream frame cap exceeded")
	}
	msg.Metadata = newResponseMetadata(e.reqID, e.traceID)
	msg.Sequence = e.seq
	raw, err := proto.Marshal(msg)
	if err != nil {
		return status.Error(codes.Internal, "marshal failure")
	}
	if uint32(len(raw)) > e.effResp {
		return status.Error(codes.ResourceExhausted, "response message limit exceeded")
	}
	nonPayload := len(raw) - payloadLen
	if nonPayload < 0 || uint32(nonPayload) > MaxMetadataFrameBytes {
		return status.Error(codes.ResourceExhausted, "metadata frame cap exceeded")
	}
	if uint64(len(raw)) > e.effMaxStream-e.streamBytes {
		return status.Error(codes.ResourceExhausted, "stream byte limit exceeded")
	}
	if err := e.stream.Send(msg); err != nil {
		return err
	}
	e.seq++
	e.frames++
	e.streamBytes += uint64(len(raw))
	_ = isData
	return nil
}

func (e *getObjectsEmitter) sendErrorTerminal(idx uint32, code objectsv1.ErrorCode, grant *commonv1.ObjectGrant) error {
	return e.sendFrame(&objectsv1.GetObjectsResponse{
		ItemIndex: idx,
		Grant:     grant,
		Event: &objectsv1.GetObjectsResponse_Terminal{
			Terminal: &objectsv1.ObjectOutcome{
				Code:  objectsv1.ObjectOutcomeCode_ITEM_ERROR,
				Error: &objectsv1.Error{Code: code},
			},
		},
	}, false, 0)
}

func (e *getObjectsEmitter) sendSuccessTerminal(idx uint32, code objectsv1.ObjectOutcomeCode, grant *commonv1.ObjectGrant, token []byte) error {
	if err := e.sendFrame(&objectsv1.GetObjectsResponse{
		ItemIndex: idx,
		Grant:     grant,
		Event: &objectsv1.GetObjectsResponse_Terminal{
			Terminal: &objectsv1.ObjectOutcome{
				Code:                       code,
				CompletedObjectResumeToken: append([]byte(nil), token...),
			},
		},
	}, false, 0); err != nil {
		return err
	}
	e.completedCount++
	return nil
}

func (e *getObjectsEmitter) sendComplete(n uint32) error {
	msg := &objectsv1.GetObjectsResponse{
		Metadata:  newResponseMetadata(e.reqID, e.traceID),
		Sequence:  e.seq,
		ItemIndex: n,
		Event: &objectsv1.GetObjectsResponse_Complete{
			Complete: &objectsv1.StreamComplete{
				TerminalCount:  n,
				CompletedCount: e.completedCount,
				StreamBytes:    0,
			},
		},
	}
	// Stabilize varint length for StreamBytes self-inclusion.
	for iter := 0; iter < 4; iter++ {
		raw, err := proto.Marshal(msg)
		if err != nil {
			return status.Error(codes.Internal, "marshal failure")
		}
		total := e.streamBytes + uint64(len(raw))
		if msg.GetComplete().StreamBytes == total {
			if uint32(len(raw)) > e.effResp || uint32(len(raw)) > MaxMetadataFrameBytes ||
				total > e.effMaxStream || e.frames >= MaxStreamFrames {
				return status.Error(codes.ResourceExhausted, "complete frame exceeds stream budget")
			}
			if err := e.ctx.Err(); err != nil {
				return status.FromContextError(err).Err()
			}
			if err := e.stream.Send(msg); err != nil {
				return err
			}
			e.seq++
			e.frames++
			e.streamBytes = total
			return nil
		}
		msg.GetComplete().StreamBytes = total
	}
	return status.Error(codes.Internal, "failed to converge stream_bytes")
}

func validateObjectEnvelope(env *objectsv1.ObjectEnvelope, kind objectsv1.ObjectKind, tid model.TypedID, allowCodec func(objectsv1.StorageCodec) bool) error {
	if env == nil || env.EnvelopeVersion != EnvelopeVersion ||
		!allowCodec(env.Codec) || env.ObjectKind != kind ||
		env.ObjectId == nil || !bytes.Equal(env.ObjectId.CanonicalTid, tidBytes(tid)) ||
		len(env.LogicalSha256) != 32 {
		return ErrCorruptObject
	}
	if proto.Size(env) > MaxObjectEnvelopeBytes {
		return ErrCorruptObject
	}
	if env.LogicalFrameBytes < 22 || env.LogicalFrameBytes > MaxWholeFrameBytes {
		return ErrCorruptObject
	}
	payload := env.LogicalFrameBytes - 22
	if model.ValidatePayloadLength(tid.Kind(), payload) != nil {
		return ErrCorruptObject
	}
	digest := tid.Digest()
	if !bytes.Equal(env.LogicalSha256, digest[:]) {
		return ErrCorruptObject
	}
	if env.EncodedBytes == 0 || env.EncodedBytes > MaxWholeEncodedBytes {
		return ErrCorruptObject
	}
	switch env.Codec {
	case objectsv1.StorageCodec_CODEC_RAW:
		if env.EncodedBytes != env.LogicalFrameBytes {
			return ErrCorruptObject
		}
	case objectsv1.StorageCodec_CODEC_GZIP:
		minEncoded := env.LogicalFrameBytes / MaxExpansionRatio
		if env.LogicalFrameBytes%MaxExpansionRatio != 0 {
			minEncoded++
		}
		if env.EncodedBytes < minEncoded {
			return ErrCorruptObject
		}
	default:
		return ErrCorruptObject
	}
	return nil
}

func (e *getObjectsEmitter) validateEnvelope(env *objectsv1.ObjectEnvelope, w *objectsv1.WantedObject, tid model.TypedID, expectedPayload uint64) error {
	if err := validateObjectEnvelope(env, w.ObjectKind, tid, e.handler.hasCodec); err != nil {
		return err
	}
	if env.LogicalFrameBytes-22 != expectedPayload {
		return ErrCorruptObject
	}
	return nil
}

func tidBytes(tid model.TypedID) []byte {
	b, _ := tid.MarshalBinary()
	return b
}

func (e *getObjectsEmitter) fitsRemainingWire(encodedBytes uint64) bool {
	chunks := encodedBytes / uint64(e.chunkCap)
	if encodedBytes%uint64(e.chunkCap) != 0 {
		chunks++
	}
	dataFrames := chunks + 1 // start + chunks
	if e.frames > MaxStreamFrames || dataFrames > uint64(MaxStreamFrames-e.frames) {
		return false
	}
	if encodedBytes > e.effMaxStream || dataFrames > (e.effMaxStream-encodedBytes)/uint64(MaxMetadataFrameBytes) {
		return false
	}
	needWire := encodedBytes + dataFrames*uint64(MaxMetadataFrameBytes)
	if e.effMaxStream-e.streamBytes < StreamTerminalReserveBytes {
		return false
	}
	return needWire <= e.effMaxStream-e.streamBytes-StreamTerminalReserveBytes
}

func (e *getObjectsEmitter) deliverWantedObject(idx uint32, w *objectsv1.WantedObject, tid model.TypedID, item AuthorizedReadItem) (bool, error) {
	if item.LogicalPayloadBytes > MaxWholeFrameBytes-22 {
		if err := e.sendErrorTerminal(idx, objectsv1.ErrorCode_FAILED_PRECONDITION, nil); err != nil {
			return false, err
		}
		return false, nil
	}
	// Reserve logical payload bytes BEFORE content lookup (C1/objects.proto).
	res, err := e.handler.ports.Authority.ReserveLogicalBytes(e.ctx, e.lease, item.LogicalPayloadBytes)
	if err != nil {
		if err := e.sendErrorTerminal(idx, mapAuthorityItemError(err), nil); err != nil {
			return false, err
		}
		return mapAuthorityItemError(err) == objectsv1.ErrorCode_RESOURCE_EXHAUSTED, nil
	}
	exposedPayload := uint64(0)
	committed := false
	commitOrRelease := func() {
		if !committed {
			committed = true
			_ = res.CommitOrRelease(exposedPayload)
		}
	}
	defer commitOrRelease()

	stored, err := e.handler.ports.Objects.OpenObject(e.ctx, w.ObjectKind, tid, e.handler.codecs)
	if err != nil {
		commitOrRelease()
		code := objectsv1.ErrorCode_NOT_FOUND
		if !errors.Is(err, ErrObjectNotFound) {
			if errors.Is(err, ErrCorruptObject) {
				code = objectsv1.ErrorCode_CORRUPT_DATA
			} else if ctxErr := e.ctx.Err(); ctxErr != nil {
				return false, status.FromContextError(ctxErr).Err()
			} else {
				code = objectsv1.ErrorCode_UNAVAILABLE
			}
		}
		if err := e.sendErrorTerminal(idx, code, nil); err != nil {
			return false, err
		}
		return false, nil
	}
	if stored.Reader == nil {
		commitOrRelease()
		if err := e.sendErrorTerminal(idx, objectsv1.ErrorCode_CORRUPT_DATA, nil); err != nil {
			return false, err
		}
		return false, nil
	}
	defer stored.Reader.Close()

	if err := e.validateEnvelope(stored.Envelope, w, tid, item.LogicalPayloadBytes); err != nil {
		commitOrRelease()
		if err := e.sendErrorTerminal(idx, objectsv1.ErrorCode_CORRUPT_DATA, nil); err != nil {
			return false, err
		}
		return false, nil
	}

	// Reserve stream wire + object limits BEFORE emitting start.
	if !e.fitsRemainingWire(stored.Envelope.EncodedBytes) ||
		e.admitted.Permit.ReserveReadObject(stored.Envelope.EncodedBytes, uint64(e.chunkCap)) != nil {
		commitOrRelease()
		if err := e.sendErrorTerminal(idx, objectsv1.ErrorCode_RESOURCE_EXHAUSTED, nil); err != nil {
			return false, err
		}
		return true, nil
	}

	// Verify metadata-only start frame fits before exposing start.
	startEnv := proto.Clone(stored.Envelope).(*objectsv1.ObjectEnvelope)
	if err := e.sendFrame(&objectsv1.GetObjectsResponse{
		ItemIndex: idx,
		Grant:     w.Grant,
		Event: &objectsv1.GetObjectsResponse_Start{
			Start: &objectsv1.ObjectDelivery{Envelope: startEnv},
		},
	}, false, 0); err != nil {
		commitOrRelease()
		return false, err
	}

	var comp authz.AdmissionCompression
	if stored.Envelope.Codec == objectsv1.StorageCodec_CODEC_GZIP {
		comp = authz.AdmissionGZIP
	} else {
		comp = authz.AdmissionRaw
	}
	spec := authz.AdmissionObject{
		Kind:         tid.Kind(),
		PayloadBytes: item.LogicalPayloadBytes,
		InputBytes:   stored.Envelope.EncodedBytes,
		Compression:  comp,
		Whole:        true,
	}

	// Stream chunks incrementally while checking canonical frame + SHA-256 + EOF.
	var exposedAnyChunk bool
	var transportErr error
	chunkBuf := make([]byte, 0, e.chunkCap)
	var nextOffset uint64
	emitChunk := func(data []byte) error {
		if len(data) == 0 {
			return nil
		}
		nowMS, err := e.handler.nowUnixMillis(e.ctx)
		if err != nil {
			transportErr = err
			return err
		}
		if !e.handler.expiryFresh(nowMS, item.ExpiresUnixMillis) || !e.handler.expiryFresh(nowMS, *w.Grant.ExpiresUnixMillis) {
			return status.Error(codes.FailedPrecondition, "grant expired mid-stream")
		}
		if err := e.handler.ports.Authority.CheckFreshness(e.ctx, e.lease, idx, w.Grant, nowMS); err != nil {
			return err
		}
		payloadCopy := append([]byte(nil), data...)
		sendErr := e.sendFrame(&objectsv1.GetObjectsResponse{
			ItemIndex: idx,
			Grant:     w.Grant,
			Event: &objectsv1.GetObjectsResponse_Chunk{
				Chunk: &objectsv1.ObjectChunk{
					EncodedOffset: nextOffset,
					Data:          payloadCopy,
				},
			},
		}, true, len(payloadCopy))
		if sendErr != nil {
			transportErr = sendErr
			return sendErr
		}
		exposedAnyChunk = true
		exposedPayload = item.LogicalPayloadBytes
		nextOffset += uint64(len(payloadCopy))
		return nil
	}

	verifier := newCanonicalFrameVerifier(tid, item.LogicalPayloadBytes)
	srcReader := &chunkingByteReader{
		src:       stored.Reader,
		chunkCap:  int(e.chunkCap),
		buf:       chunkBuf,
		emitChunk: emitChunk,
	}

	written, copyErr := e.admitted.Permit.CopyObject(e.ctx, verifier, srcReader, spec)
	if transportErr != nil {
		commitOrRelease()
		return false, transportErr
	}
	if ctxErr := e.ctx.Err(); ctxErr != nil {
		commitOrRelease()
		return false, status.FromContextError(ctxErr).Err()
	}
	if copyErr != nil || written != stored.Envelope.LogicalFrameBytes ||
		srcReader.totalRead != stored.Envelope.EncodedBytes || verifier.Verify() != nil {
		commitOrRelease()
		code := objectsv1.ErrorCode_CORRUPT_DATA
		var ae AuthorityError
		var grpcErr interface{ GRPCStatus() *status.Status }
		if errors.As(copyErr, &ae) {
			code = mapAuthorityItemError(ae)
		} else if errors.As(copyErr, &grpcErr) && grpcErr.GRPCStatus().Code() == codes.FailedPrecondition {
			code = objectsv1.ErrorCode_FAILED_PRECONDITION
		} else if errors.Is(copyErr, authz.ErrAdmissionLimit) {
			code = objectsv1.ErrorCode_CORRUPT_DATA
		}
		_ = exposedAnyChunk
		if err := e.sendErrorTerminal(idx, code, nil); err != nil {
			return false, err
		}
		return false, nil
	}

	// Flush final remainder chunk only after canonical header, EOF, and SHA-256 verify!
	if err := srcReader.flushFinal(); err != nil {
		commitOrRelease()
		if transportErr != nil {
			return false, transportErr
		}
		code := objectsv1.ErrorCode_FAILED_PRECONDITION
		if err := e.sendErrorTerminal(idx, code, nil); err != nil {
			return false, err
		}
		return false, nil
	}
	if nextOffset != stored.Envelope.EncodedBytes {
		commitOrRelease()
		if err := e.sendErrorTerminal(idx, objectsv1.ErrorCode_CORRUPT_DATA, nil); err != nil {
			return false, err
		}
		return false, nil
	}

	exposedPayload = item.LogicalPayloadBytes
	commitOrRelease()

	nowMS, err := e.handler.nowUnixMillis(e.ctx)
	if err != nil {
		return false, err
	}
	if !e.handler.expiryFresh(nowMS, item.ExpiresUnixMillis) || !e.handler.expiryFresh(nowMS, *w.Grant.ExpiresUnixMillis) {
		if err := e.sendErrorTerminal(idx, objectsv1.ErrorCode_FAILED_PRECONDITION, nil); err != nil {
			return false, err
		}
		return false, nil
	}
	token, err := e.handler.ports.Authority.IssueCompletionToken(e.ctx, e.lease, idx, w.ObjectKind, tid, EnvelopeVersion, w.Grant, nowMS)
	if err != nil || len(token) == 0 || len(token) > MaxResumeTokenBytes {
		if err := e.sendErrorTerminal(idx, objectsv1.ErrorCode_UNAVAILABLE, nil); err != nil {
			return false, err
		}
		return false, nil
	}
	return false, e.sendSuccessTerminal(idx, objectsv1.ObjectOutcomeCode_DELIVERED_VERIFIED, w.Grant, token)
}

type canonicalFrameVerifier struct {
	id           model.TypedID
	payloadBytes uint64
	header       [22]byte
	headerLen    int
	written      uint64
	digest       hash.Hash
	failed       bool
}

func newCanonicalFrameVerifier(id model.TypedID, payloadBytes uint64) *canonicalFrameVerifier {
	return &canonicalFrameVerifier{
		id:           id,
		payloadBytes: payloadBytes,
		digest:       sha256.New(),
	}
}

func (v *canonicalFrameVerifier) Write(p []byte) (int, error) {
	if v.failed {
		return 0, ErrCorruptObject
	}
	if v.headerLen < len(v.header) {
		copied := copy(v.header[v.headerLen:], p)
		v.headerLen += copied
		if v.headerLen == len(v.header) {
			length := binary.BigEndian.Uint64(v.header[14:])
			if string(v.header[:11]) != "CANOPY\x00OBJ\x00" || length != v.payloadBytes ||
				model.ValidateObjectHeader(binary.BigEndian.Uint16(v.header[11:13]), model.ObjectKind(v.header[13]), length, v.id) != nil {
				v.failed = true
				return 0, ErrCorruptObject
			}
		}
	}
	v.written += uint64(len(p))
	v.digest.Write(p)
	return len(p), nil
}

func (v *canonicalFrameVerifier) Verify() error {
	if v.failed || v.headerLen != len(v.header) || v.written != v.payloadBytes+22 {
		return ErrCorruptObject
	}
	var sum [32]byte
	copy(sum[:], v.digest.Sum(nil))
	if sum != v.id.Digest() {
		return ErrCorruptObject
	}
	return nil
}

// chunkingByteReader implements io.Reader + io.ByteReader (so gzip.Reader does
// no read-ahead), buffering up to chunkCap bytes before emitting full chunks.
type chunkingByteReader struct {
	src       io.Reader
	chunkCap  int
	buf       []byte
	totalRead uint64
	emitChunk func([]byte) error
}

func (r *chunkingByteReader) emitBytes(p []byte) error {
	r.totalRead += uint64(len(p))
	for len(p) > 0 {
		space := r.chunkCap - len(r.buf)
		if space == 0 {
			if err := r.emitChunk(r.buf); err != nil {
				return err
			}
			r.buf = r.buf[:0]
			space = r.chunkCap
		}
		n := min(len(p), space)
		r.buf = append(r.buf, p[:n]...)
		p = p[n:]
		if len(r.buf) == r.chunkCap {
			if err := r.emitChunk(r.buf); err != nil {
				return err
			}
			r.buf = r.buf[:0]
		}
	}
	return nil
}

func (r *chunkingByteReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	if n > 0 {
		if emitErr := r.emitBytes(p[:n]); emitErr != nil {
			return n, emitErr
		}
	}
	return n, err
}

func (r *chunkingByteReader) ReadByte() (byte, error) {
	var b [1]byte
	for {
		n, err := r.src.Read(b[:])
		if n == 1 {
			if emitErr := r.emitBytes(b[:]); emitErr != nil {
				return 0, emitErr
			}
			return b[0], nil
		}
		if err != nil {
			return 0, err
		}
	}
}

func (r *chunkingByteReader) flushFinal() error {
	if len(r.buf) == 0 {
		return nil
	}
	if err := r.emitChunk(r.buf); err != nil {
		return err
	}
	r.buf = r.buf[:0]
	return nil
}

// GetRangePlan returns an authority-signed Merkle integrity plan for a blob interval.
func (h *ObjectServiceHandler) GetRangePlan(ctx context.Context, req *objectsv1.GetRangePlanRequest) (*objectsv1.GetRangePlanResponse, error) {
	traceID, err := h.cfg.TraceID()
	if err != nil {
		return nil, status.Error(codes.Unavailable, "trace unavailable")
	}
	admitted, err := authenticateCall(ctx)
	if err != nil {
		setCorrelationTrailers(ctx, nil, traceID)
		return nil, err
	}
	if req == nil {
		setCorrelationTrailers(ctx, nil, traceID)
		return nil, status.Error(codes.InvalidArgument, "missing request")
	}
	var rawReqID []byte
	if req.Transport != nil {
		rawReqID = req.Transport.RequestId
	}
	effResp, err := h.validateReadContext(req.Transport, req.Context)
	if err != nil {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return nil, err
	}
	_ = effResp
	if req.BlobTid == nil || req.RequestedInterval == nil ||
		req.RequestedInterval.Offset == nil || req.RequestedInterval.Length == nil {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return nil, status.Error(codes.InvalidArgument, "missing blob_tid or requested_interval")
	}
	blobID, err := model.ParseBlobID(req.BlobTid.CanonicalTid)
	if err != nil {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return nil, status.Error(codes.InvalidArgument, "invalid blob_tid")
	}
	iv := PayloadInterval{Offset: *req.RequestedInterval.Offset, Length: *req.RequestedInterval.Length}
	if err := validateRequestedInterval(iv); err != nil {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return nil, err
	}
	if err := validateObjectGrantStructure(req.ExactObjectGrant, req.Context, h.servingAud); err != nil {
		return &objectsv1.GetRangePlanResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetRangePlanResponse_Error{Error: &objectsv1.Error{Code: objectsv1.ErrorCode_NOT_FOUND}},
		}, nil
	}
	nowMS, err := h.nowUnixMillis(ctx)
	if err != nil {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return nil, err
	}
	authRange, err := h.ports.Authority.AuthorizeRange(ctx, RangeAuthRequest{
		Session:       admitted.Session,
		ReadContext:   req.Context,
		BlobID:        blobID,
		Grant:         req.ExactObjectGrant,
		Interval:      iv,
		NowUnixMillis: nowMS,
	})
	if err != nil {
		return &objectsv1.GetRangePlanResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetRangePlanResponse_Error{Error: &objectsv1.Error{Code: mapAuthorityItemError(err)}},
		}, nil
	}
	if authRange.Lease.Release != nil {
		defer authRange.Lease.Release()
	}
	if !h.expiryFresh(nowMS, authRange.ExpiresUnixMillis) || !h.expiryFresh(nowMS, *req.ExactObjectGrant.ExpiresUnixMillis) ||
		iv.Offset > authRange.LogicalPayload || iv.Length > authRange.LogicalPayload-iv.Offset ||
		h.ports.Ranges == nil {
		code := objectsv1.ErrorCode_FAILED_PRECONDITION
		if h.ports.Ranges == nil {
			code = objectsv1.ErrorCode_UNAVAILABLE
		}
		return &objectsv1.GetRangePlanResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetRangePlanResponse_Error{Error: &objectsv1.Error{Code: code}},
		}, nil
	}
	var repo [16]byte
	copy(repo[:], req.Context.Request.RepositoryId)
	plan, err := h.ports.Ranges.GetRangePlan(ctx, repo, blobID, iv, req.Context.EffectiveViewId, req.Context.Audience, *req.Context.PolicyVersion)
	if err != nil {
		code := objectsv1.ErrorCode_NOT_FOUND
		if !errors.Is(err, ErrObjectNotFound) {
			code = objectsv1.ErrorCode_UNAVAILABLE
		}
		return &objectsv1.GetRangePlanResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetRangePlanResponse_Error{Error: &objectsv1.Error{Code: code}},
		}, nil
	}
	if err := h.verifyPlan(plan, blobID, req.Context, authRange.LogicalPayload, nowMS); err != nil {
		return &objectsv1.GetRangePlanResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetRangePlanResponse_Error{Error: &objectsv1.Error{Code: objectsv1.ErrorCode_CORRUPT_DATA}},
		}, nil
	}
	if proto.Size(plan) > MaxRangePlanBytes {
		return &objectsv1.GetRangePlanResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetRangePlanResponse_Error{Error: &objectsv1.Error{Code: objectsv1.ErrorCode_CORRUPT_DATA}},
		}, nil
	}
	return &objectsv1.GetRangePlanResponse{
		Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
		Result: &objectsv1.GetRangePlanResponse_Value{
			Value: &objectsv1.RangePlanResult{
				Plan:  plan,
				Grant: req.ExactObjectGrant,
			},
		},
	}, nil
}

// GetObjectRange verifies range plan integrity, chunk alignment, bounds, and
// per-chunk Merkle proofs before exposing any requested payload chunks.
func (h *ObjectServiceHandler) GetObjectRange(ctx context.Context, req *objectsv1.GetObjectRangeRequest) (*objectsv1.GetObjectRangeResponse, error) {
	traceID, err := h.cfg.TraceID()
	if err != nil {
		return nil, status.Error(codes.Unavailable, "trace unavailable")
	}
	admitted, err := authenticateCall(ctx)
	if err != nil {
		setCorrelationTrailers(ctx, nil, traceID)
		return nil, err
	}
	if req == nil {
		setCorrelationTrailers(ctx, nil, traceID)
		return nil, status.Error(codes.InvalidArgument, "missing request")
	}
	var rawReqID []byte
	if req.Transport != nil {
		rawReqID = req.Transport.RequestId
	}
	effResp, err := h.validateReadContext(req.Transport, req.Context)
	if err != nil {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return nil, err
	}
	if req.BlobTid == nil || req.Plan == nil || req.RequestedInterval == nil ||
		req.RequestedInterval.Offset == nil || req.RequestedInterval.Length == nil {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return nil, status.Error(codes.InvalidArgument, "missing required range field")
	}
	blobID, err := model.ParseBlobID(req.BlobTid.CanonicalTid)
	if err != nil {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return nil, status.Error(codes.InvalidArgument, "invalid blob_tid")
	}
	iv := PayloadInterval{Offset: *req.RequestedInterval.Offset, Length: *req.RequestedInterval.Length}
	if err := validateRequestedInterval(iv); err != nil {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return nil, err
	}
	if err := validateObjectGrantStructure(req.ExactObjectGrant, req.Context, h.servingAud); err != nil {
		return &objectsv1.GetObjectRangeResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetObjectRangeResponse_Error{Error: &objectsv1.Error{Code: objectsv1.ErrorCode_NOT_FOUND}},
		}, nil
	}
	nowMS, err := h.nowUnixMillis(ctx)
	if err != nil {
		setCorrelationTrailers(ctx, rawReqID, traceID)
		return nil, err
	}
	authRange, err := h.ports.Authority.AuthorizeRange(ctx, RangeAuthRequest{
		Session:       admitted.Session,
		ReadContext:   req.Context,
		BlobID:        blobID,
		Grant:         req.ExactObjectGrant,
		Interval:      iv,
		Plan:          req.Plan,
		NowUnixMillis: nowMS,
	})
	if err != nil {
		return &objectsv1.GetObjectRangeResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetObjectRangeResponse_Error{Error: &objectsv1.Error{Code: mapAuthorityItemError(err)}},
		}, nil
	}
	if authRange.Lease.Release != nil {
		defer authRange.Lease.Release()
	}
	if !h.expiryFresh(nowMS, authRange.ExpiresUnixMillis) || !h.expiryFresh(nowMS, *req.ExactObjectGrant.ExpiresUnixMillis) {
		return &objectsv1.GetObjectRangeResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetObjectRangeResponse_Error{Error: &objectsv1.Error{Code: objectsv1.ErrorCode_FAILED_PRECONDITION}},
		}, nil
	}
	if err := h.verifyPlan(req.Plan, blobID, req.Context, authRange.LogicalPayload, nowMS); err != nil {
		return &objectsv1.GetObjectRangeResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetObjectRangeResponse_Error{Error: &objectsv1.Error{Code: objectsv1.ErrorCode_FAILED_PRECONDITION}},
		}, nil
	}
	if err := verifyRangeGeometry(req.Plan, req.FirstChunkIndex, req.ChunkCount, iv); err != nil {
		return &objectsv1.GetObjectRangeResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetObjectRangeResponse_Error{Error: &objectsv1.Error{Code: objectsv1.ErrorCode_FAILED_PRECONDITION}},
		}, nil
	}
	// Reserve conservative response bytes BEFORE reading chunks (no truncation!).
	perChunkMax := uint64(req.Plan.ChunkBytes) + uint64(MaxProofBytes) + 64
	if req.ChunkCount > MaxRangeChunks ||
		uint64(req.ChunkCount) > (uint64(effResp)-uint64(MaxMetadataFrameBytes))/perChunkMax ||
		admitted.Permit.ReserveRange(uint64(req.ChunkCount), uint64(req.Plan.ChunkBytes)) != nil {
		return &objectsv1.GetObjectRangeResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetObjectRangeResponse_Error{Error: &objectsv1.Error{Code: objectsv1.ErrorCode_RESOURCE_EXHAUSTED}},
		}, nil
	}
	if h.ports.Ranges == nil {
		return &objectsv1.GetObjectRangeResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetObjectRangeResponse_Error{Error: &objectsv1.Error{Code: objectsv1.ErrorCode_UNAVAILABLE}},
		}, nil
	}

	res, err := h.ports.Authority.ReserveLogicalBytes(ctx, authRange.Lease, iv.Length)
	if err != nil {
		return &objectsv1.GetObjectRangeResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetObjectRangeResponse_Error{Error: &objectsv1.Error{Code: mapAuthorityItemError(err)}},
		}, nil
	}
	exposed := uint64(0)
	defer func() { _ = res.CommitOrRelease(exposed) }()

	var repo [16]byte
	copy(repo[:], req.Context.Request.RepositoryId)
	chunks, err := h.ports.Ranges.ReadRangeChunks(ctx, repo, blobID, req.Plan, req.FirstChunkIndex, req.ChunkCount)
	if err != nil {
		code := objectsv1.ErrorCode_NOT_FOUND
		if !errors.Is(err, ErrObjectNotFound) {
			code = objectsv1.ErrorCode_UNAVAILABLE
		}
		return &objectsv1.GetObjectRangeResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetObjectRangeResponse_Error{Error: &objectsv1.Error{Code: code}},
		}, nil
	}
	if uint32(len(chunks)) != req.ChunkCount {
		return &objectsv1.GetObjectRangeResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetObjectRangeResponse_Error{Error: &objectsv1.Error{Code: objectsv1.ErrorCode_CORRUPT_DATA}},
		}, nil
	}
	var root [32]byte
	copy(root[:], req.Plan.MerkleRoot)
	var assembled uint64
	for idxOffset, chunk := range chunks {
		nowMS, err := h.nowUnixMillis(ctx)
		if err != nil {
			return nil, err
		}
		if err := h.ports.Authority.CheckFreshness(ctx, authRange.Lease, 0, req.ExactObjectGrant, nowMS); err != nil {
			return &objectsv1.GetObjectRangeResponse{
				Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
				Result:   &objectsv1.GetObjectRangeResponse_Error{Error: &objectsv1.Error{Code: mapAuthorityItemError(err)}},
			}, nil
		}
		wantIdx := req.FirstChunkIndex + uint64(idxOffset)
		if chunk == nil || chunk.ChunkIndex != wantIdx || uint64(len(chunk.RawPayloadChunk)) != expectedChunkLen(req.Plan, wantIdx) {
			return &objectsv1.GetObjectRangeResponse{
				Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
				Result:   &objectsv1.GetObjectRangeResponse_Error{Error: &objectsv1.Error{Code: objectsv1.ErrorCode_CORRUPT_DATA}},
			}, nil
		}
		if err := VerifyChunkMerkleProof(wantIdx, chunk.RawPayloadChunk, chunk.Proof, req.Plan.LeafCount, root); err != nil {
			return &objectsv1.GetObjectRangeResponse{
				Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
				Result:   &objectsv1.GetObjectRangeResponse_Error{Error: &objectsv1.Error{Code: objectsv1.ErrorCode_CORRUPT_DATA}},
			}, nil
		}
		assembled += uint64(len(chunk.RawPayloadChunk))
	}
	if assembled != iv.Length {
		return &objectsv1.GetObjectRangeResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetObjectRangeResponse_Error{Error: &objectsv1.Error{Code: objectsv1.ErrorCode_CORRUPT_DATA}},
		}, nil
	}

	resp := &objectsv1.GetObjectRangeResponse{
		Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
		Result: &objectsv1.GetObjectRangeResponse_Value{
			Value: &objectsv1.ObjectRange{
				BlobTid:              req.BlobTid,
				RawPayloadOffset:     iv.Offset,
				RawPayloadTotalBytes: req.Plan.RawPayloadBytes,
				Chunks:               chunks,
				Grant:                req.ExactObjectGrant,
			},
		},
	}
	rawResp, err := proto.Marshal(resp)
	if err != nil {
		return nil, status.Error(codes.Internal, "marshal failure")
	}
	if uint32(len(rawResp)) > effResp {
		return &objectsv1.GetObjectRangeResponse{
			Metadata: newResponseMetadata(req.Transport.RequestId, traceID),
			Result:   &objectsv1.GetObjectRangeResponse_Error{Error: &objectsv1.Error{Code: objectsv1.ErrorCode_RESOURCE_EXHAUSTED}},
		}, nil
	}
	exposed = iv.Length
	return resp, nil
}

func validateRequestedInterval(iv PayloadInterval) error {
	if iv.Length == 0 {
		if iv.Offset != 0 {
			return status.Error(codes.InvalidArgument, "nonzero offset with zero length")
		}
		return nil
	}
	if iv.Offset > model.MaxBlobPayload || iv.Length > model.MaxBlobPayload-iv.Offset {
		return status.Error(codes.InvalidArgument, "interval exceeds maximum blob payload")
	}
	return nil
}

func expectedChunkLen(plan *objectsv1.BlobRangePlan, idx uint64) uint64 {
	if plan.RawPayloadBytes == 0 {
		return 0
	}
	start := idx * uint64(plan.ChunkBytes)
	rem := plan.RawPayloadBytes - start
	if rem > uint64(plan.ChunkBytes) {
		return uint64(plan.ChunkBytes)
	}
	return rem
}

func verifyRangeGeometry(plan *objectsv1.BlobRangePlan, first uint64, count uint32, iv PayloadInterval) error {
	if plan.RawPayloadBytes == 0 {
		if first != 0 || count != 0 || iv.Offset != 0 || iv.Length != 0 {
			return ErrProofInvalid
		}
		return nil
	}
	if count == 0 || count > MaxRangeChunks || iv.Length == 0 {
		return ErrProofInvalid
	}
	if first >= plan.LeafCount || uint64(count) > plan.LeafCount-first {
		return ErrProofInvalid
	}
	if first > plan.RawPayloadBytes/uint64(plan.ChunkBytes)+1 {
		return ErrProofInvalid
	}
	start := first * uint64(plan.ChunkBytes)
	end := (first + uint64(count)) * uint64(plan.ChunkBytes)
	if end > plan.RawPayloadBytes {
		end = plan.RawPayloadBytes
	}
	if start != iv.Offset || end-start != iv.Length {
		return ErrProofInvalid
	}
	return nil
}

func (h *ObjectServiceHandler) verifyPlan(plan *objectsv1.BlobRangePlan, blobID model.BlobID, rc *commonv1.ReadContext, expectedPayload uint64, nowMS int64) error {
	if plan == nil || proto.Size(plan) > MaxRangePlanBytes || plan.PlanVersion != RangePlanVersion || plan.BlobTid == nil ||
		!bytes.Equal(plan.BlobTid.CanonicalTid, tidBytes(blobID.TypedID())) ||
		plan.RawPayloadBytes != expectedPayload || expectedPayload > model.MaxBlobPayload ||
		plan.ChunkBytes == 0 || plan.ChunkBytes > MaxChunkBytes ||
		len(plan.MerkleRoot) != 32 ||
		plan.IssuedUnixMillis == 0 || plan.IssuedUnixMillis > uint64(MaxTimestampMillis) ||
		plan.ExpiresUnixMillis == 0 || plan.ExpiresUnixMillis > uint64(MaxTimestampMillis) ||
		plan.ExpiresUnixMillis <= plan.IssuedUnixMillis ||
		plan.ExpiresUnixMillis-plan.IssuedUnixMillis > uint64(MaxDeadlineMillis) ||
		plan.RepositoryId == nil || len(plan.RepositoryId.Value) != 16 ||
		plan.PolicyVersion == nil || len(plan.EffectiveViewId) != 32 ||
		len(plan.Audience) == 0 || len(plan.Audience) > MaxAudienceBytes ||
		len(plan.AuthorityKeyId) == 0 || len(plan.AuthorityKeyId) > MaxKeyIDBytes ||
		len(plan.Ed25519Signature) != ed25519.SignatureSize {
		return ErrProofInvalid
	}
	var wantLeaves uint64
	if plan.RawPayloadBytes > 0 {
		wantLeaves = (plan.RawPayloadBytes-1)/uint64(plan.ChunkBytes) + 1
	}
	if plan.LeafCount != wantLeaves {
		return ErrProofInvalid
	}
	if !h.expiryFresh(nowMS, int64(plan.ExpiresUnixMillis)) {
		return ErrProofInvalid
	}
	if rc != nil && rc.Request != nil {
		if !bytes.Equal(plan.RepositoryId.Value, rc.Request.RepositoryId) ||
			*plan.PolicyVersion != *rc.PolicyVersion ||
			!bytes.Equal(plan.EffectiveViewId, rc.EffectiveViewId) ||
			!bytes.Equal(plan.Audience, h.servingAud) {
			return ErrProofInvalid
		}
	}
	pub, ok := h.trustedKeys[string(plan.AuthorityKeyId)]
	if !ok {
		return ErrProofInvalid
	}
	transcript, err := RangePlanTranscript(plan)
	if err != nil || !ed25519.Verify(pub, transcript, plan.Ed25519Signature) {
		return ErrProofInvalid
	}
	return nil
}

// RangePlanTranscript builds the canonical Ed25519 signing transcript specified
// in api/proto/objects.proto for BlobRangePlan.
func RangePlanTranscript(plan *objectsv1.BlobRangePlan) ([]byte, error) {
	if plan == nil || plan.BlobTid == nil || len(plan.BlobTid.CanonicalTid) != model.TypedIDSize ||
		len(plan.MerkleRoot) != 32 || plan.RepositoryId == nil || len(plan.RepositoryId.Value) != 16 ||
		plan.PolicyVersion == nil || len(plan.EffectiveViewId) != 32 ||
		len(plan.Audience) == 0 || len(plan.Audience) > MaxAudienceBytes {
		return nil, ErrProofInvalid
	}
	var b bytes.Buffer
	b.WriteString("CANOPY\x00BLOB-RANGE\x00PLAN\x00")
	put16 := func(v uint16) { var x [2]byte; binary.BigEndian.PutUint16(x[:], v); b.Write(x[:]) }
	put32 := func(v uint32) { var x [4]byte; binary.BigEndian.PutUint32(x[:], v); b.Write(x[:]) }
	put64 := func(v uint64) { var x [8]byte; binary.BigEndian.PutUint64(x[:], v); b.Write(x[:]) }
	put16(uint16(plan.PlanVersion))
	b.Write(plan.BlobTid.CanonicalTid)
	put64(plan.RawPayloadBytes)
	put32(plan.ChunkBytes)
	put64(plan.LeafCount)
	b.Write(plan.MerkleRoot)
	put64(plan.IssuedUnixMillis)
	put64(plan.ExpiresUnixMillis)
	put16(uint16(len(plan.RepositoryId.Value)))
	b.Write(plan.RepositoryId.Value)
	put16(8)
	put64(*plan.PolicyVersion)
	put16(uint16(len(plan.EffectiveViewId)))
	b.Write(plan.EffectiveViewId)
	put16(uint16(len(plan.Audience)))
	b.Write(plan.Audience)
	return b.Bytes(), nil
}

// ComputeBlobMerkleRoot computes the Merkle root and optional sibling proofs for
// payload split into chunks of chunkSize, matching objects.proto exactly.
func ComputeBlobMerkleRoot(payload []byte, chunkSize uint32) ([32]byte, [][]*objectsv1.MerkleSibling, error) {
	if chunkSize == 0 || chunkSize > MaxChunkBytes {
		return [32]byte{}, nil, ErrProofInvalid
	}
	if len(payload) == 0 {
		h := sha256.New()
		h.Write([]byte("CANOPY\x00BLOB-RANGE\x00EMPTY\x00"))
		var zero [8]byte
		h.Write(zero[:])
		var root [32]byte
		copy(root[:], h.Sum(nil))
		return root, nil, nil
	}
	step := int(chunkSize)
	leafCount := (len(payload) + step - 1) / step
	level := make([][32]byte, leafCount)
	proofs := make([][]*objectsv1.MerkleSibling, leafCount)
	for i := 0; i < leafCount; i++ {
		start := i * step
		end := min(start+step, len(payload))
		level[i] = merkleLeafHash(uint64(i), payload[start:end])
	}
	indices := make([]int, leafCount)
	for i := range indices {
		indices[i] = i
	}
	for len(level) > 1 {
		nextCount := (len(level) + 1) / 2
		nextLevel := make([][32]byte, nextCount)
		for pair := 0; pair < len(level); pair += 2 {
			if pair+1 == len(level) {
				nextLevel[pair/2] = level[pair]
				continue
			}
			left, right := level[pair], level[pair+1]
			nextLevel[pair/2] = merkleNodeHash(left, right)
			for leafIdx, pos := range indices {
				if pos == pair {
					proofs[leafIdx] = append(proofs[leafIdx], &objectsv1.MerkleSibling{
						Hash:          append([]byte(nil), right[:]...),
						SiblingIsLeft: false,
					})
				} else if pos == pair+1 {
					proofs[leafIdx] = append(proofs[leafIdx], &objectsv1.MerkleSibling{
						Hash:          append([]byte(nil), left[:]...),
						SiblingIsLeft: true,
					})
				}
			}
		}
		for leafIdx, pos := range indices {
			indices[leafIdx] = pos / 2
		}
		level = nextLevel
	}
	return level[0], proofs, nil
}

func merkleLeafHash(idx uint64, chunk []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("CANOPY\x00BLOB-RANGE\x00LEAF\x00"))
	var b [12]byte
	binary.BigEndian.PutUint64(b[:8], idx)
	binary.BigEndian.PutUint32(b[8:], uint32(len(chunk)))
	h.Write(b[:])
	h.Write(chunk)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func merkleNodeHash(left, right [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("CANOPY\x00BLOB-RANGE\x00NODE\x00"))
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// VerifyChunkMerkleProof verifies chunk[idx] and bottom-up sibling proofs against
// root without buffering neighboring chunks.
func VerifyChunkMerkleProof(idx uint64, chunk []byte, proof []*objectsv1.MerkleSibling, leafCount uint64, root [32]byte) error {
	if leafCount == 0 || idx >= leafCount || len(proof) > int(MaxProofSiblings) {
		return ErrProofInvalid
	}
	cur := merkleLeafHash(idx, chunk)
	pos := idx
	width := leafCount
	at := 0
	for width > 1 {
		lastOdd := width%2 == 1 && pos == width-1
		if lastOdd {
			// Promoted unchanged to next level without consuming a sibling.
			pos /= 2
			width = (width + 1) / 2
			continue
		}
		if at >= len(proof) || proof[at] == nil || len(proof[at].Hash) != 32 {
			return ErrProofInvalid
		}
		wantSiblingLeft := pos%2 == 1
		if proof[at].SiblingIsLeft != wantSiblingLeft {
			return ErrProofInvalid
		}
		var sib [32]byte
		copy(sib[:], proof[at].Hash)
		if wantSiblingLeft {
			cur = merkleNodeHash(sib, cur)
		} else {
			cur = merkleNodeHash(cur, sib)
		}
		at++
		pos /= 2
		width = (width + 1) / 2
	}
	if at != len(proof) || cur != root {
		return ErrProofInvalid
	}
	return nil
}

// VerifiedObject represents one completely transferred, canonical-verified object.
type VerifiedObject struct {
	Index          uint32
	Kind           objectsv1.ObjectKind
	ID             model.TypedID
	Envelope       *objectsv1.ObjectEnvelope
	Skipped        bool
	CanonicalFrame []byte
	ResumeToken    []byte
}

// ReceivedItemResult records the terminal outcome of one requested wanted item.
type ReceivedItemResult struct {
	Index     uint32
	Verified  *VerifiedObject
	ErrorCode objectsv1.ErrorCode
}

// ReceiveSummary contains only fully verified / cleanly terminated item results.
// Interrupted streams or corrupt/partial transfers return a non-nil error and no summary.
type ReceiveSummary struct {
	Items          []ReceivedItemResult
	CompletedCount uint32
	StreamBytes    uint64
}

// ReceiveObjects consumes a GetObjects server stream, enforcing sequence order,
// envelope bounds, contiguous encoded offsets, single-member GZIP limits,
// canonical header/SHA-256 verification, and final StreamComplete validation.
// Incomplete, unknown, corrupt, or interrupted objects never become verified results.
func ReceiveObjects(ctx context.Context, stream objectsv1.ObjectService_GetObjectsClient, wanted []*objectsv1.WantedObject, maxRespBytes uint32, maxStreamBytes uint64) (ReceiveSummary, error) {
	var zero ReceiveSummary
	if ctx == nil || stream == nil || len(wanted) == 0 || uint32(len(wanted)) > MaxWantedObjects {
		return zero, ErrStreamProtocol
	}
	if maxRespBytes == 0 {
		maxRespBytes = MaxResponseMessageBytes
	}
	if maxStreamBytes == 0 {
		maxStreamBytes = MaxStreamBytes
	}
	wantTIDs := make([]model.TypedID, len(wanted))
	for i, w := range wanted {
		if w == nil || w.Grant == nil || len(w.Grant.OpaqueAuthorityToken) == 0 {
			return zero, ErrStreamProtocol
		}
		tid, err := parseWantedTypedID(w.ObjectId, w.ObjectKind)
		if err != nil {
			return zero, ErrStreamProtocol
		}
		wantTIDs[i] = tid
	}

	results := make([]ReceivedItemResult, len(wanted))
	var seqExpected uint32
	var completed uint32
	var streamComplete *objectsv1.StreamComplete

	curItem := uint32(0)
	inObject := false
	var curEnv *objectsv1.ObjectEnvelope
	var encodedBuf bytes.Buffer
	var encodedOffset uint64

	finishPartialReset := func() {
		inObject = false
		curEnv = nil
		encodedBuf.Reset()
		encodedOffset = 0
	}

	for {
		if err := ctx.Err(); err != nil {
			finishPartialReset()
			return zero, err
		}
		msg, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			finishPartialReset()
			return zero, err
		}
		if msg == nil || msg.Metadata == nil || msg.Metadata.ApiVersion != APIVersion ||
			len(msg.Metadata.RequestId) != 16 || len(msg.Metadata.TraceId) != 16 ||
			msg.Sequence != seqExpected || streamComplete != nil {
			finishPartialReset()
			return zero, ErrStreamProtocol
		}
		seqExpected++
		if uint64(proto.Size(msg)) > uint64(maxRespBytes) {
			finishPartialReset()
			return zero, ErrStreamProtocol
		}

		switch ev := msg.Event.(type) {
		case *objectsv1.GetObjectsResponse_Start:
			if inObject || msg.ItemIndex != curItem || curItem >= uint32(len(wanted)) || ev.Start == nil || ev.Start.Envelope == nil {
				finishPartialReset()
				return zero, ErrCorruptObject
			}
			env := ev.Start.Envelope
			if err := validateObjectEnvelope(env, wanted[curItem].ObjectKind, wantTIDs[curItem], func(c objectsv1.StorageCodec) bool {
				return c == objectsv1.StorageCodec_CODEC_RAW || c == objectsv1.StorageCodec_CODEC_GZIP
			}); err != nil {
				finishPartialReset()
				return zero, err
			}
			if msg.Grant == nil || !bytes.Equal(msg.Grant.OpaqueAuthorityToken, wanted[curItem].Grant.OpaqueAuthorityToken) {
				finishPartialReset()
				return zero, ErrStreamProtocol
			}
			inObject = true
			curEnv = env
			encodedBuf.Reset()
			encodedOffset = 0

		case *objectsv1.GetObjectsResponse_Chunk:
			if !inObject || msg.ItemIndex != curItem || ev.Chunk == nil || len(ev.Chunk.Data) == 0 ||
				ev.Chunk.EncodedOffset != encodedOffset || uint64(len(ev.Chunk.Data)) > curEnv.EncodedBytes-encodedOffset {
				finishPartialReset()
				return zero, ErrCorruptObject
			}
			if uint32(proto.Size(msg)-len(ev.Chunk.Data)) > MaxMetadataFrameBytes {
				finishPartialReset()
				return zero, ErrStreamProtocol
			}
			encodedBuf.Write(ev.Chunk.Data)
			encodedOffset += uint64(len(ev.Chunk.Data))

		case *objectsv1.GetObjectsResponse_Terminal:
			if msg.ItemIndex != curItem || curItem >= uint32(len(wanted)) || ev.Terminal == nil {
				finishPartialReset()
				return zero, ErrStreamProtocol
			}
			term := ev.Terminal
			switch term.Code {
			case objectsv1.ObjectOutcomeCode_ITEM_ERROR:
				if term.Error == nil || term.Error.Code == objectsv1.ErrorCode_ERROR_UNSPECIFIED || len(term.CompletedObjectResumeToken) != 0 {
					finishPartialReset()
					return zero, ErrStreamProtocol
				}
				results[curItem] = ReceivedItemResult{Index: curItem, ErrorCode: term.Error.Code}
				finishPartialReset()
				curItem++

			case objectsv1.ObjectOutcomeCode_SKIPPED_VERIFIED:
				if inObject || wanted[curItem].ResumeAction != objectsv1.ResumeAction_SKIP_VERIFIED ||
					len(term.CompletedObjectResumeToken) == 0 || len(term.CompletedObjectResumeToken) > MaxResumeTokenBytes ||
					msg.Grant == nil || term.Error != nil {
					finishPartialReset()
					return zero, ErrStreamProtocol
				}
				results[curItem] = ReceivedItemResult{
					Index: curItem,
					Verified: &VerifiedObject{
						Index:       curItem,
						Kind:        wanted[curItem].ObjectKind,
						ID:          wantTIDs[curItem],
						Skipped:     true,
						ResumeToken: append([]byte(nil), term.CompletedObjectResumeToken...),
					},
				}
				completed++
				finishPartialReset()
				curItem++

			case objectsv1.ObjectOutcomeCode_DELIVERED_VERIFIED:
				if !inObject || encodedOffset != curEnv.EncodedBytes ||
					len(term.CompletedObjectResumeToken) == 0 || len(term.CompletedObjectResumeToken) > MaxResumeTokenBytes ||
					msg.Grant == nil || term.Error != nil {
					finishPartialReset()
					return zero, ErrCorruptObject
				}
				frame, err := decodeAndVerifyFrame(ctx, curEnv, wantTIDs[curItem], encodedBuf.Bytes())
				if err != nil {
					finishPartialReset()
					return zero, err
				}
				results[curItem] = ReceivedItemResult{
					Index: curItem,
					Verified: &VerifiedObject{
						Index:          curItem,
						Kind:           wanted[curItem].ObjectKind,
						ID:             wantTIDs[curItem],
						Envelope:       proto.Clone(curEnv).(*objectsv1.ObjectEnvelope),
						CanonicalFrame: frame,
						ResumeToken:    append([]byte(nil), term.CompletedObjectResumeToken...),
					},
				}
				completed++
				finishPartialReset()
				curItem++

			default:
				finishPartialReset()
				return zero, ErrStreamProtocol
			}

		case *objectsv1.GetObjectsResponse_Complete:
			if inObject || curItem != uint32(len(wanted)) || msg.ItemIndex != uint32(len(wanted)) || ev.Complete == nil {
				finishPartialReset()
				return zero, ErrStreamProtocol
			}
			if ev.Complete.TerminalCount != uint32(len(wanted)) || ev.Complete.CompletedCount != completed ||
				ev.Complete.StreamBytes == 0 || ev.Complete.StreamBytes > maxStreamBytes {
				finishPartialReset()
				return zero, ErrStreamProtocol
			}
			streamComplete = ev.Complete

		default:
			finishPartialReset()
			return zero, ErrStreamProtocol
		}
	}

	if streamComplete == nil || inObject || curItem != uint32(len(wanted)) {
		return zero, ErrStreamProtocol
	}
	return ReceiveSummary{
		Items:          results,
		CompletedCount: completed,
		StreamBytes:    streamComplete.StreamBytes,
	}, nil
}

func digestSlice(tid model.TypedID) []byte {
	d := tid.Digest()
	return d[:]
}

func decodeAndVerifyFrame(ctx context.Context, env *objectsv1.ObjectEnvelope, tid model.TypedID, encoded []byte) ([]byte, error) {
	if uint64(len(encoded)) != env.EncodedBytes {
		return nil, ErrCorruptObject
	}
	var canonical []byte
	switch env.Codec {
	case objectsv1.StorageCodec_CODEC_RAW:
		canonical = append([]byte(nil), encoded...)
	case objectsv1.StorageCodec_CODEC_GZIP:
		br := bytes.NewReader(encoded)
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, ErrCorruptObject
		}
		gz.Multistream(false)
		limited := io.LimitReader(gz, int64(env.LogicalFrameBytes)+1)
		canonical, err = io.ReadAll(limited)
		closeErr := gz.Close()
		if err != nil || closeErr != nil || uint64(len(canonical)) != env.LogicalFrameBytes {
			return nil, ErrCorruptObject
		}
		// br implements io.ByteReader so gzip leaves unread trailing bytes in br.
		if br.Len() != 0 {
			return nil, ErrCorruptObject
		}
	default:
		return nil, ErrCorruptObject
	}
	verifier := newCanonicalFrameVerifier(tid, env.LogicalFrameBytes-22)
	if _, err := verifier.Write(canonical); err != nil {
		return nil, ErrCorruptObject
	}
	if err := verifier.Verify(); err != nil {
		return nil, ErrCorruptObject
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return canonical, nil
}
