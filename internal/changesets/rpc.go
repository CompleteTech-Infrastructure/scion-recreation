package changesets

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"time"

	commonv1 "canopy.local/canopy/api/gen/common/v1"
	controlv1 "canopy.local/canopy/api/gen/control/v1"
	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/storage/metadata"
	"canopy.local/canopy/internal/storage/objects"
	"canopy.local/canopy/internal/transport"
	"google.golang.org/protobuf/proto"
)

const (
	// ControlAPIVersion is the frozen canopy.control.v1 envelope version.
	ControlAPIVersion uint32 = 1

	maxRequestIDBytes      = 128
	maxWorkUnitsCeiling    = uint32(1 << 20)
	maxControlRespCeiling  = uint64(model.MaxChangesetPayload) + 64<<10
	defaultControlRespMax  = uint64(16 << 20)
	maxTimestampMillis     = int64(253402300799999)
	maxGrantTokenBytes     = 4096
	maxAudienceBytes       = 256
	maxControlSafeMsgBytes = 128
)

var (
	// ErrInvalidServiceConfig reports invalid ChangesetServiceHandler constructor arguments.
	ErrInvalidServiceConfig = errors.New("invalid changeset rpc service configuration")
)

// SourceReadMode classifies the authorization outcome for GetChangeset(source_read).
type SourceReadMode uint8

const (
	// SourceReadDeny denies disclosure with a redacted non-enumerating NOT_FOUND.
	SourceReadDeny SourceReadMode = iota + 1
	// SourceReadProjected emits only a separately identified, policy-filtered projection.
	SourceReadProjected
	// SourceReadFull authorizes returning the full canonical kind-02 changeset bytes.
	SourceReadFull
)

// SourceReadDecision authorizes either denial, a projection, or full canonical bytes.
type SourceReadDecision struct {
	Mode      SourceReadMode
	Projected *controlv1.ProjectedChangeset
}

// PublishDetachedRequest carries validated, canonicalized detached creation inputs.
type PublishDetachedRequest struct {
	MutationKey           string
	ExpectedPolicyVersion uint64
	ExpectedBaseGen       *uint64
	Input                 model.ChangesetInput
	ID                    model.ChangesetID
	Changeset             model.Changeset
	Session               authz.VerifiedSession
}

// PublishDetachedResult holds the acknowledged durable identity of a committed changeset.
type PublishDetachedResult struct {
	ChangesetID   model.ChangesetID
	PublicationID metadata.PublicationID
}

// DetachedPublisher durably validates, stores, and commits detached changesets
// without returning success prior to durable persistence and atomic publication.
type DetachedPublisher interface {
	PublishDetached(ctx context.Context, scope metadata.Scope, req PublishDetachedRequest) (PublishDetachedResult, error)
}

// StrongObjectReader reads authoritative, hash-verified canonical kind-02 changesets.
type StrongObjectReader interface {
	ReadChangeset(ctx context.Context, scope metadata.Scope, id model.ChangesetID) (model.Changeset, []byte, error)
}

// PathEditsRequest carries validated ApplyPathEdits parameters.
type PathEditsRequest struct {
	MutationKey            string
	BaseChangeset          model.ChangesetID
	ExpectedPolicyVersion  uint64
	ExpectedBaseGeneration uint64
	Operations             []model.Operation
	Session                authz.VerifiedSession
}

// PathEditsApplier atomically constructs and publishes path-level edits off a base changeset.
type PathEditsApplier interface {
	ApplyPathEdits(ctx context.Context, scope metadata.Scope, req PathEditsRequest) (model.ChangesetID, error)
}

// ChangesetAuthorizer enforces authenticated identity, repository capability,
// full-object-read vs projection filtering, and read-grant verification.
type ChangesetAuthorizer interface {
	AuthorizePublish(ctx context.Context, session authz.VerifiedSession, scope metadata.Scope, input model.ChangesetInput, id model.ChangesetID) error
	AuthorizeRepoRead(ctx context.Context, session authz.VerifiedSession, scope metadata.Scope) error
	AuthorizeSourceRead(ctx context.Context, session authz.VerifiedSession, scope metadata.Scope, id model.ChangesetID, cs model.Changeset) (SourceReadDecision, error)
	ResolveProjectionRead(ctx context.Context, session authz.VerifiedSession, scope metadata.Scope, in *commonv1.ProjectionReadInput, nowUnixMillis int64) (*controlv1.ProjectedChangeset, error)
}

// ObjectsReaderAdapter adapts *objects.Changesets to StrongObjectReader and
// re-encodes verified canonical bytes.
func ObjectsReaderAdapter(store *objects.Changesets) StrongObjectReader {
	return objectsReaderAdapter{store: store}
}

type objectsReaderAdapter struct {
	store *objects.Changesets
}

func (a objectsReaderAdapter) ReadChangeset(ctx context.Context, _ metadata.Scope, id model.ChangesetID) (model.Changeset, []byte, error) {
	if a.store == nil {
		return model.Changeset{}, nil, metadata.ErrInvalidArgument
	}
	cs, err := a.store.Get(ctx, id)
	if err != nil {
		return model.Changeset{}, nil, err
	}
	var buf bytes.Buffer
	if err := model.EncodeChangeset(ctx, &buf, cs); err != nil {
		return model.Changeset{}, nil, err
	}
	gotID, err := model.HashChangeset(ctx, cs)
	if err != nil {
		return model.Changeset{}, nil, err
	}
	if gotID != id {
		return model.Changeset{}, nil, metadata.ErrCorruptData
	}
	return cs, buf.Bytes(), nil
}

// ServiceConfig bounds request budgets, clock access, and trace correlation for ChangesetServiceHandler.
type ServiceConfig struct {
	Budget           Budget
	MaxWorkUnits     uint32
	MaxResponseBytes uint64
	MaxClockError    time.Duration
	Clock            func() (time.Time, error)
	TraceID          func() ([16]byte, error)
}

// ServicePorts supplies trusted storage, metadata, and authorization dependencies.
type ServicePorts struct {
	Publisher  DetachedPublisher
	Objects    StrongObjectReader
	Metadata   metadata.Port
	Authorizer ChangesetAuthorizer
	PathEdits  PathEditsApplier // optional; ApplyPathEdits fails with FAILED_PRECONDITION if nil
}

// ChangesetServiceHandler implements canopy.control.v1.ChangesetServiceServer.
// Deployments must front it with transport.AdmissionGate so verified sessions,
// wire limits, and per-principal quotas run before decoded messages arrive.
type ChangesetServiceHandler struct {
	controlv1.UnimplementedChangesetServiceServer
	cfg        ServiceConfig
	ports      ServicePorts
	maxWork    uint32
	maxResp    uint64
	clockError time.Duration
	traceFn    func() ([16]byte, error)
}

// NewChangesetService validates configuration and dependencies and returns a reusable handler.
func NewChangesetService(cfg ServiceConfig, ports ServicePorts) (*ChangesetServiceHandler, error) {
	if !validBudget(cfg.Budget) || cfg.Clock == nil || cfg.MaxClockError < 0 {
		return nil, ErrInvalidServiceConfig
	}
	if nilPort(ports.Publisher) || nilPort(ports.Objects) || nilPort(ports.Metadata) || nilPort(ports.Authorizer) {
		return nil, ErrInvalidServiceConfig
	}
	maxWork := cfg.MaxWorkUnits
	if maxWork == 0 {
		maxWork = maxWorkUnitsCeiling
	} else if maxWork > maxWorkUnitsCeiling {
		return nil, ErrInvalidServiceConfig
	}
	maxResp := cfg.MaxResponseBytes
	if maxResp == 0 {
		maxResp = defaultControlRespMax
	} else if maxResp > maxControlRespCeiling {
		return nil, ErrInvalidServiceConfig
	}
	traceFn := cfg.TraceID
	if traceFn == nil {
		traceFn = defaultControlTraceID
	}
	return &ChangesetServiceHandler{
		cfg:        cfg,
		ports:      ports,
		maxWork:    maxWork,
		maxResp:    maxResp,
		clockError: cfg.MaxClockError,
		traceFn:    traceFn,
	}, nil
}

func defaultControlTraceID() ([16]byte, error) {
	var id [16]byte
	_, err := io.ReadFull(rand.Reader, id[:])
	return id, err
}

// CreateChangeset authorizes, validates, durably stores, and atomically publishes
// a detached canonical changeset without mutating any ref.
func (h *ChangesetServiceHandler) CreateChangeset(ctx context.Context, req *controlv1.CreateChangesetRequest) (*controlv1.CreateChangesetResponse, error) {
	traceID, err := h.nextTraceID()
	if err != nil {
		return &controlv1.CreateChangesetResponse{
			Context: errorResponseContext(nil, traceID, controlv1.ErrorCode_UNAVAILABLE, "trace unavailable", true),
		}, nil
	}
	var reqCtx *controlv1.RequestContext
	if req != nil {
		reqCtx = req.Context
	}
	admitted, _, baseScope, effMaxResp, callCtx, cancel, errCtx := h.prepareCall(ctx, reqCtx, traceID)
	if errCtx != nil {
		return &controlv1.CreateChangesetResponse{Context: errCtx}, nil
	}
	defer cancel()

	if req == nil || len(req.IdempotencyKey) == 0 || len(req.IdempotencyKey) > metadata.MaxMutationKeyBytes ||
		req.ExpectedPolicyVersion == nil || req.AuthorMetadata == nil {
		return &controlv1.CreateChangesetResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "invalid create changeset request", false),
		}, nil
	}
	scope := baseScope
	scope.PolicyVersion = *req.ExpectedPolicyVersion

	input, err := buildChangesetInputFromProto(scope.Repository, req.OrderedParentIds, req.FileOperations, req.AuthorMetadata, h.cfg.Budget)
	if err != nil {
		code, msg, retry := mapChangesetBuildError(err)
		return &controlv1.CreateChangesetResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, code, msg, retry),
		}, nil
	}
	owned, err := model.NewChangeset(input)
	if ctxErr := contextFailure(callCtx); ctxErr != nil {
		return &controlv1.CreateChangesetResponse{
			Context: errorResponseContextFromErr(reqCtx.RequestId, traceID, ctxErr, true),
		}, nil
	}
	if err != nil {
		return &controlv1.CreateChangesetResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "invalid changeset input", false),
		}, nil
	}
	csID, err := model.HashChangeset(callCtx, owned)
	if err != nil {
		return &controlv1.CreateChangesetResponse{
			Context: errorResponseContextFromErr(reqCtx.RequestId, traceID, err, true),
		}, nil
	}

	if err := h.ports.Authorizer.AuthorizePublish(callCtx, admitted.Session, scope, owned.Snapshot(), csID); err != nil {
		return &controlv1.CreateChangesetResponse{
			Context: errorResponseContextFromAuthzErr(callCtx, reqCtx.RequestId, traceID, err, controlv1.ErrorCode_PERMISSION_DENIED),
		}, nil
	}

	pubRes, err := h.ports.Publisher.PublishDetached(callCtx, scope, PublishDetachedRequest{
		MutationKey:           string(req.IdempotencyKey),
		ExpectedPolicyVersion: *req.ExpectedPolicyVersion,
		ExpectedBaseGen:       req.ExpectedBaseGeneration,
		Input:                 owned.Snapshot(),
		ID:                    csID,
		Changeset:             owned,
		Session:               admitted.Session,
	})
	if err != nil {
		return &controlv1.CreateChangesetResponse{
			Context: errorResponseContextFromErr(reqCtx.RequestId, traceID, err, true),
		}, nil
	}
	if pubRes.ChangesetID != csID || pubRes.PublicationID == "" {
		return &controlv1.CreateChangesetResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_CORRUPT_DATA, "corrupt publication result", false),
		}, nil
	}
	rawID, err := pubRes.ChangesetID.TypedID().MarshalBinary()
	if err != nil {
		return &controlv1.CreateChangesetResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_CORRUPT_DATA, "corrupt changeset id", false),
		}, nil
	}
	resp := &controlv1.CreateChangesetResponse{
		Context: &controlv1.ResponseContext{
			ApiVersion: ControlAPIVersion,
			RequestId:  bytes.Clone(reqCtx.RequestId),
			TraceId:    append([]byte(nil), traceID[:]...),
		},
		ChangesetId:   &controlv1.ChangesetId{Value: rawID},
		PublicationId: &controlv1.PublicationId{Value: []byte(pubRes.PublicationID)},
	}
	if uint64(proto.Size(resp)) > effMaxResp {
		return &controlv1.CreateChangesetResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_RESOURCE_EXHAUSTED, "response exceeds budget", false),
		}, nil
	}
	return resp, nil
}

// GetChangeset enforces strong publication verification and authorization before
// emitting either full canonical bytes or a policy-filtered ProjectedChangeset.
func (h *ChangesetServiceHandler) GetChangeset(ctx context.Context, req *controlv1.GetChangesetRequest) (*controlv1.GetChangesetResponse, error) {
	traceID, err := h.nextTraceID()
	if err != nil {
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContext(nil, traceID, controlv1.ErrorCode_UNAVAILABLE, "trace unavailable", true),
		}, nil
	}
	var reqCtx *controlv1.RequestContext
	if req != nil {
		reqCtx = req.Context
	}
	admitted, _, baseScope, effMaxResp, callCtx, cancel, errCtx := h.prepareCall(ctx, reqCtx, traceID)
	if errCtx != nil {
		return &controlv1.GetChangesetResponse{Context: errCtx}, nil
	}
	defer cancel()

	if req == nil {
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "missing request", false),
		}, nil
	}

	switch sel := req.AuthorizedSelection.(type) {
	case *controlv1.GetChangesetRequest_SourceRead:
		if !sel.SourceRead || req.ChangesetId == nil {
			return &controlv1.GetChangesetResponse{
				Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "source_read requires true and changeset_id", false),
			}, nil
		}
		csID, err := model.ParseChangesetID(req.ChangesetId.Value)
		if err != nil {
			return &controlv1.GetChangesetResponse{
				Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "invalid changeset_id", false),
			}, nil
		}
		return h.handleSourceRead(callCtx, admitted.Session, baseScope, reqCtx.RequestId, traceID, effMaxResp, csID), nil

	case *controlv1.GetChangesetRequest_ProjectionRead:
		if req.ChangesetId != nil {
			return &controlv1.GetChangesetResponse{
				Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "projection_read forbids changeset_id", false),
			}, nil
		}
		return h.handleProjectionRead(callCtx, admitted.Session, baseScope, reqCtx, traceID, effMaxResp, sel.ProjectionRead), nil

	default:
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "authorized_selection required", false),
		}, nil
	}
}

func (h *ChangesetServiceHandler) handleSourceRead(
	ctx context.Context,
	session authz.VerifiedSession,
	scope metadata.Scope,
	reqID []byte,
	traceID [16]byte,
	effMaxResp uint64,
	csID model.ChangesetID,
) *controlv1.GetChangesetResponse {
	// Authorize repository read BEFORE probing metadata or object storage so
	// unauthorized callers cannot distinguish uncommitted/nonexistent state.
	if err := h.ports.Authorizer.AuthorizeRepoRead(ctx, session, scope); err != nil {
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContextFromAuthzErr(ctx, reqID, traceID, err, controlv1.ErrorCode_NOT_FOUND),
		}
	}

	// Strong metadata publication check prevents leaking uncommitted changeset bytes.
	pub, err := h.ports.Metadata.GetPublication(ctx, scope, csID)
	if err != nil {
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContextFromReadErr(ctx, reqID, traceID, err, true),
		}
	}
	if pub.Repository != scope.Repository || pub.Changeset != csID || pub.ID == "" || pub.Event == "" {
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContext(reqID, traceID, controlv1.ErrorCode_CORRUPT_DATA, "corrupt publication metadata", false),
		}
	}

	// Strong object read after acknowledged publication: absence or I/O error
	// on an acknowledged changeset must never be returned as false NOT_FOUND.
	cs, canonicalBytes, err := h.ports.Objects.ReadChangeset(ctx, scope, csID)
	if err != nil {
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContextFromPublishedObjectErr(ctx, reqID, traceID, err),
		}
	}
	if cs.Validate() != nil || cs.Snapshot().RepoID != scope.Repository || uint64(len(canonicalBytes)) != cs.PayloadSize()+22 {
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContext(reqID, traceID, controlv1.ErrorCode_CORRUPT_DATA, "corrupt stored changeset", false),
		}
	}

	decision, err := h.ports.Authorizer.AuthorizeSourceRead(ctx, session, scope, csID, cs)
	if err != nil {
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContextFromAuthzErr(ctx, reqID, traceID, err, controlv1.ErrorCode_NOT_FOUND),
		}
	}

	resp := &controlv1.GetChangesetResponse{
		Context: &controlv1.ResponseContext{
			ApiVersion: ControlAPIVersion,
			RequestId:  bytes.Clone(reqID),
			TraceId:    append([]byte(nil), traceID[:]...),
		},
	}
	switch decision.Mode {
	case SourceReadFull:
		resp.AuthorizedRepresentation = &controlv1.GetChangesetResponse_FullyAuthorizedCanonicalBytes{
			FullyAuthorizedCanonicalBytes: canonicalBytes,
		}
	case SourceReadProjected:
		if !validProjectedChangeset(decision.Projected) {
			return &controlv1.GetChangesetResponse{
				Context: errorResponseContext(reqID, traceID, controlv1.ErrorCode_NOT_FOUND, "not available", false),
			}
		}
		resp.AuthorizedRepresentation = &controlv1.GetChangesetResponse_Projected{
			Projected: decision.Projected,
		}
	default:
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContext(reqID, traceID, controlv1.ErrorCode_NOT_FOUND, "not available", false),
		}
	}

	if uint64(proto.Size(resp)) > effMaxResp {
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContext(reqID, traceID, controlv1.ErrorCode_RESOURCE_EXHAUSTED, "response exceeds budget", false),
		}
	}
	return resp
}

func (h *ChangesetServiceHandler) handleProjectionRead(
	ctx context.Context,
	session authz.VerifiedSession,
	scope metadata.Scope,
	reqCtx *controlv1.RequestContext,
	traceID [16]byte,
	effMaxResp uint64,
	pri *commonv1.ProjectionReadInput,
) *controlv1.GetChangesetResponse {
	nowMS, err := h.nowUnixMillis(ctx)
	if err != nil {
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContextFromErr(reqCtx.RequestId, traceID, err, true),
		}
	}
	if err := validateProjectionReadInput(pri, reqCtx, nowMS, h.clockError); err != nil {
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContextFromErr(reqCtx.RequestId, traceID, err, false),
		}
	}
	scope.PolicyVersion = *pri.Grant.PolicyVersion
	projected, err := h.ports.Authorizer.ResolveProjectionRead(ctx, session, scope, pri, nowMS)
	if err != nil {
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContextFromAuthzErr(ctx, reqCtx.RequestId, traceID, err, controlv1.ErrorCode_NOT_FOUND),
		}
	}
	if !validProjectedChangeset(projected) {
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_NOT_FOUND, "not available", false),
		}
	}
	resp := &controlv1.GetChangesetResponse{
		Context: &controlv1.ResponseContext{
			ApiVersion: ControlAPIVersion,
			RequestId:  bytes.Clone(reqCtx.RequestId),
			TraceId:    append([]byte(nil), traceID[:]...),
		},
		AuthorizedRepresentation: &controlv1.GetChangesetResponse_Projected{
			Projected: projected,
		},
	}
	if uint64(proto.Size(resp)) > effMaxResp {
		return &controlv1.GetChangesetResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_RESOURCE_EXHAUSTED, "response exceeds budget", false),
		}
	}
	return resp
}

// GetOperationStatus returns the authoritative status of an idempotent changeset
// mutation without fabricating success for pending or unknown writes.
func (h *ChangesetServiceHandler) GetOperationStatus(ctx context.Context, req *controlv1.GetOperationStatusRequest) (*controlv1.GetOperationStatusResponse, error) {
	traceID, err := h.nextTraceID()
	if err != nil {
		return &controlv1.GetOperationStatusResponse{
			Context: errorResponseContext(nil, traceID, controlv1.ErrorCode_UNAVAILABLE, "trace unavailable", true),
		}, nil
	}
	var reqCtx *controlv1.RequestContext
	if req != nil {
		reqCtx = req.Context
	}
	admitted, _, scope, effMaxResp, callCtx, cancel, errCtx := h.prepareCall(ctx, reqCtx, traceID)
	if errCtx != nil {
		return &controlv1.GetOperationStatusResponse{Context: errCtx}, nil
	}
	defer cancel()

	if req == nil || len(req.IdempotencyKey) == 0 || len(req.IdempotencyKey) > metadata.MaxMutationKeyBytes {
		return &controlv1.GetOperationStatusResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "invalid idempotency_key", false),
		}, nil
	}
	if err := h.ports.Authorizer.AuthorizeRepoRead(callCtx, admitted.Session, scope); err != nil {
		return &controlv1.GetOperationStatusResponse{
			Context: errorResponseContextFromAuthzErr(callCtx, reqCtx.RequestId, traceID, err, controlv1.ErrorCode_NOT_FOUND),
		}, nil
	}
	st, err := h.ports.Metadata.GetPublicationStatus(callCtx, scope, string(req.IdempotencyKey))
	if err != nil {
		return &controlv1.GetOperationStatusResponse{
			Context: errorResponseContextFromReadErr(callCtx, reqCtx.RequestId, traceID, err, false),
		}, nil
	}
	resp := &controlv1.GetOperationStatusResponse{
		Context: &controlv1.ResponseContext{
			ApiVersion: ControlAPIVersion,
			RequestId:  bytes.Clone(reqCtx.RequestId),
			TraceId:    append([]byte(nil), traceID[:]...),
		},
	}
	switch st.State {
	case metadata.WritePending:
		resp.State = controlv1.WriteOperationState_PENDING
	case metadata.WriteUnknown:
		resp.State = controlv1.WriteOperationState_OUTCOME_UNKNOWN
	case metadata.WriteFailed:
		resp.State = controlv1.WriteOperationState_FAILED
	case metadata.WriteCommitted:
		if st.Result.Repository != scope.Repository || st.Result.Changeset.Validate() != nil || st.Result.ID == "" {
			return &controlv1.GetOperationStatusResponse{
				Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_CORRUPT_DATA, "corrupt publication status", false),
			}, nil
		}
		rawID, err := st.Result.Changeset.TypedID().MarshalBinary()
		if err != nil {
			return &controlv1.GetOperationStatusResponse{
				Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_CORRUPT_DATA, "corrupt changeset id", false),
			}, nil
		}
		resp.State = controlv1.WriteOperationState_COMMITTED
		resp.ResultIdentity = &controlv1.GetOperationStatusResponse_ChangesetId{
			ChangesetId: &controlv1.ChangesetId{Value: rawID},
		}
	default:
		return &controlv1.GetOperationStatusResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_CORRUPT_DATA, "unknown write state", false),
		}, nil
	}

	if uint64(proto.Size(resp)) > effMaxResp {
		return &controlv1.GetOperationStatusResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_RESOURCE_EXHAUSTED, "response exceeds budget", false),
		}, nil
	}
	return resp, nil
}

// ApplyPathEdits applies explicit path-level edits onto a committed base changeset.
func (h *ChangesetServiceHandler) ApplyPathEdits(ctx context.Context, req *controlv1.ApplyPathEditsRequest) (*controlv1.ApplyPathEditsResponse, error) {
	traceID, err := h.nextTraceID()
	if err != nil {
		return &controlv1.ApplyPathEditsResponse{
			Context: errorResponseContext(nil, traceID, controlv1.ErrorCode_UNAVAILABLE, "trace unavailable", true),
		}, nil
	}
	var reqCtx *controlv1.RequestContext
	if req != nil {
		reqCtx = req.Context
	}
	admitted, _, baseScope, effMaxResp, callCtx, cancel, errCtx := h.prepareCall(ctx, reqCtx, traceID)
	if errCtx != nil {
		return &controlv1.ApplyPathEditsResponse{Context: errCtx}, nil
	}
	defer cancel()

	if req == nil || req.BaseChangeset == nil || len(req.IdempotencyKey) == 0 ||
		len(req.IdempotencyKey) > metadata.MaxMutationKeyBytes ||
		req.ExpectedPolicyVersion == nil || req.ExpectedBaseGeneration == nil ||
		len(req.FileOperations) == 0 {
		return &controlv1.ApplyPathEditsResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "invalid apply path edits request", false),
		}, nil
	}
	if uint64(len(req.FileOperations)) > h.cfg.Budget.MaxOperations {
		return &controlv1.ApplyPathEditsResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_RESOURCE_EXHAUSTED, "too many operations", false),
		}, nil
	}
	baseID, err := model.ParseChangesetID(req.BaseChangeset.Value)
	if err != nil {
		return &controlv1.ApplyPathEditsResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "invalid base_changeset", false),
		}, nil
	}
	ops, err := convertProtoOperations(req.FileOperations, h.cfg.Budget.MaxPayloadBytes)
	if err != nil {
		code, msg, retry := mapChangesetBuildError(err)
		return &controlv1.ApplyPathEditsResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, code, msg, retry),
		}, nil
	}
	if nilPort(h.ports.PathEdits) {
		return &controlv1.ApplyPathEditsResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_FAILED_PRECONDITION, "path edits applier unavailable", false),
		}, nil
	}

	scope := baseScope
	scope.PolicyVersion = *req.ExpectedPolicyVersion
	preview := model.ChangesetInput{
		RepoID:     scope.Repository,
		Parents:    []model.ChangesetID{baseID},
		Operations: ops,
	}
	if err := h.ports.Authorizer.AuthorizePublish(callCtx, admitted.Session, scope, preview, baseID); err != nil {
		return &controlv1.ApplyPathEditsResponse{
			Context: errorResponseContextFromAuthzErr(callCtx, reqCtx.RequestId, traceID, err, controlv1.ErrorCode_PERMISSION_DENIED),
		}, nil
	}
	outID, err := h.ports.PathEdits.ApplyPathEdits(callCtx, scope, PathEditsRequest{
		MutationKey:            string(req.IdempotencyKey),
		BaseChangeset:          baseID,
		ExpectedPolicyVersion:  *req.ExpectedPolicyVersion,
		ExpectedBaseGeneration: *req.ExpectedBaseGeneration,
		Operations:             ops,
		Session:                admitted.Session,
	})
	if err != nil {
		return &controlv1.ApplyPathEditsResponse{
			Context: errorResponseContextFromErr(reqCtx.RequestId, traceID, err, true),
		}, nil
	}
	rawOut, err := outID.TypedID().MarshalBinary()
	if err != nil {
		return &controlv1.ApplyPathEditsResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_CORRUPT_DATA, "corrupt changeset id", false),
		}, nil
	}
	resp := &controlv1.ApplyPathEditsResponse{
		Context: &controlv1.ResponseContext{
			ApiVersion: ControlAPIVersion,
			RequestId:  bytes.Clone(reqCtx.RequestId),
			TraceId:    append([]byte(nil), traceID[:]...),
		},
		ChangesetId: &controlv1.ChangesetId{Value: rawOut},
	}
	if uint64(proto.Size(resp)) > effMaxResp {
		return &controlv1.ApplyPathEditsResponse{
			Context: errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_RESOURCE_EXHAUSTED, "response exceeds budget", false),
		}, nil
	}
	return resp, nil
}

func (h *ChangesetServiceHandler) nextTraceID() ([16]byte, error) {
	if h == nil || h.traceFn == nil {
		return [16]byte{}, ErrInvalidServiceConfig
	}
	return h.traceFn()
}

func (h *ChangesetServiceHandler) nowUnixMillis(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now, err := h.cfg.Clock()
	if err != nil || now.IsZero() {
		return 0, metadata.ErrUnavailable
	}
	ms := now.UnixMilli()
	if ms <= 0 || ms > maxTimestampMillis {
		return 0, metadata.ErrUnavailable
	}
	return ms, nil
}

func (h *ChangesetServiceHandler) prepareCall(
	ctx context.Context,
	reqCtx *controlv1.RequestContext,
	traceID [16]byte,
) (
	admitted transport.AdmittedSession,
	repoID [16]byte,
	scope metadata.Scope,
	effMaxResp uint64,
	callCtx context.Context,
	cancel context.CancelFunc,
	errCtx *controlv1.ResponseContext,
) {
	if h == nil {
		return admitted, repoID, scope, 0, nil, func() {}, errorResponseContext(nil, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "nil service", false)
	}
	if ctx == nil {
		return admitted, repoID, scope, 0, nil, func() {}, errorResponseContext(nil, traceID, controlv1.ErrorCode_UNAUTHENTICATED, "unauthenticated", false)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		code := controlv1.ErrorCode_UNAVAILABLE
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			code = controlv1.ErrorCode_DEADLINE_EXCEEDED
		}
		var rid []byte
		if reqCtx != nil {
			rid = reqCtx.RequestId
		}
		return admitted, repoID, scope, 0, nil, func() {}, errorResponseContext(rid, traceID, code, "context terminated", true)
	}
	var ok bool
	admitted, ok = transport.AdmittedSessionFromContext(ctx)
	if !ok || admitted.Permit == nil || admitted.Session.ProofHash() == ([32]byte{}) {
		var rid []byte
		if reqCtx != nil {
			rid = reqCtx.RequestId
		}
		return admitted, repoID, scope, 0, nil, func() {}, errorResponseContext(rid, traceID, controlv1.ErrorCode_UNAUTHENTICATED, "unauthenticated", false)
	}
	if reqCtx == nil || reqCtx.ApiVersion != ControlAPIVersion ||
		len(reqCtx.RequestId) == 0 || len(reqCtx.RequestId) > maxRequestIDBytes ||
		len(reqCtx.RepositoryId) != 16 {
		var rid []byte
		if reqCtx != nil && len(reqCtx.RequestId) <= maxRequestIDBytes {
			rid = reqCtx.RequestId
		}
		return admitted, repoID, scope, 0, nil, func() {}, errorResponseContext(rid, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "invalid request_context", false)
	}
	if reqCtx.MaxWorkUnits > h.maxWork {
		return admitted, repoID, scope, 0, nil, func() {}, errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_RESOURCE_EXHAUSTED, "work limit exceeded", false)
	}
	effMaxResp = h.maxResp
	if reqCtx.MaxResponseBytes > 0 {
		if reqCtx.MaxResponseBytes < effMaxResp {
			effMaxResp = reqCtx.MaxResponseBytes
		}
	}
	copy(repoID[:], reqCtx.RepositoryId)

	now, err := h.cfg.Clock()
	if err != nil || now.IsZero() {
		return admitted, repoID, scope, 0, nil, func() {}, errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_UNAVAILABLE, "clock unavailable", true)
	}
	claims := admitted.Session.Claims()
	nowSec := now.Unix()
	if nowSec < claims.NotBeforeUnix || nowSec >= claims.ExpiresAtUnix {
		return admitted, repoID, scope, 0, nil, func() {}, errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_UNAUTHENTICATED, "session expired", false)
	}
	if claims.Repository != repoID {
		return admitted, repoID, scope, 0, nil, func() {}, errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_NOT_FOUND, "not available", false)
	}

	timeout := h.cfg.Budget.MaxDuration
	if reqCtx.DeadlineUnixNanos != nil {
		dlNanos := *reqCtx.DeadlineUnixNanos
		nowNanos := now.UnixNano()
		if dlNanos == 0 || dlNanos > uint64(math.MaxInt64) {
			return admitted, repoID, scope, 0, nil, func() {}, errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "invalid deadline", false)
		}
		if nowNanos < 0 || uint64(nowNanos) >= dlNanos {
			return admitted, repoID, scope, 0, nil, func() {}, errorResponseContext(reqCtx.RequestId, traceID, controlv1.ErrorCode_DEADLINE_EXCEEDED, "deadline exceeded", true)
		}
		rem := dlNanos - uint64(nowNanos)
		if rem < uint64(timeout) {
			timeout = time.Duration(rem)
		}
	}
	callCtx, cancel = context.WithTimeout(ctx, timeout)
	scope = metadata.Scope{
		Repository: repoID,
		Principal:  formatPrincipalScopeID(claims.Principal),
		Session:    hex.EncodeToString(claims.Session[:]),
	}
	return admitted, repoID, scope, effMaxResp, callCtx, cancel, nil
}

func formatPrincipalScopeID(p authz.PrincipalID) string {
	var b []byte
	for _, s := range []string{string(p.Class), p.Issuer, p.Subject} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	return hex.EncodeToString(b)
}

func buildChangesetInputFromProto(
	repoID [16]byte,
	parentMsgs []*controlv1.ChangesetId,
	opMsgs []*controlv1.FileOperation,
	authorMsg *controlv1.AuthorMetadata,
	budget Budget,
) (model.ChangesetInput, error) {
	if uint64(len(parentMsgs)) > budget.MaxParents || uint64(len(opMsgs)) > budget.MaxOperations {
		return model.ChangesetInput{}, metadata.ErrResourceExhausted
	}
	parents := make([]model.ChangesetID, len(parentMsgs))
	for i, pm := range parentMsgs {
		if pm == nil {
			return model.ChangesetInput{}, metadata.ErrInvalidArgument
		}
		id, err := model.ParseChangesetID(pm.Value)
		if err != nil {
			return model.ChangesetInput{}, metadata.ErrInvalidArgument
		}
		parents[i] = id
	}
	ops, err := convertProtoOperations(opMsgs, budget.MaxPayloadBytes)
	if err != nil {
		return model.ChangesetInput{}, err
	}
	if authorMsg == nil || authorMsg.AuthorOffsetMinutes < -1439 || authorMsg.AuthorOffsetMinutes > 1439 {
		return model.ChangesetInput{}, metadata.ErrInvalidArgument
	}
	author, err := model.NewMetadata(authorMsg.AuthorIdentity, authorMsg.AuthorUnixSeconds, int16(authorMsg.AuthorOffsetMinutes))
	if err != nil {
		return model.ChangesetInput{}, metadata.ErrInvalidArgument
	}
	var committer *model.Metadata
	hasCommId := authorMsg.CommitterIdentity != nil
	hasCommSec := authorMsg.CommitterUnixSeconds != nil
	hasCommOff := authorMsg.CommitterOffsetMinutes != nil
	if hasCommId || hasCommSec || hasCommOff {
		if !hasCommId || !hasCommSec || !hasCommOff ||
			*authorMsg.CommitterOffsetMinutes < -1439 || *authorMsg.CommitterOffsetMinutes > 1439 {
			return model.ChangesetInput{}, metadata.ErrInvalidArgument
		}
		cm, err := model.NewMetadata(authorMsg.CommitterIdentity, *authorMsg.CommitterUnixSeconds, int16(*authorMsg.CommitterOffsetMinutes))
		if err != nil {
			return model.ChangesetInput{}, metadata.ErrInvalidArgument
		}
		committer = &cm
	}
	var encoding []byte
	if authorMsg.DeclaredMessageEncoding != nil {
		encoding = append([]byte{}, authorMsg.DeclaredMessageEncoding...)
	}
	in := model.ChangesetInput{
		RepoID:     repoID,
		Parents:    parents,
		Author:     author,
		Committer:  committer,
		Message:    append([]byte(nil), authorMsg.Message...),
		Encoding:   encoding,
		Operations: ops,
	}
	size, err := model.ValidateChangeset(in)
	if err != nil {
		return model.ChangesetInput{}, metadata.ErrInvalidArgument
	}
	if size > budget.MaxPayloadBytes {
		return model.ChangesetInput{}, metadata.ErrResourceExhausted
	}
	return in, nil
}

func convertProtoOperations(opMsgs []*controlv1.FileOperation, maxPayload uint64) ([]model.Operation, error) {
	ops := make([]model.Operation, len(opMsgs))
	var approxBytes uint64
	for i, om := range opMsgs {
		if om == nil || om.Tag == nil {
			return nil, metadata.ErrInvalidArgument
		}
		if uint64(len(om.Path)) > maxPayload-approxBytes {
			return nil, metadata.ErrResourceExhausted
		}
		approxBytes += uint64(len(om.Path))
		p, err := model.NewPath(om.Path)
		if err != nil {
			return nil, metadata.ErrInvalidArgument
		}
		var tag model.OperationTag
		var target *model.BlobID
		switch *om.Tag {
		case controlv1.FileOperation_DELETE:
			tag = model.Delete
			if om.Target != nil {
				return nil, metadata.ErrInvalidArgument
			}
		case controlv1.FileOperation_SET_REGULAR:
			tag = model.SetRegular
		case controlv1.FileOperation_SET_EXECUTABLE:
			tag = model.SetExecutable
		case controlv1.FileOperation_SET_SYMLINK:
			tag = model.SetSymlink
		default:
			return nil, metadata.ErrInvalidArgument
		}
		if tag != model.Delete {
			if om.Target == nil {
				return nil, metadata.ErrInvalidArgument
			}
			bid, err := model.ParseBlobID(om.Target.Value)
			if err != nil {
				return nil, metadata.ErrInvalidArgument
			}
			target = &bid
		}
		op, err := model.NewOperation(p, tag, target)
		if err != nil {
			return nil, metadata.ErrInvalidArgument
		}
		ops[i] = op
	}
	return ops, nil
}

func validateProjectionReadInput(pri *commonv1.ProjectionReadInput, reqCtx *controlv1.RequestContext, nowMillis int64, clockErr time.Duration) error {
	if pri == nil || reqCtx == nil || len(pri.ProjectionId) != 32 {
		return metadata.ErrInvalidArgument
	}
	rc := pri.Context
	if rc == nil || rc.Request == nil || rc.Request.ApiVersion == nil || *rc.Request.ApiVersion != ControlAPIVersion ||
		len(rc.Request.RepositoryId) != 16 || len(rc.Request.RequestId) != 16 ||
		!bytes.Equal(rc.Request.RepositoryId, reqCtx.RepositoryId) ||
		!bytes.Equal(rc.Request.RequestId, reqCtx.RequestId) ||
		len(rc.StreamSessionId) != 32 || len(rc.BatchBinding) != 32 ||
		len(rc.EffectiveViewId) != 32 || rc.PolicyVersion == nil ||
		len(rc.PrincipalSessionBinding) != 32 || len(rc.Audience) == 0 || len(rc.Audience) > maxAudienceBytes {
		return metadata.ErrInvalidArgument
	}
	g := pri.Grant
	if g == nil || len(g.OpaqueAuthorityToken) == 0 || len(g.OpaqueAuthorityToken) > maxGrantTokenBytes ||
		len(g.ExactScopeBinding) != 32 || len(g.Audience) == 0 || len(g.Audience) > maxAudienceBytes ||
		g.PolicyVersion == nil || len(g.EffectiveViewId) != 32 || g.ExpiresUnixMillis == nil ||
		*g.ExpiresUnixMillis <= 0 || *g.ExpiresUnixMillis > maxTimestampMillis ||
		len(g.RepositoryId) != 16 || len(g.PrincipalSessionBinding) != 32 ||
		g.Version == nil || *g.Version != commonv1.GrantVersion_GRANTS_V1 ||
		g.Purpose == nil || *g.Purpose != commonv1.GrantPurpose_READ {
		return metadata.ErrNotFound
	}
	if !bytes.Equal(g.Audience, rc.Audience) ||
		*g.PolicyVersion != *rc.PolicyVersion ||
		!bytes.Equal(g.EffectiveViewId, rc.EffectiveViewId) ||
		!bytes.Equal(g.RepositoryId, rc.Request.RepositoryId) ||
		!bytes.Equal(g.PrincipalSessionBinding, rc.PrincipalSessionBinding) {
		return metadata.ErrNotFound
	}
	errMS := clockErr.Milliseconds()
	if errMS < 0 || nowMillis > maxTimestampMillis-errMS || nowMillis+errMS >= *g.ExpiresUnixMillis {
		return metadata.ErrFailedPrecondition
	}
	return nil
}

func validProjectedChangeset(pc *controlv1.ProjectedChangeset) bool {
	return pc != nil && pc.ProjectionId != nil && len(pc.ProjectionId.Value) == 32
}

func errorResponseContext(reqID []byte, traceID [16]byte, code controlv1.ErrorCode, safeMsg string, retryable bool) *controlv1.ResponseContext {
	if len(safeMsg) > maxControlSafeMsgBytes {
		safeMsg = safeMsg[:maxControlSafeMsgBytes]
	}
	return &controlv1.ResponseContext{
		ApiVersion: ControlAPIVersion,
		RequestId:  bytes.Clone(reqID),
		TraceId:    append([]byte(nil), traceID[:]...),
		Error: &controlv1.Error{
			Code:        code,
			SafeMessage: []byte(safeMsg),
			Retryable:   retryable,
		},
	}
}

func mapChangesetBuildError(err error) (controlv1.ErrorCode, string, bool) {
	if errors.Is(err, metadata.ErrResourceExhausted) {
		return controlv1.ErrorCode_RESOURCE_EXHAUSTED, "changeset budget exhausted", false
	}
	return controlv1.ErrorCode_INVALID_ARGUMENT, "invalid changeset input", false
}

func errorResponseContextFromErr(reqID []byte, traceID [16]byte, err error, defaultRetryable bool) *controlv1.ResponseContext {
	switch {
	case errors.Is(err, metadata.ErrOutcomeUnknown):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_UNKNOWN_WRITE_STATUS, "write outcome unknown", true)
	case errors.Is(err, metadata.ErrUnauthenticated):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_UNAUTHENTICATED, "unauthenticated", false)
	case errors.Is(err, metadata.ErrPermissionDenied), errors.Is(err, authz.ErrPathDenied), errors.Is(err, authz.ErrRepositoryDenied):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_PERMISSION_DENIED, "permission denied", false)
	case errors.Is(err, metadata.ErrNotFound):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_NOT_FOUND, "not available", false)
	case errors.Is(err, metadata.ErrInvalidArgument):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_INVALID_ARGUMENT, "invalid argument", false)
	case errors.Is(err, metadata.ErrConflict):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_CONFLICT, "conflict", false)
	case errors.Is(err, metadata.ErrFailedPrecondition):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_FAILED_PRECONDITION, "failed precondition", false)
	case errors.Is(err, metadata.ErrResourceExhausted):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_RESOURCE_EXHAUSTED, "resource exhausted", false)
	case errors.Is(err, metadata.ErrCorruptData), errors.Is(err, objects.ErrCorruptData):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_CORRUPT_DATA, "corrupt data", false)
	case errors.Is(err, metadata.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_DEADLINE_EXCEEDED, "deadline exceeded", true)
	case errors.Is(err, metadata.ErrUnavailable), errors.Is(err, objects.ErrUnavailable), errors.Is(err, context.Canceled):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_UNAVAILABLE, "unavailable", defaultRetryable)
	default:
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_UNAVAILABLE, "unavailable", defaultRetryable)
	}
}

func errorResponseContextFromReadErr(ctx context.Context, reqID []byte, traceID [16]byte, err error, allowRetry bool) *controlv1.ResponseContext {
	if ctxErr := contextFailure(ctx); ctxErr != nil {
		return errorResponseContextFromErr(reqID, traceID, ctxErr, true)
	}
	if errors.Is(err, metadata.ErrNotFound) {
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_NOT_FOUND, "not available", false)
	}
	if errors.Is(err, metadata.ErrOutcomeUnknown) {
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_UNAVAILABLE, "unavailable", true)
	}
	return errorResponseContextFromErr(reqID, traceID, err, allowRetry)
}

func errorResponseContextFromPublishedObjectErr(ctx context.Context, reqID []byte, traceID [16]byte, err error) *controlv1.ResponseContext {
	if ctxErr := contextFailure(ctx); ctxErr != nil {
		return errorResponseContextFromErr(reqID, traceID, ctxErr, true)
	}
	// Once Metadata.GetPublication has confirmed a committed publication, object
	// absence MUST surface as CORRUPT_DATA (never false NOT_FOUND).
	switch {
	case errors.Is(err, objects.ErrNotFound), errors.Is(err, metadata.ErrNotFound),
		errors.Is(err, objects.ErrCorruptData), errors.Is(err, metadata.ErrCorruptData):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_CORRUPT_DATA, "published changeset object corrupt or missing", false)
	case errors.Is(err, objects.ErrPermissionDenied), errors.Is(err, metadata.ErrPermissionDenied):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_NOT_FOUND, "not available", false)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, metadata.ErrDeadlineExceeded):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_DEADLINE_EXCEEDED, "deadline exceeded", true)
	default:
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_UNAVAILABLE, "unavailable", true)
	}
}

func errorResponseContextFromAuthzErr(ctx context.Context, reqID []byte, traceID [16]byte, err error, denyCode controlv1.ErrorCode) *controlv1.ResponseContext {
	if ctxErr := contextFailure(ctx); ctxErr != nil {
		return errorResponseContextFromErr(reqID, traceID, ctxErr, true)
	}
	switch {
	case errors.Is(err, metadata.ErrUnauthenticated), errors.Is(err, authz.ErrUnauthenticated):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_UNAUTHENTICATED, "unauthenticated", false)
	case errors.Is(err, metadata.ErrFailedPrecondition):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_FAILED_PRECONDITION, "failed precondition", false)
	case errors.Is(err, metadata.ErrResourceExhausted):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_RESOURCE_EXHAUSTED, "resource exhausted", false)
	case errors.Is(err, metadata.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_DEADLINE_EXCEEDED, "deadline exceeded", true)
	case errors.Is(err, metadata.ErrUnavailable), errors.Is(err, context.Canceled):
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_UNAVAILABLE, "unavailable", true)
	case errors.Is(err, metadata.ErrNotFound), errors.Is(err, metadata.ErrPermissionDenied),
		errors.Is(err, authz.ErrPathDenied), errors.Is(err, authz.ErrRepositoryDenied):
		msg := "not available"
		if denyCode == controlv1.ErrorCode_PERMISSION_DENIED {
			msg = "permission denied"
		}
		return errorResponseContext(reqID, traceID, denyCode, msg, false)
	default:
		return errorResponseContext(reqID, traceID, controlv1.ErrorCode_UNAVAILABLE, "unavailable", true)
	}
}
